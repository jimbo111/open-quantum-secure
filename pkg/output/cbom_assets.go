package output

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// Protocol, certificate and key assets derived from live TLS/SSH endpoint
// findings. They turn the CBOM into PCI DSS 12.3.3 style evidence: which
// protocol runs on which endpoint, with which cipher suite and which
// certificate, each linked by bom-ref to its algorithm components.

// keyDeterminedSignatureTag discriminates a digest-named signature finding
// from the hash of the same name in bom-refs and grouping keys.
const keyDeterminedSignatureTag = "key-determined-signature"

// algorithmBOMRef is the bom-ref of the algorithm component a finding's
// algorithm is grouped into (see algorithmGroupKey).
func algorithmBOMRef(alg *findings.Algorithm) string {
	parts := []string{alg.Name, strconv.Itoa(alg.KeySize), alg.Mode, alg.Curve}
	if quantum.IsKeyDeterminedSignature(alg.Name, alg.Primitive) {
		// crypto.createSign('SHA256') is a signature whose scheme the key
		// decides, not the SHA-256 hash: it must not share a component (and
		// a primitive) with the hash of the same name.
		parts = append(parts, keyDeterminedSignatureTag)
	}
	return generateBOMRef("crypto-asset", parts...)
}

var protocolVersionRe = regexp.MustCompile(`(?i)^(?:D?TLS|SSL)[\s_-]*v?(\d+(?:[._]\d+)?)`)

// protocolType maps a protocol name to the CycloneDX protocolProperties.type
// enum (tls, ssh, ipsec, ike, sstp, wpa, other, unknown).
func protocolType(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.HasPrefix(u, "DTLS"):
		return "other"
	case strings.Contains(u, "TLS") || strings.HasPrefix(u, "SSL"):
		return "tls"
	case strings.Contains(u, "SSH"):
		return "ssh"
	case strings.Contains(u, "IPSEC"):
		return "ipsec"
	case strings.Contains(u, "IKE"):
		return "ike"
	}
	return "other"
}

// protocolVersion extracts the version from names such as "TLSv1.0",
// "TLS1.2" or "SSLv3" ("3.0"). It returns "" when no version is present.
func protocolVersion(name string) string {
	m := protocolVersionRe.FindStringSubmatch(name)
	if m == nil {
		return ""
	}
	v := strings.ReplaceAll(m[1], "_", ".")
	if !strings.Contains(v, ".") {
		v += ".0"
	}
	return v
}

// endpointGroup is every finding of one probed endpoint.
type endpointGroup struct {
	kind      string // "tls" or "ssh"
	endpoint  string
	suiteName string
	algRefs   []string
	hasKex    bool
	certKey   *findings.Algorithm
	certSig   *findings.Algorithm
}

// buildEndpointAssets derives protocol, certificate and public-key
// components from tls-endpoint and ssh-endpoint findings. Algorithm
// components for the same findings are built separately; this function only
// references them by bom-ref.
func buildEndpointAssets(ff []findings.UnifiedFinding) []cdxComponent {
	groups := map[string]*endpointGroup{}
	var order []string
	for _, f := range ff {
		if f.Algorithm == nil || f.Algorithm.Name == "" {
			continue
		}
		var kind string
		switch f.Location.ArtifactType {
		case "tls-endpoint":
			kind = "tls"
		case "ssh-endpoint":
			kind = "ssh"
		default:
			continue
		}
		endpoint, frag, ok := splitSyntheticPath(f.Location.File)
		if !ok || endpoint == "" {
			continue
		}
		key := kind + "\x00" + endpoint
		g := groups[key]
		if g == nil {
			g = &endpointGroup{kind: kind, endpoint: endpoint}
			groups[key] = g
			order = append(order, key)
		}
		ref := algorithmBOMRef(f.Algorithm)
		switch frag {
		case "cert":
			g.certKey = f.Algorithm
			continue
		case "cert-sig":
			g.certSig = f.Algorithm
			continue
		case "tls12-fallback":
			continue
		case "kex":
			g.hasKex = true
		}
		if strings.EqualFold(f.Algorithm.Primitive, "protocol") {
			continue
		}
		if !containsStr(g.algRefs, ref) {
			g.algRefs = append(g.algRefs, ref)
		}
		// tls-probe cipher-suite component findings carry
		// "<primitive>:<name>|<suite>|<target>" as RawIdentifier.
		if kind == "tls" && g.suiteName == "" {
			if parts := strings.Split(f.RawIdentifier, "|"); len(parts) == 3 && parts[1] != "" {
				g.suiteName = parts[1]
			}
		}
	}

	var out []cdxComponent
	for _, key := range order {
		g := groups[key]
		occ := &cdxEvidence{Occurrences: []cdxOccurrence{{Location: g.endpoint}}}
		if len(g.algRefs) > 0 {
			sort.Strings(g.algRefs)
			pp := &cdxProtocolProps{Type: g.kind}
			suite := cdxCipherSuite{Name: g.suiteName, Algorithms: g.algRefs}
			if g.kind == "tls" {
				// tls-probe emits a "#kex" finding only for TLS 1.3
				// sessions, where the group is not part of the suite.
				if g.hasKex {
					pp.Version = "1.3"
				}
				if suite.Name == "" {
					suite.Name = "negotiated"
				}
			} else if suite.Name == "" {
				suite.Name = "advertised"
			}
			pp.CipherSuites = []cdxCipherSuite{suite}
			out = append(out, cdxComponent{
				Type:             "cryptographic-asset",
				BOMRef:           generateBOMRef("protocol", g.kind, g.endpoint),
				Name:             strings.ToUpper(g.kind) + " " + g.endpoint,
				CryptoProperties: &cdxCryptoProps{AssetType: "protocol", ProtocolProperties: pp},
				Evidence:         occ,
			})
		}
		if g.certKey == nil && g.certSig == nil {
			continue
		}
		cert := &cdxCertificateProps{CertificateFormat: "X.509"}
		if g.certSig != nil {
			cert.SignatureAlgorithmRef = algorithmBOMRef(g.certSig)
		}
		if g.certKey != nil {
			keyRef := generateBOMRef("key", g.endpoint, algorithmBOMRef(g.certKey))
			out = append(out, cdxComponent{
				Type:   "cryptographic-asset",
				BOMRef: keyRef,
				Name:   buildComponentName(g.certKey) + " public key " + g.endpoint,
				CryptoProperties: &cdxCryptoProps{
					AssetType: "related-crypto-material",
					RelatedCryptoMaterialProperties: &cdxRelatedCryptoMaterialProps{
						Type:         "public-key",
						AlgorithmRef: algorithmBOMRef(g.certKey),
						Size:         g.certKey.KeySize,
					},
				},
				Evidence: occ,
			})
			cert.SubjectPublicKeyRef = keyRef
		}
		out = append(out, cdxComponent{
			Type:             "cryptographic-asset",
			BOMRef:           generateBOMRef("cert", g.endpoint),
			Name:             "Certificate " + g.endpoint,
			CryptoProperties: &cdxCryptoProps{AssetType: "certificate", CertificateProperties: cert},
			Evidence:         occ,
		})
	}
	return out
}
