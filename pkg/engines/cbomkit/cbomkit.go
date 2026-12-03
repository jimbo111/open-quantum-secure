package cbomkit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// cbomkit-theia (github.com/cbomkit/cbomkit-theia, v1.x) has two commands,
// `dir <path>` and `image <ref>`, and one output: a CycloneDX 1.6 CBOM,
// pretty-printed on stdout. Logs go to stderr. There is no --format, --output
// or --version flag.
//
// What it puts in the CBOM for a directory:
//
//   - per X.509 certificate: a "certificate" component, the subject public
//     key ("related-crypto-material", e.g. "RSA-2048"), the key's algorithm
//     ("RSA", primitive pke or signature), and the issuer's signature
//     algorithm ("SHA256-RSA") with its parts ("RSA", "SHA256");
//   - per private key found by its secrets plugin: "related-crypto-material"
//     components named after the key ("RSA-2048", "ECDSA", "ED25519");
//   - per openssl.cnf: a "file" component, the TLS "protocol" components it
//     enables and the algorithms of their cipher suites;
//   - every other secret gitleaks recognizes (API keys, passwords, tokens),
//     as "related-crypto-material" named after the gitleaks rule.
//
// Component evidence.occurrences[].location is the path relative to the
// scanned directory.

// rawBOM is the part of the CycloneDX document this adapter reads.
type rawBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	Components   []rawComponent  `json:"components"`
	Dependencies []rawDependency `json:"dependencies"`
}

type rawDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type rawComponent struct {
	Type             string         `json:"type"` // "cryptographic-asset", "file"
	Name             string         `json:"name"`
	BOMRef           string         `json:"bom-ref"`
	CryptoProperties *rawCryptoProp `json:"cryptoProperties"`
	Evidence         *rawEvidence   `json:"evidence"`
}

type rawEvidence struct {
	Occurrences []rawOccurrence `json:"occurrences"`
}

type rawOccurrence struct {
	Location string `json:"location"`
	Line     *int   `json:"line"`
}

type rawCryptoProp struct {
	AssetType   string          `json:"assetType"` // algorithm, certificate, related-crypto-material, protocol
	Algorithm   *rawAlgorithm   `json:"algorithmProperties"`
	Certificate *rawCertificate `json:"certificateProperties"`
	Material    *rawMaterial    `json:"relatedCryptoMaterialProperties"`
	Protocol    *rawProtocol    `json:"protocolProperties"`
}

type rawAlgorithm struct {
	Primitive string `json:"primitive"` // signature, pke, hash, block-cipher, key-agree, ...
	Curve     string `json:"curve"`
	Mode      string `json:"mode"`
}

type rawCertificate struct {
	SubjectName           string `json:"subjectName"`
	IssuerName            string `json:"issuerName"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef"`
}

type rawMaterial struct {
	Type         string `json:"type"` // public-key, private-key, key, token, password, unknown
	Size         *int   `json:"size"`
	AlgorithmRef string `json:"algorithmRef"`
}

type rawProtocol struct {
	Type    string `json:"type"` // tls
	Version string `json:"version"`
}

// Engine is the cbomkit-theia engine wrapper.
type Engine struct {
	binaryPath string
}

// New creates a cbomkit-theia engine, searching for the binary in known locations.
func New(engineDirs ...string) *Engine {
	e := &Engine{}
	e.binaryPath = e.findBinary(engineDirs)
	return e
}

func (e *Engine) Name() string       { return "cbomkit-theia" }
func (e *Engine) Tier() engines.Tier { return engines.Tier3SCA }
func (e *Engine) Available() bool    { return e.binaryPath != "" }

// Version probes `--version`. cbomkit-theia v1.x has no such flag, so this
// reports "unknown" for it.
func (e *Engine) Version() string { return engines.ProbeVersion(e.binaryPath) }

// SupportedLanguages returns the artifact marker used in the engine registry.
// cbomkit-theia operates on deployed filesystem artifacts (certificates, keystores,
// config files), not source-code languages. The "(artifacts)" token matches the
// registry entry in pkg/enginemgr/enginemgr.go.
func (e *Engine) SupportedLanguages() []string { return []string{"(artifacts)"} }

// scanArgs builds the cbomkit-theia v1.x command line. --log-level error
// keeps the info-level progress log out of stderr, so that what is left is
// worth showing when the scan fails; "--" keeps a target that begins with
// "-" from being read as a flag.
func scanArgs(target string) []string {
	return []string{"dir", "--log-level", "error", "--", target}
}

// Scan runs the cbomkit-theia binary and normalizes the CBOM it prints.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if !e.Available() {
		return nil, fmt.Errorf("cbomkit-theia binary not found")
	}

	out, stderrMsg, runErr := engines.RunSubprocess(ctx, e.binaryPath, scanArgs(opts.TargetPath)...)

	// Propagate context cancellation before parsing partial output.
	if ctx.Err() != nil {
		return nil, fmt.Errorf("cbomkit-theia: %w", ctx.Err())
	}

	// The CBOM is the only JSON on stdout, but cbomkit-theia prints a plain
	// line there when it cannot create its config folder under $HOME.
	doc := out
	if i := bytes.IndexByte(doc, '{'); i >= 0 {
		doc = doc[i:]
	} else {
		doc = nil
	}

	if len(doc) == 0 {
		// cbomkit-theia logs a failed scan and still exits 0, so an empty
		// stdout is a failure whatever the exit status.
		switch {
		case runErr != nil && stderrMsg != "":
			return nil, fmt.Errorf("cbomkit-theia exited with no output: %w: %s", runErr, stderrMsg)
		case runErr != nil:
			return nil, fmt.Errorf("cbomkit-theia exited with no output: %w", runErr)
		case stderrMsg != "":
			return nil, fmt.Errorf("cbomkit-theia produced no output: %s", stderrMsg)
		default:
			return nil, fmt.Errorf("cbomkit-theia produced no output (check installation)")
		}
	}

	var bom rawBOM
	if err := json.NewDecoder(bytes.NewReader(doc)).Decode(&bom); err != nil {
		return nil, fmt.Errorf("cbomkit-theia JSON parse: %w", err)
	}

	return normalize(bom, opts.TargetPath), nil
}

// normalize converts a cbomkit-theia CBOM into UnifiedFindings.
//
// A certificate becomes one finding for its subject key (name, key size) and
// one for the issuer's signature algorithm; the components that only spell
// out that certificate (key material, key algorithm, digest) are folded into
// those two. Keys, protocols and algorithms that stand on their own each
// become a finding. Certificates and keys are file-level assets and are
// reported at line 1 when cbomkit-theia gives no line, which is where the
// built-in keyfile engine reports the same asset. Secrets that are not
// keys, and "file" components, are not cryptographic algorithms and are
// dropped.
func normalize(bom rawBOM, targetPath string) []findings.UnifiedFinding {
	byRef := make(map[string]*rawComponent, len(bom.Components))
	for i := range bom.Components {
		if ref := bom.Components[i].BOMRef; ref != "" {
			byRef[ref] = &bom.Components[i]
		}
	}
	dependsOn := make(map[string][]string, len(bom.Dependencies))
	for _, d := range bom.Dependencies {
		dependsOn[d.Ref] = append(dependsOn[d.Ref], d.DependsOn...)
	}

	var result []findings.UnifiedFinding
	seen := map[string]bool{}
	// cbomkit-theia gives config-file components no line, so every
	// algorithm in an openssl.cnf lands on the same file:line. DedupeKey
	// ignores key size and mode on purpose (cross-engine corroboration), so
	// "AES128 GCM" and "AES256 GCM" would collapse here and the larger key
	// would be lost before the orchestrator's conservative merge sees it.
	add := func(f findings.UnifiedFinding) {
		key := f.DedupeKey()
		if f.Algorithm != nil {
			key += "|" + strconv.Itoa(f.Algorithm.KeySize) + "|" + f.Algorithm.Mode
		}
		if !seen[key] {
			seen[key] = true
			result = append(result, f)
		}
	}
	newFinding := func(c *rawComponent, fileLevel bool, alg findings.Algorithm, rawID string) findings.UnifiedFinding {
		file, line := location(c, targetPath)
		if fileLevel && line <= 0 {
			line = 1
		}
		return findings.UnifiedFinding{
			Location:      findings.Location{File: file, Line: line},
			Algorithm:     &alg,
			Confidence:    findings.ConfidenceMedium,
			SourceEngine:  "cbomkit-theia",
			Reachable:     findings.ReachableUnknown,
			RawIdentifier: rawID,
		}
	}

	// Pass 1: certificates, and the components that belong to them.
	consumed := map[string]bool{}
	for i := range bom.Components {
		c := &bom.Components[i]
		if assetType(c) != "certificate" || c.CryptoProperties.Certificate == nil {
			continue
		}
		cert := c.CryptoProperties.Certificate
		label := fmt.Sprintf("cn=%q issuer=%q", cert.SubjectName, cert.IssuerName)

		if key := byRef[cert.SubjectPublicKeyRef]; key != nil && assetType(key) == "related-crypto-material" {
			consumed[key.BOMRef] = true
			alg, ok := keyAlgorithm(key)
			if m := key.CryptoProperties.Material; m != nil {
				if keyAlg := byRef[m.AlgorithmRef]; keyAlg != nil {
					consumed[keyAlg.BOMRef] = true
					if p := keyAlg.CryptoProperties; p != nil && p.Algorithm != nil {
						if prim := mapPrimitive(p.Algorithm.Primitive); prim != "" {
							alg.Primitive = prim
						}
						if alg.Curve == "" && !strings.EqualFold(p.Algorithm.Curve, alg.Name) {
							alg.Curve = p.Algorithm.Curve
						}
					}
					if !ok && keyAlg.Name != "" {
						alg.Name, ok = keyAlg.Name, true
					}
				}
			}
			if ok {
				add(newFinding(c, true, alg, "certificate "+label))
			}
		}

		if sig := byRef[cert.SignatureAlgorithmRef]; sig != nil && sig.Name != "" {
			consumed[sig.BOMRef] = true
			for _, part := range dependsOn[sig.BOMRef] {
				consumed[part] = true
			}
			// A self-signed certificate's signature is made with the key
			// already reported above; it is only worth a finding of its
			// own when the digest is broken. Same rule as the keyfile engine.
			selfSigned := cert.SubjectName != "" && cert.SubjectName == cert.IssuerName
			if selfSigned && quantum.BrokenSignatureDigest(sig.Name) == "" {
				continue
			}
			add(newFinding(c, true, findings.Algorithm{Name: sig.Name, Primitive: "signature"}, "certificate-signature "+label))
		}
	}

	// Pass 2: everything that stands on its own.
	for i := range bom.Components {
		c := &bom.Components[i]
		if c.BOMRef != "" && consumed[c.BOMRef] {
			continue
		}
		switch assetType(c) {
		case "related-crypto-material":
			// Only real keys. Other gitleaks hits (and keys it could not
			// parse) are named after the rule: "generic-api-key", "jwt".
			if alg, ok := keyAlgorithm(c); ok {
				kind := "key"
				if m := c.CryptoProperties.Material; m != nil && m.Type != "" {
					kind = m.Type
				}
				add(newFinding(c, true, alg, kind))
			}
		case "algorithm":
			if alg, ok := algorithmOf(c); ok {
				add(newFinding(c, false, alg, "algorithm:"+c.Name))
			}
		case "protocol":
			name := c.Name
			if p := c.CryptoProperties.Protocol; name == "" && p != nil && p.Version != "" {
				name = strings.ToUpper(p.Type) + "v" + p.Version
			}
			if name == "" {
				continue
			}
			add(newFinding(c, false, findings.Algorithm{Name: name, Primitive: "protocol"}, "protocol:"+name))
		}
	}

	return result
}

func assetType(c *rawComponent) string {
	if c == nil || c.CryptoProperties == nil {
		return ""
	}
	return c.CryptoProperties.AssetType
}

// location resolves a component's first evidence occurrence against the scan
// root. cbomkit-theia reports paths relative to the directory it was given.
func location(c *rawComponent, targetPath string) (file string, line int) {
	if c.Evidence == nil || len(c.Evidence.Occurrences) == 0 || c.Evidence.Occurrences[0].Location == "" {
		return targetPath, 0
	}
	occ := c.Evidence.Occurrences[0]
	file = filepath.FromSlash(occ.Location)
	if !filepath.IsAbs(file) {
		file = filepath.Join(targetPath, file)
	}
	if occ.Line != nil && *occ.Line > 0 {
		line = *occ.Line
	}
	return file, line
}

// keyNameRE matches the names cbomkit-theia gives key material: the key
// algorithm, for RSA followed by the modulus size ("RSA-2048", "ECDSA",
// "ED25519", "ECDH", "DSA"), and forward-compatibly the PQC families.
var keyNameRE = regexp.MustCompile(`(?i)^(?:(RSA|DSA)(?:-\d+)?|(ECDSA|ECDH|ED25519|ED448|X25519|X448)|(ML-DSA|ML-KEM|SLH-DSA)(?:-[0-9A-Za-z]+)*)$`)

// keyAlgorithm derives the algorithm of a key-material component from its
// name and size. ok is false for components that are not keys of a known
// algorithm (generic secrets).
func keyAlgorithm(c *rawComponent) (alg findings.Algorithm, ok bool) {
	m := keyNameRE.FindStringSubmatch(c.Name)
	if m == nil {
		return alg, false
	}
	family := strings.ToUpper(m[1] + m[2] + m[3])
	alg.Name = c.Name
	switch family {
	case "RSA", "DSA":
		// "RSA-2048" -> RSA with KeySize 2048, like the keyfile engine.
		alg.Name = family
		if _, bits, found := strings.Cut(c.Name, "-"); found {
			if n, err := strconv.Atoi(bits); err == nil && n > 0 {
				alg.KeySize = n
			}
		}
	case "ED25519":
		alg.Name = "Ed25519"
	case "ED448":
		alg.Name = "Ed448"
	case "ECDSA", "ECDH", "X25519", "X448":
		alg.Name = family
	}
	if mat := c.CryptoProperties.Material; mat != nil && mat.Size != nil && *mat.Size > 0 && (family == "RSA" || family == "DSA") {
		alg.KeySize = *mat.Size
	}
	switch family {
	case "ECDSA", "ED25519", "ED448", "DSA", "ML-DSA", "SLH-DSA":
		alg.Primitive = "signature"
	case "ECDH", "X25519", "X448":
		alg.Primitive = "key-exchange"
	case "ML-KEM":
		alg.Primitive = "kem"
	default:
		alg.Primitive = "asymmetric"
	}
	return alg, true
}

// notAlgorithms are cipher-suite fields cbomkit-theia lists as algorithms
// that name an authentication scheme or the absence of one.
var notAlgorithms = map[string]bool{
	"NULL": true, "ANON": true, "PSK": true, "KRB5": true, "SRP": true, "ECCPWD": true, "-": true,
}

var modeNames = map[string]bool{"GCM": true, "CBC": true, "CCM": true, "CTR": true, "ECB": true, "MGM": true}

// cipherFamily returns the symmetric cipher a cipher-suite encryption field
// starts with, or "".
func cipherFamily(upper string) string {
	for _, f := range []string{"3DES", "AES", "ARIA", "CAMELLIA", "DES", "RC4", "RC2", "IDEA", "SEED", "SM4"} {
		if strings.HasPrefix(upper, f) {
			return f
		}
	}
	return ""
}

// algorithmOf names a standalone algorithm component. Most of them come from
// the cipher suites of an openssl.cnf, which cbomkit-theia names after its
// cipher-suite table: "AES256 GCM", "3DES EDE CBC", "CHACHA20 POLY1305",
// "SHA384", "SHA" (SHA-1), "ECDHE", "DSS". Those are rewritten to the
// spellings the rest of the scanner uses.
func algorithmOf(c *rawComponent) (alg findings.Algorithm, ok bool) {
	name := strings.TrimSpace(c.Name)
	upper := strings.ToUpper(name)
	if name == "" || notAlgorithms[upper] {
		return alg, false
	}
	alg.Name = name
	if p := c.CryptoProperties.Algorithm; p != nil {
		alg.Primitive = mapPrimitive(p.Primitive)
		alg.Mode = strings.ToUpper(p.Mode)
		if !strings.EqualFold(p.Curve, name) {
			alg.Curve = p.Curve
		}
	}

	switch {
	case upper == "SHA" || upper == "SHA1":
		alg.Name, alg.Primitive = "SHA-1", "hash"
	case upper == "SHA224" || upper == "SHA256" || upper == "SHA384" || upper == "SHA512":
		alg.Name, alg.Primitive = "SHA-"+upper[3:], "hash"
	case upper == "MD5" || upper == "SM3":
		alg.Primitive = "hash"
	case upper == "DSS":
		alg.Name, alg.Primitive = "DSA", "signature"
	case upper == "ECDSA":
		alg.Primitive = "signature"
	case upper == "DH" || upper == "DHE" || upper == "ECDH" || upper == "ECDHE":
		alg.Primitive = "key-exchange"
	case upper == "CHACHA20 POLY1305":
		alg.Name, alg.Primitive, alg.KeySize = "ChaCha20-Poly1305", "symmetric", 256
	case cipherFamily(upper) != "":
		// "<cipher>[ ]<bits> <mode>": "AES256 GCM", "AES 128 CCM 8",
		// "CAMELLIA 256 CBC", "3DES EDE CBC", "RC4 128", "DES40 CBC".
		alg.Primitive = "symmetric"
		fields := strings.FieldsFunc(upper, func(r rune) bool { return r == ' ' || r == '-' || r == '_' })
		family := cipherFamily(upper)
		alg.Name = family
		if bits := strings.TrimPrefix(fields[0], family); bits != "" {
			fields = append(fields, bits)
		}
		for _, f := range fields[1:] {
			if modeNames[f] {
				alg.Mode = f
			} else if n, err := strconv.Atoi(f); err == nil && n >= 40 && alg.KeySize == 0 {
				alg.KeySize = n
			}
		}
	}
	return alg, true
}

// mapPrimitive maps a CycloneDX crypto primitive to this scanner's names.
func mapPrimitive(p string) string {
	switch strings.ToLower(p) {
	case "pke":
		return "asymmetric"
	case "signature":
		return "signature"
	case "hash", "xof":
		return "hash"
	case "block-cipher", "stream-cipher", "ae":
		return "symmetric"
	case "key-agree":
		return "key-exchange"
	case "kem":
		return "kem"
	case "kdf":
		return "kdf"
	case "mac":
		return "mac"
	default:
		return ""
	}
}

// findBinary locates the cbomkit-theia binary.
func (e *Engine) findBinary(extraDirs []string) string {
	return engines.FindBinary(extraDirs, "cbomkit-theia")
}

func isExecutable(path string) bool {
	return engines.IsExecutable(path)
}
