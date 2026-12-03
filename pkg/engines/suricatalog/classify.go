package suricatalog

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const engineName = "suricata-log"

// maxCSVEntries caps the number of entries accepted from a comma-separated
// Suricata field (sigalgs, groups). RFC 8446 allows at most ~47 sigalgs and
// ~26 groups in a ClientHello; 64 is a generous practical ceiling that prevents
// an adversarially crafted 4 MB log line from producing millions of findings.
const maxCSVEntries = 64

// tlsRecordToFindings converts a TLSRecord into zero or more UnifiedFindings.
// Emits one finding per distinct algorithm observed in the record.
func tlsRecordToFindings(rec TLSRecord) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding

	// Sanitize attacker-controlled fields before they reach UnifiedFinding.
	target := sanitizeTarget(fmt.Sprintf("%s:%s", rec.DestIP, rec.DestPort))
	if rec.SNI != "" {
		target = sanitizeTarget(rec.SNI)
	}

	cipher := sanitizeField(rec.CipherSuite)
	// cipher_suite → algorithm finding
	if cipher != "" {
		prim := cipherPrimitive(cipher)
		c := quantum.ClassifyAlgorithm(cipher, prim, 0)
		f := buildFinding(cipher, prim, 0, c, target, rec.DestIP, rec.DestPort, "eve.json/cipher_suite")
		out = append(out, f)
	}

	// TLS 1.3 key exchange. The cipher suite of a TLS 1.3 session names only
	// the AEAD and hash; the group the server selected travels in the
	// ServerHello key_share extension, which eve.json does not log. Without
	// this note a TLS 1.3 endpoint would look fully inventoried while its
	// quantum-relevant half — the key exchange — is simply unseen.
	if isTLS13(rec.Version) {
		out = append(out, findings.UnifiedFinding{
			Location: findings.Location{File: fmt.Sprintf("(suricata-log)/%s#kex", target)},
			// A protocol-level observation with a neutral name: it must not
			// be classified as if a particular algorithm had been observed.
			Algorithm:              &findings.Algorithm{Name: "TLS1.3-KEX-unobserved", Primitive: "protocol"},
			SourceEngine:           engineName,
			RawIdentifier:          "tls13-kex-not-logged|" + target,
			Confidence:             findings.ConfidenceLow,
			Reachable:              findings.ReachableUnknown,
			QuantumRisk:            findings.QRUnknown,
			Severity:               findings.SevInfo,
			PartialInventory:       true,
			PartialInventoryReason: "TLS13_KEX_NOT_LOGGED",
			Recommendation: "TLS 1.3 KEX not visible in eve.json: the negotiated key-exchange group is not logged by Suricata, " +
				"so this endpoint may be using classical (X25519, P-256) or post-quantum (X25519MLKEM768) key exchange. " +
				"Probe it with --tls-targets, or ingest Zeek ssl.log, to complete the inventory.",
		})
	}

	// ClientHello lists (custom Suricata logging: sigalgs, groups). These
	// describe what the CLIENT offered, typically ten or more entries each.
	// Reporting every entry as a finding against the server both floods the
	// inventory and misattributes client configuration, so they are folded
	// into a single client-capability finding.
	if f, ok := clientCapabilityFinding(rec, target); ok {
		out = append(out, f)
	}

	return out
}

// isTLS13 reports whether a Suricata tls.version string denotes TLS 1.3
// ("TLS 1.3", "TLSv1.3").
func isTLS13(version string) bool {
	return strings.Contains(version, "1.3")
}

// resolveGroup turns one entry of a groups list — a name ("x25519"), a hex
// codepoint ("0x11ec") or a decimal codepoint ("4588") — into the canonical
// group name from pkg/quantum's registry, and reports whether it is a PQC
// group. Unrecognised entries are returned unchanged.
func resolveGroup(tok string) (name string, pqc bool) {
	tok = strings.TrimSpace(tok)
	l := strings.ToLower(tok)
	var cp uint64
	var err error
	switch {
	case strings.HasPrefix(l, "0x"):
		cp, err = strconv.ParseUint(l[2:], 16, 16)
	default:
		cp, err = strconv.ParseUint(l, 10, 16)
	}
	if err == nil {
		if gi, ok := quantum.ClassifyTLSGroup(uint16(cp)); ok {
			return gi.Name, gi.PQCPresent
		}
		return tok, false
	}
	if c, ok := groupByLowerName[l]; ok {
		if gi, known := quantum.ClassifyTLSGroup(c); known {
			return gi.Name, gi.PQCPresent
		}
	}
	return tok, false
}

// groupByLowerName maps lower-cased TLS group names to codepoints, derived
// from pkg/quantum's registry by walking the 16-bit codepoint space once.
var groupByLowerName = func() map[string]uint16 {
	m := make(map[string]uint16, 64)
	for cp := 0; cp <= 0xFFFF; cp++ {
		if gi, ok := quantum.ClassifyTLSGroup(uint16(cp)); ok {
			if k := strings.ToLower(gi.Name); m[k] == 0 {
				m[k] = uint16(cp)
			}
		}
	}
	if cp, ok := m["secp256r1"]; ok {
		m["prime256v1"] = cp
	}
	return m
}()

// isPQCSigAlg reports whether a TLS signature_algorithms entry is a
// post-quantum scheme (ML-DSA or SLH-DSA, by name or by the
// draft-ietf-tls-mldsa codepoints 0x0904-0x0906).
func isPQCSigAlg(tok string) bool {
	l := strings.ToLower(strings.TrimSpace(tok))
	switch l {
	case "0x0904", "0x0905", "0x0906":
		return true
	}
	return strings.HasPrefix(l, "mldsa") || strings.HasPrefix(l, "ml-dsa") ||
		strings.HasPrefix(l, "slhdsa") || strings.HasPrefix(l, "slh-dsa")
}

// clientCapabilityFinding summarises the ClientHello groups and sigalgs lists
// of a record as one finding. It never sets PQCPresent or NegotiatedGroup:
// those describe what the server negotiated, which these lists do not show.
func clientCapabilityFinding(rec TLSRecord, target string) (findings.UnifiedFinding, bool) {
	var groups []string
	pqcKex := false
	for _, g := range splitCSV(sanitizeField(rec.Groups)) {
		name, pqc := resolveGroup(g)
		groups = append(groups, name)
		pqcKex = pqcKex || pqc
	}
	sigAlgs := splitCSV(sanitizeField(rec.SigAlgs))
	pqcSig := false
	for _, sa := range sigAlgs {
		pqcSig = pqcSig || isPQCSigAlg(sa)
	}
	if len(groups) == 0 && len(sigAlgs) == 0 {
		return findings.UnifiedFinding{}, false
	}

	raw := "client-capability"
	if len(groups) > 0 {
		raw += fmt.Sprintf("|groups=%s|pqc-kex-offered=%t", strings.Join(groups, ","), pqcKex)
	}
	if len(sigAlgs) > 0 {
		raw += fmt.Sprintf("|sigalgs=%s|pqc-sig-offered=%t", strings.Join(sigAlgs, ","), pqcSig)
	}

	f := findings.UnifiedFinding{
		Location:      findings.Location{File: fmt.Sprintf("(suricata-log)/%s#client-hello", target)},
		Algorithm:     &findings.Algorithm{Name: "TLS-ClientHello", Primitive: "protocol"},
		SourceEngine:  engineName,
		RawIdentifier: raw,
		Confidence:    findings.ConfidenceLow,
		Reachable:     findings.ReachableUnknown,
		QuantumRisk:   findings.QRUnknown,
	}
	switch {
	case len(groups) == 0:
		f.Severity = findings.SevInfo
		f.Recommendation = "Signature algorithms offered by clients of this server are recorded as client capability. " +
			"They do not show which algorithm the server signs with."
	case pqcKex:
		f.Severity = findings.SevInfo
		f.Recommendation = "Clients connecting to this server offer post-quantum key exchange (" + strings.Join(groups, ", ") +
			"). This is client capability only; it does not show that the server selects a PQC group."
	default:
		f.Severity = findings.SevLow
		f.Recommendation = "Clients connecting to this server offered only classical key-exchange groups (" + strings.Join(groups, ", ") +
			"). Enable X25519MLKEM768 on clients as well as on the server."
	}
	return f, true
}

// buildFinding constructs a UnifiedFinding from a classification result.
func buildFinding(algName, primitive string, keySize int, c quantum.Classification,
	target, host, port, source string) findings.UnifiedFinding {
	// File field encodes the logical source location so DedupeKey produces
	// unique keys per (host, algorithm). Format: (suricata-log)/<target>#<alg>
	filePath := fmt.Sprintf("(suricata-log)/%s#%s", sanitizeTarget(target), sanitizeField(algName))

	return findings.UnifiedFinding{
		Location: findings.Location{
			File: filePath,
			Line: 0,
		},
		Algorithm: &findings.Algorithm{
			Name:      algName,
			Primitive: primitive,
			KeySize:   keySize,
		},
		SourceEngine:    engineName,
		RawIdentifier:   algName,
		Confidence:      findings.ConfidenceMedium,
		Reachable:       findings.ReachableUnknown,
		QuantumRisk:     findings.QuantumRisk(c.Risk),
		Severity:        findings.Severity(c.Severity),
		Recommendation:  c.Recommendation,
		HNDLRisk:        c.HNDLRisk,
		MigrationEffort: c.MigrationEffort,
		TargetAlgorithm: c.TargetAlgorithm,
		TargetStandard:  c.TargetStandard,
	}
}

// cipherPrimitive maps a TLS cipher suite name to its quantum primitive.
// TLS 1.3 suites use AEAD-only names (no KEX component); classified as symmetric.
// TLS 1.2 suites embed key exchange, e.g. ECDHE_RSA → key-agree for the group part.
func cipherPrimitive(cipher string) string {
	u := strings.ToUpper(cipher)
	switch {
	case strings.Contains(u, "ECDHE") || strings.Contains(u, "DHE") || strings.Contains(u, "DH_"):
		return "key-agree"
	case strings.Contains(u, "RSA"):
		return "asymmetric"
	case strings.Contains(u, "ECDSA"):
		return "signature"
	default:
		// TLS 1.3 suites (AES_128_GCM_SHA256, etc.) are symmetric.
		return "symmetric"
	}
}

// splitCSV splits a comma-separated value string, trims whitespace, and caps
// output at maxCSVEntries to prevent amplification from adversarial log lines.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, min(len(parts), maxCSVEntries))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
		if len(out) >= maxCSVEntries {
			break
		}
	}
	return out
}
