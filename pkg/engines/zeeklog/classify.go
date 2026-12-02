package zeeklog

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const engineName = "zeek-log"

// sslRecordToFindings converts an SSLRecord into zero or more UnifiedFindings.
// Emits one finding per distinct algorithm observed in the record.
func sslRecordToFindings(rec SSLRecord) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding
	// Sanitize attacker-controlled fields before they reach UnifiedFinding (B5).
	target := sanitizeTarget(fmt.Sprintf("%s:%s", rec.RespHost, rec.RespPort))
	if rec.ServerName != "" {
		target = sanitizeTarget(rec.ServerName)
	}
	cipher := sanitizeZeekField(rec.Cipher)
	curve := sanitizeZeekField(rec.Curve)

	// cipher → algorithm (informative for TLS 1.2 KEM identity)
	if cipher != "" {
		prim := cipherPrimitive(cipher)
		c := quantum.ClassifyAlgorithm(cipher, prim, 0)
		f := buildFinding(cipher, prim, 0, c, target, rec.RespHost, rec.RespPort, "ssl.log/cipher")
		out = append(out, f)
	}

	// Server-selected key-exchange group. The companion script's
	// pqc_server_group column (the ServerHello / HRR key_share group) is the
	// most direct evidence; vanilla Zeek's "curve" column carries the same
	// fact. Nothing else may set PQCPresent for the server.
	group, groupCP := curve, tlsGroupCodepointByName(curve)
	if cp, ok := parseHexCodepoint(rec.ServerGroup); ok {
		if gi, known := quantum.ClassifyTLSGroup(cp); known {
			group, groupCP = gi.Name, cp
		} else if group == "" {
			group, groupCP = fmt.Sprintf("unknown-%d", cp), cp
		}
	}
	if group != "" {
		c := quantum.ClassifyAlgorithm(group, "key-agree", 0)
		f := buildFinding(group, "key-agree", 0, c, target, rec.RespHost, rec.RespPort, "ssl.log/curve")
		f.NegotiatedGroup = groupCP
		if gi, ok := quantum.ClassifyTLSGroup(groupCP); ok {
			f.PQCPresent = gi.PQCPresent
			f.PQCMaturity = gi.Maturity
			f.NegotiatedGroupName = gi.Name
			if gi.PQCPresent {
				// The registry is authoritative for TLS groups: a hybrid or
				// pure ML-KEM group is post-quantum key exchange whatever the
				// name-based classifier makes of its spelling. Draft-era
				// Kyber groups keep the classifier's verdict (deprecated).
				if gi.Maturity == "final" {
					f.QuantumRisk = findings.QRSafe
					f.Severity = findings.SevInfo
					f.HNDLRisk = ""
				}
			}
		}
		out = append(out, f)
	}

	// Client key shares (companion script pqc_key_share column). These are
	// what the CLIENT offered. Browsers send an X25519MLKEM768 share to every
	// site, so treating an offer as a server property makes every server look
	// PQC-capable. They are recorded once, as client capability.
	if f, ok := clientCapabilityFinding(rec.PQCKeyShare, target); ok {
		out = append(out, f)
	}

	return out
}

// parseHexCodepoint parses one hex TLS group codepoint as the companion
// script prints it ("11ec"), tolerating a "0x" prefix.
func parseHexCodepoint(s string) (uint16, bool) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// maxClientGroups bounds how many client-offered groups are carried in one
// finding's metadata.
const maxClientGroups = 32

// clientCapabilityFinding summarises a ClientHello key_share list as a single
// informational finding. It never sets PQCPresent or NegotiatedGroup — those
// describe what the server negotiated.
func clientCapabilityFinding(keyShares, target string) (findings.UnifiedFinding, bool) {
	var names []string
	pqc := false
	seen := map[uint16]bool{}
	for _, tok := range strings.Split(keyShares, ",") {
		cp, ok := parseHexCodepoint(tok)
		if !ok || seen[cp] || len(names) >= maxClientGroups {
			continue
		}
		gi, known := quantum.ClassifyTLSGroup(cp)
		if !known {
			continue // GREASE and unassigned codepoints
		}
		seen[cp] = true
		names = append(names, gi.Name)
		pqc = pqc || gi.PQCPresent
	}
	if len(names) == 0 {
		return findings.UnifiedFinding{}, false
	}

	f := findings.UnifiedFinding{
		Location: findings.Location{File: fmt.Sprintf("(zeek-log)/%s#client-key-shares", sanitizeTarget(target))},
		// A protocol-level observation, deliberately not named after a group:
		// the name is what downstream classification keys on, and a client's
		// offer must not be scored as the server's key exchange.
		Algorithm:     &findings.Algorithm{Name: "TLS-ClientHello", Primitive: "protocol"},
		SourceEngine:  engineName,
		RawIdentifier: fmt.Sprintf("client-capability|key-shares=%s|pqc-kex-offered=%t", strings.Join(names, ","), pqc),
		Confidence:    findings.ConfidenceLow,
		Reachable:     findings.ReachableUnknown,
		QuantumRisk:   findings.QRUnknown,
	}
	if pqc {
		f.Severity = findings.SevInfo
		f.Recommendation = "Clients connecting to this server offer post-quantum key exchange (" + strings.Join(names, ", ") +
			"). This is client capability only; whether the server selects a PQC group is shown by its own key-exchange finding."
	} else {
		f.Severity = findings.SevLow
		f.Recommendation = "Clients connecting to this server offered only classical key-exchange groups (" + strings.Join(names, ", ") +
			"). Enable X25519MLKEM768 on clients as well as on the server."
	}
	return f, true
}

// x509RecordToFindings converts an X509Record into UnifiedFindings.
func x509RecordToFindings(rec X509Record) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding
	// Use first SAN DNS entry as target, fallback to the certificate
	// fingerprint / file id. Sanitize (B5).
	target := sanitizeTarget(rec.ID)
	if rec.SANDNS != "" {
		// san.dns may be comma-separated in TSV (set_separator ,)
		parts := strings.SplitN(rec.SANDNS, ",", 2)
		if parts[0] != "" {
			target = sanitizeTarget(parts[0])
		}
	}

	// Resolve sig_alg (may be raw OID from Zeek).
	sigAlg := rec.SigAlg
	if resolved, ok := resolveOIDAlgorithm(sigAlg); ok {
		sigAlg = resolved
	}
	if sigAlg != "" {
		c := quantum.ClassifyAlgorithm(sigAlg, "signature", 0)
		f := buildFinding(sigAlg, "signature", 0, c, target, "", "", "x509.log/sig_alg")
		out = append(out, f)
	}

	// Key algorithm + size from key_alg + key_type + key_length.
	keyAlg := rec.KeyAlg
	if resolved, ok := resolveOIDAlgorithm(keyAlg); ok {
		keyAlg = resolved
	}
	prim := keyTypeToPrimitive(rec.KeyType)
	if keyAlg != "" {
		c := quantum.ClassifyAlgorithm(keyAlg, prim, rec.KeyLen)
		f := buildFinding(keyAlg, prim, rec.KeyLen, c, target, "", "", "x509.log/key_alg")
		out = append(out, f)
	}

	return out
}

// buildFinding constructs a UnifiedFinding from a classification result.
func buildFinding(algName, primitive string, keySize int, c quantum.Classification,
	target, host, port, source string) findings.UnifiedFinding {
	// File field encodes the logical source location so DedupeKey produces
	// unique keys per (host, algorithm). Format: (zeek-log)/<target>#<alg>
	// sanitizeTarget/sanitizeZeekField guard against URI fragmentation (B5).
	filePath := fmt.Sprintf("(zeek-log)/%s#%s", sanitizeTarget(target), sanitizeZeekField(algName))

	f := findings.UnifiedFinding{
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
	return f
}

// keyTypeToPrimitive maps Zeek x509 key_type to a quantum primitive string.
func keyTypeToPrimitive(kt string) string {
	switch strings.ToLower(kt) {
	case "rsa":
		return "asymmetric"
	case "ec", "ecdsa":
		return "signature"
	case "dh":
		return "key-agree"
	// C5: post-standardization PQC key_type values Zeek may emit.
	case "ml-dsa", "mldsa", "dilithium":
		return "signature"
	case "ml-kem", "mlkem", "kyber":
		return "key-encap"
	}
	return ""
}
