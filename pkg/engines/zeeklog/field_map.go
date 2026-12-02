package zeeklog

import (
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// normalizeTLSVersion maps Zeek TLS version strings to canonical form.
// Zeek emits "TLSv12", "TLSv13", "SSLv3" etc.
func normalizeTLSVersion(v string) string {
	switch strings.ToLower(strings.ReplaceAll(v, " ", "")) {
	case "tlsv13", "tls1.3", "tls13":
		return "1.3"
	case "tlsv12", "tls1.2", "tls12":
		return "1.2"
	case "tlsv11", "tls1.1", "tls11":
		return "1.1"
	case "tlsv10", "tls1.0", "tls10":
		return "1.0"
	case "sslv3", "ssl3", "sslv2", "ssl2":
		return v
	}
	return v
}

// oidToAlgorithm maps PQC OIDs (as strings) to canonical algorithm names.
// Zeek may emit raw OID strings when it cannot decode a certificate field.
// Sources: NIST SP 800-208; ML-KEM IANA registry.
var oidToAlgorithm = map[string]string{
	// ML-DSA (FIPS 204)
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	// SLH-DSA (FIPS 205) — SHA2 variants
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	// SLH-DSA (FIPS 205) — SHAKE variants
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	// ML-KEM (FIPS 203)
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

// resolveOIDAlgorithm looks up a raw OID or algorithm name.
// If the input looks like "unknown <OID>" (Zeek's fallback format), extracts the OID.
// Returns the canonical name and true if resolved, otherwise ("", false).
func resolveOIDAlgorithm(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if name, ok := oidToAlgorithm[raw]; ok {
		return name, true
	}
	// Zeek unknown OID format: "unknown <dotted-oid>"
	if after, found := strings.CutPrefix(raw, "unknown "); found {
		oid := strings.TrimSpace(after)
		if name, ok := oidToAlgorithm[oid]; ok {
			return name, true
		}
	}
	return "", false
}

// curveNameToGroup maps a Zeek ssl.log "curve" value to the canonical TLS
// group name from pkg/quantum's registry.
//
// Zeek prints the group by name when its build knows it ("x25519",
// "X25519MLKEM768") and as "unknown-<decimal codepoint>" when it does not —
// which is every PQC hybrid on Zeek releases older than the group. Left as
// is, "unknown-4588" (X25519MLKEM768) reaches the classifier as an
// unrecognised key-agreement algorithm and is reported quantum-vulnerable.
// Accepted forms: a registry name in any case, "unknown-<decimal>", a bare
// decimal codepoint, or "0x<hex>". Anything else is returned unchanged.
func curveNameToGroup(curve string) string {
	curve = strings.TrimSpace(curve)
	if curve == "" || curve == "-" {
		return ""
	}
	if cp, ok := parseGroupCodepoint(curve); ok {
		if gi, known := quantum.ClassifyTLSGroup(cp); known {
			return gi.Name
		}
		return curve
	}
	if cp, ok := groupByLowerName[strings.ToLower(curve)]; ok {
		if gi, known := quantum.ClassifyTLSGroup(cp); known {
			return gi.Name
		}
	}
	return curve
}

// parseGroupCodepoint extracts a TLS SupportedGroup codepoint from
// "unknown-<decimal>", "<decimal>" or "0x<hex>".
func parseGroupCodepoint(s string) (uint16, bool) {
	l := strings.ToLower(strings.TrimSpace(s))
	base := 10
	switch {
	case strings.HasPrefix(l, "0x"):
		l, base = l[2:], 16
	case strings.HasPrefix(l, "unknown-"):
		l = l[len("unknown-"):]
	case strings.HasPrefix(l, "unknown "):
		l = strings.TrimSpace(l[len("unknown "):])
	}
	if l == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(l, base, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// groupByLowerName maps lower-cased group names to codepoints. It is derived
// from pkg/quantum's registry (by walking the 16-bit codepoint space once at
// start-up) so the two can never drift apart; only spelling aliases that the
// registry does not carry are added by hand.
var groupByLowerName = func() map[string]uint16 {
	m := make(map[string]uint16, 64)
	for cp := 0; cp <= 0xFFFF; cp++ {
		if gi, ok := quantum.ClassifyTLSGroup(uint16(cp)); ok {
			k := strings.ToLower(gi.Name)
			// Where the registry lists one name under several codepoints,
			// the lowest is the IANA-registered one.
			if _, dup := m[k]; !dup {
				m[k] = uint16(cp)
			}
		}
	}
	// X25519Kyber768Draft00 is registered as 0x6399; make that the name's
	// codepoint regardless of other legacy aliases in the registry.
	if gi, ok := quantum.ClassifyTLSGroup(0x6399); ok {
		m[strings.ToLower(gi.Name)] = 0x6399
	}
	for alias, canonical := range map[string]string{
		"prime256v1": "secp256r1", // OpenSSL spelling
		"p-256":      "secp256r1",
		"p-384":      "secp384r1",
		"p-521":      "secp521r1",
	} {
		if cp, ok := m[canonical]; ok {
			m[alias] = cp
		}
	}
	return m
}()

// tlsGroupCodepointByName returns the codepoint for a TLS group name
// (case-insensitive), or 0 when the name is not in the registry.
func tlsGroupCodepointByName(name string) uint16 {
	return groupByLowerName[strings.ToLower(name)]
}

// cipherPrimitive returns the crypto primitive for a TLS cipher suite name.
// For TLS 1.3 AEAD-only suites the KEX is not encoded in the cipher name.
func cipherPrimitive(cipher string) string {
	u := strings.ToUpper(cipher)
	switch {
	case strings.Contains(u, "ECDH") || strings.Contains(u, "DHE"):
		return "key-agree"
	case strings.Contains(u, "RSA"):
		return "asymmetric"
	}
	// TLS_AES_* and TLS_CHACHA20_* are TLS 1.3 AEAD-only — symmetric.
	if strings.HasPrefix(u, "TLS_AES_") || strings.HasPrefix(u, "TLS_CHACHA20_") {
		return "ae"
	}
	return ""
}
