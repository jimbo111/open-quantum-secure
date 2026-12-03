package compliance

// usage.go holds the finding-interpretation helpers the timeline and
// strong-cryptography rules share: what a public-key finding is used for,
// whether it is harvest-now-decrypt-later exposed, and whether its parameters
// are already weak on classical grounds.

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// complianceNow is the clock used for "already disallowed" deadlines; tests
// replace it to get stable dates.
var complianceNow = time.Now

// todayISO returns today's date (UTC) in ISO 8601 form. Rules for algorithms
// that are already disallowed carry it as their deadline: there is no future
// date to plan against, the finding is overdue now.
func todayISO() string {
	return complianceNow().UTC().Format("2006-01-02")
}

// cryptoUse says what a public-key finding is used for, as far as the
// finding's primitive and name reveal it.
type cryptoUse int

const (
	useUnknown cryptoUse = iota
	useSignature
	useKeyEstablishment
)

// findingUse derives the use of a public-key finding from its primitive and,
// failing that, from the algorithm name. It deliberately does NOT look at the
// "RSA" prefix alone: RSA signs and encrypts, and sending every RSA finding
// down the key-exchange path gave RSA signatures ML-KEM remediation and
// key-exchange deadlines.
func findingUse(f *findings.UnifiedFinding) cryptoUse {
	if f.Algorithm == nil {
		return useUnknown
	}
	if isSignaturePrimitive(f) {
		return useSignature
	}
	prim := strings.ToLower(strings.TrimSpace(f.Algorithm.Primitive))
	if isKEMPrimitive(f) || prim == "pke" || prim == "public-key-encryption" {
		return useKeyEstablishment
	}
	upper := strings.ToUpper(f.Algorithm.Name)
	switch {
	case strings.Contains(upper, "ECDSA"), strings.Contains(upper, "EDDSA"),
		strings.Contains(upper, "ED25519"), strings.Contains(upper, "ED448"),
		strings.Contains(upper, "RSASSA"), strings.Contains(upper, "PSS"),
		strings.Contains(upper, "WITHRSA"), strings.Contains(upper, "WITH-RSA"),
		isDSAFamily(upper):
		return useSignature
	case isECDHFamily(upper), isDHFamily(upper), strings.HasPrefix(upper, "DHE"),
		strings.HasPrefix(upper, "FFDHE"), strings.Contains(upper, "X25519"),
		strings.Contains(upper, "X448"), strings.Contains(upper, "RSAES"),
		strings.Contains(upper, "OAEP"), strings.Contains(upper, "MQV"):
		return useKeyEstablishment
	}
	return useUnknown
}

// isHNDLExposed returns true when the finding protects confidentiality with
// quantum-vulnerable key establishment, i.e. traffic recorded today can be
// decrypted once a CRQC exists (harvest-now-decrypt-later). The classifier's
// HNDLRisk is authoritative when present; otherwise the finding's use decides.
// Timeline frameworks map these findings to their earliest migration date.
func isHNDLExposed(f *findings.UnifiedFinding) bool {
	switch f.HNDLRisk {
	case "immediate":
		return true
	case "deferred":
		return false
	}
	return findingUse(f) == useKeyEstablishment
}

// finiteFieldSizeRe captures the modulus size written next to an RSA / DSA /
// finite-field DH name ("RSA-1024", "DH_1024", "FFDHE2048", "DSA 1024").
var finiteFieldSizeRe = regexp.MustCompile(`(?:RSA|DSA|DHE|DH|FFDHE|MODP)[-_ ]?(\d{3,5})(?:$|[^0-9])`)

// weakCurveRe captures the field size of a named elliptic curve ("P-192",
// "secp160r1", "prime192v1", "sect163k1", "brainpoolP160r1").
var weakCurveRe = regexp.MustCompile(`(?:\bP-?|SECP|PRIME|SECT|BRAINPOOLP)(\d{3})(?:$|[^0-9])`)

// classicalBelow112 returns true when the finding is a classical public-key
// algorithm whose parameters give less than 112 bits of classical security:
// RSA / DSA / finite-field DH below 2048 bits, or elliptic curves below 224
// bits. These are disallowed today on classical grounds (NIST SP 800-131A),
// independent of any quantum timeline, and fail PCI DSS "strong cryptography".
func classicalBelow112(f *findings.UnifiedFinding) bool {
	if f.Algorithm == nil {
		return false
	}
	upper := strings.ToUpper(f.Algorithm.Name)
	curve := strings.ToUpper(f.Algorithm.Curve)

	finiteField := isRSAFamily(upper) || isDSAFamily(upper) || isDHFamily(upper) ||
		strings.HasPrefix(upper, "DHE") || strings.HasPrefix(upper, "FFDHE")
	if finiteField {
		bits := f.Algorithm.KeySize
		if bits == 0 {
			if m := finiteFieldSizeRe.FindStringSubmatch(upper); m != nil {
				bits, _ = strconv.Atoi(m[1])
			}
		}
		if bits > 0 && bits < 2048 {
			return true
		}
		// SSH "diffie-hellman-group1-sha1" is the 1024-bit Oakley group 2.
		return strings.Contains(upper, "GROUP1-")
	}

	for _, s := range []string{upper, curve} {
		if m := weakCurveRe.FindStringSubmatch(s); m != nil {
			if bits, _ := strconv.Atoi(m[1]); bits > 0 && bits < 224 {
				return true
			}
		}
	}
	ecc := isECDSAFamily(upper) || isECDHFamily(upper) || curve != ""
	return ecc && f.Algorithm.KeySize > 0 && f.Algorithm.KeySize < 224
}

// isPreStandardPQCName returns true for the pre-standardisation names of the
// NIST PQC algorithms (CRYSTALS-Kyber, CRYSTALS-Dilithium, SPHINCS+), also
// inside draft hybrids such as "X25519Kyber768Draft00". The classifier files
// them under "deprecated"; they are quantum-safe designs whose implementations
// predate (and do not interoperate with) FIPS 203/204/205, so they need a
// different message from MD5 or DES.
func isPreStandardPQCName(upper string) bool {
	return strings.Contains(upper, "KYBER") || strings.Contains(upper, "DILITHIUM") ||
		strings.Contains(upper, "SPHINCS")
}

// fipsNameForPreStandard names the FIPS standard a pre-standard PQC algorithm
// became.
func fipsNameForPreStandard(upper string) string {
	switch {
	case strings.Contains(upper, "KYBER"):
		return "ML-KEM (FIPS 203)"
	case strings.Contains(upper, "DILITHIUM"):
		return "ML-DSA (FIPS 204)"
	default:
		return "SLH-DSA (FIPS 205)"
	}
}

// isSLHDSAName matches SLH-DSA in hyphenated and OID-derived hyphen-less
// ("slhdsa-sha2-128s") spellings.
func isSLHDSAName(upper string) bool {
	return strings.HasPrefix(strings.ReplaceAll(upper, "-", ""), "SLHDSA")
}

// isHashBasedSignatureName returns true for hash-based signature schemes,
// stateless (SLH-DSA) or stateful (LMS/HSS, XMSS/XMSS^MT).
func isHashBasedSignatureName(upper string) bool {
	return isSLHDSAName(upper) || isStatefulHashSignatureName(upper)
}

// hybridSignatureName returns true when name denotes a composite / hybrid
// signature pairing ML-DSA with a classical signature, e.g.
// "MLDSA65-ECDSA-P256-SHA512" (composite ML-DSA) or "p256_mldsa44".
func hybridSignatureName(name string) bool {
	upper := strings.ToUpper(strings.ReplaceAll(name, "-", ""))
	if !strings.Contains(upper, "MLDSA") {
		return false
	}
	for _, tok := range []string{"ECDSA", "RSA", "ED25519", "ED448", "P256", "P384", "P521", "BRAINPOOL"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

// classicalRemediation returns replacement guidance for an algorithm that is
// deprecated on classical grounds (broken hash, broken cipher, legacy
// protocol). Post-quantum algorithms are the wrong advice for these: SHA-1 is
// replaced by SHA-2, not by ML-KEM.
func classicalRemediation(upper string) string {
	switch {
	case strings.HasPrefix(upper, "SSL"), strings.HasPrefix(upper, "TLS"):
		return "Disable the legacy protocol version; use TLS 1.3 (TLS 1.2 at minimum) with AEAD cipher suites"
	case strings.Contains(upper, "MD5"), strings.Contains(upper, "MD4"), strings.Contains(upper, "MD2"),
		strings.Contains(upper, "SHA1"), strings.Contains(upper, "SHA-1"), strings.Contains(upper, "RIPEMD"):
		return "Replace with SHA-256 or stronger (SHA-384/SHA-512, SHA-3)"
	case strings.Contains(upper, "DES"), strings.Contains(upper, "RC4"), strings.Contains(upper, "RC2"),
		strings.Contains(upper, "BLOWFISH"), strings.Contains(upper, "IDEA"):
		return "Replace with AES-256-GCM (or AES-128-GCM at minimum) or ChaCha20-Poly1305"
	default:
		return "Replace with a currently approved algorithm (AES-GCM, SHA-256 or stronger, TLS 1.3)"
	}
}
