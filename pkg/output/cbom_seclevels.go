package output

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Quantum-readiness metadata for CycloneDX algorithmProperties:
// nistQuantumSecurityLevel, classicalSecurityLevel, cryptoFunctions,
// parameterSetIdentifier and cryptoProperties.oid. The tables live in this
// package so the CBOM writer does not depend on classification internals.

var (
	// ML-KEM parameter set, also inside hybrid names such as X25519MLKEM768,
	// SecP256r1MLKEM768 and the SSH name mlkem768x25519-sha256.
	mlkemRe = regexp.MustCompile(`(?i)ML-?KEM-?(512|768|1024)`)
	mldsaRe = regexp.MustCompile(`(?i)ML-?DSA-?(44|65|87)`)
	// SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f} (FIPS 205). Engines also
	// report the short form "SLH-DSA-128f" without the hash family, so the
	// family group is optional (and m[1] is then empty).
	slhdsaRe = regexp.MustCompile(`(?i)SLH-?DSA-?(?:(SHA2|SHAKE)-?)?(128|192|256)([sf])`)
	digitsRe = regexp.MustCompile(`\d+`)

	// Pure (non-hybrid) names, matched against compactName output.
	pureMLKEMRe = regexp.MustCompile(`^MLKEM(512|768|1024)$`)
	pureMLDSARe = regexp.MustCompile(`^MLDSA(44|65|87)$`)
	rsaRe       = regexp.MustCompile(`^RSA\d*$`)
)

// FIPS 203/204/205 security categories per parameter set.
var (
	mlkemLevel  = map[string]int{"512": 1, "768": 3, "1024": 5}
	mldsaLevel  = map[string]int{"44": 2, "65": 3, "87": 5}
	slhdsaLevel = map[string]int{"128": 1, "192": 3, "256": 5}
)

// pqcParameterSet returns the FIPS 203/204/205 parameter-set identifier
// embedded in a PQC (or hybrid) algorithm name: "768" for ML-KEM-768, "65"
// for ML-DSA-65, "128s" for SLH-DSA-SHA2-128s. It returns "" otherwise.
func pqcParameterSet(name string) string {
	if m := slhdsaRe.FindStringSubmatch(name); m != nil {
		return m[2] + strings.ToLower(m[3])
	}
	if m := mlkemRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if m := mldsaRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// compactName upper-cases a name and drops separators, so "SHA-256",
// "sha_256" and "SHA256" compare equal.
func compactName(name string) string {
	r := strings.NewReplacer("-", "", "_", "", " ", "", "/", "")
	return strings.ToUpper(r.Replace(name))
}

// sp80057IFC is the NIST SP 800-57 Part 1 Rev. 5 Table 2 mapping from
// RSA/DH/DSA modulus size to classical security strength in bits. Sizes in
// between round down to the next listed size.
var sp80057IFC = []struct{ bits, strength int }{
	{15360, 256}, {7680, 192}, {3072, 128}, {2048, 112}, {1024, 80},
}

// ecCurveStrength maps curve names (compacted) to classical security bits:
// half the field size per SP 800-57 Table 2.
var ecCurveStrength = map[string]int{
	"P256": 128, "SECP256R1": 128, "PRIME256V1": 128, "SECP256K1": 128, "BRAINPOOLP256R1": 128,
	"P384": 192, "SECP384R1": 192, "BRAINPOOLP384R1": 192,
	"P521": 256, "SECP521R1": 256, "BRAINPOOLP512R1": 256,
	"X25519": 128, "CURVE25519": 128, "ED25519": 128,
	"X448": 224, "CURVE448": 224, "ED448": 224,
}

// classicalAsymmetricPrefixes identify quantum-vulnerable public-key
// algorithms (Shor): RSA, finite-field DH/DSA and elliptic-curve schemes.
var classicalAsymmetricPrefixes = []string{
	"RSA", "DSA", "DH", "DHE", "FFDHE", "ECDH", "ECDHE", "ECDSA", "EDDSA",
	"ED25519", "ED448", "X25519", "X448", "ECC", "SECP", "CURVE25519",
	"CURVE448", "ELGAMAL", "SM2",
}

// classicalAsymmetricInfixes catch composite names such as "SHA256-RSA"
// (certificate signature algorithms) or "ECDHE-ECDSA".
var classicalAsymmetricInfixes = []string{"RSA", "ECDSA", "ECDH", "EDDSA", "ED25519", "ED448"}

// otherPQCTokens are post-quantum families (pre-standard, non-NIST or not
// yet final) that appear alone or inside hybrid names such as
// X25519Kyber768Draft00 or sntrup761x25519-sha512. Without a FIPS category
// table for them the level is left unset, but they must never be reported
// as level 0 because of their classical component.
var otherPQCTokens = []string{"KYBER", "SNTRUP", "NTRUPRIME", "FALCON", "FNDSA", "HQC", "FRODO", "MCELIECE", "BIKE", "XMSS"}

func isPQCName(name string) bool {
	if mlkemRe.MatchString(name) || mldsaRe.MatchString(name) || slhdsaRe.MatchString(name) {
		return true
	}
	c := compactName(name)
	for _, tok := range append([]string{"MLKEM", "MLDSA", "SLHDSA"}, otherPQCTokens...) {
		if strings.Contains(c, tok) {
			return true
		}
	}
	return false
}

func isClassicalAsymmetric(name string) bool {
	c := compactName(name)
	for _, p := range classicalAsymmetricPrefixes {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	for _, p := range classicalAsymmetricInfixes {
		if strings.Contains(c, p) {
			return true
		}
	}
	return false
}

// securityLevels returns the CycloneDX nistQuantumSecurityLevel (0-6) and
// classicalSecurityLevel (bits) for an algorithm, or nil when unknown.
//
//   - ML-KEM-512/768/1024 = 1/3/5, ML-DSA-44/65/87 = 2/3/5,
//     SLH-DSA-128/192/256 = 1/3/5 (FIPS 203/204/205). Hybrids take the level
//     of their ML-KEM component.
//   - AES-128/192/256 = 1/3/5 with classical 128/192/256.
//   - SHA-256/384/512 (and SHA3) = 2/4/5.
//   - RSA, DH, DSA and ECC = 0 (broken by Shor) with classical bits from
//     SP 800-57.
func securityLevels(alg *findings.Algorithm) (nist, classical *int) {
	name := alg.Name
	if m := slhdsaRe.FindStringSubmatch(name); m != nil {
		return ptr(slhdsaLevel[m[2]]), nil
	}
	if m := mlkemRe.FindStringSubmatch(name); m != nil {
		return ptr(mlkemLevel[m[1]]), nil
	}
	if m := mldsaRe.FindStringSubmatch(name); m != nil {
		return ptr(mldsaLevel[m[1]]), nil
	}
	if isPQCName(name) {
		return nil, nil // PQC family without a recognisable parameter set
	}

	c := compactName(name)
	switch {
	case strings.HasPrefix(c, "AES"):
		size := alg.KeySize
		if size == 0 {
			if d := digitsRe.FindString(c[3:]); d != "" {
				size, _ = strconv.Atoi(d)
			}
		}
		switch size {
		case 128:
			return ptr(1), ptr(128)
		case 192:
			return ptr(3), ptr(192)
		case 256:
			return ptr(5), ptr(256)
		}
		return nil, nil
	case strings.HasPrefix(c, "SHA3") && !strings.HasPrefix(c, "SHA384"):
		return hashLevel(c[4:])
	case strings.HasPrefix(c, "SHA") && !strings.HasPrefix(c, "SHA1") && !strings.HasPrefix(c, "SHAKE"):
		if strings.Contains(c, "RSA") || strings.Contains(c, "ECDSA") || strings.Contains(c, "DSA") {
			break // signature algorithm such as SHA256-RSA, handled below
		}
		rest := c[3:]
		// "SHA2-256" compacts to "SHA2256"; drop the family digit.
		if strings.HasPrefix(rest, "2") && !strings.HasPrefix(rest, "256") && !strings.HasPrefix(rest, "224") {
			rest = rest[1:]
		}
		return hashLevel(rest)
	}

	if !isClassicalAsymmetric(name) {
		return nil, nil
	}
	return ptr(0), classicalAsymmetricStrength(alg)
}

func hashLevel(digits string) (*int, *int) {
	// SHA-512/224 and SHA-512/256 compact to "512224" / "512256"; their
	// strength follows the truncated output length.
	if strings.HasPrefix(digits, "512") && len(digits) > 3 {
		digits = digits[3:]
	}
	switch {
	case strings.HasPrefix(digits, "256"):
		return ptr(2), nil
	case strings.HasPrefix(digits, "384"):
		return ptr(4), nil
	case strings.HasPrefix(digits, "512"):
		return ptr(5), nil
	}
	return nil, nil
}

// classicalAsymmetricStrength returns SP 800-57 security bits for a
// classical public-key algorithm, or nil when the size is unknown.
func classicalAsymmetricStrength(alg *findings.Algorithm) *int {
	c := compactName(alg.Name)
	if alg.Curve != "" {
		if s, ok := ecCurveStrength[compactName(alg.Curve)]; ok {
			return ptr(s)
		}
	}
	for curve, s := range ecCurveStrength {
		if strings.HasPrefix(c, curve) {
			return ptr(s)
		}
	}
	isEC := strings.HasPrefix(c, "EC") || strings.HasPrefix(c, "ED") || strings.HasPrefix(c, "X")
	size := alg.KeySize
	if size == 0 && !isEC {
		if d := digitsRe.FindString(c); d != "" {
			size, _ = strconv.Atoi(d)
		}
	}
	if size <= 0 {
		return nil
	}
	if isEC {
		return ptr(size / 2)
	}
	for _, e := range sp80057IFC {
		if size >= e.bits {
			return ptr(e.strength)
		}
	}
	return nil
}

// cryptoFunctionsFor returns the CycloneDX cryptoFunctions implied by a
// CycloneDX primitive.
func cryptoFunctionsFor(primitive string) []string {
	switch primitive {
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "signature":
		return []string{"sign", "verify"}
	case "block-cipher", "stream-cipher", "ae", "pke":
		return []string{"encrypt", "decrypt"}
	case "hash", "xof":
		return []string{"digest"}
	case "mac":
		return []string{"tag"}
	case "kdf":
		return []string{"keyderive"}
	case "key-agree":
		return []string{"keygen", "keyderive"}
	case "drbg":
		return []string{"generate"}
	}
	return nil
}

// SLH-DSA OIDs 2.16.840.1.101.3.4.3.20-31 in NIST CSOR order
// (sha2-128s, sha2-128f, sha2-192s, ... shake-256f). The 20-31 range is from
// the lead engineer's plan; the per-parameter-set order follows the NIST
// Computer Security Objects Register (from training, not re-fetched: the
// CSOR page was unreachable from the build sandbox on 2026-12-02).
var slhdsaOIDOrder = []string{
	"SHA2128S", "SHA2128F", "SHA2192S", "SHA2192F", "SHA2256S", "SHA2256F",
	"SHAKE128S", "SHAKE128F", "SHAKE192S", "SHAKE192F", "SHAKE256S", "SHAKE256F",
}

// algorithmOID returns the object identifier for an algorithm when one is
// well defined, or "".
//
// Sources: rsaEncryption and id-ecPublicKey (RFC 8017, RFC 5480), Ed25519 /
// Ed448 / X25519 / X448 (RFC 8410), ML-KEM (RFC 9935, 2.16.840.1.101.3.4.4.1-3)
// and ML-DSA (RFC 9881, 2.16.840.1.101.3.4.3.17-19).
func algorithmOID(alg *findings.Algorithm) string {
	name := alg.Name
	c := compactName(name)
	if m := slhdsaRe.FindStringSubmatch(name); m != nil {
		if m[1] == "" {
			return "" // the OID depends on the hash family, which is unknown
		}
		key := strings.ToUpper(m[1] + m[2] + m[3])
		for i, k := range slhdsaOIDOrder {
			if k == key {
				return "2.16.840.1.101.3.4.3." + strconv.Itoa(20+i)
			}
		}
		return ""
	}
	// Only pure ML-KEM / ML-DSA names; hybrids have their own identifiers.
	if m := pureMLKEMRe.FindStringSubmatch(c); m != nil {
		return map[string]string{"512": "2.16.840.1.101.3.4.4.1", "768": "2.16.840.1.101.3.4.4.2", "1024": "2.16.840.1.101.3.4.4.3"}[m[1]]
	}
	if m := pureMLDSARe.FindStringSubmatch(c); m != nil {
		return map[string]string{"44": "2.16.840.1.101.3.4.3.17", "65": "2.16.840.1.101.3.4.3.18", "87": "2.16.840.1.101.3.4.3.19"}[m[1]]
	}
	switch {
	case c == "ED25519":
		return "1.3.101.112"
	case c == "ED448":
		return "1.3.101.113"
	case c == "X25519":
		return "1.3.101.110"
	case c == "X448":
		return "1.3.101.111"
	case rsaRe.MatchString(c):
		return "1.2.840.113549.1.1.1"
	case c == "ECDSA" || c == "ECDH" || c == "EC" || c == "ECC":
		return "1.2.840.10045.2.1"
	}
	return ""
}

func ptr(v int) *int { return &v }
