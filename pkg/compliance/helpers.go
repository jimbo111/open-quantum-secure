package compliance

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// mlVariantRe captures the parameter-set number that directly follows an
// ML-KEM / ML-DSA token, wherever that token sits in the name.
// Hyphen, underscore or space may separate the parts ("ML-KEM-768",
// "MLKEM_512", "ML-DSA 65"): the base implementation accepted all of them.
var mlVariantRe = regexp.MustCompile(`(?i)ML[-_ ]?(?:KEM|DSA)[-_ ]?(\d+)`)

// mlVariantLevel extracts the numeric parameter level from an ML-KEM or ML-DSA
// name ("ML-KEM-768", "MLKEM768", "X25519MLKEM768" → 768; "ML-DSA-87" → 87).
//
// The number is anchored to the ML-KEM/ML-DSA token rather than taken from the
// end of the string: OpenSSH hybrid KEX names carry a trailing hash
// ("mlkem768x25519-sha256", "mlkem1024nistp384-sha384"), and reading the
// trailing digits turned those into levels 256 and 384 — a false "sub-1024"
// violation for a genuine ML-KEM-1024 hybrid.
// Returns 0 when no parameter set is present (e.g. bare "ML-KEM" or "MLKEM").
func mlVariantLevel(name string) int {
	m := mlVariantRe.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// isMLKEMName returns true when name denotes an ML-KEM algorithm, whether in
// hyphenated ("ML-KEM-768") or hyphen-less ("MLKEM768") form.
func isMLKEMName(name string) bool {
	upper := strings.ToUpper(name)
	return strings.HasPrefix(upper, "ML-KEM") || strings.HasPrefix(upper, "MLKEM")
}

// isMLDSAName returns true when name denotes an ML-DSA algorithm, whether in
// hyphenated ("ML-DSA-87") or hyphen-less ("MLDSA44") form.
func isMLDSAName(name string) bool {
	upper := strings.ToUpper(name)
	return strings.HasPrefix(upper, "ML-DSA") || strings.HasPrefix(upper, "MLDSA")
}

// Algorithm family predicates — used by multiple frameworks to identify classical
// algorithms subject to quantum-vulnerability rules. Each predicate operates on
// an uppercased algorithm name.

// isRSAFamily returns true for RSA algorithms (any key size or padding scheme).
func isRSAFamily(upper string) bool { return strings.HasPrefix(upper, "RSA") }

// isECDHFamily returns true for ECDH/ECDHE key exchange algorithms.
func isECDHFamily(upper string) bool { return strings.Contains(upper, "ECDH") }

// isDHFamily returns true for DH/DHE key exchange and Diffie-Hellman variants.
// Uses prefix "DH-" and exact "DH" to avoid overmatching (e.g. "MLKEMDH").
func isDHFamily(upper string) bool {
	return strings.HasPrefix(upper, "DH-") || upper == "DH" || strings.Contains(upper, "DIFFIE")
}

// isECDSAFamily returns true for ECDSA digital signature algorithms.
func isECDSAFamily(upper string) bool { return strings.Contains(upper, "ECDSA") }

// isDSAFamily returns true for DSA and EdDSA digital signature algorithms
// (excluding ECDSA — use isECDSAFamily for that).
func isDSAFamily(upper string) bool { return strings.HasPrefix(upper, "DSA") }

// kexGroupName returns the name that identifies a finding's key-exchange
// group. NegotiatedGroupName is used only for findings that ARE the key
// exchange (KEM / key-agree primitive, or no Algorithm): the TLS probe stamps
// the session's group on every finding of the connection — cipher
// components, certificate key and signature included — so reading it for an
// AES-128-GCM finding made that finding look like a hybrid KEM, and CNSA 2.0
// / ASD ISM skipped their AES-256 and SHA-384 checks for it.
func kexGroupName(f *findings.UnifiedFinding) string {
	if f.NegotiatedGroupName != "" && (f.Algorithm == nil || isKEMPrimitive(f)) {
		return f.NegotiatedGroupName
	}
	if f.Algorithm != nil {
		return f.Algorithm.Name
	}
	return ""
}

// isHybridKEM returns true when the finding represents a hybrid PQC+classical
// key exchange (e.g. X25519MLKEM768, SecP256r1MLKEM768). For key-exchange
// findings it checks NegotiatedGroupName first (set by the TLS probe), then
// falls back to Algorithm.Name; see kexGroupName.
func isHybridKEM(f *findings.UnifiedFinding) bool {
	return hybridKEMName(kexGroupName(f))
}

// classicalGroupTokens are the classical (EC)DH group spellings that appear
// next to an ML-KEM token in hybrid key-exchange names across TLS (RFC 8446
// registry names), OpenSSH (mlkem768x25519-sha256, mlkem768nistp256-sha256,
// mlkem1024nistp384-sha384) and the OQS provider (p256_mlkem768).
var classicalGroupTokens = []string{
	"X25519", "X448",
	"SECP256R1", "SECP384R1", "SECP521R1",
	"NISTP256", "NISTP384", "NISTP521",
	"P256", "P384", "P521",
	"CURVESM2",
}

// hybridKEMName returns true when name represents a hybrid classical+PQC KEM,
// i.e. it carries both an ML-KEM token and a classical group token, in either
// order: "X25519MLKEM768", "SecP384r1MLKEM1024" (TLS) and
// "mlkem768x25519-sha256", "mlkem1024nistp384-sha384" (SSH).
// Underscores are NOT stripped (they indicate variable names per CLAUDE.md).
func hybridKEMName(name string) bool {
	// Normalise: uppercase, strip hyphens only (not underscores).
	upper := strings.ToUpper(strings.ReplaceAll(name, "-", ""))
	if !strings.Contains(upper, "MLKEM") {
		return false
	}
	for _, tok := range classicalGroupTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

// isPureMLKEM returns true when the finding's algorithm name indicates a pure
// (non-hybrid) ML-KEM usage, e.g. "MLKEM768" or "ML-KEM-1024".
func isPureMLKEM(f *findings.UnifiedFinding) bool {
	name := kexGroupName(f)
	return isMLKEMName(name) && !hybridKEMName(name)
}

// isMLKEMKEX returns true when the finding is a key-exchange (KEM) finding
// involving ML-KEM — whether pure or hybrid.
func isMLKEMKEX(f *findings.UnifiedFinding) bool {
	return isHybridKEM(f) || isPureMLKEM(f)
}

// quantumVulnerableOrDeprecated returns true when the finding carries a
// quantum-vulnerable or deprecated risk classification.
func quantumVulnerableOrDeprecated(f *findings.UnifiedFinding) bool {
	return f.QuantumRisk == findings.QRVulnerable || f.QuantumRisk == findings.QRDeprecated
}

// algNameUpper returns the uppercased algorithm name from a finding, or "".
func algNameUpper(f *findings.UnifiedFinding) string {
	if f.Algorithm != nil {
		return strings.ToUpper(f.Algorithm.Name)
	}
	return ""
}

// isKEMPrimitive returns true when the finding's primitive is a key-exchange /
// KEM primitive. Authoritative check is Algorithm.Primitive — we must NOT short-
// circuit on NegotiatedGroupName because the TLS probe's applyGroupFields stamps
// NGN on every finding of a connection (cipher, MAC, cert-key, cert-sig, kex),
// not just the kex finding. Treating NGN as a primitive signal caused ANSSI/BSI
// hybrid-required rules to overfire on AES / SHA findings, mis-labelling them
// as non-hybrid KEMs (ultrareview bug_005).
func isKEMPrimitive(f *findings.UnifiedFinding) bool {
	if f.Algorithm == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(f.Algorithm.Primitive)) {
	case "kem", "key-encapsulation",
		// "key-agree" is the CycloneDX primitive the classifier and the
		// astgrep engine emit for every key-establishment finding; leaving it
		// out let FrodoKEM / Classic McEliece slip past the CNSA 2.0 and ASD
		// KEM default-deny.
		"key-agree", "key-agreement",
		"key-exchange", "key_exchange", "keyexchange", "kex":
		return true
	}
	return false
}

// isSignaturePrimitive returns true when the finding's primitive is a digital
// signature. Mirrors isKEMPrimitive for the signature default-deny path.
func isSignaturePrimitive(f *findings.UnifiedFinding) bool {
	if f.Algorithm == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(f.Algorithm.Primitive)) {
	case "signature", "sign", "digital-signature", "digital_signature", "sig":
		return true
	}
	return false
}

// isStatefulHashSignatureName returns true when name denotes an NIST SP 800-208
// approved stateful hash-based signature scheme: LMS, HSS (multi-tree LMS),
// XMSS, or XMSS^MT (multi-tree XMSS). These are CNSA 2.0 approved for firmware
// and software signing (but not general digital signatures).
func isStatefulHashSignatureName(upper string) bool {
	return strings.HasPrefix(upper, "LMS") ||
		strings.HasPrefix(upper, "HSS") ||
		strings.HasPrefix(upper, "XMSS") ||
		strings.HasPrefix(upper, "XMSSMT") ||
		strings.HasPrefix(upper, "XMSS^MT") ||
		strings.HasPrefix(upper, "XMSS-MT")
}

// depViolation returns a Violation for a quantum-vulnerable dependency finding
// (Algorithm == nil && QuantumRisk == QRVulnerable), or nil otherwise.
// This eliminates the repeated nil-Algorithm block across framework Evaluate methods.
func depViolation(f *findings.UnifiedFinding, rule, message, deadline, remediation string) *Violation {
	if f.Algorithm != nil || f.QuantumRisk != findings.QRVulnerable {
		return nil
	}
	v := Violation{
		Algorithm:   f.RawIdentifier,
		Rule:        rule,
		Message:     message,
		Deadline:    deadline,
		Remediation: remediation,
	}
	return &v
}

// riskDescriptor phrases a finding's risk bucket accurately for violation
// messages: a deprecated-but-quantum-safe name (bare Kyber, draft hybrids)
// is NOT "quantum-vulnerable" — saying so misstates the crypto even when
// the compliance verdict (not approved) is identical (wave-2 review C15).
func riskDescriptor(f *findings.UnifiedFinding) string {
	if f.QuantumRisk == findings.QRDeprecated {
		return "deprecated"
	}
	return "quantum-vulnerable"
}

// sha2Verdict is the outcome of checking a hash/MAC name against a
// "SHA-384/SHA-512 only" rule (CNSA 2.0 and ASD ISM share it).
type sha2Verdict int

const (
	// sha2OK: SHA-2 with a 384-bit or larger output, or nothing that can be judged.
	sha2OK sha2Verdict = iota
	// sha2Unapproved: not a SHA-2 function at all (SHA-1, SHA-3, BLAKE, MD5, ...).
	sha2Unapproved
	// sha2TooShort: SHA-2, but with an output below 384 bits.
	sha2TooShort
)

// sha1NameRe matches SHA-1 spellings at the start of a name ("SHA-1", "SHA1",
// "SHA1-96") without matching SHA-128-style digits.
var sha1NameRe = regexp.MustCompile(`^SHA[-_]?1(?:$|[^0-9])`)

// hmacInnerHash returns the hash a MAC name is built on ("HMAC-SHA256",
// "HMACSHA256", "HmacSHA384" → "SHA256"/"SHA384") and whether upper is an HMAC
// name at all. The inner name is "" for a bare "HMAC".
func hmacInnerHash(upper string) (inner string, isHMAC bool) {
	if !strings.HasPrefix(upper, "HMAC") {
		return "", false
	}
	return strings.TrimLeft(upper[len("HMAC"):], "-_ /(:"), true
}

// sha2StrictVerdict classifies an uppercased hash or HMAC name for frameworks
// that approve only SHA-384 and SHA-512 (SHA-2 family).
//
// Three things the per-framework copies of this logic got wrong:
//   - a bare "HMAC" (inner hash unknown — common from API-level detections
//     such as hmac.New) was reported as "not an approved hash". Nothing can be
//     concluded from the name, so it now yields sha2OK;
//   - "SHA-1" passed the SHA-2 test through its "SHA-" prefix and, having no
//     recognised output size, produced no violation at all;
//   - for an HMAC the finding's KeySize is the MAC key length, not the digest
//     size, so it must not be read as the hash output size.
func sha2StrictVerdict(upper string, keySize int) sha2Verdict {
	hashName := upper
	if inner, isHMAC := hmacInnerHash(upper); isHMAC {
		if inner == "" {
			return sha2OK
		}
		hashName = inner
		keySize = 0
	}
	if sha1NameRe.MatchString(hashName) {
		return sha2Unapproved
	}
	// "SHA-384" starts with "SHA-3" letter-wise, hence the explicit SHA-3
	// spellings rather than a "SHA-3" prefix test.
	isSHA3 := strings.HasPrefix(hashName, "SHA3-") || strings.HasPrefix(hashName, "SHA3_") ||
		strings.HasPrefix(hashName, "SHA-3-") || hashName == "SHA3" || hashName == "SHA-3"
	isSHA2 := !isSHA3 && !strings.HasPrefix(hashName, "SHAKE") &&
		(strings.HasPrefix(hashName, "SHA-") || strings.HasPrefix(hashName, "SHA2") ||
			strings.HasPrefix(hashName, "SHA384") || strings.HasPrefix(hashName, "SHA512"))
	if !isSHA2 {
		return sha2Unapproved
	}
	if size := resolveHashOutputSize(hashName, keySize); size > 0 && size < 384 {
		return sha2TooShort
	}
	return sha2OK
}

// classicallyBrokenRe matches algorithm families that are insecure today on
// classical grounds, independent of any post-quantum schedule. "DES" also
// covers 3DES/TDES/DESede; it cannot match AES.
var classicallyBrokenRe = regexp.MustCompile(`MD[245]\b|MD[245][^0-9]|RIPEMD|\bSHA[-_]?1(?:$|[^0-9])|HMACSHA1(?:$|[^0-9])|DES|RC[24]|BLOWFISH|\bIDEA\b`)

// classicallyBroken reports whether f is broken or disallowed today on
// classical grounds: the classifier marked it deprecated (other than
// pre-standard PQC, which is a migration, not a break), or its name is a
// broken family even when the finding arrived unclassified.
func classicallyBroken(f *findings.UnifiedFinding) bool {
	if f.Algorithm == nil {
		return false
	}
	upper := strings.ToUpper(f.Algorithm.Name)
	if f.QuantumRisk == findings.QRDeprecated && !isPreStandardPQCName(upper) {
		return true
	}
	return classicallyBrokenRe.MatchString(upper)
}
