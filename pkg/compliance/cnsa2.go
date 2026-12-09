// Package compliance implements compliance framework evaluation for scan findings.
// Supported frameworks are registered via framework.go's registry; each framework
// file calls Register() from its init().
package compliance

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Standard is a compliance standard identifier (used by the CLI --compliance flag
// and main.go for backward-compatible handling).
type Standard string

const (
	// StandardCNSA20 is the NSA CNSA 2.0 suite.
	StandardCNSA20 Standard = "cnsa-2.0"
)

// CNSA 2.0 timeline.
//
// Sources:
//   - NSA, "Announcing the Commercial National Security Algorithm Suite 2.0"
//     (CSA, Sep 2022):
//     https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
//   - NSA, CNSA 2.0 FAQ (Sep 2022; v2.1 Dec 2024):
//     https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
//   - CNSSP 15 (2025 update adopting CNSA 2.0) and NSM-10 (May 2022). The
//     CNSSP 15 acquisition and phase-out dates below were read from secondary
//     summaries (postquantum.com/cnsa-2-0/2027-procurement-gate/), not from
//     the policy text.
//
// The NSA timeline is phased by equipment category ("support and prefer
// CNSA 2.0 by" / "exclusively use CNSA 2.0 by"), not a single cliff:
//
//	┌──────────────────────────────────────────┬──────────────────┬───────────┐
//	│ Category                                 │ Support & prefer │ Exclusive │
//	├──────────────────────────────────────────┼──────────────────┼───────────┤
//	│ Software / firmware signing              │ 2025             │ 2030      │
//	│ Web browsers / servers, cloud services   │ 2025             │ 2033      │
//	│ Traditional networking equipment         │ 2026             │ 2030      │
//	│ Operating systems                        │ 2027             │ 2033      │
//	│ Niche equipment (constrained, large PKI) │ 2030             │ 2033      │
//	│ Custom applications, legacy equipment    │ update or replace by 2033    │
//	└──────────────────────────────────────────┴──────────────────┴───────────┘
//
// On top of the per-category table: CNSSP 15 requires new NSS acquisitions to
// be CNSA 2.0 compliant from 2027-01-01 and equipment that cannot support
// CNSA 2.0 to be phased out by 2030-12-31, and NSM-10 sets 2035 as the date
// by which all NSS are quantum-resistant.
//
// These constants are the SINGLE SOURCE OF TRUTH for every date in this
// file: Deadlines() (below) renders them as the informational phase table,
// while Evaluate() only ever emits deadlineKeyExchange or deadlineFull on a
// real Violation (via deadlineForHNDL or a per-rule literal). The "support
// and prefer" dates and the CNSSP 15 / NSM-10 dates are documentation only —
// no Violation ever carries one, because the scanner has no per-finding
// signal for "which equipment category is this" (only "is this KEX-relevant"
// via HNDL risk / primitive, which maps to the 2030-or-2033 split).
//
// deadlineKeyExchange also stands in for "software/firmware signing
// exclusive" (2030-12-31): NSA's phased timeline gives traditional
// networking equipment and software/firmware signing the SAME exclusive-use
// date, and nothing in a finding distinguishes "this is a firmware-signing
// artifact" from "this is a KEX-relevant artifact".
const (
	deadlineBeginTransition = "2025-01-01" // support & prefer: software/firmware signing, web browsers + servers, cloud services
	deadlineNetworkingBegin = "2026-01-01" // support & prefer: traditional networking equipment
	deadlineOSBegin         = "2027-01-01" // support & prefer: operating systems (only)
	deadlineAcquisitionGate = "2027-01-01" // CNSSP 15: new NSS acquisitions must be CNSA 2.0 compliant
	deadlineNicheBegin      = "2030-01-01" // support & prefer: niche equipment
	deadlineKeyExchange     = "2030-12-31" // exclusive: traditional networking equipment AND software/firmware signing; CNSSP 15 phase-out of non-capable equipment
	deadlineFull            = "2033-12-31" // exclusive: web/cloud, operating systems, niche equipment; custom/legacy updated or replaced
	deadlineNSSEndState     = "2035-12-31" // NSM-10: all NSS quantum-resistant
)

// cnsa20Framework implements Framework for NSA CNSA 2.0.
type cnsa20Framework struct{}

func (cnsa20Framework) ID() string   { return "cnsa-2.0" }
func (cnsa20Framework) Name() string { return "CNSA 2.0" }
func (cnsa20Framework) Description() string {
	return "NSA CNSA 2.0 (Sep 2022 advisory; FAQ v2.1 Dec 2024; CNSSP 15, 2025)"
}

func (cnsa20Framework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Exchange", "ML-KEM-1024", "FIPS 203"},
		{"Digital Signatures", "ML-DSA-87", "FIPS 204"},
		{"Firmware/Software Signing", "LMS/HSS, XMSS/XMSS^MT", "SP 800-208"},
		{"Symmetric Encryption", "AES-256", "FIPS 197"},
		{"Hashing", "SHA-384, SHA-512", "FIPS 180-4"},
	}
}

// Deadlines returns NSA's full phased timeline for display/reporting only.
// This table is informational — it documents every phase date for user
// visibility, but only two of them (deadlineKeyExchange, deadlineFull) are
// ever attached to an actual Violation by Evaluate(); see the const block
// above for why. Do not infer per-category enforcement from this table.
func (cnsa20Framework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{deadlineBeginTransition, "Support and prefer CNSA 2.0: software/firmware signing, web browsers + servers, cloud services"},
		{deadlineNetworkingBegin, "Support and prefer CNSA 2.0: traditional networking equipment (VPNs, routers)"},
		{deadlineOSBegin, "Support and prefer CNSA 2.0: operating systems"},
		{deadlineAcquisitionGate, "CNSSP 15: all new NSS acquisitions must be CNSA 2.0 compliant"},
		{deadlineNicheBegin, "Support and prefer CNSA 2.0: niche equipment (constrained devices, large PKI systems)"},
		{deadlineKeyExchange, "Exclusively use CNSA 2.0: software/firmware signing, traditional networking equipment; CNSSP 15: phase out equipment that cannot support CNSA 2.0"},
		{deadlineFull, "Exclusively use CNSA 2.0: web/cloud, operating systems, niche equipment; custom applications and legacy equipment updated or replaced"},
		{deadlineNSSEndState, "NSM-10: all National Security Systems quantum-resistant"},
	}
}

// Evaluate checks each finding in ff against CNSA 2.0 rules and returns all
// violations found. The returned slice is nil when there are no violations.
//
// CNSA 2.0 rules applied:
//   - SLH-DSA: excluded despite NIST FIPS 205 approval
//   - HashML-DSA: not approved
//   - ML-KEM: only ML-KEM-1024 is approved (ML-KEM-512 and ML-KEM-768 are insufficient)
//   - ML-DSA: only ML-DSA-87 is approved (ML-DSA-44 and ML-DSA-65 are insufficient)
//   - Symmetric: AES-256 required (AES-128/192 insufficient)
//   - Hash: SHA-384 or SHA-512 required (SHA-256 insufficient)
//   - Quantum-vulnerable algorithms: violation with appropriate deadline
func (cnsa20Framework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]
		vs := cnsa2EvaluateOne(f)
		for j := range vs {
			vs[j].Severity = cnsa2Severity(f, vs[j].Deadline)
		}
		violations = append(violations, vs...)
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

// cnsa2EvaluateOne returns the CNSA 2.0 violations for one finding.
func cnsa2EvaluateOne(f *findings.UnifiedFinding) []Violation {
	var violations []Violation
	if f.Algorithm == nil {
		// Dependency finding with no algorithm — only flag if quantum-vulnerable.
		if f.QuantumRisk == findings.QRVulnerable {
			violations = append(violations, newCNSA2Violation(
				f.RawIdentifier,
				"cnsa2-quantum-vulnerable",
				"quantum-vulnerable dependency must be replaced with CNSA 2.0 approved algorithms",
				deadlineForHNDL(f.HNDLRisk),
			))
		}
		return violations
	}

	name := f.Algorithm.Name
	upper := strings.ToUpper(name)
	keySize := f.Algorithm.KeySize

	// --- Rule: quantum-vulnerable algorithms ---
	if f.QuantumRisk == findings.QRVulnerable || f.QuantumRisk == findings.QRDeprecated {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-quantum-vulnerable",
			name+" is "+riskDescriptor(f)+" and not approved for CNSA 2.0; migrate to an approved PQC algorithm",
			deadlineForHNDL(f.HNDLRisk),
		))
		return violations
	}

	// --- Rule: SLH-DSA excluded ---
	// SLH-DSA (FIPS 205) is not approved by NSA CNSA 2.0 despite NIST standardisation.
	if strings.HasPrefix(upper, "SLH-DSA") {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-slh-dsa-excluded",
			"SLH-DSA is excluded from CNSA 2.0 despite NIST FIPS 205 approval; use ML-DSA-87 instead",
			deadlineFull,
		))
		return violations
	}

	// --- Rule: HashML-DSA excluded ---
	if strings.HasPrefix(upper, "HASHML-DSA") || upper == "HASH-ML-DSA" {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-hashml-dsa-excluded",
			"HashML-DSA is not approved for CNSA 2.0; use ML-DSA-87 instead",
			deadlineFull,
		))
		return violations
	}

	// --- Rule: HQC not yet CNSA 2.0 approved ---
	// HQC was selected by NIST as the 5th PQC standard (March 2025) but is not
	// yet included in NSA CNSA 2.0. Use ML-KEM-1024 for CNSA 2.0 compliance.
	if strings.HasPrefix(upper, "HQC") {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-hqc-not-approved",
			"HQC is not yet approved for CNSA 2.0; use ML-KEM-1024 instead",
			deadlineKeyExchange,
		))
		return violations
	}

	// --- Rule: hybrid KEM below ML-KEM-1024 grade ---
	// CNSA 2.0 requires ML-KEM-1024 for key exchange. Hybrid KEMs that use a
	// sub-1024 ML-KEM variant (e.g. X25519MLKEM768) do not meet the grade requirement.
	if isHybridKEM(f) {
		variant := mlVariantLevel(name)
		if variant > 0 && variant < 1024 {
			violations = append(violations, newCNSA2Violation(
				name,
				"cnsa2-hybrid-sub-1024",
				"CNSA 2.0 requires ML-KEM-1024; "+name+" is a hybrid KEM using a sub-1024 ML-KEM variant — upgrade to use ML-KEM-1024",
				deadlineKeyExchange,
			))
		}
		return violations
	}

	// --- Rule: ML-KEM key size minimum ---
	// CNSA 2.0 requires ML-KEM-1024. ML-KEM-512 and ML-KEM-768 are insufficient.
	// Matches both hyphenated ("ML-KEM-768") and hyphen-less ("MLKEM768") forms.
	if isMLKEMName(name) {
		variant := mlVariantLevel(name)
		if variant > 0 && variant < 1024 {
			violations = append(violations, newCNSA2Violation(
				name,
				"cnsa2-ml-kem-key-size",
				"CNSA 2.0 requires ML-KEM-1024; "+name+" is insufficient — upgrade to ML-KEM-1024",
				deadlineKeyExchange,
			))
		}
		return violations
	}

	// --- Rule: ML-DSA parameter set minimum ---
	// CNSA 2.0 requires ML-DSA-87. ML-DSA-44 and ML-DSA-65 are insufficient.
	// Matches both hyphenated ("ML-DSA-44") and hyphen-less ("MLDSA44") forms.
	if isMLDSAName(name) {
		variant := mlVariantLevel(name)
		if variant > 0 && variant < 87 {
			violations = append(violations, newCNSA2Violation(
				name,
				"cnsa2-ml-dsa-param-set",
				"CNSA 2.0 requires ML-DSA-87; "+name+" is insufficient — upgrade to ML-DSA-87",
				deadlineFull,
			))
		}
		return violations
	}

	// --- Rule: KEM default-deny (non-ML-KEM quantum-safe KEMs) ---
	// CNSA 2.0 approves only ML-KEM-1024 (pure) and ML-KEM-1024 hybrids.
	// Any other quantum-safe KEM — FrodoKEM, Classic McEliece, HQC variants,
	// BIKE, future NIST Round 4 alternates — is NOT on the CNSA 2.0 approved
	// list. The earlier explicit HQC rule fires for HQC; this default-deny
	// catches every remaining quantum-safe KEM not previously matched.
	// Matched by primitive (isKEMPrimitive) rather than name prefix so new
	// algorithms are rejected without code updates.
	if isKEMPrimitive(f) && f.QuantumRisk != findings.QRVulnerable && f.QuantumRisk != findings.QRDeprecated {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-kem-not-approved",
			name+" is not a CNSA 2.0 approved KEM; CNSA 2.0 approves only ML-KEM-1024 (pure or in hybrid combinations using ML-KEM-1024)",
			deadlineKeyExchange,
		))
		return violations
	}

	// --- Rule: signature default-deny (non-ML-DSA quantum-safe signatures) ---
	// CNSA 2.0 approves only ML-DSA-87 for general digital signatures and
	// LMS/HSS/XMSS/XMSS^MT (per NIST SP 800-208) for firmware/software
	// signing. Any other signature scheme — Falcon/FN-DSA, SPHINCS+ (non-
	// SLH-DSA), future NIST Round 4 alternates — is NOT approved. ML-DSA
	// and SLH-DSA are handled by earlier explicit rules that `continue`
	// before reaching here; this default-deny catches the rest.
	// LMS/HSS/XMSS/XMSS^MT are approved firmware-signing schemes and are
	// exempted from this rule.
	if isSignaturePrimitive(f) && !isStatefulHashSignatureName(upper) &&
		f.QuantumRisk != findings.QRVulnerable && f.QuantumRisk != findings.QRDeprecated {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-signature-not-approved",
			name+" is not a CNSA 2.0 approved signature; CNSA 2.0 approves only ML-DSA-87 for general signatures and LMS/HSS/XMSS/XMSS^MT for firmware/software signing",
			deadlineFull,
		))
		return violations
	}

	// Note: LMS/HSS and XMSS/XMSS^MT are ALL approved per NIST SP 800-208.
	// HSS is the multi-tree generalization of LMS; XMSS^MT is the multi-tree
	// generalization of XMSS. Both are approved for firmware/software signing.

	// --- Rule: AES-256 required (ARIA and other non-AES ciphers are NOT approved) ---
	if strings.HasPrefix(upper, "ARIA") || strings.HasPrefix(upper, "CAMELLIA") ||
		strings.HasPrefix(upper, "CHACHA") || strings.HasPrefix(upper, "SEED") ||
		strings.HasPrefix(upper, "TWOFISH") || strings.HasPrefix(upper, "SERPENT") {
		violations = append(violations, newCNSA2Violation(
			name,
			"cnsa2-symmetric-unapproved",
			name+" is not a CNSA 2.0 approved symmetric cipher; only AES-256 is approved",
			deadlineFull,
		))
		return violations
	}
	if strings.HasPrefix(upper, "AES") {
		effective := resolveSymmetricKeySize(upper, keySize)
		if effective > 0 && effective < 256 {
			violations = append(violations, newCNSA2Violation(
				name,
				"cnsa2-symmetric-key-size",
				"CNSA 2.0 requires AES-256 (or equivalent 256-bit symmetric); "+name+" has insufficient key size — upgrade to AES-256",
				deadlineFull,
			))
		}
		return violations
	}

	// --- Rule: SHA-384 or SHA-512 required (SHA-2 family ONLY) ---
	// CNSA 2.0 approves only SHA-384 and SHA-512 from the SHA-2 family.
	// SHA-3, BLAKE, and other hash families are NOT approved.
	if isHashFamily(upper) {
		switch sha2StrictVerdict(upper, keySize) {
		case sha2Unapproved:
			violations = append(violations, newCNSA2Violation(
				name,
				"cnsa2-hash-unapproved",
				name+" is not a CNSA 2.0 approved hash; only SHA-384 and SHA-512 (SHA-2 family) are approved",
				deadlineFull,
			))
		case sha2TooShort:
			violations = append(violations, newCNSA2Violation(
				name,
				"cnsa2-hash-output-size",
				"CNSA 2.0 requires SHA-384 or SHA-512; "+name+" has insufficient output size — upgrade to SHA-384 or SHA-512",
				deadlineFull,
			))
		}
		return violations
	}
	return violations
}

// cnsa2Severity: every CNSA 2.0 date is in the future (2030-12-31 for key
// exchange, 2033-12-31 for the rest), so a migration violation is a warning
// until its date has passed and blocks from the day after. Algorithms that
// are broken on classical grounds today (MD5, SHA-1, DES, RC4, ...) block
// now whatever their CNSA date; pre-standard PQC (Kyber, Dilithium) is a
// migration, not a break.
func cnsa2Severity(f *findings.UnifiedFinding, deadline string) string {
	if classicallyBroken(f) {
		return ""
	}
	if deadlinePassed(deadline) {
		return ""
	}
	return SeverityWarn
}

func init() {
	Register(cnsa20Framework{})
}

// Evaluate is a package-level shim for backward compatibility with callers
// that do not need to select the framework (e.g. existing main.go paths).
func Evaluate(ff []findings.UnifiedFinding) []Violation {
	return cnsa20Framework{}.Evaluate(ff)
}

// newCNSA2Violation constructs a Violation with Remediation populated via
// remediationForRule so that the generic report generator can render it.
func newCNSA2Violation(algorithm, rule, message, deadline string) Violation {
	return Violation{
		Algorithm:   algorithm,
		Rule:        rule,
		Message:     message,
		Deadline:    deadline,
		Remediation: remediationForRule(rule, algorithm),
	}
}

// deadlineForHNDL returns the appropriate CNSA 2.0 deadline based on HNDL risk.
// Key exchange (harvest-now-decrypt-later exposed) gets the earlier 2030
// exclusive-use date; everything else gets the 2033 exclusive-use date. 2035
// is the NSM-10 end state for NSS as a whole, not a per-algorithm deadline.
func deadlineForHNDL(hndlRisk string) string {
	if hndlRisk == "immediate" {
		return deadlineKeyExchange
	}
	return deadlineFull
}

// aesKeySizeRe captures the AES key size that appears DIRECTLY after the
// AES prefix (e.g. "AES-128-..." or "AES128-..."), avoiding false matches
// against unrelated numeric segments like the "256" in "AES-128-SHA256".
var aesKeySizeRe = regexp.MustCompile(`\bAES[-_]?(128|192|256)\b`)

// shaOutputSizeRe captures the SHA-2 output size. It handles three forms:
//
//	SHA-256  / SHA256   → 256
//	SHA-512/256         → 256 (truncated variant, NIST FIPS 180-4)
//	SHA-384             → 384
//
// The truncated "/256" form is matched FIRST so the ambient "512" doesn't
// shadow the real 256-bit output. HMAC-SHAxxx forms pass through because
// the captured digit group is anchored after SHA.
var shaTruncatedRe = regexp.MustCompile(`\bSHA[-_]?(?:224|256|384|512)/(224|256)\b`)
var shaOutputSizeRe = regexp.MustCompile(`\bSHA[-_]?3?[-_]?(224|256|384|512)\b`)

// sha1AnywhereRe finds a SHA-1 token anywhere in a name ("SHA-1", "SHA1",
// "HMAC-SHA1", "HMAC-SHA1-96").
var sha1AnywhereRe = regexp.MustCompile(`\bSHA[-_]?1(?:$|[^0-9])`)

// resolveSymmetricKeySize returns the effective key size for a symmetric algorithm.
// It tries the provided keySize first, then infers from the name using an
// anchored AES pattern (prevents false positives like "AES-128-SHA256"
// returning 256 because the SHA MAC name coincidentally contains "256").
func resolveSymmetricKeySize(upperName string, keySize int) int {
	if keySize > 0 {
		return keySize
	}
	if m := aesKeySizeRe.FindStringSubmatch(upperName); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// resolveHashOutputSize returns the hash output size in bits.
// Handles the truncated SHA-512/256 form (256-bit output, NIST FIPS 180-4)
// explicitly so the leading "512" doesn't mask the real output size.
func resolveHashOutputSize(upperName string, keySize int) int {
	if keySize > 0 {
		return keySize
	}
	// Check truncated form BEFORE the general SHA pattern so the leading
	// base size doesn't win.
	if m := shaTruncatedRe.FindStringSubmatch(upperName); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	if m := shaOutputSizeRe.FindStringSubmatch(upperName); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	// SHA-1 (also inside HMAC-SHA1): 160-bit output. Checked after the SHA-2
	// patterns so "SHA-1" is never mistaken for a size-less SHA-2 name.
	if sha1AnywhereRe.MatchString(upperName) {
		return 160
	}
	// Generic fallback for non-SHA hash names.
	switch {
	case strings.Contains(upperName, "512"):
		return 512
	case strings.Contains(upperName, "384"):
		return 384
	case strings.Contains(upperName, "256"):
		return 256
	case strings.Contains(upperName, "224"):
		return 224
	case strings.Contains(upperName, "160"):
		return 160
	case strings.Contains(upperName, "128"):
		return 128
	}
	return 0
}

// isHashFamily returns true when the algorithm name looks like a hash or MAC
// family subject to the CNSA 2.0 output-size rule.
//
// MD5/MD4/MD2 and RIPEMD-* are included so that a finding emitted by an
// engine that DIDN'T classify QuantumRisk (or classified to QRUnknown)
// still trips the hash-unapproved rule. The early `QRDeprecated` rule in
// Evaluate covers the common path where ClassifyAlgorithm runs first,
// but defence-in-depth at this layer catches unclassified findings too.
func isHashFamily(upper string) bool {
	hashPrefixes := []string{
		"SHA", "SHA-", "SHA2", "SHA3",
		"BLAKE",
		"HMAC-SHA", "HMAC",
		"MD5", "MD4", "MD2",
		"RIPEMD", "RIPEMD-",
		"WHIRLPOOL",
		"HAS-160", "HAS160",
	}
	for _, p := range hashPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

// remediationForRule returns actionable remediation text for a known CNSA 2.0 rule ID.
func remediationForRule(rule, algorithm string) string {
	switch rule {
	case "cnsa2-quantum-vulnerable":
		upper := strings.ToUpper(algorithm)
		switch {
		case isRSAFamily(upper), isDHFamily(upper):
			return "Migrate to ML-KEM-1024 for key exchange or ML-DSA-87 for digital signatures"
		case isECDHFamily(upper), isECDSAFamily(upper):
			return "Migrate to ML-KEM-1024 for key exchange or ML-DSA-87 for digital signatures"
		case isDSAFamily(upper):
			return "Migrate to ML-DSA-87 for digital signatures"
		default:
			return "Replace with an approved CNSA 2.0 algorithm (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/SHA-512)"
		}
	case "cnsa2-hybrid-sub-1024":
		return "Upgrade the ML-KEM component to ML-KEM-1024; CNSA 2.0 requires the 1024 parameter set regardless of hybrid configuration"
	case "cnsa2-ml-kem-key-size":
		return "Upgrade to ML-KEM-1024; ML-KEM-512 and ML-KEM-768 do not meet CNSA 2.0 minimum"
	case "cnsa2-ml-dsa-param-set":
		return "Upgrade to ML-DSA-87; ML-DSA-44 and ML-DSA-65 do not meet CNSA 2.0 minimum"
	case "cnsa2-slh-dsa-excluded":
		return "Replace with ML-DSA-87; SLH-DSA (FIPS 205) is excluded from CNSA 2.0 despite NIST approval"
	case "cnsa2-hashml-dsa-excluded":
		return "Replace with ML-DSA-87; HashML-DSA is not approved for CNSA 2.0"
	case "cnsa2-symmetric-key-size":
		return "Upgrade to AES-256; smaller AES key sizes do not meet CNSA 2.0 requirements"
	case "cnsa2-symmetric-unapproved":
		return "Replace with AES-256; only AES is approved for symmetric encryption under CNSA 2.0"
	case "cnsa2-hash-output-size":
		return "Upgrade to SHA-384 or SHA-512; shorter hash outputs do not meet CNSA 2.0 requirements"
	case "cnsa2-hash-unapproved":
		return "Replace with SHA-384 or SHA-512 (SHA-2 family only); SHA-3 and other hash families are not approved"
	default:
		return "Review and remediate per the applicable compliance framework guidance"
	}
}
