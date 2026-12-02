package compliance

// asdISMFramework implements Framework for the Australian Signals Directorate
// Information Security Manual (ASD ISM).
//
// Sources:
//   - ASD Information Security Manual (ISM), Guidelines for Cryptography:
//     https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism
//   - ASD, "Planning for post-quantum cryptography" (September 2025):
//     https://www.cyber.gov.au/business-government/secure-design/planning-post-quantum-cryptography
//
// Timeline: ASD has a single end date. Traditional asymmetric cryptography
// (RSA, DH, ECDH, ECDSA), AES-128/192 and SHA-224/256 cease to be approved
// after the END OF 2030 — there is no separate 2035 tier. Planning milestones:
// a refined transition plan by end-2026, transition under way by end-2028,
// transition complete by end-2030.
//
// Key properties:
//   - SLH-DSA IS approved (unlike CNSA 2.0).
//   - ML-KEM-1024 and ML-DSA-87 are the long-term parameter sets. ML-KEM-768
//     and ML-DSA-65 are approved until the end of 2030 only, so they are
//     reported as warnings with the 2030 deadline. ML-KEM-512 and ML-DSA-44
//     are not approved and are errors.
//   - AES-256 and SHA-384/512 are the long-term symmetric/hash choices.
//   - ASD neither recommends nor prohibits PQ/T hybrids.
//   - Default-deny: any KEM/signature primitive not explicitly approved above
//     (FrodoKEM, HQC, Classic McEliece, Falcon/FN-DSA, etc.) is a violation.
//
// SOURCE CAVEAT: cyber.gov.au was unreachable when this was written (2026-12).
// The 2030 end date and planning milestones come from search-result summaries
// of the ASD pages above; the ML-KEM-768 / ML-DSA-65 "approved until 2030"
// allowance (ISM-1995) comes from a secondary reproduction of the ISM table
// (Queensland Government "Planning for quantum computing impacts on
// encryption" factsheet). This settles the earlier open note about a
// transitional allowance in favour of warn-until-2030; re-check against the
// primary ISM text when it is reachable.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	asdDeadlinePlan  = "2026-12-31" // refined PQC transition plan
	asdDeadlineBegin = "2028-12-31" // transition started
	// asdDeadline is ASD's single end date: traditional asymmetric cryptography,
	// AES-128/192, SHA-224/256 and the ML-KEM-768 / ML-DSA-65 interim parameter
	// sets all cease to be approved after it.
	asdDeadline = "2030-12-31"
)

type asdISMFramework struct{}

func (asdISMFramework) ID() string   { return "asd-ism" }
func (asdISMFramework) Name() string { return "ASD ISM" }
func (asdISMFramework) Description() string {
	return "ASD Information Security Manual (ISM) and ASD 'Planning for post-quantum cryptography' (Sep 2025), Australia"
}

func (asdISMFramework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Exchange", "ML-KEM-1024 (ML-KEM-768 approved until end of 2030)", "FIPS 203"},
		{"Digital Signatures", "ML-DSA-87 (ML-DSA-65 approved until end of 2030), SLH-DSA (all)", "FIPS 204, FIPS 205"},
		{"Symmetric Encryption", "AES-256", "FIPS 197"},
		{"Hashing", "SHA-384, SHA-512", "FIPS 180-4"},
	}
}

func (asdISMFramework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{asdDeadlinePlan, "Refined post-quantum cryptography transition plan in place"},
		{asdDeadlineBegin, "Transition to post-quantum cryptography started"},
		{asdDeadline, "Cease use of traditional asymmetric cryptography (RSA, DH, ECDH, ECDSA), AES-128/192, SHA-224/256, ML-KEM-768 and ML-DSA-65; transition complete"},
	}
}

// asdGradeSeverity returns the severity for a sub-maximum ML-KEM / ML-DSA
// parameter set: the interim sets (ML-KEM-768, ML-DSA-65) are approved until
// the end of 2030 and only warrant a warning; anything lower is not approved.
func asdGradeSeverity(variant, interim int) string {
	if variant >= interim {
		return "warn"
	}
	return "error"
}

// Evaluate checks each finding in ff against ASD ISM cryptography requirements.
func (asdISMFramework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]

		if f.Algorithm == nil {
			if v := depViolation(f, "asd-quantum-vulnerable",
				"quantum-vulnerable dependency must be replaced; ASD ISM requires PQC migration for Australian government systems",
				asdDeadline,
				"Migrate to an ASD ISM approved PQC library (ML-KEM-1024 for key exchange, ML-DSA-87 for signatures)"); v != nil {
				violations = append(violations, *v)
			}
			continue
		}

		name := f.Algorithm.Name
		upper := strings.ToUpper(name)
		keySize := f.Algorithm.KeySize

		// --- Rule: quantum-vulnerable or deprecated ---
		if quantumVulnerableOrDeprecated(f) {
			v := Violation{
				Algorithm:   name,
				Rule:        "asd-quantum-vulnerable",
				Message:     name + " is " + riskDescriptor(f) + "; ASD ISM requires migration to ML-KEM-1024 or ML-DSA-87",
				Deadline:    asdDeadline,
				Remediation: "Replace with ML-KEM-1024 (key exchange) or ML-DSA-87 (signatures) per ASD ISM",
			}
			if f.QuantumRisk == findings.QRDeprecated && !isPreStandardPQCName(upper) {
				// MD5, SHA-1, DES, RC4, TLS 1.0 ...: not approved on classical
				// grounds; PQC algorithms are not the replacement.
				v.Message = name + " is deprecated and is not an ASD ISM approved algorithm"
				v.Remediation = classicalRemediation(upper) + "; ASD ISM long-term choices are AES-256 and SHA-384/SHA-512"
			}
			violations = append(violations, v)
			continue
		}

		// --- Rule: hybrid KEM with sub-1024 ML-KEM grade ---
		// ASD ISM's grade requirement applies inside hybrid combinations too. A
		// hybrid like X25519MLKEM768 uses ML-KEM-768: a warning until 2030.
		// This branch runs BEFORE isMLKEMName so hybrids are caught first.
		// Mirrors CNSA 2.0's cnsa2-hybrid-sub-1024 pattern (cnsa2.go:136).
		if isHybridKEM(f) {
			variant := mlVariantLevel(name)
			if variant > 0 && variant < 1024 {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "asd-hybrid-sub-1024",
					Severity:    asdGradeSeverity(variant, 768),
					Message:     "ASD ISM requires ML-KEM-1024 beyond 2030; " + name + " is a hybrid KEM using a sub-1024 ML-KEM variant (ML-KEM-768 is approved until the end of 2030 only)",
					Deadline:    asdDeadline,
					Remediation: "Use a hybrid with ML-KEM-1024 (e.g. SecP384r1MLKEM1024) or pure ML-KEM-1024",
				})
			}
			continue
		}

		// --- Rule: ML-KEM minimum grade: 1024 ---
		// ASD ISM mandates ML-KEM-1024; lower parameter sets are insufficient.
		// Matches both hyphenated ("ML-KEM-768") and hyphen-less ("MLKEM768") forms.
		if isMLKEMName(name) {
			variant := mlVariantLevel(name)
			if variant > 0 && variant < 1024 {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "asd-ml-kem-grade",
					Severity:    asdGradeSeverity(variant, 768),
					Message:     "ASD ISM requires ML-KEM-1024 beyond 2030; " + name + " does not meet that grade (ML-KEM-768 is approved until the end of 2030 only, ML-KEM-512 is not approved)",
					Deadline:    asdDeadline,
					Remediation: "Upgrade to ML-KEM-1024; ASD ISM does not approve ML-KEM-512, and ML-KEM-768 only until the end of 2030",
				})
			}
			continue
		}

		// --- Rule: ML-DSA minimum grade: 87 ---
		// ASD ISM mandates ML-DSA-87; lower parameter sets are insufficient.
		// Matches both hyphenated ("ML-DSA-44") and hyphen-less ("MLDSA44") forms.
		if isMLDSAName(name) {
			variant := mlVariantLevel(name)
			if variant > 0 && variant < 87 {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "asd-ml-dsa-grade",
					Severity:    asdGradeSeverity(variant, 65),
					Message:     "ASD ISM requires ML-DSA-87 beyond 2030; " + name + " does not meet that grade (ML-DSA-65 is approved until the end of 2030 only, ML-DSA-44 is not approved)",
					Deadline:    asdDeadline,
					Remediation: "Upgrade to ML-DSA-87; ASD ISM does not approve ML-DSA-44, and ML-DSA-65 only until the end of 2030",
				})
			}
			continue
		}

		// SLH-DSA is approved (all parameter sets). Match hyphen-insensitively:
		// the TLS probe emits OID-derived hyphen-less names ("slhdsa-sha2-128s"
		// via LookupPQCSigAlgName) that a bare "SLH-DSA" prefix misses —
		// flagging them contradicted this framework's own approved list
		// (wave-2 review V16/V17).
		if strings.HasPrefix(upper, "SLH-DSA") ||
			strings.HasPrefix(strings.ReplaceAll(upper, "-", ""), "SLHDSA") {
			continue
		}

		// --- Rule: KEM default-deny (non-ML-KEM quantum-safe KEMs) ---
		// ASD ISM's ApprovedAlgos() restricts Key Exchange to ML-KEM-1024 only.
		// Any other quantum-safe KEM — FrodoKEM, Classic McEliece, HQC, BIKE,
		// future NIST Round 4 alternates — is NOT on the approved list. Pure/
		// hybrid ML-KEM is already handled by the isHybridKEM/isMLKEMName
		// branches above (which `continue` unconditionally), so only
		// non-ML-KEM KEMs reach here. Mirrors CNSA 2.0's cnsa2-kem-not-approved
		// default-deny (cnsa2.go:208-224). Matched by primitive
		// (isKEMPrimitive) rather than name prefix so new algorithms are
		// rejected without code updates.
		if isKEMPrimitive(f) {
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "asd-kem-not-approved",
				Message:     name + " is not an ASD ISM approved KEM; ASD ISM approves only ML-KEM-1024 for key exchange",
				Deadline:    asdDeadline,
				Remediation: "Replace with ML-KEM-1024; ASD ISM does not approve FrodoKEM, Classic McEliece, HQC, or other non-ML-KEM quantum-safe KEMs",
			})
			continue
		}

		// --- Rule: signature default-deny (non-ML-DSA/non-SLH-DSA quantum-safe signatures) ---
		// ASD ISM's ApprovedAlgos() restricts Digital Signatures to ML-DSA-87
		// and SLH-DSA (all parameter sets). Falcon/FN-DSA — classified
		// RiskSafe by pkg/quantum as a NIST-selected, standard-pending scheme
		// — is NOT on ASD ISM's approved list; the classifier's view (safe,
		// standard-pending) is independent of this framework's approved-list
		// enforcement. ML-DSA and SLH-DSA are handled by earlier branches
		// that `continue` before reaching here. Mirrors CNSA 2.0's
		// cnsa2-signature-not-approved default-deny (cnsa2.go:226-244).
		// SP 800-208 stateful hash signatures (LMS/HSS/XMSS/XMSS^MT) are
		// exempt, mirroring the CNSA 2.0 rule this default-deny is modeled
		// on — omitting the exemption flagged approved firmware-signing
		// schemes (wave-2 review V18).
		if isSignaturePrimitive(f) && !isStatefulHashSignatureName(upper) {
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "asd-signature-not-approved",
				Message:     name + " is not an ASD ISM approved signature; ASD ISM approves only ML-DSA-87 and SLH-DSA (all parameter sets)",
				Deadline:    asdDeadline,
				Remediation: "Replace with ML-DSA-87 or SLH-DSA; ASD ISM does not approve Falcon/FN-DSA or other non-approved signature schemes",
			})
			continue
		}

		// --- Rule: non-AES symmetric ciphers NOT approved ---
		// ASD ISM requires AES-256 for symmetric encryption. Non-AES ciphers
		// (ChaCha20-Poly1305, Camellia, ARIA, SEED, Serpent, Twofish, 3DES, RC4)
		// are NOT approved regardless of key size. Catches ciphers that would
		// otherwise fall through to the end without a violation.
		if strings.HasPrefix(upper, "CHACHA") || strings.HasPrefix(upper, "CAMELLIA") ||
			strings.HasPrefix(upper, "ARIA") || strings.HasPrefix(upper, "SEED") ||
			strings.HasPrefix(upper, "SERPENT") || strings.HasPrefix(upper, "TWOFISH") ||
			strings.HasPrefix(upper, "3DES") || upper == "RC4" {
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "asd-symmetric-unapproved",
				Message:     name + " is not an ASD ISM approved symmetric cipher; only AES-256 is approved",
				Deadline:    asdDeadline,
				Remediation: "Replace with AES-256",
			})
			continue
		}

		// --- Rule: AES-256 required ---
		if strings.HasPrefix(upper, "AES") {
			effective := resolveSymmetricKeySize(upper, keySize)
			if effective > 0 && effective < 256 {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "asd-aes-key-size",
					Message:     "ASD ISM requires AES-256 for Australian government systems; " + name + " has insufficient key size",
					Deadline:    asdDeadline,
					Remediation: "Upgrade to AES-256; ASD ISM does not permit AES-128 or AES-192",
				})
			}
			continue
		}

		// --- Rule: SHA-384/512 (SHA-2 family) required ---
		if isHashFamily(upper) {
			// ASD ISM approves only the SHA-2 family; see sha2StrictVerdict.
			switch sha2StrictVerdict(upper, keySize) {
			case sha2Unapproved:
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "asd-hash-unapproved",
					Message:     name + " is not an ASD ISM approved hash; only SHA-384 and SHA-512 (SHA-2 family) are approved",
					Deadline:    asdDeadline,
					Remediation: "Replace with SHA-384 or SHA-512 (SHA-2 family); SHA-3 and BLAKE are not approved",
				})
			case sha2TooShort:
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "asd-hash-output-size",
					Message:     "ASD ISM requires SHA-384 or SHA-512; " + name + " has insufficient output size",
					Deadline:    asdDeadline,
					Remediation: "Upgrade to SHA-384 or SHA-512 per ASD ISM requirements",
				})
			}
			continue
		}
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

func init() {
	Register(asdISMFramework{})
}
