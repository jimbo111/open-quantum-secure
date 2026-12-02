package compliance

// anssiFramework implements Framework for ANSSI (France) PQC guidance.
//
// Sources:
//   - ANSSI, "ANSSI views on the Post-Quantum Cryptography transition" (2022)
//     and its follow-up position paper (December 2023).
//   - ANSSI post-quantum cryptography pages and FAQ:
//     https://cyber.gouv.fr/en/technological-and-cybersecurity-challenges/post-quantum-cryptography/
//     https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/
//
// What is encoded (cyber.gouv.fr was unreachable when this was written,
// 2026-12; the points below come from search-result summaries of the pages
// above and should be re-checked against them):
//   - Hybridisation (PQC + classical) is essential for key establishment and
//     for signatures during the transition. Hash-based signatures (SLH-DSA,
//     XMSS, LMS) are the exception: hybridisation is not systematically
//     recommended for them.
//   - ML-KEM-1024 is preferred and ML-KEM-768 accepted; ML-KEM-512 gets a
//     warning. The same reasoning is applied to ML-DSA: ML-DSA-65/87
//     accepted, ML-DSA-44 gets a warning.
//   - Milestones: PQC obligations for entry into product qualification start
//     in 2027; buying products without PQC after 2030 is not considered
//     reasonable.
//
// The hybrid and parameter-level rules are advisories (Severity "warn"):
// they are mandatory only inside ANSSI's regulated scope (qualification),
// which a scan cannot determine.
//
// Other properties:
//   - SLH-DSA IS approved (unlike CNSA 2.0).
//   - AES-128 is permitted for most uses; AES-256 recommended for long-term.
//   - SHA-256 is permitted; SHA-384/512 recommended.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	anssiDeadlineQualification = "2027-01-01" // PQC required for entry into product qualification
	anssiDeadlineProcurement   = "2030-12-31" // no more procurement of products without PQC
)

type anssiFramework struct{}

func (anssiFramework) ID() string   { return "anssi-guide-pqc" }
func (anssiFramework) Name() string { return "ANSSI Guide PQC" }
func (anssiFramework) Description() string {
	return "ANSSI views on the Post-Quantum Cryptography transition (2022, follow-up Dec 2023) and ANSSI PQC FAQ, France"
}

func (anssiFramework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Exchange (hybrid, required during transition)", "X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024", "FIPS 203 + ANSSI guidance"},
		{"Key Exchange (PQC component)", "ML-KEM-1024 (preferred), ML-KEM-768 (accepted), FrodoKEM", "FIPS 203"},
		{"Digital Signatures (hybrid with a classical signature)", "ML-DSA-65/87, FN-DSA (once standardised)", "FIPS 204"},
		{"Digital Signatures (hash-based, no hybrid needed)", "SLH-DSA (all), XMSS, LMS", "FIPS 205, SP 800-208"},
		{"Symmetric Encryption", "AES-128/192/256 (AES-256 recommended)", "FIPS 197"},
		{"Hashing", "SHA-256/384/512", "FIPS 180-4"},
	}
}

func (anssiFramework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{anssiDeadlineQualification, "PQC required for entry into ANSSI product qualification"},
		{anssiDeadlineProcurement, "Stop procuring products without PQC (not considered reasonable after 2030)"},
	}
}

// Evaluate checks each finding in ff against ANSSI PQC guidance rules.
func (anssiFramework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]

		if f.Algorithm == nil {
			if v := depViolation(f, "anssi-quantum-vulnerable",
				"quantum-vulnerable dependency must be replaced; ANSSI requires PQC or hybrid migration",
				anssiDeadlineProcurement,
				"Migrate to a hybrid PQC+classical library per ANSSI guidance"); v != nil {
				violations = append(violations, *v)
			}
			continue
		}

		name := f.Algorithm.Name
		upper := strings.ToUpper(name)

		switch {
		case f.QuantumRisk == findings.QRDeprecated && isPreStandardPQCName(upper):
			fips := fipsNameForPreStandard(upper)
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "anssi-pre-standard-pqc",
				Severity:    SeverityWarn,
				Message:     name + " is a pre-standard PQC algorithm; ANSSI guidance refers to the standardised " + fips,
				Deadline:    anssiDeadlineProcurement,
				Remediation: "Switch to " + fips + " using a standards-conformant implementation, in hybrid with a classical mechanism",
			})
			continue

		case f.QuantumRisk == findings.QRDeprecated:
			// Hashes, ciphers and protocols deprecated on classical grounds:
			// neither "quantum-vulnerable" nor fixed by a hybrid KEM.
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "anssi-deprecated",
				Message:     name + " is deprecated on classical security grounds and is not an ANSSI-recommended mechanism; replace it now, independent of the PQC transition",
				Deadline:    todayISO(),
				Remediation: classicalRemediation(upper),
			})
			continue

		case f.QuantumRisk == findings.QRVulnerable:
			msg := name + " is quantum-vulnerable; ANSSI requires migration to hybrid post-quantum mechanisms"
			rem := "Use a hybrid KEM (e.g. X25519MLKEM768) for key establishment, and ML-DSA-65/87 or SLH-DSA for signatures, per ANSSI guidance"
			switch findingUse(f) {
			case useKeyEstablishment:
				msg = name + " is quantum-vulnerable; ANSSI requires hybrid PQC+classical key establishment"
				rem = "Replace with a hybrid KEM combining ML-KEM-768/1024 with a classical mechanism (e.g. X25519MLKEM768, SecP384r1MLKEM1024) per ANSSI guidance"
			case useSignature:
				msg = name + " is a quantum-vulnerable signature; ANSSI recommends PQC signatures, hybridised with a classical signature during the transition"
				rem = "Migrate to ML-DSA-65/87 or SLH-DSA; use ML-DSA in hybrid with a classical signature during the transition (hash-based SLH-DSA, XMSS and LMS need no hybrid) per ANSSI guidance"
			}
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "anssi-quantum-vulnerable",
				Message:     msg,
				Deadline:    anssiDeadlineProcurement,
				Remediation: rem,
			})
			continue
		}

		// --- Advisories on PQC key establishment ---
		if isMLKEMKEX(f) {
			if level := mlVariantLevel(name); level > 0 && level < 768 {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "anssi-ml-kem-level",
					Severity:    SeverityWarn,
					Message:     name + " uses the ML-KEM-512 parameter set; ANSSI prefers ML-KEM-1024 and accepts ML-KEM-768",
					Deadline:    anssiDeadlineProcurement,
					Remediation: "Use ML-KEM-768 or, preferably, ML-KEM-1024",
				})
			}
		}
		// ANSSI strongly emphasises hybrid PQC+classical as recommended
		// practice; outside the regulated scope it is not a hard requirement.
		// Severity is "warn", not "error".
		if isPureMLKEM(f) && isKEMPrimitive(f) {
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "anssi-hybrid-kem-required",
				Severity:    SeverityWarn,
				Message:     name + " is a standalone PQC KEM; ANSSI strongly recommends hybrid PQC+classical combination for key exchange during the transition period",
				Deadline:    anssiDeadlineProcurement,
				Remediation: "Use a hybrid KEM such as X25519MLKEM768 or SecP256r1MLKEM768 per ANSSI transition guidance (strongly recommended; mandatory in the regulated scope)",
			})
		}

		// --- Advisories on PQC signatures ---
		if f.QuantumRisk == findings.QRSafe && (isSignaturePrimitive(f) || isMLDSAName(name)) {
			if isMLDSAName(name) || hybridSignatureName(name) {
				if level := mlVariantLevel(name); level > 0 && level < 65 {
					violations = append(violations, Violation{
						Algorithm:   name,
						Rule:        "anssi-ml-dsa-level",
						Severity:    SeverityWarn,
						Message:     name + " uses the ML-DSA-44 parameter set; ANSSI guidance favours the higher parameter sets ML-DSA-65 and ML-DSA-87",
						Deadline:    anssiDeadlineProcurement,
						Remediation: "Use ML-DSA-65 or ML-DSA-87",
					})
				}
			}
			// Hash-based signatures (SLH-DSA, XMSS, LMS) are exempt from the
			// hybrid recommendation.
			if !isHashBasedSignatureName(upper) && !hybridSignatureName(name) {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "anssi-hybrid-signature-recommended",
					Severity:    SeverityWarn,
					Message:     name + " is a standalone PQC signature; ANSSI recommends hybridising non-hash-based PQC signatures with a classical signature during the transition",
					Deadline:    anssiDeadlineProcurement,
					Remediation: "Use a composite/hybrid signature (e.g. ML-DSA-65 with ECDSA P-256), or a hash-based scheme (SLH-DSA, XMSS, LMS) where no hybrid is needed",
				})
			}
		}
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

func init() {
	Register(anssiFramework{})
}
