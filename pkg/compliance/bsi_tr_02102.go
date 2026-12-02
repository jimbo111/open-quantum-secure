package compliance

// bsiTR02102Framework implements Framework for BSI TR-02102-1 (Germany).
//
// Source: BSI TR-02102-1 "Cryptographic Mechanisms: Recommendations and Key
// Lengths", Version 2025-01.
// https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf
//
// TODO(bsi-2026-01): secondary sources (Fraunhofer AISEC "Developments in
// PQC"; postquantum.com "BSI TR-02102 cryptographic guideline update") report
// a Version 2026-01 that (a) stops recommending stand-alone classical key
// agreement after the end of 2031 and (b) advises against Classic McEliece
// for new developments after 2026 cryptanalysis. bsi.bund.de was unreachable
// when this was written (2026-12), so neither is encoded: the citation stays
// at 2025-01, no end-2031 date is used, and Classic McEliece carries no
// caveat. Verify against the BSI PDF and update.
//
// Key divergences from CNSA 2.0:
//   - SLH-DSA (FIPS 205) IS approved by BSI.
//   - FrodoKEM and Classic McEliece ARE recommended alongside ML-KEM. HQC is
//     not in TR-02102-1.
//   - Only parameter sets of security category 3 or 5 are recommended for
//     KEMs: ML-KEM-768/1024, FrodoKEM-976/1344. ML-KEM-512 and FrodoKEM-640
//     (category 1) get a warning.
//   - PQC key agreement should be used in hybrid with a classical mechanism
//     (pure standalone ML-KEM gets a warning).
//   - ML-DSA-44/65/87 are all acceptable.
//   - AES-128 is permitted (128-bit minimum symmetric security).
//   - SHA-256 is permitted for most uses; SHA-384/512 recommended for long-term.
//
// Deadlines: TR-02102-1 (2025-01) is a recommendations document without a
// migration calendar of its own. The dates on violations are this scanner's
// planning mapping, not BSI text: harvest-now-decrypt-later exposed key
// agreement by the end of 2030, everything else by the end of 2035.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	bsiDeadlineKEX  = "2030-12-31" // HNDL-exposed key agreement: hybrid PQC in place
	bsiDeadlineFull = "2035-12-31" // remaining quantum-vulnerable mechanisms replaced
)

type bsiTR02102Framework struct{}

func (bsiTR02102Framework) ID() string          { return "bsi-tr-02102" }
func (bsiTR02102Framework) Name() string        { return "BSI TR-02102" }
func (bsiTR02102Framework) Description() string { return "BSI TR-02102-1 (Version 2025-01), Germany" }

func (bsiTR02102Framework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Exchange (hybrid, recommended)", "X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024", "FIPS 203 + classical ECDH"},
		{"Key Exchange (PQC component)", "ML-KEM-768/1024, FrodoKEM-976/1344, Classic McEliece (category 3/5 parameter sets)", "FIPS 203 (ML-KEM)"},
		{"Digital Signatures", "ML-DSA-44/65/87, SLH-DSA (all), ML-DSA + ECDSA hybrid", "FIPS 204, FIPS 205"},
		{"Firmware/Software Signing", "LMS/HSS, XMSS/XMSS^MT", "RFC 8554, RFC 8391, SP 800-208"},
		{"Symmetric Encryption", "AES-128/192/256", "FIPS 197"},
		{"Hashing", "SHA-256/384/512, SHA-3 family", "FIPS 180-4, FIPS 202"},
	}
}

func (bsiTR02102Framework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{bsiDeadlineKEX, "Hybrid PQC+classical key agreement in place where confidentiality is harvest-now-decrypt-later exposed (scanner mapping; TR-02102-1 sets no calendar)"},
		{bsiDeadlineFull, "Remaining quantum-vulnerable mechanisms, including signatures, migrated (scanner mapping)"},
	}
}

// bsiDeadline maps a finding to the scanner's BSI planning dates.
func bsiDeadline(f *findings.UnifiedFinding) string {
	if isHNDLExposed(f) {
		return bsiDeadlineKEX
	}
	return bsiDeadlineFull
}

// isCategory1KEM returns true for KEM parameter sets of NIST security
// category 1, which TR-02102-1 does not recommend: ML-KEM-512 (also inside a
// hybrid) and FrodoKEM-640.
func isCategory1KEM(name string) bool {
	upper := strings.ToUpper(name)
	if strings.Contains(strings.ReplaceAll(upper, "-", ""), "MLKEM") && mlVariantLevel(name) == 512 {
		return true
	}
	stripped := strings.ReplaceAll(upper, "-", "")
	return strings.HasPrefix(stripped, "FRODOKEM640") || strings.HasPrefix(stripped, "FRODO640")
}

// Evaluate checks each finding in ff against BSI TR-02102-1 rules.
func (bsiTR02102Framework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]

		if f.Algorithm == nil {
			if v := depViolation(f, "bsi-quantum-vulnerable",
				"quantum-vulnerable dependency must be replaced; BSI TR-02102 requires PQC or hybrid migration",
				bsiDeadline(f),
				"Migrate dependency to a PQC or hybrid-PQC library per BSI TR-02102-1"); v != nil {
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
				Rule:        "bsi-pre-standard-pqc",
				Severity:    SeverityWarn,
				Message:     name + " is a pre-standard PQC algorithm; BSI TR-02102 recommends the standardised " + fips,
				Deadline:    bsiDeadline(f),
				Remediation: "Switch to " + fips + " using a standards-conformant implementation",
			})
			continue

		case f.QuantumRisk == findings.QRDeprecated:
			// MD5, SHA-1, DES, RC4, TLS 1.0 ...: not recommended on classical
			// grounds. Not "quantum-vulnerable", and PQC is not the fix.
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "bsi-deprecated",
				Message:     name + " is " + riskDescriptor(f) + " and not a recommended mechanism in BSI TR-02102; replace it now, independent of the PQC migration",
				Deadline:    todayISO(),
				Remediation: classicalRemediation(upper),
			})
			continue

		case f.QuantumRisk == findings.QRVulnerable:
			msg := name + " is " + riskDescriptor(f) + "; BSI TR-02102 recommends migrating to PQC mechanisms"
			rem := "Use a hybrid KEM (e.g. X25519MLKEM768) for key agreement and ML-DSA or SLH-DSA for signatures per BSI TR-02102"
			switch findingUse(f) {
			case useKeyEstablishment:
				msg = name + " is " + riskDescriptor(f) + "; BSI TR-02102 recommends hybrid PQC+classical key agreement"
				rem = "Replace with a hybrid KEM (e.g. X25519MLKEM768, SecP384r1MLKEM1024) combining ML-KEM-768/1024 with a classical mechanism per BSI TR-02102"
			case useSignature:
				msg = name + " is " + riskDescriptor(f) + "; BSI TR-02102 recommends PQC signatures (ML-DSA, SLH-DSA; LMS/XMSS for firmware)"
				rem = "Migrate to ML-DSA or SLH-DSA (optionally hybrid with the existing classical signature during the transition) per BSI TR-02102"
			}
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "bsi-quantum-vulnerable",
				Message:     msg,
				Deadline:    bsiDeadline(f),
				Remediation: rem,
			})
			continue
		}

		// --- Advisory: KEM security category ---
		// TR-02102-1 recommends only category 3/5 parameter sets.
		if isCategory1KEM(name) {
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "bsi-ml-kem-category",
				Severity:    SeverityWarn,
				Message:     name + " uses a NIST security category 1 parameter set; BSI TR-02102 recommends category 3 or 5 (ML-KEM-768/1024, FrodoKEM-976/1344)",
				Deadline:    bsiDeadlineKEX,
				Remediation: "Use ML-KEM-768 or ML-KEM-1024 (FrodoKEM-976/1344), in hybrid with a classical mechanism",
			})
		}

		// --- Advisory: hybrid KEM strongly recommended for key exchange ---
		// BSI TR-02102-1 recommends (but does not formally mandate with normative
		// "shall" language for all contexts) hybrid PQC+classical during the transition.
		// Severity is "warn" to reflect the recommendation rather than hard requirement.
		if isPureMLKEM(f) && isKEMPrimitive(f) {
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "bsi-hybrid-kem-required",
				Severity:    SeverityWarn,
				Message:     name + " is a pure PQC KEM; BSI TR-02102 strongly recommends a hybrid PQC+classical combination for key exchange during the transition period",
				Deadline:    bsiDeadlineKEX,
				Remediation: "Use a hybrid KEM such as X25519MLKEM768 or SecP256r1MLKEM768 per BSI TR-02102 transition guidance (strongly recommended)",
			})
		}

		// SLH-DSA, ML-DSA (all levels), FrodoKEM, Classic McEliece, hybrid KEMs
		// are recommended. AES-128+ is permitted. SHA-256+ is permitted.
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

func init() {
	Register(bsiTR02102Framework{})
}
