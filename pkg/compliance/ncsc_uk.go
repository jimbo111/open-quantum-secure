package compliance

// ncscUKFramework implements Framework for NCSC UK post-quantum guidance.
//
// Sources:
//   - NCSC, "Timelines for migration to post-quantum cryptography"
//     (March 2025; PDF refreshed August 2026):
//     https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
//   - NCSC white paper "Next steps in preparing for post-quantum cryptography":
//     https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography
//
// NCSC milestones (the dates are NCSC's; ncsc.gov.uk was unreachable when this
// was written, so they were taken from search-result summaries of the page):
//   - by 2028: complete discovery and build an initial migration plan;
//   - by 2031: complete the early, highest-priority migrations;
//   - by 2035: complete migration of all systems, services and products.
//
// Mapping findings to milestones is this scanner's reading, not NCSC text:
// quantum-vulnerable key establishment is harvest-now-decrypt-later exposed
// and is treated as "highest priority" (2031); signatures and everything else
// get the 2035 completion date. An organisation's own prioritisation may
// differ.
//
// Key properties vs. CNSA 2.0:
//   - SLH-DSA IS approved (NCSC does not exclude it like NSA does).
//   - All NIST PQC parameter sets are acceptable (ML-KEM-512/768/1024, ML-DSA-44/65/87).
//   - Hybrid PQC+classical is an acceptable interim measure, not mandated.
//   - No restrictions beyond quantum vulnerability and deprecated algorithms.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	ncscDeadlinePlan     = "2028-12-31" // discovery complete, initial migration plan
	ncscDeadlinePriority = "2031-12-31" // highest-priority migrations complete
	ncscDeadlineFull     = "2035-12-31" // all systems, services and products migrated
)

type ncscUKFramework struct{}

func (ncscUKFramework) ID() string   { return "ncsc-uk" }
func (ncscUKFramework) Name() string { return "NCSC UK" }
func (ncscUKFramework) Description() string {
	return "NCSC UK — Timelines for migration to post-quantum cryptography (March 2025)"
}

func (ncscUKFramework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Exchange", "ML-KEM-512/768/1024 (ML-KEM-768 recommended; hybrid acceptable as an interim measure)", "FIPS 203"},
		{"Digital Signatures", "ML-DSA-44/65/87 (ML-DSA-65 recommended), SLH-DSA (all)", "FIPS 204, FIPS 205"},
		{"Firmware/Software Signing", "LMS/HSS, XMSS/XMSS^MT", "SP 800-208"},
		{"Symmetric Encryption", "AES-128/192/256", "FIPS 197"},
		{"Hashing", "SHA-256/384/512, SHA-3 family", "FIPS 180-4, FIPS 202"},
	}
}

func (ncscUKFramework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{ncscDeadlinePlan, "Complete cryptographic discovery and build an initial PQC migration plan"},
		{ncscDeadlinePriority, "Complete the early, highest-priority PQC migrations; refine the plan"},
		{ncscDeadlineFull, "Complete migration to PQC of all systems, services and products"},
	}
}

// Evaluate checks each finding in ff against NCSC UK post-quantum guidance.
func (ncscUKFramework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]

		if f.Algorithm == nil {
			if v := depViolation(f, "ncsc-quantum-vulnerable",
				"quantum-vulnerable dependency must be replaced; NCSC UK guidance requires PQC migration",
				ncscDeadline(f),
				"Migrate to an NCSC-recommended PQC algorithm per the NCSC PQC migration timelines"); v != nil {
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
				Rule:        "ncsc-pre-standard-pqc",
				Severity:    "warn",
				Message:     name + " is a pre-standard PQC algorithm; NCSC recommends the standardised " + fips,
				Deadline:    ncscDeadline(f),
				Remediation: "Switch to " + fips + " using a standards-conformant implementation",
			})

		case f.QuantumRisk == findings.QRDeprecated:
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "ncsc-deprecated",
				Message:     name + " is deprecated on classical security grounds; replace it now, independent of the PQC migration timeline",
				Deadline:    todayISO(),
				Remediation: classicalRemediation(upper),
			})

		case f.QuantumRisk == findings.QRVulnerable:
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "ncsc-quantum-vulnerable",
				Message:     name + " is quantum-vulnerable; NCSC UK guidance requires migration to a NIST-standardised PQC algorithm",
				Deadline:    ncscDeadline(f),
				Remediation: ncscRemediation(f),
			})
		}

		// All NIST PQC standards (ML-KEM, ML-DSA, SLH-DSA) at all parameter sets
		// are acceptable per NCSC UK guidance. No further checks needed.
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

func init() {
	Register(ncscUKFramework{})
}

// ncscDeadline maps a finding to an NCSC milestone: harvest-now-decrypt-later
// exposed key establishment is a highest-priority migration (2031); everything
// else falls under full migration (2035). The decision uses the finding's
// primitive and HNDL risk — not the "RSA" name prefix, which used to give RSA
// signatures the key-exchange date.
func ncscDeadline(f *findings.UnifiedFinding) string {
	if isHNDLExposed(f) {
		return ncscDeadlinePriority
	}
	return ncscDeadlineFull
}

func ncscRemediation(f *findings.UnifiedFinding) string {
	switch findingUse(f) {
	case useKeyEstablishment:
		return "Migrate to ML-KEM (ML-KEM-768 recommended; hybrid X25519MLKEM768 is an acceptable interim step) per NCSC UK post-quantum guidance"
	case useSignature:
		return "Migrate to ML-DSA (ML-DSA-65 recommended) or SLH-DSA per NCSC UK post-quantum guidance"
	default:
		return "Migrate to ML-KEM for key establishment or ML-DSA / SLH-DSA for signatures per NCSC UK post-quantum guidance"
	}
}
