package compliance

// timeline.go implements the evaluation shared by "timeline" frameworks:
// government migration roadmaps that set dates rather than their own approved
// algorithm lists (EU Coordinated Implementation Roadmap, Canada CCCS
// ITSM.40.001). They accept the NIST-standardised PQC algorithms and differ
// only in their milestones.
//
// Mapping, common to all of them:
//   - an inventory / plan milestone: evidenced by a scan that produced
//     risk-classified findings (the same evidence rule PCI DSS uses);
//   - a high-priority milestone: quantum-vulnerable key establishment, which
//     is harvest-now-decrypt-later exposed;
//   - a completion milestone: every other quantum-vulnerable finding.
//
// Which systems an organisation treats as "high risk" or "high priority" is
// its own assessment; HNDL exposure is the part of that assessment a scan can
// see, and the mapping is the scanner's, not the roadmap's wording.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// timelineSpec describes one timeline framework.
type timelineSpec struct {
	rulePrefix   string // e.g. "eu-pqc"
	authority    string // e.g. "the EU Coordinated Implementation Roadmap"
	planDate     string // inventory / plan milestone
	planWhat     string // what is due at planDate
	priorityDate string // high-risk / high-priority systems migrated
	fullDate     string // everything migrated
}

// timelineApprovedAlgos is the NIST algorithm set the timeline frameworks
// reuse.
func timelineApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Establishment", "ML-KEM-512/768/1024 (hybrid with a classical mechanism acceptable)", "FIPS 203"},
		{"Digital Signatures", "ML-DSA-44/65/87, SLH-DSA (all)", "FIPS 204, FIPS 205"},
		{"Firmware/Software Signing", "LMS/HSS, XMSS/XMSS^MT", "SP 800-208"},
		{"Symmetric Encryption", "AES-128/192/256", "FIPS 197"},
		{"Hashing", "SHA-256/384/512, SHA-3 family", "FIPS 180-4, FIPS 202"},
	}
}

func (s timelineSpec) deadline(f *findings.UnifiedFinding) string {
	if isHNDLExposed(f) {
		return s.priorityDate
	}
	return s.fullDate
}

func (s timelineSpec) evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation
	classified := 0

	for i := range ff {
		f := &ff[i]
		if f.QuantumRisk != "" && f.QuantumRisk != findings.QRUnknown {
			classified++
		}

		if f.Algorithm == nil {
			if v := depViolation(f, s.rulePrefix+"-quantum-vulnerable",
				"quantum-vulnerable dependency must be migrated to post-quantum cryptography under "+s.authority,
				s.deadline(f),
				"Migrate to a library providing NIST-standardised PQC (ML-KEM, ML-DSA, SLH-DSA)"); v != nil {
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
				Rule:        s.rulePrefix + "-pre-standard-pqc",
				Severity:    SeverityWarn,
				Message:     name + " is a pre-standard PQC algorithm; migrate to the standardised " + fips,
				Deadline:    s.deadline(f),
				Remediation: "Switch to " + fips + " using a standards-conformant implementation",
			})

		case f.QuantumRisk == findings.QRDeprecated:
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        s.rulePrefix + "-deprecated",
				Message:     name + " is deprecated on classical security grounds; replace it now, independent of the PQC migration timeline",
				Deadline:    todayISO(),
				Remediation: classicalRemediation(upper),
			})

		case f.QuantumRisk == findings.QRVulnerable:
			msg := name + " is quantum-vulnerable; " + s.authority + " requires migration to post-quantum cryptography by " + s.fullDate
			rem := "Migrate to ML-KEM (FIPS 203) for key establishment or ML-DSA / SLH-DSA (FIPS 204/205) for signatures"
			switch {
			case isHNDLExposed(f):
				msg = name + " is quantum-vulnerable key establishment exposed to harvest-now-decrypt-later; " +
					s.authority + " requires high-priority migrations by " + s.priorityDate
				rem = "Migrate to ML-KEM (FIPS 203), typically as a hybrid such as X25519MLKEM768"
			case findingUse(f) == useSignature:
				rem = "Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"
			}
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        s.rulePrefix + "-quantum-vulnerable",
				Message:     msg,
				Deadline:    s.deadline(f),
				Remediation: rem,
			})
		}
	}

	if classified == 0 {
		msg := "Findings exist but none carry quantum risk classifications; no cryptographic inventory evidence for " + s.planWhat
		if len(ff) == 0 {
			msg = "No findings produced; a cryptographic inventory is the evidence for " + s.planWhat
		}
		violations = append(violations, Violation{
			Rule:        s.rulePrefix + "-no-inventory-evidence",
			Message:     msg,
			Deadline:    s.planDate,
			Remediation: "Run the scan with engines that classify cryptographic usage and keep the resulting CBOM as the inventory behind the migration plan",
		})
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}
