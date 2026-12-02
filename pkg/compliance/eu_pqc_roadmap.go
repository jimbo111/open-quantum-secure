package compliance

// euPQCRoadmapFramework implements Framework for the EU "Coordinated
// Implementation Roadmap for the Transition to Post-Quantum Cryptography"
// (NIS Cooperation Group, 2025-06-23).
// https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography
//
// Milestones for Member States (read from search-result summaries of the page
// above and of ANSSI's republication; the EC site was unreachable when this
// was written, 2026-12):
//   - by end-2026: transition started — first steps taken and national
//     roadmaps in place (cryptographic inventories are among the first steps);
//   - by end-2030: high-risk use cases and critical infrastructure migrated;
//   - by end-2035: medium-risk and remaining systems migrated, as far as
//     feasible.
//
// The roadmap sets no algorithm list of its own; see timeline.go for the
// algorithm set and for how findings are mapped to the milestones.

import "github.com/jimbo111/open-quantum-secure/pkg/findings"

var euPQCRoadmapSpec = timelineSpec{
	rulePrefix:   "eu-pqc",
	authority:    "the EU Coordinated Implementation Roadmap",
	planDate:     "2026-12-31",
	planWhat:     "the roadmap's end-2026 first steps (cryptographic inventory and national/organisational roadmap)",
	priorityDate: "2030-12-31",
	fullDate:     "2035-12-31",
}

type euPQCRoadmapFramework struct{}

func (euPQCRoadmapFramework) ID() string   { return "eu-pqc-roadmap" }
func (euPQCRoadmapFramework) Name() string { return "EU PQC Roadmap" }
func (euPQCRoadmapFramework) Description() string {
	return "EU Coordinated Implementation Roadmap for the Transition to PQC (NIS Cooperation Group, June 2025)"
}

func (euPQCRoadmapFramework) ApprovedAlgos() []ApprovedAlgoRef { return timelineApprovedAlgos() }

func (euPQCRoadmapFramework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{euPQCRoadmapSpec.planDate, "Transition started: first steps (including cryptographic inventory) taken and roadmap in place"},
		{euPQCRoadmapSpec.priorityDate, "High-risk use cases and critical infrastructure migrated to PQC"},
		{euPQCRoadmapSpec.fullDate, "Medium-risk and remaining systems migrated to PQC, as far as feasible"},
	}
}

func (euPQCRoadmapFramework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	return euPQCRoadmapSpec.evaluate(ff)
}

func init() {
	Register(euPQCRoadmapFramework{})
}
