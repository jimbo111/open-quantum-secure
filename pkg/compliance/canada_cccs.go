package compliance

// canadaCCCSFramework implements Framework for the Canadian Centre for Cyber
// Security "Roadmap for the migration to post-quantum cryptography for the
// Government of Canada" (ITSM.40.001, June 2025).
// https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001
//
// Milestones for federal departments and agencies (read from search-result
// summaries of the page above; cyber.gc.ca was unreachable when this was
// written, 2026-12):
//   - April 2026: initial departmental PQC migration plan (then annual
//     progress reporting);
//   - end of 2031: migration of high-priority systems complete;
//   - end of 2035: migration of remaining systems complete.
//
// See timeline.go for the algorithm set and for how findings are mapped to
// the milestones.

import "github.com/jimbo111/open-quantum-secure/pkg/findings"

var canadaCCCSSpec = timelineSpec{
	rulePrefix:   "cccs",
	authority:    "the CCCS roadmap ITSM.40.001",
	planDate:     "2026-04-30",
	planWhat:     "the initial departmental PQC migration plan (April 2026)",
	priorityDate: "2031-12-31",
	fullDate:     "2035-12-31",
}

type canadaCCCSFramework struct{}

func (canadaCCCSFramework) ID() string   { return "canada-cccs" }
func (canadaCCCSFramework) Name() string { return "CCCS ITSM.40.001" }
func (canadaCCCSFramework) Description() string {
	return "CCCS ITSM.40.001 — Roadmap for the migration to PQC for the Government of Canada (June 2025)"
}

func (canadaCCCSFramework) ApprovedAlgos() []ApprovedAlgoRef { return timelineApprovedAlgos() }

func (canadaCCCSFramework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{canadaCCCSSpec.planDate, "Initial departmental PQC migration plan (annual progress reporting thereafter)"},
		{canadaCCCSSpec.priorityDate, "Migration of high-priority systems to PQC complete"},
		{canadaCCCSSpec.fullDate, "Migration of remaining systems to PQC complete"},
	}
}

func (canadaCCCSFramework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	return canadaCCCSSpec.evaluate(ff)
}

func init() {
	Register(canadaCCCSFramework{})
}
