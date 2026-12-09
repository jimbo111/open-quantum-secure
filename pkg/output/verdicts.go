package output

// verdicts.go holds the gate verdicts a report can carry: what the policy
// and each compliance framework decided about the findings. A report that
// records them shows why a run passed or failed without re-running it.

// PolicyVerdict is the outcome of evaluating the policy (--fail-on, the
// configured or --policy rules) against the gated findings.
type PolicyVerdict struct {
	Pass       bool              `json:"pass"`
	Violations []PolicyViolation `json:"violations"`
}

// PolicyViolation is one breach of a policy rule.
//
// Rule is the rule identifier: a built-in one ("fail-on",
// "blocked-algorithm", "min-qrs", ...) or "rule:<id>" for a user-defined
// rule, whose Advisory is the advisory reference it was written for. File,
// Line, Algorithm and Fingerprint identify the finding; they are empty for
// a violation about the scan as a whole (min-qrs, require-pqc, ...). File
// is relative to the scan target and Fingerprint is the finding's
// "fingerprint" in the same report.
type PolicyViolation struct {
	Rule        string `json:"rule"`
	Severity    string `json:"severity,omitempty"`
	Message     string `json:"message"`
	Advisory    string `json:"advisory,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Algorithm   string `json:"algorithm,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ComplianceVerdict is the outcome of evaluating one compliance framework.
//
// Framework is the framework ID as given to --compliance and Name its
// display name. Violations are the framework's hard requirements that were
// not met; Warnings are its recommendations. Pass is false when there are
// violations, or, with Strict (--compliance-strict), warnings.
type ComplianceVerdict struct {
	Framework  string           `json:"framework"`
	Name       string           `json:"name"`
	Pass       bool             `json:"pass"`
	Strict     bool             `json:"strict,omitempty"`
	Violations []ComplianceItem `json:"violations"`
	Warnings   []ComplianceItem `json:"warnings"`
}

// ComplianceItem is one unmet requirement or recommendation of a
// framework. File and Line locate the finding it is about, relative to the
// scan target, when the item is about one finding.
type ComplianceItem struct {
	Rule      string `json:"rule"`
	Message   string `json:"message"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
}

// normalizedPolicyVerdict returns v with a non-nil violation list, so the
// JSON report carries "violations": [] rather than null.
func normalizedPolicyVerdict(v *PolicyVerdict) *PolicyVerdict {
	if v == nil {
		return nil
	}
	out := *v
	if out.Violations == nil {
		out.Violations = []PolicyViolation{}
	}
	return &out
}

// normalizedComplianceVerdicts returns vv with non-nil item lists.
func normalizedComplianceVerdicts(vv []ComplianceVerdict) []ComplianceVerdict {
	if len(vv) == 0 {
		return nil
	}
	out := make([]ComplianceVerdict, len(vv))
	for i, v := range vv {
		if v.Violations == nil {
			v.Violations = []ComplianceItem{}
		}
		if v.Warnings == nil {
			v.Warnings = []ComplianceItem{}
		}
		out[i] = v
	}
	return out
}
