// policy_messages.go renders policy violations for the console.

package main

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/policy"
)

// maxPolicyExamples caps how many findings a violation message lists before
// collapsing the rest into "+N more".
const maxPolicyExamples = 5

// policyRelPath shows a finding's file relative to the scan target.
func policyRelPath(file, target string) string {
	if target == "" || !filepath.IsAbs(file) {
		return file
	}
	rel, err := filepath.Rel(target, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return file
	}
	return filepath.ToSlash(rel)
}

// policyFindingLabel is one example line: "src/a.go:12 RSA-2048 critical → ML-KEM-768".
func policyFindingLabel(f *findings.UnifiedFinding, target string) string {
	loc := policyRelPath(f.Location.File, target)
	if f.Location.Line > 0 {
		loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
	}
	name := f.RawIdentifier
	switch {
	case f.Algorithm != nil && f.Algorithm.Name != "":
		name = f.Algorithm.Name
	case f.Dependency != nil:
		name = f.Dependency.Library
	}
	parts := []string{loc}
	if name != "" {
		parts = append(parts, name)
	}
	if f.Severity != "" {
		parts = append(parts, string(f.Severity))
	}
	label := strings.Join(parts, " ")
	if f.TargetAlgorithm != "" {
		label += " → " + f.TargetAlgorithm
	}
	return label
}

// printPolicyViolations writes policy violations to w, one message per rule
// instead of one identical line per finding:
//
//	Policy violation [fail-on]: 111 findings at or above high (69 critical, 42 high). Top 5:
//	  src/a.go:12 RSA-2048 critical → ML-KEM-768
//	  ...
//	  +106 more
//
// A user-defined rule ("rule:<id>") is one message too. The other
// per-finding rules are grouped by message. Aggregate
// violations (min-qrs, require-pqc, ...) carry no finding and print as is.
// Every line starts with prefix.
func printPolicyViolations(w io.Writer, prefix string, violations []policy.Violation, failOn, target string) {
	type group struct {
		rule, message, advisory string
		// mixed is true when the grouped violations carry different
		// messages (a user-defined rule's generated message names each
		// finding's algorithm).
		mixed    bool
		findings []*findings.UnifiedFinding
	}
	var groups []*group
	var aggregates []*policy.Violation
	index := map[string]*group{}
	for i := range violations {
		v := &violations[i]
		if v.Finding == nil {
			aggregates = append(aggregates, v)
			continue
		}
		key := v.Rule + "\x00" + v.Message
		if v.Rule == "fail-on" || strings.HasPrefix(v.Rule, policy.RulePrefix) {
			// fail-on messages differ only by the finding's severity; a
			// user-defined rule is one message however many algorithms
			// it matched.
			key = v.Rule
		}
		g, ok := index[key]
		if !ok {
			g = &group{rule: v.Rule, message: v.Message, advisory: v.Advisory}
			index[key] = g
			groups = append(groups, g)
		} else if g.message != v.Message {
			g.mixed = true
		}
		g.findings = append(g.findings, v.Finding)
	}

	for _, g := range groups {
		ff := g.findings
		sort.SliceStable(ff, func(i, j int) bool {
			if ri, rj := output.SeverityRank(ff[i].Severity), output.SeverityRank(ff[j].Severity); ri != rj {
				return ri > rj
			}
			if ff[i].Location.File != ff[j].Location.File {
				return ff[i].Location.File < ff[j].Location.File
			}
			return ff[i].Location.Line < ff[j].Location.Line
		})

		n := len(ff)
		noun := "findings"
		if n == 1 {
			noun = "finding"
		}
		var head string
		if g.rule == "fail-on" {
			counts := map[findings.Severity]int{}
			for _, f := range ff {
				counts[f.Severity]++
			}
			var parts []string
			for _, sev := range []findings.Severity{findings.SevCritical, findings.SevHigh, findings.SevMedium, findings.SevLow, findings.SevInfo} {
				if counts[sev] > 0 {
					parts = append(parts, fmt.Sprintf("%d %s", counts[sev], sev))
				}
			}
			head = fmt.Sprintf("%d %s at or above %s (%s)", n, noun, failOn, strings.Join(parts, ", "))
		} else if g.mixed {
			head = fmt.Sprintf("%d %s not allowed by this rule", n, noun)
			if g.advisory != "" {
				head += " (" + g.advisory + ")"
			}
		} else {
			head = fmt.Sprintf("%s (%d %s)", g.message, n, noun)
		}

		shown := ff
		if len(shown) > maxPolicyExamples {
			shown = shown[:maxPolicyExamples]
		}
		lead := "."
		if n > len(shown) {
			lead = fmt.Sprintf(". Top %d:", len(shown))
		} else if n > 0 {
			lead = ":"
		}
		fmt.Fprintf(w, "%sPolicy violation [%s]: %s%s\n", prefix, g.rule, head, lead)
		for _, f := range shown {
			fmt.Fprintf(w, "%s  %s\n", prefix, policyFindingLabel(f, target))
		}
		if extra := n - len(shown); extra > 0 {
			fmt.Fprintf(w, "%s  +%d more\n", prefix, extra)
		}
	}
	for _, v := range aggregates {
		fmt.Fprintf(w, "%sPolicy violation [%s]: %s\n", prefix, v.Rule, v.Message)
	}
}
