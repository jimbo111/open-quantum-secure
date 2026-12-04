// policy_eval.go evaluates policy and compliance rules against scan findings.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/policy"
)

// violationGroup is one console line of grouped compliance violations:
// all violations sharing the same (Rule, Algorithm) pair, with example
// finding locations. Only the human console rendering groups — the
// machine-readable outputs (JSON/SARIF/CBOM/webhook counts) are untouched.
type violationGroup struct {
	Rule      string
	Algorithm string
	Message   string // representative message (identical within a group)
	Count     int
	Locations []string // up to maxExampleLocations "file.go:12" examples
}

// maxExampleLocations caps how many example locations a grouped violation
// line shows before collapsing into "+N more".
const maxExampleLocations = 2

// groupViolations collapses per-finding violations into one group per
// (Rule, Algorithm), preserving first-occurrence order. Example locations
// are recovered by matching the violation's Algorithm back to the findings
// that carry that algorithm/library/raw identifier name.
func groupViolations(violations []compliance.Violation, results []findings.UnifiedFinding) []violationGroup {
	// Index finding locations by the name a Violation.Algorithm would carry.
	locIndex := make(map[string][]string)
	addLoc := func(name string, f findings.UnifiedFinding) {
		if name == "" || f.Location.File == "" {
			return
		}
		loc := filepath.Base(f.Location.File)
		if f.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
		}
		locIndex[name] = append(locIndex[name], loc)
	}
	for _, f := range results {
		if f.Algorithm != nil {
			addLoc(f.Algorithm.Name, f)
		} else if f.Dependency != nil {
			addLoc(f.Dependency.Library, f)
		} else {
			addLoc(f.RawIdentifier, f)
		}
	}

	var groups []violationGroup
	index := make(map[string]int)
	for _, v := range violations {
		key := v.Rule + "|" + v.Algorithm
		if i, ok := index[key]; ok {
			groups[i].Count++
			continue
		}
		index[key] = len(groups)
		locs := locIndex[v.Algorithm]
		if len(locs) > maxExampleLocations {
			locs = locs[:maxExampleLocations]
		}
		groups = append(groups, violationGroup{
			Rule:      v.Rule,
			Algorithm: v.Algorithm,
			Message:   v.Message,
			Count:     1,
			Locations: locs,
		})
	}
	return groups
}

// formatViolationGroup renders one grouped violation as a console line body
// (without the leading indent/prefix), e.g.
//
//	[cnsa2-quantum-vulnerable] RSA is quantum-vulnerable … (19 findings, e.g. main.go:7, crypto.py:12, +17 more)
func formatViolationGroup(g violationGroup) string {
	line := fmt.Sprintf("[%s] %s", g.Rule, g.Message)
	if g.Count <= 1 {
		if len(g.Locations) > 0 {
			line += fmt.Sprintf(" (%s)", g.Locations[0])
		}
		return line
	}
	detail := fmt.Sprintf("%d findings", g.Count)
	if len(g.Locations) > 0 {
		detail += ", e.g. " + strings.Join(g.Locations, ", ")
		if extra := g.Count - len(g.Locations); extra > 0 {
			detail += fmt.Sprintf(", +%d more", extra)
		}
	}
	return line + " (" + detail + ")"
}

// normalizeFailOn validates a --fail-on / policy.failOn value and returns it
// lower-cased and trimmed. policy.Evaluate compares the threshold
// case-insensitively, so "HIGH" from a config file is a valid threshold; the
// validator used to reject it before the scan started.
func normalizeFailOn(failOn string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(failOn))
	switch normalized {
	case "", "critical", "high", "medium", "low":
		return normalized, nil
	}
	return "", fmt.Errorf("--fail-on must be one of: critical, high, medium, low (got %q)", failOn)
}

// validateFailOn validates the --fail-on flag value (case-insensitive).
func validateFailOn(failOn string) error {
	_, err := normalizeFailOn(failOn)
	return err
}

// normalizeFailOnInPlace validates *failOn and writes the normalized value
// back, for callers that keep using the variable after validation.
func normalizeFailOnInPlace(failOn *string) error {
	normalized, err := normalizeFailOn(*failOn)
	if err != nil {
		return err
	}
	*failOn = normalized
	return nil
}

// complianceStrictEnv is the environment switch for strict compliance mode.
const complianceStrictEnv = "OQS_COMPLIANCE_STRICT"

// complianceStrict is set by the --compliance-strict flag (see
// addComplianceStrictFlag).
var complianceStrict bool

// addComplianceStrictFlag registers --compliance-strict on cmd.
func addComplianceStrictFlag(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&complianceStrict, "compliance-strict", false,
		"Treat warn-level compliance advisories as failures (default: only error-level violations fail; also enabled by "+complianceStrictEnv+"=1)")
}

// complianceStrictEnabled reports whether warn-level compliance advisories
// should fail the run: --compliance-strict, or OQS_COMPLIANCE_STRICT set to a
// true value.
func complianceStrictEnabled() bool {
	if complianceStrict {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(complianceStrictEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// complianceVerdict summarises one framework's violations for the console.
// Only error-level violations (Severity "" or "error") make a framework fail;
// warn-level advisories are recommendations the framework does not formally
// require and are reported without failing — unless strict mode is on.
func complianceVerdict(violations []compliance.Violation, strict bool) (pass bool, detail string, errs, warns []compliance.Violation) {
	errs, warns = compliance.SplitBySeverity(violations)
	count := func(n int, noun string) string {
		if n == 1 {
			return "1 " + noun
		}
		return fmt.Sprintf("%d %ss", n, noun)
	}
	switch {
	case len(errs) > 0:
		detail = count(len(errs), "violation")
		if len(warns) > 0 {
			detail += ", " + count(len(warns), "warning")
		}
		return false, detail, errs, warns
	case len(warns) > 0 && strict:
		return false, count(len(warns), "warning") + ", strict mode", errs, warns
	case len(warns) > 0:
		return true, count(len(warns), "warning"), errs, warns
	}
	return true, "", errs, warns
}

// printComplianceResult writes one framework's verdict and grouped
// violations to stderr, each line prefixed with prefix, and reports whether
// the framework passed.
func printComplianceResult(prefix string, fw compliance.Framework, inventory, results []findings.UnifiedFinding, strict bool) bool {
	pass, detail, errs, warns := complianceVerdict(compliance.EvaluateScoped(fw, inventory, results), strict)
	status := "PASS"
	if !pass {
		status = "FAIL"
	}
	if detail != "" {
		status += " (" + detail + ")"
	}
	fmt.Fprintf(os.Stderr, "%s%s Compliance: %s\n", prefix, fw.Name(), status)
	for _, g := range groupViolations(errs, results) {
		fmt.Fprintf(os.Stderr, "%s  %s\n", prefix, formatViolationGroup(g))
	}
	for _, g := range groupViolations(warns, results) {
		fmt.Fprintf(os.Stderr, "%s  WARN %s\n", prefix, formatViolationGroup(g))
	}
	return pass
}

// policyInputs returns what the policy gates are evaluated on: the findings
// in production code, and the per-risk counts over those findings.
//
// Findings in test, fixture, example and generated files are reported and
// marked, but a private key in x_test.go is not a reason to fail a build:
// --fail-on, blocked/allowed algorithms, maxQuantumVulnerable and requirePQC
// ignore them. A scan run with --include-tests counts them like any other
// finding (findings.IsNonProduction is then false for all of them).
func policyInputs(results []findings.UnifiedFinding, scanResult output.ScanResult) ([]findings.UnifiedFinding, policy.ScanSummary) {
	summary := policy.ScanSummary{
		QuantumVulnerable: scanResult.Summary.QuantumVulnerable,
		QuantumSafe:       scanResult.Summary.QuantumSafe,
		QuantumResistant:  scanResult.Summary.QuantumResistant,
	}
	for i := range results {
		if !findings.IsNonProduction(&results[i]) {
			continue
		}
		switch results[i].QuantumRisk {
		case findings.QRVulnerable:
			summary.QuantumVulnerable--
		case findings.QRSafe:
			summary.QuantumSafe--
		case findings.QRResistant:
			summary.QuantumResistant--
		}
	}
	summary.QuantumVulnerable = max(summary.QuantumVulnerable, 0)
	summary.QuantumSafe = max(summary.QuantumSafe, 0)
	summary.QuantumResistant = max(summary.QuantumResistant, 0)
	return findings.ProductionOnly(results), summary
}

// evaluatePolicy runs policy evaluation and returns errFailOn if violations are found.
func evaluatePolicy(cfg config.Config, failOn string, results []findings.UnifiedFinding, scanResult output.ScanResult) error {
	// Normalise the threshold so messages show the canonical value and an
	// invalid one is an error here rather than a silently skipped rule.
	failOn, err := normalizeFailOn(failOn)
	if err != nil {
		return err
	}
	pol := policy.Policy{
		FailOn:               failOn,
		AllowedAlgorithms:    cfg.Policy.AllowedAlgorithms,
		BlockedAlgorithms:    cfg.Policy.BlockedAlgorithms,
		RequirePQC:           cfg.Policy.RequirePQC,
		MaxQuantumVulnerable: cfg.Policy.MaxQuantumVulnerable,
		MinQRS:               cfg.Policy.MinQRS,
		MinAgility:           cfg.Policy.MinAgility,
	}
	// Reject MinQRS out of [0,100] and negative MaxQuantumVulnerable BEFORE
	// running Evaluate — otherwise a typo'd `policy.minQRS: 200` silently
	// fails every scan, and `policy.maxQuantumVulnerable: -1` makes clean
	// scans fail with `0 > -1`.
	if err := pol.Validate(); err != nil {
		return err
	}
	results, summary := policyInputs(results, scanResult)
	setAgilitySummary(&summary, scanResult)
	policyResult := policy.Evaluate(pol, results, scanResult.QRS, summary)
	if !policyResult.Pass {
		printPolicyViolations(os.Stderr, "", policyResult.Violations, failOn, scanResult.Target)
		return errFailOn
	}
	return nil
}

// complianceInputs returns what a compliance framework is evaluated on: the
// findings in production code, like the policy gates (see policyInputs).
// Test, fixture, example and generated files are left out unless the scan
// ran with --include-tests. So are uses the code itself declares
// non-security (Python hashlib usedforsecurity=False): a framework's
// algorithm requirements apply to cryptographic protection, not checksums.
func complianceInputs(results []findings.UnifiedFinding) []findings.UnifiedFinding {
	return findings.SecurityUseOnly(findings.ProductionOnly(results))
}

// evaluateCompliance runs compliance evaluation for each requested framework
// against scan findings. It prints a per-framework summary to stderr and returns
// errFailOn if any framework has error-level violations (or any violation at
// all in strict mode). Warn-level advisories are printed but do not fail the
// run. It is a no-op when standards is empty.
//
// results are the findings to evaluate (with --baseline, the new ones);
// inventory is everything the scan found, which is what the frameworks'
// "did the scan produce an inventory" rules look at.
func evaluateCompliance(standards []string, inventory, results []findings.UnifiedFinding) error {
	if len(standards) == 0 {
		return nil
	}
	results = complianceInputs(results)
	strict := complianceStrictEnabled()
	failed := false
	for _, id := range standards {
		fw, ok := compliance.Get(id)
		if !ok {
			return fmt.Errorf("--compliance: unsupported standard %q (supported: %s)",
				id, strings.Join(compliance.SupportedIDs(), ", "))
		}
		if !printComplianceResult("", fw, inventory, results, strict) {
			failed = true
		}
	}
	if failed {
		return errFailOn
	}
	return nil
}

// expandComplianceAll expands the "all" sentinel value to the full list of
// registered framework IDs. If ids contains "all" anywhere, it is replaced in
// place by compliance.SupportedIDs() (deduplicated with any other IDs the user
// may have listed alongside). Called BEFORE validateComplianceFlags so downstream
// evaluation sees concrete IDs. Fix for ultrareview bug_007 — without expansion,
// "all" passed validation but failed inside evaluateCompliance after a multi-
// minute scan.
//
// Deduplication is by canonical framework ID, so an alias and its canonical
// ID ("pci-dss-4.0.1" and "pci-dss-4.0", or "all" plus the alias) evaluate
// the framework once. Unknown IDs are kept as typed for
// validateComplianceFlags to report.
func expandComplianceAll(ids []string) []string {
	expanded := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	add := func(id string) {
		key := id
		if fw, ok := compliance.Get(id); ok {
			key = fw.ID()
		}
		if !seen[key] {
			seen[key] = true
			expanded = append(expanded, id)
		}
	}
	for _, id := range ids {
		if id == "all" {
			for _, fid := range compliance.SupportedIDs() {
				add(fid)
			}
			continue
		}
		add(id)
	}
	return expanded
}

// validateComplianceFlags validates all --compliance framework IDs before the scan
// runs. All unknown IDs are reported together in a single error message so the user
// can fix them all at once rather than discovering them one by one. Call
// expandComplianceAll FIRST to resolve the "all" sentinel.
func validateComplianceFlags(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	var unknown []string
	for _, id := range ids {
		if _, ok := compliance.Get(id); !ok {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("--compliance: unknown framework ID(s): %s (supported: %s, or \"all\")",
			strings.Join(unknown, ", "), strings.Join(compliance.SupportedIDs(), ", "))
	}
	return nil
}

// validateCIMode validates the --ci-mode flag value.
func validateCIMode(mode string) error {
	switch mode {
	case "blocking", "advisory", "silent":
		return nil
	default:
		return fmt.Errorf("--ci-mode must be one of: blocking, advisory, silent")
	}
}

// evaluatePolicyAdvisory runs policy evaluation in advisory mode: violations are
// printed to stderr with an [ADVISORY] prefix but always return nil (exit 0).
func evaluatePolicyAdvisory(cfg config.Config, failOn string, results []findings.UnifiedFinding, scanResult output.ScanResult) {
	pol := policy.Policy{
		FailOn:               failOn,
		AllowedAlgorithms:    cfg.Policy.AllowedAlgorithms,
		BlockedAlgorithms:    cfg.Policy.BlockedAlgorithms,
		RequirePQC:           cfg.Policy.RequirePQC,
		MaxQuantumVulnerable: cfg.Policy.MaxQuantumVulnerable,
		MinQRS:               cfg.Policy.MinQRS,
		MinAgility:           cfg.Policy.MinAgility,
	}
	// Advisory mode never exits non-zero — surface validation errors as
	// warnings instead of blocking the scan.
	if err := pol.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: [ADVISORY] policy validation: %s\n", err)
	}
	results, summary := policyInputs(results, scanResult)
	setAgilitySummary(&summary, scanResult)
	policyResult := policy.Evaluate(pol, results, scanResult.QRS, summary)
	if !policyResult.Pass {
		printPolicyViolations(os.Stderr, "[ADVISORY] ", policyResult.Violations, failOn, scanResult.Target)
	}
}

// evaluateComplianceAdvisory runs compliance evaluation in advisory mode: violations
// are printed to stderr with an [ADVISORY] prefix but always exit 0.
func evaluateComplianceAdvisory(standards []string, inventory, results []findings.UnifiedFinding) {
	results = complianceInputs(results)
	strict := complianceStrictEnabled()
	for _, id := range standards {
		fw, ok := compliance.Get(id)
		if !ok {
			fmt.Fprintf(os.Stderr, "[ADVISORY] --compliance: unsupported standard %q (supported: %s)\n",
				id, strings.Join(compliance.SupportedIDs(), ", "))
			continue
		}
		printComplianceResult("[ADVISORY] ", fw, inventory, results, strict)
	}
}

// setAgilitySummary copies the crypto-agility verdict into the policy
// summary for the minAgility rule.
func setAgilitySummary(summary *policy.ScanSummary, scanResult output.ScanResult) {
	a := scanResult.Agility
	if a == nil || !a.Assessed || a.Score == nil {
		return
	}
	summary.AgilityAssessed = true
	summary.AgilityScore = *a.Score
	summary.AgilityGrade = a.Grade
}
