// policy_eval.go evaluates policy and compliance rules against scan findings.

package main

import (
	"fmt"
	"io"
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
	Locations []string // up to maxExampleLocations "src/file.go:12" examples
}

// maxExampleLocations caps how many example locations a grouped violation
// line shows before collapsing into "+N more".
const maxExampleLocations = 2

// findingKey identifies a finding across the copies the gating views make
// of it (production-only, new-since-baseline).
type findingKey struct {
	file, inner, name, raw, engine string
	line, column                   int
}

func keyOf(f *findings.UnifiedFinding) findingKey {
	return findingKey{
		file: f.Location.File, inner: f.Location.InnerPath, name: findingName(f),
		raw: f.RawIdentifier, engine: f.SourceEngine,
		line: f.Location.Line, column: f.Location.Column,
	}
}

// findingName is the name a compliance violation carries for f: the
// algorithm, else the library, else the raw identifier.
func findingName(f *findings.UnifiedFinding) string {
	switch {
	case f.Algorithm != nil:
		return f.Algorithm.Name
	case f.Dependency != nil:
		return f.Dependency.Library
	}
	return f.RawIdentifier
}

// findingRef is how the reports identify a finding: its path as the table
// and the JSON report show it, and its fingerprint.
type findingRef struct {
	path        string
	fingerprint string
}

// findingIndex resolves a finding to its findingRef. It is built on first
// use: computing fingerprints reads source lines, which a run without any
// violation never needs.
type findingIndex struct {
	build func() map[findingKey]findingRef
	refs  map[findingKey]findingRef
	// fallback gives the path of a finding that is not in the index.
	fallback func(file string) string
}

// newFindingIndex indexes the findings of scanResult by the path and
// fingerprint its report formats give them.
func newFindingIndex(scanResult output.ScanResult) *findingIndex {
	return &findingIndex{
		build: func() map[findingKey]findingRef {
			entries := scanResult.Entries()
			refs := make(map[findingKey]findingRef, len(entries))
			for i := range entries {
				refs[keyOf(&entries[i].Finding)] = findingRef{path: entries[i].Path, fingerprint: entries[i].Fingerprint}
			}
			return refs
		},
		fallback: func(file string) string { return policyRelPath(file, scanResult.Target) },
	}
}

// ref returns the path and fingerprint of f. A nil index, or a finding it
// does not hold, gives the file path as is and no fingerprint.
func (ix *findingIndex) ref(f *findings.UnifiedFinding) findingRef {
	if ix == nil {
		return findingRef{path: f.Location.File}
	}
	if ix.refs == nil && ix.build != nil {
		ix.refs = ix.build()
	}
	if r, ok := ix.refs[keyOf(f)]; ok {
		return r
	}
	if ix.fallback != nil {
		return findingRef{path: ix.fallback(f.Location.File)}
	}
	return findingRef{path: f.Location.File}
}

// itemLocation is where a compliance item points.
type itemLocation struct {
	file string
	line int
}

// violationLocator maps compliance violations back to findings. A
// compliance.Violation names an algorithm, not a finding, so the mapping
// is reconstructed:
//
//   - byRule: evaluating the framework on each finding alone tells which
//     (rule, algorithm, message) violations that finding raises;
//   - byName: every location of a finding carrying the name, used when the
//     per-finding evaluation does not reproduce a violation (a rule that
//     depends on other findings).
//
// The n-th violation of a kind is given the n-th such location. Violations
// about the scan as a whole (no algorithm) get no location.
type violationLocator struct {
	byRule map[string][]itemLocation
	byName map[string][]itemLocation
	next   map[string]int
}

func ruleKey(v compliance.Violation) string {
	return v.Rule + "\x00" + v.Algorithm + "\x00" + v.Message
}

// newViolationLocator indexes results. locate gives the location of a
// finding; fw may be nil, leaving only the by-name mapping.
func newViolationLocator(fw compliance.Framework, results []findings.UnifiedFinding, locate func(*findings.UnifiedFinding) itemLocation) *violationLocator {
	l := &violationLocator{
		byRule: map[string][]itemLocation{},
		byName: map[string][]itemLocation{},
		next:   map[string]int{},
	}
	for i := range results {
		f := &results[i]
		name := findingName(f)
		if name == "" || f.Location.File == "" {
			continue
		}
		loc := locate(f)
		l.byName[name] = append(l.byName[name], loc)
		if fw == nil {
			continue
		}
		for _, v := range fw.Evaluate(results[i : i+1]) {
			if v.Algorithm == name {
				l.byRule[ruleKey(v)] = append(l.byRule[ruleKey(v)], loc)
			}
		}
	}
	return l
}

// locate returns the location for the next violation like v.
func (l *violationLocator) locate(v compliance.Violation) itemLocation {
	if v.Algorithm == "" {
		return itemLocation{}
	}
	take := func(key string, locs []itemLocation) (itemLocation, bool) {
		n := l.next[key]
		if n >= len(locs) {
			return itemLocation{}, false
		}
		l.next[key] = n + 1
		return locs[n], true
	}
	if loc, ok := take("rule\x00"+ruleKey(v), l.byRule[ruleKey(v)]); ok {
		return loc
	}
	loc, _ := take("name\x00"+v.Rule+"\x00"+v.Algorithm, l.byName[v.Algorithm])
	return loc
}

// complianceItems converts violations to report items with locations.
func complianceItems(violations []compliance.Violation, l *violationLocator) []output.ComplianceItem {
	items := make([]output.ComplianceItem, 0, len(violations))
	for _, v := range violations {
		loc := l.locate(v)
		items = append(items, output.ComplianceItem{
			Rule: v.Rule, Message: v.Message, File: loc.file, Line: loc.line, Algorithm: v.Algorithm,
		})
	}
	return items
}

// groupItems collapses per-finding items into one group per (Rule,
// Algorithm), preserving first-occurrence order, with the first
// maxExampleLocations locations as examples.
func groupItems(items []output.ComplianceItem) []violationGroup {
	var groups []violationGroup
	index := make(map[string]int)
	for _, it := range items {
		key := it.Rule + "|" + it.Algorithm
		i, ok := index[key]
		if !ok {
			i = len(groups)
			index[key] = i
			groups = append(groups, violationGroup{Rule: it.Rule, Algorithm: it.Algorithm, Message: it.Message})
		}
		g := &groups[i]
		g.Count++
		if it.File != "" && len(g.Locations) < maxExampleLocations {
			loc := it.File
			if it.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, it.Line)
			}
			g.Locations = append(g.Locations, loc)
		}
	}
	return groups
}

// groupViolations groups violations per (Rule, Algorithm) with example
// locations recovered by matching the violation's Algorithm back to the
// findings that carry that algorithm/library/raw identifier name. Locations
// are file base names; the scan and check commands group through
// computeCompliance instead, which knows the scan target.
func groupViolations(violations []compliance.Violation, results []findings.UnifiedFinding) []violationGroup {
	l := newViolationLocator(nil, results, func(f *findings.UnifiedFinding) itemLocation {
		return itemLocation{file: filepath.Base(f.Location.File), line: f.Location.Line}
	})
	return groupItems(complianceItems(violations, l))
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

// complianceOutcome is one framework's evaluation: the verdict for the
// reports and what the console prints about it.
type complianceOutcome struct {
	// id is the framework ID as requested; fw is nil when it is unknown.
	id         string
	fw         compliance.Framework
	verdict    output.ComplianceVerdict
	detail     string // "2 violations, 1 warning"; "" for a clean pass
	errGroups  []violationGroup
	warnGroups []violationGroup
}

// computeCompliance evaluates each requested framework without printing.
//
// results are the findings to evaluate (with --baseline, the new ones);
// inventory is everything the scan found, which is what the frameworks'
// "did the scan produce an inventory" rules look at. ix gives the item
// locations the same path the reports use; it may be nil.
func computeCompliance(standards []string, inventory, results []findings.UnifiedFinding, ix *findingIndex, strict bool) []complianceOutcome {
	if len(standards) == 0 {
		return nil
	}
	results = complianceInputs(results)
	locate := func(f *findings.UnifiedFinding) itemLocation {
		return itemLocation{file: ix.ref(f).path, line: f.Location.Line}
	}
	outcomes := make([]complianceOutcome, 0, len(standards))
	for _, id := range standards {
		fw, ok := compliance.Get(id)
		if !ok {
			outcomes = append(outcomes, complianceOutcome{id: id})
			continue
		}
		pass, detail, errs, warns := complianceVerdict(compliance.EvaluateScoped(fw, inventory, results), strict)
		locator := newViolationLocator(fw, results, locate)
		o := complianceOutcome{
			id: id, fw: fw, detail: detail,
			verdict: output.ComplianceVerdict{
				Framework:  fw.ID(),
				Name:       fw.Name(),
				Pass:       pass,
				Strict:     strict,
				Violations: complianceItems(errs, locator),
				Warnings:   complianceItems(warns, locator),
			},
		}
		o.errGroups = groupItems(o.verdict.Violations)
		o.warnGroups = groupItems(o.verdict.Warnings)
		outcomes = append(outcomes, o)
	}
	return outcomes
}

// complianceVerdicts returns the verdicts of the evaluated frameworks.
func complianceVerdicts(outcomes []complianceOutcome) []output.ComplianceVerdict {
	var out []output.ComplianceVerdict
	for _, o := range outcomes {
		if o.fw != nil {
			out = append(out, o.verdict)
		}
	}
	return out
}

// printComplianceOutcome writes one framework's verdict and grouped
// violations to w, each line prefixed with prefix. Violations and warnings
// carry a fixed-width FAIL / WARN tag so the list reads as a column.
func printComplianceOutcome(w io.Writer, prefix string, o complianceOutcome) {
	status := "PASS"
	if !o.verdict.Pass {
		status = "FAIL"
	}
	if o.detail != "" {
		status += " (" + o.detail + ")"
	}
	fmt.Fprintf(w, "%s%s Compliance: %s\n", prefix, o.fw.Name(), status)
	for _, g := range o.errGroups {
		fmt.Fprintf(w, "%s  FAIL %s\n", prefix, formatViolationGroup(g))
	}
	for _, g := range o.warnGroups {
		fmt.Fprintf(w, "%s  WARN %s\n", prefix, formatViolationGroup(g))
	}
}

// advisoryModeHint is appended to the gate summary of the commands that
// have --ci-mode.
const advisoryModeHint = "Use --ci-mode advisory to report without failing."

// reportCompliance prints the per-framework summaries to w and returns
// errFailOn if any framework has error-level violations (or any violation
// at all in strict mode). Warn-level advisories are printed but do not
// fail the run. When it fails, one closing line names the frameworks that
// caused the non-zero exit; hint, when not empty, ends that line.
//
// In advisory mode every line carries an [ADVISORY] prefix and the result
// is always nil.
func reportCompliance(w io.Writer, outcomes []complianceOutcome, advisory bool, hint string) error {
	var failed []string
	for _, o := range outcomes {
		if o.fw == nil {
			if advisory {
				fmt.Fprintf(w, "[ADVISORY] --compliance: unsupported standard %q (supported: %s)\n",
					o.id, strings.Join(compliance.SupportedIDs(), ", "))
				continue
			}
			return fmt.Errorf("--compliance: unsupported standard %q (supported: %s)",
				o.id, strings.Join(compliance.SupportedIDs(), ", "))
		}
		if advisory {
			printComplianceOutcome(w, "[ADVISORY] ", o)
			continue
		}
		printComplianceOutcome(w, "", o)
		if !o.verdict.Pass {
			failed = append(failed, fmt.Sprintf("%s FAIL (%s)", o.fw.ID(), o.detail))
		}
	}
	if len(failed) == 0 {
		return nil
	}
	line := "Exit 1: " + strings.Join(failed, "; ") + "."
	if hint != "" {
		line += " " + hint
	}
	fmt.Fprintln(w, line)
	return errFailOn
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
		Target:            scanResult.Target,
	}
	for i := range results {
		if !policyExcluded(&results[i]) {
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
	return findings.SecurityUseOnly(findings.ProductionOnly(results)), summary
}

// policyExcluded reports whether a finding is left out of the policy gates,
// as of compliance (complianceInputs): non-production files, uses the code
// declares non-security, and algorithms a dependency is merely capable of
// (CapabilityOnly) with no call shown in the code.
func policyExcluded(f *findings.UnifiedFinding) bool {
	return findings.IsNonProduction(f) || f.NonSecurityUse || f.CapabilityOnly
}

// policyOutcome is the policy evaluation: the verdict for the reports and
// what the console prints about it.
type policyOutcome struct {
	// verdict is nil when no policy applied (nothing configured, or the
	// policy was invalid).
	verdict    *output.PolicyVerdict
	violations []policy.Violation
	failOn     string
	target     string
	// err is an invalid --fail-on value or policy.
	err error
}

// computePolicy evaluates the configured policy with the failOn threshold
// against results, without printing. ix resolves the findings behind the
// violations to report paths and fingerprints; it may be nil.
//
// An invalid threshold or policy (minQRS out of [0,100], a negative
// maxQuantumVulnerable, a malformed rule) is not evaluated: otherwise a
// typo'd `policy.minQRS: 200` would fail every scan and
// `policy.maxQuantumVulnerable: -1` would fail clean ones with `0 > -1`.
// Advisory mode never exits non-zero, so there the error becomes a warning
// and the evaluation still runs.
func computePolicy(cfg config.Config, failOn string, results []findings.UnifiedFinding, scanResult output.ScanResult, ix *findingIndex, advisory bool) policyOutcome {
	out := policyOutcome{failOn: failOn, target: scanResult.Target}
	// Normalise the threshold so messages show the canonical value and an
	// invalid one is an error here rather than a silently skipped rule.
	if normalized, err := normalizeFailOn(failOn); err != nil {
		out.err = err
	} else {
		out.failOn = normalized
	}
	pol := cfg.Policy.ToPolicy(out.failOn)
	if out.err == nil {
		out.err = pol.Validate()
	}
	if out.err != nil && !advisory {
		return out
	}
	results, summary := policyInputs(results, scanResult)
	setAgilitySummary(&summary, scanResult)
	policyResult := policy.Evaluate(pol, results, scanResult.QRS, summary)
	out.violations = policyResult.Violations
	if pol.IsZero() {
		return out
	}
	out.verdict = &output.PolicyVerdict{
		Pass:       policyResult.Pass,
		Violations: make([]output.PolicyViolation, 0, len(policyResult.Violations)),
	}
	for _, v := range policyResult.Violations {
		pv := output.PolicyViolation{Rule: v.Rule, Severity: v.Severity, Message: v.Message, Advisory: v.Advisory}
		if f := v.Finding; f != nil {
			ref := ix.ref(f)
			pv.File, pv.Line, pv.Fingerprint = ref.path, f.Location.Line, ref.fingerprint
			switch {
			case f.Algorithm != nil:
				pv.Algorithm = f.Algorithm.Name
			case f.Dependency != nil:
				pv.Algorithm = f.Dependency.Library
			}
		}
		out.verdict.Violations = append(out.verdict.Violations, pv)
	}
	return out
}

// report prints the policy violations to w and returns the gate error:
// errFailOn when there are violations, or the validation error. In
// advisory mode every line carries an [ADVISORY] prefix, a validation
// error is a warning, and the result is always nil.
func (o policyOutcome) report(w io.Writer, advisory bool) error {
	if advisory {
		if o.err != nil {
			fmt.Fprintf(w, "WARNING: [ADVISORY] policy validation: %s\n", o.err)
		}
		if len(o.violations) > 0 {
			printPolicyViolations(w, "[ADVISORY] ", o.violations, o.failOn, o.target)
		}
		return nil
	}
	if o.err != nil {
		return o.err
	}
	if len(o.violations) > 0 {
		printPolicyViolations(w, "", o.violations, o.failOn, o.target)
		return errFailOn
	}
	return nil
}

// evaluatePolicy runs policy evaluation and returns errFailOn if violations are found.
func evaluatePolicy(cfg config.Config, failOn string, results []findings.UnifiedFinding, scanResult output.ScanResult) error {
	return computePolicy(cfg, failOn, results, scanResult, newFindingIndex(scanResult), false).report(os.Stderr, false)
}

// gateOutcome is the policy and compliance evaluation of one run: computed
// before the reports are written, so they can carry the verdicts, and
// printed after.
type gateOutcome struct {
	ciMode     string
	policy     policyOutcome
	compliance []complianceOutcome
}

// computeGates evaluates the policy and the compliance frameworks for
// ciMode without printing. inventory is everything the scan found; gated
// and gatedResult are the findings and result the gates apply to (see
// gatedView). Silent mode evaluates nothing.
func computeGates(ciMode string, cfg config.Config, failOn string, standards []string, inventory, gated []findings.UnifiedFinding, gatedResult output.ScanResult) gateOutcome {
	g := gateOutcome{ciMode: ciMode}
	if ciMode == "silent" {
		return g
	}
	ix := newFindingIndex(gatedResult)
	advisory := ciMode == "advisory"
	g.policy = computePolicy(cfg, failOn, gated, gatedResult, ix, advisory)
	g.compliance = computeCompliance(standards, inventory, gated, ix, complianceStrictEnabled())
	return g
}

// attach records the verdicts on scanResult for the report formats.
func (g gateOutcome) attach(scanResult *output.ScanResult) {
	scanResult.Policy = g.policy.verdict
	scanResult.Compliance = complianceVerdicts(g.compliance)
}

// report prints the verdicts to w and returns the gate error. Both
// evaluations are always printed, even when the policy already fails (both
// produce exit code 1). Advisory mode prints and returns nil; silent mode
// does neither.
func (g gateOutcome) report(w io.Writer) error {
	switch g.ciMode {
	case "silent":
		return nil
	case "advisory":
		_ = g.policy.report(w, true)
		_ = reportCompliance(w, g.compliance, true, "")
		return nil
	}
	policyErr := g.policy.report(w, false)
	complianceErr := reportCompliance(w, g.compliance, false, advisoryModeHint)
	if policyErr != nil {
		return policyErr
	}
	return complianceErr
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
	return reportCompliance(os.Stderr, computeCompliance(standards, inventory, results, nil, complianceStrictEnabled()), false, advisoryModeHint)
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
	_ = computePolicy(cfg, failOn, results, scanResult, newFindingIndex(scanResult), true).report(os.Stderr, true)
}

// evaluateComplianceAdvisory runs compliance evaluation in advisory mode: violations
// are printed to stderr with an [ADVISORY] prefix but always exit 0.
func evaluateComplianceAdvisory(standards []string, inventory, results []findings.UnifiedFinding) {
	_ = reportCompliance(os.Stderr, computeCompliance(standards, inventory, results, nil, complianceStrictEnabled()), true, "")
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
