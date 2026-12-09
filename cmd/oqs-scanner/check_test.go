package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// runCommand executes the CLI in-process and returns what the command
// wrote to its stdout and stderr writers.
func runCommand(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	root := rootCmd()
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), errBuf.String(), err
}

// saveReport writes result as a JSON report, the way scan --format json
// does, and returns its path.
func saveReport(t *testing.T, name string, result output.ScanResult) string {
	t.Helper()
	var buf bytes.Buffer
	if err := output.WriteJSON(&buf, result); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writePolicy(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const rsaPolicyYAML = `rules:
  - id: rsa-under-3072
    advisory: NSA PP-26-4956
    match:
      algorithm: ['RSA*']
      keySizeBelow: 3072
  - id: no-p256-in-svc
    severity: medium
    match:
      curve: [P-256]
      path: ["svc/**"]
`

func TestCheck_PolicyOnSavedReport(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	_, ff, result := gateFixture(t)
	report := saveReport(t, "report.json", result)
	policyFile := writePolicy(t, rsaPolicyYAML)

	stdout, _, err := runCommand(t, "check", "--report", report, "--policy", policyFile)
	if !errors.Is(err, errFailOn) {
		t.Fatalf("check = %v, want errFailOn\n%s", err, stdout)
	}
	for _, s := range []string{
		"Report: " + report + ": 3 findings",
		"Policy: FAIL (2 violations)",
		"Policy violation [rule:rsa-under-3072]:",
		"svc/keys.go:13 RSA-2048 critical",
		"Policy violation [rule:no-p256-in-svc]:",
		"svc/keys.go:11 ECDSA high",
	} {
		if !strings.Contains(stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, stdout)
		}
	}

	// The verdict is the one the scan itself would have recorded.
	jsonOut, _, err := runCommand(t, "check", "--report", report, "--policy", policyFile, "--format", "json")
	if !errors.Is(err, errFailOn) {
		t.Fatalf("check --format json = %v", err)
	}
	var got checkResult
	if err := json.Unmarshal([]byte(jsonOut), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, jsonOut)
	}
	cfg := config.Config{}
	if err := applyPolicyFile(&cfg, policyFile); err != nil {
		t.Fatal(err)
	}
	atScan := computePolicy(cfg, "", ff, result, newFindingIndex(result), false)
	if got.Pass || got.Findings != 3 || got.Policy == nil || !reflect.DeepEqual(got.Policy, atScan.verdict) {
		t.Errorf("check verdict = %+v\nscan verdict  = %+v", got.Policy, atScan.verdict)
	}
	if got.Policy.Violations[0].Fingerprint != result.Fingerprints()[0] {
		t.Errorf("fingerprint = %q, want the report's %q", got.Policy.Violations[0].Fingerprint, result.Fingerprints()[0])
	}
}

func TestCheck_PassAndFailOn(t *testing.T) {
	_, _, result := gateFixture(t)
	report := saveReport(t, "report.json", result)

	// Nothing in the report is RSA below 1024 bits.
	policyFile := writePolicy(t, "rules:\n  - id: rsa-under-1024\n    match: {algorithm: ['RSA*'], keySizeBelow: 1024}\n")
	stdout, _, err := runCommand(t, "check", "--report", report, "--policy", policyFile)
	if err != nil || !strings.Contains(stdout, "Policy: PASS") {
		t.Errorf("check = %v\n%s", err, stdout)
	}

	stdout, _, err = runCommand(t, "check", "--report", report, "--fail-on", "CRITICAL")
	if !errors.Is(err, errFailOn) || !strings.Contains(stdout, "Policy violation [fail-on]: 1 finding at or above critical") {
		t.Errorf("--fail-on critical = %v\n%s", err, stdout)
	}

	// --fail-on overrides the policy file's failOn; the file's own applies otherwise.
	lowPolicy := writePolicy(t, "failOn: medium\n")
	stdout, _, _ = runCommand(t, "check", "--report", report, "--policy", lowPolicy)
	if !strings.Contains(stdout, "3 findings at or above medium") {
		t.Errorf("policy failOn not applied:\n%s", stdout)
	}
	stdout, _, _ = runCommand(t, "check", "--report", report, "--policy", lowPolicy, "--fail-on", "critical")
	if !strings.Contains(stdout, "1 finding at or above critical") {
		t.Errorf("--fail-on must override the policy file:\n%s", stdout)
	}
}

func TestCheck_Compliance(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	_, _, result := gateFixture(t)
	report := saveReport(t, "report.json", result)

	stdout, _, err := runCommand(t, "check", "--report", report, "--compliance", "us-eo-14412,nsa-pqc-immediate-actions")
	if !errors.Is(err, errFailOn) {
		t.Fatalf("check --compliance = %v\n%s", err, stdout)
	}
	for _, s := range []string{"NSA PQC Immediate Actions Compliance: FAIL", "(deploy/nginx.conf:3)", "Exit 1: nsa-pqc-immediate-actions FAIL"} {
		if !strings.Contains(stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, stdout)
		}
	}
	if strings.Contains(stdout, "--ci-mode") {
		t.Errorf("check has no --ci-mode to point at:\n%s", stdout)
	}

	jsonOut, stderr, err := runCommand(t, "check", "--report", report, "--compliance", "nsa-pqc-immediate-actions", "--format", "json")
	if !errors.Is(err, errFailOn) {
		t.Fatalf("check --format json = %v", err)
	}
	var got checkResult
	if err := json.Unmarshal([]byte(jsonOut), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, jsonOut)
	}
	if got.Pass || got.Policy != nil || len(got.Compliance) != 1 || got.Compliance[0].Pass || len(got.Compliance[0].Violations) == 0 {
		t.Errorf("result = %+v", got)
	}
	if !strings.Contains(stderr, "Compliance: FAIL") {
		t.Errorf("with --format json the summary goes to stderr:\n%s", stderr)
	}
}

// Findings in test files are not gated, as in the scan, unless the scan
// ran with --include-tests.
func TestCheck_GatesLikeTheScan(t *testing.T) {
	target, ff, _ := gateFixture(t)
	only := ff[:1]
	only[0].Location.File = filepath.Join(target, "svc", "keys_test.go")
	only[0].TestFile = true
	policyFile := writePolicy(t, rsaPolicyYAML)

	report := saveReport(t, "report.json", output.BuildResult("1.0.0", target, nil, only))
	if stdout, _, err := runCommand(t, "check", "--report", report, "--policy", policyFile); err != nil {
		t.Errorf("a test-file finding must not fail the check: %v\n%s", err, stdout)
	}

	only[0].CountNonProduction = true
	report = saveReport(t, "report.json", output.BuildResult("1.0.0", target, nil, only))
	if _, _, err := runCommand(t, "check", "--report", report, "--policy", policyFile); !errors.Is(err, errFailOn) {
		t.Errorf("a report written with --include-tests gates test files: %v", err)
	}
}

// For a report written with --baseline only the findings it marks as new
// are evaluated.
func TestCheck_BaselineReportGatesNewFindingsOnly(t *testing.T) {
	_, _, result := gateFixture(t)
	fps := result.Fingerprints()
	result.Baseline = &output.Baseline{Source: "main.json", Fingerprints: map[string]bool{fps[0]: true}}
	report := saveReport(t, "report.json", result)
	policyFile := writePolicy(t, rsaPolicyYAML)

	stdout, _, err := runCommand(t, "check", "--report", report, "--policy", policyFile)
	if !errors.Is(err, errFailOn) {
		t.Fatalf("check = %v\n%s", err, stdout)
	}
	if strings.Contains(stdout, "rule:rsa-under-3072") || !strings.Contains(stdout, "rule:no-p256-in-svc") {
		t.Errorf("only the new finding (ECDSA) is gated:\n%s", stdout)
	}
	if !strings.Contains(stdout, "2 findings new since it") {
		t.Errorf("stdout must say that a baseline narrowed the check:\n%s", stdout)
	}
}

func TestCheck_Errors(t *testing.T) {
	_, _, result := gateFixture(t)
	report := saveReport(t, "report.json", result)
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	future := write("future.json", strings.Replace(string(data), `"schemaVersion": "`+output.SchemaVersion+`"`, `"schemaVersion": "99"`, 1))

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no report", []string{"--fail-on", "high"}, "--report is required"},
		{"nothing to check", []string{"--report", report}, "nothing to check"},
		{"missing report", []string{"--report", filepath.Join(dir, "absent.json"), "--fail-on", "high"}, "--report:"},
		{"unsupported schema", []string{"--report", future, "--fail-on", "high"}, `unsupported schemaVersion "99"`},
		{"sarif", []string{"--report", write("r.sarif", `{"version":"2.1.0","runs":[]}`), "--fail-on", "high"}, "SARIF log"},
		{"not a report", []string{"--report", write("x.json", `{"a":1}`), "--fail-on", "high"}, "not an oqs-scanner JSON report"},
		{"other tool", []string{"--report", write("o.json", `{"schemaVersion":"2","tool":"other","findings":[]}`), "--fail-on", "high"}, `written by "other"`},
		{"not json", []string{"--report", write("x.txt", "hello"), "--fail-on", "high"}, "not a JSON report"},
		{"bad format", []string{"--report", report, "--fail-on", "high", "--format", "sarif"}, "--format must be table or json"},
		{"bad fail-on", []string{"--report", report, "--fail-on", "severe"}, "--fail-on must be one of"},
		{"bad framework", []string{"--report", report, "--compliance", "nope"}, "unknown framework ID"},
		{"bad policy", []string{"--report", report, "--policy", write("p.yaml", "rules:\n  - match: {algorithm: [RSA]}\n")}, "id is required"},
		{"unknown policy key", []string{"--report", report, "--policy", write("q.yaml", "failOn: high\nblockAlgorithms: [MD5]\n")}, "field blockAlgorithms not found"},
	}
	for _, tc := range cases {
		_, _, err := runCommand(t, append([]string{"check"}, tc.args...)...)
		if err == nil || errors.Is(err, errFailOn) || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
}

// The report's findings round-trip into what the gates need.
func TestParseSavedReport_GateInputs(t *testing.T) {
	_, ff, result := gateFixture(t)
	var buf bytes.Buffer
	if err := output.WriteJSON(&buf, result); err != nil {
		t.Fatal(err)
	}
	rep, err := parseSavedReport(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	inventory, gated, gatedResult, ix := rep.gateInputs()
	if len(inventory) != len(ff) || len(gated) != len(ff) {
		t.Fatalf("inventory %d, gated %d, want %d", len(inventory), len(gated), len(ff))
	}
	if inventory[0].Location.File != "svc/keys.go" || inventory[0].Algorithm.KeySize != 2048 || inventory[1].Algorithm.Curve != "P-256" {
		t.Errorf("inventory = %+v", inventory[:2])
	}
	if gatedResult.Summary != result.Summary || gatedResult.QRS == nil || gatedResult.QRS.Score != result.QRS.Score {
		t.Errorf("summary/QRS not carried over: %+v / %+v", gatedResult.Summary, gatedResult.QRS)
	}
	ref := ix.ref(&inventory[0])
	if ref.path != "svc/keys.go" || ref.fingerprint != result.Fingerprints()[0] {
		t.Errorf("ref = %+v", ref)
	}
	var none findings.UnifiedFinding
	none.Location.File = "elsewhere.go"
	if r := ix.ref(&none); r.path != "elsewhere.go" || r.fingerprint != "" {
		t.Errorf("unknown finding ref = %+v", r)
	}
}
