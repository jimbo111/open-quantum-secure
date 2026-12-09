package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// TestValidateEngineNames_KnownPasses asserts validation accepts any known
// engine name (matching the orchestrator's e.Name() canonical form).
func TestValidateEngineNames_KnownPasses(t *testing.T) {
	known := []string{"cipherscope", "cryptoscan", "astgrep", "tls-probe", "binary-scanner"}
	cases := [][]string{
		{},
		{"cipherscope"},
		{"cipherscope", "cryptoscan"},
		{"tls-probe"},
		{"binary-scanner", "astgrep", "cryptoscan"},
	}
	for _, names := range cases {
		if err := validateEngineNames(known, names); err != nil {
			t.Errorf("validateEngineNames(%v) returned error: %v", names, err)
		}
	}
}

// TestValidateEngineNames_TypoRejected asserts a typo'd engine name yields
// a clear error that includes the bad name AND the valid set. Without this
// check, the orchestrator silently filters to zero engines and the scan
// fails with the misleading "no scanner engines found" message.
func TestValidateEngineNames_TypoRejected(t *testing.T) {
	known := []string{"cipherscope", "cryptoscan", "tls-probe"}
	cases := []struct {
		name  string
		names []string
		want  string // substring expected in error
	}{
		{"single typo", []string{"cipherscop"}, "cipherscop"},
		{"mixed valid + typo", []string{"cipherscope", "cypto-scan"}, "cypto-scan"},
		{"two typos", []string{"foo", "bar"}, "foo, bar"},
		{"case-sensitive — Cipherscope != cipherscope", []string{"Cipherscope"}, "Cipherscope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEngineNames(known, tc.names)
			if err == nil {
				t.Fatalf("validateEngineNames(%v) returned nil, want error", tc.names)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
			// Sanity: the error should also list the available set.
			if !strings.Contains(err.Error(), "cipherscope") {
				t.Errorf("error should list available engines, got %q", err.Error())
			}
		})
	}
}

// TestValidateEngineNames_EmptyIsNoop confirms that an empty --engine list
// (the default) does not error — orchestrator interprets this as "use all".
func TestValidateEngineNames_EmptyIsNoop(t *testing.T) {
	if err := validateEngineNames([]string{"cipherscope"}, nil); err != nil {
		t.Errorf("nil names: %v", err)
	}
	if err := validateEngineNames([]string{"cipherscope"}, []string{}); err != nil {
		t.Errorf("empty slice: %v", err)
	}
}

// TestValidateImpactMaxHops covers the bounds applied to --impact-max-hops.
// 0 must pass (means "use default"); negative must fail with a clear hint;
// huge values must fail to prevent typos like 10000 from allocating a
// large ForwardEdges slice.
func TestValidateImpactMaxHops(t *testing.T) {
	cases := []struct {
		name    string
		hops    int
		wantErr bool
		errSub  string
	}{
		{"default (0)", 0, false, ""},
		{"small positive", 5, false, ""},
		{"at max", maxImpactMaxHops, false, ""},
		{"just above max", maxImpactMaxHops + 1, true, "exceeds the maximum"},
		{"negative one", -1, true, ">= 0"},
		{"large negative", -100, true, ">= 0"},
		{"absurd positive", 1_000_000, true, "exceeds the maximum"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateImpactMaxHops(tc.hops)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("hops=%d: expected error, got nil", tc.hops)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Errorf("hops=%d: error %q does not contain %q",
						tc.hops, err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Errorf("hops=%d: unexpected error: %v", tc.hops, err)
			}
		})
	}
}

func TestApplyPolicyFile(t *testing.T) {
	// No --policy: the configured policy is left alone.
	cfg := config.Config{Policy: config.PolicyConfig{FailOn: "low", BlockedAlgorithms: []string{"MD5"}}}
	if err := applyPolicyFile(&cfg, ""); err != nil || cfg.Policy.FailOn != "low" {
		t.Fatalf("no --policy: %v, %+v", err, cfg.Policy)
	}

	// --policy replaces the whole policy, not just the keys it sets.
	path := writePolicy(t, rsaPolicyYAML)
	if err := applyPolicyFile(&cfg, path); err != nil {
		t.Fatalf("applyPolicyFile: %v", err)
	}
	if cfg.Policy.FailOn != "" || cfg.Policy.BlockedAlgorithms != nil || len(cfg.Policy.Rules) != 2 {
		t.Errorf("policy after --policy = %+v", cfg.Policy)
	}

	for name, tc := range map[string]struct{ file, want string }{
		"url":         {"https://example.com/policy.yaml", "is not a local file"},
		"missing":     {filepath.Join(t.TempDir(), "absent.yaml"), "--policy: read policy file"},
		"unknown key": {writePolicy(t, "failOn: high\nblockAlgorithms: [MD5]\n"), "field blockAlgorithms not found"},
		"no rule id":  {writePolicy(t, "rules:\n  - match: {algorithm: [RSA]}\n"), "policy.rules[0]: id is required"},
	} {
		before := cfg.Policy
		err := applyPolicyFile(&cfg, tc.file)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to contain %q", name, err, tc.want)
		}
		if len(cfg.Policy.Rules) != len(before.Rules) {
			t.Errorf("%s: a rejected policy file must leave the policy unchanged", name)
		}
	}
}

func TestPolicyFlag_RegisteredOnScanDiffAndCheck(t *testing.T) {
	for _, cmd := range []*cobra.Command{scanCmd(), diffCmd(), checkCmd()} {
		f := cmd.Flags().Lookup("policy")
		if f == nil {
			t.Errorf("%s has no --policy flag", cmd.Name())
			continue
		}
		if !strings.Contains(f.Usage, "--no-config") {
			t.Errorf("%s --policy help should say it applies with --no-config: %q", cmd.Name(), f.Usage)
		}
	}
}

func TestPolicySkipFiles(t *testing.T) {
	if got := policySkipFiles(""); got != nil {
		t.Errorf("no policy file: %v", got)
	}
	got := policySkipFiles("policy.yaml")
	if len(got) != 1 || !filepath.IsAbs(got[0]) || filepath.Base(got[0]) != "policy.yaml" {
		t.Errorf("policySkipFiles = %v", got)
	}
}

// End to end: a centrally supplied policy file gates a scan that ignores
// the repository's own config, and the JSON report records the verdicts.
func TestScan_PolicyFileEndToEnd(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "deploy/nginx.conf", legacyNginxFixture)
	// The repository tries to switch the gate off; --no-config ignores it
	// and --policy does not depend on it.
	writeFixture(t, dir, ".oqs-scanner.yaml", "policy:\n  failOn: \"\"\n")
	policyFile := writePolicy(t, `rules:
  - id: no-legacy-tls
    advisory: NSA PP-26-4956 action 2
    severity: critical
    match:
      algorithm: ["TLSv1", "TLSv1.0", "TLSv1.1", "TLS 1.0"]
      path: ["deploy/**"]
`)
	report := filepath.Join(t.TempDir(), "report.json")
	base := []string{"scan", "--path", dir, "--no-config", "--engine", "config-scanner", "--quiet",
		"--policy", policyFile, "--compliance", "us-eo-14412,nsa-pqc-immediate-actions",
		"--format", "json", "--output", report}

	code, _, stderr := runScanner(t, dir, nil, base...)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "Policy violation [rule:no-legacy-tls]") || !strings.Contains(stderr, "deploy/nginx.conf:") {
		t.Errorf("stderr lacks the rule violation:\n%s", stderr)
	}

	var doc struct {
		Policy     *output.PolicyVerdict      `json:"policy"`
		Compliance []output.ComplianceVerdict `json:"compliance"`
		Findings   []struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"findings"`
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("report: %v", err)
	}
	if doc.Policy == nil || doc.Policy.Pass || len(doc.Policy.Violations) == 0 {
		t.Fatalf("policy verdict = %+v", doc.Policy)
	}
	fps := map[string]bool{}
	for _, f := range doc.Findings {
		fps[f.Fingerprint] = true
	}
	for _, v := range doc.Policy.Violations {
		if v.Rule != "rule:no-legacy-tls" || v.Severity != "critical" || v.Advisory != "NSA PP-26-4956 action 2" ||
			v.File != "deploy/nginx.conf" || v.Line == 0 || !fps[v.Fingerprint] {
			t.Errorf("violation = %+v", v)
		}
	}
	if len(doc.Compliance) != 2 || doc.Compliance[0].Framework != "us-eo-14412" || doc.Compliance[1].Framework != "nsa-pqc-immediate-actions" {
		t.Fatalf("compliance verdicts = %+v", doc.Compliance)
	}
	if nsa := doc.Compliance[1]; nsa.Pass || len(nsa.Violations) == 0 || nsa.Violations[0].File != "deploy/nginx.conf" {
		t.Errorf("NSA verdict = %+v", nsa)
	}

	// Advisory mode records the same verdicts and exits 0; silent mode
	// evaluates nothing.
	code, _, stderr = runScanner(t, dir, nil, append(base, "--ci-mode", "advisory")...)
	if code != 0 || !strings.Contains(stderr, "[ADVISORY] Policy violation [rule:no-legacy-tls]") {
		t.Errorf("advisory: exit %d\n%s", code, stderr)
	}
	code, _, stderr = runScanner(t, dir, nil, append(base, "--ci-mode", "silent")...)
	if code != 0 || strings.Contains(stderr, "Policy violation") {
		t.Errorf("silent: exit %d\n%s", code, stderr)
	}
	data, _ = os.ReadFile(report)
	if strings.Contains(string(data), `"policy"`) || strings.Contains(string(data), `"compliance"`) {
		t.Error("silent mode evaluates nothing, so the report must carry no verdicts")
	}

	// The saved report can be re-checked without scanning.
	code, _, stderr = runScanner(t, dir, nil, append(base, "--ci-mode", "advisory")...)
	if code != 0 {
		t.Fatalf("advisory rerun: exit %d\n%s", code, stderr)
	}
	code, stdout, stderr := runScanner(t, t.TempDir(), []string{"PATH="}, "check", "--report", report, "--policy", policyFile)
	if code != 1 || !strings.Contains(stdout, "Policy violation [rule:no-legacy-tls]") {
		t.Errorf("check: exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}

	// A broken policy file stops the run before anything is scanned.
	bad := writePolicy(t, "rules:\n  - id: a\n    match: {keysizeBelow: 3072}\n")
	code, _, stderr = runScanner(t, dir, nil, "scan", "--path", dir, "--no-config", "--policy", bad)
	if code != 2 || !strings.Contains(stderr, "field keysizeBelow not found") {
		t.Errorf("bad policy: exit %d\n%s", code, stderr)
	}
}
