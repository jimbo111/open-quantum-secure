package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/policy"
)

// testRules returns one valid rule with the given id.
func testRules(t *testing.T, id string) []policy.Rule {
	t.Helper()
	pc, err := ParsePolicy([]byte("rules:\n  - id: " + id + "\n    match:\n      algorithm: [RSA]\n"))
	if err != nil {
		t.Fatal(err)
	}
	return pc.Rules
}

func writePolicyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadPolicyFile_Valid(t *testing.T) {
	path := writePolicyFile(t, `
failOn: critical
blockedAlgorithms: ["MD5"]
rules:
  - id: rsa-under-3072
    advisory: NSA PP-26-4956
    severity: critical
    match:
      algorithm: ["RSA*"]
      keySizeBelow: 3072
  - id: no-p256-in-payments
    message: P-256 is being retired in the payment path
    match:
      curve: [P-256]
      path: ["services/payments/**"]
      quantumRisk: [quantum-vulnerable]
      primitive: [signature]
      source: [astgrep]
`)
	pc, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	if pc.FailOn != "critical" || len(pc.BlockedAlgorithms) != 1 || len(pc.Rules) != 2 {
		t.Fatalf("policy = %+v", pc)
	}
	r := pc.Rules[0]
	if r.ID != "rsa-under-3072" || r.Advisory != "NSA PP-26-4956" || r.Severity != "critical" ||
		r.Match.KeySizeBelow != 3072 || len(r.Match.Algorithm) != 1 || r.Match.Algorithm[0] != "RSA*" {
		t.Errorf("rule 0 = %+v", r)
	}
	if m := pc.Rules[1].Match; len(m.Curve) != 1 || len(m.Path) != 1 || len(m.QuantumRisk) != 1 || len(m.Primitive) != 1 || len(m.Source) != 1 {
		t.Errorf("rule 1 match = %+v", m)
	}

	pol := pc.ToPolicy("high")
	if pol.FailOn != "high" || len(pol.Rules) != 2 || len(pol.BlockedAlgorithms) != 1 {
		t.Errorf("ToPolicy = %+v", pol)
	}
}

func TestLoadPolicyFile_Errors(t *testing.T) {
	cases := []struct {
		name, content, wantErr string
	}{
		{"unknown top-level key", "failOn: high\nblockedAlgorithm: [MD5]\n", "field blockedAlgorithm not found"},
		{"unknown rule key", "rules:\n  - id: a\n    matches:\n      algorithm: [RSA]\n", "field matches not found"},
		{"unknown match key", "rules:\n  - id: a\n    match:\n      keySizeUnder: 3072\n", "field keySizeUnder not found"},
		{"rule without id", "rules:\n  - match:\n      algorithm: [RSA]\n", "policy.rules[0]: id is required"},
		{"duplicate id", "rules:\n  - {id: a, match: {algorithm: [RSA]}}\n  - {id: a, match: {algorithm: [DSA]}}\n", "duplicate id"},
		{"empty match", "rules:\n  - id: a\n", "match is empty"},
		{"bad severity", "rules:\n  - {id: a, severity: urgent, match: {algorithm: [RSA]}}\n", "severity must be one of"},
		{"bad failOn", "failOn: sever\n", "policy.failOn must be one of"},
		{"minQRS out of range", "minQRS: 200\n", "policy.minQRS must be in [0, 100]"},
		{"policy wrapper", "policy:\n  failOn: high\n", `without a "policy:" wrapper`},
		{"empty file", "", "no policy found"},
		{"comments only", "# nothing yet\n", "no policy found"},
		{"not yaml mapping", "- a\n- b\n", "cannot unmarshal"},
	}
	for _, tc := range cases {
		path := writePolicyFile(t, tc.content)
		_, err := LoadPolicyFile(path)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
			continue
		}
		if !strings.Contains(err.Error(), path) {
			t.Errorf("%s: error %q does not name the file", tc.name, err)
		}
	}
}

func TestLoadPolicyFile_MissingAndDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadPolicyFile(filepath.Join(dir, "absent.yaml")); err == nil || !strings.Contains(err.Error(), "read policy file") {
		t.Errorf("missing file: %v", err)
	}
	if _, err := LoadPolicyFile(dir); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("directory: %v", err)
	}
}

// The project config accepts the same rules under "policy:" and still
// rejects unknown keys there.
func TestProjectConfig_PolicyRules(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, ".oqs-scanner.yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy:\n  rules:\n    - id: rsa-under-3072\n      match:\n        algorithm: [\"RSA*\"]\n        keySizeBelow: 3072\n")
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Policy.Rules) != 1 || cfg.Policy.Rules[0].Match.KeySizeBelow != 3072 {
		t.Errorf("rules = %+v", cfg.Policy.Rules)
	}

	write("policy:\n  rules:\n    - id: a\n      match:\n        algorithms: [RSA]\n")
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "field algorithms not found") {
		t.Errorf("unknown rule key must be rejected, got %v", err)
	}
}

func TestMergeConfigs_PolicyRules(t *testing.T) {
	global := Config{Policy: PolicyConfig{Rules: testRules(t, "a")}}
	if got := MergeConfigs(global, Config{}).Policy.Rules; len(got) != 1 || got[0].ID != "a" {
		t.Errorf("global rules must survive an unset project policy: %+v", got)
	}
	project := Config{Policy: PolicyConfig{Rules: testRules(t, "b")}}
	if got := MergeConfigs(global, project).Policy.Rules; len(got) != 1 || got[0].ID != "b" {
		t.Errorf("project rules must replace global rules: %+v", got)
	}
}
