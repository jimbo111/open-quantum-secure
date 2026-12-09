package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

type scopeScan struct {
	Summary struct {
		TotalFindings int `json:"totalFindings"`
	} `json:"summary"`
	QRS struct {
		Score int    `json:"score"`
		Grade string `json:"grade"`
	} `json:"quantumReadinessScore"`
	Findings []struct {
		Location struct {
			File string `json:"file"`
		} `json:"location"`
		TestFile bool `json:"testFile"`
	} `json:"findings"`
}

func runScopeScan(t *testing.T, args ...string) (scopeScan, error) {
	t.Helper()
	stdout, stderr, err := runRoot(t, append([]string{"scan", "--no-config", "--format", "json"}, args...)...)
	var res scopeScan
	if jsonErr := json.Unmarshal([]byte(stdout), &res); jsonErr != nil {
		t.Fatalf("scan output is not JSON: %v\nstdout:\n%s\nstderr:\n%s", jsonErr, stdout, stderr)
	}
	return res, err
}

// Crypto that only appears in test code is reported, but it neither lowers
// the readiness score nor fails the build — unless --include-tests is given.
func TestScan_TestOnlyFindingsDoNotGate(t *testing.T) {
	noExternalEngines(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "testdata", "app.yaml"), "tls:\n  key_algorithm: RSA-2048\n")

	res, err := runScopeScan(t, "--path", dir, "--fail-on", "high")
	if err != nil {
		t.Fatalf("--fail-on high with a test-only finding: %v (exit %d), want success", err, exitCodeFor(err))
	}
	if len(res.Findings) != 1 || !res.Findings[0].TestFile {
		t.Fatalf("the finding must still be reported and marked as test code: %+v", res.Findings)
	}
	if res.QRS.Score != 100 {
		t.Errorf("QRS = %d (%s), want 100", res.QRS.Score, res.QRS.Grade)
	}

	res, err = runScopeScan(t, "--path", dir, "--fail-on", "high", "--include-tests")
	if !errors.Is(err, errFailOn) || exitCodeFor(err) != 1 {
		t.Fatalf("--include-tests: err = %v, want errFailOn / exit 1", err)
	}
	if res.QRS.Score >= 100 {
		t.Errorf("--include-tests: QRS = %d, want below 100", res.QRS.Score)
	}

	// The same setting in production code gates as before.
	prod := t.TempDir()
	writeFile(t, filepath.Join(prod, "deploy", "app.yaml"), "tls:\n  key_algorithm: RSA-2048\n")
	res, err = runScopeScan(t, "--path", prod, "--fail-on", "high")
	if !errors.Is(err, errFailOn) {
		t.Fatalf("production finding: err = %v, want errFailOn", err)
	}
	if res.QRS.Score >= 100 {
		t.Errorf("production finding: QRS = %d, want below 100", res.QRS.Score)
	}
}

// The case from the field: one rsa.GenerateKey call in a _test.go file.
// Needs a real ast-grep binary.
func TestE2E_GoTestFileDoesNotGate(t *testing.T) {
	if os.Getenv("OQS_ASTGREP_E2E") != "1" {
		t.Skip("set OQS_ASTGREP_E2E=1 to run against a real ast-grep binary")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/x\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "x_test.go"), `package x

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestKey(t *testing.T) {
	if _, err := rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
}
`)
	res, err := runScopeScan(t, "--path", dir, "--fail-on", "high", "--engine", "astgrep")
	if err != nil {
		t.Fatalf("default: %v (exit %d), want exit 0", err, exitCodeFor(err))
	}
	if len(res.Findings) == 0 {
		t.Fatal("the finding in x_test.go must still be reported")
	}
	if res.QRS.Score != 100 {
		t.Errorf("QRS = %d, want 100", res.QRS.Score)
	}
	_, err = runScopeScan(t, "--path", dir, "--fail-on", "high", "--engine", "astgrep", "--include-tests")
	if !errors.Is(err, errFailOn) || exitCodeFor(err) != 1 {
		t.Fatalf("--include-tests: err = %v, want errFailOn / exit 1", err)
	}
}

func TestPolicyInputs_DropsNonProduction(t *testing.T) {
	mk := func(file string, test, generated, count bool, risk findings.QuantumRisk) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location:           findings.Location{File: file},
			Algorithm:          &findings.Algorithm{Name: "RSA-2048"},
			Severity:           findings.SevHigh,
			QuantumRisk:        risk,
			TestFile:           test,
			GeneratedFile:      generated,
			CountNonProduction: count,
		}
	}
	ff := []findings.UnifiedFinding{
		mk("a.go", false, false, false, findings.QRVulnerable),
		mk("a_test.go", true, false, false, findings.QRVulnerable),
		mk("a.pb.go", false, true, false, findings.QRVulnerable),
		mk("b_test.go", true, false, false, findings.QRSafe),
	}
	sr := output.ScanResult{}
	sr.Summary.QuantumVulnerable, sr.Summary.QuantumSafe = 3, 1

	kept, sum := policyInputs(ff, sr)
	if len(kept) != 1 || kept[0].Location.File != "a.go" {
		t.Errorf("kept = %+v, want only a.go", kept)
	}
	if sum.QuantumVulnerable != 1 || sum.QuantumSafe != 0 {
		t.Errorf("summary = %+v, want 1 vulnerable, 0 safe", sum)
	}

	// maxQuantumVulnerable counts production findings only.
	zero := 0
	cfg := config.Config{}
	cfg.Policy.MaxQuantumVulnerable = &zero
	testOnly := ff[1:]
	sr.Summary.QuantumVulnerable = 2
	if err := evaluatePolicy(cfg, "high", testOnly, sr); err != nil {
		t.Errorf("test-only findings tripped the policy: %v", err)
	}

	// --include-tests marks every finding as counting.
	for i := range testOnly {
		testOnly[i].CountNonProduction = true
	}
	kept, sum = policyInputs(testOnly, sr)
	if len(kept) != 3 || sum.QuantumVulnerable != 2 {
		t.Errorf("with CountNonProduction: kept %d, summary %+v", len(kept), sum)
	}
	if err := evaluatePolicy(cfg, "high", testOnly, sr); !errors.Is(err, errFailOn) {
		t.Errorf("with CountNonProduction: err = %v, want errFailOn", err)
	}
}

// A dependency's capability list (no call shown in the code) and uses the
// code declares non-security are left out of the policy gates, as they are
// of compliance: an advisory rule or maxQuantumVulnerable must not fail a
// build on them.
func TestPolicyInputs_DropsCapabilityOnlyAndNonSecurity(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "main.go"}, Algorithm: &findings.Algorithm{Name: "RSA"}, QuantumRisk: findings.QRVulnerable},
		{Location: findings.Location{File: "go.mod"}, Algorithm: &findings.Algorithm{Name: "ECDSA"}, QuantumRisk: findings.QRVulnerable, CapabilityOnly: true},
		{Location: findings.Location{File: "cache.py"}, Algorithm: &findings.Algorithm{Name: "MD5"}, QuantumRisk: findings.QRDeprecated, NonSecurityUse: true},
	}
	sr := output.ScanResult{}
	sr.Summary.QuantumVulnerable = 2
	kept, sum := policyInputs(ff, sr)
	if len(kept) != 1 || kept[0].Location.File != "main.go" {
		t.Errorf("kept = %+v, want only main.go", kept)
	}
	if sum.QuantumVulnerable != 1 {
		t.Errorf("QuantumVulnerable = %d, want 1 (capability-only finding not counted)", sum.QuantumVulnerable)
	}
}
