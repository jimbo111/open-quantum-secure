package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// captureStderr runs fn with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	w.Close()
	os.Stderr = orig
	return <-done
}

func evalFinding(name, prim string, qr findings.QuantumRisk, hndl string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:    findings.Location{File: "/src/kex.go", Line: 7},
		Algorithm:   &findings.Algorithm{Name: name, Primitive: prim},
		QuantumRisk: qr,
		HNDLRisk:    hndl,
	}
}

// pureMLKEM is quantum-safe; BSI TR-02102 only *recommends* a hybrid, which
// the framework reports as a warn-level violation.
var pureMLKEM = evalFinding("ML-KEM-768", "kem", findings.QRSafe, "")

var classicalKEX = evalFinding("X25519", "key-agree", findings.QRVulnerable, "immediate")

// TestEvaluateCompliance_WarnOnlyDoesNotFail: advisories must not turn into a
// non-zero exit. Before the fix any violation, warn or error, returned
// errFailOn and printed FAIL.
func TestEvaluateCompliance_WarnOnlyDoesNotFail(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	var err error
	out := captureStderr(t, func() {
		err = evaluateCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM}, []findings.UnifiedFinding{pureMLKEM})
	})
	if err != nil {
		t.Errorf("warn-only compliance result must return nil, got %v", err)
	}
	if !strings.Contains(out, "BSI TR-02102 Compliance: PASS (1 warning)") {
		t.Errorf("expected PASS with a warnings count, got:\n%s", out)
	}
	if !strings.Contains(out, "WARN [bsi-hybrid-kem-required]") {
		t.Errorf("the advisory should still be printed, got:\n%s", out)
	}
	if strings.Contains(out, "FAIL") {
		t.Errorf("warn-only result must not print FAIL, got:\n%s", out)
	}
}

func TestEvaluateCompliance_ErrorFails(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	var err error
	out := captureStderr(t, func() {
		err = evaluateCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM, classicalKEX}, []findings.UnifiedFinding{pureMLKEM, classicalKEX})
	})
	if !errors.Is(err, errFailOn) {
		t.Errorf("an error-level violation must return errFailOn, got %v", err)
	}
	if !strings.Contains(out, "BSI TR-02102 Compliance: FAIL (1 violation, 1 warning)") {
		t.Errorf("expected FAIL with separate counts, got:\n%s", out)
	}
	if !strings.Contains(out, "[bsi-quantum-vulnerable]") || !strings.Contains(out, "WARN [bsi-hybrid-kem-required]") {
		t.Errorf("both the violation and the advisory should be printed, got:\n%s", out)
	}
}

func TestEvaluateCompliance_CleanPasses(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	hybrid := evalFinding("X25519MLKEM768", "key-agree", findings.QRSafe, "")
	var err error
	out := captureStderr(t, func() {
		err = evaluateCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{hybrid}, []findings.UnifiedFinding{hybrid})
	})
	if err != nil {
		t.Errorf("clean result must return nil, got %v", err)
	}
	if !strings.Contains(out, "BSI TR-02102 Compliance: PASS\n") {
		t.Errorf("expected plain PASS, got:\n%s", out)
	}
}

// TestEvaluateCompliance_StrictFailsOnWarnings covers the opt-in strict mode,
// through the flag variable and through the environment.
func TestEvaluateCompliance_StrictFailsOnWarnings(t *testing.T) {
	t.Run("flag", func(t *testing.T) {
		t.Setenv(complianceStrictEnv, "")
		complianceStrict = true
		defer func() { complianceStrict = false }()
		var err error
		out := captureStderr(t, func() {
			err = evaluateCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM}, []findings.UnifiedFinding{pureMLKEM})
		})
		if !errors.Is(err, errFailOn) {
			t.Errorf("strict mode: warnings must return errFailOn, got %v", err)
		}
		if !strings.Contains(out, "FAIL (1 warning, strict mode)") {
			t.Errorf("expected strict-mode FAIL line, got:\n%s", out)
		}
	})
	t.Run("env", func(t *testing.T) {
		t.Setenv(complianceStrictEnv, "1")
		var err error
		captureStderr(t, func() {
			err = evaluateCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM}, []findings.UnifiedFinding{pureMLKEM})
		})
		if !errors.Is(err, errFailOn) {
			t.Errorf("%s=1: warnings must return errFailOn, got %v", complianceStrictEnv, err)
		}
	})
}

func TestEvaluateComplianceAdvisory_WarnOnlyPrintsPass(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	out := captureStderr(t, func() {
		evaluateComplianceAdvisory([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM}, []findings.UnifiedFinding{pureMLKEM})
	})
	if !strings.Contains(out, "[ADVISORY] BSI TR-02102 Compliance: PASS (1 warning)") {
		t.Errorf("expected advisory PASS with a warnings count, got:\n%s", out)
	}
}

// TestValidateFailOn_CaseInsensitive: policy.Evaluate lowercases failOn, but
// the flag validator rejected "HIGH" before the scan ever started.
func TestValidateFailOn_CaseInsensitive(t *testing.T) {
	for _, in := range []string{"HIGH", "High", " high ", "Critical", "MEDIUM", "low", ""} {
		if err := validateFailOn(in); err != nil {
			t.Errorf("validateFailOn(%q) = %v, want nil", in, err)
		}
	}
	for _, in := range []string{"severe", "info", "hi gh"} {
		if err := validateFailOn(in); err == nil {
			t.Errorf("validateFailOn(%q) = nil, want error", in)
		}
	}
	got, err := normalizeFailOn(" HIGH ")
	if err != nil || got != "high" {
		t.Errorf("normalizeFailOn(\" HIGH \") = %q, %v; want \"high\", nil", got, err)
	}
	failOn := "HIGH"
	if err := normalizeFailOnInPlace(&failOn); err != nil || failOn != "high" {
		t.Errorf("normalizeFailOnInPlace wrote %q (err %v), want \"high\"", failOn, err)
	}
}

// TestEvaluatePolicy_FailOnUppercase: an uppercase threshold is enforced and
// the violation message shows the normalised value.
func TestEvaluatePolicy_FailOnUppercase(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Algorithm:   &findings.Algorithm{Name: "RSA-2048"},
		QuantumRisk: findings.QRVulnerable,
		Severity:    findings.SevHigh,
	}}
	var err error
	out := captureStderr(t, func() {
		err = evaluatePolicy(config.Config{}, "HIGH", ff, output.ScanResult{})
	})
	if !errors.Is(err, errFailOn) {
		t.Errorf("failOn=HIGH with a high finding must return errFailOn, got %v", err)
	}
	if !strings.Contains(out, "at or above high") {
		t.Errorf("message should show the normalised threshold, got:\n%s", out)
	}
}
