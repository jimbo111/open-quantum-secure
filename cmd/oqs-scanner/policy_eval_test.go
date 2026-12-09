package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/policy"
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

// gateFixture is a small scan result under an absolute target, as scan
// builds it: an RSA-2048 key, an ECDSA P-256 key and TLS 1.2 in a config.
func gateFixture(t *testing.T) (target string, ff []findings.UnifiedFinding, result output.ScanResult) {
	t.Helper()
	target = t.TempDir()
	ff = []findings.UnifiedFinding{
		{
			Location:     findings.Location{File: filepath.Join(target, "svc", "keys.go"), Line: 13},
			Algorithm:    &findings.Algorithm{Name: "RSA-2048", Primitive: "pke", KeySize: 2048},
			SourceEngine: "astgrep", QuantumRisk: findings.QRVulnerable, Severity: findings.SevCritical, HNDLRisk: "immediate",
		},
		{
			Location:     findings.Location{File: filepath.Join(target, "svc", "keys.go"), Line: 11},
			Algorithm:    &findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "P-256"},
			SourceEngine: "astgrep", QuantumRisk: findings.QRVulnerable, Severity: findings.SevHigh,
		},
		{
			Location:     findings.Location{File: filepath.Join(target, "deploy", "nginx.conf"), Line: 3},
			Algorithm:    &findings.Algorithm{Name: "TLSv1.2", Primitive: "protocol"},
			SourceEngine: "config-scanner", QuantumRisk: findings.QRVulnerable, Severity: findings.SevMedium,
		},
	}
	return target, ff, output.BuildResult("1.0.0", target, []string{"astgrep", "config-scanner"}, ff)
}

func rulesConfig(rules ...policy.Rule) config.Config {
	return config.Config{Policy: config.PolicyConfig{Rules: rules}}
}

var rsaUnder3072 = policy.Rule{
	ID: "rsa-under-3072", Advisory: "NSA PP-26-4956",
	Match: policy.Match{Algorithm: []string{"RSA*"}, KeySizeBelow: 3072},
}

func TestComputePolicy_VerdictIdentifiesFindings(t *testing.T) {
	_, ff, result := gateFixture(t)
	cfg := rulesConfig(rsaUnder3072, policy.Rule{ID: "no-p256", Severity: "medium", Match: policy.Match{Curve: []string{"P-256"}}})

	out := computePolicy(cfg, "", ff, result, newFindingIndex(result), false)
	if out.err != nil {
		t.Fatalf("computePolicy: %v", out.err)
	}
	if out.verdict == nil || out.verdict.Pass || len(out.verdict.Violations) != 2 {
		t.Fatalf("verdict = %+v", out.verdict)
	}
	fps := result.Fingerprints()
	want := []output.PolicyViolation{
		{
			Rule: "rule:rsa-under-3072", Severity: "high", Advisory: "NSA PP-26-4956",
			Message: `RSA-2048 (2048-bit) is not allowed by policy rule "rsa-under-3072" (NSA PP-26-4956)`,
			File:    "svc/keys.go", Line: 13, Algorithm: "RSA-2048", Fingerprint: fps[0],
		},
		{
			Rule: "rule:no-p256", Severity: "medium",
			Message: `ECDSA (curve P-256) is not allowed by policy rule "no-p256"`,
			File:    "svc/keys.go", Line: 11, Algorithm: "ECDSA", Fingerprint: fps[1],
		},
	}
	for i := range want {
		if out.verdict.Violations[i] != want[i] {
			t.Errorf("violation %d = %+v\nwant %+v", i, out.verdict.Violations[i], want[i])
		}
	}

	// The report step prints the same violations and gates.
	var buf strings.Builder
	if err := out.report(&buf, false); !errors.Is(err, errFailOn) {
		t.Errorf("report = %v, want errFailOn", err)
	}
	for _, s := range []string{"Policy violation [rule:rsa-under-3072]:", "svc/keys.go:13 RSA-2048 critical", "Policy violation [rule:no-p256]:"} {
		if !strings.Contains(buf.String(), s) {
			t.Errorf("report output lacks %q:\n%s", s, buf.String())
		}
	}
	buf.Reset()
	if err := out.report(&buf, true); err != nil || !strings.Contains(buf.String(), "[ADVISORY] Policy violation [rule:rsa-under-3072]") {
		t.Errorf("advisory report = %v:\n%s", err, buf.String())
	}
}

func TestComputePolicy_NoPolicyNoVerdict(t *testing.T) {
	_, ff, result := gateFixture(t)
	out := computePolicy(config.Config{}, "", ff, result, newFindingIndex(result), false)
	if out.verdict != nil || out.err != nil || len(out.violations) != 0 {
		t.Errorf("no policy must give no verdict: %+v", out)
	}
	pass := computePolicy(config.Config{}, "critical", ff[1:], result, newFindingIndex(result), false)
	if pass.verdict == nil || !pass.verdict.Pass || len(pass.verdict.Violations) != 0 {
		t.Errorf("a satisfied threshold must give a passing verdict: %+v", pass.verdict)
	}
}

// An aggregate violation (min-qrs) has no finding behind it.
func TestComputePolicy_AggregateViolation(t *testing.T) {
	_, ff, result := gateFixture(t)
	out := computePolicy(config.Config{Policy: config.PolicyConfig{MinQRS: 100}}, "", ff, result, newFindingIndex(result), false)
	if out.verdict == nil || len(out.verdict.Violations) != 1 {
		t.Fatalf("verdict = %+v", out.verdict)
	}
	v := out.verdict.Violations[0]
	if v.Rule != "min-qrs" || v.File != "" || v.Line != 0 || v.Fingerprint != "" || v.Algorithm != "" {
		t.Errorf("aggregate violation = %+v", v)
	}
}

func TestComputePolicy_InvalidPolicy(t *testing.T) {
	_, ff, result := gateFixture(t)
	cfg := rulesConfig(policy.Rule{Match: policy.Match{Algorithm: []string{"RSA*"}}}) // no id

	blocking := computePolicy(cfg, "", ff, result, nil, false)
	if blocking.err == nil || blocking.verdict != nil {
		t.Fatalf("blocking: err = %v, verdict = %+v", blocking.err, blocking.verdict)
	}
	var buf strings.Builder
	if err := blocking.report(&buf, false); err == nil || errors.Is(err, errFailOn) || !strings.Contains(err.Error(), "id is required") {
		t.Errorf("an invalid policy is an error, not a policy verdict: %v", err)
	}

	advisory := computePolicy(cfg, "", ff, result, nil, true)
	buf.Reset()
	if err := advisory.report(&buf, true); err != nil || !strings.Contains(buf.String(), "WARNING: [ADVISORY] policy validation:") {
		t.Errorf("advisory report = %v:\n%s", err, buf.String())
	}
}

func TestPrintPolicyViolations_UserRuleIsOneMessage(t *testing.T) {
	target, ff, result := gateFixture(t)
	ff[1].Algorithm = &findings.Algorithm{Name: "RSA-1024", KeySize: 1024}
	out := computePolicy(rulesConfig(rsaUnder3072), "", ff, result, nil, false)
	var buf strings.Builder
	printPolicyViolations(&buf, "", out.violations, "", target)
	got := buf.String()
	if strings.Count(got, "Policy violation [rule:rsa-under-3072]") != 1 {
		t.Errorf("one rule must print one message:\n%s", got)
	}
	for _, s := range []string{"2 findings not allowed by this rule (NSA PP-26-4956):", "svc/keys.go:13 RSA-2048", "svc/keys.go:11 RSA-1024"} {
		if !strings.Contains(got, s) {
			t.Errorf("output lacks %q:\n%s", s, got)
		}
	}
}

func TestComputeCompliance_VerdictAndConsole(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	_, ff, result := gateFixture(t)
	outcomes := computeCompliance([]string{"us-eo-14412", "nsa-pqc-immediate-actions"}, ff, ff, newFindingIndex(result), false)
	verdicts := complianceVerdicts(outcomes)
	if len(verdicts) != 2 || verdicts[0].Framework != "us-eo-14412" || verdicts[1].Framework != "nsa-pqc-immediate-actions" {
		t.Fatalf("verdicts = %+v", verdicts)
	}
	nsa := verdicts[1]
	if nsa.Pass || nsa.Name != "NSA PQC Immediate Actions" || nsa.Strict || len(nsa.Violations) == 0 {
		t.Fatalf("NSA verdict = %+v", nsa)
	}
	var tls *output.ComplianceItem
	for i := range nsa.Violations {
		if nsa.Violations[i].Algorithm == "TLSv1.2" {
			tls = &nsa.Violations[i]
		}
	}
	if tls == nil || tls.File != "deploy/nginx.conf" || tls.Line != 3 || tls.Rule == "" || tls.Message == "" {
		t.Fatalf("TLS 1.2 violation = %+v (all: %+v)", tls, nsa.Violations)
	}
	// Every located item points at a finding that carries its algorithm.
	for _, v := range verdicts {
		for _, it := range append(append([]output.ComplianceItem{}, v.Violations...), v.Warnings...) {
			if it.File == "" {
				continue
			}
			found := false
			for _, e := range result.Entries() {
				if e.Path == it.File && e.Finding.Location.Line == it.Line && e.Finding.Algorithm.Name == it.Algorithm {
					found = true
				}
			}
			if !found {
				t.Errorf("%s item %+v points at no finding of that algorithm", v.Framework, it)
			}
		}
	}

	var buf strings.Builder
	err := reportCompliance(&buf, outcomes, false, advisoryModeHint)
	if !errors.Is(err, errFailOn) {
		t.Errorf("reportCompliance = %v, want errFailOn", err)
	}
	got := buf.String()
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "  FAIL [") && !strings.HasPrefix(line, "  WARN [") {
			t.Errorf("item line without a FAIL/WARN tag: %q", line)
		}
	}
	if !strings.Contains(got, "  FAIL ["+tls.Rule+"]") || !strings.Contains(got, "(deploy/nginx.conf:3)") {
		t.Errorf("violation line must carry the FAIL tag and the target-relative location:\n%s", got)
	}
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "Exit 1: nsa-pqc-immediate-actions FAIL (") || !strings.HasSuffix(last, advisoryModeHint) {
		t.Errorf("gate summary = %q", last)
	}
	if strings.Contains(last, "us-eo-14412") && verdicts[0].Pass {
		t.Errorf("gate summary names a framework that passed: %q", last)
	}

	// Advisory mode: same lines with the prefix, no gate summary, no error.
	buf.Reset()
	if err := reportCompliance(&buf, outcomes, true, advisoryModeHint); err != nil {
		t.Errorf("advisory reportCompliance = %v", err)
	}
	if strings.Contains(buf.String(), "Exit 1") || !strings.Contains(buf.String(), "[ADVISORY]   FAIL [") {
		t.Errorf("advisory output:\n%s", buf.String())
	}
}

func TestReportCompliance_PassPrintsNoGateSummary(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	outcomes := computeCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM}, []findings.UnifiedFinding{pureMLKEM}, nil, false)
	var buf strings.Builder
	if err := reportCompliance(&buf, outcomes, false, advisoryModeHint); err != nil {
		t.Errorf("warn-only result = %v", err)
	}
	if strings.Contains(buf.String(), "Exit 1") || strings.Contains(buf.String(), "FAIL") {
		t.Errorf("a passing run must not print a gate summary:\n%s", buf.String())
	}
	if v := complianceVerdicts(outcomes); len(v) != 1 || !v[0].Pass || len(v[0].Warnings) != 1 || len(v[0].Violations) != 0 {
		t.Errorf("verdicts = %+v", v)
	}

	strict := computeCompliance([]string{"bsi-tr-02102"}, []findings.UnifiedFinding{pureMLKEM}, []findings.UnifiedFinding{pureMLKEM}, nil, true)
	buf.Reset()
	if err := reportCompliance(&buf, strict, false, ""); !errors.Is(err, errFailOn) {
		t.Errorf("strict result = %v", err)
	}
	if v := complianceVerdicts(strict)[0]; v.Pass || !v.Strict {
		t.Errorf("strict verdict = %+v", v)
	}
	if !strings.HasSuffix(strings.TrimSpace(buf.String()), "Exit 1: bsi-tr-02102 FAIL (1 warning, strict mode).") {
		t.Errorf("strict gate summary:\n%s", buf.String())
	}
}

func TestComputeGates_ModesAndAttach(t *testing.T) {
	t.Setenv(complianceStrictEnv, "")
	_, ff, result := gateFixture(t)
	cfg := rulesConfig(rsaUnder3072)
	standards := []string{"nsa-pqc-immediate-actions"}

	silent := computeGates("silent", cfg, "high", standards, ff, ff, result)
	r := result
	silent.attach(&r)
	var buf strings.Builder
	if err := silent.report(&buf); err != nil || buf.Len() != 0 || r.Policy != nil || r.Compliance != nil {
		t.Errorf("silent mode must evaluate and print nothing: err=%v out=%q policy=%v", err, buf.String(), r.Policy)
	}

	advisory := computeGates("advisory", cfg, "high", standards, ff, ff, result)
	r = result
	advisory.attach(&r)
	if err := advisory.report(&buf); err != nil {
		t.Errorf("advisory mode must not gate: %v", err)
	}
	if r.Policy == nil || r.Policy.Pass || len(r.Compliance) != 1 || r.Compliance[0].Pass {
		t.Errorf("advisory mode still records the verdicts: %+v / %+v", r.Policy, r.Compliance)
	}

	blocking := computeGates("blocking", cfg, "high", standards, ff, ff, result)
	r = result
	blocking.attach(&r)
	buf.Reset()
	if err := blocking.report(&buf); !errors.Is(err, errFailOn) {
		t.Errorf("blocking mode = %v, want errFailOn", err)
	}
	// Both the policy and the compliance results are printed.
	for _, s := range []string{"Policy violation [fail-on]", "Policy violation [rule:rsa-under-3072]", "NSA PQC Immediate Actions Compliance: FAIL", "Exit 1: nsa-pqc-immediate-actions FAIL"} {
		if !strings.Contains(buf.String(), s) {
			t.Errorf("blocking output lacks %q:\n%s", s, buf.String())
		}
	}
	// fail-on (critical, high) and the rule: three violations recorded.
	if r.Policy == nil || len(r.Policy.Violations) != 3 {
		t.Errorf("recorded policy verdict = %+v", r.Policy)
	}
}
