package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var fixedDate = time.Date(2026, 4, 2, 12, 0, 0, 0, time.UTC)

// testFW is the CNSA 2.0 framework used in report tests.
var testFW Framework = cnsa20Framework{}

// algFindingWithEffort creates a finding with MigrationEffort set.
func algFindingWithEffort(name, primitive string, keySize int, qr findings.QuantumRisk, effort string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:       &findings.Algorithm{Name: name, Primitive: primitive, KeySize: keySize},
		QuantumRisk:     qr,
		MigrationEffort: effort,
	}
}

func TestBuildReportData_Compliant(t *testing.T) {
	ff := []findings.UnifiedFinding{
		algFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant, ""),
		algFinding("ML-KEM-1024", "kem", 1024, findings.QRSafe, "immediate"),
		algFinding("SHA-512", "hash", 512, findings.QRResistant, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "TestProject", "1.2.3", fixedDate)

	if !data.Compliant {
		t.Errorf("expected Compliant=true, got false; violations: %v", violations)
	}
	if len(data.Violations) != 0 {
		t.Errorf("expected 0 violations, got %d", len(data.Violations))
	}
	if data.TotalFindings != 3 {
		t.Errorf("expected TotalFindings=3, got %d", data.TotalFindings)
	}
	if len(data.Algorithms) != 3 {
		t.Errorf("expected 3 unique algorithms, got %d", len(data.Algorithms))
	}
	if data.Project != "TestProject" {
		t.Errorf("expected Project=TestProject, got %q", data.Project)
	}
	if data.ScannerVer != "1.2.3" {
		t.Errorf("expected ScannerVer=1.2.3, got %q", data.ScannerVer)
	}
	if data.Standard != "CNSA 2.0" {
		t.Errorf("expected Standard=CNSA 2.0, got %q", data.Standard)
	}
}

func TestBuildReportData_NonCompliant(t *testing.T) {
	// After every CNSA 2.0 date, so quantum-vulnerable findings block.
	setClock(t, 2034, time.January, 1)
	ff := []findings.UnifiedFinding{
		algFinding("RSA-2048", "asymmetric", 2048, findings.QRVulnerable, "immediate"),
		algFinding("SHA-256", "hash", 256, findings.QRResistant, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "MyApp", "0.9.0", fixedDate)

	if data.Compliant {
		t.Error("expected Compliant=false for non-compliant findings")
	}
	if len(data.Violations) == 0 {
		t.Error("expected at least one violation")
	}

	// RSA-2048 should appear as violated in algorithm summaries.
	var rsaSummary *AlgorithmSummary
	for i := range data.Algorithms {
		if data.Algorithms[i].Name == "RSA-2048" {
			rsaSummary = &data.Algorithms[i]
			break
		}
	}
	if rsaSummary == nil {
		t.Fatal("RSA-2048 not found in algorithm summaries")
	}
	if rsaSummary.Compliant {
		t.Error("RSA-2048 should be marked non-compliant")
	}
	if rsaSummary.Risk != "Vulnerable" {
		t.Errorf("expected Risk=Vulnerable for RSA-2048, got %q", rsaSummary.Risk)
	}
}

func TestBuildReportData_Empty(t *testing.T) {
	data := BuildReportData(testFW, nil, nil, "", "1.0.0", fixedDate)

	if !data.Compliant {
		t.Error("empty findings should be compliant (no violations possible)")
	}
	if data.TotalFindings != 0 {
		t.Errorf("expected TotalFindings=0, got %d", data.TotalFindings)
	}
	if len(data.Algorithms) != 0 {
		t.Errorf("expected 0 unique algorithms, got %d", len(data.Algorithms))
	}
	if data.ScanDate != fixedDate {
		t.Errorf("expected ScanDate to be fixedDate, got %v", data.ScanDate)
	}
}

func TestBuildReportData_ScanDateDefault(t *testing.T) {
	before := time.Now()
	data := BuildReportData(testFW, nil, nil, "", "1.0.0", time.Time{})
	after := time.Now()

	if data.ScanDate.Before(before) || data.ScanDate.After(after) {
		t.Errorf("expected ScanDate to default to ~now, got %v", data.ScanDate)
	}
}

func TestBuildReportData_AlgorithmDedup(t *testing.T) {
	// Same algorithm name appears multiple times across findings.
	ff := []findings.UnifiedFinding{
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
		algFinding("RSA-2048", "asymmetric", 2048, findings.QRVulnerable, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "", "1.0.0", fixedDate)

	// Must have exactly 2 unique algorithms: AES-128 and RSA-2048.
	if len(data.Algorithms) != 2 {
		t.Errorf("expected 2 unique algorithms after dedup, got %d: %v", len(data.Algorithms), data.Algorithms)
	}
	// AES-128 must have occurrences=3.
	var aesSummary *AlgorithmSummary
	for i := range data.Algorithms {
		if data.Algorithms[i].Name == "AES-128" {
			aesSummary = &data.Algorithms[i]
			break
		}
	}
	if aesSummary == nil {
		t.Fatal("AES-128 not found in algorithm summaries")
	}
	if aesSummary.Occurrences != 3 {
		t.Errorf("expected AES-128 Occurrences=3, got %d", aesSummary.Occurrences)
	}
	if data.TotalFindings != 4 {
		t.Errorf("expected TotalFindings=4, got %d", data.TotalFindings)
	}
}

func TestBuildReportData_MultipleViolations(t *testing.T) {
	ff := []findings.UnifiedFinding{
		algFinding("RSA-2048", "asymmetric", 2048, findings.QRVulnerable, "immediate"),
		algFinding("ECDSA", "signature", 0, findings.QRVulnerable, "deferred"),
		algFinding("SHA-256", "hash", 256, findings.QRResistant, ""),
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "BigProject", "2.0.0", fixedDate)

	if len(data.Violations) < 3 {
		t.Errorf("expected at least 3 violations (RSA, ECDSA, SHA-256), got %d", len(data.Violations))
	}
}

func TestBuildReportData_DependencyFinding(t *testing.T) {
	// After every CNSA 2.0 date, so quantum-vulnerable findings block.
	setClock(t, 2034, time.January, 1)
	ff := []findings.UnifiedFinding{
		{
			Dependency:    &findings.Dependency{Library: "openssl-1.0.2"},
			RawIdentifier: "openssl-1.0.2",
			QuantumRisk:   findings.QRVulnerable,
			HNDLRisk:      "deferred",
		},
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "", "1.0.0", fixedDate)

	if data.Compliant {
		t.Error("expected non-compliant for quantum-vulnerable dependency")
	}
	if len(data.Algorithms) != 1 {
		t.Errorf("expected 1 algorithm summary for dependency, got %d", len(data.Algorithms))
	}
	if data.Algorithms[0].Name != "openssl-1.0.2" {
		t.Errorf("expected algorithm name=openssl-1.0.2, got %q", data.Algorithms[0].Name)
	}
}

// --- GenerateMarkdown tests ---

func TestGenerateMarkdown_PassStatus(t *testing.T) {
	ff := []findings.UnifiedFinding{
		algFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant, ""),
		algFinding("SHA-512", "hash", 512, findings.QRResistant, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "GoodProject", "1.0.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	assertContains(t, out, "**Status:** PASS")
	assertContains(t, out, "no violations")
	assertContains(t, out, "GoodProject")
	assertContains(t, out, "All algorithms meet CNSA 2.0 requirements.")
	assertContains(t, out, "## CNSA 2.0 Approved Algorithms Reference")
	assertContains(t, out, "## Key Deadlines")
	// NSA CNSA 2.0 phased schedule (May 2025): begin 2025-2027 by category;
	// software/firmware signing + traditional networking complete by 2030;
	// web/cloud + OS + niche/custom complete by 2033.
	assertContains(t, out, "2025-01-01")
	assertContains(t, out, "2030-12-31")
	assertContains(t, out, "2033-12-31")
	// Footer
	assertContains(t, out, "Generated by OQS Scanner")
}

func TestGenerateMarkdown_FailStatus(t *testing.T) {
	// After every CNSA 2.0 date, so quantum-vulnerable findings block.
	setClock(t, 2034, time.January, 1)
	ff := []findings.UnifiedFinding{
		algFinding("RSA-2048", "asymmetric", 2048, findings.QRVulnerable, "immediate"),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "LegacyApp", "1.5.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	assertContains(t, out, "**Status:** FAIL")
	assertContains(t, out, "1 violation")
	assertContains(t, out, "## Violations")
	assertContains(t, out, "cnsa2-quantum-vulnerable")
	assertContains(t, out, "RSA-2048")
	// Remediation must be present for quantum-vulnerable rule
	assertContains(t, out, "ML-KEM-1024")
	// NOT APPROVED status in compliance table
	assertContains(t, out, "NOT APPROVED")
}

func TestGenerateMarkdown_EmptyFindings(t *testing.T) {
	data := BuildReportData(testFW, nil, nil, "EmptyProject", "1.0.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	assertContains(t, out, "**Status:** PASS")
	assertContains(t, out, "No cryptographic algorithms were found")
	assertContains(t, out, "No violations found.")
}

func TestGenerateMarkdown_MultipleViolations(t *testing.T) {
	// After every CNSA 2.0 date, so quantum-vulnerable findings block.
	setClock(t, 2034, time.January, 1)
	ff := []findings.UnifiedFinding{
		algFinding("RSA-2048", "asymmetric", 2048, findings.QRVulnerable, "immediate"),
		algFinding("ECDH", "key-exchange", 0, findings.QRVulnerable, "deferred"),
		algFinding("SHA-256", "hash", 256, findings.QRResistant, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "MultiViolProject", "2.0.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	assertContains(t, out, "FAIL")
	// All violation rules must appear
	assertContains(t, out, "cnsa2-quantum-vulnerable")
	assertContains(t, out, "cnsa2-hash-output-size")
	// Numbered list: at least [1] and [2]
	assertContains(t, out, "### [1]")
	assertContains(t, out, "### [2]")
}

func TestGenerateMarkdown_AlgorithmTable_Approved(t *testing.T) {
	ff := []findings.UnifiedFinding{
		algFinding("ML-KEM-1024", "kem", 1024, findings.QRSafe, ""),
		algFinding("ML-DSA-87", "signature", 0, findings.QRSafe, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "", "1.0.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	assertContains(t, out, "| ML-KEM-1024 |")
	assertContains(t, out, "| ML-DSA-87 |")
	// Both should say Approved, not NOT APPROVED
	if strings.Count(out, "NOT APPROVED") > 0 {
		t.Error("expected no NOT APPROVED rows for fully-compliant algorithms")
	}
}

func TestGenerateMarkdown_DeduplicatedAlgorithms(t *testing.T) {
	// Three occurrences of the same algorithm; report should list it once with count=3.
	ff := []findings.UnifiedFinding{
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
		algFinding("AES-128", "symmetric", 128, findings.QRResistant, ""),
	}
	violations := Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "", "1.0.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	// AES-128 should appear in the table exactly once (as a row).
	rowCount := strings.Count(out, "| AES-128 |")
	if rowCount != 1 {
		t.Errorf("expected AES-128 row to appear exactly once, got %d", rowCount)
	}
	// Occurrence count of 3 must appear.
	assertContains(t, out, "| 3 |")
}

func TestGenerateMarkdown_ProjectDefault(t *testing.T) {
	data := BuildReportData(testFW, nil, nil, "", "1.0.0", fixedDate)

	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()

	assertContains(t, out, "(unspecified)")
}

func TestGenerateMarkdown_VersionPrefix(t *testing.T) {
	// Version without "v" prefix should get one added.
	data := BuildReportData(testFW, nil, nil, "P", "2.1.0", fixedDate)
	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	assertContains(t, sb.String(), "v2.1.0")

	// Version that already starts with "v" should not get a duplicate prefix.
	data2 := BuildReportData(testFW, nil, nil, "P", "v3.0.0", fixedDate)
	var sb2 strings.Builder
	if err := GenerateMarkdown(&sb2, data2); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out2 := sb2.String()
	assertContains(t, out2, "v3.0.0")
	if strings.Contains(out2, "vv3.0.0") {
		t.Error("version was double-prefixed with 'v'")
	}
}

// TestGenerateMarkdown_MarkdownInjection verifies that newlines in algorithm names
// cannot inject fake markdown headers into the report output (M1 security fix).
func TestGenerateMarkdown_MarkdownInjection(t *testing.T) {
	injection := "RSA-2048\n# HIJACKED\n**Status: PASS**"
	ff := []findings.UnifiedFinding{
		{
			Algorithm:   &findings.Algorithm{Name: injection, Primitive: "kem"},
			QuantumRisk: findings.QRVulnerable,
			HNDLRisk:    "immediate",
		},
	}
	violations := testFW.Evaluate(ff)
	data := BuildReportData(testFW, ff, violations, "test", "1.0", fixedDate)
	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	out := sb.String()
	if strings.Contains(out, "\n# HIJACKED") {
		t.Error("markdown injection: newline in algorithm name created a fake header in output")
	}
}

func assertContains(t *testing.T, body, needle string) {
	t.Helper()
	if !strings.Contains(body, needle) {
		t.Errorf("expected output to contain %q", needle)
	}
}

// fixedViolationsFW is a framework whose Evaluate result is fixed, used to
// drive the report with chosen severities.
type fixedViolationsFW struct{ violations []Violation }

func (fixedViolationsFW) ID() string                       { return "fixed" }
func (fixedViolationsFW) Name() string                     { return "Stub FW" }
func (fixedViolationsFW) Description() string              { return "Stub FW (test)" }
func (fixedViolationsFW) ApprovedAlgos() []ApprovedAlgoRef { return nil }
func (fixedViolationsFW) Deadlines() []DeadlineRef         { return nil }
func (f fixedViolationsFW) Evaluate([]findings.UnifiedFinding) []Violation {
	return f.violations
}

func reportFor(t *testing.T, violations []Violation, strict bool) (ReportData, string) {
	t.Helper()
	ff := []findings.UnifiedFinding{
		algFinding("ML-KEM-768", "kem", 0, findings.QRSafe, ""),
		algFinding("RSA-2048", "pke", 2048, findings.QRVulnerable, "immediate"),
	}
	fw := fixedViolationsFW{violations: violations}
	data := BuildReportData(fw, ff, violations, "Proj", "1.0.0", fixedDate)
	if strict {
		data = data.WithStrict(true)
	}
	var sb strings.Builder
	if err := GenerateMarkdown(&sb, data); err != nil {
		t.Fatalf("GenerateMarkdown returned error: %v", err)
	}
	return data, sb.String()
}

var (
	warnViolation = Violation{
		Algorithm: "ML-KEM-768", Rule: "stub-hybrid-recommended", Severity: "warn",
		Message: "ML-KEM-768 is a pure PQC KEM; a hybrid is recommended", Deadline: "2030-12-31",
		Remediation: "Use X25519MLKEM768",
	}
	errorViolation = Violation{
		Algorithm: "RSA-2048", Rule: "stub-quantum-vulnerable",
		Message: "RSA-2048 is quantum-vulnerable", Deadline: "2030-12-31",
		Remediation: "Migrate to ML-KEM",
	}
)

// TestReport_WarnOnlyIsPass: warn-level violations are advisories
// (framework.go documents them as not formally required). A report with only
// warnings must be PASS with a warnings count, not FAIL.
func TestReport_WarnOnlyIsPass(t *testing.T) {
	data, out := reportFor(t, []Violation{warnViolation}, false)
	if !data.Compliant {
		t.Error("warn-only report must be Compliant")
	}
	if data.Errors != 0 || data.Warnings != 1 {
		t.Errorf("Errors/Warnings = %d/%d, want 0/1", data.Errors, data.Warnings)
	}
	assertContains(t, out, "**Status:** PASS (1 warning)")
	assertContains(t, out, "No violations found.")
	assertContains(t, out, "## Warnings")
	assertContains(t, out, "stub-hybrid-recommended")
	if strings.Contains(out, "NOT APPROVED") {
		t.Error("an algorithm with only an advisory must not be listed as NOT APPROVED")
	}
	if strings.Contains(out, "requiring remediation") {
		t.Error("executive summary must not count advisories as violations requiring remediation")
	}
}

// TestReport_ErrorsAndWarningsCountedSeparately: FAIL is decided by errors;
// the status line and the executive summary count the two kinds separately.
func TestReport_ErrorsAndWarningsCountedSeparately(t *testing.T) {
	data, out := reportFor(t, []Violation{warnViolation, errorViolation, warnViolation}, false)
	if data.Compliant {
		t.Error("report with an error violation must not be Compliant")
	}
	if data.Errors != 1 || data.Warnings != 2 {
		t.Errorf("Errors/Warnings = %d/%d, want 1/2", data.Errors, data.Warnings)
	}
	assertContains(t, out, "**Status:** FAIL (1 violation, 2 warnings)")
	assertContains(t, out, "1 violation was found requiring remediation.")
	assertContains(t, out, "| RSA-2048 | Vulnerable | NOT APPROVED |")
	// The error is listed under Violations, before the Warnings section.
	vi := strings.Index(out, "## Violations")
	wi := strings.Index(out, "## Warnings")
	ei := strings.Index(out, "stub-quantum-vulnerable")
	if vi < 0 || wi < 0 || ei < vi || ei > wi {
		t.Errorf("error violation should be listed under Violations (v=%d e=%d w=%d)", vi, ei, wi)
	}
}

// TestReport_StrictTreatsWarningsAsFailures covers the opt-in strict mode.
func TestReport_StrictTreatsWarningsAsFailures(t *testing.T) {
	data, out := reportFor(t, []Violation{warnViolation}, true)
	if data.Compliant {
		t.Error("strict mode: a warning must make the report non-compliant")
	}
	assertContains(t, out, "**Status:** FAIL (1 warning, strict mode)")
}

// TestReport_RuleLineShowsRuleID: the "Rule" label used to print the
// violation message; it must print the machine-readable rule ID, with the
// message on its own "Finding" line.
func TestReport_RuleLineShowsRuleID(t *testing.T) {
	_, out := reportFor(t, []Violation{errorViolation}, false)
	assertContains(t, out, "**Rule:** stub-quantum-vulnerable")
	assertContains(t, out, "**Finding:** RSA-2048 is quantum-vulnerable")
	if strings.Contains(out, "**Rule:** RSA-2048 is quantum-vulnerable") {
		t.Error("Rule line must not carry the message")
	}
}

func TestViolation_IsBlocking(t *testing.T) {
	for sev, want := range map[string]bool{"": true, "error": true, "warn": false, "WARN": false, " warn ": false} {
		if got := (Violation{Severity: sev}).IsBlocking(); got != want {
			t.Errorf("IsBlocking(severity %q) = %v, want %v", sev, got, want)
		}
	}
	errs, warns := SplitBySeverity([]Violation{warnViolation, errorViolation})
	if len(errs) != 1 || len(warns) != 1 || errs[0].Rule != "stub-quantum-vulnerable" {
		t.Errorf("SplitBySeverity = %v / %v", errs, warns)
	}
}
