package output

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// helpers

func basicResult() ScanResult {
	return ScanResult{
		Version: "1.0.0",
		Target:  "/src/myproject",
		Engines: []string{"cipherscope", "cryptoscan"},
		Summary: Summary{},
	}
}

func algFinding(name string, risk findings.QuantumRisk, sev findings.Severity) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:     findings.Location{File: "main.go", Line: 42},
		Algorithm:    &findings.Algorithm{Name: name, Primitive: "asymmetric"},
		QuantumRisk:  risk,
		Severity:     sev,
		Confidence:   findings.ConfidenceHigh,
		SourceEngine: "cipherscope",
	}
}

func render(t *testing.T, result ScanResult) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteHTML(&buf, result); err != nil {
		t.Fatalf("WriteHTML error: %v", err)
	}
	return buf.String()
}

// TestWriteHTML_BasicOutput verifies the template renders without error and
// contains key structural HTML elements.
func TestWriteHTML_BasicOutput(t *testing.T) {
	result := basicResult()
	result.Findings = []findings.UnifiedFinding{
		algFinding("RSA-2048", findings.QRVulnerable, findings.SevHigh),
	}
	result.Summary.TotalFindings = 1
	out := render(t, result)

	must := []string{
		"<!DOCTYPE html>",
		"<title>OQS Scanner Report: myproject</title>",
		"<main",
		"<table",
		"Quantum Readiness Score",
		"Deadlines",
	}
	for _, want := range must {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

// TestWriteHTML_NoFindings verifies the empty-state message is shown.
func TestWriteHTML_NoFindings(t *testing.T) {
	result := basicResult()
	out := render(t, result)

	if !strings.Contains(out, "No findings detected") {
		t.Error("expected empty-state message when no findings")
	}
}

// TestWriteHTML_WithFindings verifies finding data appears in the output.
func TestWriteHTML_WithFindings(t *testing.T) {
	result := basicResult()
	result.Findings = []findings.UnifiedFinding{
		algFinding("RSA-2048", findings.QRVulnerable, findings.SevHigh),
	}
	result.Summary.TotalFindings = 1
	result.Summary.QuantumVulnerable = 1

	out := render(t, result)

	checks := []string{
		"RSA-2048",
		"main.go",
		"cipherscope",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("output missing finding data %q", want)
		}
	}
}

// TestWriteHTML_QRSDisplay verifies score and grade appear in the output.
func TestWriteHTML_QRSDisplay(t *testing.T) {
	result := basicResult()
	qrs := quantum.QRS{Score: 85, Grade: "A"}
	result.QRS = &qrs

	out := render(t, result)

	if !strings.Contains(out, "85") {
		t.Error("expected score 85 in output")
	}
	if !strings.Contains(out, ">A<") {
		t.Error("expected grade A in output")
	}
}

// TestWriteHTML_NilQRS verifies nil QRS is handled gracefully (no panic, shows N/A).
func TestWriteHTML_NilQRS(t *testing.T) {
	result := basicResult()
	result.QRS = nil

	out := render(t, result) // must not panic

	if !strings.Contains(out, "N/A") {
		t.Error("expected N/A when QRS is nil")
	}
}

// TestWriteHTML_DataFlowPath verifies collapsible details element for data flow.
func TestWriteHTML_DataFlowPath(t *testing.T) {
	f := algFinding("AES-128", findings.QRWeakened, findings.SevMedium)
	f.DataFlowPath = []findings.FlowStep{
		{File: "crypto.go", Line: 10, Message: "key generated"},
		{File: "server.go", Line: 55, Message: "key used for TLS"},
	}

	result := basicResult()
	result.Findings = []findings.UnifiedFinding{f}
	result.Summary.TotalFindings = 1

	out := render(t, result)

	checks := []string{
		`class="flow-path"`,
		"Data flow (2 steps)",
		"crypto.go:10",
		"server.go:55",
		"key generated",
		"key used for TLS",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("data flow output missing %q", want)
		}
	}
}

// TestWriteHTML_EmptyDataFlowPath verifies no details element when path is empty.
func TestWriteHTML_EmptyDataFlowPath(t *testing.T) {
	f := algFinding("AES-128", findings.QRWeakened, findings.SevMedium)
	// DataFlowPath is nil / zero value

	result := basicResult()
	result.Findings = []findings.UnifiedFinding{f}
	result.Summary.TotalFindings = 1

	out := render(t, result)

	if strings.Contains(out, `class="flow-path"`) || strings.Contains(out, "Data flow (") {
		t.Error("expected no data-flow block when DataFlowPath is empty")
	}
}

// TestWriteHTML_XSSEscape verifies HTML special chars in algorithm name are escaped.
func TestWriteHTML_XSSEscape(t *testing.T) {
	f := algFinding("<script>alert(1)</script>", findings.QRVulnerable, findings.SevCritical)
	result := basicResult()
	result.Findings = []findings.UnifiedFinding{f}
	result.Summary.TotalFindings = 1

	out := render(t, result)

	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Error("raw <script> tag must be escaped in HTML output")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("expected HTML-escaped script tag in output")
	}
}

// TestWriteHTML_AllQuantumRisks verifies all risk types render proper badge classes.
func TestWriteHTML_AllQuantumRisks(t *testing.T) {
	cases := []struct {
		risk findings.QuantumRisk
		cls  string
	}{
		{findings.QRVulnerable, `class="chip risk-vulnerable"`},
		{findings.QRWeakened, `class="chip risk-weakened"`},
		{findings.QRSafe, `class="chip risk-safe"`},
		{findings.QRResistant, `class="chip risk-resistant"`},
		{findings.QRDeprecated, `class="chip risk-deprecated"`},
	}

	for _, tc := range cases {
		f := algFinding("RSA", tc.risk, findings.SevMedium)
		result := basicResult()
		result.Findings = []findings.UnifiedFinding{f}
		result.Summary.TotalFindings = 1

		out := render(t, result)
		if !strings.Contains(out, tc.cls) {
			t.Errorf("risk %s: expected badge class %q in output", tc.risk, tc.cls)
		}
	}
}

// TestWriteHTML_ScanDuration verifies scan duration appears when set.
func TestWriteHTML_ScanDuration(t *testing.T) {
	result := basicResult()
	result.ScanDuration = "1.234s"

	out := render(t, result)

	if !strings.Contains(out, "1.234s") {
		t.Error("expected scan duration in output")
	}
}

// TestWriteHTML_NoDuration verifies no duration shown when field is empty.
func TestWriteHTML_NoDuration(t *testing.T) {
	result := basicResult()
	result.ScanDuration = ""

	out := render(t, result)

	if strings.Contains(out, "Duration:") {
		t.Error("expected no duration field when ScanDuration is empty")
	}
}

// TestWriteHTML_EnginesList verifies engines join properly.
func TestWriteHTML_EnginesList(t *testing.T) {
	result := basicResult()
	result.Engines = []string{"cipherscope", "cryptoscan", "ast-grep"}

	out := render(t, result)

	if !strings.Contains(out, "cipherscope, cryptoscan, ast-grep") {
		t.Error("expected comma-joined engine list in output")
	}
}

// TestGradeClass verifies gradeClassFunc: dark-on-tint classes per grade,
// and no "good" (green) class for a partial score or while criticals exist.
func TestGradeClass(t *testing.T) {
	cases := []struct {
		grade                string
		partial, hasCritical bool
		want                 string
	}{
		{"A+", false, false, "good"},
		{"A", false, false, "good"},
		{"A-", false, false, "good"},
		{"A", false, true, "neutral"},
		{"A", true, false, "partial"},
		{"A", true, true, "partial"},
		{"B+", false, false, "neutral"},
		{"B", false, true, "neutral"},
		{"C", false, false, "mid"},
		{"C-", false, true, "mid"},
		{"D+", false, false, "poor"},
		{"F", false, false, "bad"},
		{"F", true, false, "partial"},
	}
	for _, tc := range cases {
		if got := gradeClassFunc(tc.grade, tc.partial, tc.hasCritical); got != tc.want {
			t.Errorf("gradeClassFunc(%q, partial=%v, critical=%v) = %q, want %q",
				tc.grade, tc.partial, tc.hasCritical, got, tc.want)
		}
	}
}

// TestRiskColor verifies riskColorFunc returns the correct class suffixes.
func TestRiskColor(t *testing.T) {
	cases := []struct {
		risk findings.QuantumRisk
		want string
	}{
		{findings.QRVulnerable, "vulnerable"},
		{findings.QRWeakened, "weakened"},
		{findings.QRSafe, "safe"},
		{findings.QRResistant, "resistant"},
		{findings.QRDeprecated, "deprecated"},
		{findings.QRUnknown, "unknown"},
	}

	for _, tc := range cases {
		got := riskColorFunc(tc.risk)
		if got != tc.want {
			t.Errorf("riskColorFunc(%q) = %q, want %q", tc.risk, got, tc.want)
		}
	}
}

// TestRiskLabel verifies riskLabelFunc returns human-readable labels.
func TestRiskLabel(t *testing.T) {
	cases := []struct {
		risk findings.QuantumRisk
		want string
	}{
		{findings.QRVulnerable, "Vulnerable"},
		{findings.QRWeakened, "Weakened"},
		{findings.QRSafe, "Safe"},
		{findings.QRResistant, "Resistant"},
		{findings.QRDeprecated, "Deprecated"},
		{findings.QRUnknown, "Unknown"},
	}

	for _, tc := range cases {
		got := riskLabelFunc(tc.risk)
		if got != tc.want {
			t.Errorf("riskLabelFunc(%q) = %q, want %q", tc.risk, got, tc.want)
		}
	}
}

// TestSevColor verifies sevColorFunc returns the correct class suffixes.
func TestSevColor(t *testing.T) {
	cases := []struct {
		sev  findings.Severity
		want string
	}{
		{findings.SevCritical, "critical"},
		{findings.SevHigh, "high"},
		{findings.SevMedium, "medium"},
		{findings.SevLow, "low"},
		{findings.SevInfo, "info"},
	}

	for _, tc := range cases {
		got := sevColorFunc(tc.sev)
		if got != tc.want {
			t.Errorf("sevColorFunc(%q) = %q, want %q", tc.sev, got, tc.want)
		}
	}
}

// TestWriteHTML_DependencyFinding verifies dependency findings show library name.
func TestWriteHTML_DependencyFinding(t *testing.T) {
	f := findings.UnifiedFinding{
		Location:     findings.Location{File: "go.sum", Line: 1},
		Dependency:   &findings.Dependency{Library: "crypto/openssl"},
		QuantumRisk:  findings.QRVulnerable,
		Severity:     findings.SevHigh,
		Confidence:   findings.ConfidenceMedium,
		SourceEngine: "cryptodeps",
	}
	result := basicResult()
	result.Findings = []findings.UnifiedFinding{f}
	result.Summary.TotalFindings = 1

	out := render(t, result)

	if !strings.Contains(out, "crypto/openssl") {
		t.Error("expected library name in output")
	}
}

// TestWriteHTML_Deadlines verifies the "Deadlines" block: dates read from
// pkg/compliance, each with its source, and nothing that is already past.
func TestWriteHTML_Deadlines(t *testing.T) {
	res := basicResult()
	res.FinishedAt = time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	out := render(t, res)

	if strings.Contains(out, "CNSA 2.0 Migration Timeline") {
		t.Error("the hard-coded CNSA timeline box must be gone")
	}
	i := strings.Index(out, `id="deadlines"`)
	if i < 0 {
		t.Fatal("Deadlines block missing")
	}
	block := out[i:]
	block = block[:strings.Index(block, "</section>")]
	for _, want := range []string{"2030-12-31", "2031-12-31", "2033-12-31", "EO 14412", "CNSA 2.0"} {
		if !strings.Contains(block, want) {
			t.Errorf("Deadlines block missing %q", want)
		}
	}
	for _, past := range []string{"2025-01-01", "2026-01-01", "2026-12-02"} {
		if strings.Contains(block, past) {
			t.Errorf("Deadlines block lists the past date %s", past)
		}
	}

	// Every listed date is after the scan, and they are in order.
	ds := htmlDeadlines(res.FinishedAt)
	if len(ds) == 0 {
		t.Fatal("no deadlines")
	}
	for k, d := range ds {
		if d.Date <= "2026-12-09" || d.Source == "" || d.Description == "" {
			t.Errorf("bad deadline %+v", d)
		}
		if k > 0 && ds[k-1].Date > d.Date {
			t.Errorf("deadlines out of order: %s before %s", ds[k-1].Date, d.Date)
		}
	}
	if got := htmlDeadlines(time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Errorf("no deadline is after 2040, got %v", got)
	}
}

// TestWriteHTML_CorroboratedBy verifies corroboration data renders correctly.
func TestWriteHTML_CorroboratedBy(t *testing.T) {
	t.Run("corroborated finding shows engine names", func(t *testing.T) {
		f := algFinding("RSA-2048", findings.QRVulnerable, findings.SevHigh)
		f.CorroboratedBy = []string{"cipherscope", "cryptoscan"}

		result := basicResult()
		result.Findings = []findings.UnifiedFinding{f}
		result.Summary.TotalFindings = 1

		out := render(t, result)

		if !strings.Contains(out, "cipherscope") {
			t.Error("expected corroborating engine 'cipherscope' in output")
		}
		if !strings.Contains(out, "cryptoscan") {
			t.Error("expected corroborating engine 'cryptoscan' in output")
		}
	})

	t.Run("non-corroborated finding shows em-dash", func(t *testing.T) {
		f := algFinding("RSA-2048", findings.QRVulnerable, findings.SevHigh)
		// CorroboratedBy is nil

		result := basicResult()
		result.Findings = []findings.UnifiedFinding{f}
		result.Summary.TotalFindings = 1

		out := render(t, result)

		if !strings.Contains(out, "&mdash;") {
			t.Error("expected em-dash for nil CorroboratedBy")
		}
	})

	t.Run("XSS in engine name is escaped", func(t *testing.T) {
		f := algFinding("RSA-2048", findings.QRVulnerable, findings.SevHigh)
		f.CorroboratedBy = []string{"<script>alert(1)</script>"}

		result := basicResult()
		result.Findings = []findings.UnifiedFinding{f}
		result.Summary.TotalFindings = 1

		out := render(t, result)

		if strings.Contains(out, "<script>alert(1)</script>") {
			t.Error("raw <script> in CorroboratedBy must be escaped")
		}
		if !strings.Contains(out, "&lt;script&gt;") {
			t.Error("expected HTML-escaped script tag from CorroboratedBy")
		}
	})
}

// TestWriteHTML_ReachableBadges verifies reachability badges render with correct classes and labels.
func TestWriteHTML_ReachableBadges(t *testing.T) {
	cases := []struct {
		reach findings.Reachability
		want  string
	}{
		{findings.ReachableYes, `class="reach-reachable">Yes<`},
		{findings.ReachableNo, `class="reach-unreachable">No<`},
		{findings.ReachableUnknown, `class="reach-unknown">Unknown<`},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(string(tc.reach), func(t *testing.T) {
			f := algFinding("AES-128", findings.QRWeakened, findings.SevMedium)
			f.Reachable = tc.reach

			result := basicResult()
			result.Findings = []findings.UnifiedFinding{f}
			result.Summary.TotalFindings = 1

			out := render(t, result)

			// Reachability lives in the expandable detail row.
			if !strings.Contains(out, tc.want) {
				t.Errorf("reachable=%s: expected %q in output", tc.reach, tc.want)
			}
		})
	}
}

// TestReachBadge verifies reachBadgeFunc returns correct CSS class suffixes.
func TestReachBadge(t *testing.T) {
	cases := []struct {
		reach findings.Reachability
		want  string
	}{
		{findings.ReachableYes, "reachable"},
		{findings.ReachableNo, "unreachable"},
		{findings.ReachableUnknown, "unknown"},
		{"", "unknown"},
	}

	for _, tc := range cases {
		got := reachBadgeFunc(tc.reach)
		if got != tc.want {
			t.Errorf("reachBadgeFunc(%q) = %q, want %q", tc.reach, got, tc.want)
		}
	}
}

// TestReachLabel verifies reachLabelFunc returns correct human-readable labels.
func TestReachLabel(t *testing.T) {
	cases := []struct {
		reach findings.Reachability
		want  string
	}{
		{findings.ReachableYes, "Yes"},
		{findings.ReachableNo, "No"},
		{findings.ReachableUnknown, "Unknown"},
		{"", "Unknown"},
	}

	for _, tc := range cases {
		got := reachLabelFunc(tc.reach)
		if got != tc.want {
			t.Errorf("reachLabelFunc(%q) = %q, want %q", tc.reach, got, tc.want)
		}
	}
}

// TestHTML_MigrationColumnExists verifies that when a finding carries migration
// data the HTML report contains the Migration column header, the target
// algorithm name, a collapsible <details> element, and the snippet language.
func TestHTML_MigrationColumnExists(t *testing.T) {
	f := algFinding("RSA-2048", findings.QRVulnerable, findings.SevCritical)
	f.TargetAlgorithm = "ML-KEM-768"
	f.TargetStandard = "NIST FIPS 203"
	f.MigrationSnippet = &findings.MigrationSnippet{
		Language:    "go",
		Before:      `rsa.GenerateKey(rand.Reader, 2048)`,
		After:       `kemkem.GenerateKey()`,
		Explanation: "Replace RSA key exchange with ML-KEM-768",
	}

	result := basicResult()
	result.Findings = []findings.UnifiedFinding{f}
	result.Summary.TotalFindings = 1

	out := render(t, result)

	checks := []string{
		"Algorithm &rarr; Target",   // column header in thead
		"ML-KEM-768",                // target algorithm name appears in output
		`class="snippet"`,           // snippet block in the detail row
		"Migration example (go)",    // snippet language
		`<pre class="after">kemkem`, // the replacement code
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("HTML migration output missing %q", want)
		}
	}
}

// TestHTML_MigrationColumnEmptyDash verifies that when a finding has no
// migration data the Migration column renders the em-dash placeholder.
func TestHTML_MigrationColumnEmptyDash(t *testing.T) {
	f := algFinding("AES-256-GCM", findings.QRResistant, findings.SevInfo)
	// MigrationSnippet is nil — no migration data

	result := basicResult()
	result.Findings = []findings.UnifiedFinding{f}
	result.Summary.TotalFindings = 1

	out := render(t, result)

	// The Migration cell must fall through to the &mdash; branch.
	// The template renders &mdash; for nil MigrationSnippet.
	if !strings.Contains(out, "&mdash;") {
		t.Error("expected &mdash; in Migration column when MigrationSnippet is nil")
	}
}

// htmlEmojiRunes reports the emoji code points in s: the pictographic
// planes, the dingbat/misc-symbol block and the emoji variation selector.
func htmlEmojiRunes(s string) []string {
	var found []string
	for _, r := range s {
		switch {
		case r >= 0x1F000 && r <= 0x1FAFF, r >= 0x2600 && r <= 0x27BF, r == 0xFE0F, r == 0x200D,
			r >= 0x2B00 && r <= 0x2BFF, r == 0x25B6, r == 0x25C0, r == 0x231A, r == 0x231B:
			found = append(found, fmt.Sprintf("U+%04X", r))
		}
	}
	return found
}

// richHTMLResult covers every branch of the template: guidance, snippets,
// data flow, agility notes, safe findings.
func richHTMLResult() ScanResult {
	rsa := algFinding("RSA-2048", findings.QRVulnerable, findings.SevCritical)
	rsa.Location = findings.Location{File: "/src/myproject/services/payments/internal/crypto/keys/session_keys.go", Line: 118}
	rsa.HNDLRisk = "immediate"
	rsa.TargetAlgorithm, rsa.TargetStandard = "ML-KEM-768", "FIPS 203"
	rsa.MigrationEffort = findings.EffortComplex
	rsa.Recommendation = "HNDL risk: IMMEDIATE. Migrate to ML-KEM (FIPS 203)."
	rsa.MigrationSnippet = &findings.MigrationSnippet{Language: "go", Before: "rsa.GenerateKey(rand.Reader, 2048)", After: "mlkem.GenerateKey768()", Explanation: "Use ML-KEM."}
	rsa.CorroboratedBy = []string{"semgrep"}
	rsa.DataFlowPath = []findings.FlowStep{{File: "a.go", Line: 1, Message: "source"}}
	rsa2 := rsa
	rsa2.Location = findings.Location{File: "/src/myproject/b.go", Line: 7}
	rsa2.DataFlowPath = nil
	low := algFinding("AES-128", findings.QRWeakened, findings.SevLow)
	low.MigrationEffort = findings.EffortSimple
	safe := algFinding("ML-KEM-768", findings.QRSafe, findings.SevInfo)
	note := findings.UnifiedFinding{
		Location:      findings.Location{File: "/src/myproject/nginx.conf", Line: 1},
		RawIdentifier: findings.AgilityNoteTLSPinned + "ssl_protocols=TLSv1.2",
		Severity:      findings.SevLow, SourceEngine: "config-scanner",
	}
	return BuildResult("1.0.0", "/src/myproject", []string{"astgrep", "config-scanner"},
		[]findings.UnifiedFinding{rsa, rsa2, low, safe, note})
}

func TestWriteHTML_NoGradientsNoEmoji(t *testing.T) {
	for name, res := range map[string]ScanResult{"rich": richHTMLResult(), "empty": basicResult()} {
		out := render(t, res)
		if strings.Contains(strings.ToLower(out), "gradient") {
			t.Errorf("%s: the report must not use gradients", name)
		}
		for _, banned := range []string{"box-shadow", "drop-shadow", "text-shadow", "@keyframes"} {
			if strings.Contains(out, banned) {
				t.Errorf("%s: the report must not use %s", name, banned)
			}
		}
		if e := htmlEmojiRunes(out); len(e) > 0 {
			t.Errorf("%s: the report contains emoji code points %v", name, e)
		}
	}
	tmpl, err := htmlTemplateFS.ReadFile("templates/report.html.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if e := htmlEmojiRunes(string(tmpl)); len(e) > 0 {
		t.Errorf("the template contains emoji code points %v", e)
	}
}

func TestWriteHTML_FindingsTableHasFiveColumns(t *testing.T) {
	out := render(t, richHTMLResult())
	i := strings.Index(out, `<table id="findings-table"`)
	if i < 0 {
		t.Fatal("findings table missing")
	}
	table := out[i:]
	head := table[strings.Index(table, "<thead>"):strings.Index(table, "</thead>")]
	if n := strings.Count(head, "<th "); n != 5 {
		t.Errorf("findings table has %d header columns, want 5:\n%s", n, head)
	}
	if n := strings.Count(head, `scope="col"`); n != 5 {
		t.Errorf("every header needs scope=col, got %d", n)
	}
	mustOrder(t, head, ">Severity<", ">Algorithm &rarr; Target<", ">Location<", ">Risk<", ">Effort<")
	// Sortable headers are buttons.
	if n := strings.Count(head, `<button type="button">`); n != 5 {
		t.Errorf("want 5 header buttons, got %d", n)
	}
	// Every item is one main row of 5 cells plus a detail row spanning them.
	body := table[strings.Index(table, "</thead>"):strings.Index(table, "</table>")]
	if got, want := strings.Count(body, `<tr class="detail"`), 5; got != want {
		t.Errorf("want %d detail rows, got %d", want, got)
	}
	if got, want := strings.Count(body, `<td colspan="5">`), 5; got != want {
		t.Errorf("want %d full-width detail cells, got %d", want, got)
	}
	first := body[strings.Index(body, "<tr>"):strings.Index(body, `<tr class="detail"`)]
	if n := strings.Count(first, "<td"); n != 5 {
		t.Errorf("a finding row has %d cells, want 5:\n%s", n, first)
	}
}

func TestWriteHTML_RowContent(t *testing.T) {
	out := render(t, richHTMLResult())
	for _, want := range []string{
		// One combined risk chip.
		`<span class="dot dot-vulnerable"></span>Vulnerable · HNDL now</span>`,
		// Location: relative path:line, shortened in the middle, full path in the title.
		`title="services/payments/internal/crypto/keys/session_keys.go:118"`,
		`…`,
		`session_keys.go:118</td>`,
		// Effort is plain text.
		`data-sort="complex">Complex</td>`,
		// The row's button opens its detail row.
		`aria-expanded="false" aria-controls="f-0">RSA-2048</button>`,
		`<tr class="detail" id="f-0">`,
		// Detail content.
		`<dt>Confidence</dt><dd>high</dd>`,
		`<dt>Engine</dt><dd>cipherscope</dd>`,
		`<dt>Corroborated by</dt><dd>semgrep</dd>`,
		// Agility notes get a readable name.
		`TLS 1.3 disabled (ssl_protocols)`,
		// Accessibility structure.
		`<main class="container">`, `<caption>`, `<summary>Occurrences (5)</summary>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if strings.Contains(out, "badge-effort") || strings.Contains(out, "tls-max-version") {
		t.Error("effort must be neutral text and raw agility ids must not show")
	}
}

func TestWriteHTML_GuidanceOncePerAlgorithm(t *testing.T) {
	out := render(t, richHTMLResult())
	const rec = "HNDL risk: IMMEDIATE. Migrate to ML-KEM (FIPS 203)."
	if n := strings.Count(out, rec); n != 1 {
		t.Errorf("the algorithm guidance must appear once, found %d times", n)
	}
	summary := out[strings.Index(out, `<table id="algorithm-summary"`):strings.Index(out, `<table id="findings-table"`)]
	for _, want := range []string{`aria-controls="guide-rsa-2048">RSA-2048</button>`, `<tr class="detail" id="guide-rsa-2048">`, rec, "mlkem.GenerateKey768()"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary table missing %q", want)
		}
	}
	// Both RSA occurrences link to the guidance instead of repeating it.
	if n := strings.Count(out, `<a class="guide-link" href="#guide-rsa-2048">See RSA-2048 guidance</a>`); n != 2 {
		t.Errorf("want 2 guidance links, got %d", n)
	}
}

func TestWriteHTML_OwnRecommendationKeptWhenItDiffers(t *testing.T) {
	a := algFinding("RSA", findings.QRVulnerable, findings.SevHigh)
	a.Recommendation = "General RSA guidance."
	b := algFinding("RSA", findings.QRVulnerable, findings.SevHigh)
	b.Location.Line = 50
	b.Recommendation = "This call site reads the algorithm from `cfg`."
	out := render(t, BuildResult("1.0.0", "/src", nil, []findings.UnifiedFinding{a, b}))
	if n := strings.Count(out, "General RSA guidance."); n != 1 {
		t.Errorf("shared guidance shown %d times, want 1", n)
	}
	if !strings.Contains(out, "<dt>Recommendation</dt><dd>This call site reads the algorithm from `cfg`.</dd>") {
		t.Error("a finding-specific recommendation must stay in its detail row")
	}
}

func TestWriteHTML_PartialScore(t *testing.T) {
	low := algFinding("AES-128", findings.QRWeakened, findings.SevLow)
	res := BuildResult("1.0.0", "/src/myproject", []string{"config-scanner"}, []findings.UnifiedFinding{low})
	if res.QRS == nil || !strings.HasPrefix(res.QRS.Grade, "A") {
		t.Fatalf("fixture must score an A, got %+v", res.QRS)
	}

	full := render(t, res)
	if strings.Contains(full, `id="partial-notice"`) || !strings.Contains(full, `class="grade grade-good"`) {
		t.Error("a complete A without criticals is the green grade, with no notice")
	}

	res.QRS.Partial = true
	res.QRS.PartialReason = "no source-code engine ran"
	out := render(t, res)
	for _, want := range []string{
		`<div class="notice" role="note" id="partial-notice">`,
		"source code was not analysed (no source-code engine ran)",
		"This score covers config, key and dependency files only",
		"oqs-scanner engines doctor",
		`class="grade grade-partial"`,
		`<span class="grade-caption">Partial</span>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("partial report missing %q", want)
		}
	}
	if strings.Contains(out, `class="grade grade-good"`) {
		t.Error("a partial grade must not be rendered green")
	}
	// The notice is above the score.
	mustOrder(t, out, `id="partial-notice"`, `id="h-score"`)
}

func TestWriteHTML_NoGreenGradeWithCriticals(t *testing.T) {
	res := BuildResult("1.0.0", "/src", nil, []findings.UnifiedFinding{algFinding("MD5", findings.QRDeprecated, findings.SevCritical)})
	if res.QRS == nil {
		t.Skip("no QRS computed")
	}
	res.QRS.Score, res.QRS.Grade = 93, "A"
	if out := render(t, res); strings.Contains(out, `class="grade grade-good"`) {
		t.Error("an A must not be green while critical findings exist")
	}
}

func TestWriteHTML_FixFirstList(t *testing.T) {
	out := render(t, richHTMLResult())
	i := strings.Index(out, `id="fix-first"`)
	if i < 0 {
		t.Fatal("Fix first section missing")
	}
	// Above the detailed tables.
	if j := strings.Index(out, `id="algorithm-summary"`); j < i {
		t.Error("Fix first must come before the tables")
	}
	block := out[i:]
	block = block[:strings.Index(block, "</section>")]
	if n := strings.Count(block, "<li>"); n < 1 || n > FixFirstMax {
		t.Errorf("Fix first lists %d items, want 1..%d", n, FixFirstMax)
	}
	mustOrder(t, block, "<ol>", "session_keys.go:118", "1 finding, critical, 1 HNDL immediate", "RSA-2048 → ML-KEM-768")

	if empty := render(t, basicResult()); strings.Contains(empty, `id="fix-first"`) {
		t.Error("no Fix first section without actionable findings")
	}
}

func TestWriteHTML_TitleAndGeneratedTime(t *testing.T) {
	res := basicResult()
	res.Target = "/very/long/absolute/path/to/myproject"
	res.FinishedAt = time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	out := render(t, res)
	if !strings.Contains(out, "<title>OQS Scanner Report: myproject</title>") {
		t.Error("the title must use the target's basename")
	}
	if !strings.Contains(out, "<dt>Generated</dt> <dd>2026-12-09 10:30 UTC</dd>") {
		t.Error("Generated must be the scan's finish time")
	}
	// The full path is still shown once, in the header.
	if !strings.Contains(out, "<dd>/very/long/absolute/path/to/myproject</dd>") {
		t.Error("the full target path must stay in the header")
	}

	// Zero FinishedAt falls back to the render time.
	res.FinishedAt = time.Time{}
	if out := render(t, res); !strings.Contains(out, "<dt>Generated</dt> <dd>"+time.Now().Format("2006-01-02")) {
		t.Error("Generated must fall back to now")
	}
}

func TestHTMLHelpers(t *testing.T) {
	if got := midEllipsis("short.go:1", 46); got != "short.go:1" {
		t.Errorf("short path changed: %q", got)
	}
	long := "services/payments/internal/crypto/keys/session_keys.go:118"
	got := midEllipsis(long, 46)
	if n := len([]rune(got)); n != 46 {
		t.Errorf("midEllipsis length = %d, want 46 (%q)", n, got)
	}
	if !strings.HasPrefix(got, "services/") || !strings.HasSuffix(got, "session_keys.go:118") || !strings.Contains(got, "…") {
		t.Errorf("midEllipsis must keep both ends: %q", got)
	}
	if got := midEllipsis("한글경로/파일이름이아주아주긴경우.go:12", 12); len([]rune(got)) != 12 {
		t.Errorf("midEllipsis must count runes: %q", got)
	}
	for in, want := range map[string]string{"RSA-2048": "rsa-2048", "AES 128/CBC": "aes-128-cbc", "!!": "", "TLSv1.2": "tlsv1-2"} {
		if got := htmlSlug(in); got != want {
			t.Errorf("htmlSlug(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"/src/myproject": "myproject", "/src/myproject/": "myproject", ".": ".", "https://example.com/x": "https://example.com/x"} {
		if got := htmlTargetName(in); got != want {
			t.Errorf("htmlTargetName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteHTML_GuidanceAnchorsAreUnique(t *testing.T) {
	a := algFinding("AES 128", findings.QRWeakened, findings.SevLow)
	a.Recommendation = "x"
	b := algFinding("AES-128", findings.QRWeakened, findings.SevLow)
	b.Recommendation = "y"
	rep := buildHTMLReport(BuildResult("1.0.0", "/src", nil, []findings.UnifiedFinding{a, b}))
	if len(rep.Groups) != 2 || rep.Groups[0].Anchor == rep.Groups[1].Anchor || rep.Groups[0].Anchor == "" {
		t.Errorf("anchors must be unique and non-empty: %+v", rep.Groups)
	}
}
