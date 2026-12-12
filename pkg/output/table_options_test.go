package output

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func tableOptFindings() []findings.UnifiedFinding {
	return []findings.UnifiedFinding{
		{
			Location: findings.Location{File: "/repo/src/z.go", Line: 9}, Severity: findings.SevLow,
			Algorithm: &findings.Algorithm{Name: "AES-128-CBC", Primitive: "symmetric"}, QuantumRisk: findings.QRWeakened,
		},
		{
			Location: findings.Location{File: "/repo/src/safe.go", Line: 3}, Severity: findings.SevInfo,
			Algorithm: &findings.Algorithm{Name: "ML-KEM-768", Primitive: "kem"}, QuantumRisk: findings.QRSafe,
		},
		{
			Location: findings.Location{File: "/repo/src/b.go", Line: 20}, Severity: findings.SevCritical,
			Algorithm: &findings.Algorithm{Name: "RSA-2048", Primitive: "pke", KeySize: 2048}, QuantumRisk: findings.QRVulnerable,
			Recommendation:  "Migrate to ML-KEM (FIPS 203).",
			TargetAlgorithm: "ML-KEM-768", TargetStandard: "FIPS 203",
			MigrationSnippet: &findings.MigrationSnippet{Language: "go", Before: "rsa.GenerateKey(rand.Reader, 2048)", After: "mlkem.GenerateKey768()", Explanation: "Use ML-KEM."},
		},
		{
			Location: findings.Location{File: "/repo/src/b.go", Line: 5}, Severity: findings.SevCritical,
			Algorithm: &findings.Algorithm{Name: "ECDH"}, QuantumRisk: findings.QRVulnerable, TargetAlgorithm: "ML-KEM-768",
		},
		{
			Location: findings.Location{File: "/repo/src/a_test.go", Line: 7}, Severity: findings.SevHigh, TestFile: true,
			Algorithm: &findings.Algorithm{Name: "ECDSA", Primitive: "signature"}, QuantumRisk: findings.QRVulnerable,
		},
		{
			Location: findings.Location{File: "/repo/src/res.go", Line: 1}, Severity: findings.SevInfo,
			Algorithm: &findings.Algorithm{Name: "SHA-384", Primitive: "hash"}, QuantumRisk: findings.QRResistant,
		},
		{
			Location: findings.Location{File: "/repo/src/Sig.java", Line: 21}, RawIdentifier: "crypto-java-signature",
			AlgorithmSource: findings.AlgSourceVariable,
			Recommendation:  "The algorithm is chosen at runtime from `algo`, not fixed at this call site.",
		},
	}
}

func renderTable(t *testing.T, ff []findings.UnifiedFinding, opts TableOptions) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteTableWithOptions(&buf, BuildResult("0.1.0", "/repo", []string{"astgrep"}, ff), opts); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// mustOrder asserts the substrings appear in out in the given order.
func mustOrder(t *testing.T, out string, parts ...string) {
	t.Helper()
	pos := 0
	for _, p := range parts {
		i := strings.Index(out[pos:], p)
		if i < 0 {
			t.Fatalf("%q not found after offset %d in:\n%s", p, pos, out)
		}
		pos += i + len(p)
	}
}

func TestTable_SeverityColumnAndOrder(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	for _, h := range []string{"SEV", "ALGORITHM", "LOCATION", "DETAILS"} {
		if !strings.Contains(out, h) {
			t.Errorf("missing column %s", h)
		}
	}
	if strings.Contains(out, "TYPE") || strings.Contains(out, "IDENTIFIER") {
		t.Errorf("TYPE/IDENTIFIER columns must be gone:\n%s", out)
	}
	// Severity desc, then file, then line.
	mustOrder(t, out, "CRITICAL ECDH", "src/b.go:5", "CRITICAL RSA-2048", "src/b.go:20", "HIGH     ECDSA", "LOW      AES-128-CBC")
}

func TestTable_RelativeClickablePaths(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	if !strings.Contains(out, " src/b.go:20 ") {
		t.Errorf("want target-relative path:line, got:\n%s", out)
	}
	if strings.Contains(out, "…/") || strings.Contains(out, "/repo/src/b.go") {
		t.Errorf("paths must be neither truncated nor absolute:\n%s", out)
	}
	// A different base changes what paths are relative to.
	out = renderTable(t, tableOptFindings(), TableOptions{PathBase: "/repo/src"})
	if !strings.Contains(out, " b.go:20 ") {
		t.Errorf("PathBase not honoured:\n%s", out)
	}
	// Long paths are kept whole.
	long := "/repo/" + strings.Repeat("deep/", 20) + "file.go"
	out = renderTable(t, []findings.UnifiedFinding{{Location: findings.Location{File: long, Line: 4}, Severity: findings.SevHigh, Algorithm: &findings.Algorithm{Name: "RSA"}}}, TableOptions{})
	if !strings.Contains(out, strings.TrimPrefix(long, "/repo/")+":4") {
		t.Errorf("long path truncated:\n%s", out)
	}
}

func TestTable_HidesSafeAndInfoByDefault(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	if strings.Contains(out, "safe.go") || strings.Contains(out, "res.go") {
		t.Errorf("safe/info rows must be hidden by default:\n%s", out)
	}
	if !strings.Contains(out, "2 safe/info findings hidden (--all to show)") {
		t.Errorf("missing hidden-count line:\n%s", out)
	}
	// The summary still counts everything.
	if !strings.Contains(out, "Total: 7 findings") || !strings.Contains(out, "5 shown, 2 hidden") {
		t.Errorf("summary must count all findings:\n%s", out)
	}

	all := renderTable(t, tableOptFindings(), TableOptions{ShowAll: true})
	if !strings.Contains(all, "src/safe.go:3") || !strings.Contains(all, "[QS]") || !strings.Contains(all, "[QR]") {
		t.Errorf("--all must list safe/info rows:\n%s", all)
	}
	if strings.Contains(all, "hidden") {
		t.Errorf("--all must not report hidden rows:\n%s", all)
	}
}

func TestTable_MinSeverity(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{MinSeverity: "HIGH"})
	if strings.Contains(out, "AES-128-CBC") || strings.Contains(out, "Sig.java") {
		t.Errorf("rows below high must be hidden:\n%s", out)
	}
	if !strings.Contains(out, "RSA-2048") || !strings.Contains(out, "ECDSA") {
		t.Errorf("rows at or above high must stay:\n%s", out)
	}
	if !strings.Contains(out, "4 findings below --min-severity high hidden") {
		t.Errorf("missing below-threshold count:\n%s", out)
	}
	if !strings.Contains(out, "Total: 7 findings") || !strings.Contains(out, "7 findings: 2 critical, 1 high, 1 low, 2 info, 1 unrated") {
		t.Errorf("summary must not be filtered:\n%s", out)
	}
	if !ValidSeverity("Medium") || ValidSeverity("urgent") || ValidSeverity("") {
		t.Error("ValidSeverity wrong")
	}
}

func TestTable_Explain(t *testing.T) {
	plain := renderTable(t, tableOptFindings(), TableOptions{})
	if strings.Contains(plain, "fix:") || strings.Contains(plain, "mlkem.GenerateKey768") {
		t.Errorf("recommendation and snippet belong to --explain only:\n%s", plain)
	}
	if !strings.Contains(plain, "→ ML-KEM-768") {
		t.Errorf("target algorithm must show without --explain:\n%s", plain)
	}
	if !strings.Contains(plain, "--explain shows the recommended fix") {
		t.Errorf("default output should point at --explain:\n%s", plain)
	}
	out := renderTable(t, tableOptFindings(), TableOptions{Explain: true})
	mustOrder(t, out, "CRITICAL RSA-2048", "fix: Migrate to ML-KEM (FIPS 203).", "target: ML-KEM-768 (FIPS 203)", "- rsa.GenerateKey(rand.Reader, 2048)", "+ mlkem.GenerateKey768()", "HIGH")
	if strings.Contains(out, "--explain shows") {
		t.Errorf("no --explain tip when --explain is on:\n%s", out)
	}
}

func TestTable_RuntimeChosenAlgorithm(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	if !strings.Contains(out, "algorithm chosen at runtime (algo)") {
		t.Errorf("variable-algorithm finding must say so:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Sig.java") && strings.HasPrefix(strings.TrimSpace(line), "crypto-java-signature") {
			t.Errorf("bare rule id shown as the algorithm: %q", line)
		}
	}
}

func TestTable_TestFindingsMarked(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "a_test.go:7") && !strings.Contains(line, "(test)") {
			t.Errorf("test finding not marked: %q", line)
		}
		if strings.Contains(line, "src/b.go:20") && strings.Contains(line, "(test)") {
			t.Errorf("production finding marked as test: %q", line)
		}
	}
}

func TestTable_VerdictFirstSummaryLast(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	mustOrder(t, out, "7 findings: 2 critical, 1 high, 1 low, 2 info, 1 unrated", "SEV", "CRITICAL", "Total: 7 findings", "Quantum Readiness Score")
}

func TestTable_ComplianceTip(t *testing.T) {
	if out := renderTable(t, tableOptFindings(), TableOptions{}); !strings.Contains(out, "--compliance us-eo-14412,nsa-pqc-immediate-actions") {
		t.Errorf("tip expected without --compliance:\n%s", out)
	}
	if out := renderTable(t, tableOptFindings(), TableOptions{ComplianceGiven: true}); strings.Contains(out, "--compliance") {
		t.Errorf("no --compliance tip when --compliance was given:\n%s", out)
	}
}

func TestTable_SuppressedInsteadOfNoFindings(t *testing.T) {
	out := renderTable(t, nil, TableOptions{Suppressed: 3})
	if !strings.Contains(out, "3 findings suppressed") {
		t.Errorf("want suppressed count, got:\n%s", out)
	}
	if strings.Contains(out, "No findings detected") || strings.Contains(out, "engines doctor") {
		t.Errorf("an all-suppressed scan is not an empty scan:\n%s", out)
	}
	if out := renderTable(t, nil, TableOptions{}); !strings.Contains(out, "No findings detected") {
		t.Errorf("empty scan message changed:\n%s", out)
	}
	if out := renderTable(t, tableOptFindings(), TableOptions{Suppressed: 1}); !strings.Contains(out, "Suppressed: 1 finding ") {
		t.Errorf("summary must mention suppressed findings:\n%s", out)
	}
}

func TestTable_PartialQRS(t *testing.T) {
	res := BuildResult("0.1.0", "/repo", []string{"config-scanner"}, tableOptFindings())
	if res.QRS == nil {
		t.Skip("no QRS computed")
	}
	res.QRS.Partial = true
	res.QRS.PartialReason = "no source-code engine ran"
	var buf bytes.Buffer
	if err := WriteTable(&buf, res); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Both the verdict and the summary put the marker before the grade.
	mustOrder(t, out, "(partial: no source-code engine ran) grade ", "Fix first:",
		"[partial: no source-code engine ran] (Grade: ")
	buf.Reset()
	if err := WriteJSON(&buf, res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"partial": true`) || !strings.Contains(buf.String(), `"partialReason": "no source-code engine ran"`) {
		t.Errorf("JSON must carry the partial marker:\n%.600s", buf.String())
	}
}

func TestTable_TopFixesHeading(t *testing.T) {
	score := 40
	var buf bytes.Buffer
	writeAgilitySummary(&buf, &quantum.AgilityReport{
		Assessed: true, Score: &score, Grade: "D",
		Actions: []quantum.AgilityAction{{Action: "Add X25519MLKEM768"}},
	}, painter(false), false)
	mustOrder(t, buf.String(), "Crypto-Agility Score", "Top fixes for crypto-agility:", "1. Add X25519MLKEM768")
}

func TestTable_LegendOnlyUsedBadges(t *testing.T) {
	out := renderTable(t, tableOptFindings(), TableOptions{})
	if !strings.Contains(out, "[QV]=quantum-vulnerable") {
		t.Errorf("legend missing used badge:\n%s", out)
	}
	if strings.Contains(out, "[NET]=") || strings.Contains(out, "[QS]=") {
		t.Errorf("legend lists badges that are not in the table:\n%s", out)
	}
}

func TestNewTableWriter_UsesOptions(t *testing.T) {
	var buf bytes.Buffer
	res := BuildResult("0.1.0", "/repo", nil, tableOptFindings())
	if err := NewTableWriter(TableOptions{ShowAll: true}).Write(&buf, res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "src/safe.go:3") {
		t.Errorf("writer ignored its options:\n%s", buf.String())
	}
}

// Every finding row keeps LOCATION under its header, whatever the length of
// the name: an agility setting's directive key moves to DETAILS instead of
// widening the ALGORITHM cell, and other long names are truncated.
func TestTable_LongNamesKeepColumnsAligned(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{
			Location: findings.Location{File: "/repo/cfg/application.yml", Line: 4}, Severity: findings.SevMedium,
			RawIdentifier: findings.AgilityNoteTLSPinned + "server.ssl.enabled-protocols=TLSv1.2",
		},
		{
			Location: findings.Location{File: "/repo/cfg/nginx.conf", Line: 12}, Severity: findings.SevMedium,
			RawIdentifier: findings.AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519:prime256v1",
		},
		{
			Location: findings.Location{File: "/repo/src/a.go", Line: 3}, Severity: findings.SevHigh,
			Algorithm:   &findings.Algorithm{Name: strings.Repeat("X", 40)},
			QuantumRisk: findings.QRVulnerable,
		},
		{
			Location: findings.Location{File: "/repo/src/b.go", Line: 7}, Severity: findings.SevCritical,
			Algorithm: &findings.Algorithm{Name: "RSA-2048"}, QuantumRisk: findings.QRVulnerable,
		},
	}
	out := renderTable(t, ff, TableOptions{})
	lines := strings.Split(out, "\n")
	col := -1
	for _, l := range lines {
		if strings.HasPrefix(l, "SEV ") {
			col = utf8.RuneCountInString(l[:strings.Index(l, "LOCATION")])
		}
	}
	if col < 0 {
		t.Fatalf("no header row:\n%s", out)
	}
	rows := map[string]string{
		"cfg/application.yml:4": "server.ssl.enabled-protocols",
		"cfg/nginx.conf:12":     "ssl_ecdh_curve",
		"src/a.go:3":            "",
		"src/b.go:7":            "",
	}
	for loc, setting := range rows {
		var row string
		for _, l := range lines {
			if strings.Contains(l, " "+loc+" ") {
				row = l
			}
		}
		if row == "" {
			t.Errorf("no row for %s:\n%s", loc, out)
			continue
		}
		if got := utf8.RuneCountInString(row[:strings.Index(row, " "+loc+" ")+1]); got != col {
			t.Errorf("%s starts at column %d, header LOCATION at %d:\n%s", loc, got, col, out)
		}
		if setting != "" && !strings.Contains(row, setting) {
			t.Errorf("row for %s lost the setting %q:\n%s", loc, setting, out)
		}
	}
}
