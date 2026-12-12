package output

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// ff builds one finding for the fix-first tests.
func ffFinding(file string, line int, alg string, sev findings.Severity, hndl, target string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:        findings.Location{File: file, Line: line},
		Algorithm:       &findings.Algorithm{Name: alg},
		Severity:        sev,
		QuantumRisk:     findings.QRVulnerable,
		HNDLRisk:        hndl,
		TargetAlgorithm: target,
	}
}

func fixFirstLocations(items []FixFirstItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Location
	}
	return out
}

func TestBuildFixFirst_GroupsByFileAndLine(t *testing.T) {
	ff := []findings.UnifiedFinding{
		ffFinding("/repo/cfg/nginx.conf", 2, "3DES", findings.SevCritical, "", "AES-256-GCM"),
		ffFinding("/repo/cfg/nginx.conf", 2, "ECDHE", findings.SevCritical, "immediate", "ML-KEM-768"),
		ffFinding("/repo/cfg/nginx.conf", 2, "AES-128", findings.SevLow, "", "AES-256"),
		ffFinding("/repo/cfg/nginx.conf", 2, "ECDHE", findings.SevCritical, "immediate", "ML-KEM-768"),
		ffFinding("/repo/cfg/nginx.conf", 1, "TLSv1.0", findings.SevCritical, "", "TLS 1.3"),
	}
	items := BuildFixFirst(ff, "/repo", 5)
	if len(items) != 2 {
		t.Fatalf("want 2 remediation units, got %d: %+v", len(items), items)
	}
	it := items[0]
	if it.Location != "cfg/nginx.conf:2" || it.File != "/repo/cfg/nginx.conf" || it.Line != 2 {
		t.Errorf("location = %q (%s:%d)", it.Location, it.File, it.Line)
	}
	if it.Count != 4 || it.MaxSeverity != findings.SevCritical || it.SeverityCount != 3 || it.HNDLImmediate != 2 {
		t.Errorf("counts wrong: %+v", it)
	}
	// Most urgent first (HNDL immediate, then severity), names not repeated.
	if want := []string{"ECDHE", "3DES", "AES-128"}; !reflect.DeepEqual(it.Algorithms, want) {
		t.Errorf("algorithms = %v, want %v", it.Algorithms, want)
	}
	// The headline target is the most urgent finding's.
	if it.Target != "ML-KEM-768" || !reflect.DeepEqual(it.Targets, []string{"ML-KEM-768", "AES-256-GCM", "AES-256"}) {
		t.Errorf("target = %q, targets = %v", it.Target, it.Targets)
	}
	if got, want := it.Summary(), "4 findings, 3 critical, 2 HNDL immediate"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}
	if got, want := it.Change(6), "ECDHE, 3DES, AES-128 → ML-KEM-768 (and 2 other targets)"; got != want {
		t.Errorf("Change() = %q, want %q", got, want)
	}
	if got, want := it.Change(2), "ECDHE, 3DES +1 more → ML-KEM-768 (and 2 other targets)"; got != want {
		t.Errorf("Change(2) = %q, want %q", got, want)
	}
	if got, want := items[1].Summary(), "1 finding, critical"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}
}

func TestBuildFixFirst_Ordering(t *testing.T) {
	withPriority := func(f findings.UnifiedFinding, p string) findings.UnifiedFinding {
		f.Priority = p
		return f
	}
	ff := []findings.UnifiedFinding{
		// Same rank except path: b before z.
		ffFinding("/repo/z.go", 1, "MD5", findings.SevHigh, "", "SHA-256"),
		ffFinding("/repo/b.go", 9, "MD5", findings.SevHigh, "", "SHA-256"),
		// Two findings at one line beat one finding of the same severity.
		ffFinding("/repo/two.go", 4, "SHA-1", findings.SevHigh, "", "SHA-256"),
		ffFinding("/repo/two.go", 4, "DES", findings.SevHigh, "", "AES-256"),
		// A lower priority label beats the finding count.
		withPriority(ffFinding("/repo/p1.go", 1, "RC4", findings.SevHigh, "", "AES-256"), "P1"),
		// Critical beats high.
		ffFinding("/repo/crit.go", 3, "3DES", findings.SevCritical, "", "AES-256"),
		// HNDL immediate beats everything, even at medium severity.
		ffFinding("/repo/kex.go", 7, "TLSv1.2", findings.SevMedium, "immediate", "TLS 1.3"),
		// Deferred HNDL does not jump the queue.
		ffFinding("/repo/sig.go", 2, "ECDSA", findings.SevLow, "deferred", "ML-DSA-65"),
	}
	want := []string{"kex.go:7", "crit.go:3", "p1.go:1", "two.go:4", "b.go:9", "z.go:1", "sig.go:2"}
	if got := fixFirstLocations(BuildFixFirst(ff, "/repo", 0)); !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v\n want  %v", got, want)
	}
	// max caps the list; the input is not reordered.
	if got := fixFirstLocations(BuildFixFirst(ff, "/repo", 3)); !reflect.DeepEqual(got, want[:3]) {
		t.Errorf("capped order = %v, want %v", got, want[:3])
	}
	if ff[0].Location.File != "/repo/z.go" {
		t.Error("BuildFixFirst must not reorder its input")
	}
}

func TestBuildFixFirst_SameFileOrdersByLineNumber(t *testing.T) {
	ff := []findings.UnifiedFinding{
		ffFinding("/repo/a.go", 10, "MD5", findings.SevHigh, "", ""),
		ffFinding("/repo/a.go", 9, "MD5", findings.SevHigh, "", ""),
	}
	if got, want := fixFirstLocations(BuildFixFirst(ff, "/repo", 0)), []string{"a.go:9", "a.go:10"}; !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v (numeric, not lexical)", got, want)
	}
}

func TestBuildFixFirst_SkipsNonActionable(t *testing.T) {
	test := ffFinding("/repo/a_test.go", 1, "RSA", findings.SevCritical, "immediate", "ML-KEM-768")
	test.TestFile = true
	gen := ffFinding("/repo/a.pb.go", 1, "RSA", findings.SevCritical, "immediate", "ML-KEM-768")
	gen.GeneratedFile = true
	info := ffFinding("/repo/info.go", 1, "AES-256", findings.SevInfo, "", "")
	unrated := ffFinding("/repo/unrated.go", 1, "X", "", "", "")
	safe := ffFinding("/repo/safe.go", 1, "ML-KEM-768", findings.SevLow, "", "")
	safe.QuantumRisk = findings.QRSafe
	resistant := ffFinding("/repo/res.go", 1, "AES-256", findings.SevLow, "", "")
	resistant.QuantumRisk = findings.QRResistant
	hybrid := ffFinding("(tls-probe)/h:443#kex", 0, "X25519Kyber768Draft00", findings.SevMedium, "", "X25519MLKEM768")
	hybrid.PQCPresent = true
	real := ffFinding("/repo/real.go", 1, "RSA", findings.SevCritical, "immediate", "ML-KEM-768")

	items := BuildFixFirst([]findings.UnifiedFinding{test, gen, info, unrated, safe, resistant, hybrid, real}, "/repo", 5)
	if got, want := fixFirstLocations(items), []string{"real.go:1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("items = %v, want %v", got, want)
	}
	if got := BuildFixFirst(nil, "/repo", 5); len(got) != 0 {
		t.Errorf("no findings must give no items, got %v", got)
	}
}

func TestBuildFixFirst_AgilityNoteAndNoTarget(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Location:      findings.Location{File: "/repo/nginx.conf", Line: 1},
		RawIdentifier: findings.AgilityNoteTLSPinned + "ssl_protocols=TLSv1 TLSv1.1",
		Severity:      findings.SevLow,
	}}
	items := BuildFixFirst(ff, "/repo", 5)
	if len(items) != 1 {
		t.Fatalf("got %d items", len(items))
	}
	if got, want := items[0].Change(6), "TLS 1.3 disabled (ssl_protocols)"; got != want {
		t.Errorf("Change() = %q, want %q", got, want)
	}
}

func TestAgilityNoteName(t *testing.T) {
	cases := []struct{ raw, want string }{
		{findings.AgilityNoteTLSPinned + "spring.ssl.protocol=TLSv1.2", "TLS 1.3 disabled (spring.ssl.protocol)"},
		{findings.AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519:prime256v1", "No hybrid key exchange (ssl_ecdh_curve)"},
		{findings.AgilityNoteTLSPinned, "TLS 1.3 disabled"},
		{findings.AgilityNotePrefix + "something-new", "something-new"},
		{findings.RuleGoTLSMaxVersion, "TLS capped below 1.3"},
	}
	for _, tc := range cases {
		f := findings.UnifiedFinding{RawIdentifier: tc.raw}
		if got := agilityNoteName(&f); got != tc.want {
			t.Errorf("agilityNoteName(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

// fixFirstFixture is a multi-finding result with more than five remediation
// units.
func fixFirstFixture() []findings.UnifiedFinding {
	ff := []findings.UnifiedFinding{
		ffFinding("/repo/cfg/nginx.conf", 2, "3DES", findings.SevCritical, "", "AES-256-GCM"),
		ffFinding("/repo/cfg/nginx.conf", 2, "ECDHE", findings.SevCritical, "immediate", "ML-KEM-768"),
		ffFinding("/repo/cfg/nginx.conf", 2, "RSA", findings.SevCritical, "immediate", "ML-DSA-65"),
		{
			Location:      findings.Location{File: "/repo/cfg/nginx.conf", Line: 1},
			RawIdentifier: findings.AgilityNoteTLSPinned + "ssl_protocols=TLSv1 TLSv1.1 TLSv1.2",
			Severity:      findings.SevLow, SourceEngine: "config-scanner",
		},
	}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		ff = append(ff, ffFinding("/repo/src/"+name+".go", 3, "MD5", findings.SevCritical, "", "SHA-256"))
	}
	ff = append(ff, ffFinding("/repo/src/zz.go", 8, "DH", findings.SevCritical, "immediate", "ML-KEM-768"))
	return ff
}

func TestTable_FixFirstBlock(t *testing.T) {
	out := renderTable(t, fixFirstFixture(), TableOptions{})
	// After the verdict line, before the rows.
	mustOrder(t, out, "11 findings: 10 critical, 1 low", "Fix first:",
		"1. cfg/nginx.conf:2  (3 findings, critical, 2 HNDL immediate)",
		"ECDHE, RSA, 3DES → ML-KEM-768 (and 2 other targets)",
		"2. src/zz.go:8  (1 finding, critical, 1 HNDL immediate)",
		"SEV      ALGORITHM", "Total: 11 findings")

	block := out[strings.Index(out, "Fix first:"):strings.Index(out, "SEV      ALGORITHM")]
	if strings.Contains(block, "6. ") || !strings.Contains(block, "5. ") {
		t.Errorf("the block must list exactly %d of the 8 units:\n%s", FixFirstMax, block)
	}
}

func TestTable_NoFixFirstWithoutActionableFindings(t *testing.T) {
	info := ffFinding("/repo/a.go", 1, "AES-256", findings.SevInfo, "", "")
	info.QuantumRisk = findings.QRResistant
	if out := renderTable(t, []findings.UnifiedFinding{info}, TableOptions{ShowAll: true}); strings.Contains(out, "Fix first") {
		t.Errorf("nothing to fix, but a Fix first block was printed:\n%s", out)
	}
}

func TestTable_FixFirstHonoursMinSeverity(t *testing.T) {
	out := renderTable(t, fixFirstFixture(), TableOptions{MinSeverity: "critical"})
	if strings.Contains(out, "TLS 1.3 disabled") {
		t.Errorf("a low finding leaked into the output with --min-severity critical:\n%s", out)
	}
}

func TestTable_HNDLImmediateFirstWithinSeverityBand(t *testing.T) {
	out := renderTable(t, fixFirstFixture(), TableOptions{})
	rows := out[strings.Index(out, "SEV      ALGORITHM"):]
	// Criticals: the HNDL-immediate rows (by path, line), then the rest by path.
	mustOrder(t, rows, "ECDHE", "RSA", "DH", "3DES", "src/a.go:3", "src/f.go:3", "LOW")
}

func TestTable_AgilityRowHasReadableName(t *testing.T) {
	out := renderTable(t, fixFirstFixture(), TableOptions{})
	// The directive is in DETAILS, so the name fits the ALGORITHM column.
	if !strings.Contains(out, "LOW      TLS 1.3 disabled       cfg/nginx.conf:1 agility setting ssl_protocols") {
		t.Errorf("agility row must show a readable name and its directive:\n%s", out)
	}
	if strings.Contains(out, "tls-max-version") {
		t.Errorf("raw agility id leaked into the table:\n%s", out)
	}
}

func TestTable_NoDuplicateSeverityFooter(t *testing.T) {
	out := renderTable(t, fixFirstFixture(), TableOptions{})
	if strings.Contains(out, "\nSeverity: ") {
		t.Errorf("the severity breakdown is in the verdict line; the footer must not repeat it:\n%s", out)
	}
}

func TestScoreColorCode(t *testing.T) {
	cases := []struct {
		score                int
		hasCritical, partial bool
		want                 string
	}{
		{93, false, false, "1;32"},
		{93, true, false, ""},
		{93, false, true, ""},
		{75, false, false, "34"},
		{75, true, false, ""},
		{75, false, true, ""},
		{60, true, true, "33"},
		{40, false, false, "1;33"},
		{10, true, false, "1;31"},
	}
	for _, tc := range cases {
		if got := scoreColorCode(tc.score, tc.hasCritical, tc.partial); got != tc.want {
			t.Errorf("scoreColorCode(%d, critical=%v, partial=%v) = %q, want %q",
				tc.score, tc.hasCritical, tc.partial, got, tc.want)
		}
	}
}

// colourTable renders res with colour forced on.
func colourTable(t *testing.T, res ScanResult) string {
	t.Helper()
	useColor = true
	defer func() { useColor = false }()
	var buf strings.Builder
	if err := WriteTable(&buf, res); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTable_PartialGradeNeverGreen(t *testing.T) {
	low := ffFinding("/repo/app.yml", 4, "AES-128", findings.SevLow, "", "AES-256")
	low.QuantumRisk = findings.QRWeakened
	res := BuildResult("0.1.0", "/repo", []string{"config-scanner"}, []findings.UnifiedFinding{low})
	if res.QRS == nil || res.QRS.Score < 85 {
		t.Fatalf("fixture must score an A, got %+v", res.QRS)
	}
	const green, blue = "\033[1;32m", "\033[34m"
	if out := colourTable(t, res); !strings.Contains(out, green+res.QRS.Grade) {
		t.Fatalf("a complete A with no criticals is green; got:\n%q", out)
	}

	res.QRS.Partial = true
	res.QRS.PartialReason = "no source-code engine ran"
	out := colourTable(t, res)
	plain := stripANSI(out)
	mustOrder(t, plain, "(partial: no source-code engine ran) grade "+res.QRS.Grade)
	mustOrder(t, plain, "Quantum Readiness Score: ", "[partial: no source-code engine ran]", "(Grade: "+res.QRS.Grade+")")
	summary := out[strings.Index(out, "Quantum Readiness Score:"):]
	summary = summary[:strings.Index(summary, "\n")]
	if strings.Contains(summary, green) || strings.Contains(summary, blue) {
		t.Errorf("a partial grade must not be green or blue: %q", summary)
	}
}

func TestTable_NoGoodGradeColourWithCriticals(t *testing.T) {
	// One critical among many safe findings still scores well.
	ff := []findings.UnifiedFinding{ffFinding("/repo/a.go", 1, "MD5", findings.SevCritical, "", "SHA-256")}
	ff[0].QuantumRisk = findings.QRDeprecated
	for i := 0; i < 60; i++ {
		s := ffFinding("/repo/safe.go", i+1, "ML-KEM-768", findings.SevInfo, "", "")
		s.QuantumRisk = findings.QRSafe
		ff = append(ff, s)
	}
	res := BuildResult("0.1.0", "/repo", []string{"astgrep"}, ff)
	if res.QRS == nil {
		t.Skip("no QRS computed")
	}
	// Whatever the fixture scores, pin the grade to an A to test the colour.
	res.QRS.Score, res.QRS.Grade = 93, "A"
	out := colourTable(t, res)
	summary := out[strings.Index(out, "Quantum Readiness Score:"):]
	summary = summary[:strings.Index(summary, "\n")]
	if strings.Contains(summary, "\033[1;32m") || strings.Contains(summary, "\033[34m") {
		t.Errorf("no grade may be green or blue while critical findings exist: %q", summary)
	}
}
