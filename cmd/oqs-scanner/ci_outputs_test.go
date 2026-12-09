package main

// ci_outputs_test.go covers the CI-integration surface: several reports
// from one scan, the scanner ignoring its own reports, --baseline gating,
// diff --staged / --changed-lines-only / --changed-files, GitHub
// annotations, and the action entrypoint running a single scan.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/baseline"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/gitutil"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

var (
	ciBinOnce sync.Once
	ciBinDir  string
	ciBinErr  error
)

// ciScanner returns the path of an oqs-scanner binary built once for all
// the tests in this file.
func ciScanner(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the scanner binary")
	}
	ciBinOnce.Do(func() {
		ciBinDir, ciBinErr = os.MkdirTemp("", "oqs-ci-bin-")
		if ciBinErr != nil {
			return
		}
		name := "oqs-scanner"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		if out, err := exec.Command("go", "build", "-o", filepath.Join(ciBinDir, name), ".").CombinedOutput(); err != nil {
			ciBinErr = errors.New("go build: " + err.Error() + "\n" + string(out))
		}
	})
	if ciBinErr != nil {
		t.Fatal(ciBinErr)
	}
	name := "oqs-scanner"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(ciBinDir, name)
}

// runScanner runs the binary in dir and returns exit code, stdout, stderr.
func runScanner(t *testing.T, dir string, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(ciScanner(t), args...)
	cmd.Dir = dir
	home := t.TempDir()
	cmd.Env = append(os.Environ(), "HOME="+home, "OQS_API_KEY=", "GITHUB_ACTIONS=", "OQS_SARIF_CATEGORY=")
	cmd.Env = append(cmd.Env, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run oqs-scanner %v: %v", args, err)
		}
		code = ee.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

const legacyNginxFixture = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA;\n}\n"

const nginxFixture = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n}\n"

func writeFixture(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// ciRepo is a git repository with svc/nginx.conf committed on main.
func ciRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "-b", "main")
	gitIn(t, dir, "config", "user.email", "test@example.com")
	gitIn(t, dir, "config", "user.name", "Test")
	writeFixture(t, dir, "svc/nginx.conf", nginxFixture)
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "base")
	return dir
}

type jsonReportDoc struct {
	SchemaVersion string `json:"schemaVersion"`
	Target        string `json:"target"`
	Baseline      *struct {
		New       int `json:"new"`
		Unchanged int `json:"unchanged"`
	} `json:"baseline"`
	Findings []struct {
		RuleID        string            `json:"ruleId"`
		Fingerprint   string            `json:"fingerprint"`
		BaselineState string            `json:"baselineState"`
		Severity      string            `json:"severity"`
		Location      findings.Location `json:"location"`
	} `json:"findings"`
}

func readJSONReport(t *testing.T, path string) jsonReportDoc {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc jsonReportDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func reportFiles(doc jsonReportDoc) map[string]int {
	out := map[string]int{}
	for _, f := range doc.Findings {
		out[f.Location.File]++
	}
	return out
}

var configOnly = []string{"--engine", "config-scanner", "--no-config", "--offline"}

// One scan writes every requested format, and a second scan of the same
// tree — now containing those reports — finds nothing in them. Before the
// fix the JSON report was read back as a config file (RSA-2048, MD5, ...).
func TestScan_ManyOutputsAndNeverScansOwnReports(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "nginx.conf", nginxFixture)

	args := append([]string{"scan", ".", "--format", "json", "--output", "oqs-results.json",
		"--output-format", "sarif=oqs-results.sarif",
		"--output-format", "cbom=oqs.cbom.json",
		"--output-format", "csv=oqs.csv",
		"--output-format", "html=oqs.html",
		"--output-format", "junit=oqs.junit.xml",
		"--output-format", "gitlab-sast=gl-sast.json",
		"--output-format", "gitlab-codequality=gl-cq.json",
	}, configOnly...)
	code, _, stderr := runScanner(t, dir, nil, args...)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if n := strings.Count(stderr, "Scanning "); n != 1 {
		t.Errorf("the scan ran %d times, want once", n)
	}
	for _, f := range []string{"oqs-results.json", "oqs-results.sarif", "oqs.cbom.json", "oqs.csv", "oqs.html", "oqs.junit.xml", "gl-sast.json", "gl-cq.json"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Size() == 0 {
			t.Errorf("report %s was not written: %v", f, err)
		}
	}
	first := readJSONReport(t, filepath.Join(dir, "oqs-results.json"))
	if len(first.Findings) == 0 {
		t.Fatal("fixture produced no findings")
	}
	if first.SchemaVersion != output.SchemaVersion || !filepath.IsAbs(first.Target) {
		t.Errorf("schemaVersion=%q target=%q", first.SchemaVersion, first.Target)
	}
	if got := reportFiles(first); len(got) != 1 || got["nginx.conf"] == 0 {
		t.Errorf("finding files = %v, want only the target-relative nginx.conf", got)
	}

	// Second run: every report from the first is now part of the tree.
	code, _, stderr = runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "json", "--output", filepath.Join(t.TempDir(), "second.json")}, configOnly...)...)
	if code != 0 {
		t.Fatalf("second scan exit %d\n%s", code, stderr)
	}
	out := filepath.Join(dir, "third.json")
	code, _, stderr = runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "json", "--output", out}, configOnly...)...)
	if code != 0 {
		t.Fatalf("third scan exit %d\n%s", code, stderr)
	}
	third := readJSONReport(t, out)
	if got := reportFiles(third); len(got) != 1 || got["nginx.conf"] != len(first.Findings) {
		t.Errorf("rescan with reports in the tree found %v, want the same %d findings in nginx.conf only", got, len(first.Findings))
	}
}

// --output is excluded even when the existing file is not (yet) a report:
// here it is a config file the scanner would otherwise read.
func TestScan_OutputFileIsNotScanned(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "nginx.conf", nginxFixture)
	writeFixture(t, dir, "out/old.conf", nginxFixture)
	code, stdout, stderr := runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "json", "--output-format", "table=out/old.conf"}, configOnly...)...)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	var doc jsonReportDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not the JSON report: %v\n%s", err, stdout)
	}
	if got := reportFiles(doc); got["out/old.conf"] != 0 || got["nginx.conf"] == 0 {
		t.Errorf("finding files = %v; the file being written must not be scanned", got)
	}
}

func TestScan_OutputFormatFlagErrors(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "nginx.conf", nginxFixture)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--output-format", "sarif"}, "expected format=path"},
		{[]string{"--output-format", "nope=x"}, `unknown format "nope"`},
		{[]string{"--output-format", "json=a.json", "--output-format", "sarif=a.json"}, "both write to"},
		{[]string{"--output", "a.json", "--output-format", "sarif=a.json"}, "same file as --output"},
		{[]string{"--format", "nope"}, "--format"},
		{[]string{"--baseline", "missing.json"}, "--baseline"},
	} {
		code, _, stderr := runScanner(t, dir, nil, append(append([]string{"scan", "."}, c.args...), configOnly...)...)
		if code != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: exit %d, stderr %q; want exit 2 mentioning %q", c.args, code, stderr, c.want)
		}
		if strings.Contains(stderr, "Scanning ") {
			t.Errorf("%v: the scan must not start with invalid flags", c.args)
		}
	}
}

// --baseline: existing findings do not fail --fail-on; a new one does; the
// JSON and SARIF forms of the baseline behave the same.
func TestScan_BaselineGatesOnlyNewFindings(t *testing.T) {
	dir := ciRepo(t)
	base := t.TempDir()
	baseJSON := filepath.Join(base, "base.json")
	baseSARIF := filepath.Join(base, "base.sarif")
	code, _, stderr := runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "json", "--output", baseJSON, "--output-format", "sarif=" + baseSARIF, "--fail-on", "high"}, configOnly...)...)
	if code != 1 {
		t.Fatalf("without a baseline the critical findings must fail --fail-on high: exit %d\n%s", code, stderr)
	}
	baseDoc := readJSONReport(t, baseJSON)

	for _, bl := range []string{baseJSON, baseSARIF} {
		code, _, stderr = runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "json", "--output", filepath.Join(base, "same.json"), "--baseline", bl, "--fail-on", "high"}, configOnly...)...)
		if code != 0 {
			t.Fatalf("baseline %s: unchanged tree must pass: exit %d\n%s", filepath.Base(bl), code, stderr)
		}
		if !strings.Contains(stderr, "0 new,") {
			t.Errorf("baseline %s: summary missing from stderr:\n%s", filepath.Base(bl), stderr)
		}
	}

	// Add a new finding above the existing ones and shift them down.
	writeFixture(t, dir, "svc/nginx.conf", "# edge proxy\n\n"+strings.Replace(nginxFixture, "  ssl_ciphers", "  ssl_ecdh_curve secp384r1;\n  ssl_ciphers", 1))
	writeFixture(t, dir, "legacy/nginx.conf", "server {\n  ssl_ciphers DES-CBC3-SHA;\n}\n")
	after := filepath.Join(base, "after.json")
	afterSARIF := filepath.Join(base, "after.sarif")
	code, _, stderr = runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "json", "--output", after, "--output-format", "sarif=" + afterSARIF, "--baseline", baseJSON, "--fail-on", "high"}, configOnly...)...)
	doc := readJSONReport(t, after)
	if doc.Baseline == nil || doc.Baseline.Unchanged != len(baseDoc.Findings) || doc.Baseline.New == 0 {
		t.Fatalf("baseline summary = %+v, want %d unchanged (line shifts must not make findings new) and some new\n%s", doc.Baseline, len(baseDoc.Findings), stderr)
	}
	known := map[string]bool{}
	for _, f := range baseDoc.Findings {
		known[f.Fingerprint] = true
	}
	newGated := 0
	for _, f := range doc.Findings {
		wantState := "new"
		if known[f.Fingerprint] {
			wantState = "unchanged"
		}
		if f.BaselineState != wantState {
			t.Errorf("%s %s:%d baselineState = %q, want %q", f.RuleID, f.Location.File, f.Location.Line, f.BaselineState, wantState)
		}
		if wantState == "new" && (f.Severity == "critical" || f.Severity == "high") {
			newGated++
		}
	}
	wantCode := 0
	if newGated > 0 {
		wantCode = 1
	}
	if code != wantCode {
		t.Errorf("exit %d with %d new high/critical finding(s), want %d\n%s", code, newGated, wantCode, stderr)
	}
	if newGated == 0 {
		t.Fatal("fixture should introduce at least one new high/critical finding")
	}
	// SARIF keeps every result and marks its state (GitHub treats a result
	// missing from an upload as fixed).
	sarif, err := os.ReadFile(afterSARIF)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(sarif, []byte(`"baselineState": "unchanged"`)) || !bytes.Contains(sarif, []byte(`"baselineState": "new"`)) {
		t.Error("SARIF must mark results new/unchanged")
	}
	// The scan target was the repository root: URIs are root-relative.
	if !bytes.Contains(sarif, []byte(`"uri": "svc/nginx.conf"`)) {
		t.Error("SARIF URI must be svc/nginx.conf")
	}
}

// A subdirectory scan must still give GitHub repository-relative URIs.
func TestScan_SubdirectorySARIFUsesRepoRoot(t *testing.T) {
	dir := ciRepo(t)
	code, stdout, stderr := runScanner(t, dir, nil, append([]string{"scan", "svc", "--format", "sarif"}, configOnly...)...)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	for _, want := range []string{`"uri": "svc/nginx.conf"`, `"uriBaseId": "%SRCROOT%"`, `"id": "oqs-scanner/svc/"`, `"originalUriBaseIds"`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("SARIF of a subdirectory scan lacks %s", want)
		}
	}
	if strings.Contains(stdout, `"uri": "nginx.conf"`) {
		t.Error("URI is relative to the scanned subdirectory, not the repository root")
	}
}

func TestDiff_StagedChangedLinesAndManifest(t *testing.T) {
	dir := ciRepo(t)
	args := func(extra ...string) []string {
		return append([]string{"diff", ".", "--format", "json", "--no-config", "--offline", "--engine", "config-scanner"}, extra...)
	}
	parse := func(stdout string) jsonReportDoc {
		var doc jsonReportDoc
		if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
			t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
		}
		return doc
	}

	// Nothing staged: clean exit, empty report.
	code, stdout, stderr := runScanner(t, dir, nil, args("--staged", "--quick", "--fail-on", "high")...)
	if code != 0 || len(parse(stdout).Findings) != 0 {
		t.Fatalf("nothing staged: exit %d, findings %d\n%s", code, len(parse(stdout).Findings), stderr)
	}

	// Stage a change that adds one weak line; leave another file unstaged.
	writeFixture(t, dir, "svc/nginx.conf", strings.Replace(nginxFixture, "  ssl_ciphers", "  ssl_ecdh_curve secp384r1;\n  ssl_ciphers", 1))
	writeFixture(t, dir, "unstaged/nginx.conf", nginxFixture)
	gitIn(t, dir, "add", "svc/nginx.conf")

	code, stdout, stderr = runScanner(t, dir, nil, args("--staged", "--fail-on", "high")...)
	whole := parse(stdout)
	if code != 1 {
		t.Fatalf("staged file with critical findings must fail: exit %d\n%s", code, stderr)
	}
	if got := reportFiles(whole); len(got) != 1 || got["svc/nginx.conf"] == 0 {
		t.Fatalf("staged scan covered %v, want only svc/nginx.conf", got)
	}

	code, stdout, stderr = runScanner(t, dir, nil, args("--staged", "--changed-lines-only")...)
	lines := parse(stdout)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if len(lines.Findings) == 0 || len(lines.Findings) >= len(whole.Findings) {
		t.Fatalf("--changed-lines-only kept %d of %d findings, want only those on the added line", len(lines.Findings), len(whole.Findings))
	}
	for _, f := range lines.Findings {
		if f.Location.Line != 4 {
			t.Errorf("finding on line %d survived --changed-lines-only (only line 4 was added)", f.Location.Line)
		}
	}

	// Commit and compare against main the same way.
	gitIn(t, dir, "checkout", "-q", "-b", "feature")
	gitIn(t, dir, "commit", "-q", "-m", "curve")
	_, stdout, _ = runScanner(t, dir, nil, args("--base", "main", "--changed-lines-only")...)
	if got := parse(stdout); len(got.Findings) != len(lines.Findings) {
		t.Errorf("--base main --changed-lines-only = %d findings, want %d", len(got.Findings), len(lines.Findings))
	}
	// From a subdirectory: changed files are found relative to it.
	_, stdout, _ = runScanner(t, dir, nil, append([]string{"diff", "svc", "--format", "json", "--no-config", "--offline", "--engine", "config-scanner"}, "--base", "main")...)
	if got := reportFiles(parse(stdout)); got["nginx.conf"] == 0 {
		t.Errorf("diff of a subdirectory found %v, want findings in nginx.conf", got)
	}

	// Manifest: no git needed, entries outside the tree or missing are ignored.
	manifest := filepath.Join(t.TempDir(), "changed.txt")
	if err := os.WriteFile(manifest, []byte("unstaged/nginx.conf\nmissing.conf\n../outside.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr = runScanner(t, dir, nil, args("--changed-files", manifest)...)
	if got := reportFiles(parse(stdout)); len(got) != 1 || got["unstaged/nginx.conf"] == 0 {
		t.Errorf("--changed-files scanned %v, want only unstaged/nginx.conf\n%s", got, stderr)
	}

	for _, c := range []struct {
		extra []string
		want  string
	}{
		{nil, "--base is required"},
		{[]string{"--base", "main", "--staged"}, "mutually exclusive"},
		{[]string{"--changed-files", manifest, "--changed-lines-only"}, "cannot be combined"},
		{[]string{"--base", "no-such-ref"}, "get changed files"},
	} {
		code, _, stderr := runScanner(t, dir, nil, args(c.extra...)...)
		if code != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("diff %v: exit %d stderr %q; want exit 2 mentioning %q", c.extra, code, stderr, c.want)
		}
	}
}

func TestScan_GitHubAnnotationsForFailingFindings(t *testing.T) {
	dir := ciRepo(t)
	run := func(env []string, extra ...string) (int, string, string) {
		return runScanner(t, dir, env, append(append([]string{"scan", "svc", "--format", "json"}, extra...), configOnly...)...)
	}
	gha := []string{"GITHUB_ACTIONS=true"}

	code, stdout, stderr := run(gha, "--fail-on", "high")
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if !json.Valid([]byte(stdout)) {
		t.Error("annotations must not corrupt the report on stdout")
	}
	if !strings.Contains(stderr, "::error file=svc/nginx.conf,line=4,title=OQS-ALG-") {
		t.Errorf("no ::error annotation with a repository-relative path:\n%s", stderr)
	}
	if strings.Contains(stderr, "TLSv1.2 (medium)") && strings.Contains(stderr, "::error file=svc/nginx.conf,line=3") {
		t.Error("findings below --fail-on must not be annotated")
	}

	if _, _, stderr = run(gha); strings.Contains(stderr, "::error") || strings.Contains(stderr, "::warning") {
		t.Error("no annotations without --fail-on")
	}
	if _, _, stderr = run(nil, "--fail-on", "high"); strings.Contains(stderr, "::error") {
		t.Error("no annotations outside GitHub Actions")
	}
	if _, _, stderr = run(gha, "--fail-on", "high", "--ci-mode", "silent"); strings.Contains(stderr, "::error") {
		t.Error("no annotations in silent mode")
	}
	code, _, stderr = run(gha, "--fail-on", "high", "--ci-mode", "advisory")
	if code != 0 || strings.Contains(stderr, "::error") || !strings.Contains(stderr, "::warning file=svc/nginx.conf") {
		t.Errorf("advisory mode must annotate with ::warning and exit 0: exit %d\n%s", code, stderr)
	}

	// --format github writes annotations as the report itself.
	code, stdout, _ = runScanner(t, dir, nil, append([]string{"scan", ".", "--format", "github"}, configOnly...)...)
	if code != 0 || !strings.HasPrefix(stdout, "::error file=svc/nginx.conf,line=") {
		t.Errorf("--format github: exit %d, stdout %q", code, stdout)
	}
}

func TestHelp_FormatFlagListsEveryFormat(t *testing.T) {
	for _, sub := range []string{"scan", "diff"} {
		_, stdout, stderr := runScanner(t, t.TempDir(), nil, sub, "--help")
		help := stdout + stderr
		for _, f := range output.SupportedFormats() {
			if !strings.Contains(help, f) {
				t.Errorf("%s --help does not mention format %q", sub, f)
			}
		}
		for _, flag := range []string{"--output-format", "--baseline"} {
			if !strings.Contains(help, flag) {
				t.Errorf("%s --help lacks %s", sub, flag)
			}
		}
	}
	a, _ := loadActionYAML(t)
	for _, f := range []string{"json", "table", "sarif", "cbom", "html", "csv", "junit"} {
		if !strings.Contains(a.Inputs["format"].Description, f) {
			t.Errorf("action.yml format input description does not list %q", f)
		}
	}
}

func TestParseExtraOutputs(t *testing.T) {
	got, err := parseExtraOutputs([]string{"sarif=a.sarif", " json =dir/with=equals.json"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (extraOutput{"sarif", "a.sarif"}) || got[1] != (extraOutput{"json", "dir/with=equals.json"}) {
		t.Errorf("parsed %+v", got)
	}
	skip := reportSkipFiles("out.json", got, "base.json")
	if len(skip) != 4 {
		t.Fatalf("skip files = %v", skip)
	}
	for _, p := range skip {
		if !filepath.IsAbs(p) {
			t.Errorf("skip file %q must be absolute", p)
		}
	}
	if len(reportSkipFiles("", nil, "")) != 0 {
		t.Error("no report files, no skip list")
	}
}

func TestGatedView_BaselineRestrictsPolicyInput(t *testing.T) {
	mk := func(name string, line int, risk findings.QuantumRisk) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location: findings.Location{File: "/repo/a.go", Line: line}, Algorithm: &findings.Algorithm{Name: name},
			QuantumRisk: risk, Severity: findings.SevHigh,
		}
	}
	ff := []findings.UnifiedFinding{mk("RSA", 1, findings.QRVulnerable), mk("ECDSA", 2, findings.QRVulnerable), mk("ML-KEM-768", 3, findings.QRSafe)}
	plain := output.BuildResult("1", "/repo", nil, ff)
	if gated, view := gatedView(ff, plain); len(gated) != 3 || view.Summary.QuantumVulnerable != 2 {
		t.Errorf("without a baseline nothing changes: %d findings, %d vulnerable", len(gated), view.Summary.QuantumVulnerable)
	}
	fps := plain.Fingerprints()
	withBase := output.BuildResult("1", "/repo", nil, ff,
		output.WithBaseline(&output.Baseline{Fingerprints: map[string]bool{fps[0]: true, fps[2]: true}}))
	gated, view := gatedView(ff, withBase)
	if len(gated) != 1 || gated[0].Algorithm.Name != "ECDSA" {
		t.Fatalf("gated = %v, want only the new ECDSA finding", gated)
	}
	if view.Summary.QuantumVulnerable != 1 || view.Summary.QuantumSafe != 0 {
		t.Errorf("policy counts must cover new findings only: %+v", view.Summary)
	}
	if withBase.Summary.QuantumVulnerable != 2 || view.QRS != withBase.QRS {
		t.Error("the report's own summary and readiness score must not change")
	}
}

func TestFilterChangedLines(t *testing.T) {
	root := filepath.FromSlash("/repo")
	mk := func(file string, line int) findings.UnifiedFinding {
		return findings.UnifiedFinding{Location: findings.Location{File: file, Line: line}}
	}
	changed := gitutil.ChangedLineSet{"svc/a.conf": {{Start: 3, End: 4}}, "b.pem": nil}
	in := []findings.UnifiedFinding{
		mk(filepath.Join(root, "svc", "a.conf"), 3),
		mk(filepath.Join(root, "svc", "a.conf"), 9),
		mk(filepath.Join(root, "svc", "a.conf"), 0), // file-level finding in a changed file
		mk(filepath.Join(root, "b.pem"), 0),         // changed, but no added lines
		mk(filepath.Join(root, "c.go"), 3),
		mk("(tls-probe)/h:443#kex", 0),
	}
	got := filterChangedLines(in, root, changed)
	if len(got) != 3 || got[0].Location.Line != 3 || got[1].Location.Line != 0 || got[2].Location.File != "(tls-probe)/h:443#kex" {
		t.Errorf("kept %+v", got)
	}
}

// pkg/baseline cannot import pkg/output; the two must agree on the key.
func TestBaselineFingerprintKeyMatchesOutput(t *testing.T) {
	if baseline.FingerprintKey != output.FingerprintKey {
		t.Fatalf("baseline reads %q but SARIF writes %q", baseline.FingerprintKey, output.FingerprintKey)
	}
	if baseline.FingerprintVersion != output.FingerprintVersion {
		t.Fatalf("baseline accepts fingerprint version %q but reports carry %q", baseline.FingerprintVersion, output.FingerprintVersion)
	}
	if baseline.OmittedFingerprintsProperty != output.OmittedFingerprintsProperty {
		t.Fatalf("baseline reads %q but SARIF writes %q", baseline.OmittedFingerprintsProperty, output.OmittedFingerprintsProperty)
	}
}

// The action entrypoint runs the scan once, publishes the reports into the
// workspace, sets the count outputs from the right fields, and a second run
// in the same workspace is not polluted by the first run's reports.
func TestActionEntrypoint_SingleScanOutputsAndNoPhantoms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("entrypoint.sh is a POSIX shell script")
	}
	for _, tool := range []string{"sh", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	a, repoRoot := loadActionYAML(t)
	binDir := filepath.Dir(ciScanner(t))
	work := entrypointFixture(t)
	args := defaultActionArgs(t, a)

	run := func(extraEnv ...string) (int, string, map[string]string, string) {
		ghOut := filepath.Join(t.TempDir(), "github_output")
		ghSum := filepath.Join(t.TempDir(), "summary.md")
		home := t.TempDir()
		cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "entrypoint.sh")}, args...)...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"HOME="+home, "OQS_CI_CACHE_PATH="+filepath.Join(home, "cache.json"),
			"GITHUB_OUTPUT="+ghOut, "GITHUB_STEP_SUMMARY="+ghSum, "GITHUB_EVENT_NAME=", "OQS_API_KEY=",
			"RUNNER_TEMP="+t.TempDir(), "GITHUB_ACTIONS=true",
			"OQS_EXTRA_ARGS=--engine config-scanner --offline",
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("entrypoint.sh: %v\n%s", err, out)
			}
			code = ee.ExitCode()
		}
		outputs := map[string]string{}
		data, _ := os.ReadFile(ghOut)
		for _, line := range strings.Split(string(data), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				outputs[k] = v
			}
		}
		summary, _ := os.ReadFile(ghSum)
		return code, string(out), outputs, string(summary)
	}

	code, out, outputs, summary := run()
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if n := strings.Count(out, "Scanning "); n != 1 {
		t.Errorf("entrypoint ran %d scans, want 1\n%s", n, out)
	}
	for _, f := range []string{"oqs-results.json", "oqs-results.sarif", "oqs-results"} {
		if _, err := os.Stat(filepath.Join(work, f)); err != nil {
			t.Errorf("%s not published into the workspace: %v", f, err)
		}
	}
	doc := readJSONReport(t, filepath.Join(work, "oqs-results.json"))
	critical := 0
	for _, f := range doc.Findings {
		if f.Severity == "critical" {
			critical++
		}
	}
	var raw struct {
		Summary struct {
			QuantumVulnerable int `json:"quantumVulnerable"`
			TotalFindings     int `json:"totalFindings"`
		} `json:"summary"`
	}
	data, _ := os.ReadFile(filepath.Join(work, "oqs-results.json"))
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	itoa := func(n int) string { b, _ := json.Marshal(n); return string(b) }
	if outputs["critical-count"] != itoa(critical) {
		t.Errorf("critical-count = %q, want %d (findings with critical severity)", outputs["critical-count"], critical)
	}
	if outputs["quantum-vulnerable-count"] != itoa(raw.Summary.QuantumVulnerable) {
		t.Errorf("quantum-vulnerable-count = %q, want %d", outputs["quantum-vulnerable-count"], raw.Summary.QuantumVulnerable)
	}
	if outputs["finding-count"] != itoa(raw.Summary.TotalFindings) || outputs["sarif-path"] != "oqs-results.sarif" {
		t.Errorf("outputs = %v", outputs)
	}
	for _, want := range []string{"### Top findings", "| Severity | Algorithm | Location | Recommended target |", "nginx.conf:4"} {
		if !strings.Contains(summary, want) {
			t.Errorf("step summary lacks %q:\n%s", want, summary)
		}
	}

	// Second run, same workspace: the published reports are now in the tree.
	code, out, outputs2, _ := run("OQS_BASELINE=oqs-results.json")
	if code != 0 {
		t.Fatalf("second run exit %d\n%s", code, out)
	}
	if outputs2["finding-count"] != outputs["finding-count"] {
		t.Errorf("second run found %s findings, first %s: the scanner read its own reports", outputs2["finding-count"], outputs["finding-count"])
	}
	if outputs2["new-finding-count"] != "0" {
		t.Errorf("new-finding-count = %q with the previous report as baseline, want 0", outputs2["new-finding-count"])
	}
	for f := range reportFiles(readJSONReport(t, filepath.Join(work, "oqs-results.json"))) {
		if f != "nginx.conf" {
			t.Errorf("finding in %s", f)
		}
	}

	// data-lifetime-years reaches the (single) scan.
	idx := -1
	for i, rawArg := range a.Runs.Args {
		if strings.Contains(rawArg, "inputs.data-lifetime-years") {
			idx = i
		}
	}
	args[idx] = "30"
	if _, out, _, _ = run(); !strings.Contains(out, "Data lifetime: 30 years") {
		t.Errorf("data-lifetime-years was not passed to the scan:\n%s", out)
	}
}

// Diff mode on a shallow clone: the base branch tip is fetched; a base that
// cannot be fetched is a clear ::error and exit 2, not a silent full pass.
func TestActionEntrypoint_DiffModeShallowClone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("entrypoint.sh is a POSIX shell script")
	}
	for _, tool := range []string{"sh", "python3", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	a, repoRoot := loadActionYAML(t)
	binDir := filepath.Dir(ciScanner(t))

	origin := ciRepo(t)
	gitIn(t, origin, "checkout", "-q", "-b", "feature")
	writeFixture(t, origin, "new/nginx.conf", "server {\n  ssl_ciphers DES-CBC3-SHA;\n}\n")
	gitIn(t, origin, "add", "-A")
	gitIn(t, origin, "commit", "-q", "-m", "feature")
	clone := filepath.Join(t.TempDir(), "checkout")
	gitIn(t, t.TempDir(), "clone", "-q", "--depth", "1", "--branch", "feature", "file://"+origin, clone)

	args := defaultActionArgs(t, a)
	for i, rawArg := range a.Runs.Args {
		if strings.Contains(rawArg, "inputs.mode") {
			args[i] = "diff"
		}
	}
	run := func(env ...string) (int, string) {
		home := t.TempDir()
		cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "entrypoint.sh")}, args...)...)
		cmd.Dir = clone
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"HOME="+home, "OQS_CI_CACHE_PATH="+filepath.Join(home, "cache.json"),
			"GITHUB_OUTPUT=", "GITHUB_STEP_SUMMARY=", "GITHUB_EVENT_NAME=pull_request", "OQS_API_KEY=",
			"OQS_BASE=", "DIFF_BASE=", "GITHUB_WORKSPACE="+clone,
			"OQS_EXTRA_ARGS=--engine config-scanner --offline",
		)
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("entrypoint.sh: %v\n%s", err, out)
			}
			code = ee.ExitCode()
		}
		return code, string(out)
	}

	code, out := run("GITHUB_BASE_REF=main")
	if code != 0 {
		t.Fatalf("diff against the PR base on a shallow clone: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "changed between origin/main and HEAD") {
		t.Errorf("base did not default to origin/$GITHUB_BASE_REF:\n%s", out)
	}
	got := reportFiles(readJSONReport(t, filepath.Join(clone, "oqs-results.json")))
	if len(got) != 1 || got["new/nginx.conf"] == 0 {
		t.Errorf("diff scanned %v, want only new/nginx.conf", got)
	}

	code, out = run("OQS_BASE=origin/does-not-exist")
	if code != 2 || !strings.Contains(out, "::error") || !strings.Contains(out, "fetch-depth: 0") {
		t.Errorf("unavailable base: exit %d, want 2 with an ::error naming fetch-depth: 0\n%s", code, out)
	}
}

func TestCIFiles_ParseAndUseNativeWriters(t *testing.T) {
	_, repoRoot := loadActionYAML(t)

	var hooks []struct {
		ID            string   `yaml:"id"`
		Name          string   `yaml:"name"`
		Entry         string   `yaml:"entry"`
		Language      string   `yaml:"language"`
		Args          []string `yaml:"args"`
		PassFilenames *bool    `yaml:"pass_filenames"`
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, ".pre-commit-hooks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &hooks); err != nil {
		t.Fatalf(".pre-commit-hooks.yaml: %v", err)
	}
	if len(hooks) == 0 {
		t.Fatal("no pre-commit hooks defined")
	}
	for _, h := range hooks {
		if h.ID == "" || h.Name == "" || h.Language == "" {
			t.Errorf("hook %+v lacks id, name or language", h)
		}
		if !strings.HasPrefix(h.Entry, "oqs-scanner diff --staged") {
			t.Errorf("hook %s entry = %q, want the staged diff", h.ID, h.Entry)
		}
		if h.PassFilenames == nil || *h.PassFilenames {
			t.Errorf("hook %s must set pass_filenames: false (diff takes no file arguments)", h.ID)
		}
		if !strings.Contains(strings.Join(h.Args, " "), "--fail-on") {
			t.Errorf("hook %s has no --fail-on gate", h.ID)
		}
	}

	var gl map[string]struct {
		Script    []string `yaml:"script"`
		Artifacts struct {
			Reports map[string]string `yaml:"reports"`
		} `yaml:"artifacts"`
	}
	data, err = os.ReadFile(filepath.Join(repoRoot, ".gitlab-ci-template.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &gl); err != nil {
		t.Fatalf(".gitlab-ci-template.yml: %v", err)
	}
	job := gl[".oqs-scanner"]
	script := strings.Join(job.Script, "\n")
	if n := strings.Count(script, "oqs-scanner ${SCAN_SUBCMD}"); n != 1 {
		t.Errorf("GitLab template runs the scan %d times, want once", n)
	}
	for _, want := range []string{"gitlab-sast=", "gitlab-codequality=", "sarif=", "mktemp -d"} {
		if !strings.Contains(script, want) {
			t.Errorf("GitLab template script lacks %q", want)
		}
	}
	if strings.Contains(script, "severity_map") {
		t.Error("GitLab template still converts SARIF with inline Python")
	}
	if job.Artifacts.Reports["sast"] == "" || job.Artifacts.Reports["codequality"] == "" {
		t.Errorf("GitLab report artifacts = %v", job.Artifacts.Reports)
	}
}

// Findings in test and fixture files are reported but, like --fail-on and
// the readiness score, they do not fail --compliance, are not ::error
// annotations and are not evaluated by compliance-report — unless the run
// asks for them with --include-tests.
func TestComplianceAndAnnotationsIgnoreTestFilesByDefault(t *testing.T) {
	dir := t.TempDir()
	// Broken today (TLS 1.0, 3DES), so the run fails on its own merits and
	// not on a future CNSA 2.0 date, which is only a warning.
	writeFixture(t, dir, "testdata/nginx.conf", legacyNginxFixture)
	gha := []string{"GITHUB_ACTIONS=true"}
	scan := func(extra ...string) (int, string) {
		args := append([]string{"scan", dir, "--format", "json", "--output", filepath.Join(t.TempDir(), "r.json"),
			"--compliance", "cnsa-2.0,pci-dss-4.0", "--fail-on", "low"}, configOnly...)
		code, _, stderr := runScanner(t, dir, gha, append(args, extra...)...)
		return code, stderr
	}

	code, stderr := scan()
	if code != 0 {
		t.Fatalf("test-only findings failed the run: exit %d\n%s", code, stderr)
	}
	if strings.Count(stderr, "Compliance: PASS") != 2 || strings.Contains(stderr, "::error") {
		t.Errorf("default run must pass compliance without ::error annotations:\n%s", stderr)
	}

	code, stderr = scan("--include-tests")
	if code != 1 {
		t.Fatalf("--include-tests: exit %d, want 1\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "Compliance: FAIL") || !strings.Contains(stderr, "::error") {
		t.Errorf("--include-tests must fail compliance and annotate:\n%s", stderr)
	}

	report := func(extra ...string) (string, string) {
		args := append([]string{"compliance-report", "--path", dir, "--engine", "config-scanner", "--no-config"}, extra...)
		code, stdout, stderr := runScanner(t, dir, nil, args...)
		if code != 0 {
			t.Fatalf("compliance-report %v: exit %d\n%s", extra, code, stderr)
		}
		return stdout, stderr
	}
	_, stderr = report()
	if !strings.Contains(stderr, "not evaluated (use --include-tests") {
		t.Errorf("compliance-report did not say it left the test findings out:\n%s", stderr)
	}
	withTests, stderr := report("--include-tests")
	if strings.Contains(stderr, "not evaluated") || !strings.Contains(withTests, "**Status:** FAIL") {
		t.Errorf("compliance-report --include-tests must evaluate the test findings:\n%s\n%s", stderr, withTests)
	}
	without, _ := report()
	if !strings.Contains(without, "**Status:** PASS") {
		t.Errorf("compliance-report evaluated a test-file finding by default:\n%s", without)
	}
}

// The step summary's "Top findings" lists what the run is gated on: not
// findings in test files, unless the scan counted them (--include-tests).
func TestActionEntrypoint_StepSummarySkipsTestFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("entrypoint.sh is a POSIX shell script")
	}
	for _, tool := range []string{"sh", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	a, repoRoot := loadActionYAML(t)
	binDir := filepath.Dir(ciScanner(t))
	args := defaultActionArgs(t, a)

	summaryFor := func(extraArgs string) string {
		work := entrypointFixture(t)
		writeFixture(t, work, "testdata/nginx.conf", nginxFixture)
		home := t.TempDir()
		ghSum := filepath.Join(t.TempDir(), "summary.md")
		cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "entrypoint.sh")}, args...)...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"HOME="+home, "OQS_CI_CACHE_PATH="+filepath.Join(home, "cache.json"),
			"GITHUB_OUTPUT=", "GITHUB_STEP_SUMMARY="+ghSum, "GITHUB_EVENT_NAME=", "OQS_API_KEY=",
			"RUNNER_TEMP="+t.TempDir(),
			"OQS_EXTRA_ARGS=--engine config-scanner --offline"+extraArgs,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("entrypoint.sh: %v\n%s", err, out)
		}
		summary, _ := os.ReadFile(ghSum)
		return string(summary)
	}

	summary := summaryFor("")
	if !strings.Contains(summary, "| nginx.conf:4 |") || strings.Contains(summary, "testdata/") {
		t.Errorf("default run: top findings must list nginx.conf and no test file:\n%s", summary)
	}
	if summary = summaryFor(" --include-tests"); !strings.Contains(summary, "| testdata/nginx.conf:4 |") {
		t.Errorf("--include-tests: top findings must list the test file:\n%s", summary)
	}
}
