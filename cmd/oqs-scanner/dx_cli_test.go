package main

// dx_cli_test.go covers the command-line experience: flags validated before
// any engine runs, --quiet / --verbose, aggregated policy messages, history
// scan modes, help text, engine listings and the config subcommands.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/cache"
	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/enginemgr"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/gitutil"
	"github.com/jimbo111/open-quantum-secure/pkg/orchestrator"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/policy"
	"github.com/jimbo111/open-quantum-secure/pkg/store"
)

// confTree is a scan target the embedded config scanner finds crypto in.
func confTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "nginx.conf"), "ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519:prime256v1;\n")
	return dir
}

// --- flag validation before the scan ----------------------------------------

func TestPreflight_BadFlagsExit2BeforeScanning(t *testing.T) {
	noExternalEngines(t)
	dir := confTree(t)
	missingDir := filepath.Join(t.TempDir(), "nope")

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"format", []string{"--format", "xml"}, []string{"--format must be one of", `"xml"`, "sarif", "table"}},
		{"output dir", []string{"--format", "json", "--output", filepath.Join(missingDir, "r.json")}, []string{"--output", missingDir, "does not exist"}},
		{"output is dir", []string{"--output", dir}, []string{"is a directory"}},
		{"timeout", []string{"--timeout", "-5"}, []string{"--timeout must be >= 0"}},
		{"sector", []string{"--sector", "mars"}, []string{"--sector must be one of", "finance", `"mars"`}},
		{"fail-on", []string{"--fail-on", "bogus"}, []string{"--fail-on must be one of"}},
		{"min-severity", []string{"--min-severity", "urgent"}, []string{"--min-severity must be one of"}},
		{"ci-mode", []string{"--ci-mode", "loud"}, []string{"--ci-mode must be one of"}},
		{"quiet+verbose", []string{"--quiet", "--verbose"}, []string{"cannot be combined"}},
	}
	for _, cmdName := range []string{"scan", "diff"} {
		for _, tc := range cases {
			if cmdName == "diff" && tc.name == "sector" {
				continue // diff has no --sector
			}
			t.Run(cmdName+"/"+tc.name, func(t *testing.T) {
				args := append([]string{cmdName, "--path", dir, "--no-config"}, tc.args...)
				_, stderr, err := runRoot(t, args...)
				if err == nil {
					t.Fatal("expected an error")
				}
				if code := exitCodeFor(err); code != 2 {
					t.Errorf("exit code = %d, want 2", code)
				}
				for _, w := range tc.want {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error %q lacks %q", err, w)
					}
				}
				if strings.Contains(err.Error(), ".tmp") || strings.Contains(err.Error(), "oqs-write-check") {
					t.Errorf("error leaks an internal temp name: %q", err)
				}
				if strings.Contains(stderr, "Scanning ") {
					t.Errorf("the scan started before the flag was rejected:\n%s", stderr)
				}
			})
		}
	}
}

func TestValidateFormat_MatchesWriterRegistry(t *testing.T) {
	for _, f := range output.SupportedFormats() {
		if err := validateFormat(f); err != nil {
			t.Errorf("registered format %q rejected: %v", f, err)
		}
	}
	err := validateFormat("xml")
	if err == nil {
		t.Fatal("xml must be rejected")
	}
	for _, f := range output.SupportedFormats() {
		if !strings.Contains(err.Error(), f) {
			t.Errorf("error does not list registered format %q: %v", f, err)
		}
	}
	// --help lists the same formats.
	help := scanCmd().Flags().Lookup("format").Usage
	for _, f := range output.SupportedFormats() {
		if !strings.Contains(help, f) {
			t.Errorf("--format help does not list %q: %s", f, help)
		}
	}
}

func TestValidateOutputPath(t *testing.T) {
	dir := t.TempDir()
	if err := validateOutputPath(""); err != nil {
		t.Errorf("empty path: %v", err)
	}
	if err := validateOutputPath(filepath.Join(dir, "new.json")); err != nil {
		t.Errorf("new file in a writable dir: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the writability probe left files behind: %v", entries)
	}
	existing := filepath.Join(dir, "old.json")
	writeFile(t, existing, "keep")
	if err := validateOutputPath(existing); err != nil {
		t.Errorf("existing writable file: %v", err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "keep" {
		t.Errorf("validation modified the existing report: %q", b)
	}
	if os.Geteuid() != 0 {
		ro := filepath.Join(dir, "ro")
		if err := os.Mkdir(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		err := validateOutputPath(filepath.Join(ro, "r.json"))
		if err == nil || !strings.Contains(err.Error(), "not writable") || strings.Contains(err.Error(), "oqs-write-check") {
			t.Errorf("read-only dir: got %v", err)
		}
	}
}

func TestScanFailure_NamesTimeoutFlag(t *testing.T) {
	err := scanFailure(fmt.Errorf("scan aborted: %w", context.DeadlineExceeded), 1)
	if !strings.Contains(err.Error(), "scan timed out after 1s") || !strings.Contains(err.Error(), "--timeout") {
		t.Errorf("timeout error must name the flag: %v", err)
	}
	if exitCodeFor(err) != 2 {
		t.Errorf("timeout must exit 2")
	}
	other := scanFailure(errors.New("all engines failed"), 1)
	if !strings.Contains(other.Error(), "scan failed: all engines failed") {
		t.Errorf("non-timeout errors keep their text: %v", other)
	}
	// Without a --timeout the deadline is not ours to explain.
	if err := scanFailure(context.DeadlineExceeded, 0); strings.Contains(err.Error(), "--timeout") {
		t.Errorf("no --timeout in effect: %v", err)
	}
}

// --- --quiet / --verbose -----------------------------------------------------

func TestScan_QuietAndVerbose(t *testing.T) {
	noExternalEngines(t)
	dir := confTree(t)

	stdout, stderr, err := runRoot(t, "scan", dir, "--no-config")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "Scanning ") || !strings.Contains(stderr, "Scan completed") {
		t.Fatalf("default run should print progress:\n%s", stderr)
	}

	qStdout, qStderr, err := runRoot(t, "scan", dir, "--no-config", "-q")
	if err != nil {
		t.Fatal(err)
	}
	for _, noise := range []string{"Scanning ", "Scan completed", "•", "✓", "engine(s) unavailable"} {
		if strings.Contains(qStderr, noise) {
			t.Errorf("--quiet stderr contains %q:\n%s", noise, qStderr)
		}
	}
	if qStdout != stdout {
		t.Errorf("--quiet must not change the results on stdout:\n--- default\n%s\n--- quiet\n%s", stdout, qStdout)
	}

	_, vStderr, err := runRoot(t, "scan", dir, "--no-config", "--verbose")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Engine timings", "config-scanner", " raw", " kept", "Pipeline: normalize", "Suppressed: 0"} {
		if !strings.Contains(vStderr, want) {
			t.Errorf("--verbose stderr lacks %q:\n%s", want, vStderr)
		}
	}
	if strings.Contains(stderr, "Engine timings") {
		t.Errorf("timings must need --verbose:\n%s", stderr)
	}
}

func TestPrintVerboseMetrics(t *testing.T) {
	var buf bytes.Buffer
	printVerboseMetrics(&buf, &orchestrator.ScanMetrics{
		TotalDuration: 80 * time.Millisecond,
		Engines: []orchestrator.EngineMetrics{
			{Name: "astgrep", Duration: 60 * time.Millisecond, Findings: 10},
			{Name: "semgrep", Duration: time.Second, TimedOut: true},
		},
		SuppressedCount: 2, SuppressedInline: 2,
	}, []findings.UnifiedFinding{{SourceEngine: "astgrep"}, {SourceEngine: "astgrep"}})
	out := buf.String()
	if !regexp.MustCompile(`astgrep\s+60ms\s+10 raw\s+2 kept`).MatchString(out) {
		t.Errorf("per-engine line wrong:\n%s", out)
	}
	if !strings.Contains(out, "TIMED OUT") || !strings.Contains(out, "Suppressed: 2 (.oqs-ignore: 0, inline oqs:ignore: 2)") {
		t.Errorf("missing timeout marker or suppression count:\n%s", out)
	}
	buf.Reset()
	printVerboseMetrics(&buf, nil, nil)
	if buf.Len() != 0 {
		t.Error("nil metrics must print nothing")
	}
}

// --- table display flags through the CLI ------------------------------------

func TestScan_DisplayFlags(t *testing.T) {
	noExternalEngines(t)
	dir := confTree(t)

	stdout, _, err := runRoot(t, "scan", dir, "--no-config", "-q", "--compliance", "cnsa-2.0", "--ci-mode", "silent")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, " nginx.conf:1 ") {
		t.Errorf("table should show path:line relative to the scan target:\n%s", stdout)
	}
	if strings.Contains(stdout, "--compliance cnsa-2.0") {
		t.Errorf("--compliance tip shown although --compliance was given:\n%s", stdout)
	}

	high, _, err := runRoot(t, "scan", dir, "--no-config", "-q", "--min-severity", "critical", "--explain")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(high, "below --min-severity critical hidden") || !strings.Contains(high, "fix: ") {
		t.Errorf("--min-severity/--explain not applied:\n%s", high)
	}
	for _, line := range strings.Split(high, "\n") {
		if strings.HasPrefix(line, "LOW ") || strings.HasPrefix(line, "MEDIUM ") || strings.HasPrefix(line, "HIGH ") {
			t.Errorf("row below critical shown: %q", line)
		}
	}

	// Display flags do not change machine-readable reports; say so.
	js, stderr, err := runRoot(t, "scan", dir, "--no-config", "-q", "--format", "json", "--min-severity", "critical")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "--min-severity only affects table output") {
		t.Errorf("expected a warning that --min-severity is ignored for json:\n%s", stderr)
	}
	if !strings.Contains(js, `"severity": "low"`) && !strings.Contains(js, `"severity": "medium"`) && !strings.Contains(js, `"severity": "info"`) {
		t.Errorf("json report must keep findings below the display threshold")
	}
}

func TestScan_NoSourceEngine_MarksQRSPartial(t *testing.T) {
	noExternalEngines(t)
	dir := confTree(t)
	writeFile(t, filepath.Join(dir, "app.py"), "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")

	stdout, _, err := runRoot(t, "scan", dir, "--no-config", "-q")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "[partial: no source-code engine ran]") {
		t.Errorf("table must mark the score partial:\n%s", stdout)
	}
	if strings.Contains(stdout, "algorithm indirection 100") {
		t.Errorf("indirection must not be scored without a source engine:\n%s", stdout)
	}
	js, _, err := runRoot(t, "scan", dir, "--no-config", "-q", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js, `"partial": true`) || !strings.Contains(js, `"partialReason": "no source-code engine ran"`) {
		t.Errorf("json must mark the score partial")
	}
	if !strings.Contains(js, `"grade": "N/A"`) {
		t.Errorf("a partial score must not carry a letter grade:\n%s", js)
	}
	if !strings.Contains(stdout, "grade N/A") || strings.Contains(stdout, "grade A") {
		t.Errorf("table must withhold the letter grade:\n%s", stdout)
	}

	sr := output.BuildResult("0", dir, nil, []findings.UnifiedFinding{{Algorithm: &findings.Algorithm{Name: "RSA"}, QuantumRisk: findings.QRVulnerable, Severity: findings.SevHigh}})
	markPartialQRS(&sr, false)
	if sr.QRS != nil && sr.QRS.Partial {
		t.Error("a scan with source coverage must not be marked partial")
	}
}

func TestScan_AllSuppressedSaysSo(t *testing.T) {
	noExternalEngines(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "nginx.conf"), "ssl_protocols TLSv1.2;\n")
	writeFile(t, filepath.Join(dir, ".oqs-ignore"), "nginx.conf\n")

	stdout, _, err := runRoot(t, "scan", dir, "-q")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`\d+ findings? suppressed`).MatchString(stdout) {
		t.Errorf("want 'N findings suppressed', got:\n%s", stdout)
	}
	if strings.Contains(stdout, "No findings detected") || strings.Contains(stdout, "engines doctor") {
		t.Errorf("an all-suppressed scan must not read as an empty one:\n%s", stdout)
	}
}

// --- policy messages ---------------------------------------------------------

func TestPrintPolicyViolations_Aggregated(t *testing.T) {
	var vv []policy.Violation
	mk := func(file string, line int, alg string, sev findings.Severity) *findings.UnifiedFinding {
		return &findings.UnifiedFinding{
			Location: findings.Location{File: "/repo/" + file, Line: line}, Severity: sev,
			Algorithm: &findings.Algorithm{Name: alg}, TargetAlgorithm: "ML-KEM-768",
		}
	}
	for i := 1; i <= 4; i++ {
		vv = append(vv, policy.Violation{Rule: "fail-on", Message: `finding severity "high" meets or exceeds fail-on threshold "high"`, Finding: mk("b.go", i, "ECDSA", findings.SevHigh)})
	}
	for i := 1; i <= 3; i++ {
		vv = append(vv, policy.Violation{Rule: "fail-on", Message: `finding severity "critical" meets or exceeds fail-on threshold "high"`, Finding: mk("a.go", i*10, "RSA-2048", findings.SevCritical)})
	}
	vv = append(vv,
		policy.Violation{Rule: "blocked-algorithm", Message: `algorithm "MD5" is on the blocked list`, Finding: mk("h.go", 3, "MD5", findings.SevMedium)},
		policy.Violation{Rule: "blocked-algorithm", Message: `algorithm "MD5" is on the blocked list`, Finding: mk("h.go", 9, "MD5", findings.SevMedium)},
		policy.Violation{Rule: "min-qrs", Message: "QRS 24 is below the minimum 50"},
	)

	var buf bytes.Buffer
	printPolicyViolations(&buf, "", vv, "high", "/repo")
	out := buf.String()

	if n := strings.Count(out, "Policy violation ["); n != 3 {
		t.Errorf("want 3 messages (fail-on, blocked-algorithm, min-qrs), got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "Policy violation [fail-on]: 7 findings at or above high (3 critical, 4 high). Top 5:") {
		t.Errorf("fail-on headline wrong:\n%s", out)
	}
	// Most severe first, with path:line, algorithm, severity and target.
	first := strings.Split(out, "\n")[1]
	if first != "  a.go:10 RSA-2048 critical → ML-KEM-768" {
		t.Errorf("first example = %q", first)
	}
	if !strings.Contains(out, "  +2 more") {
		t.Errorf("want '+2 more':\n%s", out)
	}
	if !strings.Contains(out, `Policy violation [blocked-algorithm]: algorithm "MD5" is on the blocked list (2 findings):`) || !strings.Contains(out, "  h.go:3 MD5 medium") {
		t.Errorf("blocked-algorithm group wrong:\n%s", out)
	}
	if !strings.Contains(out, "Policy violation [min-qrs]: QRS 24 is below the minimum 50") {
		t.Errorf("aggregate violation lost:\n%s", out)
	}

	buf.Reset()
	printPolicyViolations(&buf, "[ADVISORY] ", vv[:1], "high", "/repo")
	for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		if !strings.HasPrefix(line, "[ADVISORY] ") {
			t.Errorf("advisory line without prefix: %q", line)
		}
	}
}

func TestEvaluatePolicy_AggregatedMessageKeepsExitCode(t *testing.T) {
	var ff []findings.UnifiedFinding
	for i := 1; i <= 40; i++ {
		ff = append(ff, findings.UnifiedFinding{
			Location:  findings.Location{File: "/repo/src/k.go", Line: i},
			Algorithm: &findings.Algorithm{Name: "RSA-2048"}, QuantumRisk: findings.QRVulnerable, Severity: findings.SevCritical,
		})
	}
	var err error
	out := captureStderr(t, func() {
		err = evaluatePolicy(config.Config{}, "high", ff, output.ScanResult{Target: "/repo"})
	})
	if !errors.Is(err, errFailOn) || exitCodeFor(err) != 1 {
		t.Fatalf("want errFailOn / exit 1, got %v", err)
	}
	if lines := strings.Count(out, "\n"); lines > 8 {
		t.Errorf("40 findings must not print 40 lines, got %d:\n%s", lines, out)
	}
	if !strings.Contains(out, "40 findings at or above high (40 critical)") || !strings.Contains(out, "src/k.go:1 RSA-2048 critical") || !strings.Contains(out, "+35 more") {
		t.Errorf("unexpected message:\n%s", out)
	}

	adv := captureStderr(t, func() { evaluatePolicyAdvisory(config.Config{}, "high", ff, output.ScanResult{Target: "/repo"}) })
	if !strings.Contains(adv, "[ADVISORY] Policy violation [fail-on]: 40 findings") {
		t.Errorf("advisory output wrong:\n%s", adv)
	}
}

// --- history scan mode -------------------------------------------------------

func TestHistoryScanMode(t *testing.T) {
	for _, tc := range []struct {
		quick, incremental bool
		want               string
	}{
		{false, false, "full"}, {true, false, "quick"}, {false, true, "incremental"}, {true, true, "quick"},
	} {
		if got := historyScanMode(tc.quick, tc.incremental); got != tc.want {
			t.Errorf("historyScanMode(%v, %v) = %q, want %q", tc.quick, tc.incremental, got, tc.want)
		}
	}
}

func TestScan_HistoryRecordsScanMode(t *testing.T) {
	noExternalEngines(t)
	dir := confTree(t)
	projInfo, _ := gitutil.InferProject(context.Background(), dir)
	project := resolveProjectFromInfo("", projInfo, dir)

	// ListScans returns records oldest first.
	lastMode := func() string {
		t.Helper()
		recs, err := store.NewLocalStore(config.ConfigDir()).ListScans(context.Background(), project, store.ListOptions{})
		if err != nil || len(recs) == 0 {
			t.Fatalf("no history records for %q: %v", project, err)
		}
		return recs[len(recs)-1].ScanMode
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--quick"}, "quick"},
		{nil, "full"},
		{[]string{"--incremental"}, "incremental"},
	} {
		args := append([]string{"scan", dir, "--no-config", "-q"}, tc.args...)
		if _, stderr, err := runRoot(t, args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stderr)
		}
		if got := lastMode(); got != tc.want {
			t.Errorf("scan %v recorded mode %q, want %q", tc.args, got, tc.want)
		}
	}
}

// --- help text ---------------------------------------------------------------

func TestHelpText(t *testing.T) {
	for _, name := range []string{"scan", "diff"} {
		stdoutHelp := func() string {
			var buf bytes.Buffer
			root := rootCmd()
			root.SetOut(&buf)
			root.SetErr(&buf)
			root.SetArgs([]string{name, "--help"})
			if err := root.Execute(); err != nil {
				t.Fatal(err)
			}
			return buf.String()
		}()
		flagsHelp := stdoutHelp[strings.Index(stdoutHelp, "Flags:"):]
		if strings.Contains(flagsHelp, "Sprint") {
			t.Errorf("%s --help mentions internal sprint numbers", name)
		}
		if strings.Contains(flagsHelp, ".oqs-scanner-cache.json") {
			t.Errorf("%s --help names the old repo-local cache path", name)
		}
		if !strings.Contains(flagsHelp, "--offline") || strings.Contains(flagsHelp, "--no-network") {
			t.Errorf("%s --help must list --offline and hide --no-network", name)
		}
		for _, line := range strings.Split(flagsHelp, "\n") {
			if strings.Contains(line, "--path string") && strings.Count(strings.ToLower(line), "default") != 1 {
				t.Errorf("--path default printed %d times: %q", strings.Count(strings.ToLower(line), "default"), line)
			}
		}
	}

	// --cache-path help describes cache.DefaultPath.
	def := cache.DefaultPath(t.TempDir())
	rel, err := filepath.Rel(config.ConfigDir(), def)
	if err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("cache.DefaultPath %q is not under the config dir %q", def, config.ConfigDir())
	}
	if filepath.ToSlash(filepath.Dir(rel)) != "cache/scans" || filepath.Ext(rel) != ".json" {
		t.Fatalf("cache.DefaultPath layout changed (%q); update cachePathFlagHelp", rel)
	}
	if !strings.Contains(cachePathFlagHelp, "<config dir>/cache/scans/") || !strings.Contains(cachePathFlagHelp, ".json") {
		t.Errorf("cachePathFlagHelp does not describe the default: %s", cachePathFlagHelp)
	}

	// The old spelling still works.
	f := scanCmd().Flags().Lookup("no-network")
	if f == nil || f.Deprecated == "" || !f.Hidden {
		t.Errorf("--no-network must remain as a hidden, deprecated alias")
	}
}

// The registry's language list is what `engines list` falls back to when an
// engine cannot be constructed; it must say what the engine itself says.
func TestEngineRegistryLanguagesMatchEngines(t *testing.T) {
	noExternalEngines(t)
	orch, err := buildOrchestrator("")
	if err != nil {
		t.Fatal(err)
	}
	live := map[string][]string{}
	for _, e := range orch.Engines() {
		live[e.Name()] = e.SupportedLanguages()
	}
	sorted := func(l []string) string {
		c := append([]string(nil), l...)
		sort.Strings(c)
		return strings.Join(c, ",")
	}
	for _, info := range enginemgr.Registry() {
		langs, ok := live[info.Name]
		if !ok || len(langs) == 0 {
			continue // not constructed here, or a network engine
		}
		if got, want := sorted(info.Languages), sorted(langs); got != want {
			t.Errorf("registry %s languages = %s, engine reports %s", info.Name, got, want)
		}
	}
}

func TestRootVersionFlag(t *testing.T) {
	var buf bytes.Buffer
	root := rootCmd()
	root.SetOut(&buf)
	root.SetArgs([]string{"--version"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(buf.String()); got != "oqs-scanner v"+strings.TrimPrefix(version, "v") {
		t.Errorf("--version printed %q", got)
	}
}

// --- engines list / version --------------------------------------------------

func TestEnginesListAndVersionAgree(t *testing.T) {
	noExternalEngines(t)
	list, _, err := runRoot(t, "engines", "list")
	if err != nil {
		t.Fatal(err)
	}
	ver, _, err := runRoot(t, "version")
	if err != nil {
		t.Fatal(err)
	}
	orch, err := buildOrchestrator("")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range orch.Engines() {
		tier := tierLabel(e.Tier())
		langs := strings.Join(e.SupportedLanguages(), ", ")
		var listLine, verLine string
		for _, l := range strings.Split(list, "\n") {
			if strings.HasPrefix(l, e.Name()+" ") {
				listLine = l
			}
		}
		for _, l := range strings.Split(ver, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), e.Name()+" ") {
				verLine = l
			}
		}
		if listLine == "" || verLine == "" {
			t.Errorf("%s missing from engines list or version", e.Name())
			continue
		}
		if !strings.Contains(listLine, tier) || !strings.Contains(verLine, "tier="+tier) {
			t.Errorf("%s: tier %q not used by both commands:\n%s\n%s", e.Name(), tier, listLine, verLine)
		}
		if langs != "" && (!strings.HasSuffix(strings.TrimSpace(listLine), langs) || !strings.HasSuffix(verLine, "languages="+langs)) {
			t.Errorf("%s: languages differ:\n%s\n%s", e.Name(), listLine, verLine)
		}
	}

	// ast-grep advertises exactly the languages that have an embedded rule file.
	for _, l := range strings.Split(list, "\n") {
		if strings.HasPrefix(l, "astgrep ") {
			for _, lang := range []string{"ruby", "kotlin", "php"} {
				if strings.Contains(l, lang) {
					t.Errorf("astgrep lists %s but has no rules for it: %s", lang, l)
				}
			}
		}
	}
}

// --- config show / init ------------------------------------------------------

func TestConfigShow_PrintsYAMLKeys(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".oqs-scanner.yaml"), "scan:\n  maxFileMB: 7\npolicy:\n  failOn: high\n  minAgility: 55\n")
	chdir(t, dir)

	var buf bytes.Buffer
	root := rootCmd()
	root.SetOut(&buf)
	root.SetArgs([]string{"config", "show"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, key := range []string{"scan:", "maxFileMB: 7", "failOn: high", "minAgility: 55", "requirePQC:"} {
		if !strings.Contains(out, key) {
			t.Errorf("config show lacks %q:\n%s", key, out)
		}
	}
	for _, goName := range []string{"MaxFileMB", "FailOn", "RequirePQC", "Scan\""} {
		if strings.Contains(out, goName) {
			t.Errorf("config show prints Go field name %q:\n%s", goName, out)
		}
	}
	// The output is itself a loadable config.
	var cfg config.Config
	dec := yaml.NewDecoder(strings.NewReader(out))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("config show output does not load: %v", err)
	}
	if cfg.Policy.FailOn != "high" || cfg.Scan.MaxFileMB != 7 {
		t.Errorf("round trip lost values: %+v", cfg)
	}
}

func TestConfigInit_TemplateLoads(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	chdir(t, dir)
	if _, stderr, err := runRoot(t, "config", "init"); err != nil {
		t.Fatalf("config init: %v\n%s", err, stderr)
	}
	path := filepath.Join(dir, ".oqs-scanner.yaml")
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != configInitTemplate {
		t.Fatal("config init did not write the template")
	}

	// As written.
	if _, err := config.Load(dir); err != nil {
		t.Fatalf("generated config does not load: %v", err)
	}

	// With every commented-out example enabled ("# " removed; "##" is prose).
	example := regexp.MustCompile(`(?m)^(\s*)# `)
	enabled := example.ReplaceAllString(configInitTemplate, "$1")
	if err := os.WriteFile(path, []byte(enabled), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("template with all examples enabled does not load (a key the config does not accept?): %v\n%s", err, enabled)
	}
	if cfg.Policy.FailOn != "high" || cfg.Policy.MinAgility != 50 || cfg.Policy.MinQRS != 40 || !cfg.Policy.RequirePQC {
		t.Errorf("policy examples not picked up: %+v", cfg.Policy)
	}
	if cfg.Policy.MaxQuantumVulnerable == nil || len(cfg.Policy.BlockedAlgorithms) != 3 || len(cfg.Policy.AllowedAlgorithms) != 2 {
		t.Errorf("policy list examples not picked up: %+v", cfg.Policy)
	}
	if len(cfg.Scan.Exclude) != 4 || len(cfg.Scan.Engines) != 2 || cfg.Scan.MaxFileMB != 50 || cfg.Scan.ScanType != "source" {
		t.Errorf("scan examples not picked up: %+v", cfg.Scan)
	}
	if !cfg.Upload.AutoUpload || cfg.Upload.Project != "my-service" {
		t.Errorf("upload examples not picked up: %+v", cfg.Upload)
	}
	// The values in the template are themselves valid.
	if err := validateFailOn(cfg.Policy.FailOn); err != nil {
		t.Error(err)
	}
	if err := validateFormat(cfg.Output.Format); err != nil {
		t.Error(err)
	}
	for _, topic := range []string{"--compliance", "--sector", "exclude", "failOn", "minAgility", "_test.go"} {
		if !strings.Contains(configInitTemplate, topic) {
			t.Errorf("template has no example for %s", topic)
		}
	}
}
