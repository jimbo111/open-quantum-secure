package main

// first_run_test.go covers the first-run experience: an honest warning when
// no engine reads source code, --require-source-engine, --quick, and the
// default / positional scan path.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// stubEngine is a named engine that is never run.
type stubEngine struct{ name string }

func (s stubEngine) Name() string                 { return s.name }
func (s stubEngine) Tier() engines.Tier           { return engines.Tier1Pattern }
func (s stubEngine) SupportedLanguages() []string { return nil }
func (s stubEngine) Available() bool              { return true }
func (s stubEngine) Version() string              { return "test" }
func (s stubEngine) Scan(context.Context, engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	return nil, nil
}

func stubEngines(names ...string) []engines.Engine {
	out := make([]engines.Engine, 0, len(names))
	for _, n := range names {
		out = append(out, stubEngine{n})
	}
	return out
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The always-on embedded engines must not count as source engines: with only
// config-scanner and keyfile selected and a .py file present, the warning
// fires. (The old check returned early for any engine other than
// config-scanner/binary-scanner, so keyfile silenced it.)
func TestWarnIfNoSourceEngine_EmbeddedEnginesOnly(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "svc", "app.py"), "from Crypto.PublicKey import RSA\nRSA.generate(2048)\n")

	var buf bytes.Buffer
	gap := warnIfNoSourceEngine(&buf, stubEngines("config-scanner", "keyfile"), dir, nil)
	if !gap {
		t.Fatal("expected a source-coverage gap with only config-scanner+keyfile and a .py file")
	}
	out := buf.String()
	for _, want := range []string{"SOURCE CODE WILL NOT BE ANALYZED", "app.py", "ast-grep", "semgrep"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning missing %q:\n%s", want, out)
		}
	}
}

func TestWarnIfNoSourceEngine_Quiet(t *testing.T) {
	srcDir := t.TempDir()
	writeFile(t, filepath.Join(srcDir, "main.go"), "package main\n")
	confDir := t.TempDir()
	writeFile(t, filepath.Join(confDir, "nginx.conf"), "ssl_protocols TLSv1.2;\n")
	writeFile(t, filepath.Join(confDir, "node_modules", "x", "index.js"), "x\n")
	writeFile(t, filepath.Join(confDir, ".git", "hooks", "pre-commit.py"), "x\n")

	cases := []struct {
		name     string
		selected []engines.Engine
		root     string
		changed  []string
		wantGap  bool
	}{
		{"astgrep available", stubEngines("config-scanner", "keyfile", "astgrep"), srcDir, nil, false},
		{"semgrep available", stubEngines("semgrep"), srcDir, nil, false},
		{"cipherscope available", stubEngines("cipherscope"), srcDir, nil, false},
		{"no source files (deps and dot-dirs ignored)", stubEngines("config-scanner", "keyfile"), confDir, nil, false},
		{"SCA engines do not read source", stubEngines("config-scanner", "syft", "cdxgen", "tls-probe"), srcDir, nil, true},
		{"diff: changed source file", stubEngines("config-scanner"), confDir, []string{"a/b.ts"}, true},
		{"diff: only config changed", stubEngines("config-scanner"), srcDir, []string{"deploy/nginx.conf"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			gap := warnIfNoSourceEngine(&buf, tc.selected, tc.root, tc.changed)
			if gap != tc.wantGap {
				t.Fatalf("gap = %v, want %v\n%s", gap, tc.wantGap, buf.String())
			}
			if !gap && buf.Len() != 0 {
				t.Errorf("no gap but output written: %s", buf.String())
			}
		})
	}
}

func TestScanModeFor(t *testing.T) {
	if mode, ig := scanModeFor(true, true); mode != engines.ModeQuick || ig {
		t.Errorf("--quick: mode=%q impactGraph=%v, want quick/false", mode, ig)
	}
	if mode, ig := scanModeFor(false, true); mode != engines.ModeFull || !ig {
		t.Errorf("default: mode=%q impactGraph=%v, want full/true", mode, ig)
	}
	if mode, ig := scanModeFor(false, false); mode != engines.ModeFull || ig {
		t.Errorf("--impact-graph=false: mode=%q impactGraph=%v, want full/false", mode, ig)
	}
}

// captureStdStreams redirects os.Stdout/os.Stderr while fn runs.
func captureStdStreams(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW
	outCh, errCh := make(chan string, 1), make(chan string, 1)
	go func() { b, _ := io.ReadAll(outR); outCh <- string(b) }()
	go func() { b, _ := io.ReadAll(errR); errCh <- string(b) }()
	defer func() {
		os.Stdout, os.Stderr = oldOut, oldErr
	}()
	fn()
	outW.Close()
	errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return <-outCh, <-errCh
}

// noExternalEngines makes every subprocess engine unavailable, i.e. the state
// right after a bare `go install`.
func noExternalEngines(t *testing.T) {
	t.Helper()
	isolateHome(t)
	t.Setenv("PATH", t.TempDir())
}

func runRoot(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	stdout, stderr = captureStdStreams(t, func() {
		root := rootCmd()
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(args)
		err = root.Execute()
	})
	return stdout, stderr, err
}

func TestScan_NoSourceEngine_WarnsAndChangesSummary(t *testing.T) {
	noExternalEngines(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.py"), "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")

	stdout, stderr, err := runRoot(t, "scan", "--path", dir, "--no-config")
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "SOURCE CODE WILL NOT BE ANALYZED") {
		t.Errorf("stderr lacks the no-source-engine warning:\n%s", stderr)
	}
	if strings.Contains(stdout, "No findings detected") {
		t.Errorf("stdout still claims a clean result:\n%s", stdout)
	}
	if !strings.Contains(stdout, noSourceEngineSummary) {
		t.Errorf("stdout lacks %q:\n%s", noSourceEngineSummary, stdout)
	}
}

func TestScan_RequireSourceEngine_Exit2(t *testing.T) {
	noExternalEngines(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.py"), "import hashlib\n")

	_, _, err := runRoot(t, "scan", "--path", dir, "--no-config", "--require-source-engine")
	if !errors.Is(err, errNoSourceEngine) {
		t.Fatalf("err = %v, want errNoSourceEngine", err)
	}
	if code := exitCodeFor(err); code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}

	// No source files: nothing to require.
	confOnly := t.TempDir()
	writeFile(t, filepath.Join(confOnly, "nginx.conf"), "ssl_protocols TLSv1.2;\n")
	if _, stderr, err := runRoot(t, "scan", "--path", confOnly, "--no-config", "--require-source-engine"); err != nil {
		t.Errorf("config-only tree: unexpected error %v\n%s", err, stderr)
	}
}

func TestScan_DefaultAndPositionalPath(t *testing.T) {
	noExternalEngines(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sub", "nginx.conf"), "ssl_protocols TLSv1.2;\n")
	chdir(t, dir)
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("no arguments scans the current directory", func(t *testing.T) {
		_, stderr, err := runRoot(t, "scan", "--no-config")
		if err != nil {
			t.Fatalf("scan with no args: %v\n%s", err, stderr)
		}
		if !strings.Contains(stderr, "Scanning "+realDir+" with") && !strings.Contains(stderr, "Scanning "+dir+" with") {
			t.Errorf("did not scan the working directory:\n%s", stderr)
		}
	})
	t.Run("positional path", func(t *testing.T) {
		_, stderr, err := runRoot(t, "scan", "./sub", "--no-config")
		if err != nil {
			t.Fatalf("scan ./sub: %v\n%s", err, stderr)
		}
		if !strings.Contains(stderr, string(filepath.Separator)+"sub with") {
			t.Errorf("did not scan ./sub:\n%s", stderr)
		}
	})
	t.Run("positional and --path disagree", func(t *testing.T) {
		_, _, err := runRoot(t, "scan", "./sub", "--path", ".", "--no-config")
		if err == nil || !strings.Contains(err.Error(), "path given twice") {
			t.Fatalf("err = %v, want 'path given twice'", err)
		}
	})
	t.Run("too many positionals", func(t *testing.T) {
		if _, _, err := runRoot(t, "scan", "a", "b"); err == nil {
			t.Fatal("expected an error for two positional paths")
		}
	})
}

func TestScan_QuickMode(t *testing.T) {
	noExternalEngines(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "nginx.conf"), "ssl_protocols TLSv1.2;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n")

	_, stderr, err := runRoot(t, "scan", dir, "--no-config", "--quick", "--format", "json", "--output", filepath.Join(t.TempDir(), "o.json"))
	if err != nil {
		t.Fatalf("scan --quick: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "quick mode") {
		t.Errorf("stderr does not announce quick mode:\n%s", stderr)
	}
	// Tier 4 binary scanning never runs in quick mode.
	if strings.Contains(stderr, "binary-scanner") && strings.Contains(stderr, "• binary-scanner") {
		t.Errorf("binary-scanner selected in quick mode:\n%s", stderr)
	}
	// Per-engine completion lines keep long scans from looking stuck.
	if !strings.Contains(stderr, "config-scanner done in") {
		t.Errorf("no per-engine completion line for config-scanner:\n%s", stderr)
	}

	if _, _, err := runRoot(t, "scan", dir, "--no-config", "--quick", "--scan-type", "binary"); err == nil {
		t.Error("--quick with --scan-type binary should be rejected")
	}
}

func TestScanHelp_DocumentsNewFlags(t *testing.T) {
	cmd := scanCmd()
	for _, name := range []string{"quick", "require-source-engine", "path"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("scan: flag --%s not registered", name)
		}
	}
	for _, want := range []string{"--quick", "--require-source-engine", "current directory"} {
		if !strings.Contains(cmd.Long, want) {
			t.Errorf("scan --help text does not mention %q", want)
		}
	}
	if rootCmd().PersistentFlags().Lookup("engines-dir") == nil {
		t.Error("root: --engines-dir not registered")
	}
}
