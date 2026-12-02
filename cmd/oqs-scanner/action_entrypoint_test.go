package main

// action_entrypoint_test.go runs the GitHub Action entrypoint the way the
// Docker action does: entrypoint.sh receives the `runs.args` list from
// action.yml with every input at its declared default. A default-configured
// Action run must never end in exit code 2 ("scan could not complete").

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
)

type actionYAML struct {
	Inputs map[string]struct {
		Description string `yaml:"description"`
		Default     string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Args []string `yaml:"args"`
	} `yaml:"runs"`
}

func loadActionYAML(t *testing.T) (actionYAML, string) {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "action.yml"))
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var a actionYAML
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatalf("parse action.yml: %v", err)
	}
	return a, repoRoot
}

var actionInputRef = regexp.MustCompile(`^\$\{\{\s*inputs\.([a-z0-9-]+)\s*\}\}$`)

// defaultActionArgs expands action.yml's runs.args with every input at its
// default, exactly as the Actions runner does for a workflow that sets none.
func defaultActionArgs(t *testing.T, a actionYAML) []string {
	t.Helper()
	args := make([]string, 0, len(a.Runs.Args))
	for _, raw := range a.Runs.Args {
		if m := actionInputRef.FindStringSubmatch(raw); m != nil {
			in, ok := a.Inputs[m[1]]
			if !ok {
				t.Fatalf("action.yml args reference undeclared input %q", m[1])
			}
			args = append(args, in.Default)
			continue
		}
		args = append(args, raw)
	}
	return args
}

// buildScannerBinary compiles oqs-scanner into dir and returns dir.
func buildScannerBinary(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	out, err := exec.Command("go", "build", "-o", filepath.Join(binDir, "oqs-scanner"), ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return binDir
}

func runEntrypoint(t *testing.T, repoRoot, binDir, workDir string, args []string) (int, string) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command("sh", append([]string{filepath.Join(repoRoot, "entrypoint.sh")}, args...)...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+home,
		"OQS_CI_CACHE_PATH="+filepath.Join(home, "ci-cache.json"),
		"GITHUB_OUTPUT=", "GITHUB_STEP_SUMMARY=", "GITHUB_EVENT_NAME=", "OQS_API_KEY=",
	)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run entrypoint.sh: %v\n%s", err, out)
		}
		code = ee.ExitCode()
	}
	return code, string(out)
}

func entrypointFixture(t *testing.T) string {
	t.Helper()
	work := t.TempDir()
	// A config file the always-on config scanner understands, so the run
	// exercises the findings path rather than an empty tree.
	conf := "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n}\n"
	if err := os.WriteFile(filepath.Join(work, "nginx.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	return work
}

func TestActionEntrypoint_DefaultInputsDoNotExit2(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("entrypoint.sh is a POSIX shell script")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	if testing.Short() {
		t.Skip("builds the scanner binary")
	}
	a, repoRoot := loadActionYAML(t)
	args := defaultActionArgs(t, a)
	binDir := buildScannerBinary(t)
	work := entrypointFixture(t)

	code, out := runEntrypoint(t, repoRoot, binDir, work, args)
	if code >= 2 {
		t.Fatalf("entrypoint.sh with default action inputs exited %d (want 0 or 1)\nargs: %q\n%s", code, args, out)
	}
	if _, err := os.Stat(filepath.Join(work, "oqs-results.json")); err != nil {
		t.Errorf("default run produced no oqs-results.json: %v\n%s", err, out)
	}
}

// The legacy default ('0'), which older pinned workflows may still pass
// explicitly, and junk values must not abort the run either; a real value
// must still reach the scanner.
func TestActionEntrypoint_DataLifetimeValues(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("entrypoint.sh is a POSIX shell script")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	if testing.Short() {
		t.Skip("builds the scanner binary")
	}
	a, repoRoot := loadActionYAML(t)
	base := defaultActionArgs(t, a)
	idx := -1
	for i, raw := range a.Runs.Args {
		if strings.Contains(raw, "inputs.data-lifetime-years") {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("action.yml args no longer pass data-lifetime-years")
	}
	binDir := buildScannerBinary(t)

	cases := []struct {
		value       string
		wantApplied bool
	}{
		{"0", false},
		{"00", false},
		{"abc", false},
		{"-5", false},
		{"30", true},
		{"030", true},
	}
	for _, tc := range cases {
		t.Run("value_"+tc.value, func(t *testing.T) {
			args := append([]string(nil), base...)
			args[idx] = tc.value
			code, out := runEntrypoint(t, repoRoot, binDir, entrypointFixture(t), args)
			if code >= 2 {
				t.Fatalf("data-lifetime-years=%q: exit %d (want 0 or 1)\n%s", tc.value, code, out)
			}
			applied := strings.Contains(out, "Data lifetime: 30 years")
			if applied != tc.wantApplied {
				t.Errorf("data-lifetime-years=%q: applied=%v, want %v\n%s", tc.value, applied, tc.wantApplied, out)
			}
		})
	}
}

func TestActionYAML_ComplianceInputListsSupportedIDs(t *testing.T) {
	a, _ := loadActionYAML(t)
	desc := a.Inputs["compliance"].Description
	for _, id := range compliance.SupportedIDs() {
		if !strings.Contains(desc, id) {
			t.Errorf("action.yml compliance input description does not mention supported framework %q: %q", id, desc)
		}
	}
}
