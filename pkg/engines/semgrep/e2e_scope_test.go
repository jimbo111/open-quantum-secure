package semgrep

// End-to-end tests of what semgrep is pointed at: its built-in ignore list,
// changed-file scans, the exclude patterns, and stable rule ids. Opt-in via
// OQS_SEMGREP_E2E=1.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const e2eGoRSA = `package x

import (
	"crypto/rand"
	"crypto/rsa"
)

func f() { _, _ = rsa.GenerateKey(rand.Reader, 2048) }
`

func e2eScopeEngine(t *testing.T) *Engine {
	t.Helper()
	if os.Getenv("OQS_SEMGREP_E2E") == "" {
		t.Skip("set OQS_SEMGREP_E2E=1 to run against a real semgrep binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_SEMGREP_E2E is set but semgrep is not on PATH")
	}
	return e
}

func e2eScopeWrite(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func e2eScopeKeys(t *testing.T, root string, ff []findings.UnifiedFinding, keep func(rel string) bool) []string {
	t.Helper()
	var out []string
	for _, f := range ff {
		if !filepath.IsAbs(f.Location.File) {
			t.Errorf("finding path is not absolute: %s", f.Location.File)
		}
		rel, err := filepath.Rel(root, f.Location.File)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		if keep != nil && !keep(rel) {
			continue
		}
		alg := ""
		if f.Algorithm != nil {
			alg = f.Algorithm.Name
		}
		out = append(out, fmt.Sprintf("%s:%d:%d %s %s", rel, f.Location.Line, f.Location.Column, f.RawIdentifier, alg))
	}
	sort.Strings(out)
	return out
}

// semgrep's built-in ignore list drops *_test.go, test/, tests/, vendor/,
// node_modules/, build/ and more without saying so. The engine turns it
// off, so semgrep reads the files every other engine reads; what is left
// out is decided by the scanner's exclude patterns alone. Rule ids are the
// ones in the rule files, not prefixed with the temp directory of the run.
func TestE2E_SeesTestFilesAndHonoursExcludes(t *testing.T) {
	e := e2eScopeEngine(t)
	// A scan root below directories named like default exclusions: an
	// exclude must only ever match below the root.
	root := filepath.Join(t.TempDir(), "build", "vendor", "proj")
	e2eScopeWrite(t, root, map[string]string{
		"a.go":              e2eGoRSA,
		"x_test.go":         e2eGoRSA,
		"tests/t.go":        e2eGoRSA,
		"sub/test/s.go":     e2eGoRSA,
		"vendor/v/v.go":     e2eGoRSA,
		"node_modules/n.go": e2eGoRSA,
		"build/b.go":        e2eGoRSA,
		"docs/d.go":         e2eGoRSA,
	})
	t.Chdir(t.TempDir())
	ctx := context.Background()
	excludes := append([]string{"docs/**"}, engines.DefaultExcludePatterns()...)

	full, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, ExcludePatterns: excludes})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	keys := e2eScopeKeys(t, root, full, nil)
	want := []string{
		"a.go:8:19 go-crypto-rsa-usage RSA",
		"sub/test/s.go:8:19 go-crypto-rsa-usage RSA",
		"tests/t.go:8:19 go-crypto-rsa-usage RSA",
		"x_test.go:8:19 go-crypto-rsa-usage RSA",
	}
	if strings.Join(keys, "\n") != strings.Join(want, "\n") {
		t.Fatalf("full scan\ngot:\n  %s\nwant:\n  %s", strings.Join(keys, "\n  "), strings.Join(want, "\n  "))
	}

	// Two runs extract the rules to two different temp directories; the
	// identifiers must not change.
	again, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, ExcludePatterns: excludes})
	if err != nil {
		t.Fatal(err)
	}
	if k := e2eScopeKeys(t, root, again, nil); strings.Join(k, "\n") != strings.Join(keys, "\n") {
		t.Errorf("second run differs:\n  %s", strings.Join(k, "\n  "))
	}

	// A changed-file scan returns exactly the full scan's findings for
	// those files, and nothing for excluded or deleted ones.
	changed := []string{"a.go", "x_test.go", "vendor/v/v.go", "docs/d.go", "build/b.go", "gone.go"}
	wantChanged := e2eScopeKeys(t, root, full, func(rel string) bool { return rel == "a.go" || rel == "x_test.go" })
	for name, opts := range map[string]engines.ScanOptions{
		"diff":        {TargetPath: root, Mode: engines.ModeDiff, ChangedFiles: changed, ExcludePatterns: excludes},
		"incremental": {TargetPath: root, Mode: engines.ModeFull, OnlyChangedFiles: true, ChangedFiles: changed, ExcludePatterns: excludes},
	} {
		got, err := e.Scan(ctx, opts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g := e2eScopeKeys(t, root, got, nil); strings.Join(g, "\n") != strings.Join(wantChanged, "\n") {
			t.Errorf("%s scan\ngot:\n  %s\nwant:\n  %s", name, strings.Join(g, "\n  "), strings.Join(wantChanged, "\n  "))
		}
	}
	if got, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, Mode: engines.ModeDiff, ChangedFiles: []string{"gone.go", "vendor/v/v.go"}, ExcludePatterns: excludes}); err != nil || len(got) != 0 {
		t.Errorf("changed list with nothing scannable: %d findings, err %v", len(got), err)
	}
}
