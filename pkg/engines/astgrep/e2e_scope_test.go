package astgrep

// End-to-end tests of what ast-grep is pointed at: changed-file scans, the
// exclude globs, and the working directory. Opt-in via OQS_ASTGREP_E2E=1.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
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

func e2eEngine(t *testing.T) *Engine {
	t.Helper()
	if os.Getenv("OQS_ASTGREP_E2E") == "" {
		t.Skip("set OQS_ASTGREP_E2E=1 to run")
	}
	e := New()
	if !e.Available() {
		t.Fatal("ast-grep not on PATH")
	}
	return e
}

func e2eWrite(t *testing.T, root string, files map[string]string) {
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

// e2eKeys renders findings as sorted "rel:line:col rule algorithm keysize".
func e2eKeys(t *testing.T, root string, ff []findings.UnifiedFinding, keep func(rel string) bool) []string {
	t.Helper()
	var out []string
	for _, f := range ff {
		rel, err := filepath.Rel(root, f.Location.File)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		if keep != nil && !keep(rel) {
			continue
		}
		alg, ks := "", 0
		if f.Algorithm != nil {
			alg, ks = f.Algorithm.Name, f.Algorithm.KeySize
		}
		out = append(out, fmt.Sprintf("%s:%d:%d %s %s %d %s", rel, f.Location.Line, f.Location.Column, f.RawIdentifier, alg, ks, f.Confidence))
	}
	sort.Strings(out)
	return out
}

// A changed-file scan returns, for those files, exactly what a full scan
// returns — and nothing for files a full scan would not have read
// (excluded, hidden, git-ignored, deleted).
func TestE2E_ChangedFilesMatchFullScan(t *testing.T) {
	e := e2eEngine(t)
	root := t.TempDir()
	e2eWrite(t, root, map[string]string{
		"a.go":               e2eGoRSA,
		"pkg/b.go":           e2eGoRSA + "\nfunc g() { _ = md5.New() }\n",
		"pkg/b_test.go":      e2eGoRSA,
		"web/app.js":         "const h = crypto.createHash('md5');\n",
		"svc/K.java":         "class K { void m() throws Exception { KeyPairGenerator.getInstance(\"RSA\"); } }\n",
		"untouched/c.go":     e2eGoRSA,
		"vendor/v/v.go":      e2eGoRSA,
		".hidden/h.go":       e2eGoRSA,
		"ignored/i.go":       e2eGoRSA,
		"node_modules/n.js":  "const h = crypto.createHash('md5');\n",
		"docs/readme.md":     "rsa.GenerateKey\n",
		"web/vendor.min.js":  "const h = crypto.createHash('md5');\n",
		"space dir/s p.go":   e2eGoRSA,
		"-dash/--flag.go":    e2eGoRSA,
		".gitignore":         "ignored/\n",
		"pkg/deep/nested.go": e2eGoRSA,
	})
	if git, err := exec.LookPath("git"); err == nil {
		if out, err := exec.Command(git, "-C", root, "init", "-q").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, out)
		}
	}
	excludes := append([]string{"docs/**"}, engines.DefaultExcludePatterns()...)
	ctx := context.Background()

	full, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, ExcludePatterns: excludes})
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	fullKeys := e2eKeys(t, root, full, nil)
	for _, k := range fullKeys {
		for _, bad := range []string{"vendor/", ".hidden/", "ignored/", "node_modules/", "docs/", ".min.js"} {
			if strings.Contains(k, bad) {
				t.Errorf("full scan reported on a file it should not read: %s", k)
			}
		}
	}
	for _, wantFile := range []string{"a.go:", "pkg/b.go:", "pkg/b_test.go:", "web/app.js:", "svc/K.java:", "space dir/s p.go:", "-dash/--flag.go:"} {
		found := false
		for _, k := range fullKeys {
			found = found || strings.HasPrefix(k, wantFile)
		}
		if !found {
			t.Errorf("full scan has no finding in %s\n%s", wantFile, strings.Join(fullKeys, "\n"))
		}
	}

	changed := []string{
		"a.go", "pkg/b.go", "pkg/b_test.go", "web/app.js", "svc/K.java", "space dir/s p.go", "-dash/--flag.go",
		// None of these may produce a finding.
		"vendor/v/v.go", ".hidden/h.go", "ignored/i.go", "node_modules/n.js", "docs/readme.md",
		"web/vendor.min.js", "deleted.go",
	}
	inChanged := map[string]bool{}
	for _, c := range changed {
		inChanged[c] = true
	}
	want := e2eKeys(t, root, full, func(rel string) bool { return inChanged[rel] })

	for name, opts := range map[string]engines.ScanOptions{
		"diff":        {TargetPath: root, Mode: engines.ModeDiff, ChangedFiles: changed, ExcludePatterns: excludes},
		"incremental": {TargetPath: root, Mode: engines.ModeFull, OnlyChangedFiles: true, ChangedFiles: changed, ExcludePatterns: excludes},
	} {
		got, err := e.Scan(ctx, opts)
		if err != nil {
			t.Fatalf("%s scan: %v", name, err)
		}
		if g := e2eKeys(t, root, got, nil); strings.Join(g, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s scan differs from the full scan for the changed files\ngot:\n  %s\nwant:\n  %s",
				name, strings.Join(g, "\n  "), strings.Join(want, "\n  "))
		}
	}

	// A list without OnlyChangedFiles in full mode is informational: the
	// whole tree is scanned.
	got, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, Mode: engines.ModeFull, ChangedFiles: []string{"a.go"}, ExcludePatterns: excludes})
	if err != nil {
		t.Fatal(err)
	}
	if g := e2eKeys(t, root, got, nil); strings.Join(g, "\n") != strings.Join(fullKeys, "\n") {
		t.Errorf("full mode with an informational changed list did not scan the whole tree: %d findings, want %d", len(g), len(fullKeys))
	}

	// Nothing left to scan: no invocation, no findings, no error.
	if got, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, Mode: engines.ModeDiff, ChangedFiles: []string{"deleted.go", "vendor/v/v.go"}, ExcludePatterns: excludes}); err != nil || len(got) != 0 {
		t.Errorf("changed list with nothing scannable: %d findings, err %v", len(got), err)
	}
}

// More changed files than fit on one command line are split into batches;
// the result is the same as the full scan.
func TestE2E_ChangedFilesBatched(t *testing.T) {
	e := e2eEngine(t)
	root := t.TempDir()
	files := map[string]string{}
	var changed []string
	// Long paths so the list exceeds one batch.
	dir := strings.Repeat("some_quite_long_directory_name/", 5)
	for i := 0; i < 1200; i++ {
		rel := fmt.Sprintf("%sfile_%04d.go", dir, i)
		files[rel] = e2eGoRSA
		changed = append(changed, rel)
	}
	e2eWrite(t, root, files)
	var abs []string
	for _, c := range changed {
		abs = append(abs, filepath.Join(root, filepath.FromSlash(c)))
	}
	if n := len(engines.BatchFileArgs(abs)); n < 2 {
		t.Fatalf("test tree fits in %d batch; it must need several", n)
	}

	ctx := context.Background()
	full, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Scan(ctx, engines.ScanOptions{TargetPath: root, Mode: engines.ModeDiff, ChangedFiles: changed})
	if err != nil {
		t.Fatal(err)
	}
	w, g := e2eKeys(t, root, full, nil), e2eKeys(t, root, got, nil)
	if len(w) != 1200 {
		t.Fatalf("full scan: %d findings, want 1200", len(w))
	}
	if strings.Join(g, "\n") != strings.Join(w, "\n") {
		t.Errorf("batched changed-file scan: %d findings, full scan: %d", len(g), len(w))
	}
}

// ast-grep matches --globs against paths relative to its working
// directory. Run from elsewhere, an exclude such as "build/**" also matched
// a directory ABOVE the scan root, and a checkout under .../build/ lost
// every finding. The engine runs ast-grep inside the scan root.
func TestE2E_ExcludeDoesNotMatchAboveScanRoot(t *testing.T) {
	e := e2eEngine(t)
	root := filepath.Join(t.TempDir(), "build", "vendor", "proj")
	e2eWrite(t, root, map[string]string{
		"a.go":         e2eGoRSA,
		"sub/b.go":     e2eGoRSA,
		"build/gen.go": e2eGoRSA,
		"vendor/v.go":  e2eGoRSA,
	})
	// The scanner's own directory is somewhere else entirely.
	t.Chdir(t.TempDir())

	got, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: root, ExcludePatterns: engines.DefaultExcludePatterns()})
	if err != nil {
		t.Fatal(err)
	}
	keys := e2eKeys(t, root, got, nil)
	var files []string
	for _, k := range keys {
		files = append(files, k[:strings.Index(k, ":")])
	}
	if strings.Join(files, " ") != "a.go sub/b.go" {
		t.Errorf("files with findings = %q, want %q", strings.Join(files, " "), "a.go sub/b.go")
	}
	for _, f := range got {
		if !filepath.IsAbs(f.Location.File) {
			t.Errorf("finding path is not absolute: %s", f.Location.File)
		}
	}
}
