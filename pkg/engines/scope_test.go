package engines

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func writeScopeFile(t *testing.T, root, rel string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func relAll(t *testing.T, root string, files []string) string {
	t.Helper()
	var out []string
	for _, f := range files {
		r, err := filepath.Rel(root, f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, filepath.ToSlash(r))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// The default exclusions name the directories every source engine leaves
// out, in the syntax ExcludeMatcher understands, at any depth.
func TestDefaultExcludePatterns(t *testing.T) {
	m := NewExcludeMatcher("/src", DefaultExcludePatterns())
	for _, p := range []string{
		"/src/node_modules/x/index.js", "/src/a/b/node_modules/x.js",
		"/src/vendor/lib/a.go", "/src/third_party/z.c", "/src/web/dist/app.js",
		"/src/build/gen.go", "/src/svc/target/classes/A.java",
		"/src/pkg/__pycache__/a.py", "/src/.venv/lib/x.py", "/src/venv/lib/x.py",
		"/src/.git/hooks/pre-commit", "/src/static/jquery.min.js",
	} {
		if !m.Match(p) {
			t.Errorf("%s should be excluded by default", p)
		}
	}
	for _, p := range []string{
		"/src/main.go", "/src/builder/a.go", "/src/pkg/build.go", "/src/targets/a.go",
		"/src/vendored.go", "/src/static/app.js", "/src/distribution/x.py",
	} {
		if m.Match(p) {
			t.Errorf("%s must not be excluded by default", p)
		}
	}
	for _, d := range []string{"/src/vendor", "/src/a/node_modules", "/src/build"} {
		if !m.MatchDir(d) {
			t.Errorf("directory %s should be skipped", d)
		}
	}
	if !IsDefaultExcludedDir("node_modules") || IsDefaultExcludedDir("src") {
		t.Error("IsDefaultExcludedDir disagrees with the pattern list")
	}
	// A fresh copy each time: callers append to it.
	a := DefaultExcludePatterns()
	a[0] = "changed"
	if DefaultExcludePatterns()[0] == "changed" {
		t.Error("DefaultExcludePatterns returned shared backing storage")
	}
}

type tierEngine struct {
	Engine
	tier Tier
}

func (e tierEngine) Tier() Tier { return e.tier }

// The defaults apply to pattern and flow engines only; SCA and binary
// engines keep the whole tree, and --include-vendored turns them off.
func TestWithDefaultExcludes(t *testing.T) {
	user := []string{"docs/**"}
	opts := ScanOptions{ExcludePatterns: user}

	got := WithDefaultExcludes(tierEngine{tier: Tier1Pattern}, opts)
	if len(got.ExcludePatterns) != 1+len(DefaultExcludePatterns()) || got.ExcludePatterns[0] != "docs/**" {
		t.Errorf("tier 1: %q", got.ExcludePatterns)
	}
	if len(user) != 1 || len(opts.ExcludePatterns) != 1 {
		t.Error("caller's patterns were modified")
	}
	if got := WithDefaultExcludes(tierEngine{tier: Tier2Flow}, opts); len(got.ExcludePatterns) == 1 {
		t.Error("tier 2 engine did not get the defaults")
	}
	for _, tier := range []Tier{Tier3Formal, Tier4Binary, Tier5Network} {
		if got := WithDefaultExcludes(tierEngine{tier: tier}, opts); len(got.ExcludePatterns) != 1 {
			t.Errorf("tier %d must keep only the user's patterns, got %q", tier, got.ExcludePatterns)
		}
	}
	opts.IncludeVendored = true
	if got := WithDefaultExcludes(tierEngine{tier: Tier1Pattern}, opts); len(got.ExcludePatterns) != 1 {
		t.Errorf("IncludeVendored: %q", got.ExcludePatterns)
	}
}

func TestChangedTargets(t *testing.T) {
	root := t.TempDir()
	writeScopeFile(t, root, "a.go")
	writeScopeFile(t, root, "pkg/b.go")
	writeScopeFile(t, root, "vendor/v.go")
	writeScopeFile(t, root, "docs/d.go")
	if err := os.Mkdir(filepath.Join(root, "dir.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "a.go"), filepath.Join(root, "link.go")); err != nil {
		t.Skip("symlinks unavailable")
	}
	changed := []string{"a.go", "pkg/b.go", "vendor/v.go", "docs/d.go", "gone.go", "dir.go", "link.go", "a.go", ""}

	// Not limited to the changed files: full mode without OnlyChangedFiles.
	if files, restricted := ChangedTargets(ScanOptions{TargetPath: root, Mode: ModeFull, ChangedFiles: changed}); restricted || files != nil {
		t.Errorf("full mode: restricted=%v files=%v", restricted, files)
	}
	// Diff mode, and an incremental run that sets OnlyChangedFiles.
	for _, opts := range []ScanOptions{
		{TargetPath: root, Mode: ModeDiff, ChangedFiles: changed, ExcludePatterns: []string{"vendor/**", "docs/*"}},
		{TargetPath: root, Mode: ModeFull, OnlyChangedFiles: true, ChangedFiles: changed, ExcludePatterns: []string{"vendor/**", "docs/*"}},
	} {
		files, restricted := ChangedTargets(opts)
		if !restricted {
			t.Fatalf("%+v: not restricted", opts.Mode)
		}
		// Existing regular files only, once each, minus the excluded ones.
		if got := relAll(t, root, files); got != "a.go pkg/b.go" {
			t.Errorf("mode %s: files = %q, want %q", opts.Mode, got, "a.go pkg/b.go")
		}
	}
	// Everything deleted: restricted, nothing to scan.
	if files, restricted := ChangedTargets(ScanOptions{TargetPath: root, Mode: ModeDiff, ChangedFiles: []string{"gone.go"}}); !restricted || len(files) != 0 {
		t.Errorf("deleted only: restricted=%v files=%v", restricted, files)
	}
	// No list, or one too long to pass file by file: scan the tree.
	if _, restricted := ChangedTargets(ScanOptions{TargetPath: root, Mode: ModeDiff}); restricted {
		t.Error("empty list must not restrict")
	}
	long := make([]string, MaxChangedTargets+1)
	for i := range long {
		long[i] = "a.go"
	}
	if _, restricted := ChangedTargets(ScanOptions{TargetPath: root, Mode: ModeDiff, ChangedFiles: long}); restricted {
		t.Error("an over-long list must fall back to a tree scan")
	}
}

func TestBatchFileArgs(t *testing.T) {
	if got := BatchFileArgs(nil); len(got) != 0 {
		t.Errorf("no files: %v", got)
	}
	limit := maxArgBatchBytes()
	var files []string
	total := 0
	for i := 0; total < 3*limit; i++ {
		f := "/some/quite/long/directory/name/for/a/source/tree/file_" + strings.Repeat("x", i%40) + ".go"
		files = append(files, f)
		total += len(f) + 1
	}
	batches := BatchFileArgs(files)
	if len(batches) < 3 {
		t.Fatalf("got %d batches for %d bytes with a %d byte limit", len(batches), total, limit)
	}
	var flat []string
	for _, b := range batches {
		size := 0
		for _, f := range b {
			size += len(f) + 1
		}
		if size > limit || len(b) == 0 {
			t.Errorf("batch of %d files is %d bytes (limit %d)", len(b), size, limit)
		}
		flat = append(flat, b...)
	}
	if strings.Join(flat, "\n") != strings.Join(files, "\n") {
		t.Error("batches do not concatenate to the input, in order")
	}
	// One over-long path still gets its own batch.
	huge := "/" + strings.Repeat("y", limit+10)
	if got := BatchFileArgs([]string{huge, "/a"}); len(got) != 2 || got[0][0] != huge {
		t.Errorf("over-long path: %d batches", len(got))
	}
}

func TestHiddenAndNamedDirHelpers(t *testing.T) {
	root := filepath.FromSlash("/home/ci/.cache/proj")
	for rel, want := range map[string]bool{
		"a.go": false, "pkg/a.go": false, ".github/w.yml": true, "pkg/.hidden.go": true, "a/.x/b.go": true,
	} {
		if got := HasHiddenComponent(root, filepath.Join(root, filepath.FromSlash(rel))); got != want {
			t.Errorf("HasHiddenComponent(%s) = %v, want %v (a dot-directory above the root does not count)", rel, got, want)
		}
	}
	skip := map[string]bool{"vendor": true, ".git": true}
	for rel, want := range map[string]bool{
		"a.go": false, "vendor/a.go": true, "x/vendor/y/a.go": true, "vendor": false, "x/vendor.go": false, ".git/config": true,
	} {
		if got := UnderNamedDir(root, filepath.Join(root, filepath.FromSlash(rel)), skip); got != want {
			t.Errorf("UnderNamedDir(%s) = %v, want %v", rel, got, want)
		}
	}
}

// DropGitIgnored makes a file-list scan see what a tree walk that honours
// .gitignore sees.
func TestDropGitIgnored(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	files := []string{
		writeScopeFile(t, root, "a.go"),
		writeScopeFile(t, root, "out/gen.go"),
		writeScopeFile(t, root, "tracked.log"),
	}
	ctx := context.Background()

	// Not a repository: nothing is dropped.
	if got := DropGitIgnored(ctx, root, files, true); len(got) != 3 {
		t.Fatalf("outside a repository: %v", got)
	}

	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", "-f", "tracked.log")
	git("commit", "-q", "-m", "x")
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("out/\n*.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// git's own rule (and semgrep's): only untracked files can be ignored.
	if got := relAll(t, root, DropGitIgnored(ctx, root, files, false)); got != "a.go tracked.log" {
		t.Errorf("index-aware: %q, want %q", got, "a.go tracked.log")
	}
	// ripgrep-style walkers (ast-grep) apply the patterns to tracked files too.
	if got := relAll(t, root, DropGitIgnored(ctx, root, files, true)); got != "a.go" {
		t.Errorf("no-index: %q, want %q", got, "a.go")
	}
}

func TestScanRootDir(t *testing.T) {
	dir := t.TempDir()
	file := writeScopeFile(t, dir, "a.go")
	if got := ScanRootDir(dir); got != dir {
		t.Errorf("absolute directory: %q", got)
	}
	for _, target := range []string{file, ".", "", filepath.Join(dir, "missing")} {
		if got := ScanRootDir(target); got != "" {
			t.Errorf("ScanRootDir(%q) = %q, want \"\"", target, got)
		}
	}
}
