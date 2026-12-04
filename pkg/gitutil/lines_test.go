package gitutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseUnifiedDiff(t *testing.T) {
	diff := `diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -2,0 +3,2 @@ import x
+# new
+h0 = hashlib.md5(b"new")
@@ -10 +12 @@ def f():
-old
+new
@@ -20,3 +21,0 @@ def g():
-gone
-gone
-gone
diff --git a/dir/new file.txt b/dir/new file.txt
new file mode 100644
--- /dev/null
+++ b/dir/new file.txt
@@ -0,0 +1,3 @@
+a
+b
+c
diff --git a/gone.txt b/gone.txt
deleted file mode 100644
--- a/gone.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
diff --git a/mode.sh b/mode.sh
old mode 100644
new mode 100755
`
	got := ParseUnifiedDiff(diff)
	want := ChangedLineSet{
		"app.py":           {{3, 4}, {12, 12}},
		"dir/new file.txt": {{1, 3}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseUnifiedDiff = %v, want %v", got, want)
	}
	for _, c := range []struct {
		file string
		line int
		want bool
	}{
		{"app.py", 3, true}, {"app.py", 4, true}, {"app.py", 5, false}, {"app.py", 12, true},
		{"app.py", 21, false}, // deletion-only hunk
		{"app.py", 0, true},   // file-level finding in a file with changes
		{"dir/new file.txt", 2, true},
		{"gone.txt", 1, false}, {"other.py", 3, false}, {"other.py", 0, false},
	} {
		if got.Contains(c.file, c.line) != c.want {
			t.Errorf("Contains(%q, %d) = %v, want %v", c.file, c.line, !c.want, c.want)
		}
	}
}

// lineRepo builds: main (app.py, svc/tls.conf) -> feature (app.py gains two
// lines in the middle, svc/tls.conf gains one at the end).
func lineRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, dir, "init", "-q", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")
	write("app.py", "one\ntwo\nthree\n")
	write("svc/tls.conf", "a\n")
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "base")
	runGit(t, dir, "checkout", "-q", "-b", "feature")
	write("app.py", "one\nnew1\nnew2\ntwo\nthree\n")
	write("svc/tls.conf", "a\nb\n")
	return dir
}

func TestChangedLinesAndStaged(t *testing.T) {
	ctx := context.Background()
	dir := lineRepo(t)

	// Nothing staged yet.
	if files, err := StagedFiles(ctx, dir); err != nil || len(files) != 0 {
		t.Fatalf("StagedFiles before add = %v, %v", files, err)
	}
	runGit(t, dir, "add", "app.py")
	files, err := StagedFiles(ctx, dir)
	if err != nil || !reflect.DeepEqual(files, []string{"app.py"}) {
		t.Fatalf("StagedFiles = %v, %v; want [app.py] (svc/tls.conf is modified but not staged)", files, err)
	}
	lines, err := StagedLines(ctx, dir)
	if err != nil || !reflect.DeepEqual(lines, ChangedLineSet{"app.py": {{2, 3}}}) {
		t.Fatalf("StagedLines = %v, %v", lines, err)
	}

	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "change")
	lines, err = ChangedLines(ctx, dir, "main")
	want := ChangedLineSet{"app.py": {{2, 3}}, "svc/tls.conf": {{2, 2}}}
	if err != nil || !reflect.DeepEqual(lines, want) {
		t.Fatalf("ChangedLines = %v, %v; want %v", lines, err, want)
	}
	if _, err := ChangedLines(ctx, dir, "-bad"); err == nil {
		t.Error("a ref starting with - must be rejected")
	}
	if _, err := ChangedLines(ctx, dir, "no-such-ref"); err == nil {
		t.Error("an unknown ref must be an error")
	}
}

// Scanning a subdirectory: paths come back relative to it and files outside
// it are left out (they used to come back relative to the repository root,
// which never matched a finding).
func TestChangedFilesAndLines_RelativeToSubdirectory(t *testing.T) {
	ctx := context.Background()
	dir := lineRepo(t)
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "change")
	sub := filepath.Join(dir, "svc")

	files, err := ChangedFiles(ctx, sub, "main")
	if err != nil || !reflect.DeepEqual(files, []string{"tls.conf"}) {
		t.Fatalf("ChangedFiles(svc) = %v, %v; want [tls.conf]", files, err)
	}
	lines, err := ChangedLines(ctx, sub, "main")
	if err != nil || !reflect.DeepEqual(lines, ChangedLineSet{"tls.conf": {{2, 2}}}) {
		t.Fatalf("ChangedLines(svc) = %v, %v", lines, err)
	}
	all, err := ChangedFiles(ctx, dir, "main")
	if err != nil || len(all) != 2 {
		t.Fatalf("ChangedFiles(root) = %v, %v", all, err)
	}
}

func TestRepoRootShallowAndRefExists(t *testing.T) {
	ctx := context.Background()
	dir := lineRepo(t)
	sub := filepath.Join(dir, "svc")
	if got := RepoRoot(ctx, dir); got != dir {
		t.Errorf("RepoRoot(root) = %q, want %q", got, dir)
	}
	if got := RepoRoot(ctx, sub); got != dir {
		t.Errorf("RepoRoot(subdir) = %q, want %q", got, dir)
	}
	if got := RepoRoot(ctx, t.TempDir()); got != "" {
		t.Errorf("RepoRoot(not a repo) = %q, want empty", got)
	}
	if IsShallow(ctx, dir) {
		t.Error("a full repository is not shallow")
	}
	if !RefExists(ctx, dir, "main") || RefExists(ctx, dir, "origin/main") || RefExists(ctx, dir, "--help") {
		t.Error("RefExists: main must exist; origin/main and option-like refs must not")
	}

	// Through a symlink the root keeps the caller's spelling, so paths
	// under the scanned directory stay relative to it.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("symlinks not available")
	}
	if got := RepoRoot(ctx, filepath.Join(link, "svc")); got != link {
		t.Errorf("RepoRoot(via symlink) = %q, want %q", got, link)
	}

	clone := filepath.Join(t.TempDir(), "shallow")
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "change")
	if out, err := exec.Command("git", "clone", "-q", "--depth", "1", "file://"+dir, clone).CombinedOutput(); err != nil {
		t.Fatalf("git clone: %v\n%s", err, out)
	}
	if !IsShallow(ctx, clone) {
		t.Error("a --depth 1 clone must be reported as shallow")
	}
}
