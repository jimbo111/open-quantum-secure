package constresolver

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// CollectFiles parses exactly the files it is given — nothing else in the
// tree — and its result feeds EnrichFindingsByFile like CollectByFile's.
func TestCollectFiles_OnlyGivenFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) string {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	wanted := write("a/main.go", "package main\n\nconst KeySize = 256\n")
	other := write("b/other.go", "package other\n\nconst KeySize = 128\n")
	noParser := write("c/notes.txt", "KeySize = 512\n")
	missing := filepath.Join(dir, "gone.go")

	fc := New().CollectFiles(context.Background(), []string{wanted, noParser, missing, wanted})
	if len(fc) != 1 {
		t.Fatalf("got constants for %d files, want 1: %v", len(fc), fc)
	}
	if _, ok := fc[filepath.Clean(other)]; ok {
		t.Error("a file that was not requested was parsed")
	}

	ff := []findings.UnifiedFinding{{
		Location:  findings.Location{File: wanted, Line: 5},
		Algorithm: &findings.Algorithm{Name: "AES"},
	}}
	EnrichFindingsByFile(ff, fc)
	if ff[0].Algorithm.KeySize != 256 {
		t.Errorf("KeySize = %d, want 256 from the file's constant", ff[0].Algorithm.KeySize)
	}

	if got := New().CollectFiles(context.Background(), nil); len(got) != 0 {
		t.Errorf("no paths: got %v, want empty", got)
	}
}

func TestCollectFiles_CancelledContext(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for i := 0; i < 50; i++ {
		p := filepath.Join(dir, "f"+string(rune('a'+i%26))+string(rune('a'+i/26))+".go")
		if err := os.WriteFile(p, []byte("package p\nconst K = 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Must return promptly without deadlocking; how many files were parsed
	// before the cancel was observed is unspecified.
	_ = New().CollectFiles(ctx, paths)
}

// The tree walk skips virtualenvs and build output, and honours the caller's
// exclude hook by never descending into an excluded directory.
func TestCollectByFile_SkipsBuildDirsAndExcluded(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{"src/a.go", ".venv/lib/x.py", "build/gen.go", "target/gen.java", "dist/out.ts", "third_party/lib.go"} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("package p\nconst K = 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c := New()
	var visitedExcluded bool
	c.Exclude = func(path string, isDir bool) bool {
		rel, _ := filepath.Rel(dir, path)
		if filepath.ToSlash(rel) == "third_party/lib.go" {
			visitedExcluded = true
		}
		return isDir && filepath.Base(path) == "third_party"
	}
	fc := c.CollectByFile(context.Background(), dir)
	if len(fc) != 1 {
		t.Fatalf("parsed %d files, want only src/a.go: %v", len(fc), fc)
	}
	if _, ok := fc[filepath.Join(dir, "src", "a.go")]; !ok {
		t.Errorf("src/a.go missing from %v", fc)
	}
	if visitedExcluded {
		t.Error("walk descended into an excluded directory")
	}
}
