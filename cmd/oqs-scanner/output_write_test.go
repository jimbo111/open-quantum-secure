package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

func TestWriteOutput_FailedRenderKeepsPreviousFile(t *testing.T) {
	output.RegisterWriter("test-failing", output.WriterFunc(func(w io.Writer, _ output.ScanResult) error {
		_, _ = w.Write([]byte(`{"partial":`))
		return errors.New("injected render failure")
	}))

	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("previous good report"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := writeOutput(nil, "test-failing", path, output.BuildResult("1", "/r", nil, nil), false)
	if err == nil {
		t.Fatal("writeOutput must return the render error")
	}
	got, _ := os.ReadFile(path)
	if string(got) != "previous good report" {
		t.Errorf("previous output was clobbered: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("temporary files left behind: %v", names)
	}
}

func TestWriteOutput_FollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	link := filepath.Join(dir, "link.json")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	if err := writeOutput(nil, "json", link, output.BuildResult("1", "/r", nil, nil), false); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink must be preserved")
	}
	got, _ := os.ReadFile(target)
	if len(got) == 0 || got[0] != '{' {
		t.Errorf("symlink target not updated: %q", got)
	}
}

func TestWriteOutput_ReplacesFileOnSuccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeOutput(nil, "json", path, output.BuildResult("1", "/r", nil, nil), false); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if len(got) < 10 || got[0] != '{' {
		t.Errorf("output not replaced with JSON: %q", got)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, want the previous file's 0644", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("want exactly the output file in dir, got %d entries", len(entries))
	}
}
