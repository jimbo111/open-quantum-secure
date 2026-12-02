package suppress

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Inline directives live in text. Binaries and very large files are not read
// in full looking for one.
func TestScanFile_SkipsBinaryAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	directive := []byte("x := 1 // oqs:ignore\n")

	text := write("a.go", directive)
	binary := write("a.bin", append([]byte{0x7f, 'E', 'L', 'F', 0, 0, '\n'}, directive...))
	big := write("big.js", append(bytes.Repeat([]byte("var a = 1;\n"), maxInlineScanBytes/11+1), directive...))
	longLine := write("min.js", []byte(strings.Repeat("a", 300_000)+"\n"+string(directive)))

	s, _ := NewScanner(dir)
	for _, tt := range []struct {
		path string
		want int
	}{{text, 1}, {binary, 0}, {big, 0}, {longLine, 1}} {
		sups, err := s.ScanFile(tt.path)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(tt.path), err)
		}
		if len(sups) != tt.want {
			t.Errorf("%s: %d directives, want %d", filepath.Base(tt.path), len(sups), tt.want)
		}
	}
	if sups, _ := s.ScanFile(longLine); len(sups) == 1 && sups[0].Line != 2 {
		t.Errorf("directive after a long line reported at line %d, want 2", sups[0].Line)
	}

	if s.IsSuppressed(binary, 2, "RSA") {
		t.Error("a directive-looking byte sequence inside a binary must not suppress")
	}
	if !s.IsSuppressed(text, 1, "RSA") {
		t.Error("inline directive in a text file must suppress")
	}
}

// Engine-made locations are matched against .oqs-ignore but never opened.
func TestIsSuppressed_SyntheticPathNotOpened(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".oqs-ignore"), []byte("legacy/**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, _ := NewScanner(dir)
	if s.IsSuppressed("(tls-probe)/host:443#kex", 0, "X25519") {
		t.Error("synthetic path must not be suppressed by an unrelated pattern")
	}
	if !s.IsIgnoredPath(filepath.Join(dir, "legacy", "a.jar")) {
		t.Error("IsIgnoredPath must honour .oqs-ignore")
	}
	if st := s.Stats(); st.SuppressedByIgnore != 1 || st.SuppressedByInline != 0 {
		t.Errorf("stats = %+v, want 1 ignore-file hit", st)
	}
}

func TestNewScannerWithOptions_SkipIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".oqs-ignore"), []byte("*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "a.go")
	if err := os.WriteFile(src, []byte("package a\nvar k = 1 // oqs:ignore\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	s, _ := NewScannerWithOptions(dir, Options{SkipIgnoreFile: true})
	if s.IsSuppressed(src, 1, "RSA") {
		t.Error("line 1 has no inline directive and .oqs-ignore is skipped")
	}
	if !s.IsSuppressed(src, 2, "RSA") {
		t.Error("inline directives still apply when .oqs-ignore is skipped")
	}

	def, _ := NewScanner(dir)
	if !def.IsSuppressed(src, 1, "RSA") {
		t.Error("default scanner honours .oqs-ignore")
	}
}
