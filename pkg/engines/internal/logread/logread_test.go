package logread

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
	"testing"
)

func readAll(t *testing.T, lr *LineReader) ([]string, error) {
	t.Helper()
	var out []string
	for {
		line, err := lr.Next()
		if err != nil {
			return out, err
		}
		out = append(out, string(line))
	}
}

func TestLineReader_Basic(t *testing.T) {
	lr := NewLineReader(strings.NewReader("a\r\nbb\n\nccc"), 0)
	got, err := readAll(t, lr)
	if err != io.EOF {
		t.Fatalf("err = %v, want io.EOF", err)
	}
	want := []string{"a", "bb", "", "ccc"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestLineReader_SkipsOversizeLineAndContinues(t *testing.T) {
	huge := strings.Repeat("x", 300*1024) // spans several 64K buffer fills
	in := "first\n" + huge + "\nlast\n" + huge
	lr := NewLineReader(strings.NewReader(in), 100*1024)
	got, err := readAll(t, lr)
	if err != io.EOF {
		t.Fatalf("err = %v, want io.EOF", err)
	}
	if len(got) != 2 || got[0] != "first" || got[1] != "last" {
		t.Errorf("lines = %d (%q...), want [first last]", len(got), got)
	}
	if lr.Skipped != 2 {
		t.Errorf("Skipped = %d, want 2", lr.Skipped)
	}
}

func TestLineReader_LongLineWithinLimitIsReassembled(t *testing.T) {
	long := strings.Repeat("y", 200*1024)
	lr := NewLineReader(strings.NewReader("a\n"+long+"\nb\n"), 0)
	got, _ := readAll(t, lr)
	if len(got) != 3 || got[1] != long {
		t.Fatalf("got %d lines; long line intact: %v", len(got), len(got) > 1 && got[1] == long)
	}
}

type failAfter struct {
	r   io.Reader
	err error
}

func (f *failAfter) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		return n, f.err
	}
	return n, err
}

func TestLineReader_ReadErrorDropsPartialLine(t *testing.T) {
	boom := errors.New("boom")
	lr := NewLineReader(&failAfter{r: strings.NewReader("ok\ntrunc"), err: boom}, 0)
	got, err := readAll(t, lr)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if len(got) != 1 || got[0] != "ok" {
		t.Errorf("lines = %q, want [ok]", got)
	}
}

type nopCloser struct {
	io.Reader
	closed bool
}

func (n *nopCloser) Close() error { n.closed = true; return nil }

func TestOpenMaybeGzip_PlainIsUncapped(t *testing.T) {
	f := &nopCloser{Reader: strings.NewReader("hello")}
	rc, err := OpenMaybeGzip(f, "ssl.log", "t", 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(rc)
	if err != nil || string(b) != "hello" {
		t.Errorf("plain read = %q, %v; a plain file must not be size-capped", b, err)
	}
}

func TestOpenMaybeGzip_CapReturnsDataThenErrSizeCap(t *testing.T) {
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write([]byte("line1\nline2\nline3\nline4\n")) //nolint:errcheck
	zw.Close()
	f := &nopCloser{Reader: &zb}
	rc, err := OpenMaybeGzip(f, "eve.json.GZ", "t", 12)
	if err != nil {
		t.Fatal(err)
	}
	lr := NewLineReader(rc, 0)
	got, err := readAll(t, lr)
	if !errors.Is(err, ErrSizeCap) {
		t.Fatalf("err = %v, want ErrSizeCap", err)
	}
	if len(got) != 2 || got[1] != "line2" {
		t.Errorf("lines before cap = %q, want [line1 line2]", got)
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error %q should say the file exceeds the cap", err)
	}
	rc.Close()
	if !f.closed {
		t.Error("Close did not close the underlying file")
	}
}

func TestMaxDecompressedBytes_Env(t *testing.T) {
	t.Setenv(MaxDecompressedEnv, "")
	if got := MaxDecompressedBytes(); got != DefaultMaxDecompressedBytes {
		t.Errorf("default = %d", got)
	}
	t.Setenv(MaxDecompressedEnv, "250")
	if got := MaxDecompressedBytes(); got != 250<<20 {
		t.Errorf("env 250 = %d", got)
	}
	t.Setenv(MaxDecompressedEnv, "nonsense")
	if got := MaxDecompressedBytes(); got != DefaultMaxDecompressedBytes {
		t.Errorf("invalid env = %d, want default", got)
	}
}
