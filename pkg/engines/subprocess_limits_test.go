package engines

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A child that writes more stdout than the limit is stopped and the run
// fails with ErrSubprocessOutputTooLarge instead of buffering without bound.
func TestRunSubprocess_StdoutLimit(t *testing.T) {
	old := MaxSubprocessStdout
	MaxSubprocessStdout = 64 << 10
	defer func() { MaxSubprocessStdout = old }()

	// ~1 MB of output, well past the 64 KB limit.
	bin := writeFakeBin(t, "#!/bin/sh\ni=0\nwhile [ $i -lt 20000 ]; do echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; i=$((i+1)); done\n")
	out, _, err := RunSubprocess(context.Background(), bin)
	if !errors.Is(err, ErrSubprocessOutputTooLarge) {
		t.Fatalf("err = %v, want ErrSubprocessOutputTooLarge", err)
	}
	if int64(len(out)) > MaxSubprocessStdout {
		t.Errorf("buffered %d bytes, limit is %d", len(out), MaxSubprocessStdout)
	}

	// Under the limit nothing changes.
	small := writeFakeBin(t, "#!/bin/sh\nprintf 'ok'\n")
	out, _, err = RunSubprocess(context.Background(), small)
	if err != nil || string(out) != "ok" {
		t.Errorf("small output: out=%q err=%v", out, err)
	}
}

func TestHeadTailBuffer(t *testing.T) {
	b := &headTailBuffer{head: 4, tail: 6}
	b.Write([]byte("ab"))
	b.Write([]byte("cdef"))
	if got := b.String(); got != "abcdef" {
		t.Errorf("under capacity: %q, want abcdef", got)
	}
	b.Write([]byte("ghij"))
	if got := b.String(); got != "abcdefghij" {
		t.Errorf("exactly at capacity: %q, want abcdefghij", got)
	}
	b.Write([]byte("KLM"))
	got := b.String()
	if !strings.HasPrefix(got, "abcd\n") || !strings.HasSuffix(got, "\nhijKLM") || !strings.Contains(got, "3 bytes of stderr dropped") {
		t.Errorf("over capacity: %q, want head abcd, tail hijKLM, 3 dropped", got)
	}
	b.Write([]byte("0123456789"))
	got = b.String()
	if !strings.HasPrefix(got, "abcd\n") || !strings.HasSuffix(got, "\n456789") || !strings.Contains(got, "13 bytes of stderr dropped") {
		t.Errorf("single large write: %q, want tail 456789, 13 dropped", got)
	}
}

// A child that floods stderr keeps the scanner's memory flat and the first
// lines — the actual error — still reach the caller.
func TestRunSubprocess_StderrCapped(t *testing.T) {
	bin := writeFakeBin(t, "#!/bin/sh\necho 'fatal: cannot read rules' >&2\ni=0\nwhile [ $i -lt 20000 ]; do echo 'progress line progress line progress line' >&2; i=$((i+1)); done\nexit 2\n")
	_, stderr, err := RunSubprocess(context.Background(), bin)
	if err == nil {
		t.Fatal("want an error for exit 2")
	}
	if !strings.Contains(stderr, "fatal: cannot read rules") {
		t.Errorf("first stderr line lost: %q", stderr)
	}
}
