//go:build linux

package engines

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// holdForWrite writes an executable script and returns it still open for
// writing, which is exactly what makes exec fail with ETXTBSY.
func holdForWrite(t *testing.T) (string, *os.File) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tool")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("#!/bin/sh\necho ok\n"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return p, f
}

func TestStartRetrying_RecoversFromTextFileBusy(t *testing.T) {
	p, f := holdForWrite(t)
	if err := exec.Command(p).Run(); !errors.Is(err, syscall.ETXTBSY) {
		t.Skipf("kernel did not report ETXTBSY for a file open for writing: %v", err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		f.Close()
	}()

	attempts := 0
	var stdout limitedBuffer
	stdout.limit = 1 << 10
	cmd, err := StartRetrying(context.Background(), func() (*exec.Cmd, error) {
		attempts++
		c := exec.Command(p)
		c.Stdout = &stdout
		return c, nil
	})
	if err != nil {
		t.Fatalf("StartRetrying: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	out := stdout.buf.Bytes()
	if string(out) != "ok\n" || attempts < 2 {
		t.Errorf("out=%q attempts=%d, want \"ok\\n\" after a retry", out, attempts)
	}
}

func TestRunSubprocess_RetriesTextFileBusy(t *testing.T) {
	p, f := holdForWrite(t)
	go func() {
		time.Sleep(50 * time.Millisecond)
		f.Close()
	}()
	out, _, err := RunSubprocess(context.Background(), p)
	if err != nil || string(out) != "ok\n" {
		t.Fatalf("RunSubprocess = %q, %v; want \"ok\\n\", nil", out, err)
	}
}

func TestStartRetrying_StopsOnOtherErrorsAndCancel(t *testing.T) {
	attempts := 0
	_, err := StartRetrying(context.Background(), func() (*exec.Cmd, error) {
		attempts++
		return exec.Command(filepath.Join(t.TempDir(), "missing")), nil
	})
	if err == nil || attempts != 1 {
		t.Errorf("missing binary: err=%v attempts=%d, want an error after one attempt", err, attempts)
	}

	p, _ := holdForWrite(t) // never closed: busy for the whole test
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = StartRetrying(ctx, func() (*exec.Cmd, error) { return exec.Command(p), nil })
	if !errors.Is(err, syscall.ETXTBSY) {
		t.Errorf("busy binary under a cancelled ctx: err=%v, want ETXTBSY", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("returned after %v, want promptly once ctx ended", d)
	}
}
