//go:build unix

package engines

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// alive reports whether pid still names a running (non-zombie) process.
func alive(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	// A killed child that nobody has reaped yet still answers signal 0.
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		// No procfs (macOS/BSD): signal 0 is the only evidence we have.
		// With procfs, a missing entry means the zombie was reaped between
		// the two checks; reporting that as alive made this test flaky.
		_, statErr := os.Stat("/proc/self/stat")
		return statErr != nil
	}
	if i := strings.LastIndex(string(stat), ") "); i >= 0 && i+2 < len(stat) && stat[i+2] == 'Z' {
		return false
	}
	return true
}

// A timed-out engine must not leave its helpers running: cancellation kills
// the child's whole process group, not just the process that was started.
func TestRunSubprocess_TimeoutKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pids")
	// The shell backgrounds one sleep (a grand-child of the scanner) and then
	// blocks on another, exactly like `sh -c 'sleep 100 & sleep 100'`.
	bin := writeFakeBin(t, "#!/bin/sh\nsleep 100 &\necho $! > "+pidFile+"\nsleep 100\n")

	for name, run := range map[string]func(ctx context.Context) error{
		"RunSubprocess": func(ctx context.Context) error {
			_, _, err := RunSubprocess(ctx, bin)
			return err
		},
		"RunSubprocessNoStdout": func(ctx context.Context) error {
			_, err := RunSubprocessNoStdout(ctx, bin)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			os.Remove(pidFile)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()

			start := time.Now()
			err := run(ctx)
			if err == nil {
				t.Fatal("want an error from the timed-out subprocess")
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("RunSubprocess returned after %v, want promptly after the 300ms timeout", d)
			}

			data, readErr := os.ReadFile(pidFile)
			if readErr != nil {
				t.Fatalf("fake binary did not record its background pid: %v", readErr)
			}
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if convErr != nil || pid <= 0 {
				t.Fatalf("bad pid %q", data)
			}
			deadline := time.Now().Add(3 * time.Second)
			for alive(pid) && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if alive(pid) {
				syscall.Kill(pid, syscall.SIGKILL)
				t.Errorf("background child %d survived the timeout", pid)
			}
		})
	}
}
