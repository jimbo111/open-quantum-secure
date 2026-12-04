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

// procState returns the state letter from /proc/<pid>/stat ('R', 'S', 'Z',
// ...), 0 when the process is gone, or '?' when procfs gave nothing usable.
func procState(pid int) byte {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		if _, selfErr := os.Stat("/proc/self/stat"); selfErr == nil {
			return 0 // procfs works, so the entry is gone: reaped
		}
		return '?' // no procfs (macOS/BSD)
	}
	// A task reaped between open and read can yield empty content.
	if i := strings.LastIndex(string(stat), ") "); i >= 0 && i+2 < len(stat) {
		return stat[i+2]
	}
	return '?'
}

// alive reports whether pid still names a running (non-zombie) process.
func alive(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	switch procState(pid) {
	case 0, 'Z', 'X':
		return false // gone, or a killed child nobody has reaped yet
	case '?':
		// Unknown: trust signal 0 only if it still answers.
		return syscall.Kill(pid, 0) == nil
	}
	return true
}

// survives reports whether pid stays alive across several checks. A real
// survivor is a `sleep 100` and passes every one; a process caught mid-exit
// does not, so procfs races cannot fail the test.
func survives(pid int) bool {
	for i := 0; i < 5; i++ {
		if !alive(pid) {
			return false
		}
		time.Sleep(40 * time.Millisecond)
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
			if survives(pid) {
				stat, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
				syscall.Kill(pid, syscall.SIGKILL)
				t.Errorf("background child %d survived the timeout (stat: %q)", pid, stat)
			}
		})
	}
}
