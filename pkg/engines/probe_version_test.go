package engines

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestProbeVersion_StripsANSI covers the cdxgen case: --version stdout starts
// with `\x1b[1m...\x1b[0m`, and the raw escape bytes must not leak into engine
// listings.
func TestProbeVersion_StripsANSI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary not portable to Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake")
	// Echo a payload containing ANSI bold + reset codes.
	script := "#!/bin/sh\nprintf '\\033[1mFakeTool 9.9.9\\033[0m\\n'\n"
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}

	got := ProbeVersion(bin)
	want := "FakeTool 9.9.9"
	if got != want {
		t.Errorf("ProbeVersion stripped ANSI = %q; want %q", got, want)
	}
}

// TestProbeVersion_EmptyPath returns "unknown" without invoking exec.
func TestProbeVersion_EmptyPath(t *testing.T) {
	if got := ProbeVersion(""); got != "unknown" {
		t.Errorf("ProbeVersion(\"\") = %q; want \"unknown\"", got)
	}
}

// TestProbeVersion_FirstLineOnly trims to the first newline-delimited line
// (cdxgen also prints "Runtime: Node.js, ..." on line 2).
func TestProbeVersion_FirstLineOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary not portable to Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "multiline")
	script := "#!/bin/sh\necho 'first 1.0'\necho 'second line'\n"
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}
	got := ProbeVersion(bin)
	if got != "first 1.0" {
		t.Errorf("ProbeVersion first-line = %q; want %q", got, "first 1.0")
	}
}

// TestProbeVersionCombined_ReadsStderr: enginemgr's listing probe counts
// stderr toward the banner; the scan-time probe must not.
func TestProbeVersionCombined_ReadsStderr(t *testing.T) {
	bin := writeFakeBin(t, "#!/bin/sh\nprintf 'StderrTool 1.2.3\\n' >&2\n")
	if got := ProbeVersionCombined(context.Background(), bin); got != "StderrTool 1.2.3" {
		t.Errorf("ProbeVersionCombined = %q; want %q", got, "StderrTool 1.2.3")
	}
	if got := ProbeVersion(bin); got != "unknown" {
		t.Errorf("ProbeVersion (stdout-only, empty stdout) = %q; want \"unknown\"", got)
	}
}

// TestProbeVersionCombined_EmptyPath short-circuits like ProbeVersion.
func TestProbeVersionCombined_EmptyPath(t *testing.T) {
	if got := ProbeVersionCombined(context.Background(), ""); got != "unknown" {
		t.Errorf("ProbeVersionCombined(\"\") = %q; want \"unknown\"", got)
	}
}

// TestProbeVersion_EmptyOutputIsUnknown pins the contract alignment: empty
// probe output reports "unknown", never "".
func TestProbeVersion_EmptyOutputIsUnknown(t *testing.T) {
	bin := writeFakeBin(t, "#!/bin/sh\nexit 0\n")
	if got := ProbeVersion(bin); got != "unknown" {
		t.Errorf("ProbeVersion(empty output) = %q; want \"unknown\"", got)
	}
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}
}

// A scan asks each engine for its version several times; the binary must be
// executed once per process, not once per call.
func TestProbeVersion_MemoizedPerBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary not portable to Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake")
	calls := filepath.Join(dir, "calls")
	writeScript(t, bin, "echo x >> '"+calls+"'\necho 'FakeTool 1.0'\n")

	for i := 0; i < 5; i++ {
		if got := ProbeVersion(bin); got != "FakeTool 1.0" {
			t.Fatalf("ProbeVersion = %q", got)
		}
	}
	data, _ := os.ReadFile(calls)
	if n := len(data) / 2; n != 1 {
		t.Errorf("binary executed %d times, want 1", n)
	}
}

// Replacing the binary (engines install/update) must invalidate the cache.
func TestProbeVersion_ReprobesReplacedBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary not portable to Windows")
	}
	bin := filepath.Join(t.TempDir(), "fake")
	writeScript(t, bin, "echo 'FakeTool 1.0'\n")
	if got := ProbeVersion(bin); got != "FakeTool 1.0" {
		t.Fatalf("first probe = %q", got)
	}
	writeScript(t, bin, "echo 'FakeTool 2.0.0-longer'\n") // different size
	if got := ProbeVersion(bin); got != "FakeTool 2.0.0-longer" {
		t.Errorf("after replace = %q, want the new version", got)
	}
}

// semgrep's --version phones home for an update check unless told not to,
// which stalls ~25s offline. The probe must disable it.
func TestProbeVersion_DisablesSemgrepVersionCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary not portable to Windows")
	}
	bin := filepath.Join(t.TempDir(), "fake")
	writeScript(t, bin, "echo \"check=$SEMGREP_ENABLE_VERSION_CHECK metrics=$SEMGREP_SEND_METRICS\"\n")
	if got, want := ProbeVersion(bin), "check=0 metrics=off"; got != want {
		t.Errorf("probe env = %q, want %q", got, want)
	}
}

// A probe aborted by the caller's context says nothing about the binary and
// must not poison later probes.
func TestProbeVersionCombined_CancelledParentNotCached(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary not portable to Windows")
	}
	bin := filepath.Join(t.TempDir(), "fake")
	writeScript(t, bin, "echo 'FakeTool 3.0'\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := ProbeVersionCombined(ctx, bin); got != "unknown" {
		t.Fatalf("cancelled probe = %q, want unknown", got)
	}
	if got := ProbeVersionCombined(context.Background(), bin); got != "FakeTool 3.0" {
		t.Errorf("probe after cancelled one = %q, want FakeTool 3.0", got)
	}
}
