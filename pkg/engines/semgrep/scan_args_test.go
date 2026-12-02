package semgrep

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

func TestScanArgs_Defaults(t *testing.T) {
	got := scanArgs("/rules", "/tmp/out.sarif", engines.ScanOptions{TargetPath: "/src"})
	want := []string{
		"scan",
		"--metrics=off",
		"--disable-version-check",
		"--config", "/rules",
		"--sarif",
		"--output", "/tmp/out.sarif",
		"/src",
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("scanArgs = %q\nwant      %q", got, want)
	}
}

// A security scanner must not phone home about the code it scans: metrics
// and the version check are off on every invocation, whatever the options.
func TestScanArgs_NeverPhonesHome(t *testing.T) {
	for _, opts := range []engines.ScanOptions{
		{TargetPath: "."},
		{TargetPath: ".", MaxFileMB: 5, ExcludePatterns: []string{"vendor/**"}},
	} {
		joined := " " + strings.Join(scanArgs("/r", "/o", opts), " ") + " "
		for _, flag := range []string{" --metrics=off ", " --disable-version-check "} {
			if !strings.Contains(joined, flag) {
				t.Errorf("scanArgs(%+v) lacks%s: %s", opts, flag, joined)
			}
		}
	}
}

func TestScanArgs_ExcludesAndMaxFileSize(t *testing.T) {
	got := scanArgs("/rules", "/tmp/out.sarif", engines.ScanOptions{
		TargetPath:      "/src",
		MaxFileMB:       2,
		ExcludePatterns: []string{"vendor/**", "", "  ", "*.min.js"},
	})
	want := []string{
		"scan",
		"--metrics=off",
		"--disable-version-check",
		"--config", "/rules",
		"--sarif",
		"--output", "/tmp/out.sarif",
		"--exclude", "vendor/**",
		"--exclude", "*.min.js",
		"--max-target-bytes", "1000000",
		"/src",
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("scanArgs = %q\nwant      %q", got, want)
	}
	// The target stays last so a pattern can never be read as a path.
	if got[len(got)-1] != "/src" {
		t.Errorf("target is not the final argument: %q", got)
	}
}

func TestScanArgs_NonPositiveMaxFileMBKeepsSemgrepDefault(t *testing.T) {
	for _, mb := range []int{0, -1} {
		got := scanArgs("/r", "/o", engines.ScanOptions{TargetPath: "/src", MaxFileMB: mb})
		if strings.Contains(strings.Join(got, " "), "--max-target-bytes") {
			t.Errorf("MaxFileMB=%d: unexpected --max-target-bytes in %q", mb, got)
		}
	}
}

// MaxFileMB may only lower semgrep's per-file limit, never raise it. The CLI
// default is --max-file-mb 50; passing that through as 52428800 bytes would
// make semgrep parse multi-megabyte minified bundles and generated sources it
// skips by default (1000000 bytes), which can push the whole semgrep run past
// the scan timeout and lose every semgrep finding.
func TestScanArgs_MaxFileMBNeverRaisesSemgrepDefault(t *testing.T) {
	for _, mb := range []int{1, 2, 50, 1024} {
		got := scanArgs("/r", "/o", engines.ScanOptions{TargetPath: "/src", MaxFileMB: mb})
		joined := strings.Join(got, " ")
		if !strings.Contains(joined, "--max-target-bytes 1000000 ") {
			t.Errorf("MaxFileMB=%d: want --max-target-bytes capped at semgrep's default 1000000, got %q", mb, got)
		}
	}
}
