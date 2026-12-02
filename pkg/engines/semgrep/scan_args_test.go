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
		"--max-target-bytes", "2097152",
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
