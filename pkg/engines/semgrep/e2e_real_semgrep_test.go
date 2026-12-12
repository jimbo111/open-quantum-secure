package semgrep

// End-to-end check against a real semgrep binary on PATH. Opt-in via
// OQS_SEMGREP_E2E=1 (CI installs the pinned version; skipped otherwise).
//
// It pins the two things a unit test with a stub binary cannot: that the
// pinned semgrep accepts every flag scanArgs passes (--metrics=off,
// --disable-version-check, --exclude, --max-target-bytes), and that it loads
// the embedded rule files without a configuration error.

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

func TestE2E_RealSemgrep_AcceptsFlagsAndRules(t *testing.T) {
	if os.Getenv("OQS_SEMGREP_E2E") == "" {
		t.Skip("set OQS_SEMGREP_E2E=1 to run against a real semgrep binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_SEMGREP_E2E is set but semgrep is not on PATH")
	}
	t.Logf("semgrep version: %s", e.Version())

	dir := t.TempDir()
	files := map[string]string{
		"app/keys.py":        "from Crypto.PublicKey import RSA\nkey = RSA.generate(1024)\n",
		"app/clean.py":       "def add(a, b):\n    return a + b\n",
		"vendor/lib/keys.py": "from Crypto.PublicKey import RSA\nkey = RSA.generate(1024)\n",
	}
	for rel, content := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	res, err := e.Scan(context.Background(), engines.ScanOptions{
		TargetPath:      dir,
		MaxFileMB:       1,
		ExcludePatterns: []string{"vendor"},
	})
	if err != nil {
		t.Fatalf("Scan with exclude and max-file options: %v", err)
	}
	for _, f := range res {
		rel, _ := filepath.Rel(dir, f.Location.File)
		t.Logf("finding: %s:%d %s", filepath.ToSlash(rel), f.Location.Line, f.RawIdentifier)
		if strings.HasPrefix(filepath.ToSlash(rel), "vendor/") || strings.Contains(filepath.ToSlash(f.Location.File), "/vendor/") {
			t.Errorf("finding in excluded tree: %s", f.Location.File)
		}
		if strings.HasSuffix(f.Location.File, "clean.py") {
			t.Errorf("finding in a file with no cryptography: %s", f.Location.File)
		}
	}
}

// The semgrep CI installs for the e2e job must be the one the Docker image
// ships, with the same setuptools: semgrep 1.113.0's OpenTelemetry
// instrumentation imports pkg_resources, which setuptools 81+ no longer
// provides, so an unpinned setuptools leaves semgrep unable to start.
func TestSemgrepVersionPinsAgree(t *testing.T) {
	read := func(rel string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(data)
	}
	dockerfile := read("Dockerfile")
	ciYAML := read(filepath.Join(".github", "workflows", "ci.yml"))
	for _, pkg := range []string{"semgrep", "setuptools"} {
		pin := regexp.MustCompile(pkg + `==([0-9][0-9A-Za-z.]*)`)
		docker := pin.FindStringSubmatch(dockerfile)
		ci := pin.FindStringSubmatch(ciYAML)
		if docker == nil {
			t.Errorf("Dockerfile does not pin %s==<version>", pkg)
			continue
		}
		if ci == nil {
			t.Errorf(".github/workflows/ci.yml does not pin %s==<version>", pkg)
			continue
		}
		if docker[1] != ci[1] {
			t.Errorf("%s pins differ: Dockerfile %s, ci.yml %s", pkg, docker[1], ci[1])
		}
	}
}
