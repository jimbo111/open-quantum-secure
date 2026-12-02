package orchestrator

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// findingKeys returns a sorted, comparable projection of a result set.
func findingKeys(ff []findings.UnifiedFinding) []string {
	keys := make([]string, 0, len(ff))
	for i := range ff {
		keys = append(keys, ff[i].DedupeKey()+"|"+string(ff[i].QuantumRisk)+"|"+ff[i].Priority)
	}
	sort.Strings(keys)
	return keys
}

// treeEngine behaves like the real file engines: it walks the whole target
// itself (ignoring ChangedFiles) and reports one finding per file it "reads".
// It declares the config-scanner language set, so the orchestrator's
// extension tables know nothing about most of the files it reports on.
func treeEngine(name string, want func(rel string) bool) *mockIncrEngine {
	return &mockIncrEngine{
		name: name, tier: engines.Tier1Pattern, version: "1.0.0",
		langs: []string{"yaml", "json", "properties", "env", "toml", "xml", "ini", "hcl"},
		scanFn: func(_ context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
			var out []findings.UnifiedFinding
			err := filepath.WalkDir(opts.TargetPath, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				rel, _ := filepath.Rel(opts.TargetPath, p)
				if want(filepath.ToSlash(rel)) {
					out = append(out, incrFinding(name, p, "RSA", 1))
				}
				return nil
			})
			return out, err
		},
	}
}

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// --incremental must return exactly what a full scan returns, on the first
// run (cold cache) and on the second (warm cache). It used to drop every
// finding in a file the orchestrator's extension tables did not map —
// nginx.conf, sshd_config — and in directories its own walk skipped
// (.github, build).
func TestIncremental_ParityWithFullScan(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"nginx.conf":              "ssl_protocols TLSv1.2;\n",
		"sshd_config":             "KexAlgorithms curve25519-sha256\n",
		".github/workflows/x.yml": "key: rsa\n",
		"build/gen.properties":    "cipher=RSA\n",
		"app.yaml":                "tls: rsa\n",
		"notes.weird":             "rsa\n",
	})
	eng := treeEngine("config-scanner", func(rel string) bool { return true })
	// A second engine attributes its finding to the scan root, as the SCA
	// engines do.
	sca := &mockIncrEngine{
		name: "syft", tier: engines.Tier1Pattern, version: "1.0.0", langs: []string{"go"},
		scanFn: func(_ context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
			return []findings.UnifiedFinding{{
				Location:      findings.Location{File: opts.TargetPath},
				Dependency:    &findings.Dependency{Library: "openssl"},
				Confidence:    findings.ConfidenceLow,
				SourceEngine:  "syft",
				RawIdentifier: "openssl@3.0",
			}}, nil
		},
	}
	orch := New(eng, sca)

	full, err := orch.Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	if len(full) != 7 {
		t.Fatalf("full scan: got %d findings, want 7", len(full))
	}

	incOpts := engines.ScanOptions{
		TargetPath: dir, Mode: engines.ModeFull, Incremental: true,
		CachePath: filepath.Join(t.TempDir(), "cache.json"),
	}
	for run := 1; run <= 3; run++ {
		got, err := orch.Scan(context.Background(), incOpts)
		if err != nil {
			t.Fatalf("incremental run %d: %v", run, err)
		}
		if w, g := findingKeys(full), findingKeys(got); strings.Join(w, "\n") != strings.Join(g, "\n") {
			t.Errorf("incremental run %d differs from full scan\nfull (%d):\n  %s\nincremental (%d):\n  %s",
				run, len(w), strings.Join(w, "\n  "), len(g), strings.Join(g, "\n  "))
		}
	}
	// 1 full + first incremental run. The warm runs must be served from the
	// cache: every file the engine reported on is tracked by content hash.
	if n := eng.scanCount(); n != 2 {
		t.Errorf("config-scanner ran %d times, want 2 (full + cold incremental)", n)
	}
}

// A change to a file the engine reported on — whatever its name or location —
// invalidates the cached findings, and a deleted file's findings disappear.
func TestIncremental_TracksFilesOutsideExtensionTables(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config":          "KexAlgorithms curve25519-sha256\n",
		"build/gen.properties": "cipher=RSA\n",
		"notes.weird":          "rsa\n",
	})
	flagged := func(rel string) bool {
		data, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		return !strings.Contains(string(data), "fixed")
	}
	eng := treeEngine("config-scanner", flagged)
	orch := New(eng)
	opts := engines.ScanOptions{
		TargetPath: dir, Mode: engines.ModeFull, Incremental: true,
		CachePath: filepath.Join(t.TempDir(), "cache.json"),
	}
	scan := func() []findings.UnifiedFinding {
		t.Helper()
		got, err := orch.Scan(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := scan(); len(got) != 3 {
		t.Fatalf("cold run: %d findings, want 3", len(got))
	}
	if got := scan(); len(got) != 3 || eng.scanCount() != 1 {
		t.Fatalf("warm run: %d findings, %d scans; want 3 findings from cache", len(got), eng.scanCount())
	}

	// Fix the unmapped file: the engine must re-run and the finding must go.
	writeTree(t, dir, map[string]string{"notes.weird": "fixed\n"})
	if got := scan(); len(got) != 2 || eng.scanCount() != 2 {
		t.Fatalf("after edit: %d findings, %d scans; want 2 findings, 2 scans", len(got), eng.scanCount())
	}

	// Delete a reported file: its cached finding must not be served again.
	if err := os.Remove(filepath.Join(dir, "build", "gen.properties")); err != nil {
		t.Fatal(err)
	}
	got := scan()
	if len(got) != 1 {
		t.Fatalf("after delete: %d findings, want 1", len(got))
	}
	if filepath.Base(got[0].Location.File) != "sshd_config" {
		t.Errorf("remaining finding is in %s, want sshd_config", got[0].Location.File)
	}
}

// A checkout that happens to live under a directory called "test" is not a
// test fixture: only the path inside the scan root decides.
func TestPipeline_TargetUnderTestDirNotMarkedTestFile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "test", "proj")
	writeTree(t, root, map[string]string{"src/a.go": "package a\n", "src/a_test.go": "package a\n"})
	eng := &mockEngine{name: "cipherscope", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{
			{Location: loc(filepath.Join(root, "src", "a.go"), 1), Algorithm: alg("RSA", "signature", 2048),
				Confidence: findings.ConfidenceHigh, SourceEngine: "cipherscope", Reachable: findings.ReachableYes},
			{Location: loc(filepath.Join(root, "src", "a_test.go"), 1), Algorithm: alg("RSA", "signature", 2048),
				Confidence: findings.ConfidenceHigh, SourceEngine: "cipherscope", Reachable: findings.ReachableYes},
		}}
	got, err := New(eng).Scan(context.Background(), engines.ScanOptions{TargetPath: root, Mode: engines.ModeFull})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	for _, f := range got {
		isTest := strings.HasSuffix(f.Location.File, "_test.go")
		if f.TestFile != isTest {
			t.Errorf("%s: TestFile = %v, want %v", f.Location.File, f.TestFile, isTest)
		}
		if !isTest && f.Priority == "P4" {
			t.Errorf("%s demoted to P4 because the checkout lives under a test directory", f.Location.File)
		}
	}
}

// A scan that consisted only of network targets, all of which failed, has
// inventoried nothing. Reporting success (and a perfect readiness score) for
// it is wrong.
func TestPipeline_AllNetworkTargetsUnreachableIsAnError(t *testing.T) {
	tls := &networkMockEngine{name: "tls-probe", scanErr: errors.New("tls-probe: all 1 target(s) unreachable")}
	idle := &networkMockEngine{name: "ssh-probe"} // force-included, has nothing to do
	_, _, err := New(tls, idle).ScanWithImpact(context.Background(), engines.ScanOptions{
		Mode: engines.ModeFull, TLSTargets: []string{"127.0.0.1:1"},
	})
	if err == nil {
		t.Fatal("expected an error when every network target is unreachable and nothing else was scanned")
	}
	if !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("error = %v, want it to mention unreachable targets", err)
	}

	// With a file engine that did inventory something, the scan still succeeds.
	file := &mockEngine{name: "cipherscope", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{{Location: loc("/a.go", 1), Algorithm: alg("RSA", "", 0), SourceEngine: "cipherscope"}}}
	ff, _, err := New(file, tls).ScanWithImpact(context.Background(), engines.ScanOptions{
		Mode: engines.ModeFull, TLSTargets: []string{"127.0.0.1:1"},
	})
	if err != nil || len(ff) != 1 {
		t.Errorf("file findings + failed network engine: ff=%d err=%v, want 1 finding, nil error", len(ff), err)
	}
}

// ctxNetworkEngine blocks until its context ends, like a probe against a
// black-holed target.
type ctxNetworkEngine struct{ networkMockEngine }

func (c *ctxNetworkEngine) Scan(ctx context.Context, _ engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	<-ctx.Done()
	return nil, nil // swallows the cancellation, as a best-effort prober may
}

func TestPipeline_ContextEndsDuringNetworkPass(t *testing.T) {
	eng := &ctxNetworkEngine{networkMockEngine{name: "tls-probe"}}
	opts := engines.ScanOptions{Mode: engines.ModeFull, TLSTargets: []string{"192.0.2.1:443"}}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, err := New(eng).ScanWithImpact(ctx, opts); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline during network pass: err = %v, want context.DeadlineExceeded", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel2)
	if _, _, err := New(eng).ScanWithImpact(ctx2, opts); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel during network pass: err = %v, want context.Canceled", err)
	}
}

// A repository-supplied .oqs-ignore can hide every finding. The caller can
// opt out of trusting it, and when it is honoured the count is reported.
func TestPipeline_RepoIgnoreFileIsVisibleAndOptional(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".oqs-ignore": "*\n",
		"a.go":        "package a\n",
		"b.go":        "package b // oqs:ignore\n",
	})
	eng := &mockEngine{name: "cipherscope", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{
			{Location: loc(filepath.Join(dir, "a.go"), 1), Algorithm: alg("RSA", "signature", 2048), SourceEngine: "cipherscope"},
			{Location: loc(filepath.Join(dir, "b.go"), 1), Algorithm: alg("RSA", "signature", 2048), SourceEngine: "cipherscope"},
		}}
	orch := New(eng)
	base := engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull}

	ff, _, m, err := orch.ScanWithMetrics(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 || m.SuppressedCount != 2 || m.SuppressedByIgnoreFile != 2 || m.SuppressedInline != 0 {
		t.Errorf("default: %d findings, suppressed=%d (file=%d inline=%d); want 0 findings, 2 suppressed by .oqs-ignore",
			len(ff), m.SuppressedCount, m.SuppressedByIgnoreFile, m.SuppressedInline)
	}

	opts := base
	opts.IgnoreRepoSuppressions = true
	ff, _, m, err = orch.ScanWithMetrics(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 1 || filepath.Base(ff[0].Location.File) != "a.go" {
		t.Errorf("IgnoreRepoSuppressions: got %d findings, want only a.go (b.go has an inline directive)", len(ff))
	}
	if m.SuppressedCount != 1 || m.SuppressedInline != 1 || m.SuppressedByIgnoreFile != 0 {
		t.Errorf("IgnoreRepoSuppressions: suppressed=%d (file=%d inline=%d), want 1 inline",
			m.SuppressedCount, m.SuppressedByIgnoreFile, m.SuppressedInline)
	}

	opts.NoSuppress = true
	ff, _, m, err = orch.ScanWithMetrics(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 2 || m.SuppressedCount != 0 {
		t.Errorf("NoSuppress: %d findings, %d suppressed; want 2, 0", len(ff), m.SuppressedCount)
	}
}
