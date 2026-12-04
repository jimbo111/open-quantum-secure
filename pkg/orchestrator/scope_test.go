package orchestrator

import (
	"context"
	"encoding/json"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// fileListEngine is a mock engine that, like the real per-file engines,
// scans only the changed files when the scan is limited to them
// (engines.ChangedTargets) and the whole tree otherwise. It reports one
// finding per line containing "rsa" in files with the given extension, in a
// random order, and records what each call was asked to do.
type fileListEngine struct {
	name string
	tier engines.Tier
	ext  string

	mu    sync.Mutex
	calls []fileListCall
}

type fileListCall struct {
	restricted bool
	files      []string // relative, sorted (restricted calls only)
	excludes   []string
}

func (e *fileListEngine) Name() string                 { return e.name }
func (e *fileListEngine) Tier() engines.Tier           { return e.tier }
func (e *fileListEngine) SupportedLanguages() []string { return []string{"go"} }
func (e *fileListEngine) Available() bool              { return true }
func (e *fileListEngine) Version() string              { return "1.0.0" }

func (e *fileListEngine) Scan(_ context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	files, restricted := engines.ChangedTargets(opts)
	call := fileListCall{restricted: restricted, excludes: append([]string(nil), opts.ExcludePatterns...)}
	if !restricted {
		exclude := engines.NewExcludeMatcher(opts.TargetPath, opts.ExcludePatterns)
		_ = filepath.WalkDir(opts.TargetPath, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != opts.TargetPath && exclude.MatchDir(p) {
					return filepath.SkipDir
				}
				return nil
			}
			if !exclude.Match(p) {
				files = append(files, p)
			}
			return nil
		})
	} else {
		for _, f := range files {
			rel, _ := filepath.Rel(opts.TargetPath, f)
			call.files = append(call.files, filepath.ToSlash(rel))
		}
		sort.Strings(call.files)
	}
	e.mu.Lock()
	e.calls = append(e.calls, call)
	e.mu.Unlock()

	var out []findings.UnifiedFinding
	for _, f := range files {
		if filepath.Ext(f) != e.ext {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "rsa") {
				out = append(out, findings.UnifiedFinding{
					Location:      findings.Location{File: f, Line: i + 1, Column: 1},
					Algorithm:     &findings.Algorithm{Name: "RSA-2048", Primitive: "asymmetric", KeySize: 2048},
					Confidence:    findings.ConfidenceMedium,
					SourceEngine:  e.name,
					Reachable:     findings.ReachableUnknown,
					RawIdentifier: "rule-rsa",
				})
			}
		}
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out, nil
}

func (e *fileListEngine) lastCall(t *testing.T) fileListCall {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) == 0 {
		t.Fatalf("%s was never run", e.name)
	}
	return e.calls[len(e.calls)-1]
}

func (e *fileListEngine) callCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func relKeys(t *testing.T, root string, ff []findings.UnifiedFinding) []string {
	t.Helper()
	var out []string
	for _, f := range ff {
		rel, err := filepath.Rel(root, f.Location.File)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, filepath.ToSlash(rel)+":"+strings.Repeat("|", f.Location.Line)+" "+f.SourceEngine)
	}
	return out
}

func filesOf(t *testing.T, root string, ff []findings.UnifiedFinding) string {
	t.Helper()
	seen := map[string]bool{}
	var out []string
	for _, f := range ff {
		rel, _ := filepath.Rel(root, f.Location.File)
		rel = filepath.ToSlash(rel)
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// Engines report in whatever order their workers finish. The scan result
// must not depend on it: five runs over the same tree serialize to the same
// bytes.
func TestScan_OutputIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	for _, d := range []string{"a", "b/c", "z"} {
		for _, n := range []string{"one.go", "two.go", "three_test.go"} {
			files[d+"/"+n] = "rsa\nx\nrsa\nrsa\n"
		}
	}
	files["top.go"] = "rsa\n"
	writeTree(t, dir, files)

	// Two engines that agree on every finding, so dedupe has to pick a
	// source engine and a corroborator for each.
	first := &fileListEngine{name: "first-engine", tier: engines.Tier1Pattern, ext: ".go"}
	second := &fileListEngine{name: "second-engine", tier: engines.Tier1Pattern, ext: ".go"}
	orch := New(first, second)

	var want string
	for run := 1; run <= 5; run++ {
		ff, err := orch.Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
		if err != nil {
			t.Fatal(err)
		}
		if len(ff) != 28 {
			t.Fatalf("run %d: %d findings, want 28", run, len(ff))
		}
		data, err := json.Marshal(ff)
		if err != nil {
			t.Fatal(err)
		}
		if run == 1 {
			want = string(data)
			// The engine registered first stays the source of a finding
			// both report.
			for _, f := range ff {
				if f.SourceEngine != "first-engine" || len(f.CorroboratedBy) != 1 || f.CorroboratedBy[0] != "second-engine" {
					t.Fatalf("source/corroboration: %s by %v", f.SourceEngine, f.CorroboratedBy)
				}
			}
			// Within one priority and severity the order is by location.
			var prod []string
			for _, f := range ff {
				if !f.TestFile {
					rel, _ := filepath.Rel(dir, f.Location.File)
					prod = append(prod, filepath.ToSlash(rel)+":"+string(rune('0'+f.Location.Line)))
				}
			}
			if !sort.StringsAreSorted(prod) {
				t.Errorf("findings are not ordered by file and line: %v", prod)
			}
			continue
		}
		if string(data) != want {
			t.Fatalf("run %d produced different output than run 1", run)
		}
	}
}

// Dependency and build-output directories are left out of pattern and flow
// engines by default — whether or not the engine applies exclude patterns
// itself — while binary and SCA engines keep the whole tree.
// --include-vendored turns the defaults off; --exclude still applies.
func TestScan_DefaultExcludes(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"main.go":                 "rsa\n",
		"pkg/a.go":                "rsa\n",
		"vendor/lib/v.go":         "rsa\n",
		"web/node_modules/n.go":   "rsa\n",
		"third_party/t.go":        "rsa\n",
		"dist/d.go":               "rsa\n",
		"build/b.go":              "rsa\n",
		"svc/target/t.go":         "rsa\n",
		"py/__pycache__/c.go":     "rsa\n",
		".venv/x.go":              "rsa\n",
		"venv/x.go":               "rsa\n",
		"docs/d.go":               "rsa\n",
		"builder/ok.go":           "rsa\n",
		"static/app.min.js":       "rsa\n",
		"build/artifact.jar":      "rsa\n",
		"svc/target/artifact.jar": "rsa\n",
	})
	honours := &fileListEngine{name: "honours", tier: engines.Tier1Pattern, ext: ".go"}
	// treeEngine ignores exclude patterns altogether, like an external
	// engine without an exclude flag.
	ignores := treeEngine("ignores", func(rel string) bool { return strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, ".min.js") })
	binary := &fileListEngine{name: "binary", tier: engines.Tier4Binary, ext: ".jar"}
	orch := New(honours, ignores, binary)
	ctx := context.Background()

	ff, err := orch.Scan(ctx, engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull, ScanType: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := filesOf(t, dir, ff), "build/artifact.jar builder/ok.go docs/d.go main.go pkg/a.go svc/target/artifact.jar"; got != want {
		t.Errorf("default scan reported on\n  %s\nwant\n  %s", got, want)
	}
	if c := honours.lastCall(t); len(c.excludes) != len(engines.DefaultExcludePatterns()) {
		t.Errorf("tier 1 engine got excludes %q, want the defaults", c.excludes)
	}
	if c := binary.lastCall(t); len(c.excludes) != 0 {
		t.Errorf("binary engine got excludes %q, want none", c.excludes)
	}

	ff, err = orch.Scan(ctx, engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull, ScanType: "all", ExcludePatterns: []string{"docs/**"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := filesOf(t, dir, ff), "build/artifact.jar builder/ok.go main.go pkg/a.go svc/target/artifact.jar"; got != want {
		t.Errorf("--exclude docs/**: %s, want %s", got, want)
	}

	ff, err = orch.Scan(ctx, engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull, ScanType: "all", IncludeVendored: true, ExcludePatterns: []string{"docs/**"}})
	if err != nil {
		t.Fatal(err)
	}
	got := filesOf(t, dir, ff)
	for _, want := range []string{"vendor/lib/v.go", "web/node_modules/n.go", "third_party/t.go", "dist/d.go", "build/b.go", "svc/target/t.go", "py/__pycache__/c.go", "venv/x.go", "static/app.min.js"} {
		if !strings.Contains(" "+got+" ", " "+want+" ") {
			t.Errorf("--include-vendored: %s missing from %s", want, got)
		}
	}
	if strings.Contains(got, "docs/d.go") {
		t.Errorf("--include-vendored must not override --exclude: %s", got)
	}
}

// semgrep's rule pack duplicates ast-grep rules, so it runs only when named.
func TestEngineSelection_SemgrepIsOptIn(t *testing.T) {
	mk := func(name string, tier engines.Tier) engines.Engine {
		return &mockIncrEngine{name: name, tier: tier, version: "1", langs: []string{"go"}}
	}
	orch := New(mk("astgrep", engines.Tier1Pattern), mk("semgrep", engines.Tier2Flow), mk("config-scanner", engines.Tier1Pattern))
	names := func(opts engines.ScanOptions) string {
		var out []string
		for _, e := range orch.EffectiveEngines(opts) {
			out = append(out, e.Name())
		}
		file, _, err := orch.selectFileAndNetworkEngines(opts)
		if err != nil {
			t.Fatal(err)
		}
		var ran []string
		for _, e := range file {
			ran = append(ran, e.Name())
		}
		if strings.Join(out, ",") != strings.Join(ran, ",") {
			t.Errorf("EffectiveEngines %v disagrees with the engines that run %v", out, ran)
		}
		return strings.Join(out, ",")
	}
	if got := names(engines.ScanOptions{Mode: engines.ModeFull}); got != "astgrep,config-scanner" {
		t.Errorf("default engines = %s, want astgrep,config-scanner", got)
	}
	if got := names(engines.ScanOptions{Mode: engines.ModeFull, ImpactGraph: true}); got != "astgrep,config-scanner" {
		t.Errorf("default engines with impact graph = %s", got)
	}
	if got := names(engines.ScanOptions{Mode: engines.ModeFull, EngineNames: []string{"semgrep"}}); got != "semgrep" {
		t.Errorf("--engine semgrep = %s", got)
	}
	if got := names(engines.ScanOptions{Mode: engines.ModeFull, EngineNames: []string{"astgrep", "semgrep"}}); got != "astgrep,semgrep" {
		t.Errorf("--engine astgrep,semgrep = %s", got)
	}
}

// An incremental re-run hands the engine only the files that changed, and
// the result is what a full scan returns.
func TestIncremental_RescansOnlyChangedFiles(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{"vendor/v.go": "rsa\n", "notes.txt": "rsa\n"}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		files["pkg/"+n+".go"] = "rsa\n"
	}
	writeTree(t, dir, files)

	eng := &fileListEngine{name: "per-file", tier: engines.Tier1Pattern, ext: ".go"}
	orch := New(eng)
	ctx := context.Background()
	incOpts := engines.ScanOptions{
		TargetPath: dir, Mode: engines.ModeFull, Incremental: true,
		CachePath: filepath.Join(t.TempDir(), "cache.json"),
	}
	fullScan := func() []string {
		t.Helper()
		ff, err := New(&fileListEngine{name: "per-file", tier: engines.Tier1Pattern, ext: ".go"}).
			Scan(ctx, engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
		if err != nil {
			t.Fatal(err)
		}
		return relKeys(t, dir, ff)
	}
	incScan := func(step string) []string {
		t.Helper()
		ff, err := orch.Scan(ctx, incOpts)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		got := relKeys(t, dir, ff)
		if want := fullScan(); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: incremental differs from a full scan\ngot:\n  %s\nwant:\n  %s", step, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
		return got
	}

	// Cold: no cache to rely on, the engine sees the whole tree.
	if got := incScan("cold"); len(got) != 5 {
		t.Fatalf("cold: %d findings, want 5", len(got))
	}
	if c := eng.lastCall(t); c.restricted {
		t.Errorf("cold run was limited to %v; without a valid cache the whole tree must be scanned", c.files)
	}

	// Warm: nothing changed, nothing runs.
	incScan("warm")
	if n := eng.callCount(); n != 1 {
		t.Fatalf("warm run executed the engine (%d calls)", n)
	}

	// Edit one file, add one, delete one, and add a file outside the
	// engine's extension table.
	writeTree(t, dir, map[string]string{
		"pkg/b.go":   "x\nrsa\nrsa\n",
		"pkg/new.go": "rsa\n",
		"odd.weird":  "rsa\n",
	})
	if err := os.Remove(filepath.Join(dir, "pkg", "e.go")); err != nil {
		t.Fatal(err)
	}
	if got := incScan("edit"); len(got) != 6 {
		t.Errorf("edit: %d findings, want 6", len(got))
	}
	c := eng.lastCall(t)
	if !c.restricted {
		t.Fatal("re-run after an edit scanned the whole tree; it must be limited to the changed files")
	}
	// The two changed .go files, plus the new file the extension table
	// does not map (the engine decides for itself whether it reads it).
	if got := strings.Join(c.files, " "); got != "odd.weird pkg/b.go pkg/new.go" {
		t.Errorf("engine was asked to scan %q, want %q", got, "odd.weird pkg/b.go pkg/new.go")
	}
	if n := eng.callCount(); n != 2 {
		t.Errorf("engine calls = %d, want 2", n)
	}

	// And warm again.
	incScan("warm after edit")
	if n := eng.callCount(); n != 2 {
		t.Errorf("warm run after the edit executed the engine (%d calls)", n)
	}
}

// A diff scan hands engines the changed files only.
func TestDiffScan_EnginesScanOnlyChangedFiles(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"a.go": "rsa\n", "b.go": "rsa\n", "c.go": "rsa\n", "vendor/v.go": "rsa\n",
	})
	eng := &fileListEngine{name: "per-file", tier: engines.Tier1Pattern, ext: ".go"}
	ff, err := New(eng).Scan(context.Background(), engines.ScanOptions{
		TargetPath: dir, Mode: engines.ModeDiff, ChangedFiles: []string{"b.go", "vendor/v.go", "gone.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := filesOf(t, dir, ff); got != "b.go" {
		t.Errorf("diff findings in %q, want b.go", got)
	}
	c := eng.lastCall(t)
	if !c.restricted || strings.Join(c.files, " ") != "b.go" {
		t.Errorf("engine call = %+v, want a scan limited to b.go", c)
	}
}
