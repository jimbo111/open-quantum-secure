package orchestrator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/cache"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Constant resolution now parses only the files that hold a finding without
// a key size. It must still backfill from a constant declared in that file.
func TestPipeline_KeySizeBackfilledFromSameFileConstant(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"crypto/enc.go":  "package crypto\n\nconst KeySize = 256\n\nfunc enc() {}\n",
		"other/noise.go": "package other\n\nconst KeySize = 128\n",
	})
	target := filepath.Join(dir, "crypto", "enc.go")
	eng := &mockEngine{name: "cipherscope", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{
			{Location: loc(target, 5), Algorithm: alg("AES", "", 0), Confidence: findings.ConfidenceMedium,
				SourceEngine: "cipherscope", RawIdentifier: "AES"},
			{Location: findings.Location{File: "(tls-probe)/h:443#kex"}, Algorithm: alg("X25519", "key-agree", 0),
				SourceEngine: "cipherscope"},
		}}
	got, err := New(eng).Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatal(err)
	}
	var aes *findings.UnifiedFinding
	for i := range got {
		if got[i].Location.File == target {
			aes = &got[i]
		}
	}
	if aes == nil {
		t.Fatalf("AES finding missing from %d results", len(got))
	}
	if aes.Algorithm.KeySize != 256 {
		t.Errorf("KeySize = %d, want 256 backfilled from the file's constant", aes.Algorithm.KeySize)
	}
}

func TestFilesNeedingKeySize(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: loc("/r/b.go", 1), Algorithm: alg("AES", "", 0)},
		{Location: loc("/r/a.go", 1), Algorithm: alg("AES", "", 0)},
		{Location: loc("/r/a.go", 9), Algorithm: alg("RSA", "", 0)},
		{Location: loc("/r/sized.go", 1), Algorithm: alg("AES", "", 256)},
		{Location: loc("/r/dep.go", 1), Dependency: &findings.Dependency{Library: "x"}},
		{Location: loc("(ssh-probe)/h:22#kex", 0), Algorithm: alg("X25519", "", 0)},
		{Location: findings.Location{File: "/r/a.jar", InnerPath: "A.class"}, Algorithm: alg("RSA", "", 0)},
	}
	got := filesNeedingKeySize(ff)
	if len(got) != 2 || got[0] != "/r/a.go" || got[1] != "/r/b.go" {
		t.Errorf("filesNeedingKeySize = %v, want [/r/a.go /r/b.go]", got)
	}
	if got := filesNeedingKeySize(ff[3:5]); len(got) != 0 {
		t.Errorf("nothing needs a key size, got %v", got)
	}
}

// blockingEngine waits for its context to end, then reports the error — a
// well-behaved engine stuck on a huge input.
type blockingEngine struct {
	mockEngine
}

func (b *blockingEngine) Scan(ctx context.Context, _ engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// One slow engine costs only its own results. The fast engine's findings
// survive and the result names the engine that timed out.
func TestPipeline_SlowEngineDoesNotDiscardFastEngineResults(t *testing.T) {
	dir := t.TempDir()
	fast := &mockEngine{name: "fast", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{{Location: loc(filepath.Join(dir, "a.go"), 1),
			Algorithm: alg("RSA", "signature", 2048), SourceEngine: "fast"}}}
	slow := &blockingEngine{mockEngine{name: "slow", tier: engines.Tier1Pattern, available: true}}
	opts := engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull, EngineTimeout: 50 * time.Millisecond}

	start := time.Now()
	ff, _, m, err := New(fast, slow).ScanWithMetrics(context.Background(), opts)
	if err != nil {
		t.Fatalf("scan failed outright: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("scan took %v, the 50ms engine budget was not enforced", d)
	}
	if len(ff) != 1 || ff[0].SourceEngine != "fast" {
		t.Errorf("got %d findings, want the fast engine's one", len(ff))
	}
	if !m.Partial || len(m.TimedOutEngines) != 1 || m.TimedOutEngines[0] != "slow" {
		t.Errorf("Partial=%v TimedOutEngines=%v, want partial with [slow]", m.Partial, m.TimedOutEngines)
	}
	for _, em := range m.Engines {
		if em.Name == "slow" && (!em.TimedOut || em.Error == "") {
			t.Errorf("slow engine metrics = %+v, want TimedOut with an error", em)
		}
		if em.Name == "fast" && (em.TimedOut || em.Error != "") {
			t.Errorf("fast engine metrics = %+v, want clean", em)
		}
	}

	// Without a per-engine budget only the scan deadline exists, and hitting
	// it still aborts the scan.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	opts.EngineTimeout = 0
	if _, _, _, err := New(fast, slow).ScanWithMetrics(ctx, opts); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("scan deadline: err = %v, want context.DeadlineExceeded", err)
	}
}

// In incremental mode a timed-out engine keeps its old cache state while the
// engines that succeeded are saved, so the next run only repeats the slow one.
func TestIncremental_TimedOutEngineDoesNotBlockCacheSave(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.go": "package a\n"})
	fast := &mockIncrEngine{name: "fast", tier: engines.Tier1Pattern, version: "1", langs: []string{"go"},
		scanFn: func(_ context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
			return []findings.UnifiedFinding{incrFinding("fast", filepath.Join(opts.TargetPath, "a.go"), "RSA", 1)}, nil
		}}
	slow := &mockIncrEngine{name: "slow", tier: engines.Tier1Pattern, version: "1", langs: []string{"go"},
		scanFn: func(ctx context.Context, _ engines.ScanOptions) ([]findings.UnifiedFinding, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	opts := engines.ScanOptions{
		TargetPath: dir, Mode: engines.ModeFull, Incremental: true,
		CachePath: filepath.Join(t.TempDir(), "cache.json"), EngineTimeout: 50 * time.Millisecond,
	}
	orch := New(fast, slow)
	for run := 1; run <= 2; run++ {
		ff, _, m, err := orch.ScanWithMetrics(context.Background(), opts)
		if err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		if len(ff) != 1 {
			t.Errorf("run %d: %d findings, want 1", run, len(ff))
		}
		if !m.Partial || len(m.TimedOutEngines) != 1 || m.TimedOutEngines[0] != "slow" {
			t.Errorf("run %d: Partial=%v TimedOutEngines=%v", run, m.Partial, m.TimedOutEngines)
		}
	}
	if fast.scanCount() != 1 {
		t.Errorf("fast engine ran %d times, want 1 (its result was cached despite the other engine timing out)", fast.scanCount())
	}
	if slow.scanCount() != 2 {
		t.Errorf("slow engine ran %d times, want 2 (a timed-out engine is retried)", slow.scanCount())
	}
}

// rendezvousEngine signals that it has started and then waits for its peer.
// Two of them can only both finish if they run at the same time.
type rendezvousEngine struct {
	name    string
	tier    engines.Tier
	started chan struct{}
	peer    chan struct{}
}

func (r *rendezvousEngine) Name() string                 { return r.name }
func (r *rendezvousEngine) Tier() engines.Tier           { return r.tier }
func (r *rendezvousEngine) SupportedLanguages() []string { return []string{"go"} }
func (r *rendezvousEngine) Available() bool              { return true }
func (r *rendezvousEngine) Version() string              { return "1" }
func (r *rendezvousEngine) Scan(ctx context.Context, _ engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	close(r.started)
	select {
	case <-r.peer:
		return nil, nil
	case <-ctx.Done():
		return nil, errors.New(r.name + " never saw its peer start: engines ran one after the other")
	}
}

// File engines and network engines run at the same time, and so do the
// network engines among themselves.
func TestPipeline_NetworkAndFileEnginesOverlap(t *testing.T) {
	pair := func(a, b *rendezvousEngine) {
		a.started, b.started = make(chan struct{}), make(chan struct{})
		a.peer, b.peer = b.started, a.started
	}
	run := func(t *testing.T, a, b *rendezvousEngine) {
		t.Helper()
		pair(a, b)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, m, err := New(a, b).ScanWithMetrics(ctx, engines.ScanOptions{
			TargetPath: t.TempDir(), Mode: engines.ModeFull, TLSTargets: []string{"example.invalid:443"},
		})
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		for _, em := range m.Engines {
			if em.Error != "" {
				t.Errorf("%s: %s", em.Name, em.Error)
			}
		}
	}
	t.Run("file with network", func(t *testing.T) {
		run(t, &rendezvousEngine{name: "cipherscope", tier: engines.Tier1Pattern},
			&rendezvousEngine{name: "tls-probe", tier: engines.Tier5Network})
	})
	t.Run("network with network", func(t *testing.T) {
		run(t, &rendezvousEngine{name: "tls-probe", tier: engines.Tier5Network},
			&rendezvousEngine{name: "ssh-probe", tier: engines.Tier5Network})
	})
}

// --exclude keeps a tree out of the incremental walk altogether: it is not
// descended into, so nothing in it is stat'ed or hashed.
func TestIncremental_ExcludedTreeIsNeverWalked(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"src/a.go":             "package a\n",
		"third_party/lib/b.go": "package b\n",
		"third_party/c.go":     "package c\n",
		"web/app.min.js":       "x\n",
	})
	var visited []string
	walkVisitHook = func(path string, _ bool) {
		rel, _ := filepath.Rel(dir, path)
		visited = append(visited, filepath.ToSlash(rel))
	}
	defer func() { walkVisitHook = nil }()

	eng := &mockIncrEngine{name: "scanner", tier: engines.Tier1Pattern, version: "1", langs: []string{"go", "javascript"},
		scanFn: func(_ context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
			return []findings.UnifiedFinding{
				incrFinding("scanner", filepath.Join(opts.TargetPath, "src", "a.go"), "RSA", 1),
				incrFinding("scanner", filepath.Join(opts.TargetPath, "third_party", "c.go"), "RSA", 1),
			}, nil
		}}
	opts := engines.ScanOptions{
		TargetPath: dir, Mode: engines.ModeFull, Incremental: true,
		CachePath:       filepath.Join(t.TempDir(), "cache.json"),
		ExcludePatterns: []string{"third_party/**", "*.min.js"},
	}
	for run := 1; run <= 2; run++ {
		ff, err := New(eng).Scan(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(ff) != 1 || filepath.Base(ff[0].Location.File) != "a.go" {
			t.Errorf("run %d: got %d findings, want only src/a.go", run, len(ff))
		}
	}
	if len(visited) == 0 {
		t.Fatal("walk hook never fired")
	}
	for _, v := range visited {
		if v == "third_party" || strings.HasPrefix(v, "third_party/") {
			t.Errorf("excluded tree was walked: visited %q", v)
		}
	}
	if eng.scanCount() != 1 {
		t.Errorf("engine ran %d times, want 1 (the excluded finding must not make the cache volatile)", eng.scanCount())
	}

	paths, err := walkSourceFiles(dir, engines.NewExcludeMatcher(dir, opts.ExcludePatterns))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || filepath.Base(paths[0]) != "a.go" {
		t.Errorf("walkSourceFiles = %v, want only src/a.go", paths)
	}
}

// Development builds share a version string; the cache key must still tell
// them apart.
func TestFingerprintFromSettings(t *testing.T) {
	set := func(kv ...string) []debug.BuildSetting {
		var out []debug.BuildSetting
		for i := 0; i < len(kv); i += 2 {
			out = append(out, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return out
	}
	const rev = "0123456789abcdef0123456789abcdef01234567"
	tests := []struct {
		name     string
		settings []debug.BuildSetting
		stamp    string
		want     string
	}{
		{"no vcs info", set("GOOS", "linux"), "1.2", ""},
		{"clean build", set("vcs.revision", rev, "vcs.modified", "false"), "1.2", "+0123456789ab"},
		{"dirty build", set("vcs.revision", rev, "vcs.modified", "true"), "1.2", "+0123456789ab.dirty.1.2"},
		{"dirty rebuild differs", set("vcs.revision", rev, "vcs.modified", "true"), "1.3", "+0123456789ab.dirty.1.3"},
	}
	for _, tt := range tests {
		if got := fingerprintFromSettings(tt.settings, tt.stamp); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A warm incremental run does not re-read files whose size and mtime are
// unchanged, and still notices a real edit.
func TestIncremental_WarmRunReusesHashesByStat(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.go": "package a\n", "b.go": "package b\n"})
	old := time.Now().Add(-time.Hour)
	for _, n := range []string{"a.go", "b.go"} {
		if err := os.Chtimes(filepath.Join(dir, n), old, old); err != nil {
			t.Fatal(err)
		}
	}
	eng := &mockIncrEngine{name: "scanner", tier: engines.Tier1Pattern, version: "1", langs: []string{"go"},
		scanFn: func(_ context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
			return []findings.UnifiedFinding{incrFinding("scanner", filepath.Join(opts.TargetPath, "a.go"), "RSA", 1)}, nil
		}}
	cachePath := filepath.Join(t.TempDir(), "cache.json")
	opts := engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull, Incremental: true, CachePath: cachePath}
	orch := New(eng)
	if _, err := orch.runIncremental(context.Background(), opts, []engines.Engine{eng}, "v"); err != nil {
		t.Fatal(err)
	}
	sc, _ := cache.Load(cachePath)
	if len(sc.Files) != 2 {
		t.Fatalf("cache records stats for %d files, want 2", len(sc.Files))
	}

	if _, err := orch.runIncremental(context.Background(), opts, []engines.Engine{eng}, "v"); err != nil {
		t.Fatal(err)
	}
	if eng.scanCount() != 1 {
		t.Fatalf("warm run re-ran the engine (%d scans)", eng.scanCount())
	}

	// A real edit moves the mtime and is picked up.
	writeTree(t, dir, map[string]string{"b.go": "package b // edited\n"})
	if _, err := orch.runIncremental(context.Background(), opts, []engines.Engine{eng}, "v"); err != nil {
		t.Fatal(err)
	}
	if eng.scanCount() != 2 {
		t.Errorf("edit not noticed: %d scans, want 2", eng.scanCount())
	}
}
