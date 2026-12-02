package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// benchEngine is a mock engine that returns a pre-built slice of findings.
type benchEngine struct {
	name     string
	tier     engines.Tier
	findings []findings.UnifiedFinding
}

func (e *benchEngine) Name() string                 { return e.name }
func (e *benchEngine) Tier() engines.Tier           { return e.tier }
func (e *benchEngine) Available() bool              { return true }
func (e *benchEngine) Version() string              { return "test" }
func (e *benchEngine) SupportedLanguages() []string { return []string{"go"} }
func (e *benchEngine) Scan(_ context.Context, _ engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	// Return a copy to avoid mutations across iterations.
	out := make([]findings.UnifiedFinding, len(e.findings))
	copy(out, e.findings)
	return out, nil
}

func generateFindings(n int) []findings.UnifiedFinding {
	algs := []string{"AES", "RSA", "SHA-256", "ECDSA", "ChaCha20", "3DES", "MD5", "HMAC"}
	prims := []string{"symmetric", "asymmetric", "hash", "signature", "symmetric", "symmetric", "hash", "mac"}
	ff := make([]findings.UnifiedFinding, n)
	for i := range ff {
		a := i % len(algs)
		ff[i] = findings.UnifiedFinding{
			Location:     findings.Location{File: fmt.Sprintf("/src/file%d.go", i), Line: i + 1},
			Algorithm:    &findings.Algorithm{Name: algs[a], Primitive: prims[a], KeySize: 256},
			Confidence:   findings.ConfidenceMedium,
			SourceEngine: "bench-engine",
			Reachable:    findings.ReachableUnknown,
		}
	}
	return ff
}

func generateDupFindings(n int) []findings.UnifiedFinding {
	ff := make([]findings.UnifiedFinding, n)
	for i := range ff {
		eng := "engine-a"
		if i%2 == 1 {
			eng = "engine-b"
		}
		ff[i] = findings.UnifiedFinding{
			Location:     findings.Location{File: fmt.Sprintf("/src/file%d.go", i/2), Line: (i/2)*10 + 1},
			Algorithm:    &findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 256},
			Confidence:   findings.ConfidenceMedium,
			SourceEngine: eng,
			Reachable:    findings.ReachableUnknown,
		}
	}
	return ff
}

func BenchmarkNormalize(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		ff := generateFindings(100)
		b.StartTimer()
		normalizeFindings(ff)
	}
}

func BenchmarkDedupe(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		ff := generateDupFindings(200)
		b.StartTimer()
		dedupe(ff)
	}
}

func BenchmarkClassify(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		ff := generateFindings(100)
		b.StartTimer()
		classifyFindings(ff)
	}
}

func benchScan(b *testing.B, n int) {
	b.Helper()
	ff := generateFindings(n)
	eng := &benchEngine{name: "bench", tier: engines.Tier1Pattern, findings: ff}
	orch := New(eng)
	opts := engines.ScanOptions{TargetPath: b.TempDir()}
	ctx := context.Background()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = orch.Scan(ctx, opts)
	}
}

func BenchmarkScan_Small(b *testing.B)  { benchScan(b, 10) }
func BenchmarkScan_Medium(b *testing.B) { benchScan(b, 100) }
func BenchmarkScan_Large(b *testing.B)  { benchScan(b, 1000) }

// benchTree writes n small Go source files, each declaring a constant, spread
// over directories of 100. It models a real checkout: the pipeline stages
// that touch the filesystem do real I/O.
func benchTree(tb testing.TB, n int) string {
	tb.Helper()
	root := tb.TempDir()
	old := time.Now().Add(-24 * time.Hour)
	for i := 0; i < n; i++ {
		dir := filepath.Join(root, fmt.Sprintf("pkg%03d", i/100))
		if i%100 == 0 {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				tb.Fatal(err)
			}
		}
		src := fmt.Sprintf("package p%d\n\nconst keySize%d = 2048\n\nfunc f%d() int { return keySize%d }\n", i/100, i, i, i)
		path := filepath.Join(dir, fmt.Sprintf("f%05d.go", i))
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			tb.Fatal(err)
		}
		// Files in a real checkout were not written a moment ago; the
		// incremental cache deliberately distrusts just-modified files.
		if err := os.Chtimes(path, old, old); err != nil {
			tb.Fatal(err)
		}
	}
	return root
}

// BenchmarkScan_Tree20k_NoFindings measures the orchestrator's own overhead
// on a large tree when the engines report nothing: no stage should walk or
// parse the tree on its own account.
func BenchmarkScan_Tree20k_NoFindings(b *testing.B) {
	root := benchTree(b, 20000)
	orch := New(&benchEngine{name: "bench", tier: engines.Tier1Pattern})
	opts := engines.ScanOptions{TargetPath: root, Mode: engines.ModeFull}
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := orch.Scan(ctx, opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkScan_Tree20k_FewFindings is the same tree with findings in ten
// files that need key-size backfill: only those ten files are parsed.
func BenchmarkScan_Tree20k_FewFindings(b *testing.B) {
	root := benchTree(b, 20000)
	var ff []findings.UnifiedFinding
	for i := 0; i < 10; i++ {
		n := i * 1999
		ff = append(ff, findings.UnifiedFinding{
			Location:     findings.Location{File: filepath.Join(root, fmt.Sprintf("pkg%03d", n/100), fmt.Sprintf("f%05d.go", n)), Line: 3},
			Algorithm:    &findings.Algorithm{Name: "RSA", Primitive: "signature"},
			Confidence:   findings.ConfidenceMedium,
			SourceEngine: "bench",
		})
	}
	orch := New(&benchEngine{name: "bench", tier: engines.Tier1Pattern, findings: ff})
	opts := engines.ScanOptions{TargetPath: root, Mode: engines.ModeFull}
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := orch.Scan(ctx, opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkScan_Tree20k_IncrementalWarm measures a warm --incremental run:
// nothing changed, so the cost is the walk plus the change check.
func BenchmarkScan_Tree20k_IncrementalWarm(b *testing.B) {
	root := benchTree(b, 20000)
	orch := New(&benchEngine{name: "bench", tier: engines.Tier1Pattern})
	opts := engines.ScanOptions{
		TargetPath: root, Mode: engines.ModeFull, Incremental: true,
		CachePath: filepath.Join(b.TempDir(), "cache.json"),
	}
	ctx := context.Background()
	if _, err := orch.Scan(ctx, opts); err != nil { // cold run fills the cache
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := orch.Scan(ctx, opts); err != nil {
			b.Fatal(err)
		}
	}
}
