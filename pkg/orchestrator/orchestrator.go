package orchestrator

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/cache"
	"github.com/jimbo111/open-quantum-secure/pkg/constresolver"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
	"github.com/jimbo111/open-quantum-secure/pkg/impact/forward"
	"github.com/jimbo111/open-quantum-secure/pkg/migration"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
	"github.com/jimbo111/open-quantum-secure/pkg/registry"
	"github.com/jimbo111/open-quantum-secure/pkg/suppress"
)

// Orchestrator discovers and runs engines, collecting findings.
type Orchestrator struct {
	engines []engines.Engine
}

// New creates an orchestrator with the given engines.
func New(engs ...engines.Engine) *Orchestrator {
	return &Orchestrator{engines: engs}
}

// Engines returns all registered engines.
func (o *Orchestrator) Engines() []engines.Engine {
	return o.engines
}

// SelectedEngines returns available engines filtered by name (or all if names is empty).
func (o *Orchestrator) SelectedEngines(names []string) []engines.Engine {
	available := o.AvailableEngines()
	if len(names) > 0 {
		return filterEngines(available, names)
	}
	return available
}

// AvailableEngines returns engines whose binaries are detected.
func (o *Orchestrator) AvailableEngines() []engines.Engine {
	var available []engines.Engine
	for _, e := range o.engines {
		if e.Available() {
			available = append(available, e)
		}
	}
	return available
}

// EffectiveEngines returns the engines that would actually execute for the given options.
// This applies the same filtering as Scan: engine name filter + tier filter for diff/quick mode
// + ScanType gating for Tier 4 binary and Tier 5 network engines.
// When TLSTargets are explicitly provided, the tls-probe engine is included regardless of mode.
func (o *Orchestrator) EffectiveEngines(opts engines.ScanOptions) []engines.Engine {
	available := o.AvailableEngines()
	if len(opts.EngineNames) > 0 {
		available = filterEngines(available, opts.EngineNames)
	}
	if opts.Mode == engines.ModeDiff || opts.Mode == engines.ModeQuick {
		available = filterByTier(available, engines.Tier1Pattern)
	} else {
		available = applyScanTypeFilter(available, opts.ScanType)
	}
	// Include Tier5Network engines when TLS, CT, SSH targets, or file-based log paths
	// (Zeek ssl.log / x509.log, Suricata eve.json) are explicitly provided,
	// even if they were excluded by tier/scanType filtering above.
	if hasNetworkTargets(opts) {
		available = appendNetworkEnginesIfAbsent(available, o.AvailableEngines())
	}
	return available
}

// appendNetworkEnginesIfAbsent adds Tier5Network engines from all to dst if not already present.
// scanNetworkEngineWithRecover wraps a Tier-5 network engine's Scan call in a
// defer/recover so a panic inside the engine (hostile TLS peer, malformed
// log line, crashing DNS probe, etc.) is converted into a returned error
// instead of propagating up and crashing the entire scanner. Mirrors the
// recover pattern already in place for file engines.
func scanNetworkEngineWithRecover(ctx context.Context, eng engines.Engine, opts engines.ScanOptions) (res []findings.UnifiedFinding, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: panic: %v\n%s", eng.Name(), r, debug.Stack())
			res = nil
		}
	}()
	return eng.Scan(ctx, opts)
}

func appendNetworkEnginesIfAbsent(dst, all []engines.Engine) []engines.Engine {
	has := make(map[string]bool, len(dst))
	for _, e := range dst {
		has[e.Name()] = true
	}
	for _, e := range all {
		if e.Tier() == engines.Tier5Network && !has[e.Name()] {
			dst = append(dst, e)
		}
	}
	return dst
}

// hasNetworkTargets reports whether ScanOptions specifies any input that a
// Tier-5 network engine would consume. Used to force-include network engines
// even when the tier/scanType filters would otherwise exclude them. Single
// source of truth — adding a new network input requires updating only this
// function.
func hasNetworkTargets(opts engines.ScanOptions) bool {
	return len(opts.TLSTargets) > 0 ||
		len(opts.CTLookupTargets) > 0 ||
		opts.CTLookupFromECH ||
		len(opts.SSHTargets) > 0 ||
		opts.ZeekSSLPath != "" ||
		opts.ZeekX509Path != "" ||
		opts.SuricataEvePath != ""
}

// Scan runs available engines, deduplicates, and boosts confidence.
// If opts.EngineNames is set, only those engines are used.
// In diff mode (opts.Mode == ModeDiff), only Tier 1 engines run and
// findings are filtered to changed files only.
// Scan is a backward-compatible wrapper around ScanWithImpact that discards
// the impact result.
func (o *Orchestrator) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	ff, _, err := o.ScanWithImpact(ctx, opts)
	return ff, err
}

// ScanWithImpact runs the same pipeline as Scan and additionally performs
// forward impact analysis when opts.ImpactGraph is true and mode is "full".
// It returns the findings, an *impact.Result (nil when impact analysis is
// disabled or there are no qualifying findings), and any error.
func (o *Orchestrator) ScanWithImpact(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, *impact.Result, error) {
	ff, ir, _, err := o.scanPipeline(ctx, opts)
	return ff, ir, err
}

// ScanWithMetrics runs the same pipeline as ScanWithImpact and additionally
// returns per-stage timing data. The ScanMetrics pointer is never nil on a
// non-error return.
func (o *Orchestrator) ScanWithMetrics(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, *impact.Result, *ScanMetrics, error) {
	return o.scanPipeline(ctx, opts)
}

// defaultCachePath returns the default cache file location for a scan target.
// The cache lives OUTSIDE the scanned tree (~/.oqs/cache/scans/<slug>.json):
// a repo-local cache file inside an untrusted repository could be crafted to
// suppress or fabricate findings (cache poisoning), so it is never trusted.
func defaultCachePath(targetPath string) string {
	return cache.DefaultPath(targetPath)
}

// skipWalkDirs are well-known dependency/build output directories that are
// excluded from the incremental-scan file walk. Hashing them (node_modules
// alone can be hundreds of MB) is a pre-engine DoS vector and their contents
// are vendored third-party code. Aligned with the exclusion lists used by
// configscanner (vendor/node_modules/.git) and constresolver; dot-directories
// (.git, .venv, …) are skipped by the generic dot-dir rule below.
var skipWalkDirs = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	"target":       true,
	"build":        true,
	"dist":         true,
	"__pycache__":  true,
	"venv":         true,
}

// walkSourceFiles returns absolute paths of all regular files under dir,
// excluding hidden directories (names starting with ".") and well-known
// dependency/build directories (skipWalkDirs).
func walkSourceFiles(dir string) ([]string, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			// Skip hidden directories (e.g. .git, .venv, .oqs-cache) and
			// dependency/build trees (node_modules, vendor, target, …).
			if len(d.Name()) > 1 && d.Name()[0] == '.' {
				return filepath.SkipDir
			}
			if skipWalkDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			paths = append(paths, path)
		}
		return nil
	})
	return paths, err
}

// fileExists reports whether path exists and is a regular file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// groupFindingsByFile partitions a flat findings slice into a map keyed by
// absolute file path. Each finding is placed under its Location.File path.
func groupFindingsByFile(ff []findings.UnifiedFinding) map[string][]findings.UnifiedFinding {
	out := make(map[string][]findings.UnifiedFinding)
	for _, f := range ff {
		out[f.Location.File] = append(out[f.Location.File], f)
	}
	return out
}

// engineVersions returns a map of engine name → version for engines that are
// available. Used by incremental cache to detect engine upgrades.
func engineVersions(engs []engines.Engine) map[string]string {
	m := make(map[string]string, len(engs))
	for _, e := range engs {
		m[e.Name()] = e.Version()
	}
	return m
}

// filterHashesByExtension returns a subset of allHashes containing only files
// relevant to the given extension set. Returns allHashes unchanged when exts
// is nil (engine scans all files).
func filterHashesByExtension(allHashes map[string]string, exts map[string]bool) map[string]string {
	if exts == nil {
		return allHashes
	}
	filtered := make(map[string]string)
	for path, hash := range allHashes {
		if engines.IsRelevantFile(path, exts) {
			filtered[path] = hash
		}
	}
	return filtered
}

// toRelativePaths converts absolute paths to relative paths rooted at basePath.
func toRelativePaths(absPaths []string, basePath string) []string {
	rel := make([]string, 0, len(absPaths))
	for _, p := range absPaths {
		r, err := filepath.Rel(basePath, p)
		if err != nil {
			r = p
		}
		rel = append(rel, r)
	}
	return rel
}

// runIncremental handles the per-engine incremental scan path (V2).
//
// It loads the cache, hashes all source files once, then for each engine:
//  1. Filters hashes to files matching the engine's language extensions.
//  2. Checks the per-engine cache validity (engine version match).
//  3. Separates unchanged (cached) files from changed files.
//  4. Runs the engine and keeps only findings located in changed files.
//  5. Updates that engine's cache entries.
//
// NOTE: caching is at the FINDINGS level, not the execution level. The
// changed-file list is passed to engines via ScanOptions.ChangedFiles, but no
// current engine consumes it — engines scan the whole tree and the
// orchestrator filters their output down to changed files afterward
// (filterByChangedFiles). The savings are in skipping re-classification and
// re-reporting, not in engine runtime. Making engines honor ChangedFiles is
// future work.
//
// Engines run in parallel goroutines. Cache mutations are serialized with a
// mutex (Go maps are not safe for concurrent writes).
//
// If the scanner version or cache format changed, the entire cache is
// invalidated and all engines do a full scan.
func (o *Orchestrator) runIncremental(ctx context.Context, opts engines.ScanOptions, available []engines.Engine, scannerVersion string) ([]findings.UnifiedFinding, error) {
	// Normalize target path to absolute so walkSourceFiles always returns
	// absolute paths and downstream path comparisons are consistent.
	targetPath, err := filepath.Abs(opts.TargetPath)
	if err != nil {
		return nil, fmt.Errorf("incremental: resolve target path: %w", err)
	}

	cachePath := opts.CachePath
	if cachePath == "" {
		cachePath = defaultCachePath(targetPath)
		// A cache file inside the scanned repo is attacker-controlled input:
		// a crafted cache with correct content hashes and matching versions
		// would suppress or fabricate findings without any engine running.
		// Legacy repo-local caches are therefore IGNORED unless the user
		// explicitly opted in via --cache-path.
		if legacy := cache.LegacyRepoLocalPath(targetPath); fileExists(legacy) {
			fmt.Fprintf(os.Stderr, "WARNING: ignoring repo-local cache %s — repo-local caches are no longer trusted; using %s (pass --cache-path to override)\n", legacy, cachePath)
		}
	}

	sc, _ := cache.Load(cachePath) // always returns non-nil

	// If format or scanner version changed, start fresh.
	if sc.Version != "2" || sc.ScannerVersion != scannerVersion {
		sc = cache.New()
		sc.ScannerVersion = scannerVersion
	}

	// Collect files to hash. In diff mode, only hash the git-changed files
	// (scoped incremental). In full mode, walk the entire tree.
	var allPaths []string
	if opts.Mode == engines.ModeDiff {
		// Convert relative changed-file paths to absolute for consistent hashing.
		for _, rel := range opts.ChangedFiles {
			abs := filepath.Join(targetPath, rel)
			// Only include files that actually exist on disk (deleted files
			// in the diff should be skipped).
			if info, statErr := os.Stat(abs); statErr == nil && info.Mode().IsRegular() {
				allPaths = append(allPaths, abs)
			}
		}
	} else {
		var walkErr error
		allPaths, walkErr = walkSourceFiles(targetPath)
		if walkErr != nil {
			return nil, fmt.Errorf("incremental: walk source files: %w", walkErr)
		}
	}

	// Pre-hash extension filter: only hash files at least one selected engine
	// can consume. ExtensionsForEngines returns nil when any engine scans all
	// files, in which case no pre-filter is applied. This runs BEFORE hashing
	// (the per-engine filterHashesByExtension still narrows further) so large
	// irrelevant trees are never read.
	if unionExts := engines.ExtensionsForEngines(available); unionExts != nil {
		filtered := allPaths[:0]
		for _, p := range allPaths {
			if engines.IsRelevantFile(p, unionExts) {
				filtered = append(filtered, p)
			}
		}
		allPaths = filtered
	}

	// Size cap: files larger than MaxFileMB are never read for hashing.
	// They are treated as always-changed (scanned fresh every run, never
	// cached) — see the oversized handling in the per-engine loop below.
	maxFileMB := opts.MaxFileMB
	if maxFileMB <= 0 {
		maxFileMB = 16 // conservative default when the caller didn't set one
	}
	allHashes, oversized, hashErr := cache.HashFilesWithLimit(allPaths, int64(maxFileMB)<<20)
	if hashErr != nil {
		fmt.Fprintf(os.Stderr, "WARNING: incremental cache: hash errors (partial): %v\n", hashErr)
	}
	if len(oversized) > 0 {
		fmt.Fprintf(os.Stderr, "WARNING: incremental cache: %d file(s) exceed %d MB and will be re-scanned every run (not cached)\n", len(oversized), maxFileMB)
	}

	// Per-engine incremental scan in parallel.
	type engineResult struct {
		cached     []findings.UnifiedFinding
		fresh      []findings.UnifiedFinding
		err        error
		scanFailed bool
	}
	results := make([]engineResult, len(available))
	var wg sync.WaitGroup
	var mu sync.Mutex // protects errs slice only
	var errs []error

	// Pre-populate EngineEntries keys so goroutines only touch per-engine
	// inner maps (no outer map writes → concurrent reads are safe).
	for _, eng := range available {
		sc.EnsureEngineEntry(eng.Name())
	}

	for i, eng := range available {
		i, eng := i, eng
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					panicErr := fmt.Errorf("%s: panic: %v\n%s", eng.Name(), r, debug.Stack())
					mu.Lock()
					errs = append(errs, panicErr)
					mu.Unlock()
					// Mark as failed so version is NOT recorded for this engine.
					// Without this, results[i] remains zero-valued with scanFailed=false,
					// causing stale version to be written to cache.
					results[i] = engineResult{scanFailed: true}
				}
			}()

			// 1. Extension filter → relevant hashes for this engine.
			exts := engines.ExtensionsForEngine(eng)
			engineHashes := filterHashesByExtension(allHashes, exts)

			// 2. Per-engine cache check.
			// sc.EngineVersions is read-only here (writes deferred to after wg.Wait).
			engineValid := sc.IsValidForEngine(eng.Name(), eng.Version())

			var cached []findings.UnifiedFinding
			var changedPaths []string

			if engineValid {
				cached, changedPaths = sc.GetUnchangedFindingsForEngine(eng.Name(), eng.Version(), scannerVersion, engineHashes)
			} else {
				// Engine version changed or new engine → re-scan all its files.
				for p := range engineHashes {
					changedPaths = append(changedPaths, p)
				}
			}

			// Oversized files were never hashed: treat them as always-changed
			// so the engine still scans them. They stay out of engineHashes,
			// so UpdateEngine never caches their findings.
			for _, p := range oversized {
				if engines.IsRelevantFile(p, exts) {
					changedPaths = append(changedPaths, p)
				}
			}

			// 3. Run the engine when there are changed files, then keep only
			// findings located in those files. ChangedFiles is advisory: no
			// current engine restricts its execution to it, so the engine may
			// scan the whole tree — filterByChangedFiles below narrows the
			// output. Caching operates at the findings level, not execution.
			var fresh []findings.UnifiedFinding
			scanFailed := false
			if len(changedPaths) > 0 {
				relChanged := toRelativePaths(changedPaths, targetPath)

				engOpts := opts
				engOpts.TargetPath = targetPath // absolute path → engine output matches hash keys
				engOpts.Incremental = false     // prevent re-entry
				engOpts.ChangedFiles = relChanged

				res, scanErr := eng.Scan(ctx, engOpts)
				if scanErr != nil {
					mu.Lock()
					errs = append(errs, fmt.Errorf("%s: %w", eng.Name(), scanErr))
					mu.Unlock()
					scanFailed = true
				} else {
					fresh = filterByChangedFiles(res, targetPath, relChanged)
				}
			}

			// 4. Update this engine's inner cache map.
			// Skip cache update on scan error to preserve existing cached entries.
			// Safe without mutex: each goroutine writes to its own inner map
			// (pre-populated above), and no goroutine writes to the outer map.
			if !scanFailed {
				freshByFile := groupFindingsByFile(fresh)
				// Ensure files with zero findings still get cache entries
				// so they aren't perpetually re-scanned.
				for _, p := range changedPaths {
					if _, exists := freshByFile[p]; !exists {
						freshByFile[p] = nil
					}
				}
				// Only prune deleted files in full mode. In diff mode, engineHashes
				// is a partial set (only changed files) — pruning would destroy
				// valid cached entries for unchanged files.
				pruneDeleted := opts.Mode != engines.ModeDiff
				sc.UpdateEngine(eng.Name(), freshByFile, engineHashes, pruneDeleted)
			}

			results[i] = engineResult{cached: cached, fresh: fresh, scanFailed: scanFailed}
		}()
	}

	wg.Wait()

	// Update engine versions after all goroutines complete (single-threaded).
	// Skip version update for engines whose scan failed — preserves old
	// cache state so those engines get re-scanned next time.
	for i, eng := range available {
		if !results[i].scanFailed {
			sc.SetEngineVersion(eng.Name(), eng.Version())
		}
	}

	// Always surface per-engine errors to stderr so they aren't masked by a
	// ctx-cancel return. Previously the ctx-cancel branch returned BEFORE
	// the warning loop ran — "scan timed out" silently hid concurrent
	// engine crashes/panics, costing operator visibility on the root cause.
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "WARNING: incremental engine error (partial results): %s\n", e)
	}

	if ctx.Err() != nil {
		if len(errs) > 0 {
			return nil, fmt.Errorf("incremental scan aborted: %w (with %d engine error(s) above)", ctx.Err(), len(errs))
		}
		return nil, fmt.Errorf("incremental scan aborted: %w", ctx.Err())
	}

	// Merge all per-engine results.
	var merged []findings.UnifiedFinding
	for _, r := range results {
		merged = append(merged, r.cached...)
		merged = append(merged, r.fresh...)
	}

	if len(errs) > 0 && len(merged) == 0 {
		return nil, fmt.Errorf("all engines failed during incremental scan: %v", errs)
	}

	// Save updated cache.
	sc.ScannerVersion = scannerVersion
	if saveErr := sc.Save(cachePath); saveErr != nil {
		fmt.Fprintf(os.Stderr, "WARNING: failed to save incremental cache: %v\n", saveErr)
	}

	return merged, nil
}

// pkgScannerVersion is set by SetScannerVersion, used for incremental cache validation.
// Uses atomic.Value for goroutine-safe access.
var pkgScannerVersion atomic.Value

func init() { pkgScannerVersion.Store("unknown") }

// SetScannerVersion records the binary version for incremental cache validation.
// Call this once during startup from main.go.
func SetScannerVersion(v string) { pkgScannerVersion.Store(v) }

// scanPipeline is the internal implementation shared by ScanWithImpact and
// ScanWithMetrics. It runs all pipeline stages and records timing for each.
func (o *Orchestrator) scanPipeline(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, *impact.Result, *ScanMetrics, error) {
	totalStart := time.Now()
	metrics := &ScanMetrics{}

	// Normalize target path to absolute for consistent path handling across
	// both incremental and non-incremental paths. filterByExcludePatterns and
	// filterByChangedFiles both use opts.TargetPath as the base for relative
	// path computation; runIncremental also resolves it independently, so
	// keeping them in sync prevents exclude-pattern mismatches.
	//
	// Only normalize when TargetPath is non-empty: an empty string signals
	// "no path specified" to downstream consumers (e.g. the impact forward
	// propagator skips its path filter when TargetPath == ""), and promoting
	// it to the CWD would silently activate that filter with an unintended base.
	if opts.TargetPath != "" {
		if abs, err := filepath.Abs(opts.TargetPath); err == nil {
			opts.TargetPath = abs
		}
	}

	fileEngines, networkEngines, err := o.selectFileAndNetworkEngines(opts)
	if err != nil {
		return nil, nil, metrics, err
	}
	var allFindings []findings.UnifiedFinding

	// -- File engines: incremental cache path or parallel full-scan path --
	if len(fileEngines) > 0 && opts.Incremental && !opts.NoCache && (opts.Mode == engines.ModeFull || opts.Mode == engines.ModeDiff) {
		var err error
		allFindings, err = o.runIncremental(ctx, opts, fileEngines, pkgScannerVersion.Load().(string))
		if err != nil {
			metrics.TotalDuration = time.Since(totalStart)
			return nil, nil, metrics, err
		}
		metrics.Engines = []EngineMetrics{{Name: "incremental-cache", Duration: time.Since(totalStart), Findings: len(allFindings)}}
	} else if len(fileEngines) > 0 {
		ff, em, err := runFileEnginesParallel(ctx, fileEngines, opts)
		metrics.Engines = em
		if err != nil {
			metrics.TotalDuration = time.Since(totalStart)
			return nil, nil, metrics, err
		}
		allFindings = ff
	}

	// -- Network engines (Tier5Network) run outside the file-based pipeline --
	// They do not participate in incremental caching or file-based filtering.
	// ct-lookup runs in a second pass so that when CTLookupFromECH is true,
	// ECH-enabled findings from tls-probe (etc.) are available for hostname
	// extraction.
	var networkErrs []error
	if len(networkEngines) > 0 {
		var netMetrics []EngineMetrics
		allFindings, netMetrics, networkErrs = runNetworkEnginesTwoPass(ctx, networkEngines, opts, allFindings)
		metrics.Engines = append(metrics.Engines, netMetrics...)
	}
	// Propagate network engine errors when all network engines failed and
	// produced no findings (prevents silent pass in CI when TLS targets
	// are all unreachable).
	if len(networkErrs) > 0 && len(networkEngines) > 0 {
		hasNetworkFindings := false
		for _, eng := range networkEngines {
			for _, em := range metrics.Engines {
				if em.Name == eng.Name() && em.Findings > 0 {
					hasNetworkFindings = true
				}
			}
		}
		if !hasNetworkFindings {
			for _, e := range networkErrs {
				fmt.Fprintf(os.Stderr, "WARNING: network engine error (no results): %s\n", e)
			}
		}
	}

	// Filter out findings matching exclude patterns
	if len(opts.ExcludePatterns) > 0 {
		allFindings = filterByExcludePatterns(allFindings, opts.TargetPath, opts.ExcludePatterns)
	}

	// In diff mode, filter findings to only changed files
	if opts.Mode == engines.ModeDiff && len(opts.ChangedFiles) > 0 {
		allFindings = filterByChangedFiles(allFindings, opts.TargetPath, opts.ChangedFiles)
	}

	// Normalize algorithm names via CycloneDX registry for better cross-engine dedup.
	// MUST run before suppression so oqs:ignore[AES] matches canonical "AES" not raw "aes_gcm_256".
	normStart := time.Now()
	normalizeFindings(allFindings)
	metrics.NormalizeDur = time.Since(normStart)

	// Dedupe always runs: a single engine can report the same algorithm at
	// the same location more than once (overlapping rules), and same-engine
	// duplicates no longer affect confidence.
	dedupeStart := time.Now()
	allFindings = dedupe(allFindings)
	metrics.DedupeDur = time.Since(dedupeStart)

	// Apply suppression filtering AFTER normalization and dedup so algorithm names
	// are canonical and oqs:ignore[AES] correctly matches "AES" (not raw engine names).
	var suppressedCount int
	if !opts.NoSuppress && opts.TargetPath != "" {
		suppressScanner, suppressErr := suppress.NewScanner(opts.TargetPath)
		if suppressErr == nil {
			var kept []findings.UnifiedFinding
			for i := range allFindings {
				f := &allFindings[i]
				algoName := ""
				if f.Algorithm != nil {
					algoName = f.Algorithm.Name
				}
				if suppressScanner.IsSuppressed(f.Location.File, f.Location.Line, algoName) {
					suppressedCount++
				} else {
					kept = append(kept, *f)
				}
			}
			allFindings = kept
		}
	}

	// Enrich findings with same-file constant resolution (fills missing KeySize).
	// Skip in diff/quick mode for speed — constant resolution requires full-tree walk.
	if opts.Mode != engines.ModeDiff && opts.Mode != engines.ModeQuick {
		enrichStart := time.Now()
		func() {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "WARNING: constresolver panic (skipping enrichment): %v\n%s\n", r, debug.Stack())
				}
			}()
			collector := constresolver.New()
			fileConsts := collector.CollectByFile(ctx, opts.TargetPath)
			constresolver.EnrichFindingsByFile(allFindings, fileConsts)
		}()
		metrics.EnrichDur = time.Since(enrichStart)
	}

	// Classify quantum risk for each finding
	classifyStart := time.Now()
	classifyFindings(allFindings)
	attachMigrationSnippets(allFindings)
	metrics.ClassifyDur = time.Since(classifyStart)

	// Run impact analysis when requested and mode is full (not diff/quick).
	var impactResult *impact.Result
	if opts.ImpactGraph && opts.Mode == engines.ModeFull {
		impactStart := time.Now()
		maxHops := opts.MaxImpactHops
		if maxHops <= 0 {
			maxHops = 10
		}
		impactOpts := impact.ImpactOpts{
			MaxHops:    maxHops,
			TargetPath: opts.TargetPath,
		}
		var impactErr error
		impactResult, impactErr = forward.New(maxHops).Analyze(ctx, allFindings, impactOpts)
		metrics.ImpactDur = time.Since(impactStart)
		if impactErr != nil {
			fmt.Fprintf(os.Stderr, "WARNING: impact analysis failed: %v\n", impactErr)
		}
		// Nil-out empty results so JSON omitempty omits the field.
		if impactResult != nil && len(impactResult.ImpactZones) == 0 {
			impactResult = nil
		}
	}

	metrics.SuppressedCount = suppressedCount

	// Mark test and generated file findings.
	findings.MarkTestAndGenerated(allFindings)

	// Copy blast radius scores from impact zones into findings for priority calculation.
	if impactResult != nil {
		for i := range allFindings {
			key := allFindings[i].DedupeKey()
			if zone := impactResult.ImpactDataForFinding(key); zone != nil {
				allFindings[i].BlastRadius = zone.BlastRadiusScore
			}
		}
	}

	// Upgrade MigrationEffort for high-blast-radius findings (> 70).
	applyBlastRadiusEffortUpgrade(allFindings)

	// Calculate priority for each finding.
	for i := range allFindings {
		allFindings[i].Priority = findings.CalculatePriority(&allFindings[i])
	}

	// Sort by priority (P1 first).
	findings.SortByPriority(allFindings)

	metrics.TotalDuration = time.Since(totalStart)
	return allFindings, impactResult, metrics, nil
}

// dedupe merges findings from multiple engines. When two engines report the
// same algorithm at the same file+line, we keep the richer finding and record
// corroboration. Corroborated findings get boosted confidence.
func dedupe(all []findings.UnifiedFinding) []findings.UnifiedFinding {
	// Fold generic protocol names ("TLS"/"SSL") into a versioned sibling
	// ("TLSv1.2", "SSLv3", ...) at the same file+line BEFORE computing
	// DedupeKey, so the two share a key and merge via the normal path below
	// instead of surfacing as a contradictory duplicate pair. See
	// foldGenericProtocolNames doc comment for why this can't just live in
	// DedupeKey() itself.
	foldGenericProtocolNames(all)

	type entry struct {
		finding *findings.UnifiedFinding
		index   int
	}

	seen := make(map[string]*entry, len(all))
	order := make([]string, 0, len(all))

	for i := range all {
		f := &all[i]
		key := f.DedupeKey()

		if existing, ok := seen[key]; ok {
			// Merge: record corroboration
			winner := existing.finding
			newEngine := f.SourceEngine != winner.SourceEngine && !contains(winner.CorroboratedBy, f.SourceEngine)
			if newEngine {
				winner.CorroboratedBy = append(winner.CorroboratedBy, f.SourceEngine)
			}

			// Pick the richer algorithm info
			mergeAlgorithm(winner, f)

			// Propagate reachability: ReachableYes > ReachableUnknown > ReachableNo.
			// Any engine confirming reachability overrides unknown/no.
			mergeReachability(winner, f)

			// Prefer the finding that has a DataFlowPath (Tier 2 taint data)
			if len(winner.DataFlowPath) == 0 && len(f.DataFlowPath) > 0 {
				winner.DataFlowPath = f.DataFlowPath
			}

			// A dependency merged across SCA engines keeps whichever version
			// was reported.
			if winner.Dependency != nil && f.Dependency != nil && winner.Dependency.Version == "" {
				winner.Dependency.Version = f.Dependency.Version
			}

			// Boost confidence once per distinct corroborating engine. A
			// repeat from an engine already counted (or from the winner's own
			// engine) is not new evidence; boosting on it made the result
			// depend on the order duplicates arrived in.
			if newEngine {
				winner.Confidence = boostConfidence(winner.Confidence)
			}
		} else {
			seen[key] = &entry{finding: f, index: i}
			order = append(order, key)
		}
	}

	result := make([]findings.UnifiedFinding, 0, len(order))
	for _, key := range order {
		result = append(result, *seen[key].finding)
	}
	return result
}

// genericProtocolNames are version-less protocol Algorithm.Name values that
// a versioned finding at the same file+line should absorb.
var genericProtocolNames = map[string]bool{
	"TLS": true,
	"SSL": true,
}

// versionedProtocolNames are the specific protocol versions a generic name
// can fold into. Must stay in sync with the names pkg/quantum/classify.go
// classifies via deprecatedAlgorithms / the dedicated TLSv1.2/1.3 branch.
var versionedProtocolNames = map[string]bool{
	"TLSv1.0": true, "TLSv1.1": true, "TLSv1.2": true, "TLSv1.3": true,
	"SSLv2": true, "SSLv3": true,
}

// foldGenericProtocolNames rewrites a generic protocol Algorithm.Name
// ("TLS"/"SSL") to the versioned form ("TLSv1.2", "SSLv3", ...) in place
// when exactly one distinct versioned name is present at the same
// file+line (InnerPath included, matching DedupeKey's own file-key
// composition). This must run BEFORE DedupeKey-based grouping in dedupe():
// DedupeKey() is file|line|alg|<Algorithm.Name>, and after the B6 fix
// (config-scanner now emits "TLSv1.2" instead of "TLS") a generic-name
// finding from a pattern engine like cryptoscan (which doesn't parse a
// version out of source text) produces a DIFFERENT key than the versioned
// finding at the same line, so they stop merging and surface as two
// contradictory findings for one config line -- one "quantum-vulnerable",
// one "unknown". This can't be fixed inside DedupeKey() itself (a leaf
// package with no protocol-version-specific knowledge); it belongs in the
// orchestrator's cross-engine reconciliation step instead.
//
// Deliberately conservative: only folds a GENERIC name into a VERSIONED
// one, never a versioned name into another versioned name (two different
// TLS versions at the same line are never assumed to be "the same
// finding") -- and only when the versioned set at that line is
// unambiguous (exactly one distinct version). Zero or two-or-more distinct
// versions at the same line are left untouched rather than guessing.
func foldGenericProtocolNames(all []findings.UnifiedFinding) {
	type lineKey struct {
		file string
		line int
	}
	fileKeyFor := func(f *findings.UnifiedFinding) string {
		if f.Location.InnerPath != "" {
			return f.Location.File + "!" + f.Location.InnerPath
		}
		return f.Location.File
	}

	versionsByLine := make(map[lineKey]map[string]bool)
	for i := range all {
		f := &all[i]
		if f.Algorithm == nil || !versionedProtocolNames[f.Algorithm.Name] {
			continue
		}
		lk := lineKey{file: fileKeyFor(f), line: f.Location.Line}
		if versionsByLine[lk] == nil {
			versionsByLine[lk] = make(map[string]bool)
		}
		versionsByLine[lk][f.Algorithm.Name] = true
	}

	for i := range all {
		f := &all[i]
		if f.Algorithm == nil || !genericProtocolNames[f.Algorithm.Name] {
			continue
		}
		lk := lineKey{file: fileKeyFor(f), line: f.Location.Line}
		versions := versionsByLine[lk]
		if len(versions) != 1 {
			continue // no versioned sibling, or ambiguous -- leave as-is
		}
		for v := range versions {
			f.Algorithm.Name = v
		}
	}
}

// mergeAlgorithm fills in missing fields from a secondary finding. Conflict
// policy:
//
//   - Primitive / Mode / Curve: winner wins if non-empty; otherwise take other.
//   - KeySize: smaller-positive-wins. When both engines populate a non-zero
//     keysize and they disagree (e.g. cipherscope says AES-128, semgrep
//     infers AES-256), the SMALLER value wins so the resulting finding is
//     classified at the more-vulnerable tier (worst-case for security).
//     When only one engine populates it, the populated value wins.
//
// The smaller-keysize-wins rule fixes a previous silent first-seen-wins
// behaviour where a real AES-128 vulnerability could be merged into and
// reported as AES-256 (safe). DedupeKey() does NOT discriminate by KeySize
// so this merge path is the sole reconciler.
func mergeAlgorithm(winner, other *findings.UnifiedFinding) {
	if winner.Algorithm == nil || other.Algorithm == nil {
		return
	}
	a, b := winner.Algorithm, other.Algorithm
	if a.Primitive == "" && b.Primitive != "" {
		a.Primitive = b.Primitive
	}
	switch {
	case a.KeySize == 0 && b.KeySize > 0:
		a.KeySize = b.KeySize
	case a.KeySize > 0 && b.KeySize > 0 && b.KeySize < a.KeySize:
		// Both populated and they disagree — prefer the smaller (worst-case
		// for security: a real AES-128 stays AES-128 instead of being
		// silently promoted to AES-256).
		a.KeySize = b.KeySize
	}
	if a.Mode == "" && b.Mode != "" {
		a.Mode = b.Mode
	}
	if a.Curve == "" && b.Curve != "" {
		a.Curve = b.Curve
	}
}

// mergeReachability propagates reachability from a secondary finding.
// Priority: ReachableYes > ReachableUnknown > ReachableNo.
// Any engine confirming reachability overrides unknown/no; unknown beats no.
func mergeReachability(winner, other *findings.UnifiedFinding) {
	if winner.Reachable == findings.ReachableYes {
		return // already best
	}
	if other.Reachable == findings.ReachableYes {
		winner.Reachable = findings.ReachableYes
		return
	}
	if winner.Reachable == findings.ReachableNo && other.Reachable == findings.ReachableUnknown {
		winner.Reachable = findings.ReachableUnknown
	}
}

func boostConfidence(c findings.Confidence) findings.Confidence {
	switch c {
	case findings.ConfidenceLow:
		return findings.ConfidenceMediumLow
	case findings.ConfidenceMediumLow:
		return findings.ConfidenceMedium
	case findings.ConfidenceMedium:
		return findings.ConfidenceMediumHigh
	case findings.ConfidenceMediumHigh:
		return findings.ConfidenceHigh
	default:
		return c
	}
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// normalizeFindings uses the CycloneDX registry to resolve canonical algorithm names.
// This improves cross-engine dedup by ensuring "aes_gcm_256" and "AES-256-GCM"
// both resolve to the same canonical name before deduplication.
func normalizeFindings(ff []findings.UnifiedFinding) {
	reg := registry.Load()
	for i := range ff {
		f := &ff[i]
		if f.Algorithm == nil {
			continue
		}
		result := reg.Normalize(f.Algorithm.Name, f.Algorithm.KeySize, f.Algorithm.Mode)
		if result.MatchType != registry.MatchNone {
			f.Algorithm.Name = result.CanonicalName
			if f.Algorithm.Primitive == "" && result.Primitive != "" {
				f.Algorithm.Primitive = result.Primitive
			}
		}
		// Resolve curve aliases
		if f.Algorithm.Curve != "" {
			if cr, ok := reg.ResolveCurve(f.Algorithm.Curve); ok {
				f.Algorithm.Curve = cr.Canonical
			}
		}
	}
}

// classifyFindings applies quantum risk classification to each finding.
func classifyFindings(ff []findings.UnifiedFinding) {
	for i := range ff {
		f := &ff[i]
		if f.Algorithm != nil {
			// Backfill key size from the curve when the engine reported none,
			// so size-tiered targets apply (ECDSA P-521 → ML-DSA-87, not -65).
			keySize := f.Algorithm.KeySize
			if keySize == 0 && f.Algorithm.Curve != "" {
				if bits, ok := quantum.CurveBits(f.Algorithm.Curve); ok {
					keySize = bits
				}
			}
			c := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, keySize)
			if keepEngineVerdict(f) && f.QuantumRisk != findings.QuantumRisk(c.Risk) {
				// The engine knows something the generic classifier does not
				// (an SSH-specific hybrid KEX name, a negotiated PQC group).
				// Keep its verdict and fill only what it left empty; the
				// classifier's migration target and HNDL rating describe a
				// different verdict and must not be attached to this one.
				if f.Severity == "" {
					f.Severity = findings.SevInfo
				}
				continue
			}
			f.QuantumRisk = findings.QuantumRisk(c.Risk)
			f.Severity = findings.Severity(c.Severity)
			f.Recommendation = c.Recommendation
			f.HNDLRisk = c.HNDLRisk
			isConfig := f.SourceEngine == "config-scanner" || f.SourceEngine == "tls-probe"
			f.MigrationEffort = quantum.ClassifyEffort(c, f.Algorithm.Primitive, isConfig)
			f.TargetAlgorithm = c.TargetAlgorithm
			f.TargetStandard = c.TargetStandard
		} else if f.Dependency != nil {
			// Dependencies get unknown classification (need deeper analysis)
			f.QuantumRisk = findings.QRUnknown
			f.Severity = findings.SevInfo
		}
	}
}

// networkEngineNames are the Tier-5 engines that classify what they observe
// on the wire with protocol-specific tables.
var networkEngineNames = map[string]bool{
	"tls-probe":    true,
	"ssh-probe":    true,
	"zeek-log":     true,
	"suricata-log": true,
	"ct-lookup":    true,
}

// keepEngineVerdict reports whether a finding arrives with an engine-assigned
// QuantumRisk that re-classification must not overwrite: the engine flagged a
// post-quantum component (PQCPresent), or a network engine already judged the
// finding safe. Without an engine verdict there is nothing to keep —
// tls-probe sets PQCPresent on every finding of a PQC session, including the
// classical certificate signature, and those are classified normally.
func keepEngineVerdict(f *findings.UnifiedFinding) bool {
	if f.QuantumRisk == "" {
		return false
	}
	if f.PQCPresent {
		return true
	}
	safe := f.QuantumRisk == findings.QRSafe || f.QuantumRisk == findings.QRResistant
	return safe && networkEngineNames[f.SourceEngine]
}

// attachMigrationSnippets generates language-specific PQC migration code for each finding.
func attachMigrationSnippets(ff []findings.UnifiedFinding) {
	for i := range ff {
		f := &ff[i]
		if f.Algorithm == nil || f.TargetAlgorithm == "" {
			continue
		}
		snippet := migration.GenerateSnippet(
			f.Location.File,
			f.Algorithm.Name,
			f.Algorithm.Primitive,
			f.TargetAlgorithm,
		)
		if snippet != nil {
			f.MigrationSnippet = &findings.MigrationSnippet{
				Language:    snippet.Language,
				Before:      snippet.Before,
				After:       snippet.After,
				Explanation: snippet.Explanation,
			}
		}
	}
}

// applyBlastRadiusEffortUpgrade upgrades MigrationEffort by one level for findings
// whose BlastRadiusScore exceeds 70. Must be called after blast radius scores are
// copied from the impact result into findings.
func applyBlastRadiusEffortUpgrade(ff []findings.UnifiedFinding) {
	const blastRadiusThreshold = 70
	for i := range ff {
		f := &ff[i]
		if f.MigrationEffort != "" && f.BlastRadius > blastRadiusThreshold {
			f.MigrationEffort = quantum.UpgradeEffort(f.MigrationEffort)
		}
	}
}

// filterByTier returns only engines matching the given tier.
func filterByTier(all []engines.Engine, tier engines.Tier) []engines.Engine {
	var filtered []engines.Engine
	for _, e := range all {
		if e.Tier() == tier {
			filtered = append(filtered, e)
		}
	}
	return filtered
}

// normalizePath cleans and normalizes a file path for comparison.
// On Windows (case-insensitive FS), paths are lowercased.
// On Linux/macOS (case-sensitive FS), paths are compared as-is.
func normalizePath(p string) string {
	p = filepath.ToSlash(filepath.Clean(p))
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

// filterByChangedFiles keeps only findings whose location matches one of the
// changed files. Paths are compared after normalizing to be relative to targetPath.
func filterByChangedFiles(ff []findings.UnifiedFinding, targetPath string, changedFiles []string) []findings.UnifiedFinding {
	if targetPath == "" {
		targetPath = "."
	}

	// Build a set of normalized changed file paths for O(1) lookup
	changed := make(map[string]bool, len(changedFiles))
	for _, f := range changedFiles {
		changed[normalizePath(f)] = true
	}

	var filtered []findings.UnifiedFinding
	for _, f := range ff {
		filePath := f.Location.File

		// Preserve network engine findings (synthetic paths like "(tls-probe)/host:443#kex").
		// These are not tied to any filesystem path and must not be filtered by changed files.
		if strings.HasPrefix(filePath, "(") {
			filtered = append(filtered, f)
			continue
		}

		// Try to make the finding path relative to target
		if rel, err := filepath.Rel(targetPath, filePath); err == nil {
			filePath = rel
		}

		// Check if this file is in the changed set
		if changed[normalizePath(filePath)] {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

// filterByExcludePatterns removes findings whose file path matches any of the
// given glob patterns. Patterns are matched against the path relative to targetPath.
//
// Matching strategy:
//   - "vendor/*" or "vendor/**" → prefix match: excludes all files under vendor/
//   - "*.min.js" → filename match: excludes files named *.min.js at any depth
//   - "test/*.go" → filepath.Match against relative path and each path suffix
func filterByExcludePatterns(ff []findings.UnifiedFinding, targetPath string, patterns []string) []findings.UnifiedFinding {
	var filtered []findings.UnifiedFinding
	for _, f := range ff {
		filePath := f.Location.File

		// Make path relative to target for consistent matching
		if rel, err := filepath.Rel(targetPath, filePath); err == nil {
			filePath = rel
		}
		// Normalize to forward slashes and lowercase for cross-platform matching
		filePath = strings.ToLower(filepath.ToSlash(filePath))

		excluded := false
		for _, pattern := range patterns {
			pattern = strings.ToLower(filepath.ToSlash(pattern))

			// Handle directory-recursive patterns: "dir/*" and "dir/**" mean
			// "everything under dir/" since filepath.Match doesn't support "**".
			if strings.HasSuffix(pattern, "/**") || strings.HasSuffix(pattern, "/*") {
				prefix := pattern[:strings.LastIndex(pattern, "/")]
				if strings.HasPrefix(filePath, prefix+"/") {
					excluded = true
					break
				}
				// Also check path suffixes for nested dirs
				parts := strings.Split(filePath, "/")
				for i := range parts {
					suffix := strings.Join(parts[i:], "/")
					if strings.HasPrefix(suffix, prefix+"/") {
						excluded = true
						break
					}
				}
				if excluded {
					break
				}
				continue
			}

			// Exact glob match against full relative path
			if matched, err := filepath.Match(pattern, filePath); err == nil && matched {
				excluded = true
				break
			}
			// Match against just the filename (e.g. "*.min.js")
			if matched, err := filepath.Match(pattern, filepath.Base(filePath)); err == nil && matched {
				excluded = true
				break
			}
			// Match against each path suffix (e.g. "test/*.go" matches "src/test/foo.go")
			parts := strings.Split(filePath, "/")
			for i := range parts {
				suffix := strings.Join(parts[i:], "/")
				if matched, err := filepath.Match(pattern, suffix); err == nil && matched {
					excluded = true
					break
				}
			}
			if excluded {
				break
			}
		}
		if !excluded {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

// applyScanTypeFilter gates Tier 4 binary engines based on ScanType.
//   - "" or "source" → exclude Tier 4 (default: source-only scanning)
//   - "binary"        → include only Tier 4
//   - "all"           → include all tiers
func applyScanTypeFilter(all []engines.Engine, scanType string) []engines.Engine {
	switch scanType {
	case "binary":
		return filterByTier(all, engines.Tier4Binary)
	case "all":
		return all // no filtering
	default:
		// "" or "source" → exclude Tier 4 (binary) and Tier 5 (network)
		return excludeTier(excludeTier(all, engines.Tier4Binary), engines.Tier5Network)
	}
}

// excludeTier returns engines that do NOT match the given tier.
func excludeTier(all []engines.Engine, tier engines.Tier) []engines.Engine {
	var filtered []engines.Engine
	for _, e := range all {
		if e.Tier() != tier {
			filtered = append(filtered, e)
		}
	}
	return filtered
}

func filterEngines(all []engines.Engine, names []string) []engines.Engine {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	var filtered []engines.Engine
	for _, e := range all {
		if set[e.Name()] {
			filtered = append(filtered, e)
		}
	}
	return filtered
}

// echHostnamesFromFindings extracts deduplicated bare hostnames from findings
// that are annotated as partial inventory due to ECH. The orchestrator calls this
// between the tls-probe and ct-lookup engine runs when CTLookupFromECH is set.
// It mirrors the logic in pkg/engines/ctlookup.ExtractECHHostnames to avoid
// importing a specific engine implementation in the orchestrator.
func echHostnamesFromFindings(ff []findings.UnifiedFinding) []string {
	seen := make(map[string]bool)
	var hosts []string
	for _, f := range ff {
		// Match HasPrefix so composed reasons like "ECH_ENABLED+ENUMERATION_TRUNCATED"
		// (set by tlsprobe/classify.go when both S2 ECH and S8 enum-truncation fire)
		// still trigger CT lookup. A plain equality here would break the cascade.
		if !f.PartialInventory || !strings.HasPrefix(f.PartialInventoryReason, "ECH_ENABLED") {
			continue
		}
		file := f.Location.File
		// Strip engine prefix: "(tls-probe)/host:port#suffix" → "host:port#suffix".
		if idx := strings.Index(file, "/"); idx >= 0 {
			file = file[idx+1:]
		}
		// Strip fragment suffix: "host:port#suffix" → "host:port".
		if idx := strings.LastIndex(file, "#"); idx >= 0 {
			file = file[:idx]
		}
		host, _, err := net.SplitHostPort(file)
		if err != nil {
			host = file
		}
		if host != "" && !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	return hosts
}
