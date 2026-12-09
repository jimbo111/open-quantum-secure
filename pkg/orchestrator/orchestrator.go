package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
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
	available := defaultEngineSet(o.AvailableEngines(), opts)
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

// skipWalkDirs are the directories the incremental-scan file walk never
// descends into. This is the list the embedded engines themselves skip
// (configscanner: vendor, node_modules, .git). It must not be broader: a
// directory skipped here but scanned by an engine holds files whose changes
// the cache cannot see. node_modules and vendor are also the trees whose size
// makes hashing them a pre-engine DoS vector.
var skipWalkDirs = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	".git":         true,
}

// walkVisitHook, when set, is called for every directory entry the
// incremental-scan walk visits. Tests use it to prove that excluded trees
// are skipped rather than walked and filtered afterwards.
var walkVisitHook func(path string, isDir bool)

// walkSourceFiles returns absolute paths of all regular files under dir,
// excluding the directories in skipWalkDirs and everything the caller's
// --exclude patterns cover (exclude may be nil). An excluded directory is
// not descended into, so its files are never stat'ed or hashed.
func walkSourceFiles(dir string, exclude *engines.ExcludeMatcher) ([]string, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			if path != dir && (skipWalkDirs[d.Name()] || exclude.MatchDir(path)) {
				return filepath.SkipDir
			}
			if walkVisitHook != nil {
				walkVisitHook(path, true)
			}
			return nil
		}
		if walkVisitHook != nil {
			walkVisitHook(path, false)
		}
		if d.Type().IsRegular() && !exclude.Match(path) {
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

// isSyntheticPath reports whether a finding location is an engine-made label
// ("(tls-probe)/host:443#kex") rather than a file on disk.
func isSyntheticPath(p string) bool { return strings.HasPrefix(p, "(") }

// incrPlan is the per-engine decision of an incremental scan.
type incrPlan struct {
	valid     bool            // cached entries were produced by this engine version
	unchanged map[string]bool // cached files proven unchanged: served from cache
	changed   []string        // why the engine must run
	tracked   []string        // changed files with a known hash: get a cache entry even with zero findings
	unmapped  []string        // new/modified files outside the engine's extension table (full mode)
	run       bool            // the engine must be executed
}

// restrictTo returns the engine's ScanOptions.ChangedFiles and whether it
// may scan only those (ScanOptions.OnlyChangedFiles).
//
// A diff scan is always limited to its changed files. A full-tree scan is
// limited to the changed files only when the rest is provably covered by
// the cache: the cached entries come from this engine version, and every
// reason to re-run is a file on disk. Without a valid cache the engine has
// to see everything once; a finding at a location that is not a regular
// file (a directory, an engine-made label) can only be refreshed by a
// whole run.
func (pl incrPlan) restrictTo(fullMode bool) (files []string, only bool) {
	only = !fullMode || pl.valid
	for _, p := range pl.changed {
		if isSyntheticPath(p) {
			only = only && !fullMode
			continue
		}
		if fullMode && !fileExists(p) {
			only = false
		}
		files = append(files, p)
	}
	if !fullMode {
		return files, true
	}
	if !only || len(files) == 0 {
		return files, false
	}
	return append(files, pl.unmapped...), true
}

// allUseDefaultExcludes reports whether the default exclusions apply to
// every engine in engs.
func allUseDefaultExcludes(engs []engines.Engine) bool {
	for _, e := range engs {
		if !engines.UsesDefaultExcludes(e) {
			return false
		}
	}
	return true
}

// runIncremental handles the per-engine incremental scan path.
//
// The contract is parity: an incremental scan returns exactly what a full
// scan would. The cache works at the findings level, and an engine that has
// to re-run is handed only the files that changed when the rest is provably
// covered by the cache (incrPlan.restrictTo); engines that cannot scan a
// file list ignore it and scan the whole tree:
//
//   - Every finding an engine returns is cached under its file, whatever that
//     file is. The orchestrator's extension tables are NOT used to filter
//     engine output — they only decide which files are worth hashing up front
//     and which changes are worth re-running an engine for.
//   - A file an engine reported on that the up-front walk does not cover
//     (unmapped name, skipped directory) is hashed on demand, so a later edit
//     to it is still noticed.
//   - A finding at a location that cannot be hashed (a directory, an
//     engine-made label, an oversized file) is "always changed": the engine
//     re-runs every time and the fresh finding is kept.
//
// When an engine does run, findings in files proven unchanged come from the
// cache and everything else comes from the fresh run.
//
// Engines run in parallel goroutines; all cache reads and writes happen on
// the calling goroutine before and after.
//
// If the scanner version or cache format changed, the entire cache is
// invalidated and all engines do a full scan.
func (o *Orchestrator) runIncremental(ctx context.Context, opts engines.ScanOptions, available []engines.Engine, scannerVersion string) ([]findings.UnifiedFinding, error) {
	ff, _, err := o.runIncrementalEngines(ctx, opts, available, scannerVersion)
	return ff, err
}

// runIncrementalEngines is runIncremental that also returns the metrics of
// the engines it actually executed (engines served entirely from the cache
// have none).
func (o *Orchestrator) runIncrementalEngines(ctx context.Context, opts engines.ScanOptions, available []engines.Engine, scannerVersion string) ([]findings.UnifiedFinding, []EngineMetrics, error) {
	// Normalize target path to absolute so walkSourceFiles always returns
	// absolute paths and downstream path comparisons are consistent.
	targetPath, err := filepath.Abs(opts.TargetPath)
	if err != nil {
		return nil, nil, fmt.Errorf("incremental: resolve target path: %w", err)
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
	if sc.Version != cache.FormatVersion || sc.ScannerVersion != scannerVersion {
		sc = cache.New()
		sc.ScannerVersion = scannerVersion
	}

	// Collect files to hash. In diff mode, only hash the git-changed files
	// (scoped incremental). In full mode, walk the entire tree.
	fullMode := opts.Mode != engines.ModeDiff
	// Excluded trees are neither walked nor hashed, and findings inside them
	// are dropped before anything is cached.
	exclude := engines.NewExcludeMatcher(targetPath, opts.ExcludePatterns)
	var allPaths []string
	if !fullMode {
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
		// The default exclusions (dependency and build-output directories)
		// are skipped by the walk only when every selected engine skips
		// them too: a directory left out here but read by an engine holds
		// files whose changes the cache could not see.
		walkExclude := exclude
		if !opts.IncludeVendored && allUseDefaultExcludes(available) {
			walkExclude = engines.NewExcludeMatcher(targetPath,
				append(append([]string(nil), opts.ExcludePatterns...), engines.DefaultExcludePatterns()...))
		}
		var walkErr error
		allPaths, walkErr = walkSourceFiles(targetPath, walkExclude)
		if walkErr != nil {
			return nil, nil, fmt.Errorf("incremental: walk source files: %w", walkErr)
		}
	}

	// Pre-hash extension filter: only hash files at least one selected engine
	// is expected to consume. ExtensionsForEngines returns nil when any engine
	// scans all files, in which case no pre-filter is applied. This bounds the
	// up-front hashing cost; it does not bound what is cached (see above).
	//
	// A full-tree scan hashes every file instead: an engine that re-runs is
	// handed only the files that changed (see restrictTo below), and a file
	// outside the extension tables must be known to have changed to be
	// among them.
	if unionExts := engines.ExtensionsForEngines(available); unionExts != nil && !fullMode {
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
	// cached).
	maxFileMB := opts.MaxFileMB
	if maxFileMB <= 0 {
		maxFileMB = 16 // conservative default when the caller didn't set one
	}
	maxBytes := int64(maxFileMB) << 20
	// A file whose size and mtime have not moved since the last run keeps
	// its recorded hash and is not read again (see cache.HashFilesCached).
	fileStats := make(map[string]cache.FileStat, len(allPaths))
	walkHashes, walkStats, oversized, hashErr := cache.HashFilesCached(allPaths, maxBytes, sc.Files)
	for p, st := range walkStats {
		fileStats[p] = st
	}
	if hashErr != nil {
		fmt.Fprintf(os.Stderr, "WARNING: incremental cache: hash errors (partial): %v\n", hashErr)
	}
	if len(oversized) > 0 {
		fmt.Fprintf(os.Stderr, "WARNING: incremental cache: %d file(s) exceed %d MB and will be re-scanned every run (not cached)\n", len(oversized), maxFileMB)
	}
	oversizedSet := make(map[string]bool, len(oversized))
	for _, p := range oversized {
		oversizedSet[p] = true
	}

	// extraHashes holds files outside the walk that an engine reported on in
	// an earlier run. A missing or unreadable file simply gets no hash, which
	// the planning step reads as "gone".
	extraHashes := map[string]string{}
	hashExtra := func(paths []string) {
		if len(paths) == 0 {
			return
		}
		hashes, stats, over, _ := cache.HashFilesCached(paths, maxBytes, sc.Files)
		for p, h := range hashes {
			extraHashes[p] = h
			fileStats[p] = stats[p]
		}
		for _, p := range over {
			oversizedSet[p] = true
		}
	}
	lookupHash := func(p string) (string, bool) {
		if h, ok := walkHashes[p]; ok {
			return h, true
		}
		h, ok := extraHashes[p]
		return h, ok
	}
	if fullMode {
		seen := map[string]bool{}
		var extra []string
		for _, eng := range available {
			if !sc.IsValidForEngine(eng.Name(), eng.Version()) {
				continue
			}
			for p, e := range sc.EngineFiles(eng.Name()) {
				if _, hashed := walkHashes[p]; hashed || seen[p] || e.ContentHash == "" || oversizedSet[p] {
					continue
				}
				seen[p] = true
				extra = append(extra, p)
			}
		}
		hashExtra(extra)
	}

	// Plan: per engine, which cached files are proven unchanged and whether
	// anything forces a re-run.
	plans := make([]incrPlan, len(available))
	for i, eng := range available {
		pl := incrPlan{
			valid:     sc.IsValidForEngine(eng.Name(), eng.Version()),
			unchanged: map[string]bool{},
		}
		var entries map[string]*cache.CacheEntry
		if pl.valid {
			entries = sc.EngineFiles(eng.Name())
		}
		exts := engines.ExtensionsForEngine(eng)
		queued := map[string]bool{}
		markChanged := func(p string, tracked bool) {
			if queued[p] {
				return
			}
			queued[p] = true
			pl.changed = append(pl.changed, p)
			if tracked {
				pl.tracked = append(pl.tracked, p)
			}
		}

		// Files the engine is expected to read: new or modified ones force a
		// re-run.
		for p, h := range walkHashes {
			if !engines.IsRelevantFile(p, exts) {
				continue
			}
			if e, ok := entries[p]; ok && e.ContentHash == h {
				pl.unchanged[p] = true
			} else {
				markChanged(p, true)
			}
		}
		for _, p := range oversized {
			if engines.IsRelevantFile(p, exts) {
				markChanged(p, false)
			} else if fullMode {
				pl.unmapped = append(pl.unmapped, p)
			}
		}
		// Files outside the engine's extension table that are new or
		// modified since the previous run. They do not force a re-run (the
		// table says the engine does not read them), but when the engine
		// does run on a file list they are on it: the table is a heuristic,
		// and an engine that would have reported on such a file in a
		// whole-tree run must still get to see it.
		if fullMode && exts != nil {
			for p, h := range walkHashes {
				if engines.IsRelevantFile(p, exts) {
					continue
				}
				if st, ok := sc.Files[p]; !ok || st.Hash != h {
					pl.unmapped = append(pl.unmapped, p)
				}
			}
		}
		// Files the engine reported on before, wherever they are. Only
		// meaningful when the whole tree was hashed: in diff mode an entry
		// outside the diff is neither confirmed nor refuted.
		if fullMode {
			for p, e := range entries {
				if pl.unchanged[p] || queued[p] {
					continue
				}
				h, hashed := lookupHash(p)
				switch {
				case e.ContentHash == "":
					markChanged(p, false) // unhashable location: always changed
				case hashed && h == e.ContentHash:
					pl.unchanged[p] = true
				case hashed:
					markChanged(p, true)
				case oversizedSet[p]:
					markChanged(p, false)
				}
				// Otherwise the file is gone and its findings go with it.
			}
		}
		sort.Strings(pl.changed)
		// In a full scan an engine with no valid cache always runs once, even
		// when no file matches its declared languages: what it reads is its
		// business, and skipping it would break parity with a non-incremental
		// scan. (A diff with nothing changed still runs nothing.)
		pl.run = len(pl.changed) > 0 || (fullMode && !pl.valid)
		plans[i] = pl
	}

	// Run the engines that have something to re-scan, in parallel.
	type engineResult struct {
		ran        bool
		fresh      []findings.UnifiedFinding
		scanFailed bool
		metrics    EngineMetrics
	}
	results := make([]engineResult, len(available))
	var wg sync.WaitGroup

	for i, eng := range available {
		if !plans[i].run {
			continue
		}
		i, eng := i, eng
		wg.Add(1)
		go func() {
			defer wg.Done()

			engOpts := opts
			engOpts.TargetPath = targetPath // absolute path → engine output matches hash keys
			engOpts.Incremental = false     // prevent re-entry
			changed, only := plans[i].restrictTo(fullMode)
			engOpts.ChangedFiles = toRelativePaths(changed, targetPath)
			engOpts.OnlyChangedFiles = only

			// runEngine recovers panics and applies the per-engine budget. A
			// failed, panicked or timed-out engine is marked scanFailed so
			// neither its entries nor its version are recorded: it keeps its
			// previous cache state and is retried next run, while the
			// engines that succeeded are saved.
			run := runScopedEngine(ctx, eng, engOpts)
			res := engineResult{ran: true, metrics: run.metrics(eng.Name())}
			if run.err != nil {
				res.scanFailed = true
				results[i] = res
				return
			}
			// Keep everything except findings in files proven unchanged —
			// those are served from the cache — and findings in excluded
			// files. Clone so later in-place pipeline stages never touch
			// engine-owned state.
			fresh := make([]findings.UnifiedFinding, 0, len(run.results))
			for j := range run.results {
				file := run.results[j].Location.File
				if plans[i].unchanged[file] || (!isSyntheticPath(file) && exclude.Match(file)) {
					continue
				}
				fresh = append(fresh, run.results[j].Clone())
			}
			res.fresh = fresh
			results[i] = res
		}()
	}
	wg.Wait()

	var errs []error
	var engineMetrics []EngineMetrics
	for i := range results {
		if !results[i].ran {
			continue
		}
		engineMetrics = append(engineMetrics, results[i].metrics)
		if results[i].scanFailed {
			errs = append(errs, errors.New(results[i].metrics.Error))
		}
	}

	// Always surface per-engine errors to stderr so they aren't masked by a
	// ctx-cancel return.
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "WARNING: incremental engine error (partial results): %s\n", e)
	}

	if ctx.Err() != nil {
		if len(errs) > 0 {
			return nil, engineMetrics, fmt.Errorf("incremental scan aborted: %w (with %d engine error(s) above)", ctx.Err(), len(errs))
		}
		return nil, engineMetrics, fmt.Errorf("incremental scan aborted: %w", ctx.Err())
	}

	// Hash, on demand, the files engines reported on that nothing has hashed
	// yet, so their findings can be cached and a later edit noticed.
	{
		seen := map[string]bool{}
		var extra []string
		for i := range results {
			for j := range results[i].fresh {
				p := results[i].fresh[j].Location.File
				if _, hashed := lookupHash(p); hashed || seen[p] || oversizedSet[p] || isSyntheticPath(p) {
					continue
				}
				seen[p] = true
				extra = append(extra, p)
			}
		}
		hashExtra(extra)
	}

	// Merge results and update the cache. An engine whose scan failed keeps
	// its previous cache state and version, so it is retried next time; its
	// still-valid cached findings are served meanwhile.
	now := time.Now()
	var merged []findings.UnifiedFinding
	// dirty tracks whether this run changed anything worth persisting. A
	// warm run over an unchanged tree changes nothing, and rewriting a cache
	// with tens of thousands of entries was most of its cost.
	dirty := false
	for i, eng := range available {
		pl, res := plans[i], results[i]
		entries := sc.EngineFiles(eng.Name())

		unchanged := make([]string, 0, len(pl.unchanged))
		for p := range pl.unchanged {
			unchanged = append(unchanged, p)
		}
		sort.Strings(unchanged)
		for _, p := range unchanged {
			merged = append(merged, entries[p].Findings...)
		}
		merged = append(merged, res.fresh...)

		if res.scanFailed {
			continue
		}

		next := make(map[string]*cache.CacheEntry, len(pl.unchanged)+len(pl.tracked))
		for _, p := range unchanged {
			next[p] = entries[p]
		}
		// Changed files with a known hash get an entry even with zero
		// findings, so they are not perpetually re-scanned.
		for _, p := range pl.tracked {
			if h, ok := lookupHash(p); ok {
				next[p] = &cache.CacheEntry{ContentHash: h, ScannedAt: now}
			}
		}
		for p, ff := range groupFindingsByFile(res.fresh) {
			if oversizedSet[p] {
				continue // never cached: re-detected and re-scanned every run
			}
			h, _ := lookupHash(p) // "" marks an unhashable location
			next[p] = &cache.CacheEntry{ContentHash: h, Findings: ff, ScannedAt: now}
		}
		// In full mode `next` is the engine's complete state: entries for
		// deleted files drop out. In diff mode only the diff was examined, so
		// merge — unless the engine version changed, in which case the old
		// entries are stale and must not survive under the new version.
		if res.ran || !pl.valid || (fullMode && len(next) != len(entries)) {
			dirty = true
		}
		sc.PutEngineEntries(eng.Name(), next, fullMode || !pl.valid)
		sc.SetEngineVersion(eng.Name(), eng.Version())
	}

	if len(errs) > 0 && len(merged) == 0 {
		return nil, engineMetrics, fmt.Errorf("all engines failed during incremental scan: %v", errs)
	}

	// Save updated cache. In full mode the stats of this run's hashed files
	// replace the old set (deleted files drop out); a diff only hashed its
	// own files, so those are merged.
	if fullMode && len(fileStats) != len(sc.Files) {
		dirty = true
	}
	for p, st := range fileStats {
		if sc.Files[p] != st {
			dirty = true
			break
		}
	}
	// A failed engine has not seen this run's changes. Its own cache entries
	// already keep the files it reads marked as changed; the files outside
	// its extension table are only known to have changed through these
	// stats, so they keep their previous record (or none) and are offered
	// again next run.
	if len(errs) > 0 && fullMode {
		for p, st := range fileStats {
			prev, ok := sc.Files[p]
			switch {
			case !ok:
				delete(fileStats, p)
			case prev.Hash != st.Hash:
				fileStats[p] = prev
			}
		}
	}
	if fullMode || sc.Files == nil {
		sc.Files = fileStats
	} else {
		for p, st := range fileStats {
			sc.Files[p] = st
		}
	}
	sc.ScannerVersion = scannerVersion
	if dirty || !fileExists(cachePath) {
		if saveErr := sc.Save(cachePath); saveErr != nil {
			fmt.Fprintf(os.Stderr, "WARNING: failed to save incremental cache: %v\n", saveErr)
		}
	}

	return merged, engineMetrics, nil
}

// pkgScannerVersion is set by SetScannerVersion, used for incremental cache validation.
// Uses atomic.Value for goroutine-safe access.
var pkgScannerVersion atomic.Value

func init() { pkgScannerVersion.Store("unknown") }

// SetScannerVersion records the binary version for incremental cache validation.
// Call this once during startup from main.go.
func SetScannerVersion(v string) { pkgScannerVersion.Store(v) }

// scannerCacheKey is the scanner identity an incremental cache is bound to:
// the release version plus, when the binary carries VCS stamps, the commit
// it was built from. A "dev" or "unknown" version alone is shared by every
// local build, so a rebuilt scanner with changed rules or classification
// kept serving findings computed by the old code.
func scannerCacheKey() string {
	return pkgScannerVersion.Load().(string) + buildFingerprint()
}

var (
	buildFingerprintOnce sync.Once
	buildFingerprintVal  string
)

func buildFingerprint() string {
	buildFingerprintOnce.Do(func() {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			return
		}
		var exeStamp string
		if exe, err := os.Executable(); err == nil {
			if st, err := os.Stat(exe); err == nil {
				exeStamp = fmt.Sprintf("%d.%d", st.Size(), st.ModTime().UnixNano())
			}
		}
		buildFingerprintVal = fingerprintFromSettings(info.Settings, exeStamp)
	})
	return buildFingerprintVal
}

// fingerprintFromSettings derives the cache-key suffix from build settings.
// A clean build is identified by its revision. A build from a modified tree
// has no revision that describes it, so the binary's own size and mtime
// (exeStamp) stand in: every rebuild gets a new key.
func fingerprintFromSettings(settings []debug.BuildSetting, exeStamp string) string {
	var rev string
	var modified bool
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if rev == "" {
		return ""
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if modified {
		return "+" + rev + ".dirty." + exeStamp
	}
	return "+" + rev
}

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

	// -- Network engines (Tier5Network) run outside the file-based pipeline --
	// They do not participate in incremental caching or file-based filtering,
	// and they share nothing with the file engines, so they run alongside
	// them: a scan with TLS targets used to wait for every file engine before
	// the first probe was sent.
	netCtx, cancelNet := context.WithCancel(ctx)
	defer cancelNet()
	var netWG sync.WaitGroup
	var netFindings []findings.UnifiedFinding
	var netMetrics []EngineMetrics
	var networkErrs []error
	if len(networkEngines) > 0 {
		netWG.Add(1)
		go func() {
			defer netWG.Done()
			netFindings, netMetrics, networkErrs = runNetworkEnginesTwoPass(netCtx, networkEngines, opts, nil)
		}()
	}
	// abortNetwork stops the network pass when the file engines have already
	// failed the scan.
	abortNetwork := func() {
		cancelNet()
		netWG.Wait()
	}

	// -- File engines: incremental cache path or parallel full-scan path --
	if len(fileEngines) > 0 && opts.Incremental && !opts.NoCache && (opts.Mode == engines.ModeFull || opts.Mode == engines.ModeDiff) {
		ff, em, err := o.runIncrementalEngines(ctx, opts, fileEngines, scannerCacheKey())
		if err != nil {
			abortNetwork()
			metrics.Engines = em
			metrics.TotalDuration = time.Since(totalStart)
			return nil, nil, metrics, err
		}
		allFindings = ff
		metrics.Engines = append([]EngineMetrics{{Name: "incremental-cache", Duration: time.Since(totalStart), Findings: len(allFindings)}}, em...)
	} else if len(fileEngines) > 0 {
		ff, em, err := runFileEnginesParallel(ctx, fileEngines, opts)
		metrics.Engines = em
		if err != nil {
			abortNetwork()
			metrics.TotalDuration = time.Since(totalStart)
			return nil, nil, metrics, err
		}
		allFindings = ff
	}

	netWG.Wait()
	allFindings = append(allFindings, netFindings...)
	metrics.Engines = append(metrics.Engines, netMetrics...)

	// An engine that ran out of its own budget leaves the inventory
	// incomplete. Say so: the remaining findings are real, but "no findings
	// from engine X" must not be read as "engine X found nothing".
	for _, em := range metrics.Engines {
		if em.TimedOut {
			metrics.TimedOutEngines = append(metrics.TimedOutEngines, em.Name)
		}
	}
	if len(metrics.TimedOutEngines) > 0 {
		metrics.Partial = true
		fmt.Fprintf(os.Stderr, "WARNING: scan is partial: engine(s) timed out after %s: %s\n",
			opts.EngineTimeout, strings.Join(metrics.TimedOutEngines, ", "))
	}

	// A network pass cut short by the deadline or a cancel is an aborted
	// scan, not an empty inventory: engines that poll their context return
	// (nil, nil) and the result would read as "nothing vulnerable found".
	if len(networkEngines) > 0 && ctx.Err() != nil {
		metrics.TotalDuration = time.Since(totalStart)
		return nil, nil, metrics, fmt.Errorf("scan aborted: %w", ctx.Err())
	}
	// Likewise when the scan consisted only of network targets and every
	// engine that had work to do failed: nothing was inventoried, so exit 0
	// with a perfect readiness score would be a lie. With file engines in
	// play the scan still has a result and the failures stay warnings
	// (already printed by the network pass).
	if len(networkErrs) > 0 && len(fileEngines) == 0 && len(allFindings) == 0 {
		metrics.TotalDuration = time.Since(totalStart)
		return nil, nil, metrics, fmt.Errorf("all network targets unreachable: %w", errors.Join(networkErrs...))
	}

	// Filter out findings matching exclude patterns
	if len(opts.ExcludePatterns) > 0 {
		allFindings = filterByExcludePatterns(allFindings, opts.TargetPath, opts.ExcludePatterns)
	}

	// Never report on the scanner's own output (a report from an earlier run
	// left in the tree, or the file this run is about to write).
	allFindings = engines.FilterOwnReports(allFindings, opts.SkipFiles)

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
	//
	// Engines report in whatever order their worker threads finish, and
	// dedupe keeps the first of each group, so the input is put into a
	// canonical order first (engines keep their relative order: the first
	// engine to report a finding stays its source). The merged result is
	// then ordered by location, which every later stage preserves — the
	// final priority sort is stable — so two scans of the same tree produce
	// byte-identical reports.
	dedupeStart := time.Now()
	sortCanonical(allFindings, true)
	allFindings = dedupe(allFindings)
	sortCanonical(allFindings, false)
	metrics.DedupeDur = time.Since(dedupeStart)

	// Apply suppression filtering AFTER normalization and dedup so algorithm names
	// are canonical and oqs:ignore[AES] correctly matches "AES" (not raw engine names).
	if !opts.NoSuppress && opts.TargetPath != "" {
		suppressScanner, suppressErr := suppress.NewScannerWithOptions(opts.TargetPath, suppress.Options{
			SkipIgnoreFile: opts.IgnoreRepoSuppressions,
		})
		if suppressErr == nil {
			kept := allFindings[:0]
			for i := range allFindings {
				f := &allFindings[i]
				algoName := ""
				if f.Algorithm != nil {
					algoName = f.Algorithm.Name
				}
				var suppressed bool
				if f.Location.InnerPath != "" {
					// A member of an archive has no source line to carry an
					// inline directive, and the archive itself is not text.
					suppressed = suppressScanner.IsIgnoredPath(f.Location.File)
				} else {
					suppressed = suppressScanner.IsSuppressed(f.Location.File, f.Location.Line, algoName)
				}
				if !suppressed {
					kept = append(kept, *f)
				}
			}
			allFindings = kept
			st := suppressScanner.Stats()
			metrics.SuppressedByIgnoreFile = st.SuppressedByIgnore
			metrics.SuppressedInline = st.SuppressedByInline
			metrics.SuppressedCount = st.SuppressedByIgnore + st.SuppressedByInline
			// Suppression is never silent: a repository-supplied .oqs-ignore
			// can hide every finding, and the operator must be able to tell
			// "nothing found" from "everything suppressed".
			if metrics.SuppressedCount > 0 {
				fmt.Fprintf(os.Stderr, "%d findings suppressed (.oqs-ignore: %d, inline: %d)\n",
					metrics.SuppressedCount, st.SuppressedByIgnore, st.SuppressedByInline)
			}
		}
	}

	// Enrich findings with same-file constant resolution (fills missing KeySize).
	// Only the files that hold a finding still lacking a key size are parsed;
	// with none, the stage is skipped outright. (It used to walk and parse
	// the whole tree on every scan — most of the runtime on a large
	// repository, and all of it on an incremental run.)
	if opts.Mode != engines.ModeDiff && opts.Mode != engines.ModeQuick {
		enrichStart := time.Now()
		if files := filesNeedingKeySize(allFindings); len(files) > 0 {
			func() {
				defer func() {
					if r := recover(); r != nil {
						fmt.Fprintf(os.Stderr, "WARNING: constresolver panic (skipping enrichment): %v\n%s\n", r, debug.Stack())
					}
				}()
				fileConsts := constresolver.New().CollectFiles(ctx, files)
				constresolver.EnrichFindingsByFile(allFindings, fileConsts)
			}()
		}
		metrics.EnrichDur = time.Since(enrichStart)
	}

	// Classify quantum risk for each finding
	classifyStart := time.Now()
	classifyFindings(allFindings)
	capDependencyCapabilities(allFindings)
	attachMigrationSnippets(allFindings)
	// Crypto-agility annotations: library PQC readiness and where each
	// algorithm choice comes from (hardcoded / variable / config / ...).
	quantum.AnnotateAgility(allFindings)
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

	// Mark test and generated file findings, judged on the path inside the
	// scan root.
	findings.MarkTestAndGenerated(allFindings, opts.TargetPath)
	if opts.IncludeTests {
		for i := range allFindings {
			allFindings[i].CountNonProduction = true
		}
	}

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

	// Likewise fold a less specific algorithm name into a more specific
	// sibling at the same file+line ("RSA" into "RSA-2048", "AES" into
	// "AES-CBC") so the two views of one crypto use share a key. folded[i]
	// marks findings whose name was borrowed this way. See specificity.go.
	folded := foldLessSpecificNames(all)

	type entry struct {
		finding *findings.UnifiedFinding
		index   int
		// folded is true while every finding merged into this entry so far
		// had its name borrowed from a more specific sibling.
		folded bool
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

			// Pick the richer algorithm info. When the winner only borrowed
			// its name from a more specific sibling and this finding is that
			// sibling (or another natively specific one), the specific
			// finding's own primitive / key size / mode / curve take
			// precedence, so the result does not depend on arrival order.
			if existing.folded && !(folded != nil && folded[i]) &&
				winner.Algorithm != nil && f.Algorithm != nil {
				merged := *f.Algorithm
				mergeAlgorithmFields(&merged, winner.Algorithm)
				*winner.Algorithm = merged
				existing.folded = false
			} else {
				mergeAlgorithm(winner, f)
			}

			// Keep the most specific statement of where the algorithm comes
			// from (an engine that saw the literal beats a generic default).
			winner.AlgorithmSource = findings.MoreSpecificAlgSource(winner.AlgorithmSource, f.AlgorithmSource)

			// An engine that saw the call declare a non-security use
			// (usedforsecurity=False) knows more than one that only saw the
			// algorithm name on that line.
			winner.NonSecurityUse = winner.NonSecurityUse || f.NonSecurityUse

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

			// Keep the higher of the two confidences, then boost once per
			// distinct corroborating engine. A repeat from an engine already
			// counted (or from the winner's own engine) is not new evidence;
			// boosting on it made the result depend on the order duplicates
			// arrived in.
			if confidenceRank(f.Confidence) > confidenceRank(winner.Confidence) {
				winner.Confidence = f.Confidence
			}
			if newEngine {
				winner.Confidence = boostConfidence(winner.Confidence)
			}
		} else {
			seen[key] = &entry{finding: f, index: i, folded: folded != nil && folded[i]}
			order = append(order, key)
		}
	}

	result := make([]findings.UnifiedFinding, 0, len(order))
	for _, key := range order {
		result = append(result, *seen[key].finding)
	}
	return result
}

// sortCanonical puts findings into an order that depends only on their
// content: file, line, column, algorithm, engine, then the remaining
// identifying fields. With keepEngineOrder the findings of each engine stay
// together, in the order the engines first appear in ff, and only the order
// within an engine is canonicalized.
func sortCanonical(ff []findings.UnifiedFinding, keepEngineOrder bool) {
	var rank map[string]int
	if keepEngineOrder {
		rank = make(map[string]int)
		for i := range ff {
			if _, ok := rank[ff[i].SourceEngine]; !ok {
				rank[ff[i].SourceEngine] = len(rank)
			}
		}
	}
	algName := func(f *findings.UnifiedFinding) string {
		if f.Algorithm != nil {
			return f.Algorithm.Name
		}
		return ""
	}
	depName := func(f *findings.UnifiedFinding) string {
		if f.Dependency != nil {
			return f.Dependency.Library + "@" + f.Dependency.Version
		}
		return ""
	}
	sort.SliceStable(ff, func(i, j int) bool {
		a, b := &ff[i], &ff[j]
		if keepEngineOrder && rank[a.SourceEngine] != rank[b.SourceEngine] {
			return rank[a.SourceEngine] < rank[b.SourceEngine]
		}
		if a.Location.File != b.Location.File {
			return a.Location.File < b.Location.File
		}
		if a.Location.InnerPath != b.Location.InnerPath {
			return a.Location.InnerPath < b.Location.InnerPath
		}
		if a.Location.Line != b.Location.Line {
			return a.Location.Line < b.Location.Line
		}
		if a.Location.Column != b.Location.Column {
			return a.Location.Column < b.Location.Column
		}
		if x, y := algName(a), algName(b); x != y {
			return x < y
		}
		if a.SourceEngine != b.SourceEngine {
			return a.SourceEngine < b.SourceEngine
		}
		if a.RawIdentifier != b.RawIdentifier {
			return a.RawIdentifier < b.RawIdentifier
		}
		return depName(a) < depName(b)
	})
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
//     One exception for Primitive: the catch-all "asymmetric" tag yields to a
//     tag that says what the algorithm is used for (signature, pke,
//     key-agree, kem, ...), so a merged finding is not left with the vaguer
//     of two engine opinions just because that engine was seen first.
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
	mergeAlgorithmFields(winner.Algorithm, other.Algorithm)
}

// mergeAlgorithmFields is mergeAlgorithm on the Algorithm values themselves:
// a is the preferred side and is updated in place from b.
func mergeAlgorithmFields(a, b *findings.Algorithm) {
	if b.Primitive != "" && (a.Primitive == "" ||
		(strings.EqualFold(a.Primitive, "asymmetric") && !strings.EqualFold(b.Primitive, "asymmetric"))) {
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
		// A signature over a broken digest ("MD5-RSA", "md5WithRSAEncryption",
		// "ECDSA-SHA1", "RSA-SHA1") keeps its own name: the family prefix
		// would reduce it to the bare digest (a hash to swap for SHA-256) or
		// to the bare scheme (hiding that it is forgeable today).
		if result.MatchType != registry.MatchNone && quantum.BrokenSignatureDigest(f.Algorithm.Name) == "" {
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

// filesNeedingKeySize returns the distinct on-disk files that hold at least
// one algorithm finding without a key size — the only files constant
// resolution can contribute anything for.
func filesNeedingKeySize(ff []findings.UnifiedFinding) []string {
	seen := make(map[string]bool)
	var files []string
	for i := range ff {
		f := &ff[i]
		if f.Algorithm == nil || f.Algorithm.KeySize != 0 {
			continue
		}
		p := f.Location.File
		if p == "" || isSyntheticPath(p) || f.Location.InnerPath != "" || seen[p] {
			continue
		}
		seen[p] = true
		files = append(files, p)
	}
	sort.Strings(files)
	return files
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
			// A primitive tag that contradicts a single-purpose family
			// (ECDSA tagged "pke", ECDH tagged "signature") is engine noise.
			// Correct it on the finding so the reported primitive, the
			// migration effort and the classification below all agree.
			f.Algorithm.Primitive = quantum.EffectivePrimitive(f.Algorithm.Name, f.Algorithm.Primitive)
			c := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, keySize)
			if f.NonSecurityUse {
				c = quantum.ForNonSecurityUse(c, f.Algorithm.Name)
			}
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
			keepDetail := keepEngineDetail(f, c)
			f.QuantumRisk = findings.QuantumRisk(c.Risk)
			if !keepDetail {
				f.Severity = findings.Severity(c.Severity)
			}
			// A network engine's own note survives when the classifier has
			// nothing to say about the algorithm (tls-probe explains how a
			// quantum-safe ML-DSA finding was inferred and what it covers).
			if !keepDetail && (c.Recommendation != "" || !networkEngineNames[f.SourceEngine]) {
				f.Recommendation = c.Recommendation
			}
			f.HNDLRisk = c.HNDLRisk
			isConfig := f.SourceEngine == "config-scanner" || f.SourceEngine == "tls-probe"
			f.MigrationEffort = quantum.ClassifyEffort(c, f.Algorithm.Primitive, isConfig)
			if f.NonSecurityUse && c.Risk == quantum.RiskDeprecated {
				f.MigrationEffort = "" // nothing to migrate
			}
			f.TargetAlgorithm = c.TargetAlgorithm
			f.TargetStandard = c.TargetStandard
		} else if f.Dependency != nil {
			// Dependencies get unknown classification (need deeper analysis)
			f.QuantumRisk = findings.QRUnknown
			f.Severity = findings.SevInfo
		}
	}
}

// dependencyCapabilityEngine is the engine whose algorithm findings describe
// what a dependency can do (its capability list in a package database), not
// what the scanned project calls.
const dependencyCapabilityEngine = "cryptodeps"

// isDependencyCapability reports whether f is an algorithm finding taken
// from a dependency's capability list at its manifest line.
func isDependencyCapability(f *findings.UnifiedFinding) bool {
	return f.SourceEngine == dependencyCapabilityEngine && f.Algorithm != nil && f.Dependency != nil
}

// capDependencyCapabilities rates dependency-capability findings
// informational unless the scan has evidence the algorithm is used: the
// dependency scanner's call graph reached it (Reachable yes), or another
// engine found the same algorithm family in a file of the scanned tree.
//
// Without that evidence "pycryptodome can do DES" is a property of the
// library, not a finding about the project: it must not rate Critical, fail
// --fail-on, or lower the readiness score. Capped findings are marked
// CapabilityOnly (not scored, not evaluated for compliance) and keep their
// quantum risk, migration target and the library's PQC-readiness data.
//
// Must run after classifyFindings, where severity becomes final.
func capDependencyCapabilities(ff []findings.UnifiedFinding) {
	var used map[string]bool // algorithm families seen outside dependency manifests; built on first need
	for i := range ff {
		f := &ff[i]
		if !isDependencyCapability(f) || f.Reachable == findings.ReachableYes {
			continue
		}
		if used == nil {
			used = usedAlgorithmFamilies(ff)
		}
		if used[algorithmFamilyKey(f.Algorithm.Name)] {
			continue
		}
		f.CapabilityOnly = true
		f.Severity = findings.SevInfo
		f.HNDLRisk = ""
		f.MigrationEffort = ""
		note := f.Dependency.Library + " is able to perform " + f.Algorithm.Name +
			", but no use of it was found in the scanned code (dependency capability only; informational)."
		if f.Recommendation != "" {
			note += " If the project does use it: " + f.Recommendation
		}
		f.Recommendation = note
	}
}

// usedAlgorithmFamilies returns the algorithm families reported by anything
// other than a dependency manifest entry: source, configuration, binary and
// network findings. Findings that carry a Dependency (cryptodeps, SBOM
// engines) say what a package contains and corroborate nothing.
func usedAlgorithmFamilies(ff []findings.UnifiedFinding) map[string]bool {
	used := make(map[string]bool)
	for i := range ff {
		f := &ff[i]
		if f.Algorithm == nil || f.Dependency != nil || f.SourceEngine == dependencyCapabilityEngine {
			continue
		}
		used[algorithmFamilyKey(f.Algorithm.Name)] = true
	}
	return used
}

func algorithmFamilyKey(name string) string {
	return strings.ToUpper(quantum.AlgorithmFamily(name))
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

// keepEngineDetail reports whether a finding's engine-assigned severity and
// recommendation outrank the classifier's. tls-probe's TLS 1.2 fallback
// finding is the case: the classifier knows the finding only by name and
// rates it medium, while the engine saw the negotiated TLS 1.2 suite — a
// static-RSA suite (no forward secrecy) is high, and the recommendation
// names the suite. The engine's verdict is kept only when it agrees with the
// classifier on both the risk and the migration target.
func keepEngineDetail(f *findings.UnifiedFinding, c quantum.Classification) bool {
	return f.SourceEngine == "tls-probe" &&
		strings.EqualFold(f.Algorithm.Name, quantum.TLS12FallbackName) &&
		f.Severity != "" && f.Recommendation != "" &&
		f.QuantumRisk == findings.QuantumRisk(c.Risk) &&
		f.TargetAlgorithm == c.TargetAlgorithm
}

// attachMigrationSnippets generates language-specific PQC migration code for each finding.
func attachMigrationSnippets(ff []findings.UnifiedFinding) {
	for i := range ff {
		f := &ff[i]
		if f.Algorithm == nil || f.TargetAlgorithm == "" {
			continue
		}
		// A dependency-capability finding sits on a manifest line: there is
		// no call site or setting there to show a before/after for.
		if isDependencyCapability(f) {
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
// given glob patterns. Patterns are matched against the path relative to
// targetPath by the shared engines.ExcludeMatcher — the same matcher that
// keeps excluded trees out of the incremental walk — so "excluded" means one
// thing everywhere. See ExcludeMatcher for the pattern forms.
func filterByExcludePatterns(ff []findings.UnifiedFinding, targetPath string, patterns []string) []findings.UnifiedFinding {
	m := engines.NewExcludeMatcher(targetPath, patterns)
	var filtered []findings.UnifiedFinding
	for _, f := range ff {
		if !m.Match(f.Location.File) {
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
