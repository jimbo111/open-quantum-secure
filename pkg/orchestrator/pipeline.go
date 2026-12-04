package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// errEngineTimeout marks an engine that used up its own time budget
// (ScanOptions.EngineTimeout) while the scan as a whole was still running.
var errEngineTimeout = errors.New("engine exceeded its time budget")

// engineRun is the outcome of one engine execution.
type engineRun struct {
	results  []findings.UnifiedFinding
	err      error // nil on success; already carries the engine name
	timedOut bool  // the engine's own budget expired (not the scan's)
	duration time.Duration
}

// metrics converts the run into its EngineMetrics record.
func (r engineRun) metrics(name string) EngineMetrics {
	em := EngineMetrics{Name: name, Duration: r.duration, Findings: len(r.results), TimedOut: r.timedOut}
	if r.err != nil {
		em.Error = r.err.Error()
	}
	return em
}

// runEngine executes one engine with the two protections every engine gets:
//
//   - A panic inside the engine (hostile TLS peer, malformed log line, a bug)
//     becomes an error instead of crashing the scanner.
//   - When opts.EngineTimeout is set, the engine runs under its own deadline
//     derived from ctx. One slow engine then costs only its own results: the
//     others keep theirs and the scan is reported as partial. Without it the
//     only deadline is the scan-wide one, and hitting that discards
//     everything.
func runEngine(ctx context.Context, eng engines.Engine, opts engines.ScanOptions) (run engineRun) {
	start := time.Now()
	engCtx := ctx
	if opts.EngineTimeout > 0 {
		var cancel context.CancelFunc
		engCtx, cancel = context.WithTimeout(ctx, opts.EngineTimeout)
		defer cancel()
	}
	defer func() {
		if r := recover(); r != nil {
			run = engineRun{err: fmt.Errorf("%s: panic: %v\n%s", eng.Name(), r, debug.Stack())}
		}
		run.duration = time.Since(start)
	}()

	res, err := eng.Scan(engCtx, opts)
	run.results = res
	// The engine's budget ran out while the scan itself is still alive. An
	// engine may swallow the cancellation and return whatever it had, so the
	// verdict comes from the context, not from err.
	if opts.EngineTimeout > 0 && ctx.Err() == nil && errors.Is(engCtx.Err(), context.DeadlineExceeded) {
		run.timedOut = true
		run.err = fmt.Errorf("%s: %w (%s)", eng.Name(), errEngineTimeout, opts.EngineTimeout)
		return run
	}
	if err != nil {
		run.err = fmt.Errorf("%s: %w", eng.Name(), err)
	}
	return run
}

// runScopedEngine is runEngine for a file engine. It adds the default
// exclusions the engine is subject to (dependency and build-output
// directories; see engines.WithDefaultExcludes) to its options, and drops
// any finding the engine still returned from those places — not every
// engine applies exclude patterns itself.
func runScopedEngine(ctx context.Context, eng engines.Engine, opts engines.ScanOptions) engineRun {
	engOpts := engines.WithDefaultExcludes(eng, opts)
	run := runEngine(ctx, eng, engOpts)
	if len(engOpts.ExcludePatterns) == len(opts.ExcludePatterns) || len(run.results) == 0 {
		return run
	}
	defaults := engines.NewExcludeMatcher(opts.TargetPath, engOpts.ExcludePatterns[len(opts.ExcludePatterns):])
	kept := run.results[:0:0]
	for i := range run.results {
		file := run.results[i].Location.File
		if isSyntheticPath(file) || !defaults.Match(file) {
			kept = append(kept, run.results[i])
		}
	}
	run.results = kept
	return run
}

// optInEngines are engines that run only when named with --engine (or in
// the config file's engine list), never as part of the default set.
//
// semgrep: its embedded rule pack is eight plain pattern rules (none uses
// taint mode, so it produces no data-flow paths), each of which duplicates
// an ast-grep rule. On every corpus measured it contributed no finding
// ast-grep did not already report, while costing about two seconds of
// start-up per scan and competing with ast-grep for CPU on large trees.
var optInEngines = map[string]bool{"semgrep": true}

// defaultEngineSet returns the engines a scan uses: those named in
// opts.EngineNames, or every available engine except the opt-in ones.
func defaultEngineSet(available []engines.Engine, opts engines.ScanOptions) []engines.Engine {
	if len(opts.EngineNames) > 0 {
		return filterEngines(available, opts.EngineNames)
	}
	out := make([]engines.Engine, 0, len(available))
	for _, e := range available {
		if !optInEngines[e.Name()] {
			out = append(out, e)
		}
	}
	return out
}

// scanNetworkEngineWithRecover runs a Tier-5 network engine, converting a
// panic into a returned error (with nil results) instead of crashing the
// scanner.
func scanNetworkEngineWithRecover(ctx context.Context, eng engines.Engine, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	run := runEngine(ctx, eng, opts)
	return run.results, run.err
}

// runFileEnginesParallel runs every file-based engine in its own goroutine
// and merges results in deterministic engine order. Returns the merged
// findings, per-engine metrics, and a non-nil error only when ALL engines
// failed (partial failures emit warnings to stderr but do not abort).
//
// Findings are Cloned before being merged so subsequent in-place pipeline
// stages (normalize, classify, snippet attach) never mutate engine-owned
// state — concurrent Scan calls on the same Orchestrator would otherwise
// race on Algorithm.Name and other shared pointers.
//
// Context cancellation (timeout / explicit cancel) is reported as an
// "aborted" error rather than the misleading "all engines failed". An engine
// that only exhausted its own budget (EngineMetrics.TimedOut) is an ordinary
// per-engine failure.
func runFileEnginesParallel(ctx context.Context, fileEngines []engines.Engine, opts engines.ScanOptions) ([]findings.UnifiedFinding, []EngineMetrics, error) {
	runs := make([]engineRun, len(fileEngines))

	var wg sync.WaitGroup
	for i, eng := range fileEngines {
		i, eng := i, eng
		wg.Add(1)
		go func() {
			defer wg.Done()
			runs[i] = runScopedEngine(ctx, eng, opts)
		}()
	}
	wg.Wait()

	engineMetrics := make([]EngineMetrics, len(fileEngines))
	var errs []error
	for i, eng := range fileEngines {
		engineMetrics[i] = runs[i].metrics(eng.Name())
		if runs[i].err != nil {
			errs = append(errs, runs[i].err)
		}
	}

	if ctx.Err() != nil {
		return nil, engineMetrics, fmt.Errorf("scan aborted: %w", ctx.Err())
	}

	var allFindings []findings.UnifiedFinding
	for _, r := range runs {
		for i := range r.results {
			allFindings = append(allFindings, r.results[i].Clone())
		}
	}

	if len(errs) == len(fileEngines) {
		return nil, engineMetrics, fmt.Errorf("all engines failed: %v", errs)
	}
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "WARNING: engine error (partial results): %s\n", e)
	}
	return allFindings, engineMetrics, nil
}

// runNetworkEnginesTwoPass runs the Tier-5 network engines.
//
// Pass 1 runs the engines concurrently: they talk to different endpoints or
// read different log files and share nothing, so probing a slow TLS target
// no longer holds up the SSH probe or the Zeek log parse. Their findings are
// appended in engine order, so the result does not depend on which finished
// first.
//
// ct-lookup normally runs in pass 1 too. Only when opts.CTLookupFromECH is
// set does it wait for a second pass: ECH-enabled findings from pass 1
// (typically tls-probe) are mined for hostnames and appended to a copy of
// opts.CTLookupTargets. This is what lets the user say "scan tls-probe; for
// any ECH-protected target, also resolve the cert chain via CT logs"
// without naming hosts twice.
//
// Returns allFindings with the network findings appended, per-engine
// metrics (pass-1 engines in engine order, then ct-lookup), and a slice of
// non-fatal errors. Errors are logged to stderr inside the function as
// well; callers use the error slice for the "nothing was inventoried" check.
func runNetworkEnginesTwoPass(ctx context.Context, networkEngines []engines.Engine, opts engines.ScanOptions, allFindings []findings.UnifiedFinding) ([]findings.UnifiedFinding, []EngineMetrics, []error) {
	var engineMetrics []EngineMetrics
	var networkErrs []error

	collect := func(eng engines.Engine, run engineRun) {
		if run.err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: %s\n", run.err)
			networkErrs = append(networkErrs, run.err)
		}
		engineMetrics = append(engineMetrics, run.metrics(eng.Name()))
		for i := range run.results {
			allFindings = append(allFindings, run.results[i].Clone())
		}
	}
	isDeferred := func(eng engines.Engine) bool {
		return opts.CTLookupFromECH && eng.Name() == "ct-lookup"
	}

	// Pass 1: everything that does not depend on another engine's output.
	runs := make([]engineRun, len(networkEngines))
	started := make([]bool, len(networkEngines))
	var wg sync.WaitGroup
	for i, eng := range networkEngines {
		if isDeferred(eng) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		i, eng := i, eng
		started[i] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			runs[i] = runEngine(ctx, eng, opts)
		}()
	}
	wg.Wait()
	// ct-lookup's metrics come after the other engines', as they always have.
	for _, wantCT := range []bool{false, true} {
		for i, eng := range networkEngines {
			if started[i] && (eng.Name() == "ct-lookup") == wantCT {
				collect(eng, runs[i])
			}
		}
	}

	if !opts.CTLookupFromECH {
		return allFindings, engineMetrics, networkErrs
	}

	// Enrich ct-lookup targets with ECH-enabled hostnames from pass 1.
	ctlookupOpts := opts
	echHosts := echHostnamesFromFindings(allFindings)
	// Copy to avoid mutating caller's backing array via append.
	ctlookupOpts.CTLookupTargets = append([]string(nil), opts.CTLookupTargets...)
	seen := make(map[string]bool, len(ctlookupOpts.CTLookupTargets))
	for _, h := range ctlookupOpts.CTLookupTargets {
		seen[h] = true
	}
	for _, h := range echHosts {
		if !seen[h] {
			ctlookupOpts.CTLookupTargets = append(ctlookupOpts.CTLookupTargets, h)
			seen[h] = true
		}
	}

	// Pass 2: ct-lookup with ECH-enriched targets.
	for _, eng := range networkEngines {
		if !isDeferred(eng) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		collect(eng, runEngine(ctx, eng, ctlookupOpts))
	}

	return allFindings, engineMetrics, networkErrs
}

// selectFileAndNetworkEngines applies the engine-name filter, mode-based
// tier filter (diff/quick → Tier 1 only), scan-type gating, and the
// Tier-5 force-include rule (hasNetworkTargets). It then splits the result
// into file engines and network engines.
//
// Returns an error when neither slice has any engines — the caller should
// abort rather than running an empty pipeline.
func (o *Orchestrator) selectFileAndNetworkEngines(opts engines.ScanOptions) (fileEngines []engines.Engine, networkEngines []engines.Engine, err error) {
	available := defaultEngineSet(o.AvailableEngines(), opts)

	if opts.Mode == engines.ModeDiff || opts.Mode == engines.ModeQuick {
		available = filterByTier(available, engines.Tier1Pattern)
	} else {
		available = applyScanTypeFilter(available, opts.ScanType)
	}

	if hasNetworkTargets(opts) {
		available = appendNetworkEnginesIfAbsent(available, o.AvailableEngines())
	}

	for _, e := range available {
		if e.Tier() == engines.Tier5Network {
			networkEngines = append(networkEngines, e)
		} else {
			fileEngines = append(fileEngines, e)
		}
	}

	if len(fileEngines) == 0 && len(networkEngines) == 0 {
		return nil, nil, fmt.Errorf("no engines available")
	}
	return fileEngines, networkEngines, nil
}
