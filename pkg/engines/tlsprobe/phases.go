package tlsprobe

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe/rawhello"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// runInitialProbes performs the parallel TLS-handshake pass on every target.
// Concurrency is bounded by sem (capacity defaultConcurrency). The semaphore
// is acquired in the parent goroutine before launching the child — so a
// 100-target scan never bursts 100 goroutines (Sprint 2 M1).
//
// Results are returned in the same order as opts.TLSTargets. Per-target
// errors are stored in ProbeResult.Error rather than returned, so subsequent
// phases can run on reachable targets while skipping unreachable ones.
func runInitialProbes(ctx context.Context, targets []string, probeOpts ProbeOpts, sem chan struct{}) []ProbeResult {
	results := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			results[idx] = probeFn(ctx, t, probeOpts)
		}(i, target)
	}
	wg.Wait()
	return results
}

// deepProbeFn is the raw per-group prober. It is a package-level variable so
// tests can inject a stub (same pattern as probeFn / tls12probeFn).
var deepProbeFn = rawhello.DeepProbe

// phaseConfig carries the per-scan settings shared by the follow-up phases.
type phaseConfig struct {
	opts        engines.ScanOptions
	timeout     time.Duration
	maxProbes   int
	denyPrivate bool
}

// probeBudget tracks the TCP connections opened against one target. Every
// follow-up probe draws from it, so a target is never hit with more than
// maxProbes connections no matter which flags are combined.
type probeBudget struct {
	max      int
	used     int
	reserved int // held back for a later phase (the TLS 1.2 fallback)
}

// remaining returns how many probes may still be spent by the current phase.
func (b *probeBudget) remaining() int {
	if r := b.max - b.used - b.reserved; r > 0 {
		return r
	}
	return 0
}

// markBudgetExhausted records on r that the probe budget cut a phase short.
func markBudgetExhausted(r *ProbeResult) {
	r.EnumTruncated = true
	r.EnumTruncationReason = "PROBE_BUDGET_EXHAUSTED"
}

// runFollowUpPhases runs the optional per-target phases — deep probe
// (Sprint 7), enumeration (Sprint 8) and the TLS 1.2 fallback check
// (Sprint 9) — for every reachable target.
//
// Targets run in parallel, one goroutine each, bounded by sem (the same
// 5-slot semaphore as the initial handshakes). Within a target the phases and
// their probes stay strictly sequential: the rate-limit concern that
// motivated the cap is about connections per server, not about how many
// servers are probed at once. Scanning N targets therefore costs about
// N/5 times the per-target latency instead of N times.
//
// Mutates results[i] in place; each goroutine owns exactly one element.
func runFollowUpPhases(ctx context.Context, results []ProbeResult, cfg phaseConfig, sem chan struct{}) {
	var wg sync.WaitGroup
loop:
	for i := range results {
		r := &results[i]
		if r.Error != nil || r.ResolvedIP == "" {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			runTargetPhases(ctx, r, cfg)
		}()
	}
	wg.Wait()
}

// runTargetPhases runs the follow-up phases for one target, sequentially,
// against a single probe budget.
func runTargetPhases(ctx context.Context, r *ProbeResult, cfg phaseConfig) {
	if ctx.Err() != nil {
		return
	}
	host, port, err := parseHostPort(r.Target)
	if err != nil {
		return
	}
	addr := net.JoinHostPort(r.ResolvedIP, port)
	opts := cfg.opts

	// 1 = the initial handshake; ExtraProbes = raw-fallback connections.
	budget := &probeBudget{max: cfg.maxProbes, used: 1 + r.ExtraProbes}

	// The TLS 1.2 fallback check costs one connection and answers a question
	// the enumeration passes cannot ("do legacy clients still get classical
	// key exchange?"). Reserve its probe up front so that enabling every
	// enumeration flag cannot starve it.
	wantTLS12 := false
	if !opts.SkipTLS12Fallback {
		if gi, ok := quantum.ClassifyTLSGroup(r.NegotiatedGroupID); ok && gi.PQCPresent {
			wantTLS12 = true
			if budget.remaining() > 0 {
				budget.reserved = 1
			}
		}
	}

	// The group / sig-alg / preference passes share a 60-second wall-clock
	// allowance per target.
	tctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	var modes []string

	// Dual-certificate check (dualcert.go): does this TLS 1.3 server hold an
	// ML-DSA certificate next to the classical one it just presented? Runs
	// by default and first, so the enumeration flags cannot starve it: one
	// connection against a classical server, five against a dual-certificate
	// one. With --enumerate-sigalgs the per-scheme probes below already
	// cover the ML-DSA schemes and only the control probe is added there.
	// Targets reached through the raw fallback had their schemes identified
	// by it.
	checkAltSig := r.TLSVersion == tlsVersion13 && !r.RawFallback && !opts.SkipDualCertProbe
	if checkAltSig && !opts.EnumerateSigAlgs {
		if budget.remaining() == 0 {
			markBudgetExhausted(r)
		} else {
			as := altSigProbeFn(tctx, addr, fallbackSNI(host), cfg.timeout, r.NegotiatedGroupID, budget.remaining())
			budget.used += as.Probes
			applyAltSigResult(r, as, opts.Verbose)
		}
	}

	// Group probing. --enumerate-groups probes a superset of the --deep-probe
	// list, so when both are set one pass feeds both result sets instead of
	// probing the shared groups twice.
	if opts.DeepProbe || opts.EnumerateGroups {
		groups := rawhello.DefaultProbeGroups()
		if opts.EnumerateGroups {
			groups = fullEnumGroups
		}
		raw, truncated, gErr := probeGroupsBudgeted(tctx, addr, host, cfg.timeout, groups, budget)
		if truncated {
			markBudgetExhausted(r)
		}
		if opts.DeepProbe {
			applyDeepProbeResults(r, raw)
			if opts.Verbose {
				if gErr != nil && len(raw) == 0 {
					fmt.Fprintf(os.Stderr, "deep-probe: %s: %v\n", r.Target, gErr)
				} else {
					fmt.Fprintf(os.Stderr, "deep-probe: %s — %d accepted, %d HRR\n",
						r.Target, len(r.DeepProbeAcceptedGroups), len(r.DeepProbeHRRGroups))
				}
			}
		}
		if opts.EnumerateGroups {
			gr := classifyGroupResults(raw)
			hasGroups := len(gr.AcceptedGroups) > 0 || len(gr.HRRGroups) > 0
			if gErr != nil && !hasGroups {
				if opts.Verbose {
					fmt.Fprintf(os.Stderr, "enumerate-groups: %s: %v\n", r.Target, gErr)
				}
			} else if len(raw) > 0 {
				r.EnumAcceptedGroups = gr.AcceptedGroups
				r.EnumHRRGroups = gr.HRRGroups
				modes = append(modes, "groups")
				if gErr != nil {
					r.EnumTruncated = true
					r.EnumTruncationReason = "enumerate-groups: " + gErr.Error()
				}
			}
		}
	}

	if opts.EnumerateSigAlgs {
		// The signature_algorithms probe is a TLS 1.3 ClientHello; against a
		// TLS ≤ 1.2 server every scheme would look rejected.
		const tls13Version = 0x0304
		switch {
		case r.TLSVersion != 0 && r.TLSVersion < tls13Version:
			modes = append(modes, "sigalgs-skipped-tls12")
		case budget.remaining() == 0:
			markBudgetExhausted(r)
		default:
			sr, sent, sErr := enumerateSigAlgsLimit(tctx, addr, host, cfg.timeout, budget.remaining())
			budget.used += sent
			if sErr != nil && len(sr.AcceptedSigAlgs) == 0 {
				if opts.Verbose {
					fmt.Fprintf(os.Stderr, "enumerate-sigalgs: %s: %v\n", r.Target, sErr)
				}
			} else {
				r.EnumSupportedSigAlgs = sr.AcceptedSigAlgs
				modes = append(modes, "sigalgs")
				if sErr != nil {
					r.EnumTruncated = true
					r.EnumTruncationReason = "enumerate-sigalgs: " + sErr.Error()
				} else if sent < len(fullSigAlgList) {
					markBudgetExhausted(r)
				}
				if checkAltSig {
					as := confirmEnumeratedPQSig(tctx, addr, host, cfg.timeout, sr.AcceptedSigAlgs, budget.remaining())
					budget.used += as.Probes
					applyAltSigResult(r, as, opts.Verbose)
				}
			}
		}
	}

	if opts.DetectServerPreference {
		prefCandidates := r.EnumAcceptedGroups
		if len(prefCandidates) == 0 {
			prefCandidates = r.DeepProbeAcceptedGroups
		}
		if len(prefCandidates) >= 2 {
			// The preference probe costs 2 connections (forward + reverse order).
			if budget.remaining() < 2 {
				markBudgetExhausted(r)
			} else {
				prefResult, pErr := detectServerGroupPreference(tctx, addr, host, cfg.timeout, prefCandidates)
				budget.used += 2
				if pErr != nil {
					if opts.Verbose {
						fmt.Fprintf(os.Stderr, "detect-server-preference: %s: %v\n", r.Target, pErr)
					}
				} else {
					r.EnumServerPrefGroup = prefResult.PreferredGroup
					r.EnumServerPrefMode = prefResult.Mode
					modes = append(modes, "preference")
				}
			}
		}
	}

	if len(modes) > 0 {
		r.EnumerationMode = joinModes(modes)
	}

	if wantTLS12 {
		if budget.reserved == 0 {
			// maxProbes was already spent by the initial handshake alone.
			markBudgetExhausted(r)
			return
		}
		budget.reserved = 0
		budget.used++
		tls12Res, tls12Err := tls12probeFn(ctx, addr, host, cfg.timeout, cfg.denyPrivate)
		if tls12Err != nil {
			if opts.Verbose {
				fmt.Fprintf(os.Stderr, "tls12-fallback: %s: %v\n", r.Target, tls12Err)
			}
			return
		}
		r.AcceptedTLS12 = tls12Res.AcceptedTLS12
		r.TLS12CipherSuite = tls12Res.CipherSuiteID
		r.TLS12CipherSuiteName = tls12Res.CipherSuiteName
	}
}

// applyAltSigResult records the outcome of the dual-certificate check on r.
func applyAltSigResult(r *ProbeResult, as altSigResult, verbose bool) {
	r.AltPQSigSchemes = as.Schemes
	r.AltPQSigInconclusive = as.Inconclusive
	if as.Truncated {
		markBudgetExhausted(r)
	}
	if verbose {
		switch {
		case len(as.Schemes) > 0:
			fmt.Fprintf(os.Stderr, "dual-cert: %s — ML-DSA certificate available (%d probes)\n", r.Target, as.Probes)
		case as.Inconclusive:
			fmt.Fprintf(os.Stderr, "dual-cert: %s — inconclusive: server answers ML-DSA-only and control ClientHellos alike (%d probes)\n", r.Target, as.Probes)
		case as.Truncated:
			fmt.Fprintf(os.Stderr, "dual-cert: %s — server answers an ML-DSA-only ClientHello; probe budget too small to name the scheme\n", r.Target)
		default:
			fmt.Fprintf(os.Stderr, "dual-cert: %s — no ML-DSA certificate (%d probes)\n", r.Target, as.Probes)
		}
	}
}

// probeGroupsBudgeted probes as many of groups as the budget allows, in
// order, and charges one probe per connection attempted. truncated reports
// that the budget (not an error) stopped the pass early.
func probeGroupsBudgeted(ctx context.Context, addr, sni string, timeout time.Duration, groups []uint16, budget *probeBudget) (raw []rawhello.DeepProbeGroupResult, truncated bool, err error) {
	if n := budget.remaining(); n < len(groups) {
		groups = groups[:n]
		truncated = true
	}
	if len(groups) == 0 {
		return nil, truncated, nil
	}
	raw, err = deepProbeFn(ctx, addr, sni, timeout, groups)
	budget.used += len(raw)
	return raw, truncated, err
}

// applyDeepProbeResults fills the Sprint 7 deep-probe fields from raw group
// results, considering only the groups on the --deep-probe list.
func applyDeepProbeResults(r *ProbeResult, raw []rawhello.DeepProbeGroupResult) {
	deepSet := make(map[uint16]bool)
	for _, g := range rawhello.DefaultProbeGroups() {
		deepSet[g] = true
	}
	for _, gr := range raw {
		if !deepSet[gr.GroupID] {
			continue
		}
		switch gr.Outcome {
		case rawhello.OutcomeAccepted:
			r.DeepProbeAcceptedGroups = append(r.DeepProbeAcceptedGroups, gr.GroupID)
		case rawhello.OutcomeHRR:
			if gr.SelectedGroup != 0 {
				r.DeepProbeHRRGroups = appendUniqueGroup(r.DeepProbeHRRGroups, gr.SelectedGroup)
			}
		}
	}
}

func appendUniqueGroup(s []uint16, g uint16) []uint16 {
	for _, v := range s {
		if v == g {
			return s
		}
	}
	return append(s, g)
}

// collectFindings converts ProbeResults into UnifiedFindings and emits
// a stderr summary. Returns an error when ALL targets were unreachable
// (all-or-nothing — partial reachability returns nil).
func collectFindings(results []ProbeResult, opts engines.ScanOptions, totalTargets int) ([]findings.UnifiedFinding, error) {
	var allFindings []findings.UnifiedFinding
	var reachable, unreachable int

	for _, r := range results {
		if r.Error != nil {
			unreachable++
			fmt.Fprintf(os.Stderr, "WARNING: tls-probe: %s: %v\n", r.Target, r.Error)
			continue
		}
		reachable++

		if r.RawFallback {
			fmt.Fprintf(os.Stderr, "NOTE: tls-probe: %s: standard handshake failed (%s); %s\n",
				r.Target, r.RawFallbackCause, describeFallback(r))
		} else if !opts.TLSInsecure && r.VerifyError != "" {
			fmt.Fprintf(os.Stderr, "WARNING: tls-probe: %s: certificate verification failed: %s\n", r.Target, r.VerifyError)
		}
		if len(r.AltPQSigSchemes) > 0 {
			fmt.Fprintf(os.Stderr, "NOTE: tls-probe: %s: %s\n", r.Target, describeAltSig(r))
		}

		allFindings = append(allFindings, observationToFindings(r)...)
	}

	fmt.Fprintf(os.Stderr, "TLS Probe: probed %d target(s) — %d reachable, %d unreachable\n",
		totalTargets, reachable, unreachable)

	if reachable == 0 && unreachable > 0 {
		return allFindings, fmt.Errorf("tls-probe: all %d target(s) unreachable", unreachable)
	}
	return allFindings, nil
}

// describeFallback summarises for stderr what the raw-ClientHello fallback
// established about a target.
func describeFallback(r ProbeResult) string {
	msg := "read cipher suite and key-exchange group from a raw TLS 1.3 ClientHello"
	switch {
	case len(r.FallbackSigSchemes) > 0:
		names := make([]string, len(r.FallbackSigSchemes))
		for i, s := range r.FallbackSigSchemes {
			names[i] = TLSSignatureSchemeName(s)
		}
		msg += "; server authenticates with " + strings.Join(names, ", ")
	case r.FallbackSigInconclusive:
		msg += "; signature scheme inconclusive (server ignores signature_algorithms)"
	default:
		msg += "; signature scheme not identified"
	}
	return msg + ". Certificate not observed (encrypted) and not verified."
}
