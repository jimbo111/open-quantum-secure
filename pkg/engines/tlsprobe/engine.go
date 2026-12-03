// Package tlsprobe implements a Tier 5 (Network) engine that probes live TLS
// endpoints and detects quantum-vulnerable cryptography in their handshake
// parameters (cipher suites, certificate signing algorithms, key sizes).
// It is pure Go, always available, and requires no external binaries.
package tlsprobe

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	defaultTimeout = 10 * time.Second
	// defaultConcurrency caps the number of simultaneous TLS handshakes.
	// Empirical sslyze finding: >5 concurrent probes trigger server-side rate
	// limiting (connection resets, TCP RST floods) producing false negatives
	// where reachable servers appear unreachable. 5 is the safe upper bound.
	defaultConcurrency = 5
	maxTargets         = 100
	// defaultMaxProbes is the per-target connection cap when
	// ScanOptions.MaxProbesPerTarget is unset.
	defaultMaxProbes = 30
)

// probeFn is the underlying single-endpoint probe function. It is a
// package-level variable so tests can inject an instrumented stub without
// making real network connections (comparable to Sprint 0's nowFn hook).
var probeFn = probe

// Engine is the TLS probe engine. Pure Go, always available.
type Engine struct{}

// New returns a new TLS probe Engine.
func New() *Engine { return &Engine{} }

// Name returns the engine identifier.
func (e *Engine) Name() string { return "tls-probe" }

// Tier returns Tier5Network.
func (e *Engine) Tier() engines.Tier { return engines.Tier5Network }

// SupportedLanguages returns nil because TLS probing is not file-based.
func (e *Engine) SupportedLanguages() []string { return nil }

// Available always returns true because this engine is pure Go.
func (e *Engine) Available() bool { return true }

// Version returns "embedded" because this engine has no external binary.
func (e *Engine) Version() string { return "embedded" }

// Scan probes each target in opts.TLSTargets and returns findings for
// quantum-vulnerable cryptography observed in TLS handshakes.
// If TLSTargets is empty or opts.NoNetwork is true, returns nil immediately.
//
// Scan is a phase coordinator. The actual probing logic lives in phases.go:
//
//  1. runInitialProbes  — parallel TLS handshakes (Sprint 1 baseline)
//  2. runFollowUpPhases — per target, in parallel across targets:
//     the dual-certificate check (default-on for TLS 1.3 targets),
//     per-group ClientHello probing (--deep-probe / --enumerate-groups),
//     sig-alg enumeration, server-preference detection, and the TLS 1.2
//     fallback check (default-on for PQC targets)
//  3. collectFindings   — aggregation + stderr summary
//
// Every connection after the initial handshake is charged to a per-target
// budget (MaxProbesPerTarget, default 30). A default scan spends 1 initial +
// 1 dual-certificate screening hello (+4 when the server answers it) + 1
// tls12. The worst case with every flag set is 1 initial + 14 groups +
// 17 sigalgs + 1 control + 2 preference + 1 tls12 = 36, so the sig-alg pass
// is the one that gets truncated; the TLS 1.2 probe is reserved up front and
// always runs. A target that needed the raw-ClientHello
// fallback (fallback.go) has those connections (at most 10) charged as well.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if opts.NoNetwork {
		return nil, nil
	}
	if len(opts.TLSTargets) == 0 {
		return nil, nil
	}
	if len(opts.TLSTargets) > maxTargets {
		return nil, fmt.Errorf("tls-probe: too many targets (%d), maximum is %d", len(opts.TLSTargets), maxTargets)
	}

	timeout := defaultTimeout
	if opts.TLSTimeout > 0 {
		timeout = time.Duration(opts.TLSTimeout) * time.Second
	}

	probeOpts := ProbeOpts{
		Insecure:    opts.TLSInsecure,
		DenyPrivate: opts.TLSDenyPrivate,
		Timeout:     timeout,
		CACertPath:  opts.TLSCACert,
		DetectECH:   opts.TLSDetectECH,
	}

	sem := make(chan struct{}, defaultConcurrency)

	results := runInitialProbes(ctx, opts.TLSTargets, probeOpts, sem)

	maxProbes := opts.MaxProbesPerTarget
	if maxProbes <= 0 {
		maxProbes = defaultMaxProbes
	}

	// Always runs: the dual-certificate check is on by default for every
	// TLS 1.3 target.
	runFollowUpPhases(ctx, results, phaseConfig{
		opts:        opts,
		timeout:     timeout,
		maxProbes:   maxProbes,
		denyPrivate: probeOpts.DenyPrivate,
	}, sem)

	return collectFindings(results, opts, len(opts.TLSTargets))
}

// joinModes concatenates Sprint 8 enumeration mode names with "+".
// Example: joinModes([]string{"groups", "preference"}) → "groups+preference".
func joinModes(modes []string) string {
	return strings.Join(modes, "+")
}
