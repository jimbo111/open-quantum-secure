package ctlookup

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const (
	// maxConcurrency caps simultaneous crt.sh requests. crt.sh is soft-rate-limited
	// to ~1 req/sec; 3 concurrent callers share the token-bucket rate limiter to
	// stay within budget without starving each other.
	maxConcurrency = 3

	engineName = "ct-lookup"

	defaultRate  = 1.0
	defaultBurst = 3.0
)

// Engine queries Certificate Transparency logs (crt.sh) to recover certificate
// signing algorithms on TLS 1.3 hosts where ECH hides the Certificate message.
// It is pure Go with no external binary dependency.
type Engine struct {
	cache  *ctCache
	rl     *rateLimiter
	client *crtShClient
}

// New returns a new CT lookup Engine with default settings.
func New() *Engine {
	return NewWithBaseURL(defaultBaseURL)
}

// NewWithBaseURL returns a CT lookup Engine that targets baseURL instead of the
// production crt.sh endpoint. Intended for integration tests using httptest.Server.
func NewWithBaseURL(baseURL string) *Engine {
	e := &Engine{
		cache:  newCTCache(defaultCacheSize, defaultCacheTTL),
		rl:     newRateLimiter(defaultRate, defaultBurst),
		client: newCrtShClient(defaultHTTPTimeout, baseURL),
	}
	// A 429 for one request means crt.sh is throttling this client as a
	// whole: pause the shared limiter so the other workers back off too.
	e.client.onThrottle = func(d time.Duration) { e.rl.Pause(d) }
	return e
}

func (e *Engine) Name() string                 { return engineName }
func (e *Engine) Tier() engines.Tier           { return engines.Tier5Network }
func (e *Engine) SupportedLanguages() []string { return nil }
func (e *Engine) Available() bool              { return true }
func (e *Engine) Version() string              { return "embedded" }

// Scan queries crt.sh for each hostname in opts.CTLookupTargets and returns,
// for each certificate inspected, one finding for its signature algorithm and
// one for its subject public key.
//
// Self-gating rules:
//   - Returns nil, nil immediately when opts.NoNetwork is true.
//   - Returns nil, nil when CTLookupTargets is empty (after deduplication).
//
// The orchestrator pre-populates CTLookupTargets from ECH findings (via
// ExtractECHHostnames) when CTLookupFromECH is true, so this engine does not
// need to inspect PriorFindings directly.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if opts.NoNetwork {
		return nil, nil
	}

	targets := deduplicateHostnames(opts.CTLookupTargets)
	if len(targets) == 0 {
		return nil, nil
	}

	// Filter invalid hostnames with a warning; valid ones proceed.
	valid := targets[:0]
	for _, h := range targets {
		if err := validateHostname(h); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: ct-lookup: skipping invalid hostname %q: %v\n", h, err)
			continue
		}
		valid = append(valid, h)
	}
	targets = valid
	if len(targets) == 0 {
		return nil, nil
	}

	type hostResult struct {
		hostname string
		records  []certRecord
		err      error
	}

	results := make([]hostResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrency)

	for i, hostname := range targets {
		// Serve from cache without consuming a semaphore slot or rate-limit token.
		if recs, ok := e.cache.get(hostname); ok {
			results[i] = hostResult{hostname: hostname, records: recs}
			continue
		}
		if ctx.Err() != nil {
			break
		}
		// Acquire semaphore in parent goroutine — prevents bursting beyond cap even
		// momentarily (mirrors the tls-probe M1 pattern from Sprint 2).
		// Cancel-aware: if ctx is done while waiting for a slot, abort early.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, host string) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}
			if err := e.rl.Wait(ctx); err != nil {
				results[idx] = hostResult{hostname: host, err: err}
				return
			}
			recs, complete, err := e.queryHost(ctx, host)
			if err != nil {
				results[idx] = hostResult{hostname: host, err: err}
				return
			}
			switch {
			case !complete:
				// Cut short by rate limiting or cancellation: report what
				// was found, but do not let a later scan reuse it as the
				// host's full inventory.
			case len(recs) == 0:
				e.cache.putShort(host, recs)
			default:
				e.cache.put(host, recs)
			}
			results[idx] = hostResult{hostname: host, records: recs}
		}(i, hostname)
	}
	wg.Wait()

	var allFindings []findings.UnifiedFinding
	var errCount, completed int
	for _, r := range results {
		if r.err != nil {
			errCount++
			fmt.Fprintf(os.Stderr, "WARNING: ct-lookup: %s: %v\n", r.hostname, r.err)
			continue
		}
		completed++
		for _, rec := range r.records {
			allFindings = append(allFindings, certRecordToFindings(r.hostname, rec)...)
		}
	}
	fmt.Fprintf(os.Stderr, "CT Lookup: queried %d hostname(s) — %d error(s)\n",
		completed, errCount)

	return allFindings, nil
}

// queryHost fetches CT entries for one hostname and returns cert records enriched
// with algorithm metadata from the DER-encoded certificate when available.
// complete is false when rate limiting or cancellation stopped the DER
// fetches early, so the records are not the host's full selection.
func (e *Engine) queryHost(ctx context.Context, hostname string) (records []certRecord, complete bool, err error) {
	entries, err := e.client.queryHostname(ctx, hostname)
	if err != nil {
		return nil, false, err
	}
	if len(entries) == 0 {
		return nil, true, nil
	}

	// Fetch only the newest certificates, spread across issuers, to bound
	// the DER fetches, each of which consumes a rate-limit token.
	entries = selectEntries(entries, maxCertsToFetch)

	for _, entry := range entries {
		if ctx.Err() != nil {
			return records, false, nil
		}
		// Rate-limit every DER fetch (separate from the outer host-level token).
		if err := e.rl.Wait(ctx); err != nil {
			return records, false, nil
		}
		der, fetchErr := e.client.fetchCertDER(ctx, entry.ID)
		if errors.Is(fetchErr, errRateLimited) {
			// Every further fetch would fail the same way.
			fmt.Fprintf(os.Stderr, "WARNING: ct-lookup: %s: %v\n", hostname, fetchErr)
			return records, false, nil
		}
		if fetchErr != nil {
			fmt.Fprintf(os.Stderr, "WARNING: ct-lookup: DER fetch id=%d: %v\n", entry.ID, fetchErr)
			continue
		}
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			fmt.Fprintf(os.Stderr, "WARNING: ct-lookup: DER parse id=%d: %v\n", entry.ID, parseErr)
			continue
		}
		rec := x509ToRecord(cert)
		rec.CertID = entry.ID
		records = append(records, rec)
	}
	return records, true, nil
}

// certRecordToFindings converts a certRecord into findings: one for the
// signature on the certificate and one for the subject public key in it.
//
// The two are different assets with different owners and migration paths: the
// signature algorithm is the issuing CA's choice, the key is the certificate
// holder's. Reporting them as one finding (the old behaviour) attached the
// subject key's size and curve to the issuer's algorithm, so an ECDSA P-256
// leaf signed by an RSA CA was reported as "RSA, 256 bits".
//
// Confidence is Medium because CT logs provide indirect evidence (a cert was
// issued) rather than the live handshake observation that tls-probe provides.
func certRecordToFindings(hostname string, rec certRecord) []findings.UnifiedFinding {
	// Serial prefix (8 hex chars) distinguishes multiple certs for the same host.
	serial := rec.Serial
	if len(serial) > 8 {
		serial = serial[:8]
	}

	build := func(kind, algoName, primitive string, keySize int, curve string) findings.UnifiedFinding {
		c := quantum.ClassifyAlgorithm(algoName, primitive, keySize)
		risk, sev := findings.QuantumRisk(c.Risk), findings.Severity(c.Severity)
		if isDottedOID(algoName) {
			// An OID nothing in the registry recognises: say so instead of
			// letting a classifier fallback guess at vulnerable or safe.
			risk, sev = findings.QRUnknown, findings.SevInfo
		}
		return findings.UnifiedFinding{
			Location: findings.Location{
				File:         fmt.Sprintf("(ct-lookup)/%s#%s:%s", hostname, kind, serial),
				Line:         0,
				ArtifactType: "ct-log",
			},
			Algorithm: &findings.Algorithm{
				Name:      algoName,
				Primitive: primitive,
				KeySize:   keySize,
				Curve:     curve,
			},
			Confidence:    findings.ConfidenceMedium,
			SourceEngine:  engineName,
			Reachable:     findings.ReachableYes,
			RawIdentifier: fmt.Sprintf("ct-%s:%s|%s|%s", kind, hostname, algoName, rec.Serial),
			QuantumRisk:   risk,
			Severity:      sev,
			// CT lookup resolves what ECH hid — this finding is complete inventory.
			PartialInventory: false,
		}
	}

	var out []findings.UnifiedFinding
	if named(rec.SigAlgorithm) {
		out = append(out, build("cert-sig", rec.SigAlgorithm, "signature", 0, ""))
	}
	if named(rec.PubKeyAlgorithm) {
		out = append(out, build("cert", rec.PubKeyAlgorithm,
			pubKeyPrimitive(rec.PubKeyAlgorithm), rec.PubKeySize, rec.PubKeyCurve))
	}
	return out
}

// named reports whether an algorithm name carries information. "0" is what
// x509.UnknownSignatureAlgorithm stringifies to and "unknown" is the
// pubKeyDetails placeholder; neither may reach a finding.
func named(algo string) bool {
	return algo != "" && algo != "0" && algo != "unknown"
}

// pubKeyPrimitive returns the primitive of a certificate subject key.
func pubKeyPrimitive(algo string) string {
	switch {
	case strings.HasPrefix(algo, "ML-KEM"):
		return "kem"
	case algo == "X25519" || algo == "X448":
		return "key-exchange"
	default:
		return "signature"
	}
}
