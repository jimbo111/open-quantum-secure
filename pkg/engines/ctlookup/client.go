package ctlookup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	defaultBaseURL     = "https://crt.sh"
	// maxBodyBytes caps the JSON list response; maxDERBytes caps DER certificate
	// responses. The list is decoded as a stream, so the cap only bounds how
	// much is read from a hostile or runaway server: popular domains
	// legitimately return tens of megabytes, which the previous 4 MiB cap cut
	// mid-array and turned into a parse error with no findings.
	maxBodyBytes = 256 << 20 // 256 MiB for JSON list
	maxDERBytes  = 1 << 20   // 1 MiB for DER cert
	// maxListEntries bounds the decoded entry slice independently of the byte cap.
	maxListEntries = 500000
	// maxRetryWait is the longest Retry-After the client will sleep through.
	// A longer value means crt.sh has rate-limited this client for the
	// foreseeable future; waiting would stall the whole scan, so fail fast.
	maxRetryWait = 60 * time.Second
	// maxCertsToFetch limits per-hostname DER fetches. Most hostnames have O(10)
	// active certs; fetching more than this provides diminishing value relative to
	// the additional HTTP round-trips against the shared rate limiter budget.
	maxCertsToFetch = 5
)

// crtShClient handles HTTP communication with the crt.sh CT log search API.
// It is not safe to modify baseURL or httpClient after Scan() has been called.
type crtShClient struct {
	httpClient *http.Client
	baseURL    string

	// onThrottle, when set, is called with the server-requested wait each
	// time crt.sh answers 429, so the engine can pause its shared rate limiter.
	onThrottle func(time.Duration)

	mu           sync.Mutex
	blockedUntil time.Time // set when a Retry-After beyond maxRetryWait was seen
}

// errRateLimited is returned when crt.sh asks the client to stay away for
// longer than maxRetryWait.
var errRateLimited = errors.New("crt.sh rate-limited")

func newCrtShClient(timeout time.Duration, baseURL string) *crtShClient {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	parsed, _ := url.Parse(baseURL)
	baseHost := ""
	if parsed != nil {
		baseHost = parsed.Host
	}
	return &crtShClient{
		httpClient: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("ctlookup: too many redirects")
				}
				// Only follow same-host redirects (prevents SSRF via open redirects).
				if req.URL.Host != baseHost {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		baseURL: baseURL,
	}
}

// queryHostname fetches the JSON entry list for hostname from crt.sh.
// Parameters: exclude=expired to omit stale certs; deduplicate=Y to collapse
// certs with the same serial across logs.
func (c *crtShClient) queryHostname(ctx context.Context, hostname string) ([]crtShEntry, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, fmt.Errorf("ctlookup: parse base URL: %w", err)
	}
	q := url.Values{}
	q.Set("q", hostname)
	q.Set("output", "json")
	q.Set("exclude", "expired")
	q.Set("deduplicate", "Y")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("ctlookup: build request: %w", err)
	}
	req.Header.Set("User-Agent", "oqs-scanner/ct-lookup")
	req.Header.Set("Accept", "application/json")

	resp, err := c.doWithRetry(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("ctlookup: crt.sh query for host %q: %w", hostname, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) //nolint:errcheck
		return nil, fmt.Errorf("ctlookup: crt.sh returned HTTP %d for %s", resp.StatusCode, hostname)
	}

	entries, truncated, err := decodeCrtShJSON(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	if truncated {
		fmt.Fprintf(os.Stderr,
			"WARNING: ct-lookup: crt.sh response for %s was incomplete; using the %d entries received\n",
			hostname, len(entries))
	}
	if len(entries) > maxListEntries {
		entries = entries[:maxListEntries]
	}
	return entries, nil
}

// fetchCertDER downloads the DER-encoded certificate for the given crt.sh cert ID.
// The DER is returned as-is for parsing by crypto/x509.
func (c *crtShClient) fetchCertDER(ctx context.Context, certID int64) ([]byte, error) {
	u := fmt.Sprintf("%s/?d=%d", c.baseURL, certID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("ctlookup: build DER request: %w", err)
	}
	req.Header.Set("User-Agent", "oqs-scanner/ct-lookup")

	resp, err := c.doWithRetry(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("ctlookup: fetch DER id=%d: %w", certID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) //nolint:errcheck
		return nil, fmt.Errorf("ctlookup: cert DER fetch returned HTTP %d for id=%d", resp.StatusCode, certID)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDERBytes))
	if err != nil {
		return nil, fmt.Errorf("ctlookup: read DER id=%d: %w", certID, err)
	}
	return data, nil
}

// doWithRetry executes req and retries once on 429 or 5xx. The Retry-After
// header is respected (fallback 2s) up to maxRetryWait; a longer value fails
// immediately with errRateLimited, and so does every later request until that
// time has passed. Both attempts are bounded by ctx.
func (c *crtShClient) doWithRetry(ctx context.Context, req *http.Request) (*http.Response, error) {
	if until := c.blocked(); !until.IsZero() {
		return nil, fmt.Errorf("%w (retry after %s)", errRateLimited, until.UTC().Format(time.RFC3339))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
		return resp, nil
	}

	wait := retryAfterDuration(resp)
	throttled := resp.StatusCode == http.StatusTooManyRequests
	status := resp.StatusCode
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) //nolint:errcheck
	resp.Body.Close()

	if wait > maxRetryWait {
		c.mu.Lock()
		if until := time.Now().Add(wait); until.After(c.blockedUntil) {
			c.blockedUntil = until
		}
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: HTTP %d with Retry-After %s exceeds the %s limit",
			errRateLimited, status, wait.Round(time.Second), maxRetryWait)
	}
	if throttled && c.onThrottle != nil {
		// Hold back every other goroutine sharing the limiter as well.
		c.onThrottle(wait)
	}

	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
	}

	req2, err := http.NewRequestWithContext(ctx, req.Method, req.URL.String(), nil)
	if err != nil {
		return nil, err
	}
	req2.Header = req.Header.Clone()
	return c.httpClient.Do(req2)
}

// blocked returns the time until which crt.sh asked us to stay away, or the
// zero time when requests may proceed.
func (c *crtShClient) blocked() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.blockedUntil) {
		return c.blockedUntil
	}
	return time.Time{}
}

// retryAfterDuration parses the Retry-After response header, which RFC 9110
// section 10.2.3 allows as either delay-seconds or an HTTP-date. Falls back
// to 2s when the header is absent, unparseable or not in the future. An
// attacker-controlled Retry-After must not overflow, so values beyond
// maxRetryAfter are clamped; the caller refuses to sleep past maxRetryWait.
func retryAfterDuration(resp *http.Response) time.Duration {
	const maxRetryAfter = 1 * time.Hour
	const fallback = 2 * time.Second
	s := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if s == "" {
		return fallback
	}
	if secs, err := strconv.ParseFloat(s, 64); err == nil {
		// Clamp before multiplying: secs * 1e9 can overflow int64, and the
		// float-to-int conversion of an out-of-range value is
		// implementation-defined. The comparison is false for NaN.
		if !(secs > 0) {
			return fallback
		}
		if secs >= maxRetryAfter.Seconds() {
			return maxRetryAfter
		}
		return time.Duration(secs * float64(time.Second))
	}
	if when, err := http.ParseTime(s); err == nil {
		d := time.Until(when)
		if d <= 0 {
			return fallback
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	return fallback
}
