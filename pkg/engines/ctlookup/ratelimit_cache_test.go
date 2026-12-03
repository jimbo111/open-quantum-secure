package ctlookup

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// When crt.sh rate-limits the DER fetches for a host, the records gathered
// for it are incomplete. They must not be cached: a later scan in the same
// process would otherwise be served the partial (often empty) set as if it
// were the host's real certificate inventory.
func TestScan_RateLimitedHostIsNotCached(t *testing.T) {
	der := syntheticCertDER(t, oidMLDSA65, oidMLDSA65)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("d") != "" {
			if r.URL.Query().Get("d") == "2" {
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Write(der) //nolint:errcheck
			return
		}
		io.WriteString(w, `[{"id":1,"issuer_ca_id":5,"not_before":"2026-10-01T00:00:00"},`+ //nolint:errcheck
			`{"id":2,"issuer_ca_id":6,"not_before":"2026-11-01T00:00:00"}]`)
	}))
	defer srv.Close()

	e := NewWithBaseURL(srv.URL)
	e.client.httpClient = srv.Client()
	e.rl = newRateLimiter(1000, 1000)

	if _, err := e.Scan(context.Background(), engines.ScanOptions{CTLookupTargets: []string{"pqc.example"}}); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if recs, ok := e.cache.get("pqc.example"); ok {
		t.Fatalf("rate-limited host was cached with %d record(s); an incomplete result must not be cached", len(recs))
	}
}
