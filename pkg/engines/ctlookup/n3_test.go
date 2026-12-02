package ctlookup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// syntheticCertDER builds a structurally valid X.509 v3 certificate whose
// signature algorithm and subject public key use the given OIDs. The
// signature and key bytes are filler: crypto/x509 parses such a certificate
// without verifying it, which is exactly the situation ct-lookup is in when
// crt.sh returns an ML-DSA certificate.
func syntheticCertDER(t *testing.T, sigOID, spkiOID asn1.ObjectIdentifier) []byte {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "pqc.example"}.ToRDNSequence())
	if err != nil {
		t.Fatalf("marshal name: %v", err)
	}
	type validity struct{ NotBefore, NotAfter time.Time }
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	type tbsCert struct {
		Version   int `asn1:"explicit,tag:0"`
		Serial    *big.Int
		Signature pkix.AlgorithmIdentifier
		Issuer    asn1.RawValue
		Validity  validity
		Subject   asn1.RawValue
		SPKI      spki
	}
	type certificate struct {
		TBS       tbsCert
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	now := time.Now().UTC().Truncate(time.Second)
	key := make([]byte, 64)
	der, err := asn1.Marshal(certificate{
		TBS: tbsCert{
			Version:   2,
			Serial:    big.NewInt(0x1234abcd),
			Signature: pkix.AlgorithmIdentifier{Algorithm: sigOID},
			Issuer:    asn1.RawValue{FullBytes: name},
			Validity:  validity{now.Add(-time.Hour), now.Add(time.Hour)},
			Subject:   asn1.RawValue{FullBytes: name},
			SPKI: spki{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: spkiOID},
				PublicKey: asn1.BitString{Bytes: key, BitLength: len(key) * 8},
			},
		},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: sigOID},
		Signature: asn1.BitString{Bytes: key, BitLength: len(key) * 8},
	})
	if err != nil {
		t.Fatalf("marshal certificate: %v", err)
	}
	return der
}

var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

func TestX509ToRecord_MLDSA65_NamedFromOID(t *testing.T) {
	cert, err := x509.ParseCertificate(syntheticCertDER(t, oidMLDSA65, oidMLDSA65))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		t.Skipf("crypto/x509 now recognises ML-DSA (%v); the OID path is not exercised", cert.SignatureAlgorithm)
	}
	rec := x509ToRecord(cert)
	if rec.SigAlgorithm != "ML-DSA-65" {
		t.Errorf("SigAlgorithm = %q, want ML-DSA-65", rec.SigAlgorithm)
	}
	if rec.PubKeyAlgorithm != "ML-DSA-65" {
		t.Errorf("PubKeyAlgorithm = %q, want ML-DSA-65", rec.PubKeyAlgorithm)
	}

	ff := certRecordToFindings("pqc.example", rec)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2", len(ff))
	}
	for _, f := range ff {
		if f.Algorithm.Name != "ML-DSA-65" {
			t.Errorf("%s: name = %q, want ML-DSA-65", f.Location.File, f.Algorithm.Name)
		}
		if f.QuantumRisk != findings.QRSafe {
			t.Errorf("%s: risk = %q, want %q", f.Location.File, f.QuantumRisk, findings.QRSafe)
		}
	}
}

func TestX509ToRecord_UnrecognisedOID_DottedNameUnknownRisk(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 9999, 7, 42}
	cert, err := x509.ParseCertificate(syntheticCertDER(t, oid, oid))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	rec := x509ToRecord(cert)
	ff := certRecordToFindings("odd.example", rec)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2", len(ff))
	}
	for _, f := range ff {
		if f.Algorithm.Name != "1.3.9999.7.42" {
			t.Errorf("name = %q, want the dotted OID", f.Algorithm.Name)
		}
		if f.QuantumRisk != findings.QRUnknown {
			t.Errorf("risk = %q, want unknown", f.QuantumRisk)
		}
	}
}

func TestAlgorithmNameFromOID(t *testing.T) {
	for oid, want := range map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"1.2.840.113549.1.1.10":   "RSA", // RSASSA-PSS with parameters x509 rejects
		"1.2.840.10045.4.3.2":     "ECDSA",
		"1.3.101.110":             "X25519",
		"1.2.3.4":                 "1.2.3.4",
		"":                        "",
	} {
		if got := algorithmNameFromOID(oid); got != want {
			t.Errorf("algorithmNameFromOID(%q) = %q, want %q", oid, got, want)
		}
	}
}

// An ECDSA P-256 leaf issued by an RSA CA must be reported as an RSA
// signature and, separately, an ECDSA P-256 key. The old single finding said
// "RSA, 256 bits, P-256".
func TestCertRecordToFindings_ECDSALeafSignedByRSA(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RSA CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	ff := certRecordToFindings("leaf.example", x509ToRecord(cert))
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2", len(ff))
	}
	sig := findingOfKind(t, ff, "cert-sig")
	if sig.Algorithm.Name != "RSA" || sig.Algorithm.KeySize != 0 || sig.Algorithm.Curve != "" {
		t.Errorf("signature finding = %+v, want RSA with no size or curve", *sig.Algorithm)
	}
	key := findingOfKind(t, ff, "cert")
	if key.Algorithm.Name != "ECDSA" || key.Algorithm.KeySize != 256 || key.Algorithm.Curve != "P-256" {
		t.Errorf("key finding = %+v, want ECDSA 256 P-256", *key.Algorithm)
	}
}

// fastClient returns a client pointed at srv with no engine around it.
func fastClient(srv *httptest.Server) *crtShClient {
	c := newCrtShClient(10*time.Second, srv.URL)
	c.httpClient = srv.Client()
	return c
}

// A popular domain's crt.sh listing runs to tens of megabytes. The 4 MiB
// LimitReader cut it mid-array and the whole host failed with a parse error.
func TestQueryHostname_10MBResponseParses(t *testing.T) {
	const entry = `{"issuer_ca_id":183267,"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"big.example","name_value":"big.example\nwww.big.example","id":%d,"entry_timestamp":"2026-10-01T00:00:00.000","not_before":"2026-10-01T00:00:00","not_after":"2026-12-30T00:00:00","serial_number":"04aabbccddeeff00112233445566778899aa"}`
	var want int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "[") //nolint:errcheck
		written := 1
		for i := 0; written < 10<<20; i++ {
			if i > 0 {
				io.WriteString(w, ",") //nolint:errcheck
			}
			n, _ := fmt.Fprintf(w, entry, i+1)
			written += n + 1
			want = i + 1
		}
		io.WriteString(w, "]") //nolint:errcheck
	}))
	defer srv.Close()

	entries, err := fastClient(srv).queryHostname(context.Background(), "big.example")
	if err != nil {
		t.Fatalf("queryHostname: %v", err)
	}
	if len(entries) != want || want < 20000 {
		t.Fatalf("got %d entries, want %d (>= 20000)", len(entries), want)
	}
	if entries[len(entries)-1].ID != int64(want) {
		t.Errorf("last entry ID = %d, want %d", entries[len(entries)-1].ID, want)
	}
}

// A response cut off mid-array keeps the entries that arrived whole.
func TestDecodeCrtShJSON_TruncatedKeepsCompleteEntries(t *testing.T) {
	body := `[{"id":1,"serial_number":"AA"},{"id":2,"serial_number":"BB"},{"id":3,"serial_nu`
	entries, truncated, err := decodeCrtShJSON(strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !truncated || len(entries) != 2 || entries[1].ID != 2 {
		t.Fatalf("got %d entries (truncated=%v), want 2 and truncated", len(entries), truncated)
	}

	for _, bad := range []string{`{"id":1}`, `"oops"`, `[{"id":`, `<html>`} {
		if e, _, err := decodeCrtShJSON(strings.NewReader(bad)); err == nil {
			t.Errorf("decodeCrtShJSON(%q) = %v, want an error", bad, e)
		}
	}
}

// crt.sh does not order its output. The newest certificates must be chosen,
// and one issuer must not use up the whole DER budget.
func TestSelectEntries_NewestFirstAndSpreadAcrossIssuers(t *testing.T) {
	entries := []crtShEntry{
		{ID: 10, IssuerCAID: 1, NotBefore: "2024-01-01T00:00:00"},
		{ID: 11, IssuerCAID: 1, NotBefore: "2026-11-01T00:00:00"},
		{ID: 12, IssuerCAID: 1, NotBefore: "2026-10-01T00:00:00"},
		{ID: 13, IssuerCAID: 1, NotBefore: "2026-09-01T00:00:00"},
		{ID: 14, IssuerCAID: 1, NotBefore: "2026-11-01T00:00:00"},
		{ID: 20, IssuerCAID: 2, NotBefore: "2025-06-01T00:00:00"},
		{ID: 21, IssuerCAID: 2, NotBefore: "2025-07-01T00:00:00"},
		{ID: 22, IssuerCAID: 2, NotBefore: "2025-05-01T00:00:00"},
		{ID: 30, IssuerCAID: 3, NotBefore: "2023-01-01T00:00:00"},
		{ID: 14, IssuerCAID: 1, NotBefore: "2026-11-01T00:00:00"}, // duplicate row
	}
	got := selectEntries(entries, 5)
	var ids []int64
	for _, e := range got {
		ids = append(ids, e.ID)
	}
	want := []int64{14, 11, 21, 20, 30}
	if fmt.Sprint(ids) != fmt.Sprint(want) {
		t.Errorf("selected IDs = %v, want %v", ids, want)
	}

	// Entries without issuer information are not capped against each other.
	var anon []crtShEntry
	for i := 1; i <= 8; i++ {
		anon = append(anon, crtShEntry{ID: int64(i)})
	}
	if got := selectEntries(anon, 5); len(got) != 5 || got[0].ID != 8 {
		t.Errorf("anonymous entries: got %d (first ID %d), want 5 starting at ID 8", len(got), got[0].ID)
	}
}

// Retry-After: 3600 used to put the goroutine to sleep for an hour (in
// practice until the scan timeout). It must fail at once, and later requests
// must not even reach the server.
func TestDoWithRetry_LongRetryAfterFailsFast(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	c := fastClient(srv)
	var paused time.Duration
	c.onThrottle = func(d time.Duration) { paused = d }

	start := time.Now()
	_, err := c.queryHostname(context.Background(), "limited.example")
	if !errors.Is(err, errRateLimited) {
		t.Fatalf("err = %v, want errRateLimited", err)
	}
	if !strings.Contains(err.Error(), "crt.sh rate-limited") {
		t.Errorf("error %q should say crt.sh rate-limited", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v; must fail fast", elapsed)
	}
	if paused != 0 {
		t.Errorf("limiter paused for %v; a fail-fast must not stall other workers", paused)
	}

	if _, err := c.fetchCertDER(context.Background(), 1); !errors.Is(err, errRateLimited) {
		t.Errorf("second request err = %v, want errRateLimited", err)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("server saw %d requests, want 1 (later requests short-circuit)", n)
	}
}

// A short 429 is retried once and pauses the shared limiter for the same time.
func TestDoWithRetry_429PausesSharedLimiter(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		io.WriteString(w, `[{"id":7}]`) //nolint:errcheck
	}))
	defer srv.Close()

	e := NewWithBaseURL(srv.URL)
	e.client.httpClient = srv.Client()
	e.rl = newRateLimiter(1000, 1000)

	done := make(chan error, 1)
	go func() {
		_, err := e.client.queryHostname(context.Background(), "busy.example")
		done <- err
	}()

	// While the client sleeps out the Retry-After, nobody else may proceed.
	deadline := time.Now().Add(900 * time.Millisecond)
	var blocked bool
	for time.Now().Before(deadline) {
		if hits.Load() == 1 {
			time.Sleep(50 * time.Millisecond) // let the handler return and Pause land
			if wait, ok := e.rl.tryConsume(); !ok && wait > 100*time.Millisecond {
				blocked = true
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Error("shared rate limiter was not paused after a 429")
	}
	if err := <-done; err != nil {
		t.Fatalf("retry after 429 failed: %v", err)
	}
	if n := hits.Load(); n != 2 {
		t.Errorf("server saw %d requests, want 2", n)
	}
}

func TestRateLimiter_Pause(t *testing.T) {
	rl := newRateLimiter(1000, 1000)
	rl.Pause(150 * time.Millisecond)
	rl.Pause(10 * time.Millisecond) // must not shorten the pause
	start := time.Now()
	if err := rl.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 140*time.Millisecond {
		t.Errorf("Wait returned after %v, want >= 150ms", elapsed)
	}

	rl.Pause(time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := rl.Wait(ctx); err == nil {
		t.Error("Wait must honour ctx while paused")
	}
}

func TestRetryAfterDuration_HTTPDate(t *testing.T) {
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("Retry-After", time.Now().Add(30*time.Second).UTC().Format(http.TimeFormat))
	if got := retryAfterDuration(resp); got < 25*time.Second || got > 31*time.Second {
		t.Errorf("HTTP-date 30s ahead: got %v", got)
	}
	resp.Header.Set("Retry-After", time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat))
	if got := retryAfterDuration(resp); got != 2*time.Second {
		t.Errorf("HTTP-date in the past: got %v, want the 2s default", got)
	}
	resp.Header.Set("Retry-After", time.Now().Add(48*time.Hour).UTC().Format(http.TimeFormat))
	if got := retryAfterDuration(resp); got != time.Hour {
		t.Errorf("HTTP-date two days ahead: got %v, want the 1h clamp", got)
	}
}

// End to end: an ML-DSA certificate from crt.sh is inventoried as ML-DSA-65,
// never as "0" or "unknown".
func TestScan_MLDSACertificateEndToEnd(t *testing.T) {
	der := syntheticCertDER(t, oidMLDSA65, oidMLDSA65)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("d") != "" {
			w.Write(der) //nolint:errcheck
			return
		}
		io.WriteString(w, `[{"id":99,"issuer_ca_id":5,"not_before":"2026-11-01T00:00:00"}]`) //nolint:errcheck
	}))
	defer srv.Close()

	e := NewWithBaseURL(srv.URL)
	e.client.httpClient = srv.Client()
	e.rl = newRateLimiter(1000, 1000)

	ff, err := e.Scan(context.Background(), engines.ScanOptions{CTLookupTargets: []string{"pqc.example"}})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2", len(ff))
	}
	for _, f := range ff {
		if f.Algorithm.Name != "ML-DSA-65" {
			t.Errorf("%s: name = %q, want ML-DSA-65", f.Location.File, f.Algorithm.Name)
		}
		if f.QuantumRisk == findings.QRVulnerable {
			t.Errorf("%s: ML-DSA-65 reported as quantum-vulnerable", f.Location.File)
		}
	}
}
