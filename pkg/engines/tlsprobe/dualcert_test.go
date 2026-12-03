package tlsprobe

import (
	"context"
	"crypto/tls"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe/rawhello"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// The fake server of fallback_test.go cannot complete a crypto/tls handshake,
// so these tests either call the prober directly or stub the initial probe
// with the result a classical TLS 1.3 handshake produces and let the real
// follow-up phase talk to the fake server.

const (
	schemeRSAPSS  = 0x0804
	schemeECDSA   = 0x0403
	schemeMLDSA44 = 0x0904
	schemeMLDSA65 = 0x0905
	schemeMLDSA87 = 0x0906
)

func altProbe(t *testing.T, srv *fakeTLS13Server, group uint16, limit int) altSigResult {
	t.Helper()
	addr := srv.start(t)
	res := probeAltPQSig(context.Background(), addr, "", 2*time.Second, group, limit)
	if got := int(srv.conns.Load()); got != res.Probes {
		t.Errorf("reported %d probes, server saw %d connections", res.Probes, got)
	}
	return res
}

func TestAltPQSig_DualCertNamesParameterSet(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA65), groups: []uint16{0x11ec, 0x001d}, cipher: 0x1302}
	res := altProbe(t, srv, 0x11ec, 30)
	if !reflect.DeepEqual(res.Schemes, []uint16{schemeMLDSA65}) || res.Inconclusive || res.Truncated {
		t.Fatalf("result = %+v, want only mldsa65", res)
	}
	// screening hello + 3 schemes + control
	if res.Probes != 5 {
		t.Errorf("probes = %d, want 5", res.Probes)
	}
}

func TestAltPQSig_ClassicalServerCostsOneConnection(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeECDSA), groups: []uint16{0x001d}, cipher: 0x1301}
	res := altProbe(t, srv, 0x001d, 30)
	if len(res.Schemes) != 0 || res.Inconclusive || res.Truncated || res.Probes != 1 {
		t.Fatalf("result = %+v, want nothing found in 1 probe", res)
	}
}

func TestAltPQSig_SeveralMLDSACerts(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeECDSA, schemeMLDSA44, schemeMLDSA87), groups: []uint16{0x001d}, cipher: 0x1301}
	res := altProbe(t, srv, 0x001d, 30)
	if !reflect.DeepEqual(res.Schemes, []uint16{schemeMLDSA44, schemeMLDSA87}) {
		t.Fatalf("schemes = %#04x, want mldsa44 + mldsa87", res.Schemes)
	}
}

// A server that answers every ClientHello, whatever signature_algorithms
// says, holds no identifiable ML-DSA certificate: the control catches it.
func TestAltPQSig_ControlRejectsLaxServer(t *testing.T) {
	srv := &fakeTLS13Server{accept: func([]uint16) bool { return true }, groups: []uint16{0x001d}, cipher: 0x1301}
	res := altProbe(t, srv, 0x001d, 30)
	if len(res.Schemes) != 0 || !res.Inconclusive {
		t.Fatalf("result = %+v, want inconclusive", res)
	}
}

func TestAltPQSig_Budget(t *testing.T) {
	dual := func() *fakeTLS13Server {
		return &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1301}
	}
	// No budget: nothing is sent.
	if res := altProbe(t, dual(), 0x001d, 0); res.Probes != 0 || res.Truncated {
		t.Errorf("limit 0: %+v", res)
	}
	// The screening hello fits, naming the scheme does not: stop after one
	// connection instead of reporting an unvalidated scheme.
	for limit := 1; limit <= 4; limit++ {
		res := altProbe(t, dual(), 0x001d, limit)
		if res.Probes != 1 || !res.Truncated || len(res.Schemes) != 0 {
			t.Errorf("limit %d: %+v, want truncated after 1 probe", limit, res)
		}
	}
	if res := altProbe(t, dual(), 0x001d, 5); res.Truncated || len(res.Schemes) != 1 || res.Probes != 5 {
		t.Errorf("limit 5: %+v", res)
	}
}

// The handshake's group is sent as the key share. If the server still asks
// for another one (HelloRetryRequest), one retry with that share follows.
func TestAltPQSig_HRR(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA87), groups: []uint16{0x0018}, cipher: 0x1302}
	res := altProbe(t, srv, 0x001d, 30)
	if !reflect.DeepEqual(res.Schemes, []uint16{schemeMLDSA87}) || res.Probes != altSigMaxProbes {
		t.Fatalf("result = %+v, want mldsa87 in %d probes", res, altSigMaxProbes)
	}
}

func TestAltPQSig_Guards(t *testing.T) {
	// A TLS 1.2 ServerHello is not an answer to the question.
	srv := &fakeTLS13Server{accept: func([]uint16) bool { return true }, groups: []uint16{0x001d}, cipher: 0xc02f, tls12: true}
	if res := altProbe(t, srv, 0x001d, 30); res.Probes != 1 || len(res.Schemes) != 0 || res.Inconclusive {
		t.Errorf("TLS 1.2 answer: %+v", res)
	}
	// Hostnames are refused: the address must be the pinned IP.
	if res := probeAltPQSig(context.Background(), "localhost:443", "", time.Second, 0x001d, 30); res.Probes != 0 {
		t.Errorf("hostname addr: %+v", res)
	}
	// Cancelled context: nothing is sent.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv2 := &fakeTLS13Server{accept: certFor(schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1301}
	addr := srv2.start(t)
	if res := probeAltPQSig(ctx, addr, "", time.Second, 0x001d, 30); res.Probes != 0 || srv2.conns.Load() != 0 {
		t.Errorf("cancelled ctx: %+v, %d connections", res, srv2.conns.Load())
	}
}

// classicalStub is the ProbeResult of a completed crypto/tls handshake with
// a server presenting an RSA certificate.
func classicalStub(version uint16, group uint16) func(context.Context, string, ProbeOpts) ProbeResult {
	return func(_ context.Context, target string, _ ProbeOpts) ProbeResult {
		r := ProbeResult{
			Target:            target,
			ResolvedIP:        "127.0.0.1",
			TLSVersion:        version,
			CipherSuiteID:     tls.TLS_AES_256_GCM_SHA384,
			CipherSuiteName:   "TLS_AES_256_GCM_SHA384",
			NegotiatedGroupID: group,
			CertChain:         []CertInfo{{KeyAlgo: "RSA", KeySize: 2048, SigAlgo: "SHA256-RSA"}},
		}
		if version == tls.VersionTLS12 {
			r.CipherSuiteID = tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
			r.CipherSuiteName = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
		}
		return r
	}
}

// scanStubbed runs a default Scan of srv with the initial handshake stubbed
// and the real dual-certificate prober.
func scanStubbed(t *testing.T, srv *fakeTLS13Server, p func(context.Context, string, ProbeOpts) ProbeResult, opts engines.ScanOptions) []findings.UnifiedFinding {
	t.Helper()
	stubPhases(t, p, nil, nil)
	altSigProbeFn = probeAltPQSig
	opts.TLSTargets = []string{srv.start(t)}
	opts.TLSInsecure = true
	opts.TLSTimeout = 2
	ff, err := New().Scan(context.Background(), opts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return ff
}

func sigFindings(ff []findings.UnifiedFinding) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding
	for _, f := range ff {
		if strings.HasSuffix(f.Location.File, "#sig") {
			out = append(out, f)
		}
	}
	return out
}

// TestScan_DualCert: a default scan of a server holding an RSA and an
// ML-DSA-65 certificate reports both — the classical certificate findings
// untouched, plus one ML-DSA-65 finding at #sig.
func TestScan_DualCert(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1302}
	ff := scanStubbed(t, srv, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{})

	if got := srv.conns.Load(); got != 5 {
		t.Errorf("connections = %d, want 5 (screening + 3 schemes + control)", got)
	}
	sigs := sigFindings(ff)
	if len(sigs) != 1 || sigs[0].Algorithm.Name != "ML-DSA-65" {
		t.Fatalf("#sig findings = %+v, want one ML-DSA-65", sigs)
	}
	sig := sigs[0]
	if !sig.PartialInventory || sig.PartialInventoryReason != fallbackPartialReason {
		t.Errorf("ML-DSA finding partial = %v %q, want %s", sig.PartialInventory, sig.PartialInventoryReason, fallbackPartialReason)
	}
	if sig.Confidence != findings.ConfidenceMediumHigh || !reflect.DeepEqual(sig.SupportedSigAlgs, []uint16{schemeMLDSA65}) {
		t.Errorf("ML-DSA finding = %+v", sig)
	}
	if !strings.Contains(sig.Recommendation, "classical certificate") || !strings.Contains(sig.Recommendation, "mldsa65") {
		t.Errorf("recommendation = %q", sig.Recommendation)
	}

	// The classical certificate is still reported, and as fully observed.
	cert, certSig := findingAt(ff, "#cert"), findingAt(ff, "#cert-sig")
	if cert == nil || cert.Algorithm.Name != "RSA" || certSig == nil {
		t.Fatalf("classical certificate findings missing: %+v / %+v", cert, certSig)
	}
	keys := map[string]bool{}
	for _, f := range ff {
		if f.Location.File != sig.Location.File && f.PartialInventory {
			t.Errorf("%s marked partial (%s); only the ML-DSA certificate went unobserved", f.Location.File, f.PartialInventoryReason)
		}
		if keys[f.DedupeKey()] {
			t.Errorf("duplicate dedupe key %s", f.DedupeKey())
		}
		keys[f.DedupeKey()] = true
	}
}

// The ML-DSA finding of a dual-certificate endpoint and of an ML-DSA-only
// endpoint (raw fallback) are the same finding to the dedupe step.
func TestDualCert_SameIdentityAsFallbackFinding(t *testing.T) {
	base := ProbeResult{Target: "h.test:443", TLSVersion: tls.VersionTLS13, CipherSuiteID: 0x1302, CipherSuiteName: "TLS_AES_256_GCM_SHA384", NegotiatedGroupID: 0x11ec}
	fb, dual := base, base
	fb.RawFallback, fb.FallbackSigSchemes = true, []uint16{schemeMLDSA65}
	dual.AltPQSigSchemes = []uint16{schemeMLDSA65}
	dual.CertChain = []CertInfo{{KeyAlgo: "ECDSA", KeySize: 256, SigAlgo: "ECDSA-SHA256"}}

	a, b := findingAt(observationToFindings(fb), "#sig"), findingAt(observationToFindings(dual), "#sig")
	if a == nil || b == nil {
		t.Fatalf("missing #sig finding: %v / %v", a, b)
	}
	if a.DedupeKey() != b.DedupeKey() || a.RawIdentifier != b.RawIdentifier {
		t.Errorf("identity differs: %q/%q vs %q/%q", a.DedupeKey(), a.RawIdentifier, b.DedupeKey(), b.RawIdentifier)
	}

	// Both sources set on one result must not double the finding.
	both := fb
	both.AltPQSigSchemes = []uint16{schemeMLDSA65}
	if n := len(sigFindings(observationToFindings(both))); n != 1 {
		t.Errorf("%d #sig findings for one scheme, want 1", n)
	}
}

func TestScan_DualCert_ClassicalServer(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS), groups: []uint16{0x001d}, cipher: 0x1302}
	ff := scanStubbed(t, srv, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{})
	if got := srv.conns.Load(); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
	if sigs := sigFindings(ff); len(sigs) != 0 {
		t.Errorf("#sig findings on a classical server: %+v", sigs)
	}
	for _, f := range ff {
		if f.PartialInventory {
			t.Errorf("%s marked partial: %s", f.Location.File, f.PartialInventoryReason)
		}
	}
}

// TLS 1.2 has no ML-DSA authentication; the server is not contacted again.
func TestScan_DualCert_SkippedForTLS12(t *testing.T) {
	srv := &fakeTLS13Server{accept: func([]uint16) bool { return true }, groups: []uint16{0x001d}, cipher: 0x1302}
	ff := scanStubbed(t, srv, classicalStub(tls.VersionTLS12, 0x001d), engines.ScanOptions{})
	if got := srv.conns.Load(); got != 0 {
		t.Errorf("connections = %d, want 0", got)
	}
	for _, f := range sigFindings(ff) {
		if strings.HasPrefix(f.Algorithm.Name, "ML-DSA") {
			t.Errorf("ML-DSA finding on a TLS 1.2 server: %+v", f)
		}
	}
}

// A target reached through the raw fallback already had its schemes
// identified; the check does not repeat those probes.
func TestScan_DualCert_SkippedAfterRawFallback(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1302}
	p := func(ctx context.Context, target string, o ProbeOpts) ProbeResult {
		r := classicalStub(tls.VersionTLS13, 0x001d)(ctx, target, o)
		r.CertChain = nil
		r.RawFallback, r.FallbackSigSchemes, r.ExtraProbes = true, []uint16{schemeMLDSA65}, 5
		return r
	}
	for _, enum := range []bool{false, true} {
		before := srv.conns.Load()
		ff := scanStubbed(t, srv, p, engines.ScanOptions{EnumerateSigAlgs: enum})
		got := int(srv.conns.Load() - before)
		want := 0
		if enum {
			want = len(fullSigAlgList) // the enumeration itself, no control on top
		}
		if got != want {
			t.Errorf("enumerate-sigalgs=%v: connections = %d, want %d", enum, got, want)
		}
		if sigs := sigFindings(ff); len(sigs) != 1 || sigs[0].Algorithm.Name != "ML-DSA-65" {
			t.Errorf("enumerate-sigalgs=%v: #sig findings = %+v", enum, sigs)
		}
	}
}

// With --enumerate-sigalgs the per-scheme probes are the enumeration's own;
// the check adds only the control probe and still emits one finding.
func TestScan_DualCert_EnumerateSigAlgsNotProbedTwice(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA44, schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1302}
	ff := scanStubbed(t, srv, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{EnumerateSigAlgs: true})
	if got, want := int(srv.conns.Load()), len(fullSigAlgList)+1; got != want {
		t.Errorf("connections = %d, want %d (enumeration + control)", got, want)
	}
	sigs := sigFindings(ff)
	if len(sigs) != 2 || sigs[0].Algorithm.Name != "ML-DSA-44" || sigs[1].Algorithm.Name != "ML-DSA-65" {
		t.Fatalf("#sig findings = %+v, want ML-DSA-44 and ML-DSA-65", sigs)
	}
	kex := findingAt(ff, "#kex")
	if kex == nil || !reflect.DeepEqual(kex.SupportedSigAlgs, []uint16{schemeMLDSA44, schemeMLDSA65, schemeRSAPSS}) {
		t.Errorf("kex supportedSigAlgs = %+v", kex)
	}

	// Classical server: the enumeration found no ML-DSA scheme, no control.
	classical := &fakeTLS13Server{accept: certFor(schemeRSAPSS), groups: []uint16{0x001d}, cipher: 0x1302}
	ff = scanStubbed(t, classical, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{EnumerateSigAlgs: true})
	if got := int(classical.conns.Load()); got != len(fullSigAlgList) {
		t.Errorf("classical: connections = %d, want %d", got, len(fullSigAlgList))
	}
	if len(sigFindings(ff)) != 0 {
		t.Errorf("classical: #sig findings = %+v", sigFindings(ff))
	}

	// A server that accepts every scheme fails the control: no finding.
	lax := &fakeTLS13Server{accept: func([]uint16) bool { return true }, groups: []uint16{0x001d}, cipher: 0x1302}
	ff = scanStubbed(t, lax, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{EnumerateSigAlgs: true})
	if len(sigFindings(ff)) != 0 {
		t.Errorf("lax: #sig findings = %+v", sigFindings(ff))
	}
}

// The check's connections come out of the per-target budget.
func TestScan_DualCert_ChargedToProbeBudget(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1302}
	var groupProbes int
	stubPhases(t, classicalStub(tls.VersionTLS13, 0x001d),
		func(_ context.Context, _, _ string, _ time.Duration, groups []uint16) ([]rawhello.DeepProbeGroupResult, error) {
			groupProbes = len(groups)
			return make([]rawhello.DeepProbeGroupResult, len(groups)), nil
		}, nil)
	altSigProbeFn = probeAltPQSig
	ff, err := New().Scan(context.Background(), engines.ScanOptions{
		TLSTargets: []string{srv.start(t)}, TLSInsecure: true, TLSTimeout: 2, EnumerateGroups: true, MaxProbesPerTarget: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if groupProbes != 10-1-5 {
		t.Errorf("group probes = %d, want 4 (10 budget - 1 handshake - 5 dual-cert check)", groupProbes)
	}
	if len(sigFindings(ff)) != 1 {
		t.Errorf("#sig findings = %+v", sigFindings(ff))
	}

	// Budget too small to name the scheme: one connection, no unvalidated
	// finding, and the inventory is flagged incomplete.
	srv2 := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1302}
	ff = scanStubbed(t, srv2, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{MaxProbesPerTarget: 4})
	if got := srv2.conns.Load(); got != 1 {
		t.Errorf("small budget: connections = %d, want 1", got)
	}
	if len(sigFindings(ff)) != 0 {
		t.Errorf("small budget: #sig findings = %+v", sigFindings(ff))
	}
	if cert := findingAt(ff, "#cert"); cert == nil || !strings.Contains(cert.PartialInventoryReason, "PROBE_BUDGET_EXHAUSTED") {
		t.Errorf("small budget: cert finding = %+v", cert)
	}
}

// TestScan_DualCert_SkipFlag: --skip-dual-cert-probe makes no extra
// connection and reports only what the classical handshake showed.
func TestScan_DualCert_SkipFlag(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(schemeRSAPSS, schemeMLDSA65), groups: []uint16{0x001d}, cipher: 0x1302}
	ff := scanStubbed(t, srv, classicalStub(tls.VersionTLS13, 0x001d), engines.ScanOptions{SkipDualCertProbe: true})

	if got := srv.conns.Load(); got != 0 {
		t.Errorf("connections = %d, want 0 with SkipDualCertProbe", got)
	}
	if sigs := sigFindings(ff); len(sigs) != 0 {
		t.Errorf("#sig findings = %+v, want none with SkipDualCertProbe", sigs)
	}
	if findingAt(ff, "#cert") == nil {
		t.Error("classical certificate finding missing")
	}
}
