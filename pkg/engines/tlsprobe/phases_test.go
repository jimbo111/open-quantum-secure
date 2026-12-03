package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe/rawhello"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// stubPhases replaces the three network hooks for the duration of a test.
func stubPhases(t *testing.T,
	p func(context.Context, string, ProbeOpts) ProbeResult,
	d func(context.Context, string, string, time.Duration, []uint16) ([]rawhello.DeepProbeGroupResult, error),
	t12 func(context.Context, string, string, time.Duration, bool) (TLS12ProbeResult, error),
) {
	t.Helper()
	origP, origD, origT, origA := probeFn, deepProbeFn, tls12probeFn, altSigProbeFn
	t.Cleanup(func() { probeFn, deepProbeFn, tls12probeFn, altSigProbeFn = origP, origD, origT, origA })
	// The stubbed targets do not exist; keep the default-on dual-certificate
	// check from dialling them. Tests of that check restore the real prober.
	altSigProbeFn = func(context.Context, string, string, time.Duration, uint16, int) altSigResult {
		return altSigResult{}
	}
	if p != nil {
		probeFn = p
	}
	if d != nil {
		deepProbeFn = d
	}
	if t12 != nil {
		tls12probeFn = t12
	}
}

func pqcStubProbe(_ context.Context, target string, _ ProbeOpts) ProbeResult {
	return ProbeResult{
		Target:            target,
		ResolvedIP:        "127.0.0.1",
		TLSVersion:        tls.VersionTLS13,
		CipherSuiteID:     tls.TLS_AES_128_GCM_SHA256,
		CipherSuiteName:   "TLS_AES_128_GCM_SHA256",
		NegotiatedGroupID: 0x11EC,
	}
}

// TestFollowUpPhases_TargetsRunInParallel: five targets whose deep probe takes
// 200ms each must finish in roughly one probe's time, not five.
func TestFollowUpPhases_TargetsRunInParallel(t *testing.T) {
	var inFlight, maxInFlight int32
	stubPhases(t, pqcStubProbe,
		func(_ context.Context, _, _ string, _ time.Duration, groups []uint16) ([]rawhello.DeepProbeGroupResult, error) {
			n := atomic.AddInt32(&inFlight, 1)
			for {
				m := atomic.LoadInt32(&maxInFlight)
				if n <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, n) {
					break
				}
			}
			time.Sleep(200 * time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			out := make([]rawhello.DeepProbeGroupResult, len(groups))
			for i, g := range groups {
				out[i] = rawhello.DeepProbeGroupResult{GroupID: g, SelectedGroup: g, Outcome: rawhello.OutcomeAccepted}
			}
			return out, nil
		}, nil)

	targets := []string{"a.test:443", "b.test:443", "c.test:443", "d.test:443", "e.test:443"}
	start := time.Now()
	ff, err := New().Scan(context.Background(), engines.ScanOptions{
		TLSTargets:        targets,
		DeepProbe:         true,
		SkipTLS12Fallback: true,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if elapsed > 700*time.Millisecond {
		t.Errorf("5 targets x 200ms deep probe took %v; targets are not probed in parallel", elapsed)
	}
	if got := atomic.LoadInt32(&maxInFlight); got > defaultConcurrency {
		t.Errorf("max concurrent deep probes = %d, exceeds cap %d", got, defaultConcurrency)
	}
	seen := map[string]bool{}
	for _, f := range ff {
		if strings.HasSuffix(f.Location.File, "#kex") && len(f.DeepProbeSupportedGroups) == len(rawhello.DefaultProbeGroups()) {
			seen[f.Location.File] = true
		}
	}
	if len(seen) != len(targets) {
		t.Errorf("deep-probe results attached to %d targets, want %d", len(seen), len(targets))
	}
}

// TestFollowUpPhases_BudgetReservesTLS12: with every flag on, the probe count
// stays within MaxProbesPerTarget and the TLS 1.2 fallback probe still runs.
func TestFollowUpPhases_BudgetReservesTLS12(t *testing.T) {
	// A raw TCP server that answers every ClientHello with an alert: each
	// sig-alg probe is one accepted connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var sigConns int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&sigConns, 1)
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 8192)
				c.SetReadDeadline(time.Now().Add(time.Second)) //nolint:errcheck
				c.Read(buf)                                    //nolint:errcheck
				c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var mu sync.Mutex
	groupProbes, tls12Probes := 0, 0
	stubPhases(t,
		func(ctx context.Context, target string, o ProbeOpts) ProbeResult {
			return pqcStubProbe(ctx, target, o)
		},
		func(_ context.Context, _, _ string, _ time.Duration, groups []uint16) ([]rawhello.DeepProbeGroupResult, error) {
			mu.Lock()
			groupProbes += len(groups)
			mu.Unlock()
			out := make([]rawhello.DeepProbeGroupResult, len(groups))
			for i, g := range groups {
				out[i] = rawhello.DeepProbeGroupResult{GroupID: g, Outcome: rawhello.OutcomeAlert, AlertDesc: 40}
			}
			return out, nil
		},
		func(context.Context, string, string, time.Duration, bool) (TLS12ProbeResult, error) {
			mu.Lock()
			tls12Probes++
			mu.Unlock()
			return TLS12ProbeResult{AcceptedTLS12: true, CipherSuiteID: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				CipherSuiteName: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, nil
		})

	const maxProbes = 20
	ff, err := New().Scan(context.Background(), engines.ScanOptions{
		TLSTargets:         []string{"127.0.0.1:" + port},
		DeepProbe:          true,
		EnumerateGroups:    true,
		EnumerateSigAlgs:   true,
		MaxProbesPerTarget: maxProbes,
		TLSTimeout:         2,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if tls12Probes != 1 {
		t.Errorf("TLS 1.2 fallback probes = %d, want 1 (budget must reserve it)", tls12Probes)
	}
	// --deep-probe is a subset of --enumerate-groups: one pass, not two.
	if groupProbes != len(fullEnumGroups) {
		t.Errorf("group probes = %d, want %d (deep-probe must not re-probe enumerated groups)", groupProbes, len(fullEnumGroups))
	}
	total := 1 + groupProbes + int(atomic.LoadInt32(&sigConns)) + tls12Probes
	if total > maxProbes {
		t.Errorf("total probes = %d, exceeds MaxProbesPerTarget %d", total, maxProbes)
	}
	if total != maxProbes {
		t.Errorf("total probes = %d, want the full budget of %d to be used", total, maxProbes)
	}
	var sawFallback, sawTruncated bool
	for _, f := range ff {
		if strings.HasSuffix(f.Location.File, "#tls12-fallback") {
			sawFallback = true
		}
		if f.PartialInventory && strings.Contains(f.PartialInventoryReason, "PROBE_BUDGET_EXHAUSTED") {
			sawTruncated = true
		}
	}
	if !sawFallback {
		t.Error("no #tls12-fallback finding")
	}
	if !sawTruncated {
		t.Error("sig-alg pass was cut short but findings are not marked PROBE_BUDGET_EXHAUSTED")
	}
}

// TestGroupEnum_MalformedIsNotRejected: illegal_parameter answers must land in
// IndeterminateGroups, never in RejectedGroups.
func TestGroupEnum_MalformedIsNotRejected(t *testing.T) {
	got := classifyGroupResults([]rawhello.DeepProbeGroupResult{
		{GroupID: 0x001d, SelectedGroup: 0x001d, Outcome: rawhello.OutcomeAccepted},
		{GroupID: 0x11ec, Outcome: rawhello.OutcomeMalformed, AlertDesc: 47},
		{GroupID: 0x0200, Outcome: rawhello.OutcomeAlert, AlertDesc: 40},
	})
	if len(got.RejectedGroups) != 1 || got.RejectedGroups[0] != 0x0200 {
		t.Errorf("RejectedGroups = %#v, want [0x0200]", got.RejectedGroups)
	}
	if len(got.IndeterminateGroups) != 1 || got.IndeterminateGroups[0] != 0x11ec {
		t.Errorf("IndeterminateGroups = %#v, want [0x11ec]", got.IndeterminateGroups)
	}
}

func fallbackFinding(t *testing.T, suite uint16) findings.UnifiedFinding {
	t.Helper()
	ff := observationToFindings(ProbeResult{
		Target:               "example.com:443",
		TLSVersion:           tls.VersionTLS13,
		CipherSuiteID:        tls.TLS_AES_128_GCM_SHA256,
		CipherSuiteName:      "TLS_AES_128_GCM_SHA256",
		NegotiatedGroupID:    0x11EC,
		AcceptedTLS12:        true,
		TLS12CipherSuite:     suite,
		TLS12CipherSuiteName: tls.CipherSuiteName(suite),
	})
	for _, f := range ff {
		if strings.HasSuffix(f.Location.File, "#tls12-fallback") {
			return f
		}
	}
	t.Fatal("no #tls12-fallback finding")
	return findings.UnifiedFinding{}
}

// TestTLS12Fallback_Severity: accepting TLS 1.2 next to a PQC TLS 1.3 group is
// not an active-downgrade hole (RFC 8446 §4.1.3 sentinels), so it is medium;
// only a static-RSA suite, which has no forward secrecy at all, is high.
func TestTLS12Fallback_Severity(t *testing.T) {
	f := fallbackFinding(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
	if f.Severity != findings.SevMedium {
		t.Errorf("ECDHE fallback severity = %q, want medium", f.Severity)
	}
	if strings.Contains(strings.ToLower(f.Recommendation), "force") {
		t.Errorf("recommendation still claims a forced downgrade: %q", f.Recommendation)
	}
	if !strings.Contains(f.Recommendation, "TLS-1.2-only clients") {
		t.Errorf("recommendation does not describe the real exposure: %q", f.Recommendation)
	}
	f = fallbackFinding(t, tls.TLS_RSA_WITH_AES_128_GCM_SHA256)
	if f.Severity != findings.SevHigh {
		t.Errorf("static-RSA fallback severity = %q, want high", f.Severity)
	}
}

// TestCertChainFindings: every certificate the server presents is inventoried.
func TestCertChainFindings(t *testing.T) {
	notAfter := time.Date(2031, 5, 1, 0, 0, 0, 0, time.UTC)
	ff := observationToFindings(ProbeResult{
		Target:          "example.com:443",
		TLSVersion:      tls.VersionTLS13,
		CipherSuiteID:   tls.TLS_AES_128_GCM_SHA256,
		LeafCertKeyAlgo: "ECDSA", LeafCertKeySize: 256, LeafCertSigAlgo: "SHA256-RSA",
		CertChain: []CertInfo{
			{KeyAlgo: "ECDSA", KeySize: 256, SigAlgo: "SHA256-RSA", NotAfter: notAfter},
			{KeyAlgo: "RSA", KeySize: 4096, SigAlgo: "SHA384-RSA", NotAfter: notAfter, IsCA: true},
		},
	})
	keyFiles, sigFiles := map[string]findings.UnifiedFinding{}, map[string]findings.UnifiedFinding{}
	for _, f := range ff {
		file := f.Location.File[strings.Index(f.Location.File, "#"):]
		switch {
		case strings.HasPrefix(file, "#cert-sig"):
			sigFiles[file] = f
		case strings.HasPrefix(file, "#cert"):
			keyFiles[file] = f
		}
	}
	if len(keyFiles) != 2 || len(sigFiles) != 2 {
		t.Fatalf("got %d key and %d signature cert findings, want 2 and 2: %v %v", len(keyFiles), len(sigFiles), keyFiles, sigFiles)
	}
	// The leaf keeps its historical location so existing baselines still match.
	if _, ok := keyFiles["#cert"]; !ok {
		t.Error("leaf key finding is not at #cert")
	}
	inter, ok := keyFiles["#cert[1]"]
	if !ok {
		t.Fatalf("no #cert[1] finding: %v", keyFiles)
	}
	if inter.Algorithm.Name != "RSA" || inter.Algorithm.KeySize != 4096 {
		t.Errorf("#cert[1] = %+v, want RSA-4096", inter.Algorithm)
	}
	if !strings.Contains(inter.RawIdentifier, "notAfter=2031-05-01") {
		t.Errorf("#cert[1] RawIdentifier %q lacks notAfter", inter.RawIdentifier)
	}
	if s := sigFiles["#cert-sig[1]"]; s.Algorithm == nil || s.Algorithm.Name != "SHA384-RSA" {
		t.Errorf("#cert-sig[1] = %+v", s.Algorithm)
	}
}

// TestCertChainFindings_SelfSignedRootHasNoSigFinding: a trust anchor's
// self-signature is never verified, so it is not a cryptographic dependency.
func TestCertChainFindings_SelfSignedRootHasNoSigFinding(t *testing.T) {
	ff := observationToFindings(ProbeResult{
		Target: "example.com:443", TLSVersion: tls.VersionTLS13, CipherSuiteID: tls.TLS_AES_128_GCM_SHA256,
		CertChain: []CertInfo{
			{KeyAlgo: "ECDSA", KeySize: 256, SigAlgo: "SHA256-RSA"},
			{KeyAlgo: "RSA", KeySize: 2048, SigAlgo: "SHA1-RSA", IsCA: true, SelfSigned: true},
		},
	})
	for _, f := range ff {
		if strings.HasSuffix(f.Location.File, "#cert-sig[1]") {
			t.Errorf("self-signed root produced a signature finding: %+v", f.Algorithm)
		}
	}
}

// TestProbe_CapturesFullChain runs the real probe against an in-process server
// presenting leaf + intermediate.
func TestProbe_CapturesFullChain(t *testing.T) {
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
				c.(*tls.Conn).Handshake()                      //nolint:errcheck
			}(c)
		}
	}()

	res := probe(context.Background(), ln.Addr().String(), ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
	if res.Error != nil {
		t.Fatalf("probe: %v", res.Error)
	}
	if len(res.CertChain) != 2 {
		t.Fatalf("CertChain has %d entries, want 2", len(res.CertChain))
	}
	if res.CertChain[0].KeyAlgo != "ECDSA" || res.CertChain[1].KeyAlgo != "RSA" || !res.CertChain[1].SelfSigned {
		t.Errorf("CertChain = %+v", res.CertChain)
	}
	if res.CertChain[0].NotAfter.IsZero() {
		t.Error("leaf NotAfter not captured")
	}
	// Go's default client negotiates X25519MLKEM768 with a Go server: the
	// group is known, so the size heuristic must not be reported.
	for _, f := range observationToFindings(res) {
		if f.HandshakeVolumeClass != "" {
			t.Errorf("%s: HandshakeVolumeClass=%q although the negotiated group (0x%04x) is known",
				f.Location.File, f.HandshakeVolumeClass, f.NegotiatedGroup)
		}
		if f.HandshakeBytes == 0 {
			t.Errorf("%s: HandshakeBytes dropped", f.Location.File)
		}
	}
}

// TestVolumeClass_KeptWhenGroupUnknown: the size heuristic is the only signal
// when no named group was observed.
func TestVolumeClass_KeptWhenGroupUnknown(t *testing.T) {
	ff := observationToFindings(ProbeResult{
		Target: "example.com:443", TLSVersion: tls.VersionTLS12,
		CipherSuiteID:        tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		HandshakeVolumeClass: "classical", BytesIn: 3000, BytesOut: 500,
	})
	if len(ff) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range ff {
		if f.HandshakeVolumeClass != "classical" {
			t.Errorf("%s: HandshakeVolumeClass=%q, want classical", f.Location.File, f.HandshakeVolumeClass)
		}
	}
}

// TestExtractKeyInfo_PQCKeyNamedFromSPKIOID: a subject key crypto/x509 cannot
// parse must be named from its SPKI OID, never "0" (the String() of the
// unknown enum value), which the classifier treats as an unrecognised and
// therefore vulnerable signature algorithm.
func TestExtractKeyInfo_PQCKeyNamedFromSPKIOID(t *testing.T) {
	// SubjectPublicKeyInfo { AlgorithmIdentifier { id-ml-dsa-65 }, BIT STRING }
	spki := []byte{
		0x30, 0x13,
		0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
		0x03, 0x04, 0x00, 0x01, 0x02, 0x03,
	}
	name, _ := extractKeyInfo(&x509.Certificate{RawSubjectPublicKeyInfo: spki})
	if name != "mldsa65" {
		t.Errorf("extractKeyInfo = %q, want mldsa65", name)
	}
	name, _ = extractKeyInfo(&x509.Certificate{})
	if name == "0" || name == "" {
		t.Errorf("extractKeyInfo with no SPKI = %q, want a non-numeric placeholder", name)
	}
}

// TestTLS12Fallback_MigrationTarget: the fallback finding names what to
// migrate to — TLS 1.3 only, with the hybrid ML-KEM group — whatever TLS 1.2
// suite the server picked.
func TestTLS12Fallback_MigrationTarget(t *testing.T) {
	tests := []struct {
		name         string
		suite        uint16
		wantSeverity findings.Severity
	}{
		{"ecdhe-rsa", tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, findings.SevMedium},
		{"ecdhe-ecdsa", tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, findings.SevMedium},
		{"static-rsa", tls.TLS_RSA_WITH_AES_128_GCM_SHA256, findings.SevHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := fallbackFinding(t, tt.suite)
			if f.TargetAlgorithm != "X25519MLKEM768" || f.TargetStandard != "FIPS 203" {
				t.Errorf("target = %q (%q), want X25519MLKEM768 (FIPS 203)", f.TargetAlgorithm, f.TargetStandard)
			}
			if f.Severity != tt.wantSeverity || f.QuantumRisk != findings.QRVulnerable || f.HNDLRisk != "immediate" {
				t.Errorf("got %q/%q/%q, want %q/quantum-vulnerable/immediate", f.Severity, f.QuantumRisk, f.HNDLRisk, tt.wantSeverity)
			}
			for _, want := range []string{"Disable TLS 1.2", "TLS 1.3 with a hybrid ML-KEM group (X25519MLKEM768)", tls.CipherSuiteName(tt.suite)} {
				if !strings.Contains(f.Recommendation, want) {
					t.Errorf("recommendation lacks %q: %q", want, f.Recommendation)
				}
			}
			// The engine and the generic classifier must agree on the target,
			// or the orchestrator drops the engine's suite-specific verdict.
			c := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, 0)
			if c.TargetAlgorithm != f.TargetAlgorithm || c.TargetStandard != f.TargetStandard || string(c.Risk) != string(f.QuantumRisk) {
				t.Errorf("classifier says %s -> %q (%q), engine says %s -> %q (%q)",
					c.Risk, c.TargetAlgorithm, c.TargetStandard, f.QuantumRisk, f.TargetAlgorithm, f.TargetStandard)
			}
		})
	}
}
