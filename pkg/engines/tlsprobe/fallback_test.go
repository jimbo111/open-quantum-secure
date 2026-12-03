package tlsprobe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe/rawhello"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// fakeTLS13Server is a raw TCP server that reads one ClientHello — from
// crypto/tls or from rawhello — and answers the way a TLS 1.3 server does up
// to the point where encryption starts: a ServerHello, a HelloRetryRequest,
// or a fatal handshake_failure alert.
type fakeTLS13Server struct {
	// accept decides from the offered signature_algorithms whether the
	// server has a usable certificate. nil = never.
	accept func(sigAlgs []uint16) bool
	// groups is the server's group preference; the first one the client
	// supports is selected (HRR when the client sent no share for it).
	groups []uint16
	cipher uint16
	// tls12 makes the ServerHello omit supported_versions (a TLS 1.2 reply).
	tls12 bool

	conns atomic.Int32
}

// certFor returns an accept func for a server whose certificates work with
// exactly the given signature schemes.
func certFor(schemes ...uint16) func([]uint16) bool {
	return func(offered []uint16) bool {
		for _, o := range offered {
			for _, s := range schemes {
				if o == s {
					return true
				}
			}
		}
		return false
	}
}

func (s *fakeTLS13Server) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func() {
				defer c.Close()
				s.handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func (s *fakeTLS13Server) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x16 {
		return
	}
	payload := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	if _, err := io.ReadFull(c, payload); err != nil {
		return
	}
	sigAlgs, groups, shares, ok := parseTestClientHello(payload)
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40}
	if !ok || s.accept == nil || !s.accept(sigAlgs) {
		c.Write(alert) //nolint:errcheck
		return
	}
	for _, g := range s.groups {
		if !containsU16(groups, g) {
			continue
		}
		c.Write(testServerHello(g, s.cipher, !containsU16(shares, g), !s.tls12)) //nolint:errcheck
		// Hold the connection briefly, as a server waiting for the client
		// Finished would.
		io.Copy(io.Discard, c) //nolint:errcheck
		return
	}
	c.Write(alert) //nolint:errcheck
}

func containsU16(s []uint16, v uint16) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// parseTestClientHello extracts signature_algorithms, supported_groups and
// the key_share groups from a ClientHello handshake message.
func parseTestClientHello(msg []byte) (sigAlgs, groups, shares []uint16, ok bool) {
	if len(msg) < 4+2+32+1 || msg[0] != 0x01 {
		return nil, nil, nil, false
	}
	b := msg[4+2+32:]
	skip := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(b[i])
		}
		if len(b) < lenBytes+n {
			return false
		}
		b = b[lenBytes+n:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) || len(b) < 2 { // session_id, suites, compression
		return nil, nil, nil, false
	}
	b = b[2:]
	u16list := func(d []byte) []uint16 {
		var out []uint16
		for i := 2; i+2 <= len(d); i += 2 {
			out = append(out, binary.BigEndian.Uint16(d[i:]))
		}
		return out
	}
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b)
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return nil, nil, nil, false
		}
		d := b[4 : 4+n]
		b = b[4+n:]
		switch typ {
		case 0x000d:
			sigAlgs = u16list(d)
		case 0x000a:
			groups = u16list(d)
		case 0x0033:
			for i := 2; i+4 <= len(d); {
				shares = append(shares, binary.BigEndian.Uint16(d[i:]))
				i += 4 + int(binary.BigEndian.Uint16(d[i+2:]))
			}
		}
	}
	return sigAlgs, groups, shares, true
}

// testServerHello builds a ServerHello (or HelloRetryRequest) record.
func testServerHello(group, cipher uint16, hrr, withVersion bool) []byte {
	var exts []byte
	if withVersion {
		exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	}
	if hrr {
		exts = append(exts, 0x00, 0x33, 0x00, 0x02, byte(group>>8), byte(group))
	} else {
		exts = append(exts, 0x00, 0x33, 0x00, 0x05, byte(group>>8), byte(group), 0x00, 0x01, 0x42)
	}
	random := make([]byte, 32)
	random[0] = 0x42
	if hrr {
		copy(random, rawhello.HRRMagic[:])
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00, byte(cipher>>8), byte(cipher), 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	msg := append([]byte{0x02, 0x00, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

func findingAt(ff []findings.UnifiedFinding, suffix string) *findings.UnifiedFinding {
	for i := range ff {
		if strings.HasSuffix(ff[i].Location.File, suffix) {
			return &ff[i]
		}
	}
	return nil
}

// TestProbe_MLDSAFallback: a server whose only certificate is ML-DSA-65
// rejects crypto/tls (no ML-DSA signature scheme offered). The probe must
// fall back to raw ClientHellos and report the parameter set, the group and
// the cipher suite instead of an unreachable target.
func TestProbe_MLDSAFallback(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(0x0905), groups: []uint16{0x11ec, 0x001d}, cipher: 0x1302}
	addr := srv.start(t)

	r := probe(context.Background(), addr, ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
	if r.Error != nil {
		t.Fatalf("probe error: %v", r.Error)
	}
	if !r.RawFallback || !strings.Contains(r.RawFallbackCause, "handshake failure") {
		t.Fatalf("RawFallback=%v cause=%q", r.RawFallback, r.RawFallbackCause)
	}
	if r.TLSVersion != 0x0304 || r.CipherSuiteID != 0x1302 || r.CipherSuiteName != "TLS_AES_256_GCM_SHA384" || r.NegotiatedGroupID != 0x11ec {
		t.Errorf("version=%#x cipher=%#x (%s) group=%#x", r.TLSVersion, r.CipherSuiteID, r.CipherSuiteName, r.NegotiatedGroupID)
	}
	if len(r.FallbackSigSchemes) != 1 || r.FallbackSigSchemes[0] != 0x0905 {
		t.Errorf("FallbackSigSchemes = %#x, want [0x0905]", r.FallbackSigSchemes)
	}
	// wide hello + 3 ML-DSA schemes + control; the stdlib handshake is the +1.
	if r.ExtraProbes != 5 {
		t.Errorf("ExtraProbes = %d, want 5", r.ExtraProbes)
	}
	if got := int(srv.conns.Load()); got != 1+r.ExtraProbes {
		t.Errorf("server saw %d connections, probe accounts for %d", got, 1+r.ExtraProbes)
	}
	if len(r.CertChain) != 0 || r.LeafCertKeyAlgo != "" || r.Verified {
		t.Errorf("no certificate was observed, got chain=%v leaf=%q verified=%v", r.CertChain, r.LeafCertKeyAlgo, r.Verified)
	}

	ff := observationToFindings(r)
	sig := findingAt(ff, "#sig")
	if sig == nil || sig.Algorithm.Name != "ML-DSA-65" || sig.Algorithm.Primitive != "signature" {
		t.Fatalf("#sig finding = %+v", sig)
	}
	if c := quantum.ClassifyAlgorithm(sig.Algorithm.Name, sig.Algorithm.Primitive, 0); c.Risk != quantum.RiskSafe {
		t.Errorf("ML-DSA-65 classified %q, want quantum-safe", c.Risk)
	}
	if want := "signature:ML-DSA-65|TLS_AES_256_GCM_SHA384|" + addr; sig.RawIdentifier != want {
		t.Errorf("RawIdentifier = %q, want %q", sig.RawIdentifier, want)
	}
	if len(sig.SupportedSigAlgs) != 1 || sig.SupportedSigAlgs[0] != 0x0905 {
		t.Errorf("sig SupportedSigAlgs = %#x", sig.SupportedSigAlgs)
	}
	if kex := findingAt(ff, "#kex"); kex == nil || kex.Algorithm.Name != "X25519MLKEM768" || !kex.PQCPresent {
		t.Errorf("#kex finding = %+v", kex)
	}
	if sym := findingAt(ff, "#sym"); sym == nil || sym.Algorithm.Name != "AES" || sym.Algorithm.KeySize != 256 {
		t.Errorf("#sym finding = %+v", sym)
	}
	keys := map[string]bool{}
	for _, f := range ff {
		if strings.Contains(f.Location.File, "#cert") {
			t.Errorf("certificate finding %q emitted without an observed certificate", f.Location.File)
		}
		if !f.PartialInventory || f.PartialInventoryReason != fallbackPartialReason {
			t.Errorf("%s: partial=%v reason=%q", f.Location.File, f.PartialInventory, f.PartialInventoryReason)
		}
		if keys[f.DedupeKey()] {
			t.Errorf("duplicate dedupe key %q", f.DedupeKey())
		}
		keys[f.DedupeKey()] = true
	}
}

// TestScan_MLDSAFallback_NotUnreachable runs the same server through
// Engine.Scan with default options: findings, no "all targets unreachable".
func TestScan_MLDSAFallback_NotUnreachable(t *testing.T) {
	for scheme, want := range map[uint16]string{0x0904: "ML-DSA-44", 0x0905: "ML-DSA-65", 0x0906: "ML-DSA-87"} {
		srv := &fakeTLS13Server{accept: certFor(scheme), groups: []uint16{0x11ec}, cipher: 0x1302}
		addr := srv.start(t)
		ff, err := New().Scan(context.Background(), engines.ScanOptions{TLSTargets: []string{addr}, TLSInsecure: true})
		if err != nil {
			t.Fatalf("%s: Scan: %v", want, err)
		}
		if sig := findingAt(ff, "#sig"); sig == nil || sig.Algorithm.Name != want {
			t.Errorf("%s: #sig finding = %+v", want, sig)
		}
		// 1 stdlib + 5 fallback + 1 TLS 1.2 downgrade check (PQC group).
		if got := srv.conns.Load(); got != 7 {
			t.Errorf("%s: %d connections, want 7", want, got)
		}
	}
}

// TestProbe_Fallback_MultipleMLDSACerts: every accepted parameter set is reported.
func TestProbe_Fallback_MultipleMLDSACerts(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(0x0904, 0x0906), groups: []uint16{0x001d}, cipher: 0x1301}
	r := probe(context.Background(), srv.start(t), ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
	if r.Error != nil || len(r.FallbackSigSchemes) != 2 {
		t.Fatalf("err=%v schemes=%#x", r.Error, r.FallbackSigSchemes)
	}
	var names []string
	for _, f := range observationToFindings(r) {
		if strings.HasSuffix(f.Location.File, "#sig") {
			names = append(names, f.Algorithm.Name)
		}
	}
	if strings.Join(names, ",") != "ML-DSA-44,ML-DSA-87" {
		t.Errorf("sig findings = %v", names)
	}
	if kex := findingAt(observationToFindings(r), "#kex"); kex == nil || kex.Algorithm.Name != "ECDHE" || kex.NegotiatedGroup != 0x001d {
		t.Errorf("#kex = %+v", kex)
	}
}

// TestProbe_Fallback_ClassicalSchemeGoLacks: Ed448 is classical but not
// offered by crypto/tls either; the fallback names it after the ML-DSA
// schemes come back rejected.
func TestProbe_Fallback_ClassicalSchemeGoLacks(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(0x0808), groups: []uint16{0x001d}, cipher: 0x1303}
	r := probe(context.Background(), srv.start(t), ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
	if r.Error != nil {
		t.Fatal(r.Error)
	}
	if len(r.FallbackSigSchemes) != 1 || r.FallbackSigSchemes[0] != 0x0808 {
		t.Fatalf("schemes = %#x", r.FallbackSigSchemes)
	}
	if r.ExtraProbes != 1+3+4+1 || r.ExtraProbes > maxFallbackProbes {
		t.Errorf("ExtraProbes = %d", r.ExtraProbes)
	}
	sig := findingAt(observationToFindings(r), "#sig")
	if sig == nil || sig.Algorithm.Name != "Ed448" {
		t.Fatalf("#sig = %+v", sig)
	}
	if c := quantum.ClassifyAlgorithm("Ed448", "signature", 0); c.Risk != quantum.RiskVulnerable {
		t.Errorf("Ed448 classified %q", c.Risk)
	}
}

// TestProbe_Fallback_ControlRejectsLaxServer: a server that answers any
// single-scheme hello (it does not really select on signature_algorithms)
// must not be reported as ML-DSA-authenticated.
func TestProbe_Fallback_ControlRejectsLaxServer(t *testing.T) {
	srv := &fakeTLS13Server{
		accept: func(offered []uint16) bool { return len(offered) == 1 || containsU16(offered, 0x0905) },
		groups: []uint16{0x11ec}, cipher: 0x1302,
	}
	r := probe(context.Background(), srv.start(t), ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
	if r.Error != nil || !r.RawFallback {
		t.Fatalf("err=%v fallback=%v", r.Error, r.RawFallback)
	}
	if len(r.FallbackSigSchemes) != 0 || !r.FallbackSigInconclusive {
		t.Errorf("schemes=%#x inconclusive=%v", r.FallbackSigSchemes, r.FallbackSigInconclusive)
	}
	ff := observationToFindings(r)
	if findingAt(ff, "#sig") != nil {
		t.Error("sig finding emitted for a server that accepted the control scheme")
	}
	if findingAt(ff, "#kex") == nil {
		t.Error("kex finding missing")
	}
	if !strings.Contains(describeFallback(r), "inconclusive") {
		t.Errorf("describeFallback = %q", describeFallback(r))
	}
}

// TestProbe_Fallback_HRR: the server prefers a group no share was sent for;
// the fallback follows the HelloRetryRequest and reports that group.
func TestProbe_Fallback_HRR(t *testing.T) {
	srv := &fakeTLS13Server{accept: certFor(0x0906), groups: []uint16{0x0018}, cipher: 0x1302}
	r := probe(context.Background(), srv.start(t), ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
	if r.Error != nil {
		t.Fatal(r.Error)
	}
	if r.NegotiatedGroupID != 0x0018 || len(r.FallbackSigSchemes) != 1 || r.FallbackSigSchemes[0] != 0x0906 {
		t.Errorf("group=%#x schemes=%#x", r.NegotiatedGroupID, r.FallbackSigSchemes)
	}
	if r.ExtraProbes != 6 { // wide + retry + 3 + control
		t.Errorf("ExtraProbes = %d, want 6", r.ExtraProbes)
	}
}

// TestProbe_Fallback_StillFails: a server that rejects the raw hellos too
// stays a failed target and keeps the original handshake error.
func TestProbe_Fallback_StillFails(t *testing.T) {
	for name, srv := range map[string]*fakeTLS13Server{
		"alert":  {},
		"tls1.2": {accept: certFor(0x0905), groups: []uint16{0x001d}, cipher: 0xc02f, tls12: true},
	} {
		addr := srv.start(t)
		r := probe(context.Background(), addr, ProbeOpts{Insecure: true, Timeout: 5 * time.Second})
		if r.Error == nil || r.RawFallback || !strings.Contains(r.Error.Error(), "handshake failure") {
			t.Errorf("%s: err=%v fallback=%v", name, r.Error, r.RawFallback)
		}
		if r.ExtraProbes != 1 {
			t.Errorf("%s: ExtraProbes = %d, want 1 (the wide hello)", name, r.ExtraProbes)
		}
		if _, err := New().Scan(context.Background(), engines.ScanOptions{TLSTargets: []string{addr}, TLSInsecure: true}); err == nil ||
			!strings.Contains(err.Error(), "unreachable") {
			t.Errorf("%s: Scan err = %v, want all-unreachable", name, err)
		}
	}
}

// TestProbe_NoFallbackOnTransportError: the fallback is for TLS-level aborts
// only. A peer that just closes the connection, or is not TLS at all, must
// not be probed again.
func TestProbe_NoFallbackOnTransportError(t *testing.T) {
	orig := rawFallbackFn
	t.Cleanup(func() { rawFallbackFn = orig })
	var calls atomic.Int32
	rawFallbackFn = func(ctx context.Context, addr, sni string, timeout time.Duration) (fallbackResult, bool) {
		calls.Add(1)
		return orig(ctx, addr, sni, timeout)
	}
	for name, reply := range map[string][]byte{"close": nil, "not-tls": []byte("HTTP/1.1 400 Bad Request\r\n\r\n")} {
		addr := newGroupEnumLocalServer(t, func(c net.Conn) {
			buf := make([]byte, 4096)
			c.Read(buf) //nolint:errcheck
			if reply != nil {
				c.Write(reply) //nolint:errcheck
			}
		})
		r := probe(context.Background(), addr, ProbeOpts{Insecure: true, Timeout: 2 * time.Second})
		if r.Error == nil {
			t.Errorf("%s: expected a handshake error", name)
		}
		if calls.Load() != 0 {
			t.Errorf("%s: raw fallback ran for a non-TLS failure (%v)", name, r.Error)
		}
	}
}

// TestRawFallback_Guards: hostname addresses are refused (no DNS from the raw
// path) and a cancelled context opens no connection.
func TestRawFallback_Guards(t *testing.T) {
	if _, ok := rawFallback(context.Background(), "example.com:443", "example.com", time.Second); ok {
		t.Error("rawFallback accepted a hostname address")
	}
	srv := &fakeTLS13Server{accept: certFor(0x0905), groups: []uint16{0x001d}, cipher: 0x1301}
	addr := srv.start(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := rawFallback(ctx, addr, "", time.Second); ok {
		t.Error("rawFallback succeeded on a cancelled context")
	}
	if n := srv.conns.Load(); n != 0 {
		t.Errorf("%d connections opened on a cancelled context", n)
	}
	if fallbackSNI("192.0.2.1") != "" || fallbackSNI("::1") != "" || fallbackSNI("example.com") != "example.com" {
		t.Error("fallbackSNI: IP literals must not be sent as server_name")
	}
	if fallbackBudget(time.Second) != 3*time.Second || fallbackBudget(time.Minute) != 60*time.Second {
		t.Error("fallbackBudget bounds")
	}
}

// TestFallback_ChargedToProbeBudget: connections spent by the fallback count
// against MaxProbesPerTarget in the follow-up phases.
func TestFallback_ChargedToProbeBudget(t *testing.T) {
	var probed int
	stubPhases(t,
		func(_ context.Context, target string, _ ProbeOpts) ProbeResult {
			r := pqcStubProbe(context.Background(), target, ProbeOpts{})
			r.RawFallback, r.ExtraProbes = true, 5
			return r
		},
		func(_ context.Context, _, _ string, _ time.Duration, groups []uint16) ([]rawhello.DeepProbeGroupResult, error) {
			probed = len(groups)
			out := make([]rawhello.DeepProbeGroupResult, len(groups))
			for i, g := range groups {
				out[i] = rawhello.DeepProbeGroupResult{GroupID: g, SelectedGroup: g, Outcome: rawhello.OutcomeAccepted}
			}
			return out, nil
		}, nil)
	ff, err := New().Scan(context.Background(), engines.ScanOptions{
		TLSTargets: []string{"a.test:443"}, EnumerateGroups: true, SkipTLS12Fallback: true, MaxProbesPerTarget: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if probed != 10-1-5 {
		t.Errorf("group probes = %d, want 4 (10 budget - 1 handshake - 5 fallback)", probed)
	}
	kex := findingAt(ff, "#kex")
	if kex == nil || !strings.Contains(kex.PartialInventoryReason, "PROBE_BUDGET_EXHAUSTED") ||
		!strings.HasPrefix(kex.PartialInventoryReason, fallbackPartialReason) {
		t.Errorf("kex = %+v", kex)
	}
}

// TestFallback_ECHReasonStaysPrefix: the ct-lookup chain matches
// PartialInventoryReason by the "ECH_ENABLED" prefix.
func TestFallback_ECHReasonStaysPrefix(t *testing.T) {
	r := pqcStubProbe(context.Background(), "a.test:443", ProbeOpts{})
	r.RawFallback, r.ECHDetected = true, true
	r.FallbackSigSchemes = []uint16{0x0809, 0x080a, 0x0905, 0x1234}
	ff := observationToFindings(r)
	n := 0
	for _, f := range ff {
		if f.PartialInventoryReason != "ECH_ENABLED+"+fallbackPartialReason {
			t.Errorf("%s reason = %q", f.Location.File, f.PartialInventoryReason)
		}
		if strings.HasSuffix(f.Location.File, "#sig") {
			n++
			if f.Algorithm.Name == "RSASSA-PSS" && len(f.SupportedSigAlgs) != 2 {
				t.Errorf("RSASSA-PSS schemes = %#x", f.SupportedSigAlgs)
			}
		}
	}
	if n != 2 { // RSASSA-PSS once, ML-DSA-65 once, unknown 0x1234 dropped
		t.Errorf("%d sig findings, want 2", n)
	}
}

// TestSigSchemeAlgorithms_Classified: every scheme the fallback can report
// maps to a name the classifier rates, ML-DSA as quantum-safe.
func TestSigSchemeAlgorithms_Classified(t *testing.T) {
	for _, s := range append(append([]uint16(nil), fallbackPQSigAlgs...), fallbackClassicalSigAlgs...) {
		name, ok := sigSchemeAlgorithms[s]
		if !ok {
			t.Errorf("scheme %#04x has no algorithm name", s)
			continue
		}
		c := quantum.ClassifyAlgorithm(name, "signature", 0)
		wantSafe := strings.HasPrefix(name, "ML-DSA")
		if wantSafe && c.Risk != quantum.RiskSafe || !wantSafe && c.Risk != quantum.RiskVulnerable {
			t.Errorf("%s (%s) classified %q", name, TLSSignatureSchemeName(s), c.Risk)
		}
		if !containsU16(fullSigAlgList, s) {
			t.Errorf("scheme %#04x missing from --enumerate-sigalgs list", s)
		}
	}
	if TLSSignatureSchemeName(0x0904) != "mldsa44" || TLSSignatureSchemeName(0x0905) != "mldsa65" || TLSSignatureSchemeName(0x0906) != "mldsa87" {
		t.Error("ML-DSA scheme names")
	}
}
