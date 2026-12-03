package rawhello

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// startRealTLSServer starts an in-process crypto/tls server on 127.0.0.1 with
// a freshly generated ECDSA P-256 certificate. Unlike the mock servers used by
// the other tests in this package, a real TLS stack validates the key_share
// contents (FIPS 203 §7.2 modulus check, on-curve check), so these tests fail
// if the probe sends anything other than well-formed key material.
func startRealTLSServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestDeepProbe_RealServer_DefaultCurves is the regression test for the
// random-key-share bug: a stock Go server supports X25519, the NIST curves and
// X25519MLKEM768, and must be reported as accepting all of them.
func TestDeepProbe_RealServer_DefaultCurves(t *testing.T) {
	addr := startRealTLSServer(t, nil)
	groups := []uint16{0x001d, 0x0017, 0x0018, 0x0019, 0x11ec, 0x0200}
	res, err := DeepProbe(context.Background(), addr, "localhost", 5*time.Second, groups)
	if err != nil {
		t.Fatalf("DeepProbe: %v", err)
	}
	if len(res) != len(groups) {
		t.Fatalf("got %d results, want %d", len(res), len(groups))
	}
	for _, r := range res {
		switch r.GroupID {
		case 0x001d, 0x0017, 0x0018, 0x0019, 0x11ec:
			if r.Outcome != OutcomeAccepted {
				t.Errorf("group 0x%04x: outcome=%s alert=%d err=%v, want accepted", r.GroupID, r.Outcome, r.AlertDesc, r.Err)
			}
			if r.SelectedGroup != r.GroupID {
				t.Errorf("group 0x%04x: SelectedGroup=0x%04x", r.GroupID, r.SelectedGroup)
			}
		case 0x0200:
			// Go does not implement ML-KEM-512 as a TLS group: a genuine
			// "unsupported" answer is handshake_failure(40), never
			// illegal_parameter(47).
			if r.Outcome != OutcomeAlert || r.AlertDesc != 40 {
				t.Errorf("group 0x0200: outcome=%s alert=%d err=%v, want alert 40", r.Outcome, r.AlertDesc, r.Err)
			}
		}
	}
}

// TestDeepProbe_RealServer_ClassicalOnly verifies that a server without the
// hybrid group answers handshake_failure(40) — a real rejection — rather than
// illegal_parameter(47), which would mean our key share was malformed.
func TestDeepProbe_RealServer_ClassicalOnly(t *testing.T) {
	addr := startRealTLSServer(t, []tls.CurveID{tls.X25519})
	res, err := DeepProbe(context.Background(), addr, "localhost", 5*time.Second, []uint16{0x11ec, 0x001d})
	if err != nil {
		t.Fatalf("DeepProbe: %v", err)
	}
	if res[0].Outcome != OutcomeAlert || res[0].AlertDesc != 40 {
		t.Errorf("0x11ec: outcome=%s alert=%d err=%v, want alert 40", res[0].Outcome, res[0].AlertDesc, res[0].Err)
	}
	if res[1].Outcome != OutcomeAccepted {
		t.Errorf("0x001d: outcome=%s, want accepted", res[1].Outcome)
	}
}

// TestProbeKeyShare_ValidKeyMaterial checks every generated share against the
// same validation a server performs.
func TestProbeKeyShare_ValidKeyMaterial(t *testing.T) {
	share := func(g uint16) []byte {
		t.Helper()
		ks, err := ProbeKeyShare(g)
		if err != nil {
			t.Fatalf("ProbeKeyShare(0x%04x): %v", g, err)
		}
		return ks.PublicKey
	}
	ecdhOK := func(name string, c ecdh.Curve, b []byte) {
		t.Helper()
		if _, err := c.NewPublicKey(b); err != nil {
			t.Errorf("%s: invalid ECDH share: %v", name, err)
		}
	}
	ek768 := func(name string, b []byte) {
		t.Helper()
		if _, err := mlkem.NewEncapsulationKey768(b); err != nil {
			t.Errorf("%s: invalid ML-KEM-768 encapsulation key: %v", name, err)
		}
	}
	ek1024 := func(name string, b []byte) {
		t.Helper()
		if _, err := mlkem.NewEncapsulationKey1024(b); err != nil {
			t.Errorf("%s: invalid ML-KEM-1024 encapsulation key: %v", name, err)
		}
	}

	ecdhOK("x25519", ecdh.X25519(), share(0x001d))
	ecdhOK("secp256r1", ecdh.P256(), share(0x0017))
	ecdhOK("secp384r1", ecdh.P384(), share(0x0018))
	ecdhOK("secp521r1", ecdh.P521(), share(0x0019))
	ek768("mlkem768", share(0x0201))
	ek1024("mlkem1024", share(0x0202))

	// RFC 10024 hybrids: X25519MLKEM768 is ML-KEM first; the NIST-curve
	// hybrids are ECDH first.
	h := share(0x11ec)
	ek768("x25519mlkem768/mlkem", h[:1184])
	ecdhOK("x25519mlkem768/x25519", ecdh.X25519(), h[1184:])
	h = share(0x11eb)
	ecdhOK("secp256r1mlkem768/p256", ecdh.P256(), h[:65])
	ek768("secp256r1mlkem768/mlkem", h[65:])
	h = share(0x11ed)
	ecdhOK("secp384r1mlkem1024/p384", ecdh.P384(), h[:97])
	ek1024("secp384r1mlkem1024/mlkem", h[97:])

	// Draft Kyber hybrids are ECDH first; Kyber768 round-3 encapsulation keys
	// share the ML-KEM-768 encoding, so the same modulus check applies.
	h = share(0x6399)
	ecdhOK("x25519kyber768/x25519", ecdh.X25519(), h[:32])
	ek768("x25519kyber768/kyber", h[32:])
	h = share(0x639a)
	ecdhOK("secp256r1kyber768/p256", ecdh.P256(), h[:65])
	ek768("secp256r1kyber768/kyber", h[65:])

	// curveSM2MLKEM768: the SM2 share must be an uncompressed on-curve point.
	h = share(0x11ee)
	if len(h) != 65+1184 || h[0] != 0x04 {
		t.Fatalf("curveSM2MLKEM768: len=%d prefix=%#x", len(h), h[0])
	}
	if !sm2OnCurve(new(big.Int).SetBytes(h[1:33]), new(big.Int).SetBytes(h[33:65])) {
		t.Error("curveSM2MLKEM768: SM2 share is not on the curve")
	}
	ek768("curveSM2MLKEM768/mlkem", h[65:])
}

// TestSM2Params_GeneratorOnCurve guards the hard-coded SM2 domain parameters:
// the standard base point (GB/T 32918.5) must satisfy the curve equation.
func TestSM2Params_GeneratorOnCurve(t *testing.T) {
	gx, _ := new(big.Int).SetString("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7", 16)
	gy, _ := new(big.Int).SetString("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0", 16)
	if !sm2OnCurve(gx, gy) {
		t.Fatal("SM2 base point does not satisfy the hard-coded curve equation")
	}
}

// TestProbeKeyShare_MLKEM512Coefficients verifies the FIPS 203 §7.2 modulus
// check for ML-KEM-512 (not available in crypto/mlkem): every 12-bit
// coefficient of the 768-byte t-hat encoding must be < q = 3329.
func TestProbeKeyShare_MLKEM512Coefficients(t *testing.T) {
	ks, err := ProbeKeyShare(0x0200)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.PublicKey) != 800 {
		t.Fatalf("len = %d, want 800", len(ks.PublicKey))
	}
	enc := ks.PublicKey[:768]
	for i := 0; i+3 <= len(enc); i += 3 {
		c0 := uint16(enc[i]) | uint16(enc[i+1]&0x0f)<<8
		c1 := uint16(enc[i+1]>>4) | uint16(enc[i+2])<<4
		if c0 >= 3329 || c1 >= 3329 {
			t.Fatalf("coefficient pair at byte %d out of range: %d, %d", i, c0, c1)
		}
	}
}

// TestProbeKeyShare_ReturnsCopy ensures callers cannot corrupt the cached share.
func TestProbeKeyShare_ReturnsCopy(t *testing.T) {
	a, _ := ProbeKeyShare(0x001d)
	a.PublicKey[0] ^= 0xff
	b, _ := ProbeKeyShare(0x001d)
	if a.PublicKey[0] == b.PublicKey[0] {
		t.Error("mutating a returned share altered the cached value")
	}
}

// TestProbeGroup_MalformedAlertsAreNotRejections: illegal_parameter(47) and
// decode_error(50) mean the server disliked our ClientHello, not that it lacks
// the group. They must not be reported as OutcomeAlert (= "rejected").
func TestProbeGroup_MalformedAlertsAreNotRejections(t *testing.T) {
	for _, tc := range []struct {
		desc uint8
		want GroupOutcome
	}{
		{40, OutcomeAlert},
		{47, OutcomeMalformed},
		{50, OutcomeMalformed},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func(desc uint8) {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte{RecordTypeAlert, 0x03, 0x03, 0x00, 0x02, 0x02, desc})
		}(tc.desc)
		res, _ := DeepProbe(context.Background(), ln.Addr().String(), "", 2*time.Second, []uint16{0x001d})
		ln.Close()
		if len(res) != 1 || res[0].Outcome != tc.want || res[0].AlertDesc != tc.desc {
			t.Errorf("alert %d: got %+v, want outcome %s", tc.desc, res, tc.want)
		}
	}
}
