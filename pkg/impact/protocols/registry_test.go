package protocols

import "testing"

func TestAll_ReturnsEight(t *testing.T) {
	all := All()
	if len(all) != 8 {
		t.Errorf("All() returned %d protocols, want 8", len(all))
	}
}

func TestAll_IsACopy(t *testing.T) {
	a := All()
	b := All()
	a[0].Name = "MODIFIED"
	if b[0].Name == "MODIFIED" {
		t.Error("All() returned a shared slice (not a copy)")
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		input     string
		wantName  string
		wantMax   int
		wantHard  bool
		wantFound bool
	}{
		{"JWT", "JWT", 4096, true, true},
		{"TLS", "TLS", 14600, false, true},
		{"gRPC", "gRPC", 8192, false, true},
		{"X.509", "X.509", 14600, false, true},
		{"DTLS", "DTLS", 1500, false, true},
		{"SSH", "SSH", 35000, true, true},
		{"OCSP", "OCSP", 2048, false, true},
		{"S/MIME", "S/MIME", 51200, false, true},
		// case-insensitive
		{"jwt", "JWT", 4096, true, true},
		{"tls", "TLS", 14600, false, true},
		{"grpc", "gRPC", 8192, false, true},
		// unknown
		{"MQTT", "", 0, false, false},
		{"", "", 0, false, false},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, ok := Lookup(tc.input)
			if ok != tc.wantFound {
				t.Fatalf("Lookup(%q) ok=%v want %v", tc.input, ok, tc.wantFound)
			}
			if !ok {
				return
			}
			if got.Name != tc.wantName {
				t.Errorf("Name=%q want %q", got.Name, tc.wantName)
			}
			if got.MaxBytes != tc.wantMax {
				t.Errorf("MaxBytes=%d want %d", got.MaxBytes, tc.wantMax)
			}
			if got.HardLimit != tc.wantHard {
				t.Errorf("HardLimit=%v want %v", got.HardLimit, tc.wantHard)
			}
		})
	}
}

func checkFor(t *testing.T, protocol string, kind ArtifactKind) ProtocolConstraint {
	t.Helper()
	for _, c := range Checks(protocol) {
		if c.Artifact == kind {
			return c
		}
	}
	t.Fatalf("no %q check registered for %s", kind, protocol)
	return ProtocolConstraint{}
}

// A 2-certificate ML-DSA-87 chain overflows the TCP initial congestion
// window; that costs a round trip but does not break TLS.
func TestTLS_CertChain_MLDSA87_SoftViolation(t *testing.T) {
	c := checkFor(t, "TLS", ArtifactCertChain)
	if c.HardLimit {
		t.Error("TLS certificate-chain limit must be soft")
	}
	tests := []struct {
		name     string
		s        Sizes
		wantOver bool
	}{
		{"ML-DSA-87", Sizes{PublicKey: 2592, Signature: 4627}, true},
		{"ML-DSA-65", Sizes{PublicKey: 1952, Signature: 3309}, false},
		{"RSA-2048", Sizes{PublicKey: 294, Signature: 256}, false},
		{"SLH-DSA-SHA2-128f", Sizes{PublicKey: 32, Signature: 17088}, true},
	}
	for _, tc := range tests {
		got, ok := c.Project(tc.s)
		if !ok {
			t.Errorf("%s: certificate-chain check should apply to a signature algorithm", tc.name)
			continue
		}
		want := DefaultChainCerts * (tc.s.PublicKey + tc.s.Signature + CertOverheadBytes)
		if got != want {
			t.Errorf("%s: projected %d, want %d", tc.name, got, want)
		}
		if (got > c.MaxBytes) != tc.wantOver {
			t.Errorf("%s: projected %d vs limit %d, over=%v want %v", tc.name, got, c.MaxBytes, got > c.MaxBytes, tc.wantOver)
		}
	}
	if _, ok := c.Project(Sizes{PublicKey: 1184, Ciphertext: 1088}); ok {
		t.Error("certificate-chain check must not apply to a KEM")
	}
}

// An X25519MLKEM768 key share (1216 bytes) pushes the ClientHello past one
// packet. Reported as a soft limit: the handshake still completes.
func TestTLS_ClientHello_KeyShare_Soft(t *testing.T) {
	c := checkFor(t, "TLS", ArtifactKeyShare)
	if c.HardLimit {
		t.Error("TLS ClientHello limit must be soft")
	}
	if c.MaxBytes != MTUBytes {
		t.Errorf("ClientHello limit = %d, want MTU %d", c.MaxBytes, MTUBytes)
	}
	got, ok := c.Project(Sizes{PublicKey: 1216, Ciphertext: 1120})
	if !ok || got <= c.MaxBytes {
		t.Errorf("X25519MLKEM768 ClientHello: projected=%d ok=%v, want > %d", got, ok, c.MaxBytes)
	}
	got, ok = c.Project(Sizes{PublicKey: 32})
	if !ok || got > c.MaxBytes {
		t.Errorf("X25519 ClientHello: projected=%d ok=%v, want <= %d", got, ok, c.MaxBytes)
	}
	if _, ok := c.Project(Sizes{PublicKey: 1952, Signature: 3309}); ok {
		t.Error("key-share check must not apply to a signature algorithm")
	}
}

// DTLS fragments handshake messages, so exceeding the MTU is never fatal.
func TestDTLS_NoHardLimits(t *testing.T) {
	checks := Checks("DTLS")
	if len(checks) == 0 {
		t.Fatal("no DTLS checks")
	}
	for _, c := range checks {
		if c.HardLimit {
			t.Errorf("DTLS check %q (%d bytes) is hard; DTLS fragments", c.Artifact, c.MaxBytes)
		}
	}
}

func TestSSH_HostKeyPlusSignature(t *testing.T) {
	c, ok := Lookup("SSH")
	if !ok || c.Artifact != ArtifactHostKeySig {
		t.Fatalf("SSH primary check = %+v, want host-key-and-signature", c)
	}
	got, ok := c.Project(Sizes{PublicKey: 1952, Signature: 3309})
	if !ok || got != 1952+3309 {
		t.Errorf("ML-DSA-65 over SSH: projected=%d ok=%v, want %d", got, ok, 1952+3309)
	}
	// SLH-DSA-SHA2-256f: 64 + 49856 exceeds the 35000-byte packet.
	got, _ = c.Project(Sizes{PublicKey: 64, Signature: 49856})
	if got <= c.MaxBytes {
		t.Errorf("SLH-DSA-256f over SSH: projected=%d, want > %d", got, c.MaxBytes)
	}
}

func TestChecks_UnknownProtocolAndEmptySizes(t *testing.T) {
	if got := Checks("MQTT"); got != nil {
		t.Errorf("Checks(MQTT) = %+v, want nil", got)
	}
	for _, c := range append(All(), secondary...) {
		if _, ok := c.Project(Sizes{}); ok {
			t.Errorf("%s/%q applies to an algorithm with no sizes", c.Name, c.Artifact)
		}
	}
}
