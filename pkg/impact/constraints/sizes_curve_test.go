package constraints

import "testing"

// TestLookup_CurveQualifiedNames covers algorithm names that engines emit as
// "<family>-<curve>" (cipherscope: "ECDH-X25519", "DH-CURVE25519",
// "ED-ED25519") and findings that carry the curve separately. They used to
// resolve to nothing (zone with SizeRatio 0) or, via the key size, to the
// 65-byte P-256 profile instead of the 32-byte X25519 one.
func TestLookup_CurveQualifiedNames(t *testing.T) {
	x25519 := algorithmSizes["X25519"]
	x448 := algorithmSizes["X448"]
	ed25519 := algorithmSizes["Ed25519"]
	ed448 := algorithmSizes["Ed448"]

	for _, tc := range []struct {
		in   string
		want AlgorithmSizeProfile
	}{
		{"ECDH-X25519", x25519},
		{"ECDHE-X25519", x25519},
		{"DH-CURVE25519", x25519},
		{"ECDH-X448", x448},
		{"DH-CURVE448", x448},
		{"ED-ED25519", ed25519},
		{"EdDSA-Ed448", ed448},
	} {
		got, ok := Lookup(tc.in)
		if !ok || got != tc.want {
			t.Errorf("Lookup(%q) = %+v, %v; want %+v", tc.in, got, ok, tc.want)
		}
	}

	for _, tc := range []struct {
		name    string
		keySize int
		curve   string
		want    AlgorithmSizeProfile
	}{
		{"ECDH", 256, "X25519", x25519},
		{"ECDH", 0, "CURVE25519", x25519},
		{"ECDHE", 448, "X448", x448},
		{"EdDSA", 256, "ED25519", ed25519},
		{"ECDH", 384, "secp384r1", algorithmSizes["ECDH-P384"]},
	} {
		got, ok := LookupSized(tc.name, tc.keySize, tc.curve)
		if !ok || got != tc.want {
			t.Errorf("LookupSized(%q, %d, %q) = %+v, %v; want %+v", tc.name, tc.keySize, tc.curve, got, ok, tc.want)
		}
	}
}
