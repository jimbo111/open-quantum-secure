package quantum

import (
	"strings"
	"testing"
)

// A signature-only algorithm can never be used for encryption or key
// establishment, and a key-agreement-only algorithm can never sign. When an
// engine attaches the wrong primitive tag (ast-grep tagged WebCrypto
// generateKey({name:'ECDSA'}) "pke"), the family must decide the target and
// the HNDL rating, not the tag.
func TestClassify_SignatureOnlyFamilyIgnoresKEMPrimitive(t *testing.T) {
	cases := []struct {
		name    string
		keySize int
		want    string
	}{
		{"ECDSA", 0, "ML-DSA-65"},
		{"ECDSA", 256, "ML-DSA-65"},
		{"ECDSA", 521, "ML-DSA-87"},
		{"ECDSA-P256", 0, "ML-DSA-65"},
		{"EdDSA", 0, "ML-DSA-65"},
		{"Ed25519", 0, "ML-DSA-65"},
		{"Ed448", 0, "ML-DSA-87"},
		{"DSA", 0, "ML-DSA-65"},
		{"RSASSA-PSS", 0, "ML-DSA-65"},
	}
	for _, tc := range cases {
		for _, prim := range []string{"pke", "kem", "key-agree", "key-exchange", "public-key", "signature", "asymmetric", ""} {
			c := ClassifyAlgorithm(tc.name, prim, tc.keySize)
			if c.Risk != RiskVulnerable {
				t.Errorf("%s/%q: risk = %s, want vulnerable", tc.name, prim, c.Risk)
			}
			if c.TargetAlgorithm != tc.want || c.TargetStandard != "FIPS 204" {
				t.Errorf("%s(%d)/%q: target = %s (%s), want %s (FIPS 204)", tc.name, tc.keySize, prim, c.TargetAlgorithm, c.TargetStandard, tc.want)
			}
			if c.HNDLRisk != HNDLDeferred {
				t.Errorf("%s/%q: HNDL = %q, want deferred", tc.name, prim, c.HNDLRisk)
			}
			if c.Severity != SeverityHigh {
				t.Errorf("%s/%q: severity = %s, want high", tc.name, prim, c.Severity)
			}
			if strings.Contains(c.Recommendation, "IMMEDIATE") {
				t.Errorf("%s/%q: recommendation claims IMMEDIATE HNDL: %s", tc.name, prim, c.Recommendation)
			}
		}
	}
}

func TestClassify_KeyAgreementOnlyFamilyIgnoresSignaturePrimitive(t *testing.T) {
	cases := []struct {
		name    string
		keySize int
		want    string
	}{
		{"ECDH", 0, "ML-KEM-768"},
		{"ECDH", 384, "ML-KEM-1024"},
		{"ECDHE", 0, "ML-KEM-768"},
		{"X25519", 0, "ML-KEM-768"},
		{"X448", 0, "ML-KEM-1024"},
		{"DH", 0, "ML-KEM-768"},
		{"FFDH", 0, "ML-KEM-768"},
	}
	for _, tc := range cases {
		for _, prim := range []string{"signature", "pke", "kem", "key-agree", "asymmetric", ""} {
			c := ClassifyAlgorithm(tc.name, prim, tc.keySize)
			if c.TargetAlgorithm != tc.want || c.TargetStandard != "FIPS 203" {
				t.Errorf("%s(%d)/%q: target = %s (%s), want %s (FIPS 203)", tc.name, tc.keySize, prim, c.TargetAlgorithm, c.TargetStandard, tc.want)
			}
			if c.HNDLRisk != HNDLImmediate {
				t.Errorf("%s/%q: HNDL = %q, want immediate", tc.name, prim, c.HNDLRisk)
			}
			if c.Severity != SeverityCritical {
				t.Errorf("%s/%q: severity = %s, want critical", tc.name, prim, c.Severity)
			}
		}
	}
}

// RSA really is both a signature and an encryption algorithm: the primitive
// tag keeps deciding.
func TestClassify_RSAStaysPrimitiveDriven(t *testing.T) {
	if c := ClassifyAlgorithm("RSA", "pke", 2048); c.TargetAlgorithm != "ML-KEM-768" || c.HNDLRisk != HNDLImmediate {
		t.Errorf("RSA/pke: %s %s", c.TargetAlgorithm, c.HNDLRisk)
	}
	if c := ClassifyAlgorithm("RSA", "signature", 2048); c.TargetAlgorithm != "ML-DSA-65" || c.HNDLRisk != HNDLDeferred {
		t.Errorf("RSA/signature: %s %s", c.TargetAlgorithm, c.HNDLRisk)
	}
	if c := ClassifyAlgorithm("RSA", "signature", 4096); c.TargetAlgorithm != "ML-DSA-87" {
		t.Errorf("RSA-4096/signature: %s", c.TargetAlgorithm)
	}
}

func TestEffectivePrimitive(t *testing.T) {
	cases := []struct{ name, prim, want string }{
		{"ECDSA", "pke", "signature"},
		{"ECDSA-P256", "kem", "signature"},
		{"Ed25519", "key-exchange", "signature"},
		{"DSA", "public-key", "signature"},
		{"ECDSA", "signature", "signature"},
		{"ECDSA", "asymmetric", "asymmetric"}, // not contradictory: left as reported
		{"ECDSA", "", ""},
		{"ECDH", "signature", "key-agree"},
		{"X25519", "signature", "key-agree"},
		{"X25519", "pke", "pke"}, // key-establishment tag on a KEX family: left as reported
		{"ECDH", "key-exchange", "key-exchange"},
		{"RSA", "pke", "pke"},
		{"RSA", "signature", "signature"},
		{"AES", "pke", "pke"},
		{"X25519MLKEM768", "signature", "signature"},
	}
	for _, tc := range cases {
		if got := EffectivePrimitive(tc.name, tc.prim); got != tc.want {
			t.Errorf("EffectivePrimitive(%q, %q) = %q, want %q", tc.name, tc.prim, got, tc.want)
		}
	}
}
