package quantum

import (
	"strings"
	"testing"
)

// A bare digest name on a signature finding (Node crypto.createSign('SHA256'),
// OpenSSL EVP_DigestSign*) is a classical signature whose scheme the key
// decides: quantum-vulnerable with an ML-DSA-65 target, or deprecated when
// the digest itself is broken.
func TestClassify_DigestNamedSignature(t *testing.T) {
	tests := []struct {
		name, primitive string
		wantRisk        Risk
		wantSeverity    Severity
		wantBroken      string // digest named as broken in the recommendation
	}{
		{"SHA-256", "signature", RiskVulnerable, SeverityHigh, ""},
		{"SHA256", "signature", RiskVulnerable, SeverityHigh, ""},
		{"sha256", "sign", RiskVulnerable, SeverityHigh, ""},
		{" SHA-384 ", "digital-signature", RiskVulnerable, SeverityHigh, ""},
		{"SHA-512", "signature", RiskVulnerable, SeverityHigh, ""},
		{"SHA-224", "signature", RiskVulnerable, SeverityHigh, ""},
		{"SHA-512/256", "signature", RiskVulnerable, SeverityHigh, ""},
		{"SHA3-256", "signature", RiskVulnerable, SeverityHigh, ""},
		{"SHAKE256", "signature", RiskVulnerable, SeverityHigh, ""},
		{"RIPEMD160", "signature", RiskVulnerable, SeverityHigh, ""},
		{"SM3", "signature", RiskVulnerable, SeverityHigh, ""},
		{"BLAKE2b512", "signature", RiskVulnerable, SeverityHigh, ""},
		{"MD5", "signature", RiskDeprecated, SeverityCritical, "MD5"},
		{"MD4", "signature", RiskDeprecated, SeverityCritical, "MD4"},
		{"MD2", "signature", RiskDeprecated, SeverityCritical, "MD2"},
		{"SHA-1", "signature", RiskDeprecated, SeverityCritical, "SHA-1"},
		{"SHA1", "signature", RiskDeprecated, SeverityCritical, "SHA-1"},
		{"sha1", "sign", RiskDeprecated, SeverityCritical, "SHA-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.primitive, func(t *testing.T) {
			c := ClassifyAlgorithm(tt.name, tt.primitive, 0)
			if c.Risk != tt.wantRisk || c.Severity != tt.wantSeverity {
				t.Errorf("risk/severity = %s/%s, want %s/%s", c.Risk, c.Severity, tt.wantRisk, tt.wantSeverity)
			}
			if c.HNDLRisk != HNDLDeferred {
				t.Errorf("HNDLRisk = %q, want %q", c.HNDLRisk, HNDLDeferred)
			}
			if c.TargetAlgorithm != "ML-DSA-65" || c.TargetStandard != "FIPS 204" {
				t.Errorf("target = %q (%q), want ML-DSA-65 (FIPS 204)", c.TargetAlgorithm, c.TargetStandard)
			}
			if !strings.Contains(c.Recommendation, "key's type decides the scheme") {
				t.Errorf("recommendation does not explain the key-determined scheme: %q", c.Recommendation)
			}
			if strings.Contains(c.Recommendation, "unrecognized") {
				t.Errorf("recommendation still says unrecognized: %q", c.Recommendation)
			}
			brokenNote := strings.Contains(c.Recommendation, "classically broken")
			if brokenNote != (tt.wantBroken != "") {
				t.Errorf("broken-digest note present = %v, want %v: %q", brokenNote, tt.wantBroken != "", c.Recommendation)
			}
			if tt.wantBroken != "" && !strings.HasPrefix(c.Recommendation, "The "+tt.wantBroken+" digest") {
				t.Errorf("recommendation does not name the broken digest %s: %q", tt.wantBroken, c.Recommendation)
			}
			if !IsKeyDeterminedSignature(tt.name, tt.primitive) {
				t.Errorf("IsKeyDeterminedSignature(%q, %q) = false, want true", tt.name, tt.primitive)
			}
		})
	}
}

// Names the digest-signature path must leave alone.
func TestClassify_DigestNamedSignature_Unaffected(t *testing.T) {
	tests := []struct {
		name, primitive string
		wantRisk        Risk
		wantTarget      string
	}{
		{"SHA-256", "hash", RiskResistant, ""},
		{"SHA-256", "", RiskResistant, ""},
		{"SHA-384", "digest", RiskResistant, ""},
		{"MD5", "hash", RiskDeprecated, "SHA-256"},
		{"SHA-1", "hash", RiskDeprecated, "SHA-256"},
		{"RSA-SHA256", "signature", RiskVulnerable, "ML-DSA-65"},
		{"SHA256withRSA", "signature", RiskVulnerable, "ML-DSA-65"},
		{"SHA256-RSA", "signature", RiskVulnerable, "ML-DSA-65"},
		{"ecdsa-with-SHA256", "signature", RiskVulnerable, "ML-DSA-65"},
		{"MD5withRSA", "signature", RiskDeprecated, "ML-DSA-65"},
		{"SLH-DSA-SHA2-128s", "signature", RiskSafe, ""},
		{"ML-DSA-65", "signature", RiskSafe, ""},
		{"Ed25519", "signature", RiskVulnerable, "ML-DSA-65"},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.primitive, func(t *testing.T) {
			c := ClassifyAlgorithm(tt.name, tt.primitive, 0)
			if c.Risk != tt.wantRisk || c.TargetAlgorithm != tt.wantTarget {
				t.Errorf("risk/target = %s/%q, want %s/%q", c.Risk, c.TargetAlgorithm, tt.wantRisk, tt.wantTarget)
			}
			if strings.Contains(c.Recommendation, "key's type decides the scheme") {
				t.Errorf("took the digest-signature path: %q", c.Recommendation)
			}
			if IsKeyDeterminedSignature(tt.name, tt.primitive) {
				t.Errorf("IsKeyDeterminedSignature(%q, %q) = true, want false", tt.name, tt.primitive)
			}
		})
	}
	// A MAC tagged "signature" (JWT HS256) is not a public-key signature.
	if IsKeyDeterminedSignature("HMAC-SHA256", "signature") {
		t.Error("HMAC-SHA256 must not count as a key-determined signature")
	}
}

// tls-probe's TLS 1.2 fallback finding carries an actionable target.
func TestClassify_TLS12Fallback(t *testing.T) {
	for _, tt := range []struct{ name, primitive string }{
		{"TLS_1.2_Fallback", "key-exchange"},
		{"tls_1.2_fallback", "key-agree"},
		{" TLS_1.2_Fallback ", ""},
	} {
		t.Run(tt.name+"/"+tt.primitive, func(t *testing.T) {
			c := ClassifyAlgorithm(tt.name, tt.primitive, 0)
			if c.Risk != RiskVulnerable || c.Severity != SeverityMedium || c.HNDLRisk != HNDLImmediate {
				t.Errorf("got %s/%s/%s, want quantum-vulnerable/medium/immediate", c.Risk, c.Severity, c.HNDLRisk)
			}
			if c.TargetAlgorithm != "X25519MLKEM768" || c.TargetStandard != "FIPS 203" {
				t.Errorf("target = %q (%q), want X25519MLKEM768 (FIPS 203)", c.TargetAlgorithm, c.TargetStandard)
			}
			for _, want := range []string{"Disable TLS 1.2", "TLS 1.3", "X25519MLKEM768"} {
				if !strings.Contains(c.Recommendation, want) {
					t.Errorf("recommendation lacks %q: %q", want, c.Recommendation)
				}
			}
			if got := ClassifyEffort(c, tt.primitive, true); tt.primitive != "" && got != "moderate" {
				t.Errorf("config effort = %q, want moderate", got)
			}
		})
	}
}
