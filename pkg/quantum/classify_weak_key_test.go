package quantum

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// TestClassify_ClassicallyWeakKeySizes: a key below the SP 800-131A minimum
// is Critical whatever it is used for, and says so first in the
// recommendation; the quantum risk and the HNDL rating are unchanged.
func TestClassify_ClassicallyWeakKeySizes(t *testing.T) {
	tests := []struct {
		name, primitive string
		keySize         int
		wantWeak        bool
		wantSev         Severity
		wantHNDL        string
	}{
		{"RSA", "asymmetric", 1024, true, SeverityCritical, HNDLImmediate},
		{"RSA", "signature", 1024, true, SeverityCritical, HNDLDeferred},
		{"RSA", "signature", 512, true, SeverityCritical, HNDLDeferred},
		{"RSA", "pke", 1024, true, SeverityCritical, HNDLImmediate},
		{"RSASSA-PSS", "signature", 1024, true, SeverityCritical, HNDLDeferred},
		{"DSA", "signature", 1024, true, SeverityCritical, HNDLDeferred},
		{"DH", "key-agree", 1024, true, SeverityCritical, HNDLImmediate},
		{"FFDH", "", 1536, true, SeverityCritical, HNDLImmediate},
		{"ECDSA", "signature", 192, true, SeverityCritical, HNDLDeferred},
		{"ECDSA", "signature", 160, true, SeverityCritical, HNDLDeferred},
		{"secp192r1", "signature", 0, true, SeverityCritical, HNDLDeferred},

		// At or above the minimum, and unknown sizes: unchanged.
		{"RSA", "signature", 2048, false, SeverityHigh, HNDLDeferred},
		{"RSA", "signature", 3072, false, SeverityHigh, HNDLDeferred},
		{"RSA", "asymmetric", 3072, false, SeverityCritical, HNDLImmediate},
		{"RSA", "signature", 0, false, SeverityHigh, HNDLDeferred},
		{"DSA", "signature", 2048, false, SeverityHigh, HNDLDeferred},
		{"DSA", "signature", 0, false, SeverityHigh, HNDLDeferred},
		{"DH", "key-agree", 2048, false, SeverityCritical, HNDLImmediate},
		{"DH", "key-agree", 0, false, SeverityCritical, HNDLImmediate},
		{"ECDSA", "signature", 224, false, SeverityHigh, HNDLDeferred},
		{"ECDSA", "signature", 256, false, SeverityHigh, HNDLDeferred},
		{"ECDSA", "signature", 0, false, SeverityHigh, HNDLDeferred},
		// Not a size-rated family: a 255-bit curve key is not "weak".
		{"Ed25519", "signature", 128, false, SeverityHigh, HNDLDeferred},
		{"X25519", "key-agree", 128, false, SeverityCritical, HNDLImmediate},
	}
	for _, tt := range tests {
		c := ClassifyAlgorithm(tt.name, tt.primitive, tt.keySize)
		weak := strings.HasPrefix(c.Recommendation, findings.ClassicallyWeakPrefix)
		if weak != tt.wantWeak {
			t.Errorf("%s/%s/%d: classically weak = %v, want %v (rec %q)", tt.name, tt.primitive, tt.keySize, weak, tt.wantWeak, c.Recommendation)
		}
		if c.Severity != tt.wantSev {
			t.Errorf("%s/%s/%d: severity = %q, want %q", tt.name, tt.primitive, tt.keySize, c.Severity, tt.wantSev)
		}
		if c.Risk != RiskVulnerable {
			t.Errorf("%s/%s/%d: risk = %q, want quantum-vulnerable", tt.name, tt.primitive, tt.keySize, c.Risk)
		}
		if c.HNDLRisk != tt.wantHNDL {
			t.Errorf("%s/%s/%d: hndl = %q, want %q", tt.name, tt.primitive, tt.keySize, c.HNDLRisk, tt.wantHNDL)
		}
	}
}

// A weak key under a broken digest keeps both messages, weak-key first, and
// the deprecated risk of the digest.
func TestClassify_ClassicallyWeakWithBrokenDigest(t *testing.T) {
	c := ClassifyAlgorithm("MD5-RSA", "signature", 1024)
	if !strings.HasPrefix(c.Recommendation, findings.ClassicallyWeakPrefix) || !strings.Contains(c.Recommendation, "MD5") {
		t.Errorf("recommendation = %q", c.Recommendation)
	}
	if c.Risk != RiskDeprecated || c.Severity != SeverityCritical {
		t.Errorf("risk/severity = %q/%q", c.Risk, c.Severity)
	}
}

// TestClassify_DualUseRSADefaultTargetsKEM: a finding rated HNDL-immediate
// must not carry a signature-only migration target (DQ-03).
func TestClassify_DualUseRSADefaultTargetsKEM(t *testing.T) {
	for _, tt := range []struct {
		name, primitive string
		keySize         int
		want            string
	}{
		{"RSA", "asymmetric", 0, "ML-KEM-768"},
		{"RSA", "asymmetric", 2048, "ML-KEM-768"},
		{"RSA", "asymmetric", 3072, "ML-KEM-768"},
		{"RSA", "asymmetric", 4096, "ML-KEM-1024"},
		{"RSA", "", 2048, "ML-KEM-768"},
		{"SM2", "asymmetric", 0, "ML-KEM-768"},
	} {
		c := ClassifyAlgorithm(tt.name, tt.primitive, tt.keySize)
		if c.HNDLRisk != HNDLImmediate {
			t.Fatalf("%s/%q: hndl = %q, want immediate", tt.name, tt.primitive, c.HNDLRisk)
		}
		if c.TargetAlgorithm != tt.want || c.TargetStandard != "FIPS 203" {
			t.Errorf("%s/%q/%d: target = %s (%s), want %s (FIPS 203)", tt.name, tt.primitive, tt.keySize, c.TargetAlgorithm, c.TargetStandard, tt.want)
		}
	}
	// The recommendation names both paths.
	c := ClassifyAlgorithm("RSA", "asymmetric", 2048)
	if !strings.Contains(c.Recommendation, "ML-KEM-768") || !strings.Contains(c.Recommendation, "ML-DSA-65") {
		t.Errorf("recommendation = %q, want both ML-KEM-768 and ML-DSA-65", c.Recommendation)
	}
	// A known signature use keeps the signature target.
	if c := ClassifyAlgorithm("RSA", "signature", 2048); c.TargetAlgorithm != "ML-DSA-65" || c.HNDLRisk != HNDLDeferred {
		t.Errorf("RSA signature: target %s hndl %s", c.TargetAlgorithm, c.HNDLRisk)
	}
}
