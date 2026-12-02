package quantum

import (
	"crypto/x509"
	"strings"
	"testing"
)

// TestClassify_GoX509SignatureNames: every name Go's
// x509.SignatureAlgorithm.String() can produce (the spelling tls-probe and
// keyfile put on certificate-signature findings) resolves to its signature
// family, with an ML-DSA target, whatever primitive tag the engine used.
// Signatures over a broken digest (MD2, MD5, SHA-1) are forgeable today and
// rate deprecated/critical, but still carry the ML-DSA target.
func TestClassify_GoX509SignatureNames(t *testing.T) {
	tests := []struct {
		alg  x509.SignatureAlgorithm
		name string // pinned String() spelling
		weak bool
	}{
		// Go has no String() entry for MD2WithRSA (it prints "1") and never
		// parses the OID, so the name is covered for other producers only.
		{x509.UnknownSignatureAlgorithm, "MD2-RSA", true},
		{x509.MD5WithRSA, "MD5-RSA", true},
		{x509.SHA1WithRSA, "SHA1-RSA", true},
		{x509.SHA256WithRSA, "SHA256-RSA", false},
		{x509.SHA384WithRSA, "SHA384-RSA", false},
		{x509.SHA512WithRSA, "SHA512-RSA", false},
		{x509.SHA256WithRSAPSS, "SHA256-RSAPSS", false},
		{x509.SHA384WithRSAPSS, "SHA384-RSAPSS", false},
		{x509.SHA512WithRSAPSS, "SHA512-RSAPSS", false},
		{x509.DSAWithSHA1, "DSA-SHA1", true},
		{x509.DSAWithSHA256, "DSA-SHA256", false},
		{x509.ECDSAWithSHA1, "ECDSA-SHA1", true},
		{x509.ECDSAWithSHA256, "ECDSA-SHA256", false},
		{x509.ECDSAWithSHA384, "ECDSA-SHA384", false},
		{x509.ECDSAWithSHA512, "ECDSA-SHA512", false},
		{x509.PureEd25519, "Ed25519", false},
	}
	for _, tt := range tests {
		if got := tt.alg.String(); tt.alg != x509.UnknownSignatureAlgorithm && got != tt.name {
			t.Errorf("x509 %d String() = %q, test pins %q", tt.alg, got, tt.name)
		}
		for _, name := range []string{tt.name, strings.ToLower(tt.name), " " + tt.name + " "} {
			for _, prim := range []string{"signature", "digital-signature", "", "hash", "asymmetric"} {
				c := ClassifyAlgorithm(name, prim, 0)
				label := name + "/" + prim
				wantRisk, wantSev := RiskVulnerable, SeverityHigh
				if tt.weak {
					wantRisk, wantSev = RiskDeprecated, SeverityCritical
				}
				if c.Risk != wantRisk || c.Severity != wantSev {
					t.Errorf("%s: risk/severity = %s/%s, want %s/%s", label, c.Risk, c.Severity, wantRisk, wantSev)
				}
				if c.TargetAlgorithm != "ML-DSA-65" || c.TargetStandard != "FIPS 204" {
					t.Errorf("%s: target = %q (%q), want ML-DSA-65 (FIPS 204)", label, c.TargetAlgorithm, c.TargetStandard)
				}
				if c.HNDLRisk != HNDLDeferred {
					t.Errorf("%s: HNDL = %q, want deferred", label, c.HNDLRisk)
				}
				if !strings.Contains(c.Recommendation, "ML-DSA") {
					t.Errorf("%s: recommendation does not name ML-DSA: %q", label, c.Recommendation)
				}
				if broken := strings.Contains(c.Recommendation, "classically broken"); broken != tt.weak {
					t.Errorf("%s: recommendation mentions a broken digest = %v, want %v: %q", label, broken, tt.weak, c.Recommendation)
				}
			}
		}
	}
}

// TestClassify_GoX509SignatureNames_KeySize: the ML-DSA level follows the
// signing key size when the engine knows it, as it does for the bare family.
func TestClassify_GoX509SignatureNames_KeySize(t *testing.T) {
	tests := []struct {
		name    string
		keySize int
		want    string
	}{
		{"SHA256-RSA", 2048, "ML-DSA-65"},
		{"SHA256-RSA", 3072, "ML-DSA-65"},
		{"SHA384-RSA", 4096, "ML-DSA-87"},
		{"SHA1-RSA", 4096, "ML-DSA-87"},
		{"MD5-RSA", 1024, "ML-DSA-65"},
		{"SHA512-RSAPSS", 4096, "ML-DSA-87"},
		{"SHA256-RSAPSS", 2048, "ML-DSA-65"},
		{"ECDSA-SHA256", 256, "ML-DSA-65"},
		{"ECDSA-SHA384", 384, "ML-DSA-65"},
		{"ECDSA-SHA512", 521, "ML-DSA-87"},
		{"ECDSA-SHA1", 521, "ML-DSA-87"},
		{"DSA-SHA256", 2048, "ML-DSA-65"},
		{"Ed25519", 256, "ML-DSA-65"},
	}
	for _, tt := range tests {
		c := ClassifyAlgorithm(tt.name, "digital-signature", tt.keySize)
		if c.TargetAlgorithm != tt.want || c.TargetStandard != "FIPS 204" {
			t.Errorf("%s/%d: target = %q (%q), want %s (FIPS 204)", tt.name, tt.keySize, c.TargetAlgorithm, c.TargetStandard, tt.want)
		}
	}
}

// TestClassify_CompoundSignatureNamesUnchanged pins the spellings that were
// already resolved before the Go names were added.
func TestClassify_CompoundSignatureNamesUnchanged(t *testing.T) {
	for _, name := range []string{
		"SHA256withRSA", "SHA1withRSA", "MD5withRSA", "SHA256withRSAandMGF1",
		"sha1WithRSAEncryption", "sha256WithRSAEncryption", "md5WithRSAEncryption",
		"SHA256withECDSA", "ecdsa-with-SHA256", "ecdsa-with-SHA1", "dsa-with-sha1",
		"RSA-SHA256", "RSA-SHA1", "rsa_pkcs1_sha256", "rsa_pss_rsae_sha256",
		"RSA", "ECDSA", "DSA", "RSASSA-PSS", "ssh-rsa", "rsa-sha2-256",
	} {
		c := ClassifyAlgorithm(name, "signature", 0)
		if c.Risk != RiskVulnerable || c.Severity != SeverityHigh || c.HNDLRisk != HNDLDeferred ||
			c.TargetAlgorithm != "ML-DSA-65" || c.TargetStandard != "FIPS 204" {
			t.Errorf("%s: got %s/%s/%s → %q (%q)", name, c.Risk, c.Severity, c.HNDLRisk, c.TargetAlgorithm, c.TargetStandard)
		}
	}
	// A bare broken digest is still a hash finding, not a signature.
	for _, name := range []string{"SHA-1", "SHA1", "MD5"} {
		if c := ClassifyAlgorithm(name, "hash", 0); c.Risk != RiskDeprecated || c.TargetAlgorithm != "SHA-256" {
			t.Errorf("%s: got %s → %q", name, c.Risk, c.TargetAlgorithm)
		}
	}
}

// TestClassify_SSHWeakKex: SSH key exchanges that are broken or disallowed
// today — a 1024-bit group or modulus, or a SHA-1 exchange hash — rate
// deprecated rather than plain quantum-vulnerable, and keep the ML-KEM target
// and HNDL-immediate tag of every other classical key exchange.
func TestClassify_SSHWeakKex(t *testing.T) {
	weak := []struct {
		name string
		sev  Severity
	}{
		{"diffie-hellman-group1-sha1", SeverityCritical},
		{"rsa1024-sha1", SeverityCritical},
		{"diffie-hellman-group-exchange-sha1", SeverityHigh},
		{"diffie-hellman-group14-sha1", SeverityHigh},
		{"gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==", SeverityCritical},
		{"gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==", SeverityHigh},
		{"gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==", SeverityHigh},
	}
	for _, tt := range weak {
		for _, name := range []string{tt.name, strings.ToUpper(tt.name)} {
			for _, prim := range []string{"kex", "key-agree", "key-exchange", ""} {
				c := ClassifyAlgorithm(name, prim, 0)
				label := name + "/" + prim
				if c.Risk != RiskDeprecated || c.Severity != tt.sev {
					t.Errorf("%s: risk/severity = %s/%s, want deprecated/%s", label, c.Risk, c.Severity, tt.sev)
				}
				if c.HNDLRisk != HNDLImmediate {
					t.Errorf("%s: HNDL = %q, want immediate", label, c.HNDLRisk)
				}
				if c.TargetAlgorithm != "ML-KEM-768" || c.TargetStandard != "FIPS 203" {
					t.Errorf("%s: target = %q (%q), want ML-KEM-768 (FIPS 203)", label, c.TargetAlgorithm, c.TargetStandard)
				}
				if !strings.Contains(c.Recommendation, "RFC 9142") || !strings.Contains(c.Recommendation, "ML-KEM") {
					t.Errorf("%s: recommendation = %q", label, c.Recommendation)
				}
			}
		}
	}

	plain := []string{
		"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "curve448-sha512",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"rsa2048-sha256",
	}
	for _, name := range plain {
		c := ClassifyAlgorithm(name, "kex", 0)
		if c.Risk != RiskVulnerable || c.Severity != SeverityCritical || c.HNDLRisk != HNDLImmediate {
			t.Errorf("%s: got %s/%s/%s, want quantum-vulnerable/critical/immediate", name, c.Risk, c.Severity, c.HNDLRisk)
		}
		if c.TargetStandard != "FIPS 203" || !strings.HasPrefix(c.TargetAlgorithm, "ML-KEM-") {
			t.Errorf("%s: target = %q (%q), want an ML-KEM target", name, c.TargetAlgorithm, c.TargetStandard)
		}
	}
}
