package quantum

import (
	"fmt"
	"strings"
	"testing"
)

func TestLookupPQCSigAlgName_PureAndHashVariants(t *testing.T) {
	tests := []struct {
		oid  string
		want string
	}{
		// Pure ML-DSA / SLH-DSA (RFC 9881 / RFC 9909).
		{"2.16.840.1.101.3.4.3.17", "mldsa44"},
		{"2.16.840.1.101.3.4.3.19", "mldsa87"},
		{"2.16.840.1.101.3.4.3.20", "slhdsa-sha2-128s"},
		{"2.16.840.1.101.3.4.3.31", "slhdsa-shake-256f"},
		// HashML-DSA: id-hash-ml-dsa-44/65/87-with-sha512.
		{"2.16.840.1.101.3.4.3.32", "hash-mldsa44-sha512"},
		{"2.16.840.1.101.3.4.3.33", "hash-mldsa65-sha512"},
		{"2.16.840.1.101.3.4.3.34", "hash-mldsa87-sha512"},
		// HashSLH-DSA: id-hash-slh-dsa-*-with-*.
		{"2.16.840.1.101.3.4.3.35", "hash-slhdsa-sha2-128s"},
		{"2.16.840.1.101.3.4.3.36", "hash-slhdsa-sha2-128f"},
		{"2.16.840.1.101.3.4.3.40", "hash-slhdsa-sha2-256f"},
		{"2.16.840.1.101.3.4.3.41", "hash-slhdsa-shake-128s"},
		{"2.16.840.1.101.3.4.3.46", "hash-slhdsa-shake-256f"},
		// Composite ML-DSA.
		{"1.3.6.1.5.5.7.6.37", "MLDSA44-RSA2048-PSS-SHA256"},
		{"1.3.6.1.5.5.7.6.48", "MLDSA65-Ed25519-SHA512"},
		{"1.3.6.1.5.5.7.6.54", "MLDSA87-ECDSA-P521-SHA512"},
		// Unknown / classical.
		{"2.16.840.1.101.3.4.3.47", ""},
		{"1.2.840.113549.1.1.11", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := LookupPQCSigAlgName(tt.oid); got != tt.want {
			t.Errorf("LookupPQCSigAlgName(%q) = %q, want %q", tt.oid, got, tt.want)
		}
	}
}

// Every name the OID tables can return must classify as quantum-safe:
// tlsprobe/keyfile feed the looked-up name straight into ClassifyAlgorithm.
func TestPQCOIDNames_ClassifySafe(t *testing.T) {
	for i := 17; i <= 46; i++ {
		oid := fmt.Sprintf("2.16.840.1.101.3.4.3.%d", i)
		name := LookupPQCSigAlgName(oid)
		if name == "" {
			t.Errorf("%s: no name registered", oid)
			continue
		}
		if c := ClassifyAlgorithm(name, "signature", 0); c.Risk != RiskSafe {
			t.Errorf("%s (%s): Risk = %q, want %q", oid, name, c.Risk, RiskSafe)
		}
	}
	for i := 37; i <= 54; i++ {
		oid := fmt.Sprintf("1.3.6.1.5.5.7.6.%d", i)
		name := LookupPQCSigAlgName(oid)
		if !strings.HasPrefix(name, "MLDSA") {
			t.Errorf("%s: name = %q, want a composite MLDSA name", oid, name)
			continue
		}
		// A composite stays secure while either component is unbroken.
		if c := ClassifyAlgorithm(name, "signature", 0); c.Risk != RiskSafe {
			t.Errorf("%s (%s): Risk = %q, want %q", oid, name, c.Risk, RiskSafe)
		}
		if c := ClassifyAlgorithm(name, "", 0); c.Risk != RiskSafe {
			t.Errorf("%s (%s) with empty primitive: Risk = %q, want %q", oid, name, c.Risk, RiskSafe)
		}
	}
}

func TestPQCSigAlgMaturity(t *testing.T) {
	tests := []struct {
		oid  string
		want string
	}{
		{"2.16.840.1.101.3.4.3.17", "final"},
		{"2.16.840.1.101.3.4.3.34", "final"},
		{"2.16.840.1.101.3.4.3.46", "final"},
		// Composite ML-DSA: RFC 10073, every assigned value 37–54.
		{"1.3.6.1.5.5.7.6.37", "final"},
		{"1.3.6.1.5.5.7.6.48", "final"},
		{"1.3.6.1.5.5.7.6.54", "final"},
		// Neighbours on the same arc that are not composite ML-DSA.
		{"1.3.6.1.5.5.7.6.36", ""},
		{"1.3.6.1.5.5.7.6.55", ""},
		{"1.2.840.113549.1.1.11", ""},
	}
	for _, tt := range tests {
		if got := PQCSigAlgMaturity(tt.oid); got != tt.want {
			t.Errorf("PQCSigAlgMaturity(%q) = %q, want %q", tt.oid, got, tt.want)
		}
	}
}

func TestLookupPQCPublicKeyAlgName(t *testing.T) {
	tests := []struct {
		oid  string
		want string
	}{
		// ML-KEM SubjectPublicKeyInfo OIDs (RFC 9935).
		{"2.16.840.1.101.3.4.4.1", "ML-KEM-512"},
		{"2.16.840.1.101.3.4.4.2", "ML-KEM-768"},
		{"2.16.840.1.101.3.4.4.3", "ML-KEM-1024"},
		// Signature keys use the same OID in SPKI as in signatureAlgorithm.
		{"2.16.840.1.101.3.4.3.18", "mldsa65"},
		{"1.3.6.1.5.5.7.6.48", "MLDSA65-Ed25519-SHA512"},
		// Classical / unknown.
		{"1.2.840.10045.2.1", ""},
		{"2.16.840.1.101.3.4.4.4", ""},
	}
	for _, tt := range tests {
		got := LookupPQCPublicKeyAlgName(tt.oid)
		if got != tt.want {
			t.Errorf("LookupPQCPublicKeyAlgName(%q) = %q, want %q", tt.oid, got, tt.want)
		}
		if got != "" {
			if c := ClassifyAlgorithm(got, "", 0); c.Risk != RiskSafe {
				t.Errorf("%s (%s): Risk = %q, want %q", tt.oid, got, c.Risk, RiskSafe)
			}
		}
	}
}

func TestClassifyAlgorithm_StandardsRefresh(t *testing.T) {
	// TLS 1.3 brainpool groups are classical ECDH.
	for _, name := range []string{"brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13"} {
		c := ClassifyAlgorithm(name, "", 0)
		if c.Risk != RiskVulnerable || c.HNDLRisk != HNDLImmediate {
			t.Errorf("%s: got %q/%q, want vulnerable/immediate", name, c.Risk, c.HNDLRisk)
		}
	}
	if c := ClassifyAlgorithm("brainpoolP384r1tls13", "key-agree", 0); c.TargetAlgorithm != "ML-KEM-1024" {
		t.Errorf("brainpoolP384r1tls13 target = %q, want ML-KEM-1024", c.TargetAlgorithm)
	}

	// HAWK was withdrawn from the NIST on-ramp after a vulnerability.
	for _, name := range []string{"HAWK", "HAWK-512", "HAWK-1024", "hawk512"} {
		c := ClassifyAlgorithm(name, "signature", 0)
		if c.Risk != RiskDeprecated {
			t.Errorf("%s: Risk = %q, want %q", name, c.Risk, RiskDeprecated)
		}
		if !strings.Contains(c.Recommendation, "withdrawn") {
			t.Errorf("%s: recommendation should say it was withdrawn, got %q", name, c.Recommendation)
		}
	}

	// Round-3 additional-signature candidates: PQ, but not a standard.
	for _, name := range []string{"FAEST", "MAYO", "MAYO-2", "MQOM", "QR-UOV", "SDitH", "SNOVA", "SQIsign", "SQIsign-I", "UOV", "UOV-Ip"} {
		c := ClassifyAlgorithm(name, "signature", 0)
		if c.Risk != RiskSafe || c.Severity != SeverityInfo {
			t.Errorf("%s: got %q/%q, want safe/info", name, c.Risk, c.Severity)
		}
		if !strings.Contains(c.Recommendation, "candidate") || !strings.Contains(c.Recommendation, "not standardized") {
			t.Errorf("%s: recommendation should flag candidate status, got %q", name, c.Recommendation)
		}
	}

	// Selected-but-pending standards name their FIPS number.
	if c := ClassifyAlgorithm("HQC-128", "kem", 0); c.Risk != RiskSafe || !strings.Contains(c.Recommendation, "FIPS 207") {
		t.Errorf("HQC: got %q, rec %q", c.Risk, c.Recommendation)
	}
	for _, name := range []string{"Falcon-512", "FN-DSA-512"} {
		if c := ClassifyAlgorithm(name, "signature", 0); c.Risk != RiskSafe || !strings.Contains(c.Recommendation, "FIPS 206 (FN-DSA) pending") {
			t.Errorf("%s: got %q, rec %q", name, c.Risk, c.Recommendation)
		}
	}

	// 224-bit hashes carry the SP 800-131A r3 transition note.
	for _, name := range []string{"SHA-224", "SHA-512/224", "SHA3-224"} {
		c := ClassifyAlgorithm(name, "hash", 0)
		if c.Risk != RiskWeakened {
			t.Errorf("%s: Risk = %q, want %q", name, c.Risk, RiskWeakened)
		}
		if !strings.Contains(c.Recommendation, "SP 800-131A") || !strings.Contains(c.Recommendation, "2030") {
			t.Errorf("%s: recommendation = %q, want the SP 800-131A r3 note", name, c.Recommendation)
		}
	}

	// The second draft Kyber hybrid is pre-standard, never classical P-256.
	c := ClassifyAlgorithm("SecP256r1Kyber768Draft00", "kem", 0)
	if c.Risk != RiskDeprecated || c.Severity != SeverityMedium || c.HNDLRisk != "" {
		t.Errorf("SecP256r1Kyber768Draft00: got %q/%q/%q, want deprecated/medium/no HNDL", c.Risk, c.Severity, c.HNDLRisk)
	}
	if c.TargetAlgorithm != "SecP256r1MLKEM768" {
		t.Errorf("SecP256r1Kyber768Draft00 target = %q, want SecP256r1MLKEM768", c.TargetAlgorithm)
	}
}

// The transition dates quoted to users come from NIST IR 8547, which applies
// to everyone; CNSA 2.0 only binds national security systems and must not be
// presented as "the" deadline.
func TestRecommendations_CiteIR8547(t *testing.T) {
	cases := []struct{ name, primitive string }{
		{"ECDH", "key-agree"}, {"ECDH", ""}, {"X25519", ""}, {"DH", ""}, {"RSAES-OAEP", ""},
		{"ECC", ""}, {"RSA", "signature"}, {"RSA", "kem"},
	}
	for _, tc := range cases {
		c := ClassifyAlgorithm(tc.name, tc.primitive, 0)
		if strings.Contains(c.Recommendation, "CNSA 2.0 deadline: 2030") {
			t.Errorf("%s/%s: stale CNSA-only deadline text: %q", tc.name, tc.primitive, c.Recommendation)
		}
		if !strings.Contains(c.Recommendation, "NIST IR 8547") || !strings.Contains(c.Recommendation, "2035") {
			t.Errorf("%s/%s: recommendation should cite NIST IR 8547 and 2035: %q", tc.name, tc.primitive, c.Recommendation)
		}
	}
	if c := ClassifyAlgorithm("ECDSA", "signature", 0); strings.Contains(c.Recommendation, "(IETF draft)") {
		t.Errorf("composite signature citation is stale: %q", c.Recommendation)
	}
}
