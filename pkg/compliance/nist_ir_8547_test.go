package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var nist8547 = nistIR8547Framework{}

func nist8547Finding(name, prim string, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: prim},
		QuantumRisk: qr,
	}
}

func TestNIST8547_QuantumVulnerable(t *testing.T) {
	for _, alg := range []string{"RSA-2048", "ECDH", "ECDSA", "DH-2048"} {
		t.Run(alg, func(t *testing.T) {
			f := nist8547Finding(alg, "kem", findings.QRVulnerable)
			v := nist8547.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 1 {
				t.Fatalf("expected 1 violation, got %d", len(v))
			}
			if v[0].Rule != "nist8547-quantum-vulnerable" {
				t.Errorf("rule = %q, want nist8547-quantum-vulnerable", v[0].Rule)
			}
		})
	}
}

// TestNIST8547_DeprecationDeadlines verifies the correct deadlines per IR 8547 §3.1 Table 1.
// All quantum-vulnerable algorithms (RSA, ECDSA, DH, MD5, etc.) use the 2030-12-31 deprecation
// deadline. The 2035 disallow date is referenced in the message text only.
// MD5 used to be in this table; classically deprecated algorithms are no
// longer reported under the IR 8547 rule (see TestNIST8547_ClassicallyDeprecated).
func TestNIST8547_DeprecationDeadlines(t *testing.T) {
	tests := []struct {
		name string
		prim string
		qr   findings.QuantumRisk
	}{
		{"RSA-2048", "kem", findings.QRVulnerable},
		{"ECDSA", "signature", findings.QRVulnerable},
		{"DH-2048", "kem", findings.QRVulnerable},
		// The final report dropped the draft's 112-bit / 128-bit split: 128-bit
		// strength parameters are deprecated after 2030 like RSA-2048.
		{"RSA-3072", "signature", findings.QRVulnerable},
		{"ECDSA-P256", "signature", findings.QRVulnerable},
		{"ECDH-P384", "key-agree", findings.QRVulnerable},
		{"Ed25519", "signature", findings.QRVulnerable},
	}
	for _, tt := range tests {
		t.Run(tt.name+" gets 2030 deadline", func(t *testing.T) {
			f := nist8547Finding(tt.name, tt.prim, tt.qr)
			v := nist8547.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 1 {
				t.Fatalf("expected 1 violation, got %d", len(v))
			}
			if v[0].Deadline != nist8547DeprecateDate {
				t.Errorf("deadline = %q, want %q (nist8547DeprecateDate)", v[0].Deadline, nist8547DeprecateDate)
			}
		})
	}
}

// TestNIST8547_SLHDSAPasses verifies SLH-DSA is approved (unlike CNSA 2.0).
func TestNIST8547_SLHDSAPasses(t *testing.T) {
	for _, name := range []string{"SLH-DSA", "SLH-DSA-128f", "SLH-DSA-256s"} {
		t.Run(name, func(t *testing.T) {
			f := nist8547Finding(name, "signature", findings.QRSafe)
			v := nist8547.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("SLH-DSA should pass NIST IR 8547; got: %+v", v)
			}
		})
	}
}

// TestNIST8547_AllMLKEMPasses verifies all ML-KEM parameter sets pass.
func TestNIST8547_AllMLKEMPasses(t *testing.T) {
	for _, name := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		t.Run(name, func(t *testing.T) {
			f := nist8547Finding(name, "kem", findings.QRSafe)
			v := nist8547.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("%q should pass NIST IR 8547; got: %+v", name, v)
			}
		})
	}
}

// TestNIST8547_AllMLDSAPasses verifies all ML-DSA parameter sets pass.
func TestNIST8547_AllMLDSAPasses(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			f := nist8547Finding(name, "signature", findings.QRSafe)
			v := nist8547.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("%q should pass NIST IR 8547; got: %+v", name, v)
			}
		})
	}
}

func TestNIST8547_EmptyInput(t *testing.T) {
	if v := nist8547.Evaluate(nil); v != nil {
		t.Errorf("expected nil for nil input, got %v", v)
	}
}

func TestNIST8547_RegistrationAndID(t *testing.T) {
	fw, ok := Get("nist-ir-8547")
	if !ok {
		t.Fatal("nist-ir-8547 not found in registry")
	}
	if fw.ID() != "nist-ir-8547" {
		t.Errorf("ID = %q, want nist-ir-8547", fw.ID())
	}
	if fw.Name() != "NIST IR 8547" {
		t.Errorf("Name = %q, want NIST IR 8547", fw.Name())
	}
}

// TestNIST8547_Below112BitAlreadyDisallowed: RSA/DH below 2048 bits and ECC
// below 224 bits are disallowed today on classical grounds; they must not be
// given until 2030.
func TestNIST8547_Below112BitAlreadyDisallowed(t *testing.T) {
	orig := complianceNow
	complianceNow = func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) }
	defer func() { complianceNow = orig }()

	cases := []findings.UnifiedFinding{
		nist8547Finding("RSA-1024", "signature", findings.QRVulnerable),
		{Algorithm: &findings.Algorithm{Name: "RSA", Primitive: "pke", KeySize: 1024}, QuantumRisk: findings.QRVulnerable},
		nist8547Finding("DH-1024", "key-agree", findings.QRVulnerable),
		nist8547Finding("ECDSA-P192", "signature", findings.QRVulnerable),
		{Algorithm: &findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "secp160r1"}, QuantumRisk: findings.QRVulnerable},
		nist8547Finding("diffie-hellman-group1-sha1", "kex", findings.QRVulnerable),
	}
	for _, f := range cases {
		v := nist8547.Evaluate([]findings.UnifiedFinding{f})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", f.Algorithm.Name, len(v))
		}
		if v[0].Rule != "nist8547-disallowed" {
			t.Errorf("%s: rule = %q, want nist8547-disallowed", f.Algorithm.Name, v[0].Rule)
		}
		if v[0].Deadline != "2026-12-02" {
			t.Errorf("%s: deadline = %q, want today (2026-12-02)", f.Algorithm.Name, v[0].Deadline)
		}
	}

	// 2048-bit RSA and P-224+ curves are not below 112 bits.
	for _, f := range []findings.UnifiedFinding{
		nist8547Finding("RSA-2048", "signature", findings.QRVulnerable),
		nist8547Finding("ECDSA-P256", "signature", findings.QRVulnerable),
		{Algorithm: &findings.Algorithm{Name: "ECDSA", Primitive: "signature", KeySize: 256}, QuantumRisk: findings.QRVulnerable},
		nist8547Finding("X25519", "key-agree", findings.QRVulnerable),
	} {
		v := nist8547.Evaluate([]findings.UnifiedFinding{f})
		if len(v) != 1 || v[0].Rule != "nist8547-quantum-vulnerable" {
			t.Errorf("%s: want nist8547-quantum-vulnerable, got %+v", f.Algorithm.Name, v)
		}
	}
}

// TestNIST8547_RemediationFollowsUse: an RSA signature must be sent to
// ML-DSA / SLH-DSA, not to ML-KEM; RSA key transport goes to ML-KEM.
func TestNIST8547_RemediationFollowsUse(t *testing.T) {
	sig := nist8547.Evaluate([]findings.UnifiedFinding{nist8547Finding("RSA-2048", "signature", findings.QRVulnerable)})
	if len(sig) != 1 || !strings.Contains(sig[0].Remediation, "ML-DSA") || strings.Contains(sig[0].Remediation, "ML-KEM") {
		t.Errorf("RSA signature remediation should name ML-DSA and not ML-KEM, got %+v", sig)
	}
	pss := nist8547.Evaluate([]findings.UnifiedFinding{nist8547Finding("RSASSA-PSS", "", findings.QRVulnerable)})
	if len(pss) != 1 || !strings.Contains(pss[0].Remediation, "ML-DSA") || strings.Contains(pss[0].Remediation, "ML-KEM") {
		t.Errorf("RSASSA-PSS remediation should name ML-DSA and not ML-KEM, got %+v", pss)
	}
	kex := nist8547.Evaluate([]findings.UnifiedFinding{nist8547Finding("RSA-2048", "pke", findings.QRVulnerable)})
	if len(kex) != 1 || !strings.Contains(kex[0].Remediation, "ML-KEM") || strings.Contains(kex[0].Remediation, "ML-DSA") {
		t.Errorf("RSA key transport remediation should name ML-KEM and not ML-DSA, got %+v", kex)
	}
	unknown := nist8547.Evaluate([]findings.UnifiedFinding{nist8547Finding("RSA", "", findings.QRVulnerable)})
	if len(unknown) != 1 || !strings.Contains(unknown[0].Remediation, "ML-KEM") || !strings.Contains(unknown[0].Remediation, "ML-DSA") {
		t.Errorf("RSA of unknown use should name both ML-KEM and ML-DSA, got %+v", unknown)
	}
}

// TestNIST8547_ClassicallyDeprecated: MD5, SHA-1, DES, RC4 and TLS 1.0 are
// SP 800-131A matters, not PQC-transition matters, and must not be told to
// migrate to PQC algorithms.
func TestNIST8547_ClassicallyDeprecated(t *testing.T) {
	for _, tt := range []struct{ name, prim string }{
		{"MD5", "hash"}, {"SHA-1", "hash"}, {"DES", "symmetric"}, {"RC4", "symmetric"}, {"TLSv1.0", "protocol"},
	} {
		v := nist8547.Evaluate([]findings.UnifiedFinding{nist8547Finding(tt.name, tt.prim, findings.QRDeprecated)})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", tt.name, len(v))
		}
		if v[0].Rule != "nist-sp800-131a-disallowed" {
			t.Errorf("%s: rule = %q, want nist-sp800-131a-disallowed", tt.name, v[0].Rule)
		}
		for _, pqc := range []string{"ML-KEM", "ML-DSA", "FIPS 203"} {
			if strings.Contains(v[0].Remediation, pqc) || strings.Contains(v[0].Message, pqc) {
				t.Errorf("%s: classical deprecation must not recommend %s: %+v", tt.name, pqc, v[0])
			}
		}
	}
}

// TestNIST8547_PreStandardPQC: Kyber / Dilithium get a "move to the FIPS
// algorithm" advisory, not a quantum-vulnerable violation.
func TestNIST8547_PreStandardPQC(t *testing.T) {
	for name, fips := range map[string]string{"Kyber768": "ML-KEM", "Dilithium3": "ML-DSA", "X25519Kyber768Draft00": "ML-KEM"} {
		v := nist8547.Evaluate([]findings.UnifiedFinding{nist8547Finding(name, "", findings.QRDeprecated)})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", name, len(v))
		}
		if v[0].Rule != "nist8547-pre-standard-pqc" || v[0].Severity != "warn" {
			t.Errorf("%s: want warn nist8547-pre-standard-pqc, got %+v", name, v[0])
		}
		if !strings.Contains(v[0].Remediation, fips) {
			t.Errorf("%s: remediation should name %s, got %q", name, fips, v[0].Remediation)
		}
	}
}

// TestNIST8547_CitesFinal: the framework must cite the final report
// (2026-10-27), not the withdrawn 2024 draft, and list both transition dates.
func TestNIST8547_CitesFinal(t *testing.T) {
	desc := nist8547.Description()
	if !strings.Contains(desc, "Final") || strings.Contains(desc, "Draft") || strings.Contains(desc, "2024") {
		t.Errorf("Description() should cite the final report, got %q", desc)
	}
	var dates []string
	for _, d := range nist8547.Deadlines() {
		dates = append(dates, d.Date)
		if strings.Contains(d.Description, "new federal") {
			t.Errorf("deadline text must not limit the date to new systems: %q", d.Description)
		}
	}
	if strings.Join(dates, ",") != "2030-12-31,2035-12-31" {
		t.Errorf("Deadlines() dates = %v, want 2030-12-31 and 2035-12-31", dates)
	}
	var standards []string
	for _, a := range nist8547.ApprovedAlgos() {
		standards = append(standards, a.Standard)
	}
	joined := strings.Join(standards, "; ")
	for _, want := range []string{"SP 800-227", "FIPS 206 (pending)", "FIPS 207 (pending)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ApprovedAlgos() should reference %s, got %s", want, joined)
		}
	}
}
