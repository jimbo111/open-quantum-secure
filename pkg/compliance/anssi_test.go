package compliance

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var anssi = anssiFramework{}

func TestANSSI_QuantumVulnerable(t *testing.T) {
	tests := []string{"RSA-2048", "ECDH", "DH-2048", "ECDSA"}
	for _, alg := range tests {
		t.Run(alg, func(t *testing.T) {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: alg, Primitive: "kem"},
				QuantumRisk: findings.QRVulnerable,
			}
			v := anssi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 1 {
				t.Fatalf("expected 1 violation, got %d", len(v))
			}
			if v[0].Rule != "anssi-quantum-vulnerable" {
				t.Errorf("rule = %q, want anssi-quantum-vulnerable", v[0].Rule)
			}
		})
	}
}

func TestANSSI_HybridKEMPasses(t *testing.T) {
	hybrids := []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
	for _, h := range hybrids {
		t.Run(h, func(t *testing.T) {
			f := findings.UnifiedFinding{
				Algorithm:           &findings.Algorithm{Name: h, Primitive: "kem"},
				NegotiatedGroupName: h,
				QuantumRisk:         findings.QRSafe,
			}
			v := anssi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("hybrid KEM %q should pass ANSSI; got: %+v", h, v)
			}
		})
	}
}

func TestANSSI_PureMLKEMKEX_Flagged(t *testing.T) {
	for _, name := range []string{"ML-KEM-768", "MLKEM1024", "ML-KEM-512"} {
		t.Run(name, func(t *testing.T) {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: name, Primitive: "kem"},
				QuantumRisk: findings.QRSafe,
			}
			v := anssi.Evaluate([]findings.UnifiedFinding{f})
			if !xfHasRule(v, "anssi-hybrid-kem-required") {
				t.Errorf("pure ML-KEM KEM %q should get anssi-hybrid-kem-required, got %s", name, xfRules(v))
			}
			// ML-KEM-512 additionally gets the parameter-level advisory.
			wantLevel := name == "ML-KEM-512"
			if xfHasRule(v, "anssi-ml-kem-level") != wantLevel {
				t.Errorf("%q: anssi-ml-kem-level present = %v, want %v", name, !wantLevel, wantLevel)
			}
			if errs := xfErrors(v); len(errs) != 0 {
				t.Errorf("%q: PQC KEM advisories must be warn-level, got %s", name, xfRules(errs))
			}
		})
	}
}

func TestANSSI_SLHDSAPasses(t *testing.T) {
	for _, name := range []string{"SLH-DSA", "SLH-DSA-128f", "SLH-DSA-256s"} {
		t.Run(name, func(t *testing.T) {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: name, Primitive: "signature"},
				QuantumRisk: findings.QRSafe,
			}
			v := anssi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("SLH-DSA should be ANSSI-approved; got: %+v", v)
			}
		})
	}
}

// TestANSSI_MLDSAAllLevelsPasses: no ML-DSA parameter set is a blocking
// violation. (It used to assert zero violations; standalone ML-DSA now gets
// the warn-level hybrid-signature advisory, and ML-DSA-44 the level advisory.)
func TestANSSI_MLDSAAllLevelsPasses(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: name, Primitive: "signature"},
				QuantumRisk: findings.QRSafe,
			}
			v := anssi.Evaluate([]findings.UnifiedFinding{f})
			if errs := xfErrors(v); len(errs) != 0 {
				t.Errorf("%q should pass ANSSI; got: %+v", name, errs)
			}
		})
	}
}

// TestANSSI_HybridSeverityIsWarn verifies the hybrid-kem-required rule has
// Severity "warn" (recommendation, not normative requirement per ANSSI §1.1-§1.2).
func TestANSSI_HybridSeverityIsWarn(t *testing.T) {
	f := findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: "ML-KEM-768", Primitive: "kem"},
		QuantumRisk: findings.QRSafe,
	}
	v := anssi.Evaluate([]findings.UnifiedFinding{f})
	if len(v) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(v))
	}
	if v[0].Rule != "anssi-hybrid-kem-required" {
		t.Errorf("rule = %q, want anssi-hybrid-kem-required", v[0].Rule)
	}
	if v[0].Severity != "warn" {
		t.Errorf("severity = %q, want warn", v[0].Severity)
	}
}

func TestANSSI_EmptyInput(t *testing.T) {
	if v := anssi.Evaluate(nil); v != nil {
		t.Errorf("expected nil for nil input, got %v", v)
	}
}

// TestANSSI_HybridRule_DoesNotOverfireOnNonKEX is the regression test for
// ultrareview bug_005. The TLS probe's applyGroupFields stamps
// NegotiatedGroupName onto EVERY finding in a connection (cipher, MAC, cert
// key, cert sig, kex). The old isKEMPrimitive short-circuited on NGN, causing
// the anssi-hybrid-kem-required rule to fire on cipher + MAC + cert findings,
// producing duplicate and mis-attributed violations like "AES-256-GCM is a
// non-hybrid KEM". Fix removes the NGN shortcut; primitive check is
// authoritative. Only the actual kex finding now triggers the rule.
func TestANSSI_HybridRule_DoesNotOverfireOnNonKEX(t *testing.T) {
	// Simulate a TLS-probe session negotiating pure ML-KEM-768: 5 findings all
	// share NegotiatedGroupName="MLKEM768" but only the kex finding is a KEM.
	ngn := "MLKEM768"
	ff := []findings.UnifiedFinding{
		{
			NegotiatedGroupName: ngn,
			Algorithm:           &findings.Algorithm{Name: "MLKEM768", Primitive: "key-exchange"},
			QuantumRisk:         findings.QRSafe,
		},
		{
			NegotiatedGroupName: ngn,
			Algorithm:           &findings.Algorithm{Name: "AES-256-GCM", Primitive: "symmetric", KeySize: 256},
			QuantumRisk:         findings.QRSafe,
		},
		{
			NegotiatedGroupName: ngn,
			Algorithm:           &findings.Algorithm{Name: "SHA-384", Primitive: "hash", KeySize: 384},
			QuantumRisk:         findings.QRSafe,
		},
		{
			NegotiatedGroupName: ngn,
			Algorithm:           &findings.Algorithm{Name: "ECDSA", Primitive: "signature"},
			QuantumRisk:         findings.QRVulnerable,
		},
		{
			NegotiatedGroupName: ngn,
			Algorithm:           &findings.Algorithm{Name: "SHA256-RSA", Primitive: "digital-signature"},
			QuantumRisk:         findings.QRVulnerable,
		},
	}
	v := anssi.Evaluate(ff)
	// Expect: 1 hybrid-kem-required on the KEX finding + 2 quantum-vulnerable on the ECDSA/RSA sigs = 3 total.
	// NOT: 5× hybrid-kem-required (one per finding).
	hybridCount := 0
	for _, vi := range v {
		if vi.Rule == "anssi-hybrid-kem-required" {
			hybridCount++
			if vi.Algorithm != "MLKEM768" {
				t.Errorf("hybrid rule fired on non-KEX finding: Algorithm=%q (expected MLKEM768 only)", vi.Algorithm)
			}
		}
	}
	if hybridCount != 1 {
		t.Errorf("anssi-hybrid-kem-required fired %d times (expected 1 — only on KEX finding). Full violations: %+v", hybridCount, v)
	}
}

func TestANSSI_RegistrationAndID(t *testing.T) {
	fw, ok := Get("anssi-guide-pqc")
	if !ok {
		t.Fatal("anssi-guide-pqc not found in registry")
	}
	if fw.ID() != "anssi-guide-pqc" {
		t.Errorf("ID = %q, want anssi-guide-pqc", fw.ID())
	}
	if fw.Name() != "ANSSI Guide PQC" {
		t.Errorf("Name = %q, want ANSSI Guide PQC", fw.Name())
	}
}

func anssiFinding(name, prim string, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: prim},
		QuantumRisk: qr,
	}
}

// TestANSSI_MessageFollowsPrimitive: every quantum-vulnerable finding used to
// be told to adopt a hybrid KEM, including signatures and broken hashes.
func TestANSSI_MessageFollowsPrimitive(t *testing.T) {
	sig := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding("RSA-2048", "signature", findings.QRVulnerable)})
	if len(sig) != 1 || sig[0].Rule != "anssi-quantum-vulnerable" {
		t.Fatalf("RSA signature: want one anssi-quantum-vulnerable violation, got %+v", sig)
	}
	if !strings.Contains(sig[0].Message+sig[0].Remediation, "ML-DSA") {
		t.Errorf("RSA signature guidance should mention ML-DSA, got %+v", sig[0])
	}
	if strings.Contains(sig[0].Remediation, "hybrid KEM") {
		t.Errorf("RSA signature must not be told to use a hybrid KEM: %q", sig[0].Remediation)
	}

	kex := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding("ECDH", "key-agree", findings.QRVulnerable)})
	if len(kex) != 1 || !strings.Contains(kex[0].Remediation, "hybrid KEM") {
		t.Errorf("ECDH guidance should recommend a hybrid KEM, got %+v", kex)
	}

	for _, name := range []string{"MD5", "SHA-1"} {
		h := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding(name, "hash", findings.QRDeprecated)})
		if len(h) != 1 || h[0].Rule != "anssi-deprecated" {
			t.Fatalf("%s: want one anssi-deprecated violation, got %+v", name, h)
		}
		text := h[0].Message + " " + h[0].Remediation
		if strings.Contains(text, "quantum-vulnerable") || strings.Contains(text, "KEM") {
			t.Errorf("%s is a deprecated hash, not a quantum-vulnerable key exchange: %+v", name, h[0])
		}
		if !strings.Contains(h[0].Remediation, "SHA-256") {
			t.Errorf("%s remediation should name SHA-256 or stronger, got %q", name, h[0].Remediation)
		}
	}
}

// TestANSSI_ParameterLevelAdvisories: ML-KEM below 768 and ML-DSA below 65
// get warn-level advisories.
func TestANSSI_ParameterLevelAdvisories(t *testing.T) {
	tests := []struct {
		name, prim, rule string
		want             bool
	}{
		{"ML-KEM-512", "kem", "anssi-ml-kem-level", true},
		{"X25519MLKEM512", "key-agree", "anssi-ml-kem-level", true},
		{"ML-KEM-768", "kem", "anssi-ml-kem-level", false},
		{"X25519MLKEM768", "key-agree", "anssi-ml-kem-level", false},
		{"mlkem768x25519-sha256", "kex", "anssi-ml-kem-level", false},
		{"ML-KEM-1024", "kem", "anssi-ml-kem-level", false},
		{"ML-DSA-44", "signature", "anssi-ml-dsa-level", true},
		{"MLDSA44", "signature", "anssi-ml-dsa-level", true},
		{"ML-DSA-65", "signature", "anssi-ml-dsa-level", false},
		{"ML-DSA-87", "signature", "anssi-ml-dsa-level", false},
	}
	for _, tt := range tests {
		v := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding(tt.name, tt.prim, findings.QRSafe)})
		if got := xfHasRule(v, tt.rule); got != tt.want {
			t.Errorf("%s: %s present = %v, want %v (got %s)", tt.name, tt.rule, got, tt.want, xfRules(v))
		}
		if errs := xfErrors(v); len(errs) != 0 {
			t.Errorf("%s: parameter-level advisories must be warn-level, got %s", tt.name, xfRules(errs))
		}
	}
}

// TestANSSI_HybridSignatureAdvisory: non-hash-based PQC signatures should be
// hybridised; hash-based signatures (SLH-DSA, XMSS, LMS) are exempt.
func TestANSSI_HybridSignatureAdvisory(t *testing.T) {
	const rule = "anssi-hybrid-signature-recommended"
	warn := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "FN-DSA-512"}
	for _, name := range warn {
		v := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding(name, "signature", findings.QRSafe)})
		if !xfHasRule(v, rule) {
			t.Errorf("%s: standalone PQC signature should get %s, got %s", name, rule, xfRules(v))
		}
	}
	clean := []string{
		"SLH-DSA-SHA2-128s", "slhdsa-shake-256f", "XMSS", "XMSS^MT", "LMS", "HSS",
		"MLDSA65-ECDSA-P256-SHA512", "p256_mldsa44",
	}
	for _, name := range clean {
		v := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding(name, "signature", findings.QRSafe)})
		if xfHasRule(v, rule) {
			t.Errorf("%s: hash-based or hybrid signature must not get %s", name, rule)
		}
	}
	// SLH-DSA without a hybrid is fully clean.
	if v := anssi.Evaluate([]findings.UnifiedFinding{anssiFinding("SLH-DSA-SHA2-128s", "signature", findings.QRSafe)}); len(v) != 0 {
		t.Errorf("SLH-DSA should produce no violation, got %s", xfRules(v))
	}
}

// TestANSSI_MilestonesAndSource: 2027 qualification and 2030 procurement
// milestones, and the cited documents.
func TestANSSI_MilestonesAndSource(t *testing.T) {
	var dates []string
	for _, d := range anssi.Deadlines() {
		dates = append(dates, d.Date)
	}
	if got := strings.Join(dates, ","); got != "2027-01-01,2030-12-31" {
		t.Errorf("Deadlines() dates = %s, want 2027-01-01,2030-12-31", got)
	}
	desc := anssi.Description()
	if !strings.Contains(desc, "ANSSI views on the Post-Quantum Cryptography transition") || !strings.Contains(desc, "FAQ") {
		t.Errorf("Description() should cite the ANSSI views papers and the PQC FAQ, got %q", desc)
	}
}
