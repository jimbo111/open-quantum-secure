package compliance

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var bsi = bsiTR02102Framework{}

func bsiKEMFinding(name string, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: "kem"},
		QuantumRisk: qr,
	}
}

func bsiTLSFinding(groupName string, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:           &findings.Algorithm{Name: groupName, Primitive: "kem"},
		NegotiatedGroupName: groupName,
		QuantumRisk:         qr,
	}
}

func bsiSigFinding(name string, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: "signature"},
		QuantumRisk: qr,
	}
}

// TestBSI_QuantumVulnerable verifies RSA/ECDH trigger a quantum-vulnerable violation.
func TestBSI_QuantumVulnerable(t *testing.T) {
	tests := []struct {
		name string
		alg  string
	}{
		{"RSA-2048", "RSA-2048"},
		{"ECDH", "ECDH"},
		{"DH-2048", "DH-2048"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := bsiKEMFinding(tt.alg, findings.QRVulnerable)
			v := bsi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 1 {
				t.Fatalf("expected 1 violation, got %d", len(v))
			}
			if v[0].Rule != "bsi-quantum-vulnerable" {
				t.Errorf("rule = %q, want bsi-quantum-vulnerable", v[0].Rule)
			}
		})
	}
}

// TestBSI_HybridKEMPasses verifies that hybrid KEM names are NOT flagged.
func TestBSI_HybridKEMPasses(t *testing.T) {
	hybrids := []string{
		"X25519MLKEM768",
		"SecP256r1MLKEM768",
		"SecP384r1MLKEM1024",
	}
	for _, h := range hybrids {
		t.Run(h, func(t *testing.T) {
			f := bsiTLSFinding(h, findings.QRSafe)
			v := bsi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("hybrid KEM %q should pass BSI; got violations: %+v", h, v)
			}
		})
	}
}

// TestBSI_PureMLKEMKEX_Flagged verifies that pure (non-hybrid) ML-KEM used as KEM
// is flagged with bsi-hybrid-kem-required.
func TestBSI_PureMLKEMKEX_Flagged(t *testing.T) {
	pures := []string{"MLKEM512", "MLKEM768", "MLKEM1024", "ML-KEM-768", "ML-KEM-1024"}
	for _, p := range pures {
		t.Run(p, func(t *testing.T) {
			f := bsiKEMFinding(p, findings.QRSafe)
			v := bsi.Evaluate([]findings.UnifiedFinding{f})
			if !xfHasRule(v, "bsi-hybrid-kem-required") {
				t.Fatalf("pure ML-KEM KEM %q should get bsi-hybrid-kem-required, got %s", p, xfRules(v))
			}
			// ML-KEM-512 additionally gets the category advisory.
			wantCategory := p == "MLKEM512"
			if xfHasRule(v, "bsi-ml-kem-category") != wantCategory {
				t.Errorf("%q: bsi-ml-kem-category present = %v, want %v", p, !wantCategory, wantCategory)
			}
			for _, vv := range v {
				if vv.Severity != "warn" {
					t.Errorf("%q: rule %s severity = %q, want warn", p, vv.Rule, vv.Severity)
				}
				if vv.Deadline != bsiDeadlineKEX {
					t.Errorf("deadline = %q, want %q", vv.Deadline, bsiDeadlineKEX)
				}
			}
		})
	}
}

// TestBSI_PureMLKEMTLS_Flagged verifies TLS probe findings with pure MLKEM groups are flagged.
func TestBSI_PureMLKEMTLS_Flagged(t *testing.T) {
	f := bsiTLSFinding("MLKEM768", findings.QRSafe)
	v := bsi.Evaluate([]findings.UnifiedFinding{f})
	if len(v) != 1 {
		t.Fatalf("expected 1 violation for pure TLS MLKEM768, got %d", len(v))
	}
	if v[0].Rule != "bsi-hybrid-kem-required" {
		t.Errorf("rule = %q, want bsi-hybrid-kem-required", v[0].Rule)
	}
}

// TestBSI_SLHDSAPasses verifies SLH-DSA passes BSI (unlike CNSA 2.0).
func TestBSI_SLHDSAPasses(t *testing.T) {
	for _, name := range []string{"SLH-DSA", "SLH-DSA-128f", "SLH-DSA-256s"} {
		t.Run(name, func(t *testing.T) {
			f := bsiSigFinding(name, findings.QRSafe)
			v := bsi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("SLH-DSA should be BSI-approved; got: %+v", v)
			}
		})
	}
}

// TestBSI_MLDSAAllLevelsPasses verifies ML-DSA-44/65/87 all pass BSI.
func TestBSI_MLDSAAllLevelsPasses(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			f := bsiSigFinding(name, findings.QRSafe)
			v := bsi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("%q should pass BSI; got: %+v", name, v)
			}
		})
	}
}

// TestBSI_HQCNotFlagged verifies HQC produces no violation under BSI (unlike
// CNSA 2.0's default-deny). HQC is not listed in TR-02102-1, so it is also
// not presented as approved: see TestBSI_ApprovedAlgosAndCitation.
func TestBSI_HQCNotFlagged(t *testing.T) {
	for _, name := range []string{"HQC", "HQC-128", "HQC-256"} {
		t.Run(name, func(t *testing.T) {
			f := bsiKEMFinding(name, findings.QRSafe)
			// HQC has KEM primitive but is not ML-KEM — no hybrid-required rule.
			v := bsi.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("HQC should not be a BSI violation; got: %+v", v)
			}
		})
	}
}

// TestBSI_HybridSeverityIsWarn verifies the hybrid-kem-required rule has
// Severity "warn" (strong recommendation, not a hard normative requirement).
func TestBSI_HybridSeverityIsWarn(t *testing.T) {
	f := bsiKEMFinding("ML-KEM-768", findings.QRSafe)
	v := bsi.Evaluate([]findings.UnifiedFinding{f})
	if len(v) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(v))
	}
	if v[0].Rule != "bsi-hybrid-kem-required" {
		t.Errorf("rule = %q, want bsi-hybrid-kem-required", v[0].Rule)
	}
	if v[0].Severity != "warn" {
		t.Errorf("severity = %q, want warn", v[0].Severity)
	}
}

// TestBSI_EmptyInput returns nil.
func TestBSI_EmptyInput(t *testing.T) {
	if v := bsi.Evaluate(nil); v != nil {
		t.Errorf("expected nil for nil input, got %v", v)
	}
	if v := bsi.Evaluate([]findings.UnifiedFinding{}); v != nil {
		t.Errorf("expected nil for empty input, got %v", v)
	}
}

// TestBSI_RegistrationAndID verifies framework is registered and returns correct IDs.
func TestBSI_RegistrationAndID(t *testing.T) {
	fw, ok := Get("bsi-tr-02102")
	if !ok {
		t.Fatal("bsi-tr-02102 not found in registry")
	}
	if fw.ID() != "bsi-tr-02102" {
		t.Errorf("ID = %q, want bsi-tr-02102", fw.ID())
	}
	if fw.Name() != "BSI TR-02102" {
		t.Errorf("Name = %q, want BSI TR-02102", fw.Name())
	}
}

// TestBSI_MLKEMCategoryAdvisory: TR-02102-1 recommends only category 3/5 KEM
// parameter sets; ML-KEM-512 and FrodoKEM-640 get a warning.
func TestBSI_MLKEMCategoryAdvisory(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"ML-KEM-512", true},
		{"MLKEM512", true},
		{"X25519MLKEM512", true},
		{"FrodoKEM-640", true},
		{"FrodoKEM-640-AES", true},
		{"ML-KEM-768", false},
		{"ML-KEM-1024", false},
		{"X25519MLKEM768", false},
		{"mlkem768x25519-sha256", false},
		{"FrodoKEM-976", false},
		{"FrodoKEM-1344-SHAKE", false},
	}
	for _, tt := range tests {
		v := bsi.Evaluate([]findings.UnifiedFinding{bsiKEMFinding(tt.name, findings.QRSafe)})
		if got := xfHasRule(v, "bsi-ml-kem-category"); got != tt.want {
			t.Errorf("%s: bsi-ml-kem-category present = %v, want %v (got %s)", tt.name, got, tt.want, xfRules(v))
		}
		if errs := xfErrors(v); len(errs) != 0 {
			t.Errorf("%s: category advisory must be warn-level, got %s", tt.name, xfRules(errs))
		}
	}
}

// TestBSI_ApprovedAlgosAndCitation: HQC is not in TR-02102-1 and must not be
// listed; the description cites a current edition.
func TestBSI_ApprovedAlgosAndCitation(t *testing.T) {
	for _, a := range bsi.ApprovedAlgos() {
		if strings.Contains(strings.ToUpper(a.Algorithm), "HQC") {
			t.Errorf("HQC must not be listed as BSI-approved: %+v", a)
		}
	}
	if desc := bsi.Description(); strings.Contains(desc, "2024") || !strings.Contains(desc, "2025-01") {
		t.Errorf("Description() should cite TR-02102-1 Version 2025-01, got %q", desc)
	}
}

// TestBSI_DeadlinesByExposure: HNDL-exposed key agreement gets the end of
// 2030, signatures the end of 2035.
func TestBSI_DeadlinesByExposure(t *testing.T) {
	kex := findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: "X25519", Primitive: "key-agree"},
		QuantumRisk: findings.QRVulnerable, HNDLRisk: "immediate",
	}
	sig := findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: "ECDSA", Primitive: "signature"},
		QuantumRisk: findings.QRVulnerable, HNDLRisk: "deferred",
	}
	if v := bsi.Evaluate([]findings.UnifiedFinding{kex}); len(v) != 1 || v[0].Deadline != "2030-12-31" {
		t.Errorf("key agreement deadline: want 2030-12-31, got %+v", v)
	}
	v := bsi.Evaluate([]findings.UnifiedFinding{sig})
	if len(v) != 1 || v[0].Deadline != "2035-12-31" {
		t.Fatalf("signature deadline: want 2035-12-31, got %+v", v)
	}
	if !strings.Contains(v[0].Remediation, "ML-DSA") {
		t.Errorf("signature remediation should mention ML-DSA, got %q", v[0].Remediation)
	}
}

// TestBSI_DeprecatedIsNotQuantumVulnerable: MD5 and SHA-1 are deprecated on
// classical grounds; calling them quantum-vulnerable and recommending a
// hybrid KEM misstates the problem.
func TestBSI_DeprecatedIsNotQuantumVulnerable(t *testing.T) {
	for _, name := range []string{"MD5", "SHA-1"} {
		f := findings.UnifiedFinding{
			Algorithm:   &findings.Algorithm{Name: name, Primitive: "hash"},
			QuantumRisk: findings.QRDeprecated,
		}
		v := bsi.Evaluate([]findings.UnifiedFinding{f})
		if len(v) != 1 || v[0].Rule != "bsi-deprecated" {
			t.Fatalf("%s: want one bsi-deprecated violation, got %+v", name, v)
		}
		text := v[0].Message + " " + v[0].Remediation
		if strings.Contains(text, "quantum-vulnerable") || strings.Contains(text, "KEM") {
			t.Errorf("%s must not be described as a quantum-vulnerable key exchange: %+v", name, v[0])
		}
	}
}
