package compliance

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var ncsc = ncscUKFramework{}

func ncscAlgFinding(name, prim string, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: prim},
		QuantumRisk: qr,
	}
}

func TestNCSC_QuantumVulnerable(t *testing.T) {
	for _, alg := range []string{"RSA-2048", "ECDH", "ECDSA", "DH-2048"} {
		t.Run(alg, func(t *testing.T) {
			f := ncscAlgFinding(alg, "kem", findings.QRVulnerable)
			v := ncsc.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 1 {
				t.Fatalf("expected 1 violation, got %d", len(v))
			}
			if v[0].Rule != "ncsc-quantum-vulnerable" {
				t.Errorf("rule = %q, want ncsc-quantum-vulnerable", v[0].Rule)
			}
		})
	}
}

// TestNCSC_SLHDSAPasses verifies SLH-DSA passes NCSC UK (unlike CNSA 2.0).
func TestNCSC_SLHDSAPasses(t *testing.T) {
	for _, name := range []string{"SLH-DSA", "SLH-DSA-128f", "SLH-DSA-256s"} {
		t.Run(name, func(t *testing.T) {
			f := ncscAlgFinding(name, "signature", findings.QRSafe)
			v := ncsc.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("SLH-DSA should pass NCSC UK; got: %+v", v)
			}
		})
	}
}

// TestNCSC_AllMLKEMPasses verifies ML-KEM-512/768/1024 all pass (no grade minimum).
func TestNCSC_AllMLKEMPasses(t *testing.T) {
	for _, name := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		t.Run(name, func(t *testing.T) {
			f := ncscAlgFinding(name, "kem", findings.QRSafe)
			v := ncsc.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("%q should pass NCSC UK; got: %+v", name, v)
			}
		})
	}
}

// TestNCSC_AllMLDSAPasses verifies ML-DSA-44/65/87 all pass.
func TestNCSC_AllMLDSAPasses(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			f := ncscAlgFinding(name, "signature", findings.QRSafe)
			v := ncsc.Evaluate([]findings.UnifiedFinding{f})
			if len(v) != 0 {
				t.Errorf("%q should pass NCSC UK; got: %+v", name, v)
			}
		})
	}
}

// TestNCSC_PureMLKEMNotFlagged verifies NCSC UK does NOT require hybrid
// (unlike BSI/ANSSI). Pure ML-KEM should pass.
func TestNCSC_PureMLKEMNotFlagged(t *testing.T) {
	f := ncscAlgFinding("ML-KEM-768", "kem", findings.QRSafe)
	v := ncsc.Evaluate([]findings.UnifiedFinding{f})
	if len(v) != 0 {
		t.Errorf("NCSC UK does not require hybrid; pure ML-KEM-768 should pass, got: %+v", v)
	}
}

func TestNCSC_EmptyInput(t *testing.T) {
	if v := ncsc.Evaluate(nil); v != nil {
		t.Errorf("expected nil for nil input, got %v", v)
	}
}

func TestNCSC_RegistrationAndID(t *testing.T) {
	fw, ok := Get("ncsc-uk")
	if !ok {
		t.Fatal("ncsc-uk not found in registry")
	}
	if fw.ID() != "ncsc-uk" {
		t.Errorf("ID = %q, want ncsc-uk", fw.ID())
	}
	if fw.Name() != "NCSC UK" {
		t.Errorf("Name = %q, want NCSC UK", fw.Name())
	}
}

// TestNCSC_KeyEstablishmentGetsPriorityMilestone verifies quantum-vulnerable
// key establishment (HNDL exposed) maps to NCSC's 2031 "highest-priority
// migrations" milestone — not to the 2030 date the framework used to invent.
func TestNCSC_KeyEstablishmentGetsPriorityMilestone(t *testing.T) {
	cases := []findings.UnifiedFinding{
		ncscAlgFinding("RSA-2048", "kem", findings.QRVulnerable),
		ncscAlgFinding("X25519", "key-agree", findings.QRVulnerable),
		ncscAlgFinding("ECDH", "", findings.QRVulnerable),
		{Algorithm: &findings.Algorithm{Name: "RSA"}, QuantumRisk: findings.QRVulnerable, HNDLRisk: "immediate"},
	}
	for _, f := range cases {
		v := ncsc.Evaluate([]findings.UnifiedFinding{f})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", f.Algorithm.Name, len(v))
		}
		if v[0].Deadline != "2031-12-31" {
			t.Errorf("%s: deadline = %q, want 2031-12-31", f.Algorithm.Name, v[0].Deadline)
		}
	}
}

// TestNCSC_SignaturesGetFullMigrationDate verifies signature findings get the
// 2035 completion date. An RSA *signature* used to get the key-exchange date
// because the decision was made on the "RSA" name prefix.
func TestNCSC_SignaturesGetFullMigrationDate(t *testing.T) {
	cases := []findings.UnifiedFinding{
		ncscAlgFinding("RSA-2048", "signature", findings.QRVulnerable),
		ncscAlgFinding("ECDSA", "signature", findings.QRVulnerable),
		ncscAlgFinding("Ed25519", "", findings.QRVulnerable),
		{Algorithm: &findings.Algorithm{Name: "RSA"}, QuantumRisk: findings.QRVulnerable, HNDLRisk: "deferred"},
	}
	for _, f := range cases {
		v := ncsc.Evaluate([]findings.UnifiedFinding{f})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", f.Algorithm.Name, len(v))
		}
		if v[0].Deadline != "2035-12-31" {
			t.Errorf("%s: deadline = %q, want 2035-12-31", f.Algorithm.Name, v[0].Deadline)
		}
		if !strings.Contains(v[0].Remediation, "ML-DSA") {
			t.Errorf("%s: signature remediation should mention ML-DSA, got %q", f.Algorithm.Name, v[0].Remediation)
		}
	}
}

// TestNCSC_Milestones verifies the published 2028 / 2031 / 2035 milestones and
// the current source are what the framework reports.
func TestNCSC_Milestones(t *testing.T) {
	var dates []string
	for _, d := range ncsc.Deadlines() {
		dates = append(dates, d.Date)
	}
	want := []string{"2028-12-31", "2031-12-31", "2035-12-31"}
	if strings.Join(dates, ",") != strings.Join(want, ",") {
		t.Errorf("Deadlines() dates = %v, want %v", dates, want)
	}
	if !strings.Contains(ncsc.Description(), "2025") {
		t.Errorf("Description() should cite the March 2025 timelines guidance, got %q", ncsc.Description())
	}
}
