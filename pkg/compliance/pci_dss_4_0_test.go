package compliance

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var pci = pciDSS40Framework{}

// TestPCI_NoFindings_Fails verifies that an empty scan fails PCI DSS inventory check.
func TestPCI_NoFindings_Fails(t *testing.T) {
	v := pci.Evaluate(nil)
	if len(v) != 1 {
		t.Fatalf("empty findings should produce 1 inventory-evidence violation, got %d", len(v))
	}
	if v[0].Rule != "pci-no-inventory-evidence" {
		t.Errorf("rule = %q, want pci-no-inventory-evidence", v[0].Rule)
	}
}

// TestPCI_EmptySlice_Fails verifies that an empty (non-nil) slice also fails.
func TestPCI_EmptySlice_Fails(t *testing.T) {
	v := pci.Evaluate([]findings.UnifiedFinding{})
	if len(v) != 1 {
		t.Fatalf("expected 1 violation for empty findings, got %d", len(v))
	}
	if v[0].Rule != "pci-no-inventory-evidence" {
		t.Errorf("rule = %q, want pci-no-inventory-evidence", v[0].Rule)
	}
}

// TestPCI_UnclassifiedFindings_Fails verifies that findings with no risk
// classification do not satisfy the Req 12.3.3 inventory evidence requirement.
func TestPCI_UnclassifiedFindings_Fails(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{
			Algorithm:   &findings.Algorithm{Name: "AES-256", Primitive: "symmetric"},
			QuantumRisk: "", // unclassified
		},
		{
			Algorithm:   &findings.Algorithm{Name: "SHA-256", Primitive: "hash"},
			QuantumRisk: findings.QRUnknown,
		},
	}
	v := pci.Evaluate(ff)
	if len(v) != 1 {
		t.Fatalf("expected 1 violation for unclassified findings, got %d", len(v))
	}
	if v[0].Rule != "pci-no-inventory-evidence" {
		t.Errorf("rule = %q, want pci-no-inventory-evidence", v[0].Rule)
	}
}

// TestPCI_ClassifiedFindings_Pass verifies that a risk-classified finding of
// adequate classical strength produces no blocking violation, regardless of
// the specific risk level. (It used to assert zero violations; a
// quantum-vulnerable finding now carries a warn-level Req 12.3.3 advisory.)
func TestPCI_ClassifiedFindings_Pass(t *testing.T) {
	tests := []struct {
		name string
		qr   findings.QuantumRisk
	}{
		{"vulnerable finding", findings.QRVulnerable},
		{"safe finding", findings.QRSafe},
		{"resistant finding", findings.QRResistant},
		{"weakened finding", findings.QRWeakened},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ff := []findings.UnifiedFinding{
				{
					Algorithm:   &findings.Algorithm{Name: "RSA-2048", Primitive: "kem"},
					QuantumRisk: tt.qr,
				},
			}
			v := pci.Evaluate(ff)
			if errs := xfErrors(v); len(errs) != 0 {
				t.Errorf("classified finding (%s) should PASS PCI DSS inventory check; got: %+v", tt.qr, errs)
			}
			if xfHasRule(v, "pci-12.3.3-pqc-strategy") != (tt.qr == findings.QRVulnerable) {
				t.Errorf("classified finding (%s): unexpected pqc-strategy advisory state: %s", tt.qr, xfRules(v))
			}
		})
	}
}

// TestPCI_MixedClassified_Pass verifies that a mix of classified and unclassified
// findings passes as long as at least one is classified.
func TestPCI_MixedClassified_Pass(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{
			Algorithm:   &findings.Algorithm{Name: "RSA-2048"},
			QuantumRisk: findings.QRVulnerable, // classified
		},
		{
			Algorithm:   &findings.Algorithm{Name: "AES-256"},
			QuantumRisk: "", // unclassified
		},
	}
	v := pci.Evaluate(ff)
	if errs := xfErrors(v); len(errs) != 0 {
		t.Errorf("mixed findings with at least one classified should PASS; got: %+v", errs)
	}
}

// TestPCI_ViolationDeadline verifies the deadline is the annual review date.
func TestPCI_ViolationDeadline(t *testing.T) {
	v := pci.Evaluate(nil)
	if len(v) != 1 {
		t.Fatalf("expected 1 violation")
	}
	if v[0].Deadline != pciDSS40RequirementDate {
		t.Errorf("deadline = %q, want %q", v[0].Deadline, pciDSS40RequirementDate)
	}
}

func TestPCI_RegistrationAndID(t *testing.T) {
	fw, ok := Get("pci-dss-4.0")
	if !ok {
		t.Fatal("pci-dss-4.0 not found in registry")
	}
	if fw.ID() != "pci-dss-4.0" {
		t.Errorf("ID = %q, want pci-dss-4.0", fw.ID())
	}
	if fw.Name() != "PCI DSS v4.0.1" {
		t.Errorf("Name = %q, want PCI DSS v4.0.1", fw.Name())
	}
	// The current version number resolves to the same framework, without
	// being listed twice.
	alias, ok := Get("pci-dss-4.0.1")
	if !ok || alias.ID() != "pci-dss-4.0" {
		t.Errorf("pci-dss-4.0.1 should resolve to pci-dss-4.0, got %v (found=%v)", alias, ok)
	}
	for _, id := range SupportedIDs() {
		if id == "pci-dss-4.0.1" {
			t.Error("alias pci-dss-4.0.1 must not be listed by SupportedIDs()")
		}
	}
}

// TestPCI_QuantumVulnerableAlgoPassesCheck verifies that quantum-vulnerable
// findings of adequate classical strength pass PCI DSS (they provide inventory
// evidence; PCI requires them to be inventoried and covered by a response
// strategy, which is reported as a warn-level advisory, not an error).
func TestPCI_QuantumVulnerableAlgoPassesCheck(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{
			Algorithm:   &findings.Algorithm{Name: "RSA-2048", Primitive: "kem"},
			QuantumRisk: findings.QRVulnerable,
		},
	}
	v := pci.Evaluate(ff)
	if errs := xfErrors(v); len(errs) != 0 {
		t.Errorf("quantum-vulnerable algorithm should provide inventory evidence and pass PCI check; got: %+v", errs)
	}
	if len(v) != 1 || v[0].Rule != "pci-12.3.3-pqc-strategy" || v[0].Severity != "warn" {
		t.Errorf("want one warn-level pci-12.3.3-pqc-strategy advisory, got %+v", v)
	}
}

func pciFinding(name, prim string, keySize int, qr findings.QuantumRisk) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: prim, KeySize: keySize},
		QuantumRisk: qr,
	}
}

// TestPCI_WeakCryptoFails: a scan that finds only broken or sub-112-bit
// cryptography used to PASS, because any classified finding counted as
// inventory evidence and nothing else was checked.
func TestPCI_WeakCryptoFails(t *testing.T) {
	ff := []findings.UnifiedFinding{
		pciFinding("MD5", "hash", 0, findings.QRDeprecated),
		pciFinding("DES", "symmetric", 0, findings.QRDeprecated),
		pciFinding("TLSv1.0", "protocol", 0, findings.QRDeprecated),
		pciFinding("RSA-1024", "signature", 0, findings.QRVulnerable),
	}
	v := pci.Evaluate(ff)
	errs := xfErrors(v)
	if len(errs) != 4 {
		t.Fatalf("expected 4 blocking violations, got %d: %s", len(errs), xfRules(v))
	}
	for _, e := range errs {
		if e.Rule != "pci-strong-crypto" {
			t.Errorf("%s: rule = %q, want pci-strong-crypto", e.Algorithm, e.Rule)
		}
		if strings.Contains(e.Remediation, "hybrid KEM") {
			t.Errorf("%s: classical weakness must get classical remediation, got %q", e.Algorithm, e.Remediation)
		}
	}
}

// TestPCI_StrongCryptoRule covers the individual weak/strong cases, including
// findings an engine left unclassified.
func TestPCI_StrongCryptoRule(t *testing.T) {
	weak := []findings.UnifiedFinding{
		pciFinding("SSLv3", "protocol", 0, findings.QRDeprecated),
		pciFinding("SSL 3.0", "", 0, ""),
		pciFinding("TLS 1.1", "", 0, findings.QRDeprecated),
		pciFinding("TLSv1", "", 0, ""),
		pciFinding("3DES", "symmetric", 0, findings.QRDeprecated),
		pciFinding("DES-EDE3-CBC", "symmetric", 0, ""),
		pciFinding("RC4", "symmetric", 0, findings.QRDeprecated),
		pciFinding("SHA-1", "hash", 0, findings.QRDeprecated),
		pciFinding("SHA1", "hash", 0, ""),
		pciFinding("RSA", "pke", 1024, findings.QRVulnerable),
		pciFinding("DH-1024", "key-agree", 0, findings.QRVulnerable),
		pciFinding("ECDSA-P192", "signature", 0, findings.QRVulnerable),
		pciFinding("ECDH", "key-agree", 163, findings.QRVulnerable),
	}
	for _, f := range weak {
		// Evaluated next to a classified finding so the inventory rule is quiet.
		v := pci.Evaluate([]findings.UnifiedFinding{f, pciFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant)})
		if errs := xfErrors(v); len(errs) != 1 || errs[0].Rule != "pci-strong-crypto" {
			t.Errorf("%s: want one pci-strong-crypto error, got %s", f.Algorithm.Name, xfRules(v))
		}
	}

	strong := []findings.UnifiedFinding{
		pciFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant),
		pciFinding("AES-128-GCM", "symmetric", 128, findings.QRWeakened),
		pciFinding("SHA-256", "hash", 0, findings.QRResistant),
		pciFinding("TLSv1.3", "protocol", 0, findings.QRSafe),
		pciFinding("TLS_AES_128_GCM_SHA256", "", 0, findings.QRResistant),
		pciFinding("ML-KEM-768", "kem", 0, findings.QRSafe),
		pciFinding("Kyber768", "kem", 0, findings.QRDeprecated),
		pciFinding("RSA-2048", "signature", 2048, findings.QRVulnerable),
		pciFinding("TLSv1.2", "protocol", 0, findings.QRVulnerable),
		pciFinding("ECDSA-P256", "signature", 256, findings.QRVulnerable),
		pciFinding("X25519", "key-agree", 0, findings.QRVulnerable),
		pciFinding("DESX-unrelated-name", "", 0, findings.QRResistant),
	}
	for _, f := range strong {
		v := pci.Evaluate([]findings.UnifiedFinding{f})
		if errs := xfErrors(v); len(errs) != 0 {
			t.Errorf("%s: must not be a blocking PCI violation, got %s", f.Algorithm.Name, xfRules(errs))
		}
	}
}

// TestPCI_CleanInventoryPasses: modern symmetric plus PQC — no violation and
// no advisory.
func TestPCI_CleanInventoryPasses(t *testing.T) {
	ff := []findings.UnifiedFinding{
		pciFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant),
		pciFinding("ML-KEM-768", "kem", 0, findings.QRSafe),
	}
	if v := pci.Evaluate(ff); v != nil {
		t.Errorf("clean inventory should produce no violation, got %s", xfRules(v))
	}
}

// TestPCI_MetadataIsAccurate: 2025-03-31 is when Req 12.3.3 became mandatory,
// and 2030-12-31 is explicitly not a PCI requirement.
func TestPCI_MetadataIsAccurate(t *testing.T) {
	if !strings.Contains(pci.Description(), "v4.0.1") {
		t.Errorf("Description() should cite v4.0.1, got %q", pci.Description())
	}
	for _, d := range pci.Deadlines() {
		switch d.Date {
		case "2025-03-31":
			if !strings.Contains(d.Description, "effective") {
				t.Errorf("2025-03-31 should be labelled as Req 12.3.3 effective, got %q", d.Description)
			}
		case "2030-12-31":
			if !strings.Contains(d.Description, "not a PCI requirement") {
				t.Errorf("2030-12-31 must be labelled as not a PCI requirement, got %q", d.Description)
			}
		default:
			t.Errorf("unexpected PCI deadline %s", d.Date)
		}
	}
}
