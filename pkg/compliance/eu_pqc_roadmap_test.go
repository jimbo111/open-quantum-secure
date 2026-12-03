package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var euPQC = euPQCRoadmapFramework{}

func timelineFinding(name, prim string, qr findings.QuantumRisk, hndl string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: name, Primitive: prim},
		QuantumRisk: qr,
		HNDLRisk:    hndl,
	}
}

func TestEUPQC_Registration(t *testing.T) {
	fw, ok := Get("eu-pqc-roadmap")
	if !ok {
		t.Fatal("eu-pqc-roadmap not found in registry")
	}
	if fw.Name() != "EU PQC Roadmap" {
		t.Errorf("Name = %q, want EU PQC Roadmap", fw.Name())
	}
	if !strings.Contains(fw.Description(), "Coordinated Implementation Roadmap") {
		t.Errorf("Description() should name the roadmap, got %q", fw.Description())
	}
	found := false
	for _, id := range SupportedIDs() {
		if id == "eu-pqc-roadmap" {
			found = true
		}
	}
	if !found {
		t.Error("eu-pqc-roadmap missing from SupportedIDs(), so --compliance all would skip it")
	}
}

func TestEUPQC_Milestones(t *testing.T) {
	var dates []string
	for _, d := range euPQC.Deadlines() {
		dates = append(dates, d.Date)
	}
	if got := strings.Join(dates, ","); got != "2026-12-31,2030-12-31,2035-12-31" {
		t.Errorf("Deadlines() dates = %s, want 2026-12-31,2030-12-31,2035-12-31", got)
	}
}

// TestEUPQC_DeadlineByExposure: harvest-now-decrypt-later exposed key
// establishment is a high-risk use case (end-2030); signatures fall under the
// end-2035 completion date.
func TestEUPQC_DeadlineByExposure(t *testing.T) {
	tests := []struct {
		f    findings.UnifiedFinding
		want string
	}{
		{timelineFinding("X25519", "key-agree", findings.QRVulnerable, "immediate"), "2030-12-31"},
		{timelineFinding("RSA-2048", "pke", findings.QRVulnerable, "immediate"), "2030-12-31"},
		{timelineFinding("ECDH", "", findings.QRVulnerable, ""), "2030-12-31"},
		{timelineFinding("ECDSA", "signature", findings.QRVulnerable, "deferred"), "2035-12-31"},
		{timelineFinding("RSA-2048", "signature", findings.QRVulnerable, "deferred"), "2035-12-31"},
		{timelineFinding("Ed25519", "", findings.QRVulnerable, ""), "2035-12-31"},
		{findings.UnifiedFinding{RawIdentifier: "openssl", QuantumRisk: findings.QRVulnerable, HNDLRisk: "immediate"}, "2030-12-31"},
		{findings.UnifiedFinding{RawIdentifier: "jsonwebtoken", QuantumRisk: findings.QRVulnerable}, "2035-12-31"},
	}
	for _, tt := range tests {
		label := tt.f.RawIdentifier
		if tt.f.Algorithm != nil {
			label = tt.f.Algorithm.Name + "/" + tt.f.Algorithm.Primitive
		}
		v := euPQC.Evaluate([]findings.UnifiedFinding{tt.f})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", label, len(v))
		}
		if v[0].Rule != "eu-pqc-quantum-vulnerable" {
			t.Errorf("%s: rule = %q, want eu-pqc-quantum-vulnerable", label, v[0].Rule)
		}
		if v[0].Deadline != tt.want {
			t.Errorf("%s: deadline = %q, want %q", label, v[0].Deadline, tt.want)
		}
	}
}

func TestEUPQC_PQCAndSymmetricPass(t *testing.T) {
	ff := []findings.UnifiedFinding{
		timelineFinding("ML-KEM-768", "kem", findings.QRSafe, ""),
		timelineFinding("X25519MLKEM768", "key-agree", findings.QRSafe, ""),
		timelineFinding("ML-DSA-44", "signature", findings.QRSafe, ""),
		timelineFinding("SLH-DSA-SHA2-128s", "signature", findings.QRSafe, ""),
		timelineFinding("AES-128-GCM", "symmetric", findings.QRWeakened, ""),
		timelineFinding("SHA-256", "hash", findings.QRResistant, ""),
	}
	if v := euPQC.Evaluate(ff); v != nil {
		t.Errorf("PQC and symmetric findings should pass, got %s", xfRules(v))
	}
}

// TestEUPQC_InventoryEvidence: the end-2026 first steps are evidenced by a
// classified inventory, like PCI DSS Req 12.3.3.
func TestEUPQC_InventoryEvidence(t *testing.T) {
	for name, ff := range map[string][]findings.UnifiedFinding{
		"nil":          nil,
		"unclassified": {timelineFinding("HMAC", "mac", findings.QRUnknown, "")},
	} {
		v := euPQC.Evaluate(ff)
		if len(v) != 1 || v[0].Rule != "eu-pqc-no-inventory-evidence" {
			t.Fatalf("%s: want one eu-pqc-no-inventory-evidence violation, got %s", name, xfRules(v))
		}
		if v[0].Deadline != "2026-12-31" {
			t.Errorf("%s: deadline = %q, want 2026-12-31", name, v[0].Deadline)
		}
	}
}

func TestEUPQC_DeprecatedAndPreStandard(t *testing.T) {
	orig := complianceNow
	complianceNow = func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }
	defer func() { complianceNow = orig }()

	md5 := euPQC.Evaluate([]findings.UnifiedFinding{timelineFinding("MD5", "hash", findings.QRDeprecated, "")})
	if len(md5) != 1 || md5[0].Rule != "eu-pqc-deprecated" || md5[0].Deadline != "2026-12-02" {
		t.Errorf("MD5: want eu-pqc-deprecated due today, got %+v", md5)
	}
	if len(md5) == 1 && strings.Contains(md5[0].Remediation, "ML-KEM") {
		t.Errorf("MD5 must get classical remediation, got %q", md5[0].Remediation)
	}
	kyber := euPQC.Evaluate([]findings.UnifiedFinding{timelineFinding("Kyber768", "kem", findings.QRDeprecated, "")})
	if len(kyber) != 1 || kyber[0].Rule != "eu-pqc-pre-standard-pqc" || kyber[0].Severity != "warn" {
		t.Errorf("Kyber768: want warn eu-pqc-pre-standard-pqc, got %+v", kyber)
	}
}
