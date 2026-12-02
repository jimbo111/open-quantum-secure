package compliance

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

var cccs = canadaCCCSFramework{}

func TestCCCS_Registration(t *testing.T) {
	fw, ok := Get("canada-cccs")
	if !ok {
		t.Fatal("canada-cccs not found in registry")
	}
	if fw.Name() != "CCCS ITSM.40.001" {
		t.Errorf("Name = %q, want CCCS ITSM.40.001", fw.Name())
	}
	found := false
	for _, f := range All() {
		if f.ID() == "canada-cccs" {
			found = true
		}
	}
	if !found {
		t.Error("canada-cccs missing from All(), so --compliance all would skip it")
	}
}

func TestCCCS_Milestones(t *testing.T) {
	var dates []string
	for _, d := range cccs.Deadlines() {
		dates = append(dates, d.Date)
	}
	if got := strings.Join(dates, ","); got != "2026-04-30,2031-12-31,2035-12-31" {
		t.Errorf("Deadlines() dates = %s, want 2026-04-30,2031-12-31,2035-12-31", got)
	}
}

// TestCCCS_DeadlineByExposure: key establishment is high priority (end of
// 2031); the rest completes by the end of 2035.
func TestCCCS_DeadlineByExposure(t *testing.T) {
	tests := []struct {
		f    findings.UnifiedFinding
		want string
	}{
		{timelineFinding("X25519", "key-agree", findings.QRVulnerable, "immediate"), "2031-12-31"},
		{timelineFinding("ECDH", "kex", findings.QRVulnerable, ""), "2031-12-31"},
		{timelineFinding("DH-2048", "key-agree", findings.QRVulnerable, "immediate"), "2031-12-31"},
		{timelineFinding("ECDSA", "signature", findings.QRVulnerable, "deferred"), "2035-12-31"},
		{timelineFinding("RSA-2048", "signature", findings.QRVulnerable, "deferred"), "2035-12-31"},
	}
	for _, tt := range tests {
		v := cccs.Evaluate([]findings.UnifiedFinding{tt.f})
		if len(v) != 1 {
			t.Fatalf("%s: expected 1 violation, got %d", tt.f.Algorithm.Name, len(v))
		}
		if v[0].Rule != "cccs-quantum-vulnerable" {
			t.Errorf("%s: rule = %q, want cccs-quantum-vulnerable", tt.f.Algorithm.Name, v[0].Rule)
		}
		if v[0].Deadline != tt.want {
			t.Errorf("%s: deadline = %q, want %q", tt.f.Algorithm.Name, v[0].Deadline, tt.want)
		}
	}
}

func TestCCCS_PlanEvidenceAndCleanScan(t *testing.T) {
	v := cccs.Evaluate(nil)
	if len(v) != 1 || v[0].Rule != "cccs-no-inventory-evidence" || v[0].Deadline != "2026-04-30" {
		t.Errorf("empty scan: want cccs-no-inventory-evidence due 2026-04-30, got %+v", v)
	}
	clean := []findings.UnifiedFinding{
		timelineFinding("ML-KEM-1024", "kem", findings.QRSafe, ""),
		timelineFinding("AES-256-GCM", "symmetric", findings.QRResistant, ""),
	}
	if v := cccs.Evaluate(clean); v != nil {
		t.Errorf("clean scan should pass, got %s", xfRules(v))
	}
}
