package quantum

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// A dependency capability with no evidence of use is not scored: the score
// must not depend on whether a dependency scanner happened to be installed.
func TestCalculateQRS_IgnoresCapabilityOnlyFindings(t *testing.T) {
	used := findings.UnifiedFinding{
		Location:    findings.Location{File: "main.go", Line: 3},
		Algorithm:   &findings.Algorithm{Name: "AES-256-GCM", Primitive: "symmetric"},
		QuantumRisk: findings.QRResistant, Severity: findings.SevInfo,
	}
	capability := findings.UnifiedFinding{
		Location:       findings.Location{File: "requirements.txt", Line: 1},
		Algorithm:      &findings.Algorithm{Name: "RSA", Primitive: "asymmetric"},
		Dependency:     &findings.Dependency{Library: "cryptography"},
		QuantumRisk:    findings.QRVulnerable,
		Severity:       findings.SevInfo,
		SourceEngine:   "cryptodeps",
		CapabilityOnly: true,
	}
	base := CalculateQRS([]findings.UnifiedFinding{used})
	with := CalculateQRS([]findings.UnifiedFinding{used, capability})
	if with != base {
		t.Errorf("score with capability-only finding = %+v, want %+v", with, base)
	}
	// The same finding without the flag does cost points (info severity
	// alone does not exempt a quantum-vulnerable finding).
	capability.CapabilityOnly = false
	if scored := CalculateQRS([]findings.UnifiedFinding{used, capability}); scored.Score >= base.Score {
		t.Errorf("unflagged finding should lower the score: %d vs %d", scored.Score, base.Score)
	}
}
