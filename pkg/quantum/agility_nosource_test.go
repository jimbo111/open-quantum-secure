package quantum

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// With no source engine, config-only call sites must not score algorithm
// indirection 100: the code was never read.
func TestAgilityIndirection_NotAssessedWithoutSourceEngine(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Location:        findings.Location{File: "/repo/nginx.conf", Line: 7},
		Algorithm:       &findings.Algorithm{Name: "X25519"},
		SourceEngine:    "config-scanner",
		AlgorithmSource: findings.AlgSourceConfig,
		QuantumRisk:     findings.QRVulnerable,
	}}

	d := ComputeAgility(ff, nil, []string{"config-scanner", "keyfile"}, "/repo").Dimension(AgilityDimIndirection)
	if d == nil || d.Assessed || d.Score != nil {
		t.Fatalf("indirection must be not assessed without a source engine, got %+v", d)
	}
	if d.Reason == "" {
		t.Error("a not-assessed dimension needs a reason")
	}

	// The same findings with a source engine in the run: the engine looked
	// at the code and found no call sites, so config-only is the answer.
	d = ComputeAgility(ff, nil, []string{"astgrep", "config-scanner"}, "/repo").Dimension(AgilityDimIndirection)
	if d == nil || !d.Assessed || d.Score == nil || *d.Score != 100 {
		t.Fatalf("with a source engine the dimension is assessed at 100, got %+v", d)
	}
}
