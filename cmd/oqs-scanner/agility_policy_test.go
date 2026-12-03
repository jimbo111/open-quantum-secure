package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// TestEvaluatePolicy_MinAgility: policy.minAgility (or --min-agility, which
// writes the same field) fails the scan like minQRS does when the
// crypto-agility score is below the floor, and passes otherwise.
func TestEvaluatePolicy_MinAgility(t *testing.T) {
	// One hardcoded and one config call site: indirection 50, coverage 40
	// (code + config) -> overall 45.
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "/repo/a.go", Line: 1}, SourceEngine: "astgrep",
			Algorithm: &findings.Algorithm{Name: "RSA", Primitive: "pke"}, QuantumRisk: findings.QRVulnerable,
			AlgorithmSource: findings.AlgSourceHardcoded},
		{Location: findings.Location{File: "/repo/app.yaml", Line: 1}, SourceEngine: "config-scanner",
			Algorithm: &findings.Algorithm{Name: "RSA", Primitive: "pke"}, QuantumRisk: findings.QRVulnerable,
			AlgorithmSource: findings.AlgSourceConfig},
	}
	result := output.BuildResult("test", "/repo", []string{"astgrep", "config-scanner"}, ff)
	if result.Agility == nil || result.Agility.Score == nil || *result.Agility.Score != 45 {
		t.Fatalf("fixture agility score = %+v, want 45", result.Agility)
	}

	var err error
	out := captureStderr(t, func() {
		err = evaluatePolicy(config.Config{Policy: config.PolicyConfig{MinAgility: 60}}, "", ff, result)
	})
	if !errors.Is(err, errFailOn) {
		t.Errorf("minAgility=60 with score 45 must return errFailOn, got %v", err)
	}
	if !strings.Contains(out, "[min-agility]") || !strings.Contains(out, "45 is below minimum required 60") {
		t.Errorf("violation message missing, got:\n%s", out)
	}

	for _, min := range []int{0, 45} {
		if err := evaluatePolicy(config.Config{Policy: config.PolicyConfig{MinAgility: min}}, "", ff, result); err != nil {
			t.Errorf("minAgility=%d with score 45 must pass, got %v", min, err)
		}
	}

	// Nothing to assess: the rule passes rather than failing an empty scan.
	empty := output.BuildResult("test", "/repo", []string{"astgrep"}, nil)
	if err := evaluatePolicy(config.Config{Policy: config.PolicyConfig{MinAgility: 60}}, "", nil, empty); err != nil {
		t.Errorf("an unassessed agility report must not violate minAgility, got %v", err)
	}

	if err := evaluatePolicy(config.Config{Policy: config.PolicyConfig{MinAgility: 150}}, "", ff, result); err == nil || errors.Is(err, errFailOn) {
		t.Errorf("minAgility=150 must be rejected as invalid, got %v", err)
	}
}
