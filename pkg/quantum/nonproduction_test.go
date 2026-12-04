package quantum

import (
	"reflect"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func nonProdFinding(file string, test, generated bool) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:      findings.Location{File: file, Line: 1},
		Algorithm:     &findings.Algorithm{Name: "RSA-2048", Primitive: "asymmetric", KeySize: 2048},
		QuantumRisk:   findings.QRVulnerable,
		Severity:      findings.SevCritical,
		Confidence:    findings.ConfidenceHigh,
		TestFile:      test,
		GeneratedFile: generated,
	}
}

// Findings in test and generated files do not move the readiness score.
func TestQRS_IgnoresTestAndGeneratedFiles(t *testing.T) {
	prod := nonProdFinding("/r/a.go", false, false)
	test := nonProdFinding("/r/a_test.go", true, false)
	gen := nonProdFinding("/r/a.pb.go", false, true)

	onlyNonProd := CalculateQRS([]findings.UnifiedFinding{test, gen})
	if onlyNonProd.Score != 100 || onlyNonProd.Grade != "A+" {
		t.Errorf("test/generated findings only: %d %s, want 100 A+", onlyNonProd.Score, onlyNonProd.Grade)
	}

	base := CalculateQRS([]findings.UnifiedFinding{prod})
	if base.Score >= 100 {
		t.Fatalf("a production RSA-2048 finding must lower the score, got %d", base.Score)
	}
	mixed := CalculateQRS([]findings.UnifiedFinding{test, prod, gen, test})
	if mixed.Score != base.Score || mixed.Grade != base.Grade {
		t.Errorf("mixed = %d %s, want the production-only score %d %s", mixed.Score, mixed.Grade, base.Score, base.Grade)
	}

	// --include-tests: the same findings count like production code.
	test.CountNonProduction, gen.CountNonProduction = true, true
	counted := CalculateQRS([]findings.UnifiedFinding{test, gen})
	if counted.Score >= 100 {
		t.Errorf("with CountNonProduction the score must drop, got %d", counted.Score)
	}
	asProd := CalculateQRS([]findings.UnifiedFinding{prod, nonProdFinding("/r/b.go", false, false)})
	if counted.Score != asProd.Score {
		t.Errorf("counted test findings score %d, the same findings in production score %d", counted.Score, asProd.Score)
	}
}

// The agility dimensions that describe how the code is written look at
// production code only.
func TestAgility_IgnoresTestAndGeneratedFiles(t *testing.T) {
	prod := nonProdFinding("/r/a.go", false, false)
	test := nonProdFinding("/r/a_test.go", true, false)
	engs := []string{"astgrep", "config-scanner"}
	want := ComputeAgility([]findings.UnifiedFinding{prod}, nil, engs, "/r")
	got := ComputeAgility([]findings.UnifiedFinding{prod, test, test}, nil, engs, "/r")
	if !reflect.DeepEqual(got.Dimension(AgilityDimIndirection), want.Dimension(AgilityDimIndirection)) {
		t.Errorf("indirection with test findings = %+v, want %+v", got.Dimension(AgilityDimIndirection), want.Dimension(AgilityDimIndirection))
	}
	if !reflect.DeepEqual(got.Actions, want.Actions) {
		t.Errorf("actions with test findings = %+v, want %+v", got.Actions, want.Actions)
	}
	// Test code alone leaves the dimension unassessed.
	if d := ComputeAgility([]findings.UnifiedFinding{test}, nil, engs, "/r").Dimension(AgilityDimIndirection); d != nil && d.Assessed {
		t.Errorf("test-only findings were assessed for indirection: %+v", d)
	}
}
