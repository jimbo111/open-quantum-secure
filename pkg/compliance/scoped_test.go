package compliance

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// A scan whose findings are all out of scope (in the baseline, in test
// files, declared non-security) still produced an inventory: the
// inventory-evidence rules must not fire, and the algorithm rules must not
// see the out-of-scope findings.
func TestEvaluateScoped(t *testing.T) {
	md5 := findings.UnifiedFinding{
		Location:    findings.Location{File: "/repo/a.py", Line: 1},
		Algorithm:   &findings.Algorithm{Name: "MD5", Primitive: "hash"},
		QuantumRisk: findings.QRDeprecated, Severity: findings.SevCritical,
	}
	inventory := []findings.UnifiedFinding{md5}
	hasInventoryRule := func(vs []Violation) bool {
		for _, v := range vs {
			if IsInventoryEvidenceRule(v.Rule) {
				return true
			}
		}
		return false
	}
	for _, id := range []string{"pci-dss-4.0", "nsa-pqc-immediate-actions", "us-eo-14412", "eu-pqc-roadmap"} {
		fw, ok := Get(id)
		if !ok {
			t.Fatalf("framework %s not registered", id)
		}
		if !hasInventoryRule(fw.Evaluate(nil)) {
			continue // this framework has no inventory-evidence rule
		}
		if vs := EvaluateScoped(fw, inventory, nil); len(vs) != 0 {
			t.Errorf("%s: everything out of scope, got %+v", id, vs)
		}
		if vs := EvaluateScoped(fw, nil, nil); !hasInventoryRule(vs) {
			t.Errorf("%s: an empty scan must still lack inventory evidence", id)
		}
	}
	fw, _ := Get("pci-dss-4.0")
	if !hasInventoryRule(fw.Evaluate(nil)) {
		t.Fatal("pci-dss-4.0 lost its inventory-evidence rule")
	}
	if a, b := EvaluateScoped(fw, inventory, inventory), fw.Evaluate(inventory); len(a) != len(b) || len(a) == 0 {
		t.Errorf("in-scope MD5: scoped %d violations, plain %d", len(a), len(b))
	}
}
