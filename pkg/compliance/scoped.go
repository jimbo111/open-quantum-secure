package compliance

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// inventoryEvidenceSuffix ends the ID of every rule that asks whether the
// scan produced a cryptographic inventory at all (pci-no-inventory-evidence,
// nsa-action1-no-inventory-evidence, <timeline>-no-inventory-evidence).
const inventoryEvidenceSuffix = "-no-inventory-evidence"

// IsInventoryEvidenceRule reports whether rule checks that the scan produced
// an inventory, as opposed to checking an algorithm in it.
func IsInventoryEvidenceRule(rule string) bool {
	return strings.HasSuffix(rule, inventoryEvidenceSuffix)
}

// EvaluateScoped evaluates fw when only part of a scan is in scope: scoped
// holds the findings whose algorithms are checked (new relative to a
// baseline, in production code, used for security), inventory everything
// the scan found. The inventory-evidence rules are about the scan, so they
// are evaluated on inventory: a scan whose findings are all out of scope
// still produced an inventory. Returns nil when there are no violations.
func EvaluateScoped(fw Framework, inventory, scoped []findings.UnifiedFinding) []Violation {
	violations := fw.Evaluate(scoped)
	if len(inventory) == len(scoped) {
		return violations
	}
	var out []Violation
	for _, v := range violations {
		if !IsInventoryEvidenceRule(v.Rule) {
			out = append(out, v)
		}
	}
	for _, v := range fw.Evaluate(inventory) {
		if IsInventoryEvidenceRule(v.Rule) {
			out = append(out, v)
		}
	}
	return out
}
