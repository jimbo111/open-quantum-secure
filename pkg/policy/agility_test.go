package policy

import (
	"strings"
	"testing"
)

func TestEvaluate_MinAgility(t *testing.T) {
	tests := []struct {
		name     string
		min      int
		summary  ScanSummary
		wantPass bool
	}{
		{"disabled", 0, ScanSummary{AgilityAssessed: true, AgilityScore: 5, AgilityGrade: "F"}, true},
		{"below minimum", 60, ScanSummary{AgilityAssessed: true, AgilityScore: 59, AgilityGrade: "C"}, false},
		{"at minimum", 60, ScanSummary{AgilityAssessed: true, AgilityScore: 60, AgilityGrade: "C"}, true},
		{"above minimum", 60, ScanSummary{AgilityAssessed: true, AgilityScore: 90, AgilityGrade: "A"}, true},
		{"score zero fails", 1, ScanSummary{AgilityAssessed: true, AgilityScore: 0, AgilityGrade: "F"}, false},
		// Nothing to migrate was found: there is no score to hold against the floor.
		{"not assessed passes", 60, ScanSummary{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Evaluate(Policy{MinAgility: tt.min}, nil, nil, tt.summary)
			if r.Pass != tt.wantPass {
				t.Fatalf("Pass = %v, want %v (%v)", r.Pass, tt.wantPass, r.Violations)
			}
			if !tt.wantPass {
				v := r.Violations[0]
				if v.Rule != "min-agility" || !strings.Contains(v.Message, "below minimum required") {
					t.Errorf("violation = %+v", v)
				}
			}
		})
	}
}

func TestValidate_MinAgilityRange(t *testing.T) {
	for _, bad := range []int{-1, 101} {
		if err := (Policy{MinAgility: bad}).Validate(); err == nil {
			t.Errorf("MinAgility=%d must be rejected", bad)
		}
	}
	for _, ok := range []int{0, 1, 100} {
		if err := (Policy{MinAgility: ok}).Validate(); err != nil {
			t.Errorf("MinAgility=%d rejected: %v", ok, err)
		}
	}
}
