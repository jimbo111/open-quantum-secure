package findings

import "testing"

const weakRec = ClassicallyWeakPrefix + ": 1024-bit RSA offers less than 112 bits of classical security."

func TestCalculatePriority_ClassicallyWeakIsP1(t *testing.T) {
	tests := []struct {
		name string
		f    UnifiedFinding
		want string
	}{
		{"weak signature key, unknown reachability, low confidence",
			UnifiedFinding{Severity: SevCritical, Recommendation: weakRec, Reachable: ReachableUnknown, Confidence: ConfidenceLow, HNDLRisk: "deferred"}, "P1"},
		{"weak key in a test file stays P4",
			UnifiedFinding{Severity: SevCritical, Recommendation: weakRec, TestFile: true}, "P4"},
		{"weak key in generated code stays P4",
			UnifiedFinding{Severity: SevCritical, Recommendation: weakRec, GeneratedFile: true}, "P4"},
		{"critical HNDL-immediate, unknown reachability",
			UnifiedFinding{Severity: SevCritical, HNDLRisk: "immediate", Reachable: ReachableUnknown, Confidence: ConfidenceLow}, "P1"},
		{"critical HNDL-immediate in a test file stays P4",
			UnifiedFinding{Severity: SevCritical, HNDLRisk: "immediate", TestFile: true}, "P4"},
		{"critical without HNDL (broken hash), unknown reachability: unchanged",
			UnifiedFinding{Severity: SevCritical, Reachable: ReachableUnknown, Confidence: ConfidenceLow}, "P2"},
		{"high HNDL-immediate: unchanged",
			UnifiedFinding{Severity: SevHigh, HNDLRisk: "immediate", Reachable: ReachableUnknown}, "P3"},
		{"high deferred signature (RSA-3072): unchanged",
			UnifiedFinding{Severity: SevHigh, HNDLRisk: "deferred", Reachable: ReachableUnknown}, "P3"},
		{"prefix on a non-critical finding is not a weak key",
			UnifiedFinding{Severity: SevInfo, Recommendation: weakRec}, "P4"},
	}
	for _, tt := range tests {
		if got := CalculatePriority(&tt.f); got != tt.want {
			t.Errorf("%s: priority = %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestSortByPriority_ClassicallyWeakFirstWithinPriority(t *testing.T) {
	ff := []UnifiedFinding{
		{Location: Location{File: "a.go"}, Priority: "P1", Severity: SevCritical, HNDLRisk: "immediate", Algorithm: &Algorithm{Name: "RSA", KeySize: 4096}},
		{Location: Location{File: "z.go"}, Priority: "P1", Severity: SevCritical, HNDLRisk: "immediate", Recommendation: weakRec, Algorithm: &Algorithm{Name: "RSA", KeySize: 1024}},
		{Location: Location{File: "b.go"}, Priority: "P2", Severity: SevHigh},
	}
	SortByPriority(ff)
	if ff[0].Algorithm == nil || ff[0].Algorithm.KeySize != 1024 {
		t.Errorf("first finding = %+v, want the 1024-bit key", ff[0].Location)
	}
	if ff[2].Priority != "P2" {
		t.Errorf("P2 finding must stay last, got %s", ff[2].Priority)
	}
}

func TestSecurityUseOnly_DropsCapabilityOnly(t *testing.T) {
	ff := []UnifiedFinding{
		{RawIdentifier: "used"},
		{RawIdentifier: "capability", CapabilityOnly: true},
		{RawIdentifier: "checksum", NonSecurityUse: true},
	}
	got := SecurityUseOnly(ff)
	if len(got) != 1 || got[0].RawIdentifier != "used" {
		t.Errorf("SecurityUseOnly = %+v, want only the used finding", got)
	}
	if len(ff) != 3 {
		t.Error("input slice modified")
	}
}
