package quantum

// hndl_time_test.go — time-travel tests for defaultTimeToCRQC.
//
// Addresses the code-reviewer's "silent clamp after 2031" concern:
//   - At year 2031: crqcYear (2031) - 2031 = 0, return 0 (threshold year, not clamped).
//   - At year 2032+: crqcYear - year = negative → clamped to 0.
//
// We override the package-level nowFn variable (added alongside this test) to inject
// a fake clock. This is the cleanest approach: no build tags, no go:linkname, no
// interface wrapping. The variable is documented as test-only in hndl.go.
//
// Academic basis: Mosca, IEEE S&P 2018. crqcYear = moscaReferenceYear(2022) + moscaCRQCWindow(9) = 2031.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeNow returns a time.Time whose Year() == year.
func fakeNow(year int) func() time.Time {
	return func() time.Time {
		return time.Date(year, time.January, 1, 0, 0, 0, 0, time.UTC)
	}
}

// withFakeYear overrides nowFn for the duration of the test and restores it on cleanup.
func withFakeYear(t *testing.T, year int) {
	t.Helper()
	old := nowFn
	nowFn = fakeNow(year)
	t.Cleanup(func() { nowFn = old })
}

// TestDefaultTimeToCRQC_SpecificYears verifies the function at landmark years.
//
//	remaining = DefaultCRQCYear (2033) - nowFn().Year()
//	never less than MinCRQCHorizonYears (1).
func TestDefaultTimeToCRQC_SpecificYears(t *testing.T) {
	tests := []struct {
		year int
		want int
		note string
	}{
		{2026, 7, "reference year of test suite (7y to CRQC)"},
		{2031, 2, "two years before the assumed CRQC year"},
		{2032, 1, "one year before the assumed CRQC year"},
		{2033, 1, "assumed CRQC year: 0 held at the 1-year minimum"},
		{2034, 1, "first year past it: -1 held at the 1-year minimum"},
		{2050, 1, "well past it: -17 held at the 1-year minimum"},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(fmt.Sprintf("year_%d", tt.year), func(t *testing.T) {
			withFakeYear(t, tt.year)
			got := defaultTimeToCRQC()
			if got != tt.want {
				t.Errorf("year=%d defaultTimeToCRQC()=%d, want %d (%s)",
					tt.year, got, tt.want, tt.note)
			}
			if exported := DefaultTimeToCRQCYears(); exported != got {
				t.Errorf("year=%d DefaultTimeToCRQCYears()=%d, want %d", tt.year, exported, got)
			}
		})
	}
}

// TestDefaultTimeToCRQC_NeverBelowMinimum verifies the horizon never drops to
// zero or below, even decades past the assumed CRQC year. A zero horizon made
// every finding HIGH regardless of shelf life.
func TestDefaultTimeToCRQC_NeverBelowMinimum(t *testing.T) {
	for year := 2026; year <= 2100; year++ {
		withFakeYear(t, year)
		got := defaultTimeToCRQC()
		if got < MinCRQCHorizonYears {
			t.Errorf("year=%d defaultTimeToCRQC()=%d, want >= %d", year, got, MinCRQCHorizonYears)
		}
	}
}

// TestCRQCHorizon_2032 is the regression test for the old 2022+9 = 2031
// horizon: in 2032 the time-to-CRQC was 0 and nothing said so.
func TestCRQCHorizon_2032(t *testing.T) {
	withFakeYear(t, 2032)
	if got := defaultTimeToCRQC(); got <= 0 {
		t.Fatalf("defaultTimeToCRQC() in 2032 = %d, want > 0", got)
	}
	if PastCRQCHorizon() {
		t.Error("PastCRQCHorizon() in 2032 = true with the 2033 default, want false")
	}
	if msg := CRQCHorizonMessage(); msg != "" {
		t.Errorf("CRQCHorizonMessage() in 2032 = %q, want empty", msg)
	}

	// With the horizon the tool used to assume (2031), 2032 is past it: the
	// time-to-CRQC stays non-zero and the condition is reported.
	prev := SetCRQCYear(2031)
	t.Cleanup(func() { SetCRQCYear(prev) })
	if got := defaultTimeToCRQC(); got != MinCRQCHorizonYears {
		t.Errorf("defaultTimeToCRQC() in 2032 with CRQC year 2031 = %d, want %d", got, MinCRQCHorizonYears)
	}
	if !PastCRQCHorizon() {
		t.Error("PastCRQCHorizon() = false, want true")
	}
	msg := CRQCHorizonMessage()
	if !strings.Contains(msg, "past expected CRQC horizon") || !strings.Contains(msg, "2031") {
		t.Errorf("CRQCHorizonMessage() = %q, want it to say the horizon (2031) has passed", msg)
	}
}

// TestSetCRQCYear verifies the override, its return value and the reset.
func TestSetCRQCYear(t *testing.T) {
	withFakeYear(t, 2026)
	if got := CRQCYear(); got != DefaultCRQCYear {
		t.Fatalf("CRQCYear() = %d, want default %d", got, DefaultCRQCYear)
	}
	prev := SetCRQCYear(2040)
	t.Cleanup(func() { SetCRQCYear(0) })
	if prev != DefaultCRQCYear {
		t.Errorf("SetCRQCYear returned %d, want previous %d", prev, DefaultCRQCYear)
	}
	if got := CRQCYear(); got != 2040 {
		t.Errorf("CRQCYear() = %d, want 2040", got)
	}
	if got := defaultTimeToCRQC(); got != 14 {
		t.Errorf("defaultTimeToCRQC() = %d, want 14", got)
	}
	// The override feeds the Mosca default: (10+5) - 14 = 1.
	if got := ComputeHNDLSurplus(10, 5, 0); got != 1 {
		t.Errorf("ComputeHNDLSurplus(10, 5, 0) = %d, want 1", got)
	}
	if prev := SetCRQCYear(0); prev != 2040 {
		t.Errorf("SetCRQCYear(0) returned %d, want 2040", prev)
	}
	if got := CRQCYear(); got != DefaultCRQCYear {
		t.Errorf("after reset CRQCYear() = %d, want %d", got, DefaultCRQCYear)
	}
}

// TestDefaultTimeToCRQC_HNDLLevelTransitionsAcrossThreshold verifies that
// HNDL urgency for long-lived data correctly transitions across the horizon.
//
//	shelfLife=10, lag=5: surplus = (10+5) - crqc = 15 - crqc
//	  crqc=12: surplus=3  → HIGH   (year 2021)
//	  crqc=15: surplus=0  → MEDIUM (year 2018)
//	  crqc=16: surplus=-1 → LOW    (year 2017)
//
// Past the assumed CRQC year the horizon is held at 1: long-lived data stays
// HIGH, but data with no retention need does not ((0+5)-1 = 4 would be HIGH
// only because of the migration lag, which is the point of the inequality).
func TestDefaultTimeToCRQC_HNDLLevelTransitionsAcrossThreshold(t *testing.T) {
	tests := []struct {
		fakeYear  int
		wantCRQC  int
		shelfLife int
		lag       int
		wantLevel HNDLLevel
		note      string
	}{
		{2021, 12, 10, 5, HNDLLevelHigh, "crqc=12 → surplus=3 → HIGH"},
		{2018, 15, 10, 5, HNDLLevelMedium, "crqc=15 → surplus=0 → MEDIUM"},
		{2017, 16, 10, 5, HNDLLevelLow, "crqc=16 → surplus=-1 → LOW"},
		{2034, 1, 10, 5, HNDLLevelHigh, "past the horizon: crqc=1 → surplus=14 → HIGH"},
		{2050, 1, 10, 5, HNDLLevelHigh, "year 2050: crqc=1 → surplus=14 → HIGH"},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(fmt.Sprintf("year%d", tt.fakeYear), func(t *testing.T) {
			withFakeYear(t, tt.fakeYear)
			gotCRQC := defaultTimeToCRQC()
			if gotCRQC != tt.wantCRQC {
				t.Fatalf("year=%d: defaultTimeToCRQC()=%d, want %d", tt.fakeYear, gotCRQC, tt.wantCRQC)
			}
			surplus := ComputeHNDLSurplus(tt.shelfLife, tt.lag, gotCRQC)
			level := HNDLLevelFromSurplus(surplus)
			if level != tt.wantLevel {
				t.Errorf("year=%d shelfLife=%d lag=%d crqc=%d: surplus=%d level=%s, want %s (%s)",
					tt.fakeYear, tt.shelfLife, tt.lag, gotCRQC, surplus, level, tt.wantLevel, tt.note)
			}
		})
	}
}
