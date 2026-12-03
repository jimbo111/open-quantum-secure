package quantum

import (
	"fmt"
	"sync/atomic"
	"time"
)

// Mosca inequality constants.
// The Mosca inequality states: if (data shelf life + migration lag) > time to CRQC,
// the organisation is at risk. See: Mosca, IEEE S&P 2018.
const (
	// DefaultCRQCYear is the year by which this tool assumes a
	// cryptographically relevant quantum computer (CRQC) may exist. It is a
	// planning assumption, not a forecast:
	//
	//   - Global Risk Institute, "Quantum Threat Timeline Report 2025"
	//     (Mosca & Piani): the surveyed experts put the chance of a CRQC
	//     before 2035 at roughly one in three.
	//   - Gidney, "How to factor 2048 bit RSA integers with less than a
	//     million noisy qubits", arXiv:2505.15917 (2025): the resource
	//     estimate for RSA-2048 dropped by about 20x against the 2019 one.
	//
	// 2033 sits inside that window, two years ahead of the 2035 date by
	// which NIST IR 8547 disallows quantum-vulnerable algorithms. Override it
	// with SetCRQCYear when an organisation plans against a different date.
	DefaultCRQCYear = 2033

	// MinCRQCHorizonYears is the shortest time-to-CRQC the default model
	// returns. Once the calendar passes the assumed CRQC year the horizon
	// stays at one year rather than collapsing to zero: the estimate is then
	// known to be stale, and a zero horizon would rate every finding HIGH
	// regardless of its data shelf life. CRQCHorizonMessage reports the
	// condition so it is visible rather than silent.
	MinCRQCHorizonYears = 1

	// DefaultMigrationLagYears is the assumed time an organisation needs to
	// migrate to PQC once it starts. It is a heuristic, not a figure taken
	// from a standard. For scale: the UK NCSC migration timeline (March 2025)
	// asks for discovery and planning by 2028, high-priority migration by
	// 2031 and completion by 2035 — seven years end to end — so five years
	// for the migration proper is on the optimistic side of realistic.
	DefaultMigrationLagYears = 5
)

// crqcYear holds the SetCRQCYear override; 0 means DefaultCRQCYear.
var crqcYear atomic.Int64

// SetCRQCYear overrides the assumed CRQC year used when a caller does not pass
// an explicit time-to-CRQC. A non-positive year restores DefaultCRQCYear. It
// returns the year that was in effect before the call, so a caller can restore
// it. Safe for concurrent use.
func SetCRQCYear(year int) (previous int) {
	previous = CRQCYear()
	if year <= 0 {
		year = 0
	}
	crqcYear.Store(int64(year))
	return previous
}

// CRQCYear returns the assumed CRQC year currently in effect.
func CRQCYear() int {
	if y := crqcYear.Load(); y > 0 {
		return int(y)
	}
	return DefaultCRQCYear
}

// HNDLLevel classifies the urgency of a Harvest Now, Decrypt Later threat using
// the Mosca inequality. Values are ordered: High > Medium > Low.
type HNDLLevel string

const (
	// HNDLLevelHigh means the Mosca surplus is > 2 years: data lifetime + migration
	// lag exceeds the CRQC horizon by a comfortable margin. Immediate action required.
	HNDLLevelHigh HNDLLevel = "high"

	// HNDLLevelMedium means surplus is in [0, 2]: at or near the CRQC threshold.
	// Migration should be underway; further delay risks missing the window.
	HNDLLevelMedium HNDLLevel = "medium"

	// HNDLLevelLow means surplus is negative: data will be retired before the CRQC
	// horizon, or the KEM is already quantum-resistant. No harvest risk.
	HNDLLevelLow HNDLLevel = "low"
)

// nowFn is the time source for defaultTimeToCRQC. Replaceable in tests to simulate
// specific years (e.g. 2034 to verify the post-horizon minimum, 2026 for the reference year).
// Production code must never override this; use t.Cleanup to restore in tests.
var nowFn = time.Now

// defaultTimeToCRQC returns the remaining years until the assumed CRQC year
// (see DefaultCRQCYear and SetCRQCYear). It never returns less than
// MinCRQCHorizonYears.
func defaultTimeToCRQC() int {
	remaining := CRQCYear() - nowFn().Year()
	if remaining < MinCRQCHorizonYears {
		return MinCRQCHorizonYears
	}
	return remaining
}

// DefaultTimeToCRQCYears returns the time-to-CRQC, in years, that
// ComputeHNDLSurplus uses when the caller passes none.
func DefaultTimeToCRQCYears() int { return defaultTimeToCRQC() }

// PastCRQCHorizon reports whether the current year has reached or passed the
// assumed CRQC year, i.e. whether the default horizon is being held at
// MinCRQCHorizonYears instead of the computed value.
func PastCRQCHorizon() bool {
	return CRQCYear()-nowFn().Year() < MinCRQCHorizonYears
}

// CRQCHorizonMessage returns a human-readable note when the default horizon
// is being clamped (see PastCRQCHorizon), or "" when it is not. CLI and
// report code should surface it next to HNDL results.
func CRQCHorizonMessage() string {
	if !PastCRQCHorizon() {
		return ""
	}
	return fmt.Sprintf("past expected CRQC horizon: the assumed CRQC year %d is not in the future; "+
		"HNDL urgency is computed with a minimum horizon of %d year. "+
		"Set an explicit CRQC year or time-to-CRQC to refine it.",
		CRQCYear(), MinCRQCHorizonYears)
}

// ComputeHNDLSurplus implements the Mosca inequality:
//
//	surplus = (dataShelfLifeYears + migrationLagYears) - timeToCRQCYears
//
// Interpretation:
//
//	surplus > 2  → HNDL HIGH:   data lifetime + migration lag significantly exceeds CRQC horizon
//	surplus 0..2 → HNDL MEDIUM: at or near the threshold; migration should be underway
//	surplus < 0  → HNDL LOW:    data expires before CRQC, or KEM is PQ-resistant; no harvest risk
//
// Caller conventions:
//   - Pass migrationLagYears <= 0 to use DefaultMigrationLagYears (5 years).
//   - Pass timeToCRQCYears <= 0 to use the dynamic default: the years left
//     until CRQCYear() (DefaultCRQCYear unless overridden), never less than
//     MinCRQCHorizonYears.
//   - dataShelfLifeYears should reflect the actual retention period; 0 means
//     "no retention" (surplus will be negative or zero, mapping to LOW/MEDIUM).
//
// Academic basis: Mosca, IEEE S&P 2018; Blanco-Romero et al., arXiv:2603.01091 (2026).
func ComputeHNDLSurplus(dataShelfLifeYears, migrationLagYears, timeToCRQCYears int) int {
	lag := migrationLagYears
	if lag <= 0 {
		lag = DefaultMigrationLagYears
	}
	crqc := timeToCRQCYears
	if crqc <= 0 {
		crqc = defaultTimeToCRQC()
	}
	return (dataShelfLifeYears + lag) - crqc
}

// HNDLLevelFromSurplus maps a Mosca surplus value to a HNDLLevel.
//
//	surplus > 2  → HNDLLevelHigh
//	surplus 0..2 → HNDLLevelMedium
//	surplus < 0  → HNDLLevelLow
func HNDLLevelFromSurplus(surplus int) HNDLLevel {
	if surplus > 2 {
		return HNDLLevelHigh
	}
	if surplus >= 0 {
		return HNDLLevelMedium
	}
	return HNDLLevelLow
}
