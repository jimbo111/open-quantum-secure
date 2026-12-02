package quantum

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// makeVulnerable returns a single quantum-vulnerable finding with the given severity.
func makeVulnerable(sev findings.Severity) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: "RSA-2048"},
		QuantumRisk: findings.QRVulnerable,
		Severity:    sev,
	}
}

// makeCorroborated wraps a finding with a corroborating source, triggering the 1.5x multiplier.
func makeCorroborated(f findings.UnifiedFinding) findings.UnifiedFinding {
	f.CorroboratedBy = []string{"cryptoscan"}
	return f
}

// --------------------------------------------------------------------------
// 1. Grade boundary values — one finding that lands exactly on each boundary.
// --------------------------------------------------------------------------

func TestCalculateQRS_GradeBoundaries(t *testing.T) {
	// n medium-severity vulnerable findings (penalty 1.0 each, each its own
	// unit) score 100·exp(−0.125·√n). These counts land in each grade band;
	// the n=1 case is capped at 94 by the "no A+ with vulnerable crypto"
	// ceiling but 88 is already below it.
	tests := []struct {
		n         int
		wantScore int
		wantGrade string
	}{
		{1, 88, "A"},
		{5, 76, "B"},
		{30, 50, "C"},
		{70, 35, "D"},
		{200, 17, "F"},
	}
	for _, tt := range tests {
		ff := make([]findings.UnifiedFinding, tt.n)
		for i := range ff {
			ff[i] = makeVulnerable(findings.SevMedium)
		}
		qrs := CalculateQRS(ff)
		if qrs.Score != tt.wantScore || qrs.Grade != tt.wantGrade {
			t.Errorf("n=%d: got %d/%s, want %d/%s", tt.n, qrs.Score, qrs.Grade, tt.wantScore, tt.wantGrade)
		}
	}
}

// --------------------------------------------------------------------------
// 2. Score rounding — math.Round must fire at .5 boundaries.
//
// Verified against the spec: only findings whose combined raw score produces
// a .5 fraction exercise this code path. With multiplier=1.5 and a 1.0
// penalty, each corroborated medium-vulnerable finding costs 1.5 pts.
//
// 4 corroborated medium-vulnerable findings → 100 - 4*1.5 = 94.0 (no rounding needed).
// 1 corroborated medium-vulnerable + 1 non-corroborated medium-vulnerable
//   → 100 - 1.5 - 1.0 = 97.5 → math.Round → 98 (not 97).
// --------------------------------------------------------------------------

func TestCalculateQRS_RoundingAtHalfPoint(t *testing.T) {
	// scoreFromValue rounds half away from zero rather than truncating.
	if got := scoreFromValue(97.5); got.Score != 98 || got.Grade != "A+" {
		t.Errorf("scoreFromValue(97.5) = %d/%s, want 98/A+", got.Score, got.Grade)
	}
	if got := scoreFromValue(97.49); got.Score != 97 {
		t.Errorf("scoreFromValue(97.49) = %d, want 97", got.Score)
	}
}

func TestCalculateQRS_RoundingProducesA_Plus_AtExactly94_5(t *testing.T) {
	// The grade is derived from the rounded score: 94.5 rounds to 95 → A+.
	if got := scoreFromValue(94.5); got.Score != 95 || got.Grade != "A+" {
		t.Errorf("scoreFromValue(94.5) = %d/%s, want 95/A+", got.Score, got.Grade)
	}
	if got := scoreFromValue(94.4); got.Score != 94 || got.Grade != "A" {
		t.Errorf("scoreFromValue(94.4) = %d/%s, want 94/A", got.Score, got.Grade)
	}
}

// --------------------------------------------------------------------------
// 3. Single finding of each type.
// --------------------------------------------------------------------------

func TestCalculateQRS_SingleFinding(t *testing.T) {
	tests := []struct {
		name      string
		f         findings.UnifiedFinding
		wantScore int
		wantGrade string
	}{
		{
			name: "single_vulnerable_critical",
			f: findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: "RSA-2048"},
				QuantumRisk: findings.QRVulnerable,
				Severity:    findings.SevCritical,
			},
			// 100·exp(−0.125·2.0) = 77.9
			wantScore: 78,
			wantGrade: "B",
		},
		{
			name: "single_weakened",
			f: findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: "AES-128"},
				QuantumRisk: findings.QRWeakened,
				Severity:    findings.SevLow,
			},
			// 100·exp(−0.125·0.5) = 93.9
			wantScore: 94,
			wantGrade: "A",
		},
		{
			name: "single_deprecated",
			f: findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: "MD5"},
				QuantumRisk: findings.QRDeprecated,
				Severity:    findings.SevCritical,
			},
			// 100·exp(−0.125·1.5) = 82.9
			wantScore: 83,
			wantGrade: "B",
		},
		{
			name: "single_safe",
			f: findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: "ML-KEM-768"},
				QuantumRisk: findings.QRSafe,
				Severity:    findings.SevInfo,
			},
			// No penalty; the PQC bonus cannot exceed 100.
			wantScore: 100,
			wantGrade: "A+",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			qrs := CalculateQRS([]findings.UnifiedFinding{tt.f})
			if qrs.Score != tt.wantScore {
				t.Errorf("score = %d, want %d", qrs.Score, tt.wantScore)
			}
			if qrs.Grade != tt.wantGrade {
				t.Errorf("grade = %q, want %q", qrs.Grade, tt.wantGrade)
			}
		})
	}
}

// --------------------------------------------------------------------------
// 4. Large number of safe findings — bonus cannot push score above 100.
// --------------------------------------------------------------------------

func TestCalculateQRS_ManyPQCSafe_CapsAt100(t *testing.T) {
	// 200 safe findings → raw = 100 + 200*0.5 = 200, clamped to 100.
	ff := make([]findings.UnifiedFinding, 200)
	for i := range ff {
		ff[i] = findings.UnifiedFinding{
			Algorithm:   &findings.Algorithm{Name: "ML-KEM-768"},
			QuantumRisk: findings.QRSafe,
			Severity:    findings.SevInfo,
		}
	}
	qrs := CalculateQRS(ff)
	if qrs.Score != 100 {
		t.Errorf("200 safe findings: score = %d, want 100 (capped)", qrs.Score)
	}
	if qrs.Grade != "A+" {
		t.Errorf("200 safe findings: grade = %q, want A+", qrs.Grade)
	}
}

func TestCalculateQRS_OnePQCSafe_CapsAt100(t *testing.T) {
	// Even a single safe finding from a base of 100 must not push past 100.
	ff := []findings.UnifiedFinding{
		{
			Algorithm:   &findings.Algorithm{Name: "ML-DSA-65"},
			QuantumRisk: findings.QRSafe,
			Severity:    findings.SevInfo,
		},
	}
	qrs := CalculateQRS(ff)
	if qrs.Score > 100 {
		t.Errorf("score = %d, exceeds cap of 100", qrs.Score)
	}
	if qrs.Score != 100 {
		t.Errorf("score = %d, want 100", qrs.Score)
	}
}

// --------------------------------------------------------------------------
// 5. Mixed corroborated + non-corroborated — 1.5x multiplier applies only
//    to corroborated findings.
// --------------------------------------------------------------------------

func TestCalculateQRS_CorroboratedMultiplierApplied(t *testing.T) {
	// Non-corroborated critical vulnerable: penalty 2.0
	plain := makeVulnerable(findings.SevCritical)
	// Corroborated critical vulnerable:     penalty 2.0 * 1.5 = 3.0
	corr := makeCorroborated(makeVulnerable(findings.SevCritical))

	qrsPlain := CalculateQRS([]findings.UnifiedFinding{plain})
	qrsCorr := CalculateQRS([]findings.UnifiedFinding{corr})

	// plain: 100·exp(−0.125·2.0) = 77.9
	if qrsPlain.Score != 78 {
		t.Errorf("plain critical: score = %d, want 78", qrsPlain.Score)
	}
	// corroborated: 100·exp(−0.125·3.0) = 68.7
	if qrsCorr.Score != 69 {
		t.Errorf("corroborated critical: score = %d, want 69", qrsCorr.Score)
	}
	// The corroborated score must be strictly lower.
	if qrsCorr.Score >= qrsPlain.Score {
		t.Errorf("corroborated (%d) should be lower than plain (%d)", qrsCorr.Score, qrsPlain.Score)
	}
}

func TestCalculateQRS_MixedCorroboratedAndPlain(t *testing.T) {
	// Two units: one corroborated high (1.5*1.5 = 2.25), one plain high (1.5).
	// 100·exp(−0.125·3.75/√2) = 71.8 → 72.
	ff := []findings.UnifiedFinding{
		makeCorroborated(makeVulnerable(findings.SevHigh)),
		makeVulnerable(findings.SevHigh),
	}
	qrs := CalculateQRS(ff)
	if qrs.Score != 72 {
		t.Errorf("mixed corroborated+plain high: score = %d, want 72", qrs.Score)
	}
	if qrs.Grade != "B" {
		t.Errorf("grade = %q, want B", qrs.Grade)
	}
}

// --------------------------------------------------------------------------
// 6. All findings safe — score must be >= 100, clamped to 100, grade A+.
// --------------------------------------------------------------------------

func TestCalculateQRS_AllSafe_GradeIsAPlus(t *testing.T) {
	counts := []int{1, 5, 10, 50}
	for _, n := range counts {
		ff := make([]findings.UnifiedFinding, n)
		for i := range ff {
			ff[i] = findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: "ML-KEM-1024"},
				QuantumRisk: findings.QRSafe,
				Severity:    findings.SevInfo,
			}
		}
		qrs := CalculateQRS(ff)
		if qrs.Score != 100 {
			t.Errorf("%d safe findings: score = %d, want 100", n, qrs.Score)
		}
		if qrs.Grade != "A+" {
			t.Errorf("%d safe findings: grade = %q, want A+", n, qrs.Grade)
		}
	}
}

// --------------------------------------------------------------------------
// 7. Exactly one critical vulnerable finding — penalty = 2.0, score = 98.
// --------------------------------------------------------------------------

func TestCalculateQRS_OneCriticalVulnerable(t *testing.T) {
	ff := []findings.UnifiedFinding{makeVulnerable(findings.SevCritical)}
	qrs := CalculateQRS(ff)

	// The decay constant is tuned on this case: one critical finding that
	// is the whole inventory scores 100·exp(−0.125·2.0) = 77.9, a B.
	if qrs.Score != 78 {
		t.Errorf("one critical vulnerable: score = %d, want 78", qrs.Score)
	}
	if qrs.Grade != "B" {
		t.Errorf("one critical vulnerable: grade = %q, want B", qrs.Grade)
	}
}

// --------------------------------------------------------------------------
// 8. vulnerablePenalty — every severity level returns the correct base penalty.
// --------------------------------------------------------------------------

func TestVulnerablePenalty_AllSeverities(t *testing.T) {
	tests := []struct {
		severity findings.Severity
		want     float64
	}{
		{findings.SevCritical, 2.0},
		{findings.SevHigh, 1.5},
		{findings.SevMedium, 1.0},
		{findings.SevLow, 1.0},    // default case
		{findings.SevInfo, 1.0},   // default case
		{"unknown", 1.0},          // completely unknown severity → default
	}

	for _, tt := range tests {
		t.Run(string(tt.severity), func(t *testing.T) {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: "RSA-2048"},
				QuantumRisk: findings.QRVulnerable,
				Severity:    tt.severity,
			}
			got := vulnerablePenalty(f)
			if got != tt.want {
				t.Errorf("vulnerablePenalty(%q) = %.2f, want %.2f", tt.severity, got, tt.want)
			}
		})
	}
}

// --------------------------------------------------------------------------
// Supplementary: QRResistant findings contribute neither bonus nor penalty.
// --------------------------------------------------------------------------

func TestCalculateQRS_ResistantIsNeutral(t *testing.T) {
	// AES-256 is quantum-resistant — should not change the score from 100.
	ff := []findings.UnifiedFinding{
		{
			Algorithm:   &findings.Algorithm{Name: "AES-256"},
			QuantumRisk: findings.QRResistant,
			Severity:    findings.SevInfo,
		},
	}
	qrs := CalculateQRS(ff)
	if qrs.Score != 100 {
		t.Errorf("resistant finding: score = %d, want 100", qrs.Score)
	}
}

// --------------------------------------------------------------------------
// Supplementary: Verify deprecated corroborated penalty is 1.5 * 1.5 = 2.25.
// --------------------------------------------------------------------------

func TestCalculateQRS_CorroboratedDeprecated(t *testing.T) {
	plain := findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: "MD5"},
		QuantumRisk: findings.QRDeprecated,
		Severity:    findings.SevCritical,
	}
	corr := plain
	corr.CorroboratedBy = []string{"another-scanner"}

	qrsPlain := CalculateQRS([]findings.UnifiedFinding{plain})
	qrsCorr := CalculateQRS([]findings.UnifiedFinding{corr})

	// plain deprecated: 100·exp(−0.125·1.5) = 82.9
	if qrsPlain.Score != 83 {
		t.Errorf("plain deprecated: score = %d, want 83", qrsPlain.Score)
	}
	// corroborated deprecated: 100·exp(−0.125·2.25) = 75.5
	if qrsCorr.Score != 75 {
		t.Errorf("corroborated deprecated: score = %d, want 75", qrsCorr.Score)
	}
	// Corroborated must have a strictly lower score than plain.
	if qrsCorr.Score >= qrsPlain.Score {
		t.Errorf("corroborated score (%d) should be lower than plain score (%d)", qrsCorr.Score, qrsPlain.Score)
	}
}

// --------------------------------------------------------------------------
// Supplementary: Score floor — many corroborated critical findings clamp at 0.
// --------------------------------------------------------------------------

func TestCalculateQRS_ScoreFloorIsZero(t *testing.T) {
	// The curve saturates towards 0 instead of clamping at it: 50
	// corroborated critical findings score 100·exp(−0.125·150/√50) = 7, and
	// the score keeps falling, never below 0, as more are added.
	mk := func(n int) []findings.UnifiedFinding {
		ff := make([]findings.UnifiedFinding, n)
		for i := range ff {
			ff[i] = makeCorroborated(makeVulnerable(findings.SevCritical))
		}
		return ff
	}
	qrs := CalculateQRS(mk(50))
	if qrs.Score != 7 || qrs.Grade != "F" {
		t.Errorf("50 corroborated critical: got %d/%s, want 7/F", qrs.Score, qrs.Grade)
	}
	prev := qrs.Score
	for _, n := range []int{100, 500, 5000} {
		got := CalculateQRS(mk(n))
		if got.Score < 0 || got.Score > prev || got.Grade != "F" {
			t.Errorf("n=%d: got %d/%s, want F with 0 <= score <= %d", n, got.Score, got.Grade, prev)
		}
		prev = got.Score
	}
}
