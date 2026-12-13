package quantum

import (
	"math"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
)

// QRS holds the Quantum Readiness Score result.
type QRS struct {
	Score int    `json:"score"` // 0-100
	Grade string `json:"grade"` // A+, A, B, C, D, F; GradeNotGraded when Partial
	// Partial is true when the score was computed from an inventory known
	// to be incomplete (for example no source-code engine ran), so it reads
	// better than the code deserves. PartialReason says what was missing.
	Partial       bool   `json:"partial,omitempty"`
	PartialReason string `json:"partialReason,omitempty"`
}

// GradeNotGraded is the grade of a partial score: no letter is issued for an
// inventory known to be incomplete.
const GradeNotGraded = "N/A"

// MarkPartial records that the score was computed from an incomplete
// inventory, and why. The letter grade is withheld, since an "A+" over
// source files no engine read would be taken for a clean result; the
// number is kept for reference.
func (q *QRS) MarkPartial(reason string) {
	q.Partial = true
	q.PartialReason = reason
	q.Grade = GradeNotGraded
}

// protocolMultipliers maps lowercase protocol names to a penalty multiplier
// applied when a finding is associated with that protocol context via an
// ImpactZone's ViolatedProtocols. TLS and DTLS carry the highest urgency due
// to active Harvest-Now-Decrypt-Later (HNDL) exposure; S/MIME is lowest because
// it covers offline email with no live key exchange.
//
// All 8 protocols from the impact registry are represented.
var protocolMultipliers = map[string]float64{
	"tls":    1.2,  // Active HNDL risk, most common deployment context
	"dtls":   1.2,  // Same risk profile as TLS
	"ssh":    1.1,  // Active sessions, persistent host keys
	"x.509":  1.15, // Certificate lifecycle urgency (CA/B Forum 47-day timeline)
	"grpc":   1.1,  // Service-to-service key exchange
	"jwt":    1.0,  // Token-based, typically short-lived; no additional penalty
	"ocsp":   1.0,  // Response signing; no additional penalty
	"s/mime": 0.9,  // Offline email, lower urgency
}

// findingPenalty returns the base QRS penalty for a finding (before multipliers).
// Returns 0 for QRSafe and unknown risk levels.
func findingPenalty(f findings.UnifiedFinding) float64 {
	switch f.QuantumRisk {
	case findings.QRVulnerable:
		return vulnerablePenalty(f)
	case findings.QRDeprecated:
		// Deprecated at medium severity is pre-standard PQC (Kyber,
		// Dilithium, draft Kyber hybrids): superseded, not broken, and not
		// exposed to a quantum attacker. It costs a rename, not a migration.
		if f.Severity == findings.SevMedium {
			return 0.5
		}
		return 1.5
	case findings.QRWeakened:
		return 0.5
	default:
		return 0
	}
}

// vulnerablePenalty returns the per-finding penalty based on severity.
func vulnerablePenalty(f findings.UnifiedFinding) float64 {
	switch f.Severity {
	case findings.SevCritical:
		return 2.0
	case findings.SevHigh:
		return 1.5
	case findings.SevMedium:
		return 1.0
	default:
		return 1.0
	}
}

// adjustedPenalty returns a finding's penalty after the protocol-context and
// data-lifetime multipliers. Returns 0 for QRSafe (which is
// scored as a bonus, not a penalty). Multipliers default to 1.0 when their
// inputs are zero or absent (nil impact / non-positive lifetime).
func adjustedPenalty(f findings.UnifiedFinding, impactResult *impact.Result, lifetimeMult float64) float64 {
	base := findingPenalty(f)
	if base == 0 {
		return 0
	}
	// Corroboration is deliberately not a multiplier: how many engines saw
	// an asset says how sure the finding is, not how exposed the asset is,
	// and weighting it made the score depend on which optional engines
	// happened to be installed.
	mult := protocolMultiplierForFinding(f.DedupeKey(), impactResult)
	if lifetimeMult > 0 {
		mult *= lifetimeMult
	}
	return base * mult
}

// protocolMultiplierForFinding returns the highest protocol severity multiplier
// applicable to the finding identified by key. The key is matched against
// ImpactZone.FindingKey values (which equal finding.DedupeKey()). When no
// matching zone exists, or the zone has no ViolatedProtocols, 1.0 is returned.
// Matching against protocolMultipliers is case-insensitive via strings.ToLower.
func protocolMultiplierForFinding(key string, impactResult *impact.Result) float64 {
	if impactResult == nil {
		return 1.0
	}
	zone := impactResult.ImpactDataForFinding(key)
	if zone == nil {
		return 1.0
	}
	// Use 0 as a sentinel meaning "no protocol matched yet". This allows
	// multipliers below 1.0 (e.g. S/MIME = 0.9) to be selected when they
	// are the only protocol present. When multiple protocols violate a
	// finding, the highest multiplier dominates (most urgent protocol wins).
	best := 0.0
	for _, pv := range zone.ViolatedProtocols {
		if m, ok := protocolMultipliers[strings.ToLower(pv.Protocol)]; ok && m > best {
			best = m
		}
	}
	if best == 0.0 {
		return 1.0 // no known protocol matched — no adjustment
	}
	return best
}

// applyBlastRadius reduces score by up to 15% based on average blast radius
// across impact zones. No-op when impactResult is nil or has no zones.
func applyBlastRadius(score float64, impactResult *impact.Result) float64 {
	if impactResult == nil || len(impactResult.ImpactZones) == 0 {
		return score
	}
	var sum float64
	for _, z := range impactResult.ImpactZones {
		sum += float64(z.BlastRadiusScore)
	}
	avgBlast := sum / float64(len(impactResult.ImpactZones))
	adjusted := score * (1.0 - 0.15*avgBlast/100.0)
	if adjusted < 0 {
		adjusted = 0
	}
	if adjusted > 100 {
		adjusted = 100
	}
	return adjusted
}

// scoreFromValue clamps a raw score to [0,100], rounds to int, and packages
// it as a QRS with the corresponding letter grade.
func scoreFromValue(score float64) QRS {
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	s := int(math.Round(score))
	return QRS{Score: s, Grade: scoreToGrade(s)}
}

// Scoring model constants.
const (
	// qrsDecay is k in score = 100·exp(−k·P/√N). Tuned so that a single
	// critical finding (P = 2) in an otherwise empty inventory (N = 1)
	// scores 78, a B: one HNDL-exposed key exchange is a real problem but
	// not a failing grade on its own.
	qrsDecay = 0.125

	// qrsMaxPQCBonus is the most the PQC-adoption bonus can add. The bonus
	// is this value scaled by the PQC-protected share of the inventory, so
	// it can reward adoption but can never offset critical findings.
	qrsMaxPQCBonus = 5.0

	// Grade ceilings. An inventory that still contains critical
	// quantum-vulnerable crypto cannot grade above B, and one that contains
	// any quantum-vulnerable or classically broken crypto cannot grade A+,
	// however large the rest of the inventory is.
	qrsCapWithCritical   = 84.0
	qrsCapWithVulnerable = 94.0
)

// exposureUnit accumulates the findings that share one (algorithm, file)
// pair — the unit the score counts.
type exposureUnit struct {
	penalty  float64 // highest adjusted penalty among the unit's findings
	safe     bool    // at least one quantum-safe (PQC) finding
	critical bool    // at least one critical quantum-vulnerable finding
	broken   bool    // at least one quantum-vulnerable or classically broken finding
}

func (u *exposureUnit) add(f findings.UnifiedFinding, penalty float64) {
	if penalty > u.penalty {
		u.penalty = penalty
	}
	switch f.QuantumRisk {
	case findings.QRSafe:
		u.safe = true
	case findings.QRVulnerable:
		u.broken = true
		if f.Severity == findings.SevCritical {
			u.critical = true
		}
	case findings.QRDeprecated:
		if f.Severity != findings.SevMedium {
			u.broken = true
		}
	}
}

// exposureKey identifies the (algorithm, file) pair a finding belongs to.
// ok is false when the finding has no file to key on: such findings cannot
// be told apart from one another, so each counts as its own unit.
func exposureKey(f findings.UnifiedFinding) (key string, ok bool) {
	file := f.Location.File
	if file == "" {
		return "", false
	}
	if f.Location.InnerPath != "" {
		file += "!" + f.Location.InnerPath
	}
	var id string
	switch {
	case f.Algorithm != nil:
		id = "a:" + strings.ToUpper(f.Algorithm.Name)
	case f.Dependency != nil:
		id = "d:" + strings.ToLower(f.Dependency.Library)
	default:
		id = "r:" + f.RawIdentifier
	}
	return file + "\x00" + id, true
}

// calculateQRS is the single scoring implementation behind every exported
// CalculateQRS* entry point, so they cannot drift apart.
//
// Model:
//
//  1. Findings are grouped into exposure units, one per distinct
//     (algorithm, file) pair. Ten RSA call sites in one file are one unit;
//     the same call in ten files is ten units. A unit's penalty is the
//     highest adjusted penalty among its findings (see adjustedPenalty for
//     the corroboration, protocol and data-lifetime multipliers).
//
//  2. With P the sum of unit penalties and N the number of units of any
//     risk (the size of the crypto inventory):
//
//     score = 100 · exp(−qrsDecay · P / √N)
//
//     The curve saturates instead of hitting a floor: fifty RSA call sites
//     no longer drive every repository to exactly 0, so two bad inventories
//     remain comparable. Dividing by √N makes the score sensitive to both
//     the amount of vulnerable crypto and its share of the inventory — the
//     same single critical finding weighs less in a large, otherwise sound
//     inventory than when it is the only crypto present.
//
//  3. PQC adoption adds up to qrsMaxPQCBonus points, scaled by the share of
//     units that are quantum-safe.
//
//  4. Grade ceilings (qrsCapWithCritical, qrsCapWithVulnerable) keep a
//     large benign inventory from diluting real exposure into an A.
//
//  5. When applyBlast is set, the blast-radius reduction is applied last.
func calculateQRS(ff []findings.UnifiedFinding, impactResult *impact.Result, lifetimeMult float64, applyBlast bool) QRS {
	if len(ff) == 0 {
		return QRS{Score: 100, Grade: "A+"}
	}
	// units is kept in first-seen order so the floating-point sum below is
	// the same on every run for the same input (map order is not).
	units := make([]exposureUnit, 0, len(ff))
	index := make(map[string]int, len(ff))
	for _, f := range ff {
		// Agility notes describe a setting, not a cryptographic asset; the
		// assets on the same line are already in the inventory.
		if f.IsAgilityNote() {
			continue
		}
		// Test, fixture, example and generated code does not ship: it is
		// reported but not scored (unless the scan ran with --include-tests).
		if findings.IsNonProduction(&f) {
			continue
		}
		// A digest the call site declares a non-security use (a checksum, a
		// cache key) protects nothing an attacker could break.
		if f.NonSecurityUse {
			continue
		}
		// What a dependency is able to do, with no evidence the project
		// uses it, is not part of the project's crypto inventory.
		if f.CapabilityOnly {
			continue
		}
		penalty := adjustedPenalty(f, impactResult, lifetimeMult)
		key, ok := exposureKey(f)
		i, seen := 0, false
		if ok {
			i, seen = index[key]
		}
		if !seen {
			i = len(units)
			units = append(units, exposureUnit{})
			if ok {
				index[key] = i
			}
		}
		units[i].add(f, penalty)
	}

	// Nothing scorable (only agility notes or non-production findings).
	if len(units) == 0 {
		return QRS{Score: 100, Grade: "A+"}
	}

	var (
		sumPenalty             float64
		safeUnits              int
		anyCritical, anyBroken bool
	)
	for i := range units {
		u := &units[i]
		sumPenalty += u.penalty
		if u.safe && u.penalty == 0 {
			safeUnits++
		}
		anyCritical = anyCritical || u.critical
		anyBroken = anyBroken || u.broken
	}
	n := float64(len(units))

	score := 100 * math.Exp(-qrsDecay*sumPenalty/math.Sqrt(n))
	score += qrsMaxPQCBonus * float64(safeUnits) / n
	if score > 100 {
		score = 100
	}
	if anyCritical && score > qrsCapWithCritical {
		score = qrsCapWithCritical
	} else if anyBroken && score > qrsCapWithVulnerable {
		score = qrsCapWithVulnerable
	}
	if applyBlast {
		score = applyBlastRadius(score, impactResult)
	}
	return scoreFromValue(score)
}

// CalculateQRS computes the Quantum Readiness Score from classified findings.
//
// Scoring methodology (see calculateQRS for the model):
//   - Findings are deduplicated to one unit per (algorithm, file) pair
//   - Unit penalties: quantum-vulnerable 2.0 (critical: key exchange/KEM),
//     1.5 (high: signatures), 1.0 (other); deprecated 1.5 (0.5 for
//     pre-standard PQC); quantum-weakened 0.5
//   - Test, fixture, example and generated code is not scored
//   - Corroboration by several engines does not change the weight
//   - score = 100·exp(−0.125·ΣP/√N), N = number of units in the inventory
//   - PQC adoption bonus: up to +5, scaled by the quantum-safe share
//   - Ceilings: B with any critical quantum-vulnerable unit, A with any
//     quantum-vulnerable or classically broken unit
//
// Grading:
//
//	A+ = 95-100, A = 85-94, B = 70-84, C = 50-69, D = 30-49, F = 0-29
func CalculateQRS(ff []findings.UnifiedFinding) QRS {
	return calculateQRS(ff, nil, 1.0, false)
}

// DataLifetimeMultiplier returns a QRS penalty multiplier based on data retention.
//
//   - Years > 10: 1.15 (amplifies penalties — long-lived data is higher HNDL risk)
//   - Years 5-10: 1.0  (standard, no adjustment)
//   - Years 1-4:  0.85 (reduces penalties — short-lived data has lower HNDL risk)
//   - Years 0:    1.0  (disabled / unknown)
func DataLifetimeMultiplier(years int) float64 {
	if years <= 0 {
		return 1.0
	}
	if years > 10 {
		return 1.15
	}
	if years >= 5 {
		return 1.0
	}
	return 0.85
}

// CalculateQRSWithLifetime computes the Quantum Readiness Score with a data-lifetime
// penalty multiplier applied to each finding's penalty. Use DataLifetimeMultiplier to
// obtain the multiplier from a retention period in years.
//
// A multiplier > 1.0 amplifies penalties (long-lived data → lower QRS).
// A multiplier < 1.0 reduces penalties (short-lived data → higher QRS).
// Passing 1.0 is identical to CalculateQRS.
func CalculateQRSWithLifetime(ff []findings.UnifiedFinding, lifetimeMult float64) QRS {
	return calculateQRS(ff, nil, lifetimeMult, false)
}

// CalculateQRSWithImpact computes the Quantum Readiness Score adjusted for both
// protocol context and migration difficulty. When impactResult is nil or has no
// impact zones, it returns the same result as CalculateQRS.
//
// Two independent adjustments are applied in order:
//
//  1. Per-finding protocol multiplier: the penalty for each vulnerable/deprecated/
//     weakened finding is scaled by the highest protocolMultipliers entry matched
//     against that finding's ViolatedProtocols in the ImpactZone. Findings with no
//     protocol context use 1.0 (no change). S/MIME (0.9) can reduce a penalty.
//
//  2. Blast-radius reduction on the resulting score:
//     adjustedScore = score × (1 - 0.15 × avgBlast/100)
//     Maximum reduction is 15% (when avgBlast = 100). Score is clamped to [0, 100].
func CalculateQRSWithImpact(ff []findings.UnifiedFinding, impactResult *impact.Result) QRS {
	return calculateQRS(ff, impactResult, 1.0, true)
}

// CalculateQRSFull computes the Quantum Readiness Score with both a data-lifetime
// multiplier and a blast-radius impact adjustment applied. It is the canonical
// full-pipeline scorer when both inputs are available.
//
// It runs the same model as the other entry points: CalculateQRSFull(ff, r, 1.0)
// equals CalculateQRSWithImpact(ff, r), and CalculateQRSFull(ff, nil, m)
// equals CalculateQRSWithLifetime(ff, m). A non-positive lifetimeMult means
// "no adjustment".
func CalculateQRSFull(ff []findings.UnifiedFinding, impactResult *impact.Result, lifetimeMult float64) QRS {
	return calculateQRS(ff, impactResult, lifetimeMult, true)
}

func scoreToGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 85:
		return "A"
	case score >= 70:
		return "B"
	case score >= 50:
		return "C"
	case score >= 30:
		return "D"
	default:
		return "F"
	}
}
