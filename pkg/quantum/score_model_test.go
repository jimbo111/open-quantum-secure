package quantum

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
)

// score_model_test.go — property tests for the normalized QRS model
// (exposure units, saturating curve, bounded PQC bonus, grade ceilings).

func modelFinding(alg, file string, line int, risk findings.QuantumRisk, sev findings.Severity) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:    findings.Location{File: file, Line: line},
		Algorithm:   &findings.Algorithm{Name: alg},
		QuantumRisk: risk,
		Severity:    sev,
	}
}

// Repeating one finding inside the same file — same algorithm, any number of
// call sites — is one exposure unit and must not move the score.
func TestQRSModel_DuplicatesInSameFileDoNotChangeGrade(t *testing.T) {
	base := []findings.UnifiedFinding{
		modelFinding("ECDH", "kex.go", 10, findings.QRVulnerable, findings.SevCritical),
		modelFinding("RSA-2048", "sign.go", 20, findings.QRVulnerable, findings.SevHigh),
		modelFinding("AES-256-GCM", "aead.go", 30, findings.QRResistant, findings.SevInfo),
	}
	want := CalculateQRS(base)
	for _, n := range []int{1, 10, 500} {
		ff := append([]findings.UnifiedFinding(nil), base...)
		for i := 0; i < n; i++ {
			ff = append(ff, modelFinding("ECDH", "kex.go", 100+i, findings.QRVulnerable, findings.SevCritical))
			// Case and engine differences must not split the unit either.
			ff = append(ff, modelFinding("rsa-2048", "sign.go", 200+i, findings.QRVulnerable, findings.SevHigh))
		}
		if got := CalculateQRS(ff); got != want {
			t.Errorf("%d duplicates: got %d/%s, want %d/%s", n, got.Score, got.Grade, want.Score, want.Grade)
		}
	}
}

// A copy of the same file under N paths that the scanner reports as one
// location (identical File) is likewise one unit; the same algorithm in N
// distinct files is N units and lowers the score.
func TestQRSModel_DistinctFilesAreDistinctUnits(t *testing.T) {
	one := CalculateQRS([]findings.UnifiedFinding{
		modelFinding("ECDH", "a.go", 1, findings.QRVulnerable, findings.SevCritical),
	})
	var many []findings.UnifiedFinding
	for i := 0; i < 20; i++ {
		many = append(many, modelFinding("ECDH", fmt.Sprintf("f%d.go", i), 1, findings.QRVulnerable, findings.SevCritical))
	}
	if got := CalculateQRS(many); got.Score >= one.Score {
		t.Errorf("20 files: score %d, want below the single-file score %d", got.Score, one.Score)
	}
}

// PQC adoption cannot buy back critical exposure: 200 ML-KEM findings next
// to 50 critical ECDH findings must not grade above C. Under the old model
// the +0.5-per-safe-finding bonus offset every penalty and returned 100/A+.
func TestQRSModel_PQCBonusCannotOffsetCriticalFindings(t *testing.T) {
	var ff []findings.UnifiedFinding
	for i := 0; i < 200; i++ {
		ff = append(ff, modelFinding("ML-KEM-768", fmt.Sprintf("pq%d.go", i), 1, findings.QRSafe, findings.SevInfo))
	}
	for i := 0; i < 50; i++ {
		ff = append(ff, modelFinding("ECDH", fmt.Sprintf("kex%d.go", i), 1, findings.QRVulnerable, findings.SevCritical))
	}
	got := CalculateQRS(ff)
	if got.Score > 69 {
		t.Errorf("200 ML-KEM + 50 critical ECDH: got %d/%s, want no better than C", got.Score, got.Grade)
	}

	// Same shape without file information (each finding its own unit).
	var bare []findings.UnifiedFinding
	for i := 0; i < 200; i++ {
		bare = append(bare, findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "ML-KEM-768"}, QuantumRisk: findings.QRSafe})
	}
	for i := 0; i < 50; i++ {
		bare = append(bare, makeVulnerable(findings.SevCritical))
	}
	if got := CalculateQRS(bare); got.Score > 69 {
		t.Errorf("no-location variant: got %d/%s, want no better than C", got.Score, got.Grade)
	}
}

// The bonus is bounded: an all-PQC inventory scores 100, and the bonus alone
// never adds more than qrsMaxPQCBonus points.
func TestQRSModel_PQCBonusIsBounded(t *testing.T) {
	vuln := modelFinding("RSA-2048", "sign.go", 1, findings.QRVulnerable, findings.SevHigh)
	without := CalculateQRS([]findings.UnifiedFinding{vuln, modelFinding("AES-256", "sym.go", 1, findings.QRResistant, findings.SevInfo)})
	ff := []findings.UnifiedFinding{vuln}
	for i := 0; i < 1000; i++ {
		ff = append(ff, modelFinding("ML-DSA-65", fmt.Sprintf("pq%d.go", i), 1, findings.QRSafe, findings.SevInfo))
	}
	with := CalculateQRS(ff)
	if with.Score > qrsCapWithVulnerable {
		t.Errorf("1 high + 1000 PQC: score %d, want <= %v (no A+ while vulnerable crypto remains)", with.Score, qrsCapWithVulnerable)
	}
	if with.Score < without.Score {
		t.Errorf("PQC adoption lowered the score: %d < %d", with.Score, without.Score)
	}
}

// Chosen semantics for inventory size: the score depends on both how much
// vulnerable crypto there is and what share of the inventory it is. One
// critical finding in a 1000-file inventory therefore scores higher than the
// same finding as the only crypto in a 1-file repo — but it is held at the
// critical ceiling (B), so a large benign inventory cannot dilute it into an A.
func TestQRSModel_OneCriticalSmallVersusLargeInventory(t *testing.T) {
	crit := modelFinding("ECDH", "kex.go", 1, findings.QRVulnerable, findings.SevCritical)
	small := CalculateQRS([]findings.UnifiedFinding{crit})

	large := []findings.UnifiedFinding{crit}
	for i := 0; i < 999; i++ {
		large = append(large, modelFinding("AES-256-GCM", fmt.Sprintf("f%d.go", i), 1, findings.QRResistant, findings.SevInfo))
	}
	big := CalculateQRS(large)

	if small.Score != 78 || small.Grade != "B" {
		t.Errorf("1 critical / 1 file: got %d/%s, want 78/B", small.Score, small.Grade)
	}
	if big.Score < small.Score {
		t.Errorf("1 critical / 1000 files scored %d, below the 1-file score %d", big.Score, small.Score)
	}
	if big.Score != 84 || big.Grade != "B" {
		t.Errorf("1 critical / 1000 files: got %d/%s, want 84/B (critical ceiling)", big.Score, big.Grade)
	}
}

// Grade ceilings: no A+ with any vulnerable or classically broken unit, no A
// with any critical one. Weakened and pre-standard PQC findings do not cap.
func TestQRSModel_GradeCeilings(t *testing.T) {
	pad := func(ff []findings.UnifiedFinding) []findings.UnifiedFinding {
		for i := 0; i < 2000; i++ {
			ff = append(ff, modelFinding("AES-256-GCM", fmt.Sprintf("f%d.go", i), 1, findings.QRResistant, findings.SevInfo))
		}
		return ff
	}
	tests := []struct {
		name string
		f    findings.UnifiedFinding
		want int
	}{
		{"critical vulnerable", modelFinding("ECDH", "x.go", 1, findings.QRVulnerable, findings.SevCritical), 84},
		{"high vulnerable", modelFinding("RSA-2048", "x.go", 1, findings.QRVulnerable, findings.SevHigh), 94},
		{"classically broken", modelFinding("MD5", "x.go", 1, findings.QRDeprecated, findings.SevCritical), 94},
		{"pre-standard PQC", modelFinding("Kyber768", "x.go", 1, findings.QRDeprecated, findings.SevMedium), 100},
		{"weakened", modelFinding("AES-128", "x.go", 1, findings.QRWeakened, findings.SevLow), 100},
	}
	for _, tt := range tests {
		if got := CalculateQRS(pad([]findings.UnifiedFinding{tt.f})); got.Score != tt.want {
			t.Errorf("%s in a 2000-file inventory: score %d, want %d", tt.name, got.Score, tt.want)
		}
	}
}

// Pre-standard PQC (deprecated at medium severity) costs 0.5, a third of a
// classically broken algorithm.
func TestQRSModel_PreStandardPQCPenalty(t *testing.T) {
	pre := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "Dilithium3"}, QuantumRisk: findings.QRDeprecated, Severity: findings.SevMedium}
	broken := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "MD5"}, QuantumRisk: findings.QRDeprecated, Severity: findings.SevCritical}
	if got := findingPenalty(pre); got != 0.5 {
		t.Errorf("pre-standard PQC penalty = %v, want 0.5", got)
	}
	if got := findingPenalty(broken); got != 1.5 {
		t.Errorf("classically broken penalty = %v, want 1.5", got)
	}
	// The classifier is what produces deprecated/medium for these names.
	c := ClassifyAlgorithm("Kyber768", "kem", 0)
	if c.Risk != RiskDeprecated || string(c.Severity) != string(findings.SevMedium) {
		t.Errorf("ClassifyAlgorithm(Kyber768) = %s/%s, want deprecated/medium", c.Risk, c.Severity)
	}
}

// Every exported entry point runs the same model: CalculateQRSFull with a
// neutral argument equals the narrower entry point, on a randomized corpus.
func TestQRSModel_EntryPointsAgree(t *testing.T) {
	rng := rand.New(rand.NewSource(20261202))
	algs := []string{"RSA-2048", "ECDH", "ML-KEM-768", "AES-128", "AES-256-GCM", "MD5", "Kyber768", "Ed25519"}
	risks := []findings.QuantumRisk{findings.QRVulnerable, findings.QRWeakened, findings.QRSafe, findings.QRResistant, findings.QRDeprecated, findings.QRUnknown}
	sevs := []findings.Severity{findings.SevCritical, findings.SevHigh, findings.SevMedium, findings.SevLow, findings.SevInfo}

	for iter := 0; iter < 300; iter++ {
		n := rng.Intn(120)
		ff := make([]findings.UnifiedFinding, n)
		for i := range ff {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: algs[rng.Intn(len(algs))]},
				QuantumRisk: risks[rng.Intn(len(risks))],
				Severity:    sevs[rng.Intn(len(sevs))],
			}
			if rng.Intn(4) != 0 {
				f.Location.File = fmt.Sprintf("f%d.go", rng.Intn(25))
			}
			if rng.Intn(5) == 0 {
				f.CorroboratedBy = []string{"other"}
			}
			ff[i] = f
		}
		var imp *impact.Result
		if rng.Intn(2) == 0 {
			imp = &impact.Result{}
			for z := rng.Intn(4); z > 0; z-- {
				imp.ImpactZones = append(imp.ImpactZones, impact.ImpactZone{BlastRadiusScore: rng.Intn(101)})
			}
		}
		mult := []float64{0, 1.0, 1.25, 1.5}[rng.Intn(4)]

		if a, b := CalculateQRSFull(ff, nil, 1.0), CalculateQRS(ff); a != b {
			t.Fatalf("iter %d: Full(nil,1.0)=%v, CalculateQRS=%v", iter, a, b)
		}
		if a, b := CalculateQRSFull(ff, imp, 1.0), CalculateQRSWithImpact(ff, imp); a != b {
			t.Fatalf("iter %d: Full(imp,1.0)=%v, WithImpact=%v", iter, a, b)
		}
		if a, b := CalculateQRSFull(ff, nil, mult), CalculateQRSWithLifetime(ff, mult); a != b {
			t.Fatalf("iter %d: Full(nil,%v)=%v, WithLifetime=%v", iter, mult, a, b)
		}
		full := CalculateQRSFull(ff, imp, mult)
		if full.Score < 0 || full.Score > 100 || full.Grade != scoreToGrade(full.Score) {
			t.Fatalf("iter %d: Full=%v out of range or grade mismatch", iter, full)
		}
		// Order of findings must not matter (map iteration, float summation).
		shuffled := append([]findings.UnifiedFinding(nil), ff...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if again := CalculateQRSFull(shuffled, imp, mult); again != full {
			t.Fatalf("iter %d: shuffled input changed the score: %v vs %v", iter, again, full)
		}
	}
}

// A TLS endpoint that serves an ML-DSA certificate to clients that ask for
// it, next to its classical one (tls-probe's dual-certificate finding at
// "#sig"), is better off than the same endpoint without it — but clients
// that do not offer ML-DSA still get the classical certificate, so it cannot
// score like an endpoint that has only the ML-DSA certificate, nor reach A+.
func TestQRSModel_DualCertEndpoint(t *testing.T) {
	const ep = "(tls-probe)/h:443"
	common := []findings.UnifiedFinding{
		modelFinding("X25519MLKEM768", ep+"#kex", 0, findings.QRSafe, findings.SevInfo),
		modelFinding("AES-256-GCM", ep+"#sym", 0, findings.QRResistant, findings.SevInfo),
		modelFinding("SHA-384", ep+"#mac", 0, findings.QRResistant, findings.SevInfo),
	}
	classicalCert := []findings.UnifiedFinding{
		modelFinding("RSA-2048", ep+"#cert", 0, findings.QRVulnerable, findings.SevHigh),
		modelFinding("SHA256-RSA", ep+"#cert-sig", 0, findings.QRVulnerable, findings.SevHigh),
	}
	mldsa := modelFinding("ML-DSA-65", ep+"#sig", 0, findings.QRSafe, findings.SevInfo)

	join := func(parts ...[]findings.UnifiedFinding) []findings.UnifiedFinding {
		var out []findings.UnifiedFinding
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	classical := CalculateQRS(join(common, classicalCert))
	dual := CalculateQRS(join(common, classicalCert, []findings.UnifiedFinding{mldsa}))
	pqOnly := CalculateQRS(join(common, []findings.UnifiedFinding{mldsa}))

	if !(classical.Score < dual.Score && dual.Score < pqOnly.Score) {
		t.Errorf("scores classical=%d dual=%d pq-only=%d, want classical < dual < pq-only", classical.Score, dual.Score, pqOnly.Score)
	}
	if dual.Score > int(qrsCapWithVulnerable) || dual.Grade == "A+" {
		t.Errorf("dual-certificate endpoint scored %d (%s); the classical certificate must keep it below A+", dual.Score, dual.Grade)
	}
	if dual.Score-classical.Score > int(qrsMaxPQCBonus) {
		t.Errorf("ML-DSA certificate added %d points, more than the PQC bonus cap", dual.Score-classical.Score)
	}
}

// MarkPartial withholds the letter grade: an "A+" over source files no
// engine read would be read as a clean result. The number is kept.
func TestQRS_MarkPartialWithholdsGrade(t *testing.T) {
	q := CalculateQRS(nil)
	if q.Grade == GradeNotGraded {
		t.Fatalf("a complete score must carry a letter grade, got %q", q.Grade)
	}
	score := q.Score
	q.MarkPartial("no source-code engine ran")
	if !q.Partial || q.PartialReason != "no source-code engine ran" || q.Grade != GradeNotGraded || q.Score != score {
		t.Errorf("after MarkPartial: %+v, want partial with reason, grade %q, score %d", q, GradeNotGraded, score)
	}
}
