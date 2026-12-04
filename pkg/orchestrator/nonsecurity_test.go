package orchestrator

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// hashlib.md5(data, usedforsecurity=False) is a checksum, not broken
// cryptography: informational, nothing to migrate, not scored. The same
// algorithm without the declaration keeps its classification.
func TestClassifyFindings_NonSecurityUse(t *testing.T) {
	mk := func(name string, line int, nonsec bool) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location:       findings.Location{File: "/repo/a.py", Line: line},
			Algorithm:      alg(name, "hash", 0),
			SourceEngine:   "astgrep",
			NonSecurityUse: nonsec,
		}
	}
	ff := []findings.UnifiedFinding{
		mk("MD5", 1, true), mk("SHA-1", 2, true), mk("MD5", 3, false), mk("SHA-1", 4, false),
		mk("SHA-256", 5, true), mk("SHA-256", 6, false),
	}
	normalizeFindings(ff)
	classifyFindings(ff)

	for _, f := range ff[:2] {
		if f.Severity != findings.SevInfo || f.QuantumRisk != findings.QRDeprecated {
			t.Errorf("%s non-security: %s/%s, want deprecated/info", f.Algorithm.Name, f.QuantumRisk, f.Severity)
		}
		if !strings.HasPrefix(f.Recommendation, "Non-security use (usedforsecurity=False)") {
			t.Errorf("%s recommendation = %q", f.Algorithm.Name, f.Recommendation)
		}
		if f.TargetAlgorithm != "" || f.MigrationEffort != "" || f.HNDLRisk != "" {
			t.Errorf("%s non-security carries a migration: target=%q effort=%q hndl=%q", f.Algorithm.Name, f.TargetAlgorithm, f.MigrationEffort, f.HNDLRisk)
		}
	}
	for _, f := range ff[2:4] {
		if f.Severity != findings.SevCritical || f.QuantumRisk != findings.QRDeprecated || f.TargetAlgorithm == "" {
			t.Errorf("%s: %s/%s target=%q, want deprecated/critical with a target", f.Algorithm.Name, f.QuantumRisk, f.Severity, f.TargetAlgorithm)
		}
	}
	// A hash that is fine anyway is classified the same either way.
	if ff[4].QuantumRisk != ff[5].QuantumRisk || ff[4].Severity != ff[5].Severity || ff[4].Recommendation != ff[5].Recommendation {
		t.Errorf("SHA-256 classification changed with the declaration: %+v vs %+v", ff[4], ff[5])
	}

	// Scoring: the declared checksums cost nothing, the real uses do.
	if s := quantum.CalculateQRS(ff[:2]).Score; s != quantum.CalculateQRS(nil).Score {
		t.Errorf("non-security MD5/SHA-1 lowered the score to %d", s)
	}
	if s := quantum.CalculateQRS(ff[2:4]).Score; s >= quantum.CalculateQRS(nil).Score {
		t.Errorf("MD5/SHA-1 without the declaration did not lower the score (%d)", s)
	}
}

// Another engine reporting the same call without having seen the keyword
// argument must not undo the declaration, whatever the arrival order.
func TestDedupe_NonSecurityUseSurvivesMerge(t *testing.T) {
	a := findings.UnifiedFinding{Location: findings.Location{File: "/repo/a.py", Line: 1}, Algorithm: alg("MD5", "hash", 0), SourceEngine: "astgrep", NonSecurityUse: true}
	b := findings.UnifiedFinding{Location: findings.Location{File: "/repo/a.py", Line: 1}, Algorithm: alg("MD5", "hash", 0), SourceEngine: "cryptoscan"}
	for _, in := range [][]findings.UnifiedFinding{{a, b}, {b, a}} {
		got := dedupe(append([]findings.UnifiedFinding(nil), in...))
		if len(got) != 1 || !got[0].NonSecurityUse {
			t.Errorf("merged = %+v, want one finding with NonSecurityUse", got)
		}
	}
}
