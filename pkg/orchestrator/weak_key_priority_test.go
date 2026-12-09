package orchestrator

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Classically weak key sizes are Critical / P1 and lead the report; sizes at
// or above the minimum and unknown sizes are rated as before (DQ-04).
func TestScan_ClassicallyWeakKeysRankFirst(t *testing.T) {
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	src := &mockEngine{name: "astgrep", tier: engines.Tier1Pattern, available: true, results: []findings.UnifiedFinding{
		{Location: loc(file("a_rsa4096.go"), 8), Algorithm: alg("RSA", "pke", 4096), Confidence: findings.ConfidenceMedium, SourceEngine: "astgrep"},
		{Location: loc(file("b_sig3072.go"), 8), Algorithm: alg("RSA", "signature", 3072), Confidence: findings.ConfidenceMedium, SourceEngine: "astgrep"},
		{Location: loc(file("c_sig_unknown.go"), 8), Algorithm: alg("RSA", "signature", 0), Confidence: findings.ConfidenceMedium, SourceEngine: "astgrep"},
		{Location: loc(file("d_dsa1024.go"), 8), Algorithm: alg("DSA", "signature", 1024), Confidence: findings.ConfidenceLow, SourceEngine: "astgrep"},
		{Location: loc(file("e_dh1024.go"), 8), Algorithm: alg("DH", "key-agree", 1024), Confidence: findings.ConfidenceLow, SourceEngine: "astgrep"},
		{Location: loc(file("z_rsa1024.go"), 8), Algorithm: alg("RSA", "pke", 1024), Confidence: findings.ConfidenceMedium, SourceEngine: "astgrep"},
	}}
	ff, err := New(src).Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 6 {
		t.Fatalf("got %d findings, want 6", len(ff))
	}
	type verdict struct {
		sev  findings.Severity
		prio string
		weak bool
	}
	want := map[string]verdict{
		"z_rsa1024.go":     {findings.SevCritical, "P1", true},
		"e_dh1024.go":      {findings.SevCritical, "P1", true},
		"d_dsa1024.go":     {findings.SevCritical, "P1", true},
		"a_rsa4096.go":     {findings.SevCritical, "P1", false}, // critical HNDL-immediate
		"b_sig3072.go":     {findings.SevHigh, "P3", false},
		"c_sig_unknown.go": {findings.SevHigh, "P3", false},
	}
	for i, f := range ff {
		base := filepath.Base(f.Location.File)
		w := want[base]
		weak := strings.HasPrefix(f.Recommendation, findings.ClassicallyWeakPrefix)
		if f.Severity != w.sev || f.Priority != w.prio || weak != w.weak {
			t.Errorf("%s: severity %s priority %s weak %v, want %s %s %v", base, f.Severity, f.Priority, weak, w.sev, w.prio, w.weak)
		}
		if f.QuantumRisk != findings.QRVulnerable {
			t.Errorf("%s: quantum risk %s, want quantum-vulnerable", base, f.QuantumRisk)
		}
		// The three weak keys come first, ahead of the RSA-4096 P1.
		if (i < 3) != w.weak {
			t.Errorf("position %d is %s (weak=%v): weak keys must lead", i, base, w.weak)
		}
	}
}
