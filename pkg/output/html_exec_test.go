package output

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func syntheticFindings(n int) []findings.UnifiedFinding {
	algs := []struct {
		name, target, std string
		sev               findings.Severity
		risk              findings.QuantumRisk
	}{
		{"RSA", "ML-KEM-768", "FIPS 203", findings.SevCritical, findings.QRVulnerable},
		{"ECDSA", "ML-DSA-65", "FIPS 204", findings.SevHigh, findings.QRVulnerable},
		{"SHA-1", "SHA-256", "FIPS 180-4", findings.SevMedium, findings.QRDeprecated},
		{"AES-256-GCM", "", "", findings.SevInfo, findings.QRSafe},
	}
	ff := make([]findings.UnifiedFinding, 0, n)
	for i := 0; i < n; i++ {
		a := algs[i%len(algs)]
		ff = append(ff, findings.UnifiedFinding{
			Location:        findings.Location{File: fmt.Sprintf("/repo/svc%d/pkg/file%d.go", i%50, i%997), Line: i%400 + 1},
			Algorithm:       &findings.Algorithm{Name: a.name},
			Confidence:      findings.ConfidenceHigh,
			SourceEngine:    "astgrep",
			Reachable:       findings.ReachableYes,
			QuantumRisk:     a.risk,
			Severity:        a.sev,
			Recommendation:  "Replace " + a.name,
			TargetAlgorithm: a.target,
			TargetStandard:  a.std,
			HNDLRisk:        "immediate",
			MigrationEffort: "moderate",
		})
	}
	return ff
}

func TestWriteHTML_LargeScanStaysSmall(t *testing.T) {
	if testing.Short() {
		t.Skip("large render")
	}
	var buf bytes.Buffer
	if err := WriteHTML(&buf, BuildResult("1.0.0", "/repo", []string{"astgrep"}, syntheticFindings(200000))); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > 10<<20 {
		t.Errorf("HTML for 200k findings is %d bytes, want < 10 MB", buf.Len())
	}
	out := buf.String()
	if !strings.Contains(out, "Migrate to") {
		t.Error("report must contain a 'Migrate to' column")
	}
	if !strings.Contains(out, "showing the 2000 most severe") {
		t.Error("truncated occurrence table must say how many rows are shown and point to JSON/CSV")
	}
}

func TestWriteHTML_ExecutiveSummaryGroupsByAlgorithm(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, BuildResult("1.0.0", "/repo", nil, syntheticFindings(40))); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	i := strings.Index(out, `id="algorithm-summary"`)
	if i < 0 {
		t.Fatal("missing executive summary table")
	}
	summary := out[i:]
	summary = summary[:strings.Index(summary, "</table>")]
	// RSA: 10 occurrences, worst severity critical, target ML-KEM-768 (FIPS 203).
	if !strings.Contains(summary, "RSA") || !strings.Contains(summary, "ML-KEM-768") || !strings.Contains(summary, "FIPS 203") {
		t.Errorf("summary missing RSA row with migration target:\n%s", summary)
	}
	if strings.Index(summary, "RSA") > strings.Index(summary, "SHA-1") {
		t.Error("summary must list the most severe algorithm first")
	}
}

func TestWriteHTML_SeverityAndRiskSortRanks(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, BuildResult("1.0.0", "/repo", nil, syntheticFindings(4))); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{`data-sort="0"><span class="badge badge-critical"`, `data-sort="4"><span class="badge badge-info"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing severity sort rank %q", want)
		}
	}
	if !strings.Contains(out, `data-sort="0"><span class="badge badge-vulnerable"`) {
		t.Error("missing quantum-risk sort rank for vulnerable")
	}
}
