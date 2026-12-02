package output

import (
	"bytes"
	"encoding/csv"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestWriteCSV_MigrationColumns(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{
			Location:        findings.Location{File: "/repo/pkg/tls.go", Line: 9},
			Algorithm:       &findings.Algorithm{Name: "ECDSA", Mode: "GCM", Curve: "P-256"},
			SourceEngine:    "astgrep",
			CorroboratedBy:  []string{"semgrep", "cipherscope"},
			HNDLRisk:        "deferred",
			MigrationEffort: "moderate",
			Recommendation:  "=HYPERLINK(\"http://evil\")",
			TargetAlgorithm: "ML-DSA-65",
			TargetStandard:  "FIPS 204",
		},
		{
			Location:     findings.Location{File: "/repo/go.mod", Line: 4},
			Dependency:   &findings.Dependency{Library: "golang.org/x/crypto", Version: "v0.30.0"},
			SourceEngine: "cryptodeps",
		},
	}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, BuildResult("1", "/repo", nil, ff)); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	get := func(row int, name string) string {
		i, ok := col[name]
		if !ok {
			t.Fatalf("missing column %q", name)
		}
		return rows[row][i]
	}
	if got := get(1, "curve"); got != "P-256" {
		t.Errorf("curve = %q", got)
	}
	if got := get(1, "mode"); got != "GCM" {
		t.Errorf("mode = %q", got)
	}
	if got := get(1, "recommendation"); got != "'=HYPERLINK(\"http://evil\")" {
		t.Errorf("recommendation must be formula-neutralized, got %q", got)
	}
	if got := get(1, "targetAlgorithm"); got != "ML-DSA-65" {
		t.Errorf("targetAlgorithm = %q", got)
	}
	if got := get(1, "corroboratedBy"); got != "semgrep;cipherscope" {
		t.Errorf("corroboratedBy = %q", got)
	}
	if got := get(1, "relativeFile"); got != "pkg/tls.go" {
		t.Errorf("relativeFile = %q", got)
	}
	if got := get(2, "library"); got != "golang.org/x/crypto" {
		t.Errorf("library = %q", got)
	}
	if got := get(2, "version"); got != "v0.30.0" {
		t.Errorf("version = %q", got)
	}
}
