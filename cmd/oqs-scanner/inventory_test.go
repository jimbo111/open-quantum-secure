package main

import (
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// inventoryReports returns two saved reports of one target: the newer one
// lost the TLS 1.2 finding and gained an RSA-1024 key.
func inventoryReports(t *testing.T) (oldPath, newPath string) {
	t.Helper()
	target, ff, result := gateFixture(t)
	oldPath = saveReport(t, "old.json", result)

	added := findings.UnifiedFinding{
		Location:     findings.Location{File: filepath.Join(target, "legacy", "old.py"), Line: 2},
		Algorithm:    &findings.Algorithm{Name: "RSA-1024", Primitive: "pke", KeySize: 1024},
		SourceEngine: "astgrep", QuantumRisk: findings.QRVulnerable, Severity: findings.SevCritical,
	}
	newer := append([]findings.UnifiedFinding{added}, ff[:2]...)
	newPath = saveReport(t, "new.json", output.BuildResult("1.0.0", target, nil, newer))
	return oldPath, newPath
}

func TestInventoryDiff_JSON(t *testing.T) {
	oldPath, newPath := inventoryReports(t)
	stdout, _, err := runCommand(t, "inventory", "diff", oldPath, newPath, "--format", "json")
	if err != nil {
		t.Fatalf("inventory diff: %v", err)
	}
	var got inventoryDiff
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if got.Summary != (inventoryDiffSummary{Added: 1, Resolved: 1, Unchanged: 2}) {
		t.Errorf("summary = %+v", got.Summary)
	}
	if got.Old.Findings != 3 || got.New.Findings != 3 || got.Old.Path != oldPath || got.New.Format != "json" {
		t.Errorf("sides = %+v / %+v", got.Old, got.New)
	}
	if len(got.Added) != 1 || got.Added[0].Algorithm != "RSA-1024" || got.Added[0].KeySize != 1024 ||
		got.Added[0].File != "legacy/old.py" || got.Added[0].Line != 2 || got.Added[0].Severity != "critical" || got.Added[0].Fingerprint == "" {
		t.Errorf("added = %+v", got.Added)
	}
	if len(got.Resolved) != 1 || got.Resolved[0].Algorithm != "TLSv1.2" || got.Resolved[0].File != "deploy/nginx.conf" {
		t.Errorf("resolved = %+v", got.Resolved)
	}

	// The reverse comparison swaps the two lists.
	stdout, _, err = runCommand(t, "inventory", "diff", newPath, oldPath, "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var back inventoryDiff
	if err := json.Unmarshal([]byte(stdout), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Added) != 1 || back.Added[0].Algorithm != "TLSv1.2" || len(back.Resolved) != 1 || back.Resolved[0].Algorithm != "RSA-1024" || back.Summary.Unchanged != 2 {
		t.Errorf("reverse diff = %+v", back)
	}
}

func TestInventoryDiff_NoChangeHasEmptyLists(t *testing.T) {
	oldPath, _ := inventoryReports(t)
	stdout, _, err := runCommand(t, "inventory", "diff", oldPath, oldPath, "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, `"added": []`) || !strings.Contains(stdout, `"resolved": []`) || !strings.Contains(stdout, `"unchanged": 3`) {
		t.Errorf("identical reports:\n%s", stdout)
	}
	table, _, err := runCommand(t, "inventory", "diff", oldPath, oldPath)
	if err != nil || !strings.Contains(table, "Added: 0   Resolved: 0   Unchanged: 3") || strings.Contains(table, "CHANGE") {
		t.Errorf("table for identical reports (%v):\n%s", err, table)
	}
}

func TestInventoryDiff_Table(t *testing.T) {
	oldPath, newPath := inventoryReports(t)
	stdout, _, err := runCommand(t, "inventory", "diff", oldPath, newPath)
	if err != nil {
		t.Fatalf("inventory diff: %v", err)
	}
	if !strings.Contains(stdout, "Added: 1   Resolved: 1   Unchanged: 2") {
		t.Errorf("counts line missing:\n%s", stdout)
	}
	var addedRow, resolvedRow string
	for _, line := range strings.Split(stdout, "\n") {
		switch {
		case strings.HasPrefix(line, "added"):
			addedRow = line
		case strings.HasPrefix(line, "resolved"):
			resolvedRow = line
		}
	}
	for _, s := range []string{"critical", "RSA-1024", "legacy/old.py:2", "quantum-vulnerable", "astgrep"} {
		if !strings.Contains(addedRow, s) {
			t.Errorf("added row %q lacks %q", addedRow, s)
		}
	}
	for _, s := range []string{"medium", "TLSv1.2", "deploy/nginx.conf:3", "config-scanner"} {
		if !strings.Contains(resolvedRow, s) {
			t.Errorf("resolved row %q lacks %q", resolvedRow, s)
		}
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Errorf("table output must be plain text:\n%q", stdout)
	}
}

func TestInventoryDiff_CSV(t *testing.T) {
	oldPath, newPath := inventoryReports(t)
	stdout, _, err := runCommand(t, "inventory", "diff", oldPath, newPath, "--format", "csv")
	if err != nil {
		t.Fatalf("inventory diff: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(stdout)).ReadAll()
	if err != nil {
		t.Fatalf("stdout is not CSV: %v\n%s", err, stdout)
	}
	if len(rows) != 3 || rows[0][0] != "change" || rows[0][len(rows[0])-1] != "fingerprint" {
		t.Fatalf("rows = %v", rows)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	if r := rows[1]; r[col["change"]] != "added" || r[col["algorithm"]] != "RSA-1024" || r[col["keySize"]] != "1024" || r[col["file"]] != "legacy/old.py" || r[col["line"]] != "2" {
		t.Errorf("added row = %v", r)
	}
	if r := rows[2]; r[col["change"]] != "resolved" || r[col["algorithm"]] != "TLSv1.2" || r[col["keySize"]] != "" {
		t.Errorf("resolved row = %v", r)
	}
}

func TestInventoryDiff_Errors(t *testing.T) {
	oldPath, newPath := inventoryReports(t)
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"one argument", []string{oldPath}, "accepts 2 arg(s)"},
		{"bad format", []string{oldPath, newPath, "--format", "html"}, "--format must be table, json or csv"},
		{"missing file", []string{oldPath, filepath.Join(t.TempDir(), "absent.json")}, "inventory diff:"},
		{"not a report", []string{oldPath, writePolicy(t, "failOn: high\n")}, "not a JSON or SARIF report"},
	}
	for _, tc := range cases {
		_, _, err := runCommand(t, append([]string{"inventory", "diff"}, tc.args...)...)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestCSVCell_NeutralizesFormulas(t *testing.T) {
	for in, want := range map[string]string{"": "", "svc/a.go": "svc/a.go", "=cmd()": "'=cmd()", "+1": "'+1", "-x": "'-x", "@a": "'@a"} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}
