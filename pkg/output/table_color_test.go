package output

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func colorFixture() ScanResult {
	ff := []findings.UnifiedFinding{{
		Location:        findings.Location{File: "/r/a.go", Line: 1},
		Algorithm:       &findings.Algorithm{Name: "RSA", KeySize: 2048},
		SourceEngine:    "astgrep",
		QuantumRisk:     findings.QRVulnerable,
		MigrationEffort: findings.EffortComplex,
		HNDLRisk:        "immediate",
	}}
	return BuildResult("1.0.0", "/r", []string{"astgrep"}, ff)
}

func TestWriteTable_NoColorWhenNotATerminal(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	var buf bytes.Buffer
	if err := WriteTable(&buf, colorFixture()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\033") {
		t.Errorf("table output to a buffer must not contain ANSI escapes:\n%q", buf.String())
	}
}

func TestWriteTable_NoColorForRegularFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "table-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := WriteTable(f, colorFixture()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(f.Name())
	if strings.Contains(string(data), "\033") {
		t.Error("table output to a regular file must not contain ANSI escapes")
	}
}

func TestTableColorEnabled_RespectsNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if tableColorEnabled(os.Stdout) {
		t.Error("NO_COLOR must disable colour")
	}
}
