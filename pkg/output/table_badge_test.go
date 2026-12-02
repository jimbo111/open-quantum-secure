package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestWriteTable_NetworkFindingsBadgedNET(t *testing.T) {
	for _, tc := range []struct {
		artifact, want, notWant string
	}{
		{"tls-endpoint", "[NET]", "[BIN]"},
		{"ssh-endpoint", "[NET]", "[BIN]"},
		{"ct-log", "[NET]", "[BIN]"},
		{"jar", "[BIN]", "[NET]"},
	} {
		var buf bytes.Buffer
		res := ScanResult{Findings: []findings.UnifiedFinding{{
			Location:     findings.Location{File: "x", ArtifactType: tc.artifact},
			Algorithm:    &findings.Algorithm{Name: "RSA", Primitive: "signature"},
			SourceEngine: "tls-probe",
		}}}
		if err := WriteTable(&buf, res); err != nil {
			t.Fatal(err)
		}
		var row string
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.HasPrefix(line, "algorithm") {
				row = line
			}
		}
		if !strings.Contains(row, tc.want) || strings.Contains(row, tc.notWant) {
			t.Errorf("artifact %q: row %q, want %s and no %s", tc.artifact, row, tc.want, tc.notWant)
		}
	}
}
