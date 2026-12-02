package output

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestWriteSARIF_SingleFileTargetURI(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Location:     findings.Location{File: "/r/a.go", Line: 3},
		Algorithm:    &findings.Algorithm{Name: "MD5", Primitive: "hash"},
		SourceEngine: "astgrep",
		Severity:     findings.SevHigh,
	}}
	buf := writeSARIFFor(t, ff, "/r/a.go")
	log := sarifLogFrom(t, &buf)
	got := log.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if got != "a.go" {
		t.Errorf("uri = %q, want a.go", got)
	}
}
