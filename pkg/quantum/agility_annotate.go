package quantum

import (
	"path/filepath"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// AnnotateAgility fills the per-finding crypto-agility fields that can be
// derived centrally, after classification:
//
//   - Dependency.PQCReady / PQCMinVersion / PQCNote from the library
//     readiness table, with an upgrade recommendation for libraries below
//     their first PQC-capable release;
//   - AlgorithmSource for findings whose engine did not set one, from the
//     engine and artifact type (see DefaultAlgorithmSource).
//
// Findings are modified in place.
func AnnotateAgility(ff []findings.UnifiedFinding) {
	for i := range ff {
		f := &ff[i]
		if f.Dependency != nil && f.Dependency.Library != "" && f.Dependency.PQCReady == "" {
			if r, ok := LibraryPQCReadiness(f.Dependency.Library, f.Dependency.Version, f.RawIdentifier); ok {
				f.Dependency.PQCReady = r.Status
				f.Dependency.PQCMinVersion = r.MinVersion
				f.Dependency.PQCNote = r.Note
				if r.Status == PQCReadyNo && f.Recommendation == "" && r.Note != "" {
					f.Recommendation = "Library is not PQC-capable at this version: " + r.Note + "."
				}
			}
		}
		if f.AlgorithmSource == "" {
			f.AlgorithmSource = DefaultAlgorithmSource(f)
		}
	}
}

// agilityConfigExt are file types whose content is configuration even when
// a source-code engine reported the finding.
var agilityConfigExt = map[string]bool{
	".conf": true, ".cnf": true, ".cfg": true, ".ini": true, ".yaml": true, ".yml": true,
	".toml": true, ".properties": true, ".env": true, ".tf": true, ".hcl": true, ".tfvars": true,
}

// DefaultAlgorithmSource derives where a finding's algorithm choice lives
// when the engine did not say:
//
//   - agility notes, config-scanner, key/certificate files and filesystem
//     inventory (cbomkit-theia): config — an operations change;
//   - TLS/SSH probes and passive TLS logs: negotiated;
//   - dependency findings: library-default — the library decides;
//   - source-code engines with a resolved algorithm: hardcoded (their rules
//     match literals and algorithm-specific APIs), or config when the file
//     itself is a configuration file;
//   - everything else (binary evidence, CT log entries, unresolved matches):
//     unknown.
func DefaultAlgorithmSource(f *findings.UnifiedFinding) string {
	if f.IsAgilityNote() {
		return findings.AlgSourceConfig
	}
	switch f.SourceEngine {
	case "config-scanner", "keyfile", "cbomkit-theia":
		return findings.AlgSourceConfig
	case "ct-lookup":
		return findings.AlgSourceUnknown
	}
	class := agilityEngineClass[f.SourceEngine]
	if class == "network" {
		return findings.AlgSourceNegotiated
	}
	if f.Dependency != nil {
		return findings.AlgSourceLibraryDefault
	}
	if f.Location.ArtifactType != "" || f.Location.InnerPath != "" {
		return findings.AlgSourceUnknown
	}
	if class == "code" && f.Algorithm != nil && f.Algorithm.Name != "" {
		if agilityConfigExt[strings.ToLower(filepath.Ext(f.Location.File))] {
			return findings.AlgSourceConfig
		}
		return findings.AlgSourceHardcoded
	}
	return findings.AlgSourceUnknown
}
