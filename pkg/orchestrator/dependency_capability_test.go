package orchestrator

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// capability builds the finding cryptodeps emits for one entry of a
// library's capability list at its manifest line.
func capability(manifest string, line int, lib, name, primitive string, reach findings.Reachability) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:      loc(manifest, line),
		Confidence:    findings.ConfidenceMedium,
		SourceEngine:  "cryptodeps",
		Reachable:     reach,
		RawIdentifier: name,
		Algorithm:     alg(name, primitive, 0),
		Dependency:    &findings.Dependency{Library: lib, Version: "44.0.0"},
	}
}

func severityRank(s findings.Severity) int {
	switch s {
	case findings.SevCritical:
		return 4
	case findings.SevHigh:
		return 3
	case findings.SevMedium:
		return 2
	case findings.SevLow:
		return 1
	}
	return 0
}

// A tree whose only crypto is a requirements.txt entry: every capability of
// the library is reported, none above info, none scored, none with a
// migration snippet; the library finding keeps its PQC-readiness data.
func TestScan_DependencyCapabilitiesOnly_NothingAboveInfo(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "requirements.txt")
	deps := &mockEngine{name: "cryptodeps", tier: engines.Tier3Formal, available: true, results: []findings.UnifiedFinding{
		{
			Location: loc(manifest, 1), Confidence: findings.ConfidenceMedium, SourceEngine: "cryptodeps",
			Reachable: findings.ReachableUnknown, RawIdentifier: "pkg:pypi/cryptography@44.0.0",
			Dependency: &findings.Dependency{Library: "cryptography", Version: "44.0.0"},
		},
		capability(manifest, 1, "cryptography", "RSA", "asymmetric", findings.ReachableUnknown),
		capability(manifest, 1, "cryptography", "ECDSA", "signature", findings.ReachableUnknown),
		capability(manifest, 1, "cryptography", "X25519", "key-exchange", findings.ReachableUnknown),
		capability(manifest, 1, "cryptography", "MD5", "hash", findings.ReachableUnknown),
		capability(manifest, 1, "cryptography", "3DES", "symmetric", findings.ReachableNo),
	}}
	ff, err := New(deps).Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 6 {
		t.Fatalf("got %d findings, want 6 (1 library + 5 capabilities)", len(ff))
	}
	var library *findings.UnifiedFinding
	for i := range ff {
		f := &ff[i]
		if severityRank(f.Severity) > severityRank(findings.SevInfo) {
			t.Errorf("%v: severity %q, want nothing above info", describe(f), f.Severity)
		}
		if f.Priority != "P4" {
			t.Errorf("%v: priority %s, want P4", describe(f), f.Priority)
		}
		if f.MigrationSnippet != nil {
			t.Errorf("%v: migration snippet attached to a dependency finding", describe(f))
		}
		if f.Algorithm == nil {
			library = f
			continue
		}
		if !f.CapabilityOnly {
			t.Errorf("%v: CapabilityOnly not set", describe(f))
		}
		if f.HNDLRisk != "" {
			t.Errorf("%v: HNDL %q on an unproven capability", describe(f), f.HNDLRisk)
		}
		if !strings.Contains(f.Recommendation, "dependency capability only") {
			t.Errorf("%v: recommendation %q", describe(f), f.Recommendation)
		}
		if f.Dependency == nil || f.Dependency.Library != "cryptography" {
			t.Errorf("%v: dependency data lost", describe(f))
		}
	}
	if library == nil {
		t.Fatal("library finding missing")
	}
	// The algorithm's own risk stays visible.
	for i := range ff {
		if ff[i].Algorithm != nil && ff[i].Algorithm.Name == "RSA" && ff[i].QuantumRisk != findings.QRVulnerable {
			t.Errorf("RSA capability: quantum risk %q, want quantum-vulnerable", ff[i].QuantumRisk)
		}
	}
	if qrs := quantum.CalculateQRS(ff); qrs.Score != 100 {
		t.Errorf("QRS = %d, want 100: unproven capabilities must not be scored", qrs.Score)
	}
}

// An algorithm another engine found in the tree, or one the dependency
// scanner's call graph reached, keeps the classifier's severity.
func TestScan_DependencyCapability_CorroboratedOrReachableKeepsSeverity(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "go.mod")
	src := filepath.Join(dir, "main.go")
	deps := &mockEngine{name: "cryptodeps", tier: engines.Tier3Formal, available: true, results: []findings.UnifiedFinding{
		capability(manifest, 5, "golang.org/x/crypto", "RSA", "asymmetric", findings.ReachableUnknown),    // corroborated by source
		capability(manifest, 5, "golang.org/x/crypto", "X25519", "key-exchange", findings.ReachableYes),   // reachable
		capability(manifest, 5, "golang.org/x/crypto", "Ed25519", "signature", findings.ReachableUnknown), // neither
	}}
	source := &mockEngine{name: "astgrep", tier: engines.Tier1Pattern, available: true, results: []findings.UnifiedFinding{
		{Location: loc(src, 10), Algorithm: alg("RSA-2048", "asymmetric", 2048), Confidence: findings.ConfidenceHigh, SourceEngine: "astgrep"},
	}}
	ff, err := New(deps, source).Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]findings.UnifiedFinding{}
	for _, f := range ff {
		if f.SourceEngine == "cryptodeps" {
			got[f.Algorithm.Name] = f
		}
	}
	if f := got["RSA"]; f.Severity != findings.SevCritical || f.CapabilityOnly {
		t.Errorf("corroborated RSA: severity %q capabilityOnly %v, want critical/false", f.Severity, f.CapabilityOnly)
	}
	if f := got["X25519"]; f.Severity != findings.SevCritical || f.CapabilityOnly || f.HNDLRisk != quantum.HNDLImmediate {
		t.Errorf("reachable X25519: severity %q capabilityOnly %v hndl %q", f.Severity, f.CapabilityOnly, f.HNDLRisk)
	}
	if f := got["Ed25519"]; f.Severity != findings.SevInfo || !f.CapabilityOnly {
		t.Errorf("uncorroborated Ed25519: severity %q capabilityOnly %v, want info/true", f.Severity, f.CapabilityOnly)
	}
	for name, f := range got {
		if f.MigrationSnippet != nil {
			t.Errorf("%s: migration snippet attached to a manifest-line finding", name)
		}
	}
}

// The actionable part of a dependency finding — whether the library version
// has standardized PQC — survives on the library finding and on its capped
// capability findings.
func TestScan_DependencyCapabilities_KeepLibraryPQCReadiness(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "pom.xml")
	const lib = "org.bouncycastle:bcprov-jdk18on"
	c := capability(manifest, 3, lib, "RSA", "asymmetric", findings.ReachableUnknown)
	c.Dependency.Version = "1.78"
	deps := &mockEngine{name: "cryptodeps", tier: engines.Tier3Formal, available: true, results: []findings.UnifiedFinding{
		{
			Location: loc(manifest, 3), Confidence: findings.ConfidenceMedium, SourceEngine: "cryptodeps",
			RawIdentifier: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78",
			Dependency:    &findings.Dependency{Library: lib, Version: "1.78"},
		},
		c,
	}}
	ff, err := New(deps).Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2", len(ff))
	}
	for i := range ff {
		f := &ff[i]
		if f.Dependency == nil || f.Dependency.PQCReady == "" {
			t.Errorf("%v: PQC-readiness annotation missing", describe(f))
		}
		if f.MigrationSnippet != nil {
			t.Errorf("%v: config migration snippet on a pom.xml dependency finding", describe(f))
		}
		if f.Severity != findings.SevInfo {
			t.Errorf("%v: severity %q, want info", describe(f), f.Severity)
		}
	}
}

// Another dependency engine listing the same algorithm for a package is not
// evidence of use.
func TestCapDependencyCapabilities_SBOMFindingDoesNotCorroborate(t *testing.T) {
	ff := []findings.UnifiedFinding{
		capability("/r/pom.xml", 3, "bcprov", "RSA", "asymmetric", findings.ReachableUnknown),
		{Location: loc("/r/pom.xml", 3), Algorithm: alg("RSA", "asymmetric", 0), SourceEngine: "cdxgen", Dependency: &findings.Dependency{Library: "bcprov"}},
	}
	classifyFindings(ff)
	capDependencyCapabilities(ff)
	if !ff[0].CapabilityOnly || ff[0].Severity != findings.SevInfo {
		t.Errorf("capability: severity %q capabilityOnly %v, want info/true", ff[0].Severity, ff[0].CapabilityOnly)
	}
	if ff[1].CapabilityOnly {
		t.Error("only cryptodeps capability findings are capped")
	}
}

func describe(f *findings.UnifiedFinding) string {
	if f.Algorithm != nil {
		return f.Algorithm.Name
	}
	return f.RawIdentifier
}
