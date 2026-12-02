package output

import (
	"bytes"
	"fmt"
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

func defaultSARIF(t *testing.T, target string, ff []findings.UnifiedFinding) sarifLog {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, BuildResult("1.0.0", target, nil, ff)); err != nil {
		t.Fatal(err)
	}
	return sarifLogFrom(t, &buf)
}

func TestWriteSARIF_FingerprintStableAcrossRootsAndLineShift(t *testing.T) {
	mk := func(root string, line int) []findings.UnifiedFinding {
		return []findings.UnifiedFinding{
			{
				Location:     findings.Location{File: root + "/pkg/a.go", Line: line},
				Algorithm:    &findings.Algorithm{Name: "SHA-1", Primitive: "hash"},
				SourceEngine: "astgrep",
				Severity:     findings.SevHigh,
			},
			{
				Location:     findings.Location{File: root + "/pkg/a.go", Line: line + 40},
				Algorithm:    &findings.Algorithm{Name: "SHA-1", Primitive: "hash"},
				SourceEngine: "astgrep",
				Severity:     findings.SevHigh,
			},
		}
	}
	a := defaultSARIF(t, "/home/runner/work/r", mk("/home/runner/work/r", 10)).Runs[0].Results
	b := defaultSARIF(t, "/srv/ci/checkout", mk("/srv/ci/checkout", 17)).Runs[0].Results
	for i := range a {
		fa := a[i].PartialFingerprints["oqsDedupeKey/v2"]
		fb := b[i].PartialFingerprints["oqsDedupeKey/v2"]
		if fa == "" || fa != fb {
			t.Errorf("result %d fingerprint differs across roots/line shift: %q vs %q", i, fa, fb)
		}
	}
	if a[0].PartialFingerprints["oqsDedupeKey/v2"] == a[1].PartialFingerprints["oqsDedupeKey/v2"] {
		t.Error("two occurrences in one file must have distinct fingerprints")
	}
}

func TestWriteSARIF_NoDuplicateRuleIDs(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "/r/a.go", Line: 1}, Algorithm: &findings.Algorithm{Name: "SHA-1"}, Severity: findings.SevMedium},
		{Location: findings.Location{File: "/r/b.go", Line: 1}, Algorithm: &findings.Algorithm{Name: "sha.1"}, Severity: findings.SevHigh},
	}
	log := defaultSARIF(t, "/r", ff)
	ids := map[string]int{}
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		ids[r.ID]++
	}
	for id, n := range ids {
		if n > 1 {
			t.Errorf("rule %s emitted %d times", id, n)
		}
	}
	for _, res := range log.Runs[0].Results {
		if res.RuleID != "OQS-ALG-SHA-1" {
			t.Errorf("result ruleId = %q, want OQS-ALG-SHA-1", res.RuleID)
		}
	}
	rule := log.Runs[0].Tool.Driver.Rules[0]
	if rule.Properties["security-severity"] != "7.5" {
		t.Errorf("security-severity = %v, want 7.5 (worst finding is high)", rule.Properties["security-severity"])
	}
}

func TestWriteSARIF_RulesCarrySecuritySeverityAndTags(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "/r/a.go", Line: 1}, Algorithm: &findings.Algorithm{Name: "RSA", KeySize: 2048},
			Severity: findings.SevCritical, QuantumRisk: findings.QRVulnerable},
	}
	rule := defaultSARIF(t, "/r", ff).Runs[0].Tool.Driver.Rules[0]
	if rule.Properties["security-severity"] != "9.5" {
		t.Errorf("security-severity = %v, want 9.5", rule.Properties["security-severity"])
	}
	tags, _ := rule.Properties["tags"].([]any)
	want := map[string]bool{"security": false, "cryptography": false, "post-quantum": false, "quantum-vulnerable": false}
	for _, tg := range tags {
		if _, ok := want[tg.(string)]; ok {
			want[tg.(string)] = true
		}
	}
	for tg, seen := range want {
		if !seen {
			t.Errorf("rule tags %v missing %q", tags, tg)
		}
	}
}

func TestWriteSARIF_CapsResults(t *testing.T) {
	ff := make([]findings.UnifiedFinding, 0, 10000)
	for i := 0; i < 10000; i++ {
		sev := findings.SevMedium
		if i%10 == 0 {
			sev = findings.SevCritical
		}
		ff = append(ff, findings.UnifiedFinding{
			Location:  findings.Location{File: fmt.Sprintf("/r/f%d.go", i%300), Line: i + 1},
			Algorithm: &findings.Algorithm{Name: "RSA", KeySize: 2048},
			Severity:  sev,
		})
	}
	log := defaultSARIF(t, "/r", ff)
	run := log.Runs[0]
	if len(run.Results) > DefaultSARIFMaxResults {
		t.Fatalf("results = %d, want <= %d", len(run.Results), DefaultSARIFMaxResults)
	}
	if got := run.Properties["oqs:droppedOverCap"]; got != float64(10000-DefaultSARIFMaxResults) {
		t.Errorf("oqs:droppedOverCap = %v, want %d", got, 10000-DefaultSARIFMaxResults)
	}
	if len(run.Invocations) == 0 || len(run.Invocations[0].ToolExecutionNotifications) == 0 {
		t.Error("truncation must be reported in a toolExecutionNotification")
	}
	crit := 0
	for _, r := range run.Results {
		if r.Level == "error" {
			crit++
		}
	}
	if crit != 1000 {
		t.Errorf("all 1000 critical findings must survive the cap, got %d", crit)
	}
}

func TestWriteSARIF_MaxResultsEnvOverride(t *testing.T) {
	t.Setenv("OQS_SARIF_MAX_RESULTS", "3")
	var ff []findings.UnifiedFinding
	for i := 0; i < 10; i++ {
		ff = append(ff, findings.UnifiedFinding{
			Location:  findings.Location{File: "/r/a.go", Line: i + 1},
			Algorithm: &findings.Algorithm{Name: "MD5"},
			Severity:  findings.SevHigh,
		})
	}
	if n := len(defaultSARIF(t, "/r", ff).Runs[0].Results); n != 3 {
		t.Errorf("results = %d, want 3", n)
	}
}

func TestWriteSARIF_DropsSafeAndInfoByDefault(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "/r/a.go", Line: 1}, Algorithm: &findings.Algorithm{Name: "ML-KEM-768"}, QuantumRisk: findings.QRSafe, Severity: findings.SevInfo},
		{Location: findings.Location{File: "/r/a.go", Line: 2}, Algorithm: &findings.Algorithm{Name: "AES-256"}, QuantumRisk: findings.QRResistant},
		{Location: findings.Location{File: "/r/a.go", Line: 3}, Algorithm: &findings.Algorithm{Name: "RSA"}, QuantumRisk: findings.QRVulnerable, Severity: findings.SevHigh},
	}
	run := defaultSARIF(t, "/r", ff).Runs[0]
	if len(run.Results) != 1 {
		t.Fatalf("results = %d, want 1 (only the vulnerable finding)", len(run.Results))
	}
	if run.Properties["oqs:droppedSafeOrInfo"] != float64(2) {
		t.Errorf("oqs:droppedSafeOrInfo = %v, want 2", run.Properties["oqs:droppedSafeOrInfo"])
	}
	if len(run.Tool.Driver.Rules) != 1 {
		t.Errorf("rules = %d, want 1 (rules only for emitted results)", len(run.Tool.Driver.Rules))
	}
}

func TestWriteSARIF_NetworkFindingsUseLogicalLocations(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Location:     findings.Location{File: "(tls-probe)/example.com:443#kex", ArtifactType: "tls-endpoint"},
		Algorithm:    &findings.Algorithm{Name: "ECDHE", Primitive: "key-exchange"},
		SourceEngine: "tls-probe",
		Severity:     findings.SevHigh,
	}}
	loc := defaultSARIF(t, "/r", ff).Runs[0].Results[0].Locations[0]
	if loc.PhysicalLocation != nil {
		t.Errorf("network finding must not have a physicalLocation, got %+v", *loc.PhysicalLocation)
	}
	if len(loc.LogicalLocations) != 1 || loc.LogicalLocations[0].FullyQualifiedName != "example.com:443" ||
		loc.LogicalLocations[0].Kind != "resource" {
		t.Errorf("logicalLocations = %+v, want resource example.com:443", loc.LogicalLocations)
	}
}
