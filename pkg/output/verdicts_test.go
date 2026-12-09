package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/baseline"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func verdictResult() ScanResult {
	return BuildResult("1.0.0", "/repo", []string{"astgrep"}, []findings.UnifiedFinding{{
		Location:     findings.Location{File: "/repo/svc/keys.go", Line: 13},
		Algorithm:    &findings.Algorithm{Name: "RSA-2048", Primitive: "pke", KeySize: 2048},
		SourceEngine: "astgrep",
		QuantumRisk:  findings.QRVulnerable,
		Severity:     findings.SevCritical,
	}})
}

func writeJSONDoc(t *testing.T, r ScanResult) (map[string]json.RawMessage, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return doc, buf.Bytes()
}

func TestWriteJSON_VerdictsOmittedWhenNotEvaluated(t *testing.T) {
	doc, _ := writeJSONDoc(t, verdictResult())
	for _, key := range []string{"policy", "compliance"} {
		if _, ok := doc[key]; ok {
			t.Errorf("%q must be omitted when it was not evaluated", key)
		}
	}
}

func TestWriteJSON_Verdicts(t *testing.T) {
	r := verdictResult()
	fp := r.Fingerprints()[0]
	r.Policy = &PolicyVerdict{Pass: false, Violations: []PolicyViolation{{
		Rule: "rule:rsa-under-3072", Severity: "high", Message: "RSA-2048 (2048-bit) is not allowed",
		Advisory: "NSA PP-26-4956", File: "svc/keys.go", Line: 13, Algorithm: "RSA-2048", Fingerprint: fp,
	}}}
	r.Compliance = []ComplianceVerdict{
		{Framework: "us-eo-14412", Name: "US EO 14412", Pass: true,
			Warnings: []ComplianceItem{{Rule: "us-eo14412-key-establishment", Message: "m", File: "svc/keys.go", Line: 13, Algorithm: "RSA-2048"}}},
		{Framework: "nsa-pqc-immediate-actions", Name: "NSA PQC Immediate Actions", Pass: false, Strict: true,
			Violations: []ComplianceItem{{Rule: "nsa-action1-inventory", Message: "no inventory"}}},
	}
	doc, raw := writeJSONDoc(t, r)

	var pol struct {
		Pass       *bool `json:"pass"`
		Violations []map[string]any
	}
	if err := json.Unmarshal(doc["policy"], &pol); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if pol.Pass == nil || *pol.Pass || len(pol.Violations) != 1 {
		t.Fatalf("policy = %s", doc["policy"])
	}
	want := map[string]any{
		"rule": "rule:rsa-under-3072", "severity": "high", "message": "RSA-2048 (2048-bit) is not allowed",
		"advisory": "NSA PP-26-4956", "file": "svc/keys.go", "line": float64(13), "algorithm": "RSA-2048", "fingerprint": fp,
	}
	for k, v := range want {
		if pol.Violations[0][k] != v {
			t.Errorf("policy violation %s = %v, want %v", k, pol.Violations[0][k], v)
		}
	}
	if len(pol.Violations[0]) != len(want) {
		t.Errorf("policy violation keys = %v", pol.Violations[0])
	}

	var comp []map[string]json.RawMessage
	if err := json.Unmarshal(doc["compliance"], &comp); err != nil || len(comp) != 2 {
		t.Fatalf("compliance = %s (%v)", doc["compliance"], err)
	}
	if string(comp[0]["framework"]) != `"us-eo-14412"` || string(comp[0]["pass"]) != "true" {
		t.Errorf("compliance[0] = %v", comp[0])
	}
	// A list with nothing in it is [], never null, and strict is only
	// present when set.
	if strings.TrimSpace(string(comp[0]["violations"])) != "[]" || strings.TrimSpace(string(comp[1]["warnings"])) != "[]" {
		t.Errorf("empty item lists must be []: %s / %s", comp[0]["violations"], comp[1]["warnings"])
	}
	if _, ok := comp[0]["strict"]; ok {
		t.Error("strict must be omitted when false")
	}
	if string(comp[1]["strict"]) != "true" || string(comp[1]["pass"]) != "false" {
		t.Errorf("compliance[1] = %v", comp[1])
	}
	// An aggregate item has no location keys.
	if s := string(comp[1]["violations"]); strings.Contains(s, `"file"`) || strings.Contains(s, `"line"`) || strings.Contains(s, `"algorithm"`) {
		t.Errorf("aggregate item must omit file/line/algorithm: %s", s)
	}

	// The verdicts come before the findings, so a reader of the head of a
	// large report sees them.
	if p, f := bytes.Index(raw, []byte(`"policy"`)), bytes.Index(raw, []byte(`"findings"`)); p < 0 || p > f {
		t.Errorf("policy (offset %d) must precede findings (offset %d)", p, f)
	}

	// The report still works as a --baseline.
	set, err := baseline.Parse(raw)
	if err != nil {
		t.Fatalf("baseline.Parse of a report with verdicts: %v", err)
	}
	if !set.Fingerprints[fp] || len(set.Entries) != 1 || set.Entries[0].Algorithm != "RSA-2048" || set.Entries[0].File != "svc/keys.go" {
		t.Errorf("baseline set = %+v", set)
	}
}

func TestWriteJSON_PassingPolicyHasEmptyViolations(t *testing.T) {
	r := verdictResult()
	r.Policy = &PolicyVerdict{Pass: true}
	doc, _ := writeJSONDoc(t, r)
	var compact bytes.Buffer
	if err := json.Compact(&compact, doc["policy"]); err != nil {
		t.Fatal(err)
	}
	if compact.String() != `{"pass":true,"violations":[]}` {
		t.Errorf("policy = %s", compact.String())
	}
	if r.Policy.Violations != nil {
		t.Error("WriteJSON must not modify the result's verdict")
	}
}
