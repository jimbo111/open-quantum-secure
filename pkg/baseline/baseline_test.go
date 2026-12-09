package baseline

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse_JSONReport(t *testing.T) {
	set, err := Parse([]byte(`{"schemaVersion":"2","fingerprintVersion":"2","findings":[{"fingerprint":"aa"},{"fingerprint":"bb"},{"fingerprint":"aa"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if set.Format != "json" || len(set.Fingerprints) != 2 || !set.Fingerprints["aa"] || !set.Fingerprints["bb"] {
		t.Errorf("set = %+v", set)
	}
}

func TestParse_SARIF(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"results":[
		{"ruleId":"OQS-ALG-RSA","partialFingerprints":{"` + FingerprintKey + `":"f1"}},
		{"ruleId":"OQS-ALG-MD5","partialFingerprints":{"` + FingerprintKey + `":"f2","other/v1":"zz"}}]},
		{"results":[{"partialFingerprints":{"` + FingerprintKey + `":"f3"}}],
		 "properties":{"` + OmittedFingerprintsProperty + `":["f4","f5"],"oqs:maxResults":5000}}]}`
	set, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	// f4/f5: findings left out of the SARIF results (quantum-safe, info)
	// still belong to the baseline.
	if set.Format != "sarif" || len(set.Fingerprints) != 5 || set.Fingerprints["zz"] || !set.Fingerprints["f5"] {
		t.Errorf("set = %+v", set)
	}
}

func TestParse_EmptyReportsAreValidBaselines(t *testing.T) {
	for _, doc := range []string{`{"findings":[]}`, `{"runs":[{"results":[]}]}`, `{"runs":[]}`} {
		set, err := Parse([]byte(doc))
		if err != nil || len(set.Fingerprints) != 0 {
			t.Errorf("%s: set=%v err=%v", doc, set, err)
		}
	}
}

func TestParse_Rejects(t *testing.T) {
	// A report from a release without fingerprints must not silently make
	// every finding "new" (or, worse, be read as an empty baseline).
	for _, doc := range []string{
		`{"findings":[{"location":{"file":"/abs/a.go"}}]}`,
		`{"runs":[{"results":[{"partialFingerprints":{"oqsDedupeKey/v2":"old"}}]}]}`,
		`{"runs":[{"results":[{"ruleId":"x"}]}]}`,
	} {
		if _, err := Parse([]byte(doc)); !errors.Is(err, ErrNoFingerprints) {
			t.Errorf("%s: err = %v, want ErrNoFingerprints", doc, err)
		}
	}
	for _, doc := range []string{`not json`, `[]`, `{"bomFormat":"CycloneDX"}`, `{}`, `{"findings":null}`} {
		if _, err := Parse([]byte(doc)); err == nil || errors.Is(err, ErrNoFingerprints) {
			t.Errorf("%s: err = %v, want a not-a-report error", doc, err)
		}
	}
}

// Fingerprints of an earlier format never match a current scan; the report
// is refused rather than turning every existing finding into a new one.
func TestParse_RejectsOlderFingerprintFormat(t *testing.T) {
	for _, doc := range []string{
		`{"schemaVersion":"2","findings":[{"fingerprint":"aa"}]}`,
		`{"schemaVersion":"2","fingerprintVersion":"1","findings":[{"fingerprint":"aa"}]}`,
		`{"runs":[{"results":[{"partialFingerprints":{"oqsFingerprint/v1":"aa"}}]}]}`,
		`{"runs":[{"results":[{"partialFingerprints":{"oqsFingerprint/v1":"aa"}},{"partialFingerprints":{"` + FingerprintKey + `":"bb"}}]}]}`,
	} {
		_, err := Parse([]byte(doc))
		if !errors.Is(err, ErrOldFingerprints) {
			t.Errorf("%s: err = %v, want ErrOldFingerprints", doc, err)
		}
	}
	if FingerprintKey != "oqsFingerprint/v2" {
		t.Errorf("FingerprintKey = %q", FingerprintKey)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "base.json")
	if err := os.WriteFile(p, []byte(`{"fingerprintVersion":"2","findings":[{"fingerprint":"aa"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := Load(p)
	if err != nil || !set.Fingerprints["aa"] {
		t.Fatalf("Load: %v %v", set, err)
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file must be an error")
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory: err = %v", err)
	}
}

func TestParse_JSONEntries(t *testing.T) {
	// "policy" and "compliance" are the verdict sections newer reports
	// carry; a baseline reader must ignore them.
	doc := `{"schemaVersion":"2","fingerprintVersion":"2",
	"policy":{"pass":false,"violations":[{"rule":"rule:rsa","fingerprint":"aa"}]},
	"compliance":[{"framework":"cnsa-2.0","pass":true}],
	"findings":[
	 {"ruleId":"OQS-ALG-RSA","fingerprint":"aa","location":{"file":"svc/keys.go","line":13,"column":2},
	  "algorithm":{"name":"RSA-2048","primitive":"pke","keySize":2048},"sourceEngine":"astgrep",
	  "quantumRisk":"quantum-vulnerable","severity":"critical"},
	 {"ruleId":"OQS-ALG-ECDSA","fingerprint":"bb","location":{"file":"svc/keys.go","line":11},
	  "algorithm":{"name":"ECDSA","curve":"P-256"},"severity":"high"},
	 {"ruleId":"OQS-DEP-OPENSSL","fingerprint":"cc","location":{"file":"go.mod","line":0},
	  "dependency":{"library":"openssl"}},
	 {"ruleId":"OQS-ALG-RSA","fingerprint":"aa","location":{"file":"dup.go","line":1}}]}`
	set, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Fingerprints) != 3 || len(set.Entries) != 3 {
		t.Fatalf("set = %+v", set)
	}
	want := Entry{
		Fingerprint: "aa", RuleID: "OQS-ALG-RSA", Severity: "critical", QuantumRisk: "quantum-vulnerable",
		Algorithm: "RSA-2048", KeySize: 2048, File: "svc/keys.go", Line: 13, SourceEngine: "astgrep",
	}
	if set.Entries[0] != want {
		t.Errorf("entry 0 = %+v, want %+v", set.Entries[0], want)
	}
	if e := set.Entries[1]; e.Curve != "P-256" || e.Name() != "ECDSA" || e.Location() != "svc/keys.go:11" {
		t.Errorf("entry 1 = %+v", e)
	}
	if e := set.Entries[2]; e.Name() != "openssl" || e.Location() != "go.mod" {
		t.Errorf("entry 2 = %+v (name %q, location %q)", e, e.Name(), e.Location())
	}
}

func TestParse_SARIFEntries(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"results":[
		{"ruleId":"OQS-ALG-RSA","level":"error","partialFingerprints":{"` + FingerprintKey + `":"f1"},
		 "locations":[{"physicalLocation":{"artifactLocation":{"uri":"svc/keys.go"},"region":{"startLine":13}}}]}],
		"properties":{"` + OmittedFingerprintsProperty + `":["f2"]}}]}`
	set, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Entries) != 2 {
		t.Fatalf("entries = %+v", set.Entries)
	}
	if e := set.Entries[0]; e.RuleID != "OQS-ALG-RSA" || e.Severity != "error" || e.Location() != "svc/keys.go:13" || e.Name() != "OQS-ALG-RSA" {
		t.Errorf("entry 0 = %+v", e)
	}
	if e := set.Entries[1]; e != (Entry{Fingerprint: "f2"}) {
		t.Errorf("omitted finding entry = %+v", e)
	}
}

func TestCompare(t *testing.T) {
	parse := func(fps ...string) *Set {
		t.Helper()
		var items []string
		for _, fp := range fps {
			items = append(items, `{"fingerprint":"`+fp+`","algorithm":{"name":"alg-`+fp+`"}}`)
		}
		set, err := Parse([]byte(`{"fingerprintVersion":"2","findings":[` + strings.Join(items, ",") + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	names := func(ee []Entry) string {
		var out []string
		for _, e := range ee {
			out = append(out, e.Algorithm)
		}
		return strings.Join(out, ",")
	}

	d := Compare(parse("a", "b", "c"), parse("b", "d", "c", "e"))
	if names(d.Added) != "alg-d,alg-e" || names(d.Resolved) != "alg-a" || d.Unchanged != 2 {
		t.Errorf("diff = %+v", d)
	}

	same := Compare(parse("a", "b"), parse("b", "a"))
	if len(same.Added) != 0 || len(same.Resolved) != 0 || same.Unchanged != 2 {
		t.Errorf("identical inventories: %+v", same)
	}

	fromEmpty := Compare(parse(), parse("a"))
	if names(fromEmpty.Added) != "alg-a" || len(fromEmpty.Resolved) != 0 || fromEmpty.Unchanged != 0 {
		t.Errorf("from empty: %+v", fromEmpty)
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", `{"fingerprintVersion":"2","findings":[{"fingerprint":"aa"}]}`)
	set, err := Read(good)
	if err != nil || len(set.Entries) != 1 {
		t.Fatalf("Read = %+v, %v", set, err)
	}

	for name, tc := range map[string]struct{ content, want string }{
		"old.json":  {`{"fingerprintVersion":"1","findings":[{"fingerprint":"aa"}]}`, "older format"},
		"nofp.json": {`{"findings":[{"ruleId":"x"}]}`, "no fingerprints"},
		"cbom.json": {`{"bomFormat":"CycloneDX"}`, "not an oqs-scanner report"},
	} {
		p := write(name, tc.content)
		_, err := Read(p)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: error = %v, want it to name the file and contain %q", name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "baseline") {
			t.Errorf("%s: Read error must not talk about a baseline: %v", name, err)
		}
	}
	if _, err := Read(filepath.Join(dir, "absent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("directory: %v", err)
	}
}
