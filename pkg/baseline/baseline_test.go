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
