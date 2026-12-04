package engines

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestIsOwnReportHead(t *testing.T) {
	own := map[string]string{
		"json v2":      `{"schemaVersion": "2", "tool": "oqs-scanner", "version": "1"}`,
		"json legacy":  "{\n  \"version\": \"0.1.0\",\n  \"target\": \"/r\",\n  \"engines\": [\"a\"],\n  \"scanDuration\": \"1s\",\n  \"summary\": {\n    \"totalFindings\": 3",
		"sarif":        `{"$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "oqs-scanner"`,
		"cbom":         `{"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {"tools": {"components": [{"type": "application", "name": "oqs-scanner"`,
		"signed cbom":  `{"cbom": {"bomFormat": "CycloneDX", "metadata": {"tools": {"components": [{"name": "oqs-scanner"`,
		"gitlab sast":  `{"version": "15.1.0", "scan": {"analyzer": {"id": "oqs-scanner", "name": "OQS Scanner"`,
		"code quality": `[{"description": "x", "check_name": "OQS-ALG-RSA", "fingerprint": "ab", "severity": "major", "engine_name": "oqs-scanner"`,
		"junit":        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"oqs-scanner\" tests=\"1\">",
		"html":         "<!DOCTYPE html>\n<html><head>\n<title>OQS Scanner Report — /repo</title>",
		"csv":          "severity,confidence,algorithm,primitive,keySize,risk,pqcPresent\r\ncritical,high,RSA",
	}
	for name, head := range own {
		if !IsOwnReportHead([]byte(head)) {
			t.Errorf("%s: not recognised as an oqs-scanner report", name)
		}
	}
	notOwn := map[string]string{
		"empty":             "",
		"app config":        `{"crypto": {"algorithm": "RSA", "keySize": 2048}, "tool": "other"}`,
		"other sarif":       `{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep"`,
		"other cbom":        `{"bomFormat": "CycloneDX", "metadata": {"tools": {"components": [{"name": "syft"`,
		"package.json":      `{"name": "oqs-scanner", "version": "1.0.0", "dependencies": {}}`,
		"other junit":       `<testsuites name="pytest">`,
		"nginx":             "server {\n  ssl_ciphers RSA;\n}",
		"other csv":         "name,algorithm\nfoo,RSA",
		"mentions the tool": `{"note": "scanned with oqs-scanner", "target": "x"}`,
	}
	for name, head := range notOwn {
		if IsOwnReportHead([]byte(head)) {
			t.Errorf("%s: wrongly recognised as an oqs-scanner report", name)
		}
	}
}

func TestIsOwnReport_ExtensionGateAndMissingFile(t *testing.T) {
	dir := t.TempDir()
	body := []byte(`{"schemaVersion": "2", "tool": "oqs-scanner"}`)
	jsonPath := filepath.Join(dir, "r.json")
	yamlPath := filepath.Join(dir, "r.yaml")
	for _, p := range []string{jsonPath, yamlPath} {
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !IsOwnReport(jsonPath) {
		t.Error("report with a .json extension must be recognised")
	}
	if IsOwnReport(yamlPath) {
		t.Error("only report extensions are inspected")
	}
	if IsOwnReport(filepath.Join(dir, "missing.json")) {
		t.Error("a missing file is not a report")
	}
}

func TestFilterOwnReports(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	report := write("oqs-results.json", `{"schemaVersion": "2", "tool": "oqs-scanner", "findings": [{"algorithm": {"name": "RSA-2048"}}]}`)
	config := write("app.json", `{"crypto": {"algorithm": "RSA"}}`)
	// The file --output is about to overwrite: not a report yet, but named.
	pending := write("out.txt", "ssl_ciphers RSA;")
	link := filepath.Join(dir, "link.txt")
	linked := os.Symlink(pending, link) == nil

	mk := func(file string) findings.UnifiedFinding {
		return findings.UnifiedFinding{Location: findings.Location{File: file, Line: 1}, Algorithm: &findings.Algorithm{Name: "RSA"}}
	}
	in := []findings.UnifiedFinding{mk(report), mk(config), mk(pending), mk("(tls-probe)/h:443#kex"), mk(report)}
	skip := []string{pending}
	if linked {
		in = append(in, mk(link))
	}
	got := FilterOwnReports(in, skip)
	var files []string
	for _, f := range got {
		files = append(files, f.Location.File)
	}
	if len(got) != 2 || got[0].Location.File != config || got[1].Location.File != "(tls-probe)/h:443#kex" {
		t.Errorf("kept %v; want only the application config and the network finding", files)
	}
	if len(in) < 5 || in[0].Location.File != report {
		t.Error("the input slice must not be modified")
	}
	if out := FilterOwnReports(nil, skip); out != nil {
		t.Errorf("nil in, got %v", out)
	}
}
