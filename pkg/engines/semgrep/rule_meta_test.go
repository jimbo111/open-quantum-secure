package semgrep

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// realSARIF mirrors what semgrep 1.113.0 actually emits: path-prefixed rule
// ids and rule properties holding only precision/tags (custom rule metadata
// is dropped).
func realSARIF(ruleID, message string) []byte {
	return []byte(`{"runs":[{"results":[{"ruleId":"` + ruleID + `","message":{"text":"` + message + `"},
	"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/a.js"},"region":{"startLine":2,"startColumn":10}}}],
	"properties":{}}],
	"tool":{"driver":{"rules":[{"id":"` + ruleID + `","properties":{"precision":"very-high","tags":["CWE-327","security"]}}]}}}]}`)
}

func TestEmbeddedRuleMeta_CoversEveryRule(t *testing.T) {
	want := map[string]ruleMetadata{
		"go-crypto-rsa-usage":      {Algorithm: "RSA", Primitive: "asymmetric"},
		"java-rsa-keysize":         {Algorithm: "RSA", Primitive: "asymmetric"},
		"js-node-ec-keygen":        {Algorithm: "ECDSA", Primitive: "asymmetric"},
		"js-node-ecdh":             {Algorithm: "ECDH", Primitive: "key-exchange"},
		"js-node-rsa-keygen":       {Algorithm: "RSA", Primitive: "asymmetric"},
		"js-webcrypto-generatekey": {Algorithm: "WebCrypto"},
		"python-aes-key":           {Algorithm: "AES", Primitive: "symmetric"},
		"python-ecdsa-sign":        {Algorithm: "ECDSA", Primitive: "asymmetric"},
	}
	got := embeddedRuleMeta()
	if len(got) != len(want) {
		t.Errorf("embeddedRuleMeta has %d rules, want %d: %v", len(got), len(want), got)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("embeddedRuleMeta[%s] = %+v, want %+v", id, got[id], w)
		}
	}
}

func TestResolveRuleMeta(t *testing.T) {
	yamlMeta := map[string]ruleMetadata{
		"js-node-ec-keygen": {Algorithm: "ECDSA", Primitive: "asymmetric"},
		"keygen":            {Algorithm: "WRONG"},
		"team.rsa-rule":     {Algorithm: "RSA", Primitive: "asymmetric"},
	}
	cases := []struct {
		ruleID string
		want   ruleMetadata
	}{
		{"js-node-ec-keygen", yamlMeta["js-node-ec-keygen"]},
		{"tmp.oqs-semgrep-rules-109720327.js-node-ec-keygen", yamlMeta["js-node-ec-keygen"]},
		{"rules.crypto-taint.js-node-ec-keygen", yamlMeta["js-node-ec-keygen"]},
		// A rule id that itself contains dots resolves by its full suffix.
		{"tmp.x.team.rsa-rule", yamlMeta["team.rsa-rule"]},
		// Suffix must start at a dot boundary: "xjs-node-ec-keygen" is a
		// different rule, and "-keygen" must not match "keygen".
		{"tmp.xjs-node-ec-keygen", ruleMetadata{}},
		{"tmp.unknown-rule", ruleMetadata{}},
		{"", ruleMetadata{}},
	}
	for _, c := range cases {
		if got := resolveRuleMeta(c.ruleID, nil, yamlMeta); got != c.want {
			t.Errorf("resolveRuleMeta(%q) = %+v, want %+v", c.ruleID, got, c.want)
		}
	}
}

func TestResolveRuleMeta_SARIFPropertiesWinAndMerge(t *testing.T) {
	yamlMeta := map[string]ruleMetadata{"r": {Algorithm: "ECDSA", Primitive: "asymmetric"}}
	sarifMeta := map[string]ruleMetadata{
		"tmp.r":  {Algorithm: "ECDH"},
		"tmp.r2": {Algorithm: "AES", Primitive: "symmetric"},
	}
	if got, want := resolveRuleMeta("tmp.r", sarifMeta, yamlMeta), (ruleMetadata{Algorithm: "ECDH", Primitive: "asymmetric"}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got, want := resolveRuleMeta("tmp.r2", sarifMeta, yamlMeta), sarifMeta["tmp.r2"]; got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseSARIF_RealShape_UsesEmbeddedMetadata(t *testing.T) {
	cases := []struct {
		ruleID, alg, prim string
	}{
		// Neither id contains an algorithm token, so before the embedded
		// lookup these findings had a nil Algorithm.
		{"tmp.oqs-semgrep-rules-109720327.js-node-ec-keygen", "ECDSA", "asymmetric"},
		{"tmp.oqs-semgrep-rules-109720327.js-node-ecdh", "ECDH", "key-exchange"},
		{"tmp.oqs-semgrep-rules-109720327.python-aes-key", "AES", "symmetric"},
	}
	for _, c := range cases {
		res, err := parseSARIF(realSARIF(c.ruleID, "msg"))
		if err != nil || len(res) != 1 {
			t.Fatalf("%s: res=%v err=%v", c.ruleID, res, err)
		}
		a := res[0].Algorithm
		if a == nil || a.Name != c.alg || a.Primitive != c.prim {
			t.Errorf("%s: Algorithm = %+v, want %s/%s", c.ruleID, a, c.alg, c.prim)
		}
	}
}

func TestParseSARIF_WebCryptoAlgorithmFromMessage(t *testing.T) {
	const id = "tmp.oqs-semgrep-rules-1.js-webcrypto-generatekey"
	const msg = "Web Crypto API generateKey detected [algorithm="
	cases := []struct {
		captured, alg, prim string
	}{
		{"ECDSA", "ECDSA", "signature"},
		{"ECDH", "ECDH", "key-exchange"},
		{"Ed25519", "Ed25519", "signature"},
		{"X25519", "X25519", "key-exchange"},
		{"RSA-OAEP", "RSA-OAEP", "pke"},
		{"RSA-PSS", "RSA-PSS", "signature"},
		{"RSASSA-PKCS1-v1_5", "RSASSA-PKCS1-v1_5", "signature"},
		{"AES-GCM", "AES-GCM", "symmetric"},
		{"HMAC", "HMAC", "mac"},
		{"ML-DSA-65", "ML-DSA-65", ""},
		// Unbound metavariable (algorithm was not a literal): rule metadata.
		{"$ALG", "WebCrypto", ""},
		// Captured text comes from scanned code; junk is not an algorithm.
		{"<script>", "WebCrypto", ""},
		{"", "WebCrypto", ""},
	}
	for _, c := range cases {
		res, err := parseSARIF(realSARIF(id, msg+c.captured+"]"))
		if err != nil || len(res) != 1 {
			t.Fatalf("%q: res=%v err=%v", c.captured, res, err)
		}
		a := res[0].Algorithm
		if a == nil || a.Name != c.alg || a.Primitive != c.prim {
			t.Errorf("captured %q: Algorithm = %+v, want %s/%s", c.captured, a, c.alg, c.prim)
		}
	}
}

func TestAlgorithmFromMessage(t *testing.T) {
	cases := map[string]string{
		"x [algorithm=ECDSA]":     "ECDSA",
		"x [algorithm= AES-GCM ]": "AES-GCM",
		"x [algorithm=$ALG]":      "",
		"x [algorithm=]":          "",
		"no marker":               "",
		"x [algorithm=a]b] more":  "a",
		"x [algorithm=" + string(make([]byte, 80)) + "]": "",
	}
	for msg, want := range cases {
		if got := algorithmFromMessage(msg); got != want {
			t.Errorf("algorithmFromMessage(%q) = %q, want %q", msg, got, want)
		}
	}
}

// An external semgrep-rules directory replaces the embedded rules; its YAML
// metadata must be honoured the same way.
func TestLoadRuleMetaFromDir_ExternalRules(t *testing.T) {
	dir := t.TempDir()
	rule := "rules:\n  - id: custom-kex\n    pattern: foo(...)\n    message: m\n    languages: [go]\n    severity: WARNING\n    metadata:\n      algorithm: ECDH\n      primitive: key-exchange\n"
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "r.yml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("rules: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	meta := loadRuleMetaFromFS(os.DirFS(dir), ".")
	if got, want := meta["custom-kex"], (ruleMetadata{Algorithm: "ECDH", Primitive: "key-exchange"}); got != want {
		t.Fatalf("meta = %+v, want %+v", meta, want)
	}
	res, err := parseSARIFWithMeta(realSARIF("ext.sub.custom-kex", "m"), meta)
	if err != nil || len(res) != 1 || res[0].Algorithm == nil || res[0].Algorithm.Name != "ECDH" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestParseSARIF_WarnsOnRuleParseErrors(t *testing.T) {
	var got []string
	orig := warnf
	warnf = func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }
	defer func() { warnf = orig }()

	data := []byte(`{"runs":[{"tool":{"driver":{"rules":[]}},"results":[],
	  "invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[
	    {"descriptor":{"id":"Rule parse error"},"level":"error","message":{"text":"Rule parse error in rule x.python-ecdsa-sign:\n Invalid pattern for Python"}},
	    {"level":"warning","message":{"text":"Syntax error at line 3 of foo.py"}}]}]}]}`)
	if _, err := parseSARIFWithMeta(data, nil); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want exactly one warning for the error-level notification, got %q", got)
	}
	if !strings.Contains(got[0], "python-ecdsa-sign") || strings.Contains(got[0], "Invalid pattern") {
		t.Errorf("warning should carry the first line only, got %q", got[0])
	}
}
