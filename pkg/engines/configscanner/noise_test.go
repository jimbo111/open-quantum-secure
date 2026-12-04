package configscanner

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// scanNoiseTree writes files under a temp dir, scans it, and returns
// "relpath:line algorithm" for every finding that names an algorithm, plus
// the agility notes as "relpath:line note".
func scanNoiseTree(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ff, err := New().Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range ff {
		rel, _ := filepath.Rel(dir, f.Location.File)
		name := "note"
		if f.Algorithm != nil {
			name = f.Algorithm.Name
		}
		out = append(out, filepath.ToSlash(rel)+":"+noiseItoa(f.Location.Line)+" "+name)
	}
	sort.Strings(out)
	return out
}

func noiseItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// Rule files of the static-analysis engines name algorithms in their
// metadata. They describe what to look for; they are not configuration. The
// scanner used to report every `metadata.algorithm` in its own rule packs
// as a critical finding.
func TestRuleFilesAreNotConfig(t *testing.T) {
	got := scanNoiseTree(t, map[string]string{
		// ast-grep wrapper format, crypto keyword in the file name.
		"rules/crypto-go.yml": `rules:
  - id: crypto-go-rsa-generate-key
    language: go
    rule:
      pattern: rsa.GenerateKey($RAND, $BITS)
    message: "Go crypto/rsa GenerateKey"
    severity: warning
    metadata:
      algorithm: RSA
      primitive: pke
  - id: crypto-go-ecdh
    language: go
    rule:
      pattern: ecdh.P256()
    metadata:
      algorithm: ECDH
`,
		// semgrep format.
		"rules/crypto-taint/go-crypto-usage.yaml": `rules:
  - id: go-crypto-rsa-usage
    patterns:
      - pattern: |
          rsa.GenerateKey(...)
    message: "crypto/rsa usage detected - tls key"
    languages: [go]
    severity: WARNING
    metadata:
      algorithm: RSA
      primitive: asymmetric
`,
		// single ast-grep rule document.
		"rules/tls-one.yml": `id: one-rule
language: go
rule:
  pattern: rsa.GenerateKey($A, $B)
metadata:
  algorithm: RSA
  cipher: AES
`,
	})
	if len(got) != 0 {
		t.Errorf("rule files produced findings:\n  %s", strings.Join(got, "\n  "))
	}
}

// A config with a "rules" section of its own is still a config.
func TestConfigWithRulesSectionIsScanned(t *testing.T) {
	got := scanNoiseTree(t, map[string]string{
		"config/gateway.yaml": `rules:
  - id: allow-internal
    action: allow
    tls:
      cipher: AES-128-CBC
tls:
  min_version: TLSv1.2
`,
	})
	if len(got) == 0 {
		t.Fatal("config with a rules section produced no findings")
	}
}

// A registry or schema file is data. `curves[0].curves[1].name = P-384` is
// a field of an entry in a list called "curves", not a TLS group setting;
// it used to yield a critical ECDH finding and a no-hybrid-kex note per
// entry.
func TestRegistryDataIsNotAGroupList(t *testing.T) {
	got := scanNoiseTree(t, map[string]string{
		"registry/cryptography-defs.json": `{
  "lastUpdated": "2026-03-01",
  "curves": [
    {"family": "NIST", "curves": [
      {"name": "P-256", "aliases": [{"name": "secp256r1"}, {"name": "prime256v1"}]},
      {"name": "P-384"}
    ]},
    {"family": "Bernstein", "curves": [{"name": "Curve25519", "aliases": [{"name": "X25519"}]}]}
  ]
}
`,
	})
	if len(got) != 0 {
		t.Errorf("registry data produced findings:\n  %s", strings.Join(got, "\n  "))
	}
}

// A generic "algorithm" key in a data file that only got scanned because
// its content mentions TLS needs a cryptographic key path.
func TestGenericAlgorithmKeyNeedsContext(t *testing.T) {
	got := scanNoiseTree(t, map[string]string{
		// Not a config by path; sniffed in because of "tls" in the content.
		"docs/catalog.yaml": `title: tls migration catalog
entries:
  - metadata:
      algorithm: RSA
  - summary:
      algorithm: ECDSA
`,
	})
	if len(got) != 0 {
		t.Errorf("data file produced findings:\n  %s", strings.Join(got, "\n  "))
	}
}

// The other direction: real KMS, JWT and TLS settings are still found,
// whether the file is a config by its path or only by its content, and JSON
// findings carry line numbers.
func TestRealCryptoConfigsStillDetected(t *testing.T) {
	got := scanNoiseTree(t, map[string]string{
		// Config by path, generic top-level key.
		"config/app.yaml": "algorithm: RSA\n",
		// Sniffed in (mentions kms); context comes from the key path.
		"deploy/keys.yaml": `kms:
  key:
    algorithm: RSA_2048
jwt:
  signing:
    alg: RS256
`,
		// Sniffed in (tls); list setting at the end of the key path.
		"deploy/listener.json": `{
  "listener": {
    "tls": {
      "groups": "x25519:secp256r1",
      "cipher_suites": [
        "TLS_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES256-GCM-SHA384"
      ]
    }
  }
}
`,
		// File name supplies the context.
		"auth/jwt.json": "{\n  \"alg\": \"HS256\"\n}\n",
	})
	joined := "\n" + strings.Join(got, "\n") + "\n"
	for _, want := range []string{
		"\nconfig/app.yaml:1 RSA\n",
		"\ndeploy/keys.yaml:3 RSA",
		"\ndeploy/keys.yaml:6 RSA",
		"\ndeploy/listener.json:4 X25519\n",
		"\ndeploy/listener.json:4 ECDH\n",
		"\ndeploy/listener.json:6 AES",
		"\ndeploy/listener.json:7 ECDHE\n",
		"\nauth/jwt.json:2 HMAC-SHA256\n",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:%s", strings.TrimSpace(want), joined)
		}
	}
	for _, f := range got {
		if strings.Contains(f, ".json:0 ") {
			t.Errorf("JSON finding without a line number: %s", f)
		}
	}
}

func TestParseJSON_LinesAndOrder(t *testing.T) {
	kvs, err := parseJSON([]byte("{\n  \"a\": {\"b\": \"x\",\n    \"c\": [1,\n      true, null, \"y\"]},\n  \"d\": 2.50\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, kv := range kvs {
		got = append(got, kv.Key+"="+kv.Value+"@"+noiseItoa(kv.Line))
	}
	want := "a.b=x@2 a.c[0]=1@3 a.c[1]=true@4 a.c[3]=y@4 d=2.50@5"
	if strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}

	for _, bad := range []string{"", "{", `{"a": }`, `{"a": "b"`, `[1, 2`, strings.Repeat("[", 20000)} {
		if kvs, err := parseJSON([]byte(bad)); err == nil || len(kvs) != 0 {
			t.Errorf("parseJSON(%.20q): kvs=%d err=%v, want an error and no pairs", bad, len(kvs), err)
		}
	}
}
