package astgrep

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

const (
	// A rule the embedded set does not have.
	packNewRule = `id: acme-internal-kdf
language: go
rule:
  pattern:
    context: "func _() { acmecrypto.DeriveLegacy($$$ARGS) }"
    selector: call_expression
message: "ACME legacy KDF"
severity: warning
metadata:
  algorithm: MD5
  primitive: hash
`
	// Reuses an embedded id: reports rsa.GenerateKey under another name. No
	// trailing newline, as a hand-written file may have none.
	packOverrideRule = `id: crypto-go-rsa-generate-key
language: go
rule:
  pattern: rsa.GenerateKey($RAND, $BITS)
message: "overridden"
severity: error
metadata:
  algorithm: RSA-OVERRIDDEN
  primitive: signature`
)

// writeRulePack creates <dir>/astgrep-rules with the given files and returns
// dir (what --engines-dir is pointed at).
func writeRulePack(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	rules := filepath.Join(dir, "astgrep-rules")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(rules, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestMergeRuleDocs(t *testing.T) {
	base := [][]byte{[]byte("id: a\nv: 1\n"), []byte("id: b\nv: 1\n")}
	overlay := [][]byte{[]byte("id: c\n"), []byte("id: a\nv: 2\n"), []byte("id: c\nv: 2\n"), []byte("no-id: true\n")}
	got := mergeRuleDocs(base, overlay)
	want := []string{"id: a\nv: 2\n", "id: b\nv: 1\n", "id: c\nv: 2\n", "no-id: true\n"}
	if len(got) != len(want) {
		t.Fatalf("merged %d docs, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if string(got[i]) != want[i] {
			t.Errorf("doc %d = %q, want %q", i, got[i], want[i])
		}
	}
	if string(base[0]) != "id: a\nv: 1\n" {
		t.Error("base slice modified")
	}
}

// An external rule pack adds to the embedded rules; a rule that reuses an
// embedded id replaces it, metadata included (mission F9).
func TestResolveRulesFile_ExternalPackIsAdditive(t *testing.T) {
	embedded, err := loadEmbeddedRuleDocs()
	if err != nil {
		t.Fatal(err)
	}
	dir := writeRulePack(t, map[string]string{"new.yml": packNewRule, "override.yml": packOverrideRule, "notes.txt": "ignored"})
	e := &Engine{rulesDir: findRulesDir([]string{dir})}
	if e.rulesDir == "" {
		t.Fatal("rule pack dir not found")
	}
	path, cleanup, meta, err := e.resolveRulesFile()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	docs := strings.Split(string(data), "\n---\n")
	if len(docs) != len(embedded)+1 {
		t.Errorf("rules file has %d rules, want %d embedded + 1 new", len(docs), len(embedded))
	}
	ids := map[string]int{}
	for _, d := range docs {
		ids[ruleDocID([]byte(d))]++
	}
	for _, id := range []string{"acme-internal-kdf", "crypto-go-rsa-generate-key", "crypto-go-md5-new", "crypto-java-cipher", "crypto-python-hashlib-md5"} {
		if ids[id] != 1 {
			t.Errorf("rule %q appears %d times, want 1", id, ids[id])
		}
	}
	if !strings.Contains(string(data), "RSA-OVERRIDDEN") || strings.Contains(string(data), "Go crypto/rsa.GenerateKey") && strings.Count(string(data), "id: crypto-go-rsa-generate-key\n") != 1 {
		t.Error("the external rule did not replace the embedded rule of the same id")
	}
	if got := meta["acme-internal-kdf"]; got != (ruleMeta{"MD5", "hash"}) {
		t.Errorf("new rule metadata = %+v", got)
	}
	if got := meta["crypto-go-rsa-generate-key"]; got != (ruleMeta{"RSA-OVERRIDDEN", "signature"}) {
		t.Errorf("overridden rule metadata = %+v, want the external rule's", got)
	}
	if got := meta["crypto-go-md5-new"]; got != (ruleMeta{"MD5", "hash"}) {
		t.Errorf("embedded rule metadata lost: %+v", got)
	}

	// Without a pack: exactly the embedded set.
	path2, cleanup2, _, err := (&Engine{}).resolveRulesFile()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()
	data2, _ := os.ReadFile(path2)
	if n := len(strings.Split(string(data2), "\n---\n")); n != len(embedded) {
		t.Errorf("no pack: %d rules, want %d", n, len(embedded))
	}

	// An empty pack directory leaves the embedded set in place.
	empty := writeRulePack(t, nil)
	path3, cleanup3, _, err := (&Engine{rulesDir: findRulesDir([]string{empty})}).resolveRulesFile()
	if err != nil {
		t.Fatalf("empty pack: %v", err)
	}
	defer cleanup3()
	data3, _ := os.ReadFile(path3)
	if string(data3) != string(data2) {
		t.Error("empty pack changed the rule set")
	}
}

// The same, through the real ast-grep binary.
func TestE2E_ExternalRulePackIsAdditive(t *testing.T) {
	if os.Getenv("OQS_ASTGREP_E2E") == "" {
		t.Skip("set OQS_ASTGREP_E2E=1 to run against a real ast-grep binary")
	}
	src := t.TempDir()
	code := `package main

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	h := md5.New()
	d := acmecrypto.DeriveLegacy(k, h)
}
`
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	scan := func(pack map[string]string) map[string]string {
		t.Helper()
		e := New(writeRulePack(t, pack))
		if !e.Available() {
			t.Fatal("OQS_ASTGREP_E2E is set but ast-grep is not on PATH")
		}
		res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: src})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		got := map[string]string{}
		for _, f := range res {
			name := "-"
			if f.Algorithm != nil {
				name = f.Algorithm.Name + "/" + f.Algorithm.Primitive
			}
			got[f.RawIdentifier] = name
		}
		return got
	}

	// One new rule: the built-in RSA and MD5 findings are still reported.
	got := scan(map[string]string{"acme.yml": packNewRule})
	for id, want := range map[string]string{
		"acme-internal-kdf":          "MD5/hash",
		"crypto-go-rsa-generate-key": "RSA/pke",
		"crypto-go-md5-new":          "MD5/hash",
	} {
		if got[id] != want {
			t.Errorf("new-rule pack: %s = %q, want %q (all: %v)", id, got[id], want, got)
		}
	}

	// A rule reusing an embedded id replaces it; the others stay.
	got = scan(map[string]string{"override.yml": packOverrideRule})
	if got["crypto-go-rsa-generate-key"] != "RSA-OVERRIDDEN/signature" {
		t.Errorf("override pack: rsa rule = %q, want the external rule's result", got["crypto-go-rsa-generate-key"])
	}
	if got["crypto-go-md5-new"] != "MD5/hash" {
		t.Errorf("override pack: md5 rule = %q, want MD5/hash", got["crypto-go-md5-new"])
	}
}
