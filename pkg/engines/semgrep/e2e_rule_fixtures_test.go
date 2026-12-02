package semgrep

// Per-rule end-to-end check against a real semgrep binary (opt-in via
// OQS_SEMGREP_E2E=1, like the other TestE2E_ tests in this package).
//
// TestE2E_RealSemgrep_AcceptsFlagsAndRules only proves the pinned semgrep
// loads the embedded rules. This test proves each rule actually fires on a
// minimal positive sample and stays silent on a near-miss negative (same
// call shape, non-matching algorithm or import), so a rule that silently
// stops matching after a semgrep upgrade or a pattern edit fails CI.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

type ruleFixture struct {
	ruleID   string
	wantAlg  string // expected Algorithm.Name on the positive finding
	wantPrim string // expected Algorithm.Primitive on the positive finding
	file     string // relative path; the extension selects the language
	positive string
	negFile  string
	negative string
}

var semgrepRuleFixtures = []ruleFixture{
	{
		ruleID:   "go-crypto-rsa-usage",
		wantAlg:  "RSA",
		wantPrim: "asymmetric",
		file:     "gorsa/main.go",
		positive: "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\t_, _ = rsa.GenerateKey(rand.Reader, 2048)\n}\n",
		negFile:  "gorsa_neg/main.go",
		negative: "package main\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\nfunc main() {\n\t_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n}\n",
	},
	{
		ruleID:   "java-rsa-keysize",
		wantAlg:  "RSA",
		wantPrim: "asymmetric",
		file:     "javarsa/Keys.java",
		positive: "import java.security.KeyPairGenerator;\n\nclass Keys {\n  void gen() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n  }\n}\n",
		negFile:  "javarsa_neg/Keys.java",
		negative: "import java.security.KeyPairGenerator;\n\nclass Keys {\n  void gen() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-DSA\");\n  }\n}\n",
	},
	{
		ruleID:   "js-node-ec-keygen",
		wantAlg:  "ECDSA",
		wantPrim: "asymmetric",
		file:     "jsec/keys.js",
		positive: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n",
		negFile:  "jsec_neg/keys.js",
		negative: "const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('ml-dsa-65');\n",
	},
	{
		ruleID:   "js-node-ecdh",
		wantAlg:  "ECDH",
		wantPrim: "key-exchange",
		file:     "jsecdh/kex.js",
		positive: "const crypto = require('crypto');\nconst ecdh = crypto.createECDH('prime256v1');\n",
		negFile:  "jsecdh_neg/kex.js",
		negative: "const crypto = require('crypto');\nconst h = crypto.createHash('sha256');\n",
	},
	{
		ruleID:   "js-node-rsa-keygen",
		wantAlg:  "RSA",
		wantPrim: "asymmetric",
		file:     "jsrsa/keys.js",
		positive: "const crypto = require('crypto');\ncrypto.generateKeyPair('rsa', { modulusLength: 2048 }, () => {});\n",
		negFile:  "jsrsa_neg/keys.js",
		negative: "const crypto = require('crypto');\ncrypto.generateKeyPair('ml-kem-768', {}, () => {});\n",
	},
	{
		ruleID:   "js-webcrypto-generatekey",
		wantAlg:  "ECDSA",
		wantPrim: "signature",
		file:     "jsweb/keys.js",
		positive: "async function f() {\n  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);\n}\n",
		negFile:  "jsweb_neg/keys.js",
		negative: "async function f(data) {\n  return crypto.subtle.digest('SHA-256', data);\n}\n",
	},
	{
		ruleID:   "python-aes-key",
		wantAlg:  "AES",
		wantPrim: "symmetric",
		file:     "pyaes/enc.py",
		positive: "from Crypto.Cipher import AES\n\ncipher = AES.new(key, AES.MODE_GCM)\n",
		negFile:  "pyaes_neg/enc.py",
		negative: "from Crypto.Cipher import ChaCha20\n\ncipher = ChaCha20.new(key=key)\n",
	},
	{
		ruleID:   "python-ecdsa-sign",
		wantAlg:  "ECDSA",
		wantPrim: "asymmetric",
		file:     "pyecdsa/sign.py",
		positive: "from ecdsa import SigningKey, NIST256p\n\nsk = SigningKey.generate(curve=NIST256p)\nsig = sk.sign(b\"msg\")\n",
		negFile:  "pyecdsa_neg/sign.py",
		negative: "import hmac\n\nmac = hmac.new(b\"k\", b\"msg\", \"sha256\")\nsig = mac.sign(b\"msg\")\n",
	},
}

func TestE2E_RealSemgrep_EveryRuleFires(t *testing.T) {
	if os.Getenv("OQS_SEMGREP_E2E") == "" {
		t.Skip("set OQS_SEMGREP_E2E=1 to run against a real semgrep binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_SEMGREP_E2E is set but semgrep is not on PATH")
	}

	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, fx := range semgrepRuleFixtures {
		write(fx.file, fx.positive)
		write(fx.negFile, fx.negative)
	}

	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	hits := map[string]map[string]bool{} // rel file -> rule IDs
	type algKey struct{ file, ruleID string }
	algs := map[algKey][2]string{} // positive finding -> {name, primitive}
	for _, f := range res {
		rel, _ := filepath.Rel(dir, f.Location.File)
		rel = filepath.ToSlash(rel)
		if hits[rel] == nil {
			hits[rel] = map[string]bool{}
		}
		// RawIdentifier is semgrep's check_id, which may carry a
		// path-derived prefix; match on the trailing rule ID.
		id := f.RawIdentifier
		if i := strings.LastIndex(id, "."); i >= 0 {
			id = id[i+1:]
		}
		hits[rel][id] = true
		alg, prim := "<none>", ""
		// A finding without an algorithm cannot be classified downstream.
		if f.Algorithm == nil {
			t.Errorf("%s:%d %s: finding has a nil Algorithm", rel, f.Location.Line, f.RawIdentifier)
		} else if f.Algorithm.Name == "" {
			t.Errorf("%s:%d %s: finding has an empty Algorithm.Name", rel, f.Location.Line, f.RawIdentifier)
		} else {
			alg, prim = f.Algorithm.Name, f.Algorithm.Primitive
			algs[algKey{rel, id}] = [2]string{alg, prim}
		}
		t.Logf("%s:%d %s alg=%s primitive=%s", rel, f.Location.Line, f.RawIdentifier, alg, prim)
	}

	for _, fx := range semgrepRuleFixtures {
		if !hits[fx.file][fx.ruleID] {
			t.Errorf("rule %s did not fire on its positive sample %s (got %v)", fx.ruleID, fx.file, hits[fx.file])
		} else if got, want := algs[algKey{fx.file, fx.ruleID}], [2]string{fx.wantAlg, fx.wantPrim}; got != want {
			t.Errorf("rule %s on %s: algorithm/primitive = %q, want %q", fx.ruleID, fx.file, got, want)
		}
		if len(hits[fx.negFile]) > 0 {
			t.Errorf("negative sample %s for rule %s produced findings: %v", fx.negFile, fx.ruleID, hits[fx.negFile])
		}
	}

	// Every embedded rule must have a fixture, so new rules cannot ship
	// without proof that they match.
	covered := map[string]bool{}
	for _, fx := range semgrepRuleFixtures {
		covered[fx.ruleID] = true
	}
	entries, err := os.ReadDir(filepath.Join("rules", "crypto-taint"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		data, err := os.ReadFile(filepath.Join("rules", "crypto-taint", ent.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if id, ok := strings.CutPrefix(line, "- id:"); ok {
				if id = strings.TrimSpace(id); !covered[id] {
					t.Errorf("embedded rule %s (%s) has no fixture in semgrepRuleFixtures", id, ent.Name())
				}
			}
		}
	}
}
