package astgrep

import (
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func TestCanonicalAlgoName_PQCAndHashSpellings(t *testing.T) {
	cases := map[string]string{
		// FIPS 203/204 parameter sets, in every spelling the rules capture.
		"ML-KEM-768": "ML-KEM-768", "ml-kem-768": "ML-KEM-768",
		"mlkem768": "ML-KEM-768", "MLKEM768": "ML-KEM-768", "MLKem768": "ML-KEM-768",
		"ML-KEM-512": "ML-KEM-512", "ml_kem_1024": "ML-KEM-1024",
		"ML-DSA-65": "ML-DSA-65", "ml-dsa-65": "ML-DSA-65", "MLDsa87": "ML-DSA-87",
		"mldsa44": "ML-DSA-44", "ML-KEM": "ML-KEM", "mldsa": "ML-DSA",
		"SLH-DSA-SHA2-128s": "SLH-DSA", "slh-dsa-shake-256f": "SLH-DSA",
		// TLS hybrid groups keep their IANA spelling.
		"X25519MLKEM768": "X25519MLKEM768", "x25519mlkem768": "X25519MLKEM768",
		"SecP256r1MLKEM768":  "SecP256r1MLKEM768",
		"secp384r1mlkem1024": "SecP384r1MLKEM1024",
		"SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
		"curveSM2MLKEM768":   "curveSM2MLKEM768",
		// hashlib / OpenSSL 3 digest spellings.
		"sha3_256": "SHA3-256", "sha3_512": "SHA3-512",
		"blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
		"shake_128": "SHAKE128", "shake_256": "SHAKE256",
		"sha2-256": "SHA-256", "SHA2-512": "SHA-512",
		// Unchanged behaviour.
		"rsa": "RSA", "md5": "MD5", "not-an-algorithm": "",
	}
	for in, want := range cases {
		if got := canonicalAlgoName(in); got != want {
			t.Errorf("canonicalAlgoName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveCapture_Identifiers(t *testing.T) {
	cases := map[string]string{
		// pyca/cryptography class names, bare and module-qualified.
		"X25519PrivateKey":          "X25519",
		"x25519.X25519PrivateKey":   "X25519",
		"ed25519.Ed25519PrivateKey": "Ed25519",
		"Ed448PrivateKey":           "Ed448",
		"mlkem.MLKEM768PrivateKey":  "ML-KEM-768",
		"MLDSA65PrivateKey":         "ML-DSA-65",
		// .NET parameter-set selectors.
		"MLKemAlgorithm.MLKem768": "ML-KEM-768",
		"MLDsaAlgorithm.MLDsa65":  "ML-DSA-65",
		// A plain variable must still resolve to nothing.
		"algorithm":  "",
		"cfg.params": "",
		"self.key":   "",
		// Existing selector parsing is untouched.
		"EVP_aes_128_cbc()": "AES",
		"sha256.New":        "SHA-256",
		`"ML-KEM-768"`:      "ML-KEM-768",
		`'ml-dsa-65'`:       "ML-DSA-65",
	}
	for in, want := range cases {
		if got, _, _ := resolveCapture(in); got != want {
			t.Errorf("resolveCapture(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveGroupList(t *testing.T) {
	cases := []struct {
		in       string
		wantName string
		wantPrim string
	}{
		{`[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}`, "X25519MLKEM768", "kem"},
		{`[]tls.CurveID{tls.X25519, tls.CurveP256}`, "X25519", "key-agree"},
		{`[]tls.CurveID{tls.CurveP256, tls.CurveP384}`, "ECDH", "key-agree"},
		// A hybrid anywhere in the list is credited, not only in first place.
		{`[]tls.CurveID{tls.X25519, tls.SecP256r1MLKEM768}`, "SecP256r1MLKEM768", "kem"},
		{`"X25519MLKEM768:X25519"`, "X25519MLKEM768", "kem"},
		{`"P-256:P-384"`, "ECDH", "key-agree"},
		{`"SecP384r1MLKEM1024"`, "SecP384r1MLKEM1024", "kem"},
		{`"*X25519MLKEM768 / ?x25519"`, "X25519MLKEM768", "kem"},
		{`"MLKEM768"`, "ML-KEM-768", "kem"},
		{`"ffdhe2048:ffdhe3072"`, "DH", "key-agree"},
		{`"x448"`, "X448", "key-agree"},
		{`groups`, "", ""},
		{`""`, "", ""},
	}
	for _, tc := range cases {
		name, prim := resolveGroupList(tc.in)
		if name != tc.wantName || prim != tc.wantPrim {
			t.Errorf("resolveGroupList(%q) = (%q, %q), want (%q, %q)", tc.in, name, prim, tc.wantName, tc.wantPrim)
		}
	}
}

func TestNormalize_NewRuleShapes(t *testing.T) {
	mv := func(kv ...string) rawMetaVars {
		out := rawMetaVars{}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i]] = rawMetaVar{Text: kv[i+1]}
		}
		return out
	}
	cases := []struct {
		name     string
		m        rawMatch
		wantAlg  string
		wantPrim string
		wantKS   int
	}{
		{"go ecdh X25519", rawMatch{RuleID: "crypto-go-ecdh-generate-key", MetaVars: mv("CURVE", "X25519")}, "X25519", "key-agree", 0},
		{"go ecdh P256", rawMatch{RuleID: "crypto-go-ecdh-generate-key", MetaVars: mv("CURVE", "P256")}, "ECDH", "key-agree", 0},
		{"go mlkem", rawMatch{RuleID: "crypto-go-mlkem-768"}, "ML-KEM-768", "kem", 0},
		{"go curve prefs hybrid", rawMatch{RuleID: "crypto-go-tls-curve-preferences", MetaVars: mv("GROUPS", "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}")}, "X25519MLKEM768", "kem", 0},
		{"go curve prefs classical", rawMatch{RuleID: "crypto-go-tls-curve-preferences", MetaVars: mv("GROUPS", "[]tls.CurveID{tls.X25519}")}, "X25519", "key-agree", 0},
		{"py rsa keyword", rawMatch{RuleID: "crypto-python-cryptography-hazmat-rsa", MetaVars: mv("BITS", "2048")}, "RSA", "pke", 2048},
		{"py ed25519 is a signature", rawMatch{RuleID: "crypto-python-cryptography-hazmat-curve25519-generate", MetaVars: mv("ALGO", "ed25519.Ed25519PrivateKey")}, "Ed25519", "signature", 0},
		{"py x25519", rawMatch{RuleID: "crypto-python-cryptography-hazmat-curve25519-generate", MetaVars: mv("ALGO", "X25519PrivateKey")}, "X25519", "key-agree", 0},
		{"py mldsa is a signature", rawMatch{RuleID: "crypto-python-cryptography-pqc-generate", MetaVars: mv("ALGO", "MLDSA65PrivateKey")}, "ML-DSA-65", "signature", 0},
		{"py hashlib other", rawMatch{RuleID: "crypto-python-hashlib-other", MetaVars: mv("ALGO", "sha3_256")}, "SHA3-256", "hash", 0},
		{"node ml-kem", rawMatch{RuleID: "crypto-node-generate-key-pair-sync", MetaVars: mv("TYPE", "'ml-kem-768'")}, "ML-KEM-768", "kem", 0},
		{"node ml-dsa ts", rawMatch{RuleID: "crypto-node-generate-key-pair-sync-ts", MetaVars: mv("TYPE", "'ml-dsa-65'")}, "ML-DSA-65", "signature", 0},
		{"openssl from_name", rawMatch{RuleID: "crypto-openssl-evp-pkey-ctx-new-from-name", MetaVars: mv("ALGO", `"ML-KEM-768"`)}, "ML-KEM-768", "kem", 0},
		{"openssl groups cpp", rawMatch{RuleID: "crypto-openssl-tls-groups-list-cpp", MetaVars: mv("GROUPS", `"X25519MLKEM768:X25519"`, "FN", "SSL_CTX_set1_groups_list")}, "X25519MLKEM768", "kem", 0},
		{"openssl cpp static", rawMatch{RuleID: "crypto-openssl-rsa-generate-key-ex-cpp", MetaVars: mv("BITS", "2048")}, "RSA", "pke", 2048},
		{"csharp mlkem", rawMatch{RuleID: "crypto-csharp-mlkem-generate-key", MetaVars: mv("ALGO", "MLKemAlgorithm.MLKem768")}, "ML-KEM-768", "kem", 0},
		{"csharp mlkem variable", rawMatch{RuleID: "crypto-csharp-mlkem-generate-key", MetaVars: mv("ALGO", "alg")}, "ML-KEM", "kem", 0},
		{"csharp rsa", rawMatch{RuleID: "crypto-csharp-rsa-create", MetaVars: mv("BITS", "2048")}, "RSA", "pke", 2048},
		{"rust rsa", rawMatch{RuleID: "crypto-rust-rsa-private-key-new", MetaVars: mv("BITS", "4096", "RNG", "&mut rng")}, "RSA", "pke", 4096},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uf := normalize(tc.m, nil)
			if uf.Algorithm == nil {
				t.Fatalf("no algorithm, want %q", tc.wantAlg)
			}
			if uf.Algorithm.Name != tc.wantAlg || uf.Algorithm.Primitive != tc.wantPrim || uf.Algorithm.KeySize != tc.wantKS {
				t.Errorf("got (%q, %q, %d), want (%q, %q, %d)",
					uf.Algorithm.Name, uf.Algorithm.Primitive, uf.Algorithm.KeySize,
					tc.wantAlg, tc.wantPrim, tc.wantKS)
			}
		})
	}
}

// The names the wrapper emits for post-quantum code must be ones the quantum
// classifier treats as safe, and the classical ones as vulnerable; otherwise a
// PQC-positive rule would be reported as a problem (or vice versa).
func TestPQCNamesClassifyAsExpected(t *testing.T) {
	safe := []struct{ name, prim string }{
		{"ML-KEM-768", "kem"}, {"ML-KEM-1024", "kem"}, {"ML-DSA-65", "signature"},
		{"X25519MLKEM768", "kem"}, {"SecP256r1MLKEM768", "kem"}, {"SecP384r1MLKEM1024", "kem"},
	}
	for _, s := range safe {
		if c := quantum.ClassifyAlgorithm(s.name, s.prim, 0); c.Risk != quantum.RiskSafe {
			t.Errorf("ClassifyAlgorithm(%q, %q) risk = %v, want safe", s.name, s.prim, c.Risk)
		}
	}
	vulnerable := []struct{ name, prim string }{
		{"X25519", "key-agree"}, {"ECDH", "key-agree"}, {"Ed25519", "signature"}, {"RSA", "pke"},
	}
	for _, s := range vulnerable {
		if c := quantum.ClassifyAlgorithm(s.name, s.prim, 0); c.Risk != quantum.RiskVulnerable {
			t.Errorf("ClassifyAlgorithm(%q, %q) risk = %v, want vulnerable", s.name, s.prim, c.Risk)
		}
	}
}

// embeddedRuleDocs parses every embedded rule into {id, language}.
func embeddedRuleDocs(t *testing.T) []struct{ ID, Language string } {
	t.Helper()
	entries, err := embeddedRules.ReadDir("rules")
	if err != nil {
		t.Fatal(err)
	}
	var out []struct{ ID, Language string }
	for _, e := range entries {
		data, err := embeddedRules.ReadFile("rules/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		var w struct {
			Rules []struct {
				ID       string `yaml:"id"`
				Language string `yaml:"language"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &w); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, r := range w.Rules {
			out = append(out, struct{ ID, Language string }{r.ID, r.Language})
		}
	}
	return out
}

func TestSupportedLanguagesEqualsRuleLanguages(t *testing.T) {
	want := map[string]bool{}
	for _, r := range embeddedRuleDocs(t) {
		if r.Language == "" {
			t.Errorf("rule %q has no language", r.ID)
		}
		want[strings.ToLower(r.Language)] = true
	}
	got := (&Engine{}).SupportedLanguages()
	if !sort.StringsAreSorted(got) {
		t.Errorf("SupportedLanguages() not sorted: %v", got)
	}
	gotSet := map[string]bool{}
	for _, l := range got {
		if gotSet[l] {
			t.Errorf("SupportedLanguages() repeats %q", l)
		}
		gotSet[l] = true
		if !want[l] {
			t.Errorf("SupportedLanguages() advertises %q, which has no embedded rule", l)
		}
	}
	for l := range want {
		if !gotSet[l] {
			t.Errorf("SupportedLanguages() is missing %q, which has embedded rules", l)
		}
	}
	// The concrete set, so an accidental rule-pack deletion is noticed.
	wantList := "c,cpp,csharp,go,java,javascript,python,rust,typescript"
	if strings.Join(got, ",") != wantList {
		t.Errorf("SupportedLanguages() = %v, want %s", got, wantList)
	}
}

func TestEmbeddedRuleIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range embeddedRuleDocs(t) {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
	}
}

// crypto-cpp.yml must be crypto-openssl.yml with language cpp and "-cpp" ids.
func TestCppRulesMirrorOpenSSLRules(t *testing.T) {
	load := func(name string) []map[string]any {
		data, err := embeddedRules.ReadFile("rules/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var w struct {
			Rules []map[string]any `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &w); err != nil {
			t.Fatal(err)
		}
		return w.Rules
	}
	c, cpp := load("crypto-openssl.yml"), load("crypto-cpp.yml")
	if len(c) != len(cpp) {
		t.Fatalf("crypto-openssl.yml has %d rules, crypto-cpp.yml has %d", len(c), len(cpp))
	}
	for i := range c {
		id, _ := c[i]["id"].(string)
		if cpp[i]["id"] != id+"-cpp" {
			t.Errorf("rule %d: cpp id = %v, want %q", i, cpp[i]["id"], id+"-cpp")
		}
		if c[i]["language"] != "c" || cpp[i]["language"] != "cpp" {
			t.Errorf("rule %s: languages = %v / %v, want c / cpp", id, c[i]["language"], cpp[i]["language"])
		}
		c[i]["id"], c[i]["language"] = cpp[i]["id"], cpp[i]["language"]
		a, _ := yaml.Marshal(c[i])
		b, _ := yaml.Marshal(cpp[i])
		if string(a) != string(b) {
			t.Errorf("rule %s differs between crypto-openssl.yml and crypto-cpp.yml:\n%s\nvs\n%s", id, a, b)
		}
	}
}

func TestScanArgs_ExcludePatternsBecomeGlobs(t *testing.T) {
	got := scanArgs("/src", "/tmp/rules.yml", []string{"vendor/**", "", "  ", "!keep/**", "**/*_test.go", "*.min.js"})
	want := []string{
		"scan", "/src", "--json=compact", "--rule", "/tmp/rules.yml",
		"--globs", "!**/vendor/**", "--globs", "!**/*_test.go", "--globs", "!**/*.min.js",
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("scanArgs = %q\nwant      %q", got, want)
	}
	if got := scanArgs("/src", "", nil); strings.Join(got, " ") != "scan /src --json=compact" {
		t.Errorf("scanArgs without rules/excludes = %q", got)
	}
}
