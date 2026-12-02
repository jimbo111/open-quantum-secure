package migration

import (
	"flag"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

var updateGolden = flag.Bool("update", false, "rewrite pkg/migration/testdata/golden files")

// goldenFiles maps a golden-file stem to a representative source path.
var goldenFiles = []struct{ stem, path string }{
	{"go", "internal/crypto/keys.go"},
	{"python", "app/crypto.py"},
	{"java", "src/main/java/Crypto.java"},
	{"kotlin", "src/main/kotlin/Crypto.kt"},
	{"rust", "src/crypto.rs"},
	{"javascript", "lib/crypto.js"},
	{"c", "src/crypto.c"},
	{"csharp", "src/Crypto.cs"},
	{"swift", "Sources/Crypto.swift"},
	{"php", "src/Crypto.php"},
	{"ruby", "lib/crypto.rb"},
	{"nginx", "/etc/nginx/nginx.conf"},
	{"apache", "/etc/apache2/sites-enabled/site.conf"},
	{"haproxy", "/etc/haproxy/haproxy.cfg"},
	{"ssh", "/etc/ssh/sshd_config"},
	{"terraform", "infra/lb.tf"},
}

// goldenTargets is one target per PQC family, with the classical algorithm
// and primitive a finding of that family typically carries.
var goldenTargets = []struct{ target, classical, primitive string }{
	{"ML-KEM-768", "ECDH", "key-exchange"},
	{"ML-DSA-65", "RSA", "signature"},
	{"SLH-DSA-SHA2-128f", "SPHINCS+", "signature"},
}

func renderGolden(s *Snippet) string {
	if s == nil {
		return "<nil>\n"
	}
	return "Language: " + s.Language + "\n\n--- Before ---\n" + s.Before +
		"\n\n--- After ---\n" + s.After + "\n\n--- Explanation ---\n" + s.Explanation + "\n"
}

// TestGoldenSnippets pins the full rendered snippet for every language and
// every target family. Run `go test ./pkg/migration -run TestGoldenSnippets
// -update` after an intentional change and review the diff.
func TestGoldenSnippets(t *testing.T) {
	dir := filepath.Join("testdata", "golden")
	for _, gf := range goldenFiles {
		for _, gt := range goldenTargets {
			name := gf.stem + "_" + strings.ToLower(gt.target)
			t.Run(name, func(t *testing.T) {
				got := renderGolden(GenerateSnippet(gf.path, gt.classical, gt.primitive, gt.target))
				file := filepath.Join(dir, name+".txt")
				if *updateGolden {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(file)
				if err != nil {
					t.Fatalf("missing golden file (run with -update): %v", err)
				}
				if got != string(want) {
					t.Errorf("snippet differs from %s\n--- got ---\n%s\n--- want ---\n%s", file, got, want)
				}
			})
		}
	}
}

// quantumTargets enumerates every PQC TargetAlgorithm pkg/quantum recommends,
// by classifying each algorithm family in its migration table at each
// key-size tier.
func quantumTargets(t *testing.T) []string {
	t.Helper()
	names := []string{
		"RSA", "RSASSA-PKCS1", "RSASSA-PSS", "DSA", "ECDSA", "EdDSA", "Ed25519", "Ed448",
		"KCDSA", "EC-KCDSA", "RSAES-PKCS1", "RSAES-OAEP", "ECDH", "ECDHE", "X25519", "X448",
		"DH", "FFDH", "Diffie-Hellman", "ElGamal", "ECIES", "MQV", "ECMQV", "ECC", "SRP", "HPKE",
		"Dilithium", "Kyber", "SPHINCS+", "SPHINCS", "SM2", "GOST R 34.10", "GOST3410",
	}
	seen := map[string]bool{}
	for _, n := range names {
		for _, prim := range []string{"signature", "key-agree", "pke", "kem", ""} {
			for _, size := range []int{0, 256, 384, 521, 2048, 4096} {
				target := quantum.ClassifyAlgorithm(n, prim, size).TargetAlgorithm
				if fipsStandardFor(target) != "" {
					seen[target] = true
				}
			}
		}
	}
	for _, must := range []string{"ML-DSA-65", "ML-DSA-87", "ML-KEM-768", "ML-KEM-1024", "SLH-DSA-SHA2-128f"} {
		if !seen[must] {
			t.Fatalf("classifier enumeration did not reach %s; update quantumTargets", must)
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestEveryQuantumTargetRendersFamilySpecificAPI runs every target the
// classifier can emit through every language and checks that the snippet uses
// the API of the target's own family. Substituting the target name into one
// template used to produce identifiers that do not exist
// (MLDsaAlgorithm.SLHDsaSha2128f, SLHDSASHA2128fParameterSpec).
func TestEveryQuantumTargetRendersFamilySpecificAPI(t *testing.T) {
	type rule struct {
		want    []string
		wantNot []string
	}
	// rules[language][target family]
	rules := map[string]map[string]rule{
		"x.cs": {
			targetMLKEM:  {want: []string{"MLKem.GenerateKey(MLKemAlgorithm.MLKem", "Decapsulate(ciphertext)"}},
			targetMLDSA:  {want: []string{"MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa", "byte[] signature = key.SignData(message);", "SYSLIB5006"}, wantNot: []string{"SignData(message, signature)", "SlhDsa.GenerateKey"}},
			targetSLHDSA: {want: []string{"SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f)", "byte[] signature = key.SignData(message);", "SYSLIB5006"}, wantNot: []string{"MLDsa", "SLHDsa", "SignData(message, signature)"}},
		},
		"X.java": {
			targetMLKEM:  {want: []string{`KEM.getInstance("ML-KEM")`, "newEncapsulator(", "newDecapsulator(", "enc.encapsulation()", "NamedParameterSpec.ML_KEM_", `"ML-KEM", "BC"`}},
			targetMLDSA:  {want: []string{`KeyPairGenerator.getInstance("ML-DSA")`, "NamedParameterSpec.ML_DSA_", `Signature.getInstance("ML-DSA")`, `"ML-DSA", "BC"`, "MLDSAParameterSpec.ml_dsa_"}},
			targetSLHDSA: {want: []string{"import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;", "SLHDSAParameterSpec.slh_dsa_sha2_128f", `getInstance("SLH-DSA", "BC")`}, wantNot: []string{"SLHDSASHA2", "SLH-DSA-SHA2\""}},
		},
		"X.kt": {
			targetMLKEM:  {want: []string{`val kem = KEM.getInstance("ML-KEM")`, "val ciphertext = enc.encapsulation()"}, wantNot: []string{";\n", "KeyPair kp"}},
			targetMLDSA:  {want: []string{`val kpg = KeyPairGenerator.getInstance("ML-DSA")`, "val signature = signer.sign()"}, wantNot: []string{";\n", "byte[] signature", "boolean valid"}},
			targetSLHDSA: {want: []string{"Security.addProvider(BouncyCastleProvider())", "SLHDSAParameterSpec.slh_dsa_sha2_128f"}, wantNot: []string{";\n", "new BouncyCastleProvider"}},
		},
		"x.js": {
			targetMLKEM:  {want: []string{"const { sharedKey, ciphertext } = encapsulate(publicKey);", "decapsulate(privateKey, ciphertext)"}, wantNot: []string{"sharedSecret"}},
			targetMLDSA:  {want: []string{"generateKeyPairSync('ml-dsa-", "sign(null, message, privateKey)"}},
			targetSLHDSA: {want: []string{"generateKeyPairSync('slh-dsa-sha2-128f')", "@noble/post-quantum/slh-dsa.js"}},
		},
		"x.ts": {
			targetMLKEM: {want: []string{"sharedKey"}, wantNot: []string{"sharedSecret"}},
		},
		"x.go": {
			targetMLKEM:  {want: []string{`import "crypto/mlkem"`, "mlkem.GenerateKey", "dk.EncapsulationKey().Encapsulate()", "dk.Decapsulate(ciphertext)"}, wantNot: []string{"liboqs"}},
			targetMLDSA:  {want: []string{`import "crypto/mldsa"`, "mldsa.GenerateKey(mldsa.MLDSA", "sk.Sign(nil, message, nil)", "mldsa.Verify(pk, message, signature, nil)", "liboqs-go"}, wantNot: []string{"defer signer.Clean()"}},
			targetSLHDSA: {want: []string{"defer signer.Clean()", `signer.Init("SLH_DSA_PURE_SHA2_128F"`, "SPHINCS+-SHA2-128f-simple"}},
		},
		"x.py": {
			targetMLKEM:  {want: []string{"from cryptography.hazmat.primitives.asymmetric import mlkem", "cryptography>=48", "PrivateKey.generate()", "liboqs-python"}},
			targetMLDSA:  {want: []string{"from cryptography.hazmat.primitives.asymmetric import mldsa", "cryptography>=48", "private_key.sign(message)"}},
			targetSLHDSA: {want: []string{`oqs.Signature("SLH_DSA_PURE_SHA2_128F")`, "liboqs-python"}, wantNot: []string{"hazmat"}},
		},
		"x.swift": {
			targetMLKEM:  {want: []string{".PrivateKey()", "try privateKey.publicKey.encapsulate()", "try privateKey.decapsulate(result.encapsulated)"}, wantNot: []string{"let (ciphertext, sharedSecret)"}},
			targetMLDSA:  {want: []string{"let signingKey = try MLDSA", "signingKey.signature(for: data)"}},
			targetSLHDSA: {want: []string{"no SLH-DSA", "liboqs", "SLH_DSA_PURE_SHA2_128F"}, wantNot: []string{"= try MLDSA", "import CryptoKit"}},
		},
		"x.rs": {
			targetMLKEM:  {want: []string{"Algorithm::MlKem", "kem.decapsulate(&sk, &ciphertext)"}},
			targetMLDSA:  {want: []string{"Algorithm::MlDsa"}},
			targetSLHDSA: {want: []string{"slh_dsa::{Sha2_128f, SigningKey}"}, wantNot: []string{"Algorithm::SlhDsa"}},
		},
		"x.c": {
			targetMLKEM:  {want: []string{"EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-", "EVP_PKEY_encapsulate("}},
			targetMLDSA:  {want: []string{"EVP_PKEY_CTX_new_from_name(NULL, \"ML-DSA-"}},
			targetSLHDSA: {want: []string{"EVP_PKEY_CTX_new_from_name(NULL, \"SLH-DSA-SHA2-128f\""}},
		},
		"x.rb": {
			targetMLDSA:  {want: []string{`OpenSSL::PKey.generate_key("ML-DSA-`, "key.sign(nil, message)"}},
			targetSLHDSA: {want: []string{`OpenSSL::PKey.generate_key("SLH-DSA-SHA2-128f")`}},
		},
		"x.php": {
			targetMLDSA: {want: []string{"openssl genpkey -algorithm ML-DSA-", "pkeyutl -sign"}},
			targetMLKEM: {want: []string{"openssl genpkey -algorithm ML-KEM-", "pkeyutl -encap"}},
		},
	}

	for _, target := range quantumTargets(t) {
		tf := targetFamily(target)
		classical, primitive := "RSA", "signature"
		if tf == targetMLKEM {
			classical, primitive = "ECDH", "key-exchange"
		}
		for path, byFamily := range rules {
			r, ok := byFamily[tf]
			t.Run(path+"/"+target, func(t *testing.T) {
				s := GenerateSnippet(path, classical, primitive, target)
				if s == nil {
					t.Fatalf("nil snippet for %s → %s", path, target)
				}
				if s.Before == "" || s.After == "" || s.Explanation == "" {
					t.Fatalf("incomplete snippet: %+v", s)
				}
				if !strings.Contains(s.After+s.Explanation, target) && tf != targetSLHDSA {
					t.Errorf("target %s not named in After/Explanation:\n%s", target, s.After)
				}
				if !ok {
					return
				}
				for _, w := range r.want {
					if !strings.Contains(s.After, w) {
						t.Errorf("After lacks %q:\n%s", w, s.After)
					}
				}
				for _, w := range r.wantNot {
					if strings.Contains(s.After, w) {
						t.Errorf("After must not contain %q:\n%s", w, s.After)
					}
				}
			})
		}
	}
}

// splitGoSnippet separates a Go snippet into its import declarations and its
// statements. Comment lines stay with whichever part they precede.
func splitGoSnippet(code string) (imports, body string) {
	lines := strings.Split(code, "\n")
	var imp, rest []string
	inBlock := false
	for _, l := range lines {
		trim := strings.TrimSpace(l)
		switch {
		case inBlock:
			imp = append(imp, l)
			if trim == ")" {
				inBlock = false
			}
		case strings.HasPrefix(trim, "import ("):
			imp = append(imp, l)
			inBlock = true
		case strings.HasPrefix(trim, "import "):
			imp = append(imp, l)
		default:
			rest = append(rest, l)
		}
	}
	return strings.Join(imp, "\n"), strings.Join(rest, "\n")
}

func wrapGoSnippet(code string) string {
	imports, body := splitGoSnippet(code)
	return "package snippet\n\n" + imports + "\n\nfunc migrate() error {\n" + body + "\nreturn nil\n}\n"
}

// TestGoSnippets_Parse checks that every Go Before and After block is
// syntactically valid Go once wrapped in a function.
func TestGoSnippets_Parse(t *testing.T) {
	cases := []struct{ classical, primitive, target string }{
		{"RSA", "signature", "ML-DSA-65"},
		{"ECDSA", "signature", "ML-DSA-87"},
		{"Ed25519", "signature", "ML-DSA-65"},
		{"SPHINCS+", "signature", "SLH-DSA-SHA2-128f"},
		{"RSA", "pke", "ML-KEM-768"},
		{"ECDH", "key-agree", "ML-KEM-768"},
		{"ECDH", "key-agree", "ML-KEM-1024"},
		{"X25519", "key-exchange", "ML-KEM-768"},
		{"ECDH", "key-agree", "ML-KEM-512"},
		{"DH", "key-agree", "ML-KEM-768"},
	}
	for _, tc := range cases {
		s := GenerateSnippet("x.go", tc.classical, tc.primitive, tc.target)
		if s == nil {
			t.Fatalf("nil snippet for %+v", tc)
		}
		for label, code := range map[string]string{"Before": s.Before, "After": s.After} {
			src := wrapGoSnippet(code)
			if _, err := parser.ParseFile(token.NewFileSet(), "snippet.go", src, parser.AllErrors); err != nil {
				t.Errorf("%s→%s %s does not parse: %v\n%s", tc.classical, tc.target, label, err, src)
			}
		}
	}
}

// TestGoSnippet_MLKEMTypeChecksAgainstStdlib type-checks the emitted
// crypto/mlkem code against the real standard library, so a renamed or
// misused API (wrong return order, missing error) fails the build here
// rather than in a user's editor.
func TestGoSnippet_MLKEMTypeChecksAgainstStdlib(t *testing.T) {
	for _, target := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		for _, classical := range []string{"ECDH", "X25519", "RSA"} {
			s := GenerateSnippet("x.go", classical, "key-exchange", target)
			if s == nil {
				t.Fatalf("nil snippet for %s", target)
			}
			src := wrapGoSnippet(s.After)
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "snippet.go", src, parser.AllErrors)
			if err != nil {
				t.Fatalf("%s: parse: %v\n%s", target, err, src)
			}
			var errs []string
			conf := types.Config{
				Importer: importer.ForCompiler(fset, "source", nil),
				Error: func(err error) {
					// The snippet declares values for the reader to use
					// (sharedKey, recovered); only real type errors count.
					if strings.Contains(err.Error(), "declared and not used") {
						return
					}
					errs = append(errs, err.Error())
				},
			}
			info := &types.Info{Defs: map[*ast.Ident]types.Object{}}
			_, _ = conf.Check("snippet", fset, []*ast.File{f}, info)
			if len(errs) > 0 {
				t.Errorf("%s (%s): type errors:\n%s\n%s", target, classical, strings.Join(errs, "\n"), src)
			}
			for _, name := range []string{"sharedKey", "ciphertext", "recovered"} {
				found := false
				for id, obj := range info.Defs {
					if id.Name == name && obj != nil && obj.Type().String() == "[]byte" {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: %s is not a []byte in the type-checked snippet", target, name)
				}
			}
		}
	}
}

func TestSSHSnippet_PrependsHybridKex(t *testing.T) {
	for _, path := range []string{"/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/etc/ssh/sshd_config.d/10-pqc.conf"} {
		s := GenerateSnippet(path, "ECDH", "key-exchange", "ML-KEM-768")
		if s == nil {
			t.Fatalf("%s: nil snippet", path)
		}
		for _, want := range []string{
			"KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
			"sshd -t",
			"OpenSSH 9.9+",
		} {
			if !strings.Contains(s.After, want) {
				t.Errorf("%s: After lacks %q:\n%s", path, want, s.After)
			}
		}
		// The un-suffixed sntrup name only exists from OpenSSH 9.9; claiming
		// 8.5+ for it was wrong.
		if strings.Contains(s.After, "sntrup761x25519-sha512: OpenSSH 8.5+") {
			t.Errorf("%s: After repeats the wrong 8.5+ claim for the un-suffixed name:\n%s", path, s.After)
		}
		for _, line := range strings.Split(s.After, "\n") {
			if strings.HasPrefix(line, "KexAlgorithms ") && !strings.HasPrefix(line, "KexAlgorithms ^") {
				t.Errorf("%s: KexAlgorithms must prepend with ^, got %q", path, line)
			}
		}
	}
}

func TestCertificateSnippets_KeepClassicalCertAndAddTarget(t *testing.T) {
	tests := []struct {
		path     string
		original []string // lines of Before that must survive in After
	}{
		{"/etc/nginx/nginx.conf", []string{
			"ssl_certificate     /etc/ssl/certs/server-rsa.crt;",
			"ssl_certificate_key /etc/ssl/private/server-rsa.key;",
		}},
		{"/etc/apache2/sites-enabled/site.conf", []string{
			"SSLCertificateFile    /etc/ssl/certs/server-rsa.crt",
			"SSLCertificateKeyFile /etc/ssl/private/server-rsa.key",
		}},
		{"/etc/haproxy/haproxy.cfg", []string{"crt /etc/haproxy/certs/server-rsa.pem"}},
	}
	for _, tc := range tests {
		for _, target := range []string{"ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f"} {
			s := GenerateSnippet(tc.path, "RSA", "signature", target)
			if s == nil {
				t.Fatalf("%s: nil snippet", tc.path)
			}
			for _, line := range tc.original {
				if !strings.Contains(s.Before, line) {
					t.Fatalf("%s: test setup: Before lacks %q", tc.path, line)
				}
				if !strings.Contains(s.After, line) {
					t.Errorf("%s → %s: After dropped the classical line %q:\n%s", tc.path, target, line, s.After)
				}
			}
			for _, want := range []string{
				"openssl genpkey -algorithm " + target,
				"openssl req -new -x509",
				"private PKI",
			} {
				if !strings.Contains(s.After, want) {
					t.Errorf("%s → %s: After lacks %q:\n%s", tc.path, target, want, s.After)
				}
			}
			if target != "ML-DSA-65" && strings.Contains(s.After+s.Explanation, "ML-DSA-65") {
				t.Errorf("%s → %s: snippet hardcodes ML-DSA-65:\n%s\n%s", tc.path, target, s.After, s.Explanation)
			}
			if !strings.Contains(s.Explanation, target) {
				t.Errorf("%s → %s: Explanation does not name the target: %s", tc.path, target, s.Explanation)
			}
		}
	}

	s := GenerateSnippet("/etc/apache2/sites-enabled/site.conf", "RSA", "signature", "ML-DSA-65")
	if strings.Contains(s.Before, "TLS curves") {
		t.Errorf("Apache certificate Before is labelled as TLS curves:\n%s", s.Before)
	}
}

// sourceExtensions returns every extension pkg/engines scans for a
// programming language. Build manifests and project files listed under a
// language (go.mod, pom.xml, *.csproj, Cargo.toml) are not source code.
func sourceExtensions() []string {
	langs := []string{
		"c", "cpp", "go", "java", "kotlin", "scala", "python", "ruby", "rust",
		"javascript", "typescript", "swift", "objc", "php", "csharp", "dotnet",
	}
	manifests := map[string]bool{
		".mod": true, ".sum": true, ".gradle": true, ".gradle.kts": true, ".xml": true,
		".toml": true, ".csproj": true, ".fsproj": true, ".vbproj": true, ".sln": true,
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range langs {
		for _, ext := range engines.LanguageExtensions[l] {
			if manifests[ext] || seen[ext] {
				continue
			}
			seen[ext] = true
			out = append(out, ext)
		}
	}
	sort.Strings(out)
	return out
}

func TestSnippetForEveryScannedSourceExtension(t *testing.T) {
	exts := sourceExtensions()
	if len(exts) < 30 {
		t.Fatalf("only %d source extensions enumerated from pkg/engines; table changed?", len(exts))
	}
	for _, ext := range exts {
		for _, tc := range []struct{ classical, primitive, target string }{
			{"RSA", "signature", "ML-DSA-65"},
			{"ECDH", "key-exchange", "ML-KEM-768"},
		} {
			s := GenerateSnippet("src/file"+ext, tc.classical, tc.primitive, tc.target)
			if s == nil {
				t.Errorf("no snippet for scanned extension %s (%s → %s)", ext, tc.classical, tc.target)
				continue
			}
			if s.Language == "config" {
				t.Errorf("source extension %s rendered a config snippet", ext)
			}
			if !strings.Contains(s.After, tc.target) && !strings.Contains(s.After, pycaClass(tc.target)) &&
				!strings.Contains(s.After, javaNamedParam(tc.target)) && !strings.Contains(s.After, toOQSVariant(tc.target)) &&
				!strings.Contains(s.After, csharpAlgorithmVariant(tc.target)) && !strings.Contains(s.After, nodeKeyType(tc.target)) &&
				!strings.Contains(s.After, "GenerateKey768") {
				t.Errorf("%s: After does not reference %s:\n%s", ext, tc.target, s.After)
			}
		}
	}
}

func TestBeforeBlockMatchesDetectedAlgorithm(t *testing.T) {
	tests := []struct {
		path, classical, primitive, target string
		want                               string
		wantNot                            []string
	}{
		{"x.go", "Ed25519", "signature", "ML-DSA-65", "ed25519", []string{"rsa", "RSA"}},
		{"x.py", "Ed25519", "signature", "ML-DSA-65", "Ed25519", []string{"rsa", "RSA"}},
		{"X.java", "Ed25519", "signature", "ML-DSA-65", "Ed25519", []string{"RSA"}},
		{"x.js", "Ed25519", "signature", "ML-DSA-65", "ed25519", []string{"RSA"}},
		{"x.rs", "Ed25519", "signature", "ML-DSA-65", "ed25519", []string{"Rsa", "rsa"}},
		{"x.cs", "Ed25519", "signature", "ML-DSA-65", "Ed25519", []string{"RSA"}}, // placeholder names it
		{"x.go", "ECDSA-P256", "signature", "ML-DSA-65", "ecdsa", []string{"rsa."}},
		{"x.go", "RSA-2048", "signature", "ML-DSA-65", "rsa.SignPKCS1v15", nil},
		{"x.go", "RSA", "pke", "ML-KEM-768", "rsa.EncryptOAEP", []string{"ecdh"}},
		{"x.py", "DH", "key-agree", "ML-KEM-768", "dh.generate_parameters", []string{"x25519", "X25519"}},
		{"X.java", "DH", "key-agree", "ML-KEM-768", `KeyAgreement.getInstance("DH")`, []string{"ECDH"}},
		{"x.go", "X25519", "key-exchange", "ML-KEM-768", "ecdh.X25519()", []string{"P256"}},
		{"x.go", "ECDH", "key-agree", "ML-KEM-768", `"crypto/ecdh"`, []string{"crypto/elliptic"}},
		{"x.go", "DH", "key-agree", "ML-KEM-768", "Diffie-Hellman", []string{"ecdh", "rsa"}},
		{"x.go", "Dilithium", "signature", "ML-DSA-65", "Dilithium", []string{"rsa"}},
	}
	for _, tc := range tests {
		s := GenerateSnippet(tc.path, tc.classical, tc.primitive, tc.target)
		if s == nil {
			t.Errorf("%s %s: nil snippet", tc.path, tc.classical)
			continue
		}
		if !strings.Contains(s.Before, tc.want) {
			t.Errorf("%s %s: Before lacks %q:\n%s", tc.path, tc.classical, tc.want, s.Before)
		}
		for _, w := range tc.wantNot {
			if strings.Contains(s.Before, w) {
				t.Errorf("%s %s: Before shows a different algorithm (%q):\n%s", tc.path, tc.classical, w, s.Before)
			}
		}
	}

	s := GenerateSnippet("x.go", "Ed25519", "signature", "ML-DSA-65")
	if !strings.Contains(s.Explanation, "Ed25519") || strings.Contains(s.Explanation, "RSA") {
		t.Errorf("Ed25519 explanation should name Ed25519, not RSA: %s", s.Explanation)
	}
}

func TestKEMExplanationsRecommendHybrid(t *testing.T) {
	for _, path := range []string{"x.go", "x.py", "X.java", "X.kt", "x.rs", "x.js", "x.ts", "x.c", "x.cpp", "x.cs", "x.swift", "x.php", "x.rb"} {
		s := GenerateSnippet(path, "ECDH", "key-exchange", "ML-KEM-768")
		if s == nil {
			t.Fatalf("%s: nil snippet", path)
		}
		for _, want := range []string{"X25519MLKEM768", "X-Wing"} {
			if !strings.Contains(s.Explanation, want) {
				t.Errorf("%s: KEM explanation lacks %q: %s", path, want, s.Explanation)
			}
		}
		sig := GenerateSnippet(path, "RSA", "signature", "ML-DSA-65")
		if sig != nil && strings.Contains(sig.Explanation, "X25519MLKEM768") {
			t.Errorf("%s: signature explanation carries the KEM hybrid note: %s", path, sig.Explanation)
		}
	}
	for _, path := range []string{"/etc/nginx/nginx.conf", "/etc/ssh/sshd_config", "infra/lb.tf", "app.yaml"} {
		s := GenerateSnippet(path, "ECDH", "key-exchange", "ML-KEM-768")
		if s == nil {
			t.Fatalf("%s: nil snippet", path)
		}
		if !strings.Contains(s.After+s.Explanation, "X25519MLKEM768") && !strings.Contains(s.After, "mlkem768x25519") {
			t.Errorf("%s: config KEM snippet lacks a hybrid group:\n%s\n%s", path, s.After, s.Explanation)
		}
	}
}

func TestTerraformSnippetDoesNotInventPolicyName(t *testing.T) {
	s := GenerateSnippet("infra/lb.tf", "ECDHE", "key-exchange", "ML-KEM-768")
	if s == nil || s.Language != "config" {
		t.Fatalf("want config snippet for .tf, got %+v", s)
	}
	if !strings.Contains(s.After, "describe-ssl-policies") || !strings.Contains(s.After, "ssl_policy") {
		t.Errorf("Terraform snippet should show how to list PQ policies:\n%s", s.After)
	}
	if strings.Contains(s.After, "ELBSecurityPolicy") {
		t.Errorf("Terraform After must not hardcode a policy name:\n%s", s.After)
	}
}
