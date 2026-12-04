package cbomkit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// loadBOM reads testdata/cbomkit-theia-1.1.2-dir.json: a CBOM in the shape
// cbomkit-theia v1.1.2 prints for `cbomkit-theia dir`, written from its
// source (scanner/x509, scanner/key, scanner/tls, scanner/plugins/*) — a
// CA-signed RSA certificate, a self-signed ECDSA certificate, an RSA private
// key and a generic API key from the secrets plugin, and an openssl.cnf.
func loadBOM(t *testing.T) rawBOM {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "cbomkit-theia-1.1.2-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	var bom rawBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	return bom
}

type got struct {
	File      string
	Line      int
	Name      string
	Primitive string
	KeySize   int
	Mode      string
	Curve     string
	RawID     string
}

func summarize(fs []findings.UnifiedFinding, root string) []got {
	var out []got
	for _, f := range fs {
		rel, _ := filepath.Rel(root, f.Location.File)
		g := got{File: filepath.ToSlash(rel), Line: f.Location.Line, RawID: f.RawIdentifier}
		if f.Algorithm != nil {
			g.Name, g.Primitive, g.KeySize = f.Algorithm.Name, f.Algorithm.Primitive, f.Algorithm.KeySize
			g.Mode, g.Curve = f.Algorithm.Mode, f.Algorithm.Curve
		}
		out = append(out, g)
	}
	return out
}

func TestNormalize_TheiaCBOM(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "work", "repo")
	fs := normalize(loadBOM(t), root)

	want := []got{
		// CA-signed RSA certificate: subject key + issuer signature. The
		// "RSA", "SHA256" and "RSA-2048" components that describe it are
		// not findings of their own.
		{File: "certs/server.pem", Line: 1, Name: "RSA", Primitive: "asymmetric", KeySize: 2048,
			RawID: `certificate cn="server.example.test" issuer="Example Test CA"`},
		{File: "certs/server.pem", Line: 1, Name: "SHA256-RSA", Primitive: "signature",
			RawID: `certificate-signature cn="server.example.test" issuer="Example Test CA"`},
		// Self-signed ECDSA certificate: the subject key only.
		{File: "certs/selfsigned.crt", Line: 1, Name: "ECDSA", Primitive: "signature", Curve: "P-256",
			RawID: `certificate cn="self.example.test" issuer="self.example.test"`},
		// Private key; its derived public key is the same asset. The
		// gitleaks "private-key" and "generic-api-key" rows are dropped.
		{File: "keys/id_rsa.pem", Line: 1, Name: "RSA", Primitive: "asymmetric", KeySize: 4096, RawID: "private-key"},
		// openssl.cnf cipher suite and protocol.
		{File: "etc/ssl/openssl.cnf", Name: "ECDHE", Primitive: "key-exchange", RawID: "algorithm:ECDHE"},
		{File: "etc/ssl/openssl.cnf", Name: "AES", Primitive: "symmetric", KeySize: 256, Mode: "GCM", RawID: "algorithm:AES256 GCM"},
		{File: "etc/ssl/openssl.cnf", Name: "SHA-384", Primitive: "hash", RawID: "algorithm:SHA384"},
		{File: "etc/ssl/openssl.cnf", Name: "ECDSA", Primitive: "signature", RawID: "algorithm:ECDSA"},
		{File: "etc/ssl/openssl.cnf", Name: "TLSv1.2", Primitive: "protocol", RawID: "protocol:TLSv1.2"},
	}
	if g := summarize(fs, root); !reflect.DeepEqual(g, want) {
		t.Errorf("findings mismatch\n got: %+v\nwant: %+v", g, want)
	}

	for _, f := range fs {
		if f.SourceEngine != "cbomkit-theia" {
			t.Errorf("SourceEngine = %q", f.SourceEngine)
		}
		if f.Confidence != findings.ConfidenceMedium || f.Reachable != findings.ReachableUnknown {
			t.Errorf("%s: confidence %q reachable %q", f.Algorithm.Name, f.Confidence, f.Reachable)
		}
	}
}

// The names the adapter emits must be ones the classifier knows.
func TestNormalize_Classification(t *testing.T) {
	fs := normalize(loadBOM(t), "/work/repo")
	wantRisk := map[string]quantum.Risk{
		"RSA":        quantum.RiskVulnerable,
		"SHA256-RSA": quantum.RiskVulnerable,
		"ECDSA":      quantum.RiskVulnerable,
		"ECDHE":      quantum.RiskVulnerable,
	}
	seen := map[string]bool{}
	for _, f := range fs {
		a := f.Algorithm
		c := quantum.ClassifyAlgorithm(a.Name, a.Primitive, a.KeySize)
		if want, ok := wantRisk[a.Name]; ok {
			seen[a.Name] = true
			if c.Risk != want {
				t.Errorf("%s (%s, %d): risk %q, want %q", a.Name, a.Primitive, a.KeySize, c.Risk, want)
			}
		}
		if (a.Name == "AES" || a.Name == "SHA-384") && c.Risk == quantum.RiskVulnerable {
			t.Errorf("%s classified quantum-vulnerable", a.Name)
		}
	}
	for name := range wantRisk {
		if !seen[name] {
			t.Errorf("no finding named %s", name)
		}
	}
}

func TestNormalize_SelfSignedBrokenDigestKeepsSignature(t *testing.T) {
	bom := rawBOM{Components: []rawComponent{
		{BOMRef: "sig", Name: "SHA1-RSA", CryptoProperties: &rawCryptoProp{AssetType: "algorithm", Algorithm: &rawAlgorithm{Primitive: "signature"}}},
		{BOMRef: "cert", Name: "old", CryptoProperties: &rawCryptoProp{AssetType: "certificate",
			Certificate: &rawCertificate{SubjectName: "old", IssuerName: "old", SignatureAlgorithmRef: "sig"}},
			Evidence: &rawEvidence{Occurrences: []rawOccurrence{{Location: "old.crt"}}}},
	}}
	fs := normalize(bom, "/r")
	if len(fs) != 1 || fs[0].Algorithm.Name != "SHA1-RSA" || fs[0].Algorithm.Primitive != "signature" {
		t.Fatalf("got %+v", summarize(fs, "/r"))
	}
}

func TestNormalize_Empty(t *testing.T) {
	if fs := normalize(rawBOM{}, "/r"); len(fs) != 0 {
		t.Errorf("got %d findings", len(fs))
	}
	// Components without cryptoProperties or evidence must not panic.
	bom := rawBOM{Components: []rawComponent{
		{Type: "file", Name: "openssl.cnf"},
		{Type: "cryptographic-asset", Name: "x"},
		{Name: "RSA-2048", CryptoProperties: &rawCryptoProp{AssetType: "related-crypto-material"}},
		{Name: "c", CryptoProperties: &rawCryptoProp{AssetType: "certificate"}},
	}}
	fs := normalize(bom, "/r")
	if len(fs) != 1 || fs[0].Location.File != "/r" || fs[0].Location.Line != 1 || fs[0].Algorithm.KeySize != 2048 {
		t.Errorf("got %+v", summarize(fs, "/r"))
	}
}

func TestKeyAlgorithm(t *testing.T) {
	size := 3072
	cases := []struct {
		name string
		size *int
		want findings.Algorithm
		ok   bool
	}{
		{"RSA-2048", nil, findings.Algorithm{Name: "RSA", Primitive: "asymmetric", KeySize: 2048}, true},
		{"RSA", &size, findings.Algorithm{Name: "RSA", Primitive: "asymmetric", KeySize: 3072}, true},
		{"ECDSA", nil, findings.Algorithm{Name: "ECDSA", Primitive: "signature"}, true},
		{"ED25519", nil, findings.Algorithm{Name: "Ed25519", Primitive: "signature"}, true},
		{"ECDH", nil, findings.Algorithm{Name: "ECDH", Primitive: "key-exchange"}, true},
		{"DSA", nil, findings.Algorithm{Name: "DSA", Primitive: "signature"}, true},
		{"ML-DSA-65", nil, findings.Algorithm{Name: "ML-DSA-65", Primitive: "signature"}, true},
		{"private-key", nil, findings.Algorithm{}, false},
		{"generic-api-key", nil, findings.Algorithm{}, false},
		{"jwt", nil, findings.Algorithm{}, false},
		{"rsa-private-key-rule", nil, findings.Algorithm{}, false},
	}
	for _, tc := range cases {
		c := &rawComponent{Name: tc.name, CryptoProperties: &rawCryptoProp{Material: &rawMaterial{Size: tc.size}}}
		alg, ok := keyAlgorithm(c)
		if ok != tc.ok || alg != tc.want {
			t.Errorf("keyAlgorithm(%q) = %+v, %v; want %+v, %v", tc.name, alg, ok, tc.want, tc.ok)
		}
	}
}

func TestAlgorithmOf_CipherSuiteNames(t *testing.T) {
	cases := []struct {
		name string
		want findings.Algorithm
		ok   bool
	}{
		{"AES128 GCM", findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 128, Mode: "GCM"}, true},
		{"AES256 CCM 8", findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 256, Mode: "CCM"}, true},
		{"CAMELLIA 256 CBC", findings.Algorithm{Name: "CAMELLIA", Primitive: "symmetric", KeySize: 256, Mode: "CBC"}, true},
		{"3DES EDE CBC", findings.Algorithm{Name: "3DES", Primitive: "symmetric", Mode: "CBC"}, true},
		{"RC4 128", findings.Algorithm{Name: "RC4", Primitive: "symmetric", KeySize: 128}, true},
		{"DES40 CBC", findings.Algorithm{Name: "DES", Primitive: "symmetric", KeySize: 40, Mode: "CBC"}, true},
		{"CHACHA20 POLY1305", findings.Algorithm{Name: "ChaCha20-Poly1305", Primitive: "symmetric", KeySize: 256}, true},
		{"SHA", findings.Algorithm{Name: "SHA-1", Primitive: "hash"}, true},
		{"SHA256", findings.Algorithm{Name: "SHA-256", Primitive: "hash"}, true},
		{"MD5", findings.Algorithm{Name: "MD5", Primitive: "hash"}, true},
		{"DHE", findings.Algorithm{Name: "DHE", Primitive: "key-exchange"}, true},
		{"DSS", findings.Algorithm{Name: "DSA", Primitive: "signature"}, true},
		{"RSA", findings.Algorithm{Name: "RSA"}, true},
		{"PSK", findings.Algorithm{}, false},
		{"NULL", findings.Algorithm{}, false},
		{"", findings.Algorithm{}, false},
	}
	for _, tc := range cases {
		c := &rawComponent{Name: tc.name, CryptoProperties: &rawCryptoProp{AssetType: "algorithm", Algorithm: &rawAlgorithm{}}}
		alg, ok := algorithmOf(c)
		if ok != tc.ok || alg != tc.want {
			t.Errorf("algorithmOf(%q) = %+v, %v; want %+v, %v", tc.name, alg, ok, tc.want, tc.ok)
		}
	}
}

func TestLocation(t *testing.T) {
	line := 7
	abs := filepath.Join(string(filepath.Separator), "elsewhere", "k.pem")
	cases := []struct {
		occ      []rawOccurrence
		wantFile string
		wantLine int
	}{
		{nil, "/r", 0},
		{[]rawOccurrence{{Location: "a/b.pem"}}, filepath.Join("/r", "a", "b.pem"), 0},
		{[]rawOccurrence{{Location: "a/b.pem", Line: &line}}, filepath.Join("/r", "a", "b.pem"), 7},
		{[]rawOccurrence{{Location: abs}}, abs, 0},
	}
	for _, tc := range cases {
		c := &rawComponent{Evidence: &rawEvidence{Occurrences: tc.occ}}
		file, ln := location(c, "/r")
		if file != tc.wantFile || ln != tc.wantLine {
			t.Errorf("location(%+v) = %q, %d; want %q, %d", tc.occ, file, ln, tc.wantFile, tc.wantLine)
		}
	}
}

func TestScanArgs(t *testing.T) {
	want := []string{"dir", "--log-level", "error", "--", "/some/dir"}
	if g := scanArgs("/some/dir"); !reflect.DeepEqual(g, want) {
		t.Errorf("scanArgs = %v, want %v", g, want)
	}
}

func TestFindBinary_NotFound(t *testing.T) {
	e := &Engine{}
	if got := e.findBinary([]string{"/nonexistent/path"}); got != "" {
		t.Errorf("findBinary() = %q, want empty", got)
	}
}

func TestEngineMetadata(t *testing.T) {
	e := &Engine{}
	if e.Name() != "cbomkit-theia" {
		t.Errorf("Name() = %q", e.Name())
	}
	if e.Tier() != engines.Tier3SCA {
		t.Errorf("Tier() = %v", e.Tier())
	}
	if e.Available() {
		t.Error("Available() should be false with no binary")
	}
	if langs := e.SupportedLanguages(); len(langs) != 1 || langs[0] != "(artifacts)" {
		t.Errorf("SupportedLanguages() = %v", langs)
	}
}

func TestScan_NotAvailable(t *testing.T) {
	e := &Engine{}
	if _, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: "/tmp"}); err == nil {
		t.Error("expected error when binary not available")
	}
}

// cbomkit-theia gives openssl.cnf components no line, so two AES suites in
// one file share file:line. Both key sizes must survive the adapter (found
// against the real v1.1.2 binary: AES256 GCM was dropped behind AES128 GCM).
func TestNormalize_SameLineDifferentKeySizesKept(t *testing.T) {
	occ := &rawEvidence{Occurrences: []rawOccurrence{{Location: "/r/etc/ssl/openssl.cnf"}}}
	alg := &rawCryptoProp{AssetType: "algorithm"}
	bom := rawBOM{Components: []rawComponent{
		{Type: "cryptographic-asset", Name: "AES128 GCM", CryptoProperties: alg, Evidence: occ},
		{Type: "cryptographic-asset", Name: "AES256 GCM", CryptoProperties: alg, Evidence: occ},
		{Type: "cryptographic-asset", Name: "AES256 GCM", CryptoProperties: alg, Evidence: occ},
	}}
	sizes := map[int]int{}
	for _, f := range normalize(bom, "/r") {
		if f.Algorithm != nil && f.Algorithm.Name == "AES" && f.Algorithm.Mode == "GCM" {
			sizes[f.Algorithm.KeySize]++
		}
	}
	if sizes[128] != 1 || sizes[256] != 1 || len(sizes) != 2 {
		t.Errorf("AES-GCM key sizes = %v, want one each of 128 and 256", sizes)
	}
}
