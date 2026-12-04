package cryptodeps

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// entry builds one dependency with the given usages.
func entry(eco, name, version string, line int, usages ...rawCryptoUsage) rawEntry {
	e := rawEntry{Dependency: rawDependency{Name: name, Version: version, Ecosystem: eco, Line: line}}
	if usages != nil {
		e.Analysis = &rawAnalysis{Crypto: usages}
	}
	return e
}

func project(manifest, eco string, entries ...rawEntry) rawOutput {
	return rawOutput{Projects: []rawProject{{Manifest: manifest, Ecosystem: eco, Dependencies: entries}}}
}

// find returns the algorithm finding for alg provided by library, or nil.
func find(fs []findings.UnifiedFinding, library, alg string) *findings.UnifiedFinding {
	for i := range fs {
		f := &fs[i]
		if f.Algorithm != nil && f.Algorithm.Name == alg && f.Dependency != nil && f.Dependency.Library == library {
			return f
		}
	}
	return nil
}

// findDep returns the dependency-only finding for library, or nil.
func findDep(fs []findings.UnifiedFinding, library string) *findings.UnifiedFinding {
	for i := range fs {
		f := &fs[i]
		if f.Algorithm == nil && f.Dependency != nil && f.Dependency.Library == library {
			return f
		}
	}
	return nil
}

// TestNormalize_RealV131Output parses output recorded from cryptodeps 1.3.1
// (`analyze --format json --fail-on none --offline` over a go.mod, pom.xml,
// package.json and requirements.txt; only the scan root was rewritten).
func TestNormalize_RealV131Output(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "cryptodeps-1.3.1-analyze.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw rawOutput
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := normalize(raw, "/work/fx")

	// 9 dependencies with crypto (left-pad and requests have none) + 47 usages.
	if len(got) != 9+47 {
		t.Fatalf("findings = %d, want %d", len(got), 9+47)
	}
	for _, lib := range []string{"left-pad", "requests"} {
		if findDep(got, lib) != nil {
			t.Errorf("dependency %q has no known crypto and must not be reported", lib)
		}
	}

	type want struct {
		lib, alg, prim, file string
		line                 int
		reach                findings.Reachability
	}
	for _, w := range []want{
		// Go: call-graph analysis ran, so reachability is known.
		{"golang.org/x/crypto", "Ed25519", "signature", "/work/fx/go/go.mod", 7, findings.ReachableYes},
		{"golang.org/x/crypto", "X25519", "key-exchange", "/work/fx/go/go.mod", 7, findings.ReachableNo},
		{"golang.org/x/crypto", "bcrypt", "hash", "/work/fx/go/go.mod", 7, findings.ReachableYes},
		{"github.com/golang-jwt/jwt/v5", "RS256", "signature", "/work/fx/go/go.mod", 6, findings.ReachableNo},
		// HS256 is an HMAC: cryptodeps says "signature", we must not.
		{"github.com/golang-jwt/jwt/v5", "HS256", "mac", "/work/fx/go/go.mod", 6, findings.ReachableYes},
		// Other ecosystems: no call graph, reachability unknown.
		{"org.bouncycastle:bcprov-jdk18on", "RSA", "asymmetric", "/work/fx/java/pom.xml", 2, findings.ReachableUnknown},
		{"org.bouncycastle:bcprov-jdk18on", "AES", "symmetric", "/work/fx/java/pom.xml", 2, findings.ReachableUnknown},
		{"org.bouncycastle:bcprov-jdk18on", "ML-KEM", "key-exchange", "/work/fx/java/pom.xml", 2, findings.ReachableUnknown},
		{"node-forge", "3DES", "symmetric", "/work/fx/node/package.json", 1, findings.ReachableUnknown},
		{"node-forge", "MD5", "hash", "/work/fx/node/package.json", 1, findings.ReachableUnknown},
		{"jsonwebtoken", "ES256", "signature", "/work/fx/node/package.json", 1, findings.ReachableUnknown},
		{"cryptography", "ECDSA", "signature", "/work/fx/py/requirements.txt", 1, findings.ReachableUnknown},
		{"pyjwt", "HS256", "mac", "/work/fx/py/requirements.txt", 2, findings.ReachableUnknown},
	} {
		f := find(got, w.lib, w.alg)
		if f == nil {
			t.Errorf("%s / %s: finding missing", w.lib, w.alg)
			continue
		}
		if f.Algorithm.Primitive != w.prim {
			t.Errorf("%s / %s: primitive = %q, want %q", w.lib, w.alg, f.Algorithm.Primitive, w.prim)
		}
		if f.Location.File != w.file || f.Location.Line != w.line {
			t.Errorf("%s / %s: location = %s:%d, want %s:%d", w.lib, w.alg, f.Location.File, f.Location.Line, w.file, w.line)
		}
		if f.Reachable != w.reach {
			t.Errorf("%s / %s: reachable = %q, want %q", w.lib, w.alg, f.Reachable, w.reach)
		}
		if f.SourceEngine != "cryptodeps" || f.RawIdentifier != w.alg || f.Confidence != findings.ConfidenceMedium {
			t.Errorf("%s / %s: engine=%q rawID=%q confidence=%q", w.lib, w.alg, f.SourceEngine, f.RawIdentifier, f.Confidence)
		}
	}

	for lib, wantID := range map[string]string{
		"golang.org/x/crypto":             "pkg:golang/golang.org/x/crypto@v0.31.0",
		"org.bouncycastle:bcprov-jdk18on": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78",
		"node-forge":                      "pkg:npm/node-forge@1.3.1",
		"cryptography":                    "pkg:pypi/cryptography@42.0.5",
	} {
		d := findDep(got, lib)
		if d == nil {
			t.Errorf("dependency finding for %q missing", lib)
			continue
		}
		if d.RawIdentifier != wantID {
			t.Errorf("%s: RawIdentifier = %q, want %q", lib, d.RawIdentifier, wantID)
		}
	}
}

// The dependency finding must share a DedupeKey with the same package as
// syft/cdxgen report it (PURL in RawIdentifier, any file).
func TestNormalize_DependencyDedupesWithSBOMEngines(t *testing.T) {
	got := normalize(project("/p/package.json", "npm",
		entry("npm", "@noble/curves", "1.4.0", 3, rawCryptoUsage{Algorithm: "ECDSA", Type: "signature"})), "/p")
	dep := findDep(got, "@noble/curves")
	if dep == nil {
		t.Fatal("dependency finding missing")
	}
	syft := findings.UnifiedFinding{
		Location:      findings.Location{File: "/p"},
		RawIdentifier: "pkg:npm/%40noble/curves@1.4.0?foo=bar",
		Dependency:    &findings.Dependency{Library: "@noble/curves", Version: "1.4.0"},
		SourceEngine:  "syft",
	}
	if dep.DedupeKey() != syft.DedupeKey() {
		t.Errorf("DedupeKey mismatch: cryptodeps %q vs syft %q", dep.DedupeKey(), syft.DedupeKey())
	}
}

func TestNormalize_SkipsDependenciesWithoutCrypto(t *testing.T) {
	got := normalize(project("/p/go.mod", "go",
		entry("go", "example.com/nocrypto", "v1.0.0", 5),
		rawEntry{Dependency: rawDependency{Name: "example.com/empty", Version: "v1"}, Analysis: &rawAnalysis{}},
		entry("go", "", "v1", 6, rawCryptoUsage{Algorithm: "RSA"}),
	), "/p")
	if len(got) != 0 {
		t.Errorf("expected no findings, got %d: %+v", len(got), got)
	}
}

func TestNormalize_EmptyAlgorithmSkipped(t *testing.T) {
	got := normalize(project("/p/go.mod", "go",
		entry("go", "lib", "v1.0.0", 4, rawCryptoUsage{Algorithm: ""}, rawCryptoUsage{Algorithm: "RSA", Type: "encryption"})), "/p")
	if len(got) != 2 {
		t.Fatalf("expected dep + 1 algorithm finding, got %d", len(got))
	}
	if got[1].Algorithm == nil || got[1].Algorithm.Name != "RSA" {
		t.Errorf("expected RSA finding, got %+v", got[1].Algorithm)
	}
}

func TestNormalize_Empty(t *testing.T) {
	if got := normalize(rawOutput{}, "/p"); len(got) != 0 {
		t.Errorf("expected no findings, got %d", len(got))
	}
}

func TestNormalize_MissingManifestFallsBackToTarget(t *testing.T) {
	got := normalize(project("", "go",
		entry("", "lib", "", 0, rawCryptoUsage{Algorithm: "RSA"})), "/my/project")
	if len(got) != 2 {
		t.Fatalf("got %d findings", len(got))
	}
	if got[0].Location.File != "/my/project" {
		t.Errorf("File = %q, want target path", got[0].Location.File)
	}
	// Ecosystem falls back to the project's; no version -> no "@".
	if got[0].RawIdentifier != "pkg:golang/lib" {
		t.Errorf("RawIdentifier = %q", got[0].RawIdentifier)
	}
}

// Same library at two versions must not collapse into one finding.
func TestNormalize_DifferentVersionsStayDistinct(t *testing.T) {
	got := normalize(rawOutput{Projects: []rawProject{
		{Manifest: "/p/a/go.mod", Ecosystem: "go", Dependencies: []rawEntry{entry("go", "lib", "v1.0.0", 3, rawCryptoUsage{Algorithm: "RSA"})}},
		{Manifest: "/p/b/go.mod", Ecosystem: "go", Dependencies: []rawEntry{entry("go", "lib", "v2.0.0", 3, rawCryptoUsage{Algorithm: "RSA"})}},
	}}, "/p")
	if len(got) != 4 {
		t.Fatalf("got %d findings, want 4", len(got))
	}
	keys := map[string]bool{}
	for _, f := range got {
		keys[f.DedupeKey()] = true
	}
	if len(keys) != 4 {
		t.Errorf("DedupeKey collision: %d distinct keys for 4 findings", len(keys))
	}
}

// The upstream quantumRisk/severity are not forwarded: classification is
// pkg/quantum's job.
func TestNormalize_DoesNotPreclassify(t *testing.T) {
	var raw rawOutput
	doc := `{"projects":[{"manifest":"/p/go.mod","ecosystem":"go","dependencies":[{"dependency":{"name":"lib","version":"v1","ecosystem":"go","line":2},
	  "analysis":{"crypto":[{"algorithm":"ML-KEM","type":"key-exchange","quantumRisk":"SAFE","severity":"INFO"}]}}]}]}`
	if err := json.Unmarshal([]byte(doc), &raw); err != nil {
		t.Fatal(err)
	}
	got := normalize(raw, "/p")
	if len(got) != 2 {
		t.Fatalf("got %d findings", len(got))
	}
	if got[1].QuantumRisk != "" || got[1].Severity != "" {
		t.Errorf("risk/severity set by adapter: %q / %q", got[1].QuantumRisk, got[1].Severity)
	}
}

func TestPackageID(t *testing.T) {
	for _, tc := range []struct{ eco, name, version, want string }{
		{"go", "golang.org/x/crypto", "v0.31.0", "pkg:golang/golang.org/x/crypto@v0.31.0"},
		{"npm", "jsonwebtoken", "9.0.2", "pkg:npm/jsonwebtoken@9.0.2"},
		{"npm", "@noble/curves", "1.4.0", "pkg:npm/%40noble/curves@1.4.0"},
		{"pypi", "cryptography", "42.0.5", "pkg:pypi/cryptography@42.0.5"},
		{"maven", "org.bouncycastle:bcprov-jdk18on", "1.78", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"},
		{"maven", "org.bouncycastle:bcprov-jdk18on", "", "pkg:maven/org.bouncycastle/bcprov-jdk18on"},
		{"cargo", "ring", "0.17", "ring@0.17"},
		{"", "lib", "", "lib"},
	} {
		if got := packageID(tc.eco, tc.name, tc.version); got != tc.want {
			t.Errorf("packageID(%q,%q,%q) = %q, want %q", tc.eco, tc.name, tc.version, got, tc.want)
		}
	}
}

func TestPrimitiveFrom(t *testing.T) {
	for _, tc := range []struct{ typ, alg, want string }{
		{"signature", "RS256", "signature"},
		{"signature", "Ed25519", "signature"},
		{"signature", "HS256", "mac"},
		{"signature", "HS512", "mac"},
		{"signature", "HMAC-SHA256", "mac"},
		{"encryption", "RSA", "asymmetric"},
		{"encryption", "RSA-OAEP", "asymmetric"},
		{"encryption", "AES", "symmetric"},
		{"encryption", "ChaCha20-Poly1305", "symmetric"},
		{"encryption", "3DES", "symmetric"},
		{"hash", "SHA-256", "hash"},
		{"key-exchange", "X25519", "key-exchange"},
		{"KEY-EXCHANGE", "ML-KEM", "key-exchange"},
		{"", "RSA", ""},
		{"something-new", "RSA", ""},
	} {
		if got := primitiveFrom(tc.typ, tc.alg); got != tc.want {
			t.Errorf("primitiveFrom(%q,%q) = %q, want %q", tc.typ, tc.alg, got, tc.want)
		}
	}
}

func TestReachabilityFrom(t *testing.T) {
	for in, want := range map[string]findings.Reachability{
		"CONFIRMED": findings.ReachableYes,
		"REACHABLE": findings.ReachableYes,
		"confirmed": findings.ReachableYes,
		"AVAILABLE": findings.ReachableNo,
		"UNKNOWN":   findings.ReachableUnknown,
		"":          findings.ReachableUnknown,
		"bogus":     findings.ReachableUnknown,
	} {
		if got := reachabilityFrom(in); got != want {
			t.Errorf("reachabilityFrom(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestConfidenceFrom(t *testing.T) {
	for _, tc := range []struct {
		basis, conf string
		want        findings.Confidence
	}{
		{"verified", "verified", findings.ConfidenceMedium},
		{"source", "high", findings.ConfidenceMedium},
		{"", "", findings.ConfidenceMedium},
		{"inferred", "high", findings.ConfidenceLow},
		{"source", "low", findings.ConfidenceLow},
	} {
		if got := confidenceFrom(rawCryptoUsage{Basis: tc.basis, Confidence: tc.conf}); got != tc.want {
			t.Errorf("confidenceFrom(basis=%q, confidence=%q) = %q, want %q", tc.basis, tc.conf, got, tc.want)
		}
	}
}

// cryptodeps 1.x takes the target as a positional argument; `--path` and
// `--output` (what this adapter passed before) are unknown flags there.
func TestScanArgs(t *testing.T) {
	got := scanArgs("/some/dir")
	want := []string{"analyze", "--format", "json", "--fail-on", "none", "--offline", "--", "/some/dir"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("scanArgs = %v, want %v", got, want)
	}
}

func TestFindBinary_NotFound(t *testing.T) {
	e := &Engine{}
	if got := e.findBinary([]string{t.TempDir()}); got != "" && filepath.Base(got) != "cryptodeps" {
		t.Errorf("findBinary = %q", got)
	}
}

func TestAvailable(t *testing.T) {
	if (&Engine{}).Available() {
		t.Error("Available() = true with no binary")
	}
	if !(&Engine{binaryPath: "/usr/local/bin/cryptodeps"}).Available() {
		t.Error("Available() = false with a binary path")
	}
}

func TestEngineMetadata(t *testing.T) {
	e := &Engine{}
	if e.Name() != "cryptodeps" {
		t.Errorf("Name() = %q", e.Name())
	}
	if e.Tier() != engines.Tier3SCA {
		t.Errorf("Tier() = %v", e.Tier())
	}
	langs := map[string]bool{}
	for _, l := range e.SupportedLanguages() {
		langs[l] = true
	}
	for _, l := range []string{"go", "java", "python", "javascript"} {
		if !langs[l] {
			t.Errorf("SupportedLanguages() missing %q", l)
		}
	}
	// cryptodeps 1.x has no parser for these manifests.
	for _, l := range []string{"rust", "ruby", "dotnet", "php"} {
		if langs[l] {
			t.Errorf("SupportedLanguages() lists %q, which cryptodeps 1.x cannot read", l)
		}
	}
}

func TestScan_NotAvailable(t *testing.T) {
	e := &Engine{binaryPath: ""}
	if _, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: "/tmp"}); err == nil {
		t.Fatal("expected error when engine is not available")
	}
}

// TestScan_ContextCancelledPropagates verifies that Scan returns the context
// error (not a JSON parse error or nil) when the context is cancelled.
func TestScan_ContextCancelledPropagates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	e := &Engine{binaryPath: writeFakeBin(t, "cryptodeps", "sleep 10")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := e.Scan(ctx, engines.ScanOptions{TargetPath: t.TempDir()})
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected context cancellation error, got: %v", err)
	}
}
