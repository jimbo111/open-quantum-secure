package cryptodeps

// End-to-end test against a real cryptodeps binary on PATH (verified with
// cryptodeps 1.3.1). Opt-in via OQS_CRYPTODEPS_E2E=1; skipped otherwise, so
// machines without cryptodeps are unaffected. Pins the whole adapter: the
// v1.x command line, the projects[].dependencies[].analysis.crypto[] JSON,
// and the mapping to UnifiedFindings.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestE2E_RealCryptodeps(t *testing.T) {
	if os.Getenv("OQS_CRYPTODEPS_E2E") == "" {
		t.Skip("set OQS_CRYPTODEPS_E2E=1 to run")
	}
	e := New()
	if !e.Available() {
		t.Fatal("cryptodeps not on PATH")
	}
	if v := e.Version(); !strings.Contains(v, "cryptodeps") {
		t.Errorf("Version() = %q, want the `cryptodeps version` banner", v)
	}

	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go/go.mod": `module example.com/fx

go 1.22

require (
	github.com/golang-jwt/jwt/v5 v5.2.1
	golang.org/x/crypto v0.31.0
)
`,
		"go/main.go": `package main

import (
	"fmt"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

func main() {
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"a": 1})
	s, _ := tok.SignedString([]byte("k"))
	h, _ := bcrypt.GenerateFromPassword([]byte("p"), 10)
	fmt.Println(s, h)
}
`,
		"node/package.json": `{
  "name": "fx",
  "version": "1.0.0",
  "dependencies": {
    "jsonwebtoken": "9.0.2",
    "left-pad": "1.3.0",
    "node-forge": "1.3.1"
  }
}
`,
		"py/requirements.txt": "cryptography==42.0.5\nrequests==2.31.0\npyjwt==2.8.0\n",
		"java/pom.xml": `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>x</groupId>
  <artifactId>fx</artifactId>
  <version>1</version>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.78</version>
    </dependency>
  </dependencies>
</project>
`,
	})

	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, f := range res {
		alg, prim := "-", ""
		if f.Algorithm != nil {
			alg, prim = f.Algorithm.Name, f.Algorithm.Primitive
		}
		rel, _ := filepath.Rel(dir, f.Location.File)
		t.Logf("%-22s L%-3d %-34s alg=%-18s prim=%-12s reach=%-7s raw=%s",
			rel, f.Location.Line, f.Dependency.Library, alg, prim, f.Reachable, f.RawIdentifier)
	}

	type want struct {
		manifest string // relative to the scan root
		line     int
		library  string
		alg      string // "" = the dependency finding itself
		prim     string
		reach    findings.Reachability
		rawID    string
	}
	wants := []want{
		// Dependency findings carry a PURL so syft/cdxgen can corroborate them.
		{"go/go.mod", 7, "golang.org/x/crypto", "", "", findings.ReachableUnknown, "pkg:golang/golang.org/x/crypto@v0.31.0"},
		{"node/package.json", 7, "node-forge", "", "", findings.ReachableUnknown, "pkg:npm/node-forge@1.3.1"},
		{"py/requirements.txt", 1, "cryptography", "", "", findings.ReachableUnknown, "pkg:pypi/cryptography@42.0.5"},
		{"java/pom.xml", 9, "org.bouncycastle:bcprov-jdk18on", "", "", findings.ReachableUnknown, "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"},

		// Go: cryptodeps' call-graph pass tells called from merely available.
		{"go/go.mod", 6, "github.com/golang-jwt/jwt/v5", "HS256", "mac", findings.ReachableYes, "HS256"},
		{"go/go.mod", 6, "github.com/golang-jwt/jwt/v5", "RS256", "signature", findings.ReachableNo, "RS256"},
		{"go/go.mod", 6, "github.com/golang-jwt/jwt/v5", "ES256", "signature", findings.ReachableNo, "ES256"},
		{"go/go.mod", 7, "golang.org/x/crypto", "bcrypt", "hash", findings.ReachableYes, "bcrypt"},
		{"go/go.mod", 7, "golang.org/x/crypto", "X25519", "key-exchange", findings.ReachableNo, "X25519"},

		// npm / PyPI / Maven: database lookups, reachability not analyzed.
		{"node/package.json", 5, "jsonwebtoken", "RS256", "signature", findings.ReachableUnknown, "RS256"},
		{"node/package.json", 5, "jsonwebtoken", "HS256", "mac", findings.ReachableUnknown, "HS256"},
		{"node/package.json", 7, "node-forge", "RSA", "asymmetric", findings.ReachableUnknown, "RSA"},
		{"node/package.json", 7, "node-forge", "3DES", "symmetric", findings.ReachableUnknown, "3DES"},
		{"node/package.json", 7, "node-forge", "MD5", "hash", findings.ReachableUnknown, "MD5"},
		{"py/requirements.txt", 1, "cryptography", "RSA", "asymmetric", findings.ReachableUnknown, "RSA"},
		{"py/requirements.txt", 1, "cryptography", "Ed25519", "signature", findings.ReachableUnknown, "Ed25519"},
		{"py/requirements.txt", 3, "pyjwt", "ES256", "signature", findings.ReachableUnknown, "ES256"},
		{"java/pom.xml", 9, "org.bouncycastle:bcprov-jdk18on", "ECDSA", "signature", findings.ReachableUnknown, "ECDSA"},
		{"java/pom.xml", 9, "org.bouncycastle:bcprov-jdk18on", "ML-KEM", "key-exchange", findings.ReachableUnknown, "ML-KEM"},
		{"java/pom.xml", 9, "org.bouncycastle:bcprov-jdk18on", "AES", "symmetric", findings.ReachableUnknown, "AES"},
	}
	for _, w := range wants {
		var got *findings.UnifiedFinding
		if w.alg == "" {
			got = findDep(res, w.library)
		} else {
			got = find(res, w.library, w.alg)
		}
		label := w.library + " / " + w.alg
		if got == nil {
			t.Errorf("%s: finding missing", label)
			continue
		}
		if wantFile := filepath.Join(dir, filepath.FromSlash(w.manifest)); got.Location.File != wantFile {
			t.Errorf("%s: file = %q, want %q", label, got.Location.File, wantFile)
		}
		if got.Location.Line != w.line {
			t.Errorf("%s: line = %d, want %d", label, got.Location.Line, w.line)
		}
		if w.alg != "" && got.Algorithm.Primitive != w.prim {
			t.Errorf("%s: primitive = %q, want %q", label, got.Algorithm.Primitive, w.prim)
		}
		if got.Reachable != w.reach {
			t.Errorf("%s: reachable = %q, want %q", label, got.Reachable, w.reach)
		}
		if got.RawIdentifier != w.rawID {
			t.Errorf("%s: rawIdentifier = %q, want %q", label, got.RawIdentifier, w.rawID)
		}
		if got.SourceEngine != "cryptodeps" {
			t.Errorf("%s: sourceEngine = %q", label, got.SourceEngine)
		}
	}

	// Dependencies the database knows no cryptography for are not findings.
	for _, lib := range []string{"left-pad", "requests"} {
		for _, f := range res {
			if f.Dependency != nil && f.Dependency.Library == lib {
				t.Errorf("unexpected finding for %q: %+v", lib, f)
			}
		}
	}
}

// A tree with no manifest makes cryptodeps exit 2; the adapter reports that
// as "nothing found", not as an engine failure.
func TestE2E_RealCryptodeps_NoManifest(t *testing.T) {
	if os.Getenv("OQS_CRYPTODEPS_E2E") == "" {
		t.Skip("set OQS_CRYPTODEPS_E2E=1 to run")
	}
	e := New()
	if !e.Available() {
		t.Fatal("cryptodeps not on PATH")
	}
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"main.c": "int main(void) { return 0; }\n"})
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res) != 0 {
		t.Errorf("expected no findings, got %d", len(res))
	}
}
