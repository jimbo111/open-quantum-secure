package gobinary

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// asymProg uses RSA, ECDSA and ML-KEM-768 from the standard library only, so
// nothing about it appears in the build information's module list.
const asymProg = `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

func main() {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		panic(err)
	}
	fmt.Println(rk.N.BitLen(), ek.X.BitLen(), len(dk.Bytes()))
}
`

// goBuild compiles src into dir/name with the given extra build flags and
// environment. The test is skipped when no Go toolchain is available.
func goBuild(t *testing.T, src, name string, flags []string, env ...string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	bin := filepath.Join(dir, name)
	args := append([]string{"build"}, flags...)
	args = append(args, "-o", bin, srcPath)
	cmd := exec.Command("go", args...)
	// Build outside the repository module, and without any -modfile
	// override from GOFLAGS, so this is a plain single-file program.
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
	cmd.Env = append(cmd.Env, env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return bin
}

func algSet(fds []findings.UnifiedFinding) map[string]findings.UnifiedFinding {
	out := make(map[string]findings.UnifiedFinding)
	for _, f := range fds {
		if f.Algorithm != nil {
			out[f.Algorithm.Name] = f
		}
	}
	return out
}

// Standard-library RSA, ECDSA and ML-KEM must be found in every form a Go
// binary ships in: ELF, stripped ELF, Windows PE and Mach-O.
func TestScan_StdlibAsymmetricCrypto(t *testing.T) {
	builds := []struct {
		name  string
		out   string
		flags []string
		env   []string
	}{
		{"elf", "app", nil, []string{"GOOS=linux", "GOARCH=amd64"}},
		{"elf stripped", "app", []string{"-ldflags=-s -w"}, []string{"GOOS=linux", "GOARCH=amd64"}},
		{"elf arm64", "app", nil, []string{"GOOS=linux", "GOARCH=arm64"}},
		{"windows pe", "app.exe", nil, []string{"GOOS=windows", "GOARCH=amd64"}},
		{"windows pe stripped", "app.exe", []string{"-ldflags=-s -w"}, []string{"GOOS=windows", "GOARCH=amd64"}},
		{"macho", "app", nil, []string{"GOOS=darwin", "GOARCH=arm64"}},
	}
	for _, b := range builds {
		t.Run(b.name, func(t *testing.T) {
			bin := goBuild(t, asymProg, b.out, b.flags, b.env...)
			fds, err := Scan(context.Background(), bin)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			got := algSet(fds)
			want := map[string]string{"RSA": "pke", "ECDSA": "signature", "ML-KEM-768": "kem"}
			for alg, prim := range want {
				f, ok := got[alg]
				if !ok {
					t.Errorf("missing %s; got %v", alg, keys(got))
					continue
				}
				if f.Algorithm.Primitive != prim {
					t.Errorf("%s primitive = %q, want %q", alg, f.Algorithm.Primitive, prim)
				}
				if f.Location.ArtifactType != "go-binary" || f.Confidence != findings.ConfidenceMedium {
					t.Errorf("%s: ArtifactType=%q Confidence=%q", alg, f.Location.ArtifactType, f.Confidence)
				}
				if !strings.Contains(f.RawIdentifier, "/") {
					t.Errorf("%s: RawIdentifier %q should name the linked function", alg, f.RawIdentifier)
				}
			}
			// The program never touches ML-KEM-1024 or TLS.
			for _, alg := range []string{"ML-KEM-1024", "TLS", "X25519MLKEM768", "ML-KEM"} {
				if _, ok := got[alg]; ok {
					t.Errorf("unexpected %s finding (%s)", alg, got[alg].RawIdentifier)
				}
			}
		})
	}
}

// A binary that uses only AES and the CSPRNG links no public-key code and
// must not be reported as using any.
func TestScan_SymmetricOnlyBinary_NoAsymmetricFindings(t *testing.T) {
	bin := buildTestBinary(t)
	fds, err := Scan(context.Background(), bin)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	got := algSet(fds)
	for _, alg := range []string{"RSA", "ECDSA", "ECDH", "Ed25519", "ML-KEM-768", "ML-KEM-1024", "TLS", "X25519MLKEM768"} {
		if f, ok := got[alg]; ok {
			t.Errorf("unexpected %s finding from %s", alg, f.RawIdentifier)
		}
	}
}

// crypto/tls on Go 1.24+ offers X25519MLKEM768 by default.
func TestScan_TLSClientReportsHybridKeyExchange(t *testing.T) {
	const prog = `package main

import (
	"crypto/tls"
	"fmt"
)

func main() {
	conn, err := tls.Dial("tcp", "127.0.0.1:1", &tls.Config{})
	fmt.Println(conn, err)
}
`
	bin := goBuild(t, prog, "tlsapp", []string{"-ldflags=-s -w"})
	fds, err := Scan(context.Background(), bin)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	got := algSet(fds)
	for _, alg := range []string{"TLS", "RSA", "ECDSA", "ECDH", "ML-KEM-768"} {
		if _, ok := got[alg]; !ok {
			t.Errorf("missing %s; got %v", alg, keys(got))
		}
	}
	// The toolchain running this test is the one that built the binary.
	info := goBuildVersion(t, bin)
	_, hybrid := got["X25519MLKEM768"]
	if want := goMinorVersion(info) >= 24; hybrid != want {
		t.Errorf("X25519MLKEM768 reported = %v, want %v for %s", hybrid, want, info)
	}
	if f, ok := got["X25519MLKEM768"]; ok && f.Algorithm.Primitive != "kem" {
		t.Errorf("X25519MLKEM768 primitive = %q, want kem", f.Algorithm.Primitive)
	}
}

func goBuildVersion(t *testing.T, bin string) string {
	t.Helper()
	out, err := exec.Command("go", "version", bin).Output()
	if err != nil {
		t.Fatalf("go version %s: %v", bin, err)
	}
	return string(out)
}

func keys(m map[string]findings.UnifiedFinding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestPackagePath(t *testing.T) {
	tests := []struct{ name, want string }{
		{"crypto/rsa.GenerateKey", "crypto/rsa"},
		{"crypto/rsa.(*PrivateKey).Sign", "crypto/rsa"},
		{"crypto/internal/fips140/mlkem.(*DecapsulationKey768).Bytes", "crypto/internal/fips140/mlkem"},
		{"github.com/cloudflare/circl/kem/mlkem/mlkem768.(*PublicKey).EncapsulateTo", "github.com/cloudflare/circl/kem/mlkem/mlkem768"},
		{"vendor/golang.org/x/crypto/chacha20.(*Cipher).XORKeyStream", "golang.org/x/crypto/chacha20"},
		{"slices.SortFunc[go.shape.struct { crypto/x509.cert *crypto/x509.Certificate }]", "slices"},
		{"sync/atomic.(*Pointer[go.shape.struct { a/b.T }]).Load", "sync/atomic"},
		{"main.main", "main"},
		{"main.main.func1", "main"},
		{"type:.eq.crypto/rsa.PublicKey", ""},
		{"go:buildid", ""},
		{"runtime.memmove", "runtime"},
		{"_rt0_amd64_linux", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := packagePath(tc.name); got != tc.want {
			t.Errorf("packagePath(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestLookupPrefix(t *testing.T) {
	tests := []struct{ path, want string }{
		{"golang.org/x/crypto", "golang.org/x/crypto"},
		{"golang.org/x/crypto/ssh", "golang.org/x/crypto/ssh"},
		{"golang.org/x/crypto/ssh/agent", "golang.org/x/crypto/ssh"},
		{"golang.org/x/crypto/blake2b", "golang.org/x/crypto"},
		{"github.com/tink-crypto/tink-go/v2", "github.com/tink-crypto/tink-go/v2"},
		{"github.com/tink-crypto/tink-go/v2/aead", "github.com/tink-crypto/tink-go/v2"},
		{"github.com/tink-crypto/tink-go", "github.com/tink-crypto/tink-go"},
		{"github.com/cloudflare/circl/kem/mlkem/mlkem768", "github.com/cloudflare/circl/kem/mlkem"},
		{"github.com/cloudflare/circl/math", "github.com/cloudflare/circl"},
		{"github.com/cloudflare/circlx", ""},
		{"filippo.io/mlkem768", "filippo.io/mlkem768"},
		{"crypto/tls/internal/fips140tls", "crypto/tls"},
		{"crypto", ""},
		{"", ""},
	}
	for _, tc := range tests {
		got := ""
		if e := LookupPrefix(tc.path); e != nil {
			got = e.Module
		}
		if got != tc.want {
			t.Errorf("LookupPrefix(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestCollector_Functions(t *testing.T) {
	names := []string{
		"runtime.main",
		"crypto/internal/fips140/mlkem.kemDecaps", // shared helper: no variant
		"crypto/internal/fips140/mlkem.(*DecapsulationKey1024).Bytes",
		"github.com/cloudflare/circl/kem/mlkem/mlkem512.(*PublicKey).EncapsulateTo",
		"github.com/cloudflare/circl/sign/mldsa/mldsa65.SignTo",
		"golang.org/x/crypto/ssh.Dial",
		"golang.org/x/crypto/blake2b.Sum256", // multi-purpose module: not reported from symbols
		"crypto/sha256.Sum256",               // not opted into symbol matching
		"filippo.io/mlkem768.GenerateKey",
		"crypto/tls.(*Conn).Handshake",
	}
	c := &collector{path: "/bin/app", seenAlg: map[string]bool{}, seenDep: map[string]bool{}}
	c.addFunctions(names, "go1.23.4")
	got := algSet(c.result)
	for _, alg := range []string{"ML-KEM-1024", "ML-KEM-512", "ML-DSA-65", "SSH", "ML-KEM-768", "TLS"} {
		if _, ok := got[alg]; !ok {
			t.Errorf("missing %s; got %v", alg, keys(got))
		}
	}
	for _, alg := range []string{"ML-KEM", "BLAKE2b", "SHA-256", "X25519MLKEM768"} {
		if _, ok := got[alg]; ok {
			t.Errorf("unexpected %s", alg)
		}
	}

	// Same symbols built with Go 1.24: the hybrid group is on by default.
	c = &collector{path: "/bin/app", seenAlg: map[string]bool{}, seenDep: map[string]bool{}}
	c.addFunctions(names, "go1.24.0")
	if _, ok := algSet(c.result)["X25519MLKEM768"]; !ok {
		t.Error("missing X25519MLKEM768 for crypto/tls on go1.24")
	}
}

func TestCollector_Modules(t *testing.T) {
	c := &collector{path: "/bin/app", seenAlg: map[string]bool{}, seenDep: map[string]bool{}}
	c.addModule(LookupPrefix("golang.org/x/crypto"), "golang.org/x/crypto", "v0.31.0")
	c.addModule(LookupPrefix("github.com/tink-crypto/tink-go/v2"), "github.com/tink-crypto/tink-go/v2", "v2.2.0")
	c.addModule(LookupPrefix("filippo.io/mlkem768"), "filippo.io/mlkem768", "v0.0.0")

	if len(c.result) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(c.result), c.result)
	}
	for _, f := range c.result[:2] {
		// Multi-purpose modules are dependencies, not algorithm claims:
		// x/crypto must not be reported as ChaCha20-Poly1305, nor Tink as AES-GCM.
		if f.Algorithm != nil {
			t.Errorf("%s: Algorithm = %+v, want dependency-only finding", f.RawIdentifier, f.Algorithm)
		}
		if f.Dependency == nil || f.Dependency.Version == "" || strings.Contains(f.Dependency.Library, "@") {
			t.Errorf("%s: Dependency = %+v, want library and separate version", f.RawIdentifier, f.Dependency)
		}
	}
	last := c.result[2]
	if last.Algorithm == nil || last.Algorithm.Name != "ML-KEM-768" || last.Dependency == nil {
		t.Errorf("filippo.io/mlkem768 finding = %+v", last)
	}
}

func TestGoMinorVersion(t *testing.T) {
	tests := map[string]int{
		"go1.25.0":               25,
		"go1.24rc1":              24,
		"go1.9":                  9,
		"devel go1.26-abcdef123": 26,
		"":                       0,
		"unknown":                0,
	}
	for v, want := range tests {
		if got := goMinorVersion(v); got != want {
			t.Errorf("goMinorVersion(%q) = %d, want %d", v, got, want)
		}
	}
}

func TestContainsNumber(t *testing.T) {
	tests := []struct {
		s, num string
		want   bool
	}{
		{".GenerateKey768", "768", true},
		{".(*DecapsulationKey1024).Bytes", "1024", true},
		{".(*DecapsulationKey1024).Bytes", "24", false},
		{".f7680", "768", false},
		{".mldsa65.Sign", "65", true},
		{".x", "768", false},
	}
	for _, tc := range tests {
		if got := containsNumber(tc.s, tc.num); got != tc.want {
			t.Errorf("containsNumber(%q, %q) = %v, want %v", tc.s, tc.num, got, tc.want)
		}
	}
}

// A corrupt or hostile function table must not panic or hang.
func TestParsePclntab_Malformed(t *testing.T) {
	inputs := [][]byte{
		nil,
		{0xf1, 0xff, 0xff, 0xff},
		{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		append([]byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8}, make([]byte, 256)...),
		append([]byte{0xfb, 0xff, 0xff, 0xff, 0, 0, 4, 4, 0xff, 0xff, 0xff, 0xff}, make([]byte, 64)...),
	}
	for i, in := range inputs {
		if names := parsePclntab(in); len(names) != 0 {
			t.Errorf("input %d: got %d names from malformed table", i, len(names))
		}
	}
}
