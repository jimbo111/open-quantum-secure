package binaryscanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const goCryptoProg = `package main

import (
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

func main() {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	blk, _ := aes.NewCipher(make([]byte, 32))
	fmt.Println(rk.N.BitLen(), ek.X.BitLen(), len(dk.Bytes()), blk.BlockSize())
}
`

// buildGoProgram compiles goCryptoProg as name for the given GOOS. The test
// is skipped when no Go toolchain is available.
func buildGoProgram(t *testing.T, name, goos string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(goCryptoProg), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", bin, src)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOOS="+goos, "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// Go binaries are recognised whatever their name or container format, and
// the Go findings are merged with the native findings instead of replacing
// them.
func TestEngine_GoBinary_AllFormatsMergedWithNative(t *testing.T) {
	tests := []struct {
		name, file, goos, nativeType string
	}{
		{"extensionless ELF", "server", "linux", "elf"},
		{"ELF named .so", "plugin.so", "linux", "elf"},
		{"Windows .exe", "server.exe", "windows", "pe"},
		{"Mach-O", "server-darwin", "darwin", "macho"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bin := buildGoProgram(t, tc.file, tc.goos)
			fds, err := New().Scan(context.Background(), engines.ScanOptions{BinaryPaths: []string{bin}})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			goAlgs := map[string]bool{}
			nativeCount := 0
			for _, f := range fds {
				switch f.Location.ArtifactType {
				case "go-binary":
					if f.Algorithm != nil {
						goAlgs[f.Algorithm.Name] = true
					}
				case tc.nativeType:
					nativeCount++
				default:
					t.Errorf("unexpected ArtifactType %q", f.Location.ArtifactType)
				}
			}
			for _, alg := range []string{"RSA", "ECDSA", "ML-KEM-768"} {
				if !goAlgs[alg] {
					t.Errorf("missing go-binary finding for %s; got %v", alg, goAlgs)
				}
			}
			if nativeCount == 0 {
				t.Errorf("native findings were dropped; got only %s", summarize(fds))
			}
		})
	}
}

func summarize(fds []findings.UnifiedFinding) []string {
	var out []string
	for _, f := range fds {
		s := f.Location.ArtifactType + ":"
		if f.Algorithm != nil {
			s += f.Algorithm.Name
		} else if f.Dependency != nil {
			s += "dep " + f.Dependency.Library
		}
		out = append(out, s+" ("+f.RawIdentifier+")")
	}
	return out
}
