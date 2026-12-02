package native

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/big"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func patternByName(t *testing.T, name string) []byte {
	t.Helper()
	for _, cc := range cryptoConstants {
		if cc.name == name {
			return cc.pattern
		}
	}
	t.Fatalf("no constant named %q", name)
	return nil
}

// On x86 and ARM the SHA-1 initial state is stored as little-endian words.
func TestScanConstants_SHA1LittleEndian(t *testing.T) {
	iv, _ := hex.DecodeString("0123456789abcdeffedcba9876543210f0e1d2c3")
	data := append(bytes.Repeat([]byte{0x90}, 333), iv...)
	data = append(data, bytes.Repeat([]byte{0x90}, 100)...)

	matches := ScanConstants(data)
	if len(matches) != 1 || matches[0].Algorithm != "SHA-1" || matches[0].Primitive != "hash" {
		t.Fatalf("matches = %+v, want one SHA-1 hash match", matches)
	}
	if matches[0].Offset != 333 {
		t.Errorf("Offset = %d, want 333", matches[0].Offset)
	}
}

// The derived patterns are checked against independently written bytes.
func TestDerivedConstants_ExpectedBytes(t *testing.T) {
	tests := []struct {
		name string
		hex  string
		alg  string
	}{
		{"SHA-1 initial H (little-endian)", "0123456789abcdeffedcba9876543210f0e1d2c3", "SHA-1"},
		{"MD5 T-table (little-endian, first 16 bytes)", "78a46ad756b7c7e8db702024eecebdc1", "MD5"},
		{"SHA-512 initial H (little-endian, first 32 bytes)", "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5", "SHA-512"},
		{"Blowfish P-array (little-endian, first 16 bytes)", "886a3f24d308a3852e8a191344737003", "Blowfish"},
		{"NIST P-256 field prime (little-endian)", "ffffffffffffffffffffffff000000000000000000000000" + "01000000ffffffff", "P-256"},
		{"Keccak round constants (little-endian)", "0100000000000000" + "8280000000000000" + "8a80000000000080" + "0080008000000080", "SHA-3"},
	}
	for _, tc := range tests {
		want, err := hex.DecodeString(tc.hex)
		if err != nil {
			t.Fatal(err)
		}
		got := patternByName(t, tc.name)
		if !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x\nwant %x", tc.name, got, want)
		}
		data := append(append(make([]byte, 64), want...), make([]byte, 64)...)
		found := false
		for _, m := range ScanConstants(data) {
			if m.Algorithm == tc.alg {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %s not detected", tc.name, tc.alg)
		}
	}
}

// The curve primes are checked against their defining formulas.
func TestDerivedConstants_CurvePrimes(t *testing.T) {
	pow := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	one := big.NewInt(1)

	p256 := new(big.Int).Sub(pow(256), pow(224))
	p256.Add(p256, pow(192)).Add(p256, pow(96)).Sub(p256, one)

	p384 := new(big.Int).Sub(pow(384), pow(128))
	p384.Sub(p384, pow(96)).Add(p384, pow(32)).Sub(p384, one)

	k1 := new(big.Int).Sub(pow(256), pow(32))
	k1.Sub(k1, big.NewInt(977))

	tests := []struct {
		be, le string
		p      *big.Int
		size   int
	}{
		{"NIST P-256 field prime (big-endian)", "NIST P-256 field prime (little-endian)", p256, 32},
		{"NIST P-384 field prime (big-endian)", "NIST P-384 field prime (little-endian)", p384, 48},
		{"secp256k1 field prime (big-endian)", "secp256k1 field prime (little-endian)", k1, 32},
	}
	for _, tc := range tests {
		want := tc.p.FillBytes(make([]byte, tc.size))
		if got := patternByName(t, tc.be); !bytes.Equal(got, want) {
			t.Errorf("%s = %x, want %x", tc.be, got, want)
		}
		if got := patternByName(t, tc.le); !bytes.Equal(got, reversed(want)) {
			t.Errorf("%s = %x, want %x", tc.le, got, reversed(want))
		}
		if !tc.p.ProbablyPrime(20) {
			t.Errorf("%s is not prime", tc.be)
		}
	}
}

// The ML-KEM NTT tables are checked against the published leading values of
// FIPS 203 Appendix A and of the pq-crystals reference implementation.
func TestDerivedConstants_MLKEMZetas(t *testing.T) {
	plain := []int16{1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746}
	mont := []int16{-1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468}
	for i, want := range plain {
		if got := mlkemZetas(16, false)[i]; got != want {
			t.Errorf("zetas[%d] = %d, want %d", i, got, want)
		}
	}
	for i, want := range mont {
		if got := mlkemZetas(16, true)[i]; got != want {
			t.Errorf("montgomery zetas[%d] = %d, want %d", i, got, want)
		}
	}
	data := append(make([]byte, 10), int16LE(mont)...)
	matches := ScanConstants(data)
	if len(matches) != 1 || matches[0].Algorithm != "ML-KEM" || matches[0].Primitive != "kem" {
		t.Errorf("matches = %+v, want one ML-KEM kem match", matches)
	}
}

// Every pattern must be long enough to be unambiguous, and no two entries
// may share a pattern.
func TestCryptoConstants_Wellformed(t *testing.T) {
	seen := map[string]string{}
	for _, cc := range cryptoConstants {
		if len(cc.pattern) < 11 {
			t.Errorf("%s: pattern is only %d bytes", cc.name, len(cc.pattern))
		}
		if cc.algorithm == "" || cc.primitive == "" || cc.name == "" {
			t.Errorf("incomplete entry %+v", cc)
		}
		k := string(cc.pattern)
		if prev, dup := seen[k]; dup {
			t.Errorf("%s and %s share a pattern", prev, cc.name)
		}
		seen[k] = cc.name
	}
}

// A real Go binary using crypto/mlkem carries the NTT table in its
// read-only data.
func TestScan_GoBinaryMLKEMConstants(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	const prog = `package main

import (
	"crypto/mlkem"
	"fmt"
)

func main() {
	dk, err := mlkem.GenerateKey768()
	fmt.Println(len(dk.Bytes()), err)
}
`
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(prog), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "app")
	cmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", bin, src)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOOS=linux", "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	fds, err := Scan(context.Background(), bin)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fds {
		if f.Algorithm != nil && f.Algorithm.Name == "ML-KEM" && f.RawIdentifier == "ML-KEM NTT zetas (int16 little-endian)" {
			found = true
		}
	}
	if !found {
		t.Errorf("ML-KEM NTT table not detected; got %v", algorithmNames(fds))
	}
}

// writeLargeBinary writes a size-byte file of incompressible data with an
// AES S-box near the end, and returns its path.
func writeLargeBinary(tb testing.TB, size int) string {
	tb.Helper()
	block := make([]byte, 1<<20)
	rand.New(rand.NewSource(1)).Read(block)
	path := filepath.Join(tb.TempDir(), "large.bin")
	f, err := os.Create(path)
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	for written := 0; written < size; written += len(block) {
		if _, err := f.Write(block); err != nil {
			tb.Fatal(err)
		}
	}
	if _, err := f.WriteAt(cryptoConstants[0].pattern, int64(size-4096)); err != nil {
		tb.Fatal(err)
	}
	return path
}

// Scanning must not load the file into memory: total allocation for a
// 100 MB file stays far below the file size (the old implementation
// allocated the whole file with os.ReadFile).
func TestScan_LargeFileAllocation(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a 100 MB file")
	}
	const size = 100 << 20
	path := writeLargeBinary(t, size)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fds, err := Scan(context.Background(), path)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if !algorithmNames(fds)["AES"] {
		t.Errorf("AES S-box at the end of the file was not found")
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocated %d MB scanning a %d MB file", allocated>>20, size>>20)
	if allocated > size/4 {
		t.Errorf("Scan allocated %d bytes for a %d byte file; want streaming", allocated, size)
	}
}

func BenchmarkScan_100MB(b *testing.B) {
	const size = 100 << 20
	path := writeLargeBinary(b, size)
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Scan(context.Background(), path); err != nil {
			b.Fatal(err)
		}
	}
}
