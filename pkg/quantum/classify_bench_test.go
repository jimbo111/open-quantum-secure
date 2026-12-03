package quantum

import (
	"fmt"
	"testing"
)

// benchCases are representative hot-path inputs: the orchestrator classifies
// every finding, and a large scan repeats a small set of names many times.
var benchCases = []struct {
	label     string
	name      string
	primitive string
	keySize   int
}{
	{"AES-256-GCM_symmetric", "AES-256-GCM", "symmetric", 0},
	{"RSA-2048_signature", "RSA-2048", "signature", 2048},
	{"X25519MLKEM768_kem", "X25519MLKEM768", "kem", 0},
	{"curve25519-sha256_kex", "curve25519-sha256", "kex", 0},
}

// BenchmarkClassifyAlgorithm measures the steady state: the same names
// classified repeatedly, as in a real scan (memo hits).
func BenchmarkClassifyAlgorithm(b *testing.B) {
	for _, bc := range benchCases {
		b.Run(bc.label, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = ClassifyAlgorithm(bc.name, bc.primitive, bc.keySize)
			}
		})
	}
}

// BenchmarkClassifyAlgorithmCold measures the uncached classification path.
func BenchmarkClassifyAlgorithmCold(b *testing.B) {
	for _, bc := range benchCases {
		b.Run(bc.label, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = classifyAlgorithm(bc.name, bc.primitive, bc.keySize)
			}
		})
	}
}

// BenchmarkClassifyAlgorithmParallel exercises the memo under contention.
func BenchmarkClassifyAlgorithmParallel(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			bc := benchCases[i%len(benchCases)]
			_ = ClassifyAlgorithm(bc.name, bc.primitive, bc.keySize)
			i++
		}
	})
}

// TestClassifyAlgorithm_MemoMatchesUncached verifies the memo is transparent:
// a cached answer is identical to a freshly computed one, including on
// repeated calls and for inputs that differ only in primitive or key size.
func TestClassifyAlgorithm_MemoMatchesUncached(t *testing.T) {
	names := []string{
		"AES-256-GCM", "AES-128-GCM", "AES", "RSA", "RSA-2048", "ECDSA", "ECDH", "X25519",
		"X25519MLKEM768", "curve25519-sha256", "ssh-rsa", "SHA256withRSA", "0x11ec", "4588",
		"Kyber768", "HMAC-SHA1", "SHA-512/224", "DESede", "ML-KEM-768", "MAYO-2", "HAWK-512",
		"TLSv1.2", "secp384r1", "", "  RSA  ", "unknown-thing",
	}
	primitives := []string{"", "kex", "kem", "signature", "symmetric", "hash", "asymmetric", "ae"}
	sizes := []int{0, 128, 256, 2048, 4096}
	for round := 0; round < 2; round++ {
		for _, n := range names {
			for _, p := range primitives {
				for _, k := range sizes {
					want := classifyAlgorithm(n, p, k)
					got := ClassifyAlgorithm(n, p, k)
					if got != want {
						t.Fatalf("round %d: ClassifyAlgorithm(%q, %q, %d) = %+v, uncached = %+v", round, n, p, k, got, want)
					}
				}
			}
		}
	}
}

// TestClassifyAlgorithm_MemoIsBounded verifies that a flood of distinct
// names cannot grow the memo without limit, and that classification still
// works once it is full.
func TestClassifyAlgorithm_MemoIsBounded(t *testing.T) {
	for i := 0; i < classifyMemoMax+2000; i++ {
		_ = ClassifyAlgorithm(fmt.Sprintf("bogus-algorithm-%d", i), "", 0)
	}
	if n := classifyMemoLen(); n > classifyMemoMax {
		t.Errorf("memo holds %d entries, want <= %d", n, classifyMemoMax)
	}
	if got := ClassifyAlgorithm("RSA-2048", "signature", 2048); got.Risk != RiskVulnerable {
		t.Errorf("classification after memo flood: Risk = %q, want %q", got.Risk, RiskVulnerable)
	}
	if got := ClassifyAlgorithm("never-seen-before-ML-KEM", "", 0); got != classifyAlgorithm("never-seen-before-ML-KEM", "", 0) {
		t.Errorf("uncached fallback after memo flood disagrees with direct classification")
	}
}
