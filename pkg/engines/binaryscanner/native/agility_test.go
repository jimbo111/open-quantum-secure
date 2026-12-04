package native

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Algorithms implied by an OpenSSL version banner, and the banner's library
// finding, are the library's choice — not something the program named.
func TestStringsToFindings_AlgorithmSource(t *testing.T) {
	matches := ScanStrings([]byte("\x00OpenSSL 3.5.0 8 Apr 2025\x00mlkem768x25519-sha256\x00"))
	ff := stringsToFindings(matches, "/bin/app", "elf", signalSummary{})
	var sawLib, sawImplied, sawNamed bool
	for _, f := range ff {
		switch {
		case f.Dependency != nil:
			sawLib = true
			if f.Dependency.Library != "OpenSSL" || f.Dependency.Version != "3.5.0" || f.AlgorithmSource != findings.AlgSourceLibraryDefault {
				t.Errorf("library finding: %+v source=%q", f.Dependency, f.AlgorithmSource)
			}
		case f.Algorithm != nil && f.Algorithm.Name == "ML-DSA":
			sawImplied = true
			if f.AlgorithmSource != findings.AlgSourceLibraryDefault {
				t.Errorf("banner-implied ML-DSA: source %q, want library-default", f.AlgorithmSource)
			}
		case f.Algorithm != nil && f.Algorithm.Name == "mlkem768x25519":
			sawNamed = true
			if f.AlgorithmSource != "" {
				t.Errorf("an algorithm name embedded in the binary is not a library default, got %q", f.AlgorithmSource)
			}
		}
	}
	if !sawLib || !sawImplied || !sawNamed {
		t.Errorf("missing findings: lib=%v implied=%v named=%v", sawLib, sawImplied, sawNamed)
	}
}
