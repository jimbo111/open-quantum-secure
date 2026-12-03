package migration

import (
	"strings"
	"testing"
)

// TestBeforeBlock448NotShownAs25519 asserts that Ed448 and X448 findings are
// not shown Ed25519/X25519 example code. The 25519 examples were keyed only on
// the usage kind, so every 448 finding got code for a different curve.
func TestBeforeBlock448NotShownAs25519(t *testing.T) {
	for _, tc := range []struct{ path, alg, prim, target string }{
		{"x.go", "Ed448", "signature", "ML-DSA-87"},
		{"x.py", "Ed448", "signature", "ML-DSA-87"},
		{"X.java", "Ed448", "signature", "ML-DSA-87"},
		{"x.js", "Ed448", "signature", "ML-DSA-87"},
		{"x.rs", "Ed448", "signature", "ML-DSA-87"},
		{"x.go", "X448", "key-agree", "ML-KEM-1024"},
		{"x.py", "X448", "key-agree", "ML-KEM-1024"},
		{"X.kt", "X448", "key-agree", "ML-KEM-1024"},
	} {
		s := GenerateSnippet(tc.path, tc.alg, tc.prim, tc.target)
		if s == nil {
			t.Errorf("%s %s: nil snippet", tc.path, tc.alg)
			continue
		}
		if strings.Contains(s.Before, "25519") {
			t.Errorf("%s %s: Before shows 25519 code:\n%s", tc.path, tc.alg, s.Before)
		}
		if !strings.Contains(s.Before, "448") {
			t.Errorf("%s %s: Before does not name the 448 curve:\n%s", tc.path, tc.alg, s.Before)
		}
	}
}
