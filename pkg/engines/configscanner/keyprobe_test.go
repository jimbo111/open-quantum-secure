package configscanner

import (
	"strings"
	"testing"
)

// naiveKeyMatchesPattern is the pre-index reference matcher: it re-segments
// the key for every pattern. keyProbe must agree with it exactly.
func naiveKeyMatchesPattern(key, pattern string) bool {
	segmented := strings.ToLower(insertCamelCaseBoundaries(key))
	if containsWordBoundary(segmented, pattern) {
		return true
	}
	if strings.ContainsAny(pattern, "-_.") {
		return containsWordBoundary(segmented, pattern+"s")
	}
	segs := strings.FieldsFunc(segmented, isKeySeparator)
	for i := 0; i < len(segs); i++ {
		join := segs[i]
		for j := i + 1; j < len(segs) && j-i < 4; j++ {
			join += segs[j]
			if join == pattern || join == pattern+"s" {
				return true
			}
		}
	}
	return false
}

// TestKeyProbe_AgreesWithNaiveMatcher guards the matcher fast paths: the
// stem pre-filter must never reject a key that some pattern matches, and
// keyProbe.matches must return exactly what per-pattern re-segmentation did.
func TestKeyProbe_AgreesWithNaiveMatcher(t *testing.T) {
	patterns := append([]string{preferServerCiphersKey}, listValueKeyPatterns...)
	patterns = append(patterns, distinctPatterns...)

	var keys []string
	for _, kv := range benchPairs(200) {
		keys = append(keys, kv.Key)
	}
	for _, p := range patterns {
		camel := strings.ToUpper(p[:1]) + p[1:]
		split := p
		if len(p) > 4 {
			split = p[:2] + "_" + p[2:]
		}
		keys = append(keys,
			p, p+"s", "x"+p, p+"x", "a."+p, "a_"+p+"_b", "a-"+p+"[0]",
			"ssl"+camel, "my"+camel+"s", strings.ToUpper(p), split,
			strings.ReplaceAll(strings.ReplaceAll(p, "_", ""), "-", ""),
			strings.ReplaceAll(p, "_", "."), strings.ReplaceAll(p, "_", "-"),
		)
	}
	keys = append(keys, "", "k", "KexAlgorithms", "SSLCipherSuite", "sslEnabledProtocols",
		"expectedAlgorithms[0]", "customer_master_key_spec", "jwt.alg", "keySize", "key.Length",
		"k_ex_algorithms", "ke.x", "설정.algorithm", "cipherSuites[3]")

	for _, key := range keys {
		probe := newKeyProbe(key)
		anyNaive := false
		for _, p := range patterns {
			want := naiveKeyMatchesPattern(key, p)
			anyNaive = anyNaive || want
			if got := probe.matches(p); got != want {
				t.Errorf("key %q pattern %q: probe=%v naive=%v", key, p, got, want)
			}
		}
		if anyNaive && !probe.mayMatchAny() {
			t.Errorf("key %q matches a pattern but the stem pre-filter rejects it", key)
		}
	}
}
