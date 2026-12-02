package registry

import "strings"

// MatchType describes how confident the normalization result is.
type MatchType string

const (
	MatchExact  MatchType = "exact"
	MatchPrefix MatchType = "prefix"
	MatchFuzzy  MatchType = "fuzzy"
	MatchNone   MatchType = "none"
)

// NormalizedResult holds the result of normalizing a raw algorithm name.
type NormalizedResult struct {
	CanonicalName string
	Family        string
	Primitive     string
	Parameters    map[string]string
	Confidence    string // "high", "medium", "low"
	MatchType     MatchType
}

// Normalize converts a raw algorithm name into a canonical NormalizedResult.
// keySize and mode are optional hints (pass 0 / "" to omit).
func (r *Registry) Normalize(raw string, keySize int, mode string) NormalizedResult {
	cleaned := cleanInput(raw)

	// Step 0: exact aliases the CycloneDX definitions do not carry — PQC
	// hybrid group names and the JCA/.NET spellings of Triple-DES. These must
	// win before any prefix logic sees them.
	if res, ok := lookupAlias(cleaned); ok {
		return res
	}

	// Step 1: Try exact pattern match against both the cleaned and original input.
	// cleanInput replaces underscores with hyphens, which breaks names like
	// "RSASSA-PKCS1-v1_5" where the underscore is significant.
	candidates := []string{cleaned}
	trimmed := strings.TrimSpace(raw)
	if trimmed != cleaned {
		candidates = append(candidates, trimmed)
	}

	for _, candidate := range candidates {
		for _, cp := range r.patternIndex {
			if params, ok := cp.match(candidate); ok {
				return NormalizedResult{
					CanonicalName: cp.canonical,
					Family:        cp.family,
					Primitive:     cp.primitive,
					Parameters:    params,
					Confidence:    "high",
					MatchType:     MatchExact,
				}
			}
		}
	}

	// Step 2: Try family prefix match (longest prefix wins — sorted by length desc).
	//
	// A bare HasPrefix is not enough: "X25519MLKEM768" starts with "X25519"
	// and "DESede" starts with "DES", and collapsing either to the bare family
	// replaces a PQC hybrid with its classical half (or 3DES with DES). The
	// prefix only counts when the family name ends at a token boundary, and
	// never when what follows names a post-quantum component.
	upper := strings.ToUpper(cleaned)
	for _, familyName := range r.familyPrefixes {
		if !strings.HasPrefix(upper, familyName) {
			continue
		}
		rest := upper[len(familyName):]
		fam := r.familyIndex[familyName]
		if !prefixBoundary(rest, fam.Family) || containsPQCComponent(rest) {
			continue
		}
		canonical := buildCanonical(fam.Family, keySize, mode)
		// HMAC composites must keep their inner digest: collapsing
		// Java-style "HmacSHA1" to bare "HMAC" hides a deprecated
		// hash from downstream classification (wave-2 review C9).
		if fam.Family == "HMAC" {
			if suffix := strings.Trim(rest, "-_"); suffix != "" {
				canonical = "HMAC-" + suffix
			}
		}
		primitive := ""
		if len(fam.Variant) > 0 {
			primitive = fam.Variant[0].Primitive
		}
		return NormalizedResult{
			CanonicalName: canonical,
			Family:        fam.Family,
			Primitive:     primitive,
			Confidence:    "medium",
			MatchType:     MatchPrefix,
		}
	}

	// Step 3: Fallback with low confidence
	return NormalizedResult{
		CanonicalName: raw,
		Family:        extractFamily(raw),
		Confidence:    "low",
		MatchType:     MatchNone,
	}
}

// exactAlias is a canonical name for a spelling that the registry's variant
// patterns do not cover.
type exactAlias struct {
	canonical string
	family    string
	primitive string
}

// exactAliases is keyed by the upper-cased, cleanInput-normalized name.
// Hybrid names keep their own identity (they are NOT their classical half);
// the Triple-DES spellings map to 3DES, never to single DES.
var exactAliases = map[string]exactAlias{
	"X25519MLKEM768":        {"X25519MLKEM768", "ML-KEM", "kem"},
	"SECP256R1MLKEM768":     {"SecP256r1MLKEM768", "ML-KEM", "kem"},
	"SECP384R1MLKEM1024":    {"SecP384r1MLKEM1024", "ML-KEM", "kem"},
	"X25519KYBER768DRAFT00": {"X25519Kyber768Draft00", "Kyber", "kem"},
	"MLKEM768X25519-SHA256": {"mlkem768x25519-sha256", "ML-KEM", "kem"},
	"DESEDE":                {"3DES", "3DES", "block-cipher"},
	"TRIPLEDES":             {"3DES", "3DES", "block-cipher"},
	"TRIPLE-DES":            {"3DES", "3DES", "block-cipher"},
	"TDES":                  {"3DES", "3DES", "block-cipher"},
	"DESEDEWRAP":            {"3DES", "3DES", "block-cipher"}, // JCA key-wrap cipher
}

// aliasPrefixes are Triple-DES spellings that may be followed by a mode or a
// JCA transformation suffix ("DESede/CBC/PKCS5Padding", "TripleDES-CBC").
var aliasPrefixes = []string{"TRIPLE-DES", "TRIPLEDES", "DESEDE", "TDES"}

func lookupAlias(cleaned string) (NormalizedResult, bool) {
	upper := strings.ToUpper(cleaned)
	a, ok := exactAliases[upper]
	if !ok {
		for _, p := range aliasPrefixes {
			if !strings.HasPrefix(upper, p) {
				continue
			}
			// upper != p here (the exact lookup missed), so rest is non-empty.
			if rest := upper[len(p):]; rest[0] == '-' || rest[0] == '/' {
				a, ok = exactAliases[p], true
			}
			break
		}
	}
	if !ok {
		return NormalizedResult{}, false
	}
	return NormalizedResult{
		CanonicalName: a.canonical,
		Family:        a.family,
		Primitive:     a.primitive,
		Confidence:    "high",
		MatchType:     MatchExact,
	}, true
}

// prefixBoundary reports whether rest — the text following a matched family
// name — starts at a token boundary: end of string, a delimiter, a digit
// (a key size, as in "AES256"), or the "with" of a JCA composite
// ("MD5withRSA", "PBKDF2WithHmacSHA1"), whose leading algorithm is the one
// the classifier rates. HMAC is the one family whose composites are
// conventionally written run-together ("HmacSHA1"), and its caller keeps the
// inner digest, so any continuation is accepted there.
func prefixBoundary(rest, family string) bool {
	if rest == "" || family == "HMAC" || strings.HasPrefix(rest, "WITH") {
		return true
	}
	switch c := rest[0]; {
	case c == '-', c == '_', c == '/':
		return true
	case c >= '0' && c <= '9':
		return true
	}
	return false
}

// pqcComponentMarkers identify a post-quantum half in a composite name.
var pqcComponentMarkers = []string{"MLKEM", "ML-KEM", "KYBER", "SNTRUP", "MLDSA", "ML-DSA", "FRODO", "HQC"}

// containsPQCComponent reports whether rest names a post-quantum algorithm.
// A classical family followed by one ("X25519-KYBER-512-SHA256@IETF.ORG",
// "X448MLKEM1024") is a hybrid and must not collapse to the classical family.
func containsPQCComponent(rest string) bool {
	for _, m := range pqcComponentMarkers {
		if strings.Contains(rest, m) {
			return true
		}
	}
	return false
}

func cleanInput(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "_", "-")
	return s
}

func buildCanonical(family string, keySize int, mode string) string {
	name := family
	if keySize > 0 {
		name += "-" + itoa(keySize)
	}
	if mode != "" {
		name += "-" + strings.ToUpper(mode)
	}
	return name
}

func extractFamily(raw string) string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '-' || r == '_'
	})
	if len(parts) > 0 {
		return parts[0]
	}
	return raw
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	if n < 0 {
		return "-" + utoa(uint(-int64(n)))
	}
	return utoa(uint(n))
}

func utoa(n uint) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 20)
	for n > 0 {
		digits = append(digits, byte('0'+n%10))
		n /= 10
	}
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}
