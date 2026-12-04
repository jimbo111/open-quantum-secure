package quantum

import "strings"

// Name qualifiers: the separator-delimited tokens that refine an algorithm
// name without naming a second algorithm. Cross-engine merging treats
// "RSA" and "RSA-2048" (or "AES" and "AES-256-GCM") as one use seen with
// different precision; report identity (rule IDs, fingerprints) uses the
// same notion so it does not depend on which engine supplied the name.

var nameModeTokens = map[string]bool{
	"CBC": true, "GCM": true, "CTR": true, "ECB": true, "CFB": true, "CFB1": true,
	"CFB8": true, "CFB128": true, "OFB": true, "CCM": true, "CCM8": true, "XTS": true,
	"SIV": true, "OCB": true, "EAX": true, "CTS": true, "KW": true, "KWP": true, "WRAP": true,
}

// nameSchemeTokens are padding / encoding scheme and AEAD-construction
// suffixes that refine an algorithm without naming a second one.
var nameSchemeTokens = map[string]bool{
	"PSS": true, "OAEP": true, "PKCS1": true, "PKCS1V15": true, "V1": true, "V15": true,
	"PKCS5": true, "PKCS7": true, "NOPADDING": true, "POLY1305": true,
	"SHA": true, "MD5": true,
}

// digestBaseTokens are leading name tokens whose following number is the
// algorithm, not a parameter: SHA-1 and SHA-256 are different algorithms,
// RSA-2048 and RSA-4096 are not.
var digestBaseTokens = map[string]bool{
	"SHA": true, "SHA2": true, "SHA3": true, "SHAKE": true, "CSHAKE": true,
	"BLAKE2": true, "BLAKE2B": true, "BLAKE2S": true, "KECCAK": true,
	"RIPEMD": true, "MD": true, "KMAC": true, "TUPLEHASH": true, "PARALLELHASH": true,
}

// IsNameSeparator reports whether c separates the tokens of an algorithm name.
func IsNameSeparator(c byte) bool { return c == '-' || c == '_' || c == '/' || c == ' ' }

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsModeToken reports whether the upper-cased token is a cipher mode.
func IsModeToken(tok string) bool { return nameModeTokens[tok] }

// IsCurveToken recognises an upper-cased curve identifier token: "P256",
// the bare "P" of a "P-256" spelling, or any name the curve catalog knows
// ("SECP256R1", "PRIME256V1", "BRAINPOOLP384R1", "CURVE25519").
func IsCurveToken(tok string) bool {
	if tok == "P" || (len(tok) == 4 && tok[0] == 'P' && isAllDigits(tok[1:])) {
		return true
	}
	_, ok := CurveBits(tok)
	return ok
}

// IsQualifierToken reports whether the upper-cased token is a qualifier: a
// key/output size, a mode, a curve, a padding scheme or a digest.
func IsQualifierToken(tok string) bool {
	switch {
	case isAllDigits(tok), nameModeTokens[tok], nameSchemeTokens[tok], IsCurveToken(tok):
		return true
	case strings.HasPrefix(tok, "SHA") && isAllDigits(tok[3:]): // SHA1, SHA256, SHA384, ...
		return true
	}
	return false
}

// NameFamily returns name without its trailing qualifier tokens, in its
// original spelling: "RSA-2048" and "RSA-PSS" are "RSA", "AES-256-GCM" is
// "AES", "ECDSA-P256" is "ECDSA", "ML-KEM-768" is "ML-KEM". The first token
// is always kept, and so is the size of a digest ("SHA-256", "SHA3-512",
// "SHA-512/256" → "SHA-512"), which names the algorithm. A name that has
// no separator, or whose suffix names something else ("X25519MLKEM768",
// "ECDSA-MLDSA65", "MD5-RSA"), is returned unchanged.
//
// It depends on the name alone, never on the key size, mode or curve an
// engine happened to fill in, so two engines naming one use with different
// precision agree on the family.
func NameFamily(name string) string {
	if _, ok := CurveBits(name); ok {
		return name // a bare curve ("P-256") is not "P" plus a size
	}
	type span struct{ start, end int }
	var toks []span
	start := -1
	for i := 0; i <= len(name); i++ {
		if i == len(name) || IsNameSeparator(name[i]) {
			if start >= 0 {
				toks = append(toks, span{start, i})
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if len(toks) < 2 {
		return name
	}
	upper := func(s span) string { return strings.ToUpper(name[s.start:s.end]) }
	keep := len(toks)
	for keep > 1 {
		tok := upper(toks[keep-1])
		if !IsQualifierToken(tok) {
			break
		}
		if keep == 2 && isAllDigits(tok) && digestBaseTokens[upper(toks[0])] {
			break
		}
		keep--
	}
	if keep == len(toks) {
		return name
	}
	return name[toks[0].start:toks[keep-1].end]
}
