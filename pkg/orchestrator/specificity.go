package orchestrator

import (
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// Cross-engine name-specificity folding.
//
// DedupeKey() is file|line|alg|<Algorithm.Name>, so two engines that look at
// the same call but name it with different precision — astgrep "RSA-2048" /
// semgrep "RSA", astgrep "AES-CBC" / semgrep "AES" — never share a key and
// used to surface as two findings for one line of code.
// foldLessSpecificNames rewrites the less specific name to the more specific
// one before the keys are computed, so the pair merges through dedupe()'s
// normal path (corroboration, confidence, reachability).
//
// What counts as "the same algorithm, named less specifically" is decided by
// nameSpecializes and is deliberately narrow:
//
//   - The specific name must be the general name plus separator-delimited
//     QUALIFIER tokens only: a key/output size ("2048"), a mode ("GCM"), a
//     curve ("P256", "P-256", "secp256r1"), a padding/encoding scheme ("PSS",
//     "OAEP", "PKCS1"), a digest ("SHA256") or the Poly1305 AEAD suffix.
//     "RSA" → "RSA-2048", "AES" → "AES-CBC" / "AES-128-GCM", "ECDSA" →
//     "ECDSA-P256", "AES-128" → "AES-128-GCM".
//   - Any other suffix names a different algorithm and never folds: "ECDH" /
//     "ECDHE" / "ECDSA" (no separator), "X25519" / "X25519MLKEM768" and
//     "X25519" / "X25519-MLKEM768" (a hybrid is not a more specific X25519),
//     "ECDSA" / "ECDSA-MLDSA65" (composite), "ECDHE" /
//     "ECDHE-RSA-AES128-GCM-SHA256" (a cipher suite), "ML-KEM" / "ML-DSA".
//   - RSA / RSA-PSS and RSA / RSA-OAEP DO fold: the suffix is a padding
//     scheme of the same RSA operation, so a bare "RSA" on that line is the
//     same call seen with less detail. The merged finding takes the specific
//     finding's primitive (signature for PSS, pke for OAEP), which is what
//     drives the migration target for dual-use RSA.
//
// Further guards, all erring towards leaving two findings rather than hiding
// one:
//
//   - Explicit fields must not contradict: a non-zero KeySize, a Mode or a
//     Curve on the general finding has to agree with the specific finding's
//     field or name ("AES" KeySize=256 never folds into "AES-128-GCM").
//   - Ambiguity: when the general name has two unrelated specific siblings on
//     the line ("AES" next to "AES-128-GCM" and "AES-256-GCM"; "RSA" next to
//     "RSA-PSS" and "RSA-OAEP") nothing is folded — same policy as
//     foldGenericProtocolNames.
//   - Two findings from the same engine with the same RawIdentifier are one
//     engine enumerating distinct entries of one line (config-scanner on
//     "Ciphers aes128-ctr,aes128-gcm"), not two views of one use.
//   - Findings without a real source line (Line <= 0) or on a synthetic path
//     ("(tls-probe)/host:443") are skipped: every observation of an endpoint
//     or artifact shares that location, so "same line" carries no evidence.
//
// Complexity: findings are bucketed by file+line+family token in one pass.
// Within a bucket the pairwise comparison runs over DISTINCT
// (name, engine, rawIdentifier, keySize, mode, curve) signatures, capped at
// maxFoldSignatures, so the whole step is O(n) in the number of findings
// regardless of how they are distributed (one finding per line, or a minified
// bundle with every finding on line 1).

// maxFoldSignatures bounds the distinct signatures compared pairwise within
// one file+line+family bucket. Real lines carry a handful; a bucket beyond
// the cap is left unfolded rather than paying a quadratic cost.
const maxFoldSignatures = 64

type foldBucket struct {
	file   string // File, or File!InnerPath
	line   int
	family string // upper-cased first name token
}

type foldSig struct {
	name    string // upper-cased Algorithm.Name
	engine  string
	raw     string
	keySize int
	mode    string
	curve   string
}

type foldSigKey struct {
	bucket foldBucket
	sig    foldSig
}

type foldEntry struct {
	sig      foldSig
	spelling string // Algorithm.Name as first reported
}

// foldLessSpecificNames rewrites Algorithm.Name of a finding to the more
// specific name of a sibling finding at the same file+line (see the file
// comment for the rules). It returns a slice parallel to all marking the
// findings whose name was rewritten, so dedupe() can let the natively
// specific finding's algorithm details win the merge. A nil return means
// nothing was folded.
func foldLessSpecificNames(all []findings.UnifiedFinding) []bool {
	buckets := make(map[foldBucket][]foldEntry)
	seen := make(map[foldSigKey]struct{})
	keys := make([]foldSigKey, len(all))
	eligible := make([]bool, len(all))

	for i := range all {
		f := &all[i]
		if f.Algorithm == nil || f.Algorithm.Name == "" || f.Location.Line <= 0 ||
			f.Location.File == "" || isSyntheticPath(f.Location.File) {
			continue
		}
		upper := strings.ToUpper(f.Algorithm.Name)
		file := f.Location.File
		if f.Location.InnerPath != "" {
			file += "!" + f.Location.InnerPath
		}
		k := foldSigKey{
			bucket: foldBucket{file: file, line: f.Location.Line, family: firstNameToken(upper)},
			sig: foldSig{
				name: upper, engine: f.SourceEngine, raw: f.RawIdentifier,
				keySize: f.Algorithm.KeySize, mode: f.Algorithm.Mode, curve: f.Algorithm.Curve,
			},
		}
		keys[i] = k
		eligible[i] = true
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		buckets[k.bucket] = append(buckets[k.bucket], foldEntry{sig: k.sig, spelling: f.Algorithm.Name})
	}

	// Resolve a target name per distinct signature.
	var targets map[foldSigKey]string
	for b, entries := range buckets {
		if len(entries) < 2 || len(entries) > maxFoldSignatures {
			continue
		}
		for i := range entries {
			if target := foldTarget(entries, i); target != "" {
				if targets == nil {
					targets = make(map[foldSigKey]string)
				}
				targets[foldSigKey{bucket: b, sig: entries[i].sig}] = target
			}
		}
	}
	if targets == nil {
		return nil
	}

	folded := make([]bool, len(all))
	for i := range all {
		if !eligible[i] {
			continue
		}
		if target, ok := targets[keys[i]]; ok {
			all[i].Algorithm.Name = target
			folded[i] = true
		}
	}
	return folded
}

// foldTarget returns the spelling of the single most specific name that
// entries[i] is a less specific form of, or "" when there is none or the
// choice is ambiguous.
func foldTarget(entries []foldEntry, i int) string {
	g := entries[i].sig
	var cands []foldEntry // distinct candidate names
	for j := range entries {
		s := entries[j].sig
		if j == i || s.name == g.name {
			continue
		}
		if s.engine == g.engine && s.raw == g.raw {
			continue // one engine listing distinct entries of one line
		}
		if !nameSpecializes(g.name, s.name) || !foldFieldsAgree(g, s) {
			continue
		}
		dup := false
		for _, c := range cands {
			if c.sig.name == s.name {
				dup = true
				break
			}
		}
		if !dup {
			cands = append(cands, entries[j])
		}
	}
	if len(cands) == 0 {
		return ""
	}
	// The most specific candidate must specialize every other candidate;
	// otherwise the line holds unrelated variants and the fold is a guess.
	best := cands[0]
	for _, c := range cands[1:] {
		if len(c.sig.name) > len(best.sig.name) {
			best = c
		}
	}
	for _, c := range cands {
		if c.sig.name != best.sig.name && !nameSpecializes(c.sig.name, best.sig.name) {
			return ""
		}
	}
	return best.spelling
}

func isNameSep(c byte) bool { return c == '-' || c == '_' || c == '/' || c == ' ' }

// firstNameToken returns the leading token of an upper-cased algorithm name
// ("AES-128-GCM" → "AES"). Two names related by nameSpecializes always share
// it, which makes it a safe bucketing key.
func firstNameToken(upper string) string {
	for i := 0; i < len(upper); i++ {
		if isNameSep(upper[i]) {
			return upper[:i]
		}
	}
	return upper
}

// nameQualifiers splits the part of specific that follows general into
// tokens. ok is false when specific is not general + separator + suffix.
// Both names must be upper-cased.
func nameQualifiers(general, specific string) (tokens []string, ok bool) {
	if len(specific) < len(general)+2 || !strings.HasPrefix(specific, general) || !isNameSep(specific[len(general)]) {
		return nil, false
	}
	tokens = strings.FieldsFunc(specific[len(general)+1:], func(r rune) bool {
		return r == '-' || r == '_' || r == '/' || r == ' '
	})
	return tokens, len(tokens) > 0
}

// nameSpecializes reports whether specific (upper-cased) is general
// (upper-cased) with only qualifier tokens appended — a more specific name
// for the same algorithm rather than a different algorithm that happens to
// share a prefix.
func nameSpecializes(general, specific string) bool {
	tokens, ok := nameQualifiers(general, specific)
	if !ok {
		return false
	}
	for _, tok := range tokens {
		if !isQualifierToken(tok) {
			return false
		}
	}
	return true
}

var modeTokens = map[string]bool{
	"CBC": true, "GCM": true, "CTR": true, "ECB": true, "CFB": true, "CFB1": true,
	"CFB8": true, "CFB128": true, "OFB": true, "CCM": true, "CCM8": true, "XTS": true,
	"SIV": true, "OCB": true, "EAX": true, "CTS": true, "KW": true, "KWP": true, "WRAP": true,
}

// schemeTokens are padding / encoding scheme and AEAD-construction suffixes
// that refine an algorithm without naming a second one.
var schemeTokens = map[string]bool{
	"PSS": true, "OAEP": true, "PKCS1": true, "PKCS1V15": true, "V1": true, "V15": true,
	"PKCS5": true, "PKCS7": true, "NOPADDING": true, "POLY1305": true,
	"SHA": true, "MD5": true,
}

func isDigits(s string) bool {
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

// isCurveToken recognises a curve identifier token: "P256", the bare "P" of
// a "P-256" spelling, or any name the quantum curve catalog knows
// ("SECP256R1", "PRIME256V1", "BRAINPOOLP384R1", "CURVE25519").
func isCurveToken(tok string) bool {
	if tok == "P" || (len(tok) == 4 && tok[0] == 'P' && isDigits(tok[1:])) {
		return true
	}
	_, ok := quantum.CurveBits(tok)
	return ok
}

func isQualifierToken(tok string) bool {
	switch {
	case isDigits(tok), modeTokens[tok], schemeTokens[tok], isCurveToken(tok):
		return true
	case strings.HasPrefix(tok, "SHA") && isDigits(tok[3:]): // SHA1, SHA256, SHA384, ...
		return true
	}
	return false
}

func normCurve(c string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToUpper(c))
}

// foldFieldsAgree reports whether the explicit KeySize / Mode / Curve of the
// general finding g are consistent with the specific finding s, reading s's
// values from its fields first and from its name qualifiers otherwise.
func foldFieldsAgree(g, s foldSig) bool {
	tokens, _ := nameQualifiers(g.name, s.name)

	var sizes, modes, curves []string
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == "P" && i+1 < len(tokens) && isDigits(tokens[i+1]):
			curves = append(curves, "P"+tokens[i+1])
			i++
		case isDigits(tok):
			sizes = append(sizes, tok)
		case modeTokens[tok]:
			modes = append(modes, tok)
		case isCurveToken(tok):
			curves = append(curves, tok)
		}
	}

	if g.keySize > 0 {
		switch {
		case s.keySize > 0:
			if s.keySize != g.keySize {
				return false
			}
		case len(sizes) > 0:
			if !containsFold(sizes, strconv.Itoa(g.keySize)) {
				return false
			}
		}
	}
	if g.mode != "" {
		switch {
		case s.mode != "":
			if !strings.EqualFold(s.mode, g.mode) {
				return false
			}
		case len(modes) > 0:
			if !containsFold(modes, g.mode) {
				return false
			}
		}
	}
	if g.curve != "" {
		switch {
		case s.curve != "":
			if normCurve(s.curve) != normCurve(g.curve) {
				return false
			}
		case len(curves) > 0:
			if !containsFold(curves, normCurve(g.curve)) {
				return false
			}
		}
	}
	return true
}

func containsFold(ss []string, s string) bool {
	for _, v := range ss {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// confidenceRank orders confidence levels for "keep the higher one".
func confidenceRank(c findings.Confidence) int {
	switch c {
	case findings.ConfidenceHigh:
		return 5
	case findings.ConfidenceMediumHigh:
		return 4
	case findings.ConfidenceMedium:
		return 3
	case findings.ConfidenceMediumLow:
		return 2
	case findings.ConfidenceLow:
		return 1
	}
	return 0
}
