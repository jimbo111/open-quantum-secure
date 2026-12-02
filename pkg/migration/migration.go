// Package migration generates language-specific PQC migration code snippets.
// Given a file path, a classical algorithm name, its cryptographic primitive,
// and the recommended PQC target algorithm, GenerateSnippet returns a
// ready-to-use before/after code example for the detected language.
package migration

import (
	"path/filepath"
	"strings"
)

// Snippet holds a generated migration code example for a single finding.
type Snippet struct {
	// Language is the target language or config format: "go", "python", "java",
	// "kotlin", "scala", "rust", "javascript", "typescript", "c", "cpp", "objc",
	// "csharp", "dotnet" (VB.NET / F#, shown in C#), "swift", "php", "ruby", or
	// "config".
	Language string

	// Before contains a short example of the detected classical usage (RSA
	// signing, ECDH, Ed25519, ...), or a one-line placeholder naming the
	// algorithm when no example exists for the language.
	Before string

	// After contains the PQC replacement code example, including necessary
	// import lines and the fallback library for older runtimes.
	After string

	// Explanation summarises the migration. Key-establishment snippets also
	// carry the hybrid-first recommendation (X25519MLKEM768 / X-Wing).
	Explanation string
}

// primitive constants used for matching. We keep these unexported so callers
// work only through the public API.
const (
	primitiveSigning     = "signing"
	primitiveSignature   = "signature"
	primitiveKEM         = "kem"
	primitiveKeyExchange = "key-exchange"
	primitiveKeyAgree    = "key-agree"
)

// isSigning reports whether p looks like a digital-signature primitive.
func isSigning(p string) bool {
	p = strings.ToLower(p)
	return p == primitiveSigning || p == primitiveSignature
}

// isKEM reports whether p looks like a key-encapsulation / key-exchange
// primitive.
func isKEM(p string) bool {
	p = strings.ToLower(p)
	return p == primitiveKEM || p == primitiveKeyExchange || p == primitiveKeyAgree
}

// isSafePQC reports whether alg is already a PQC-safe algorithm name. These
// must never generate a migration snippet regardless of the primitive hint.
func isSafePQC(alg string) bool {
	upper := strings.ToUpper(alg)
	// Prefix-based check covers all variants (ML-DSA-44/65/87, ML-KEM-512/768/1024,
	// SLH-DSA-*, HQC-*, etc.) as well as the bare family names.
	// Pre-standard aliases (KYBER/DILITHIUM/SPHINCS+) are deliberately NOT
	// listed: since the G2 classification change they classify RiskDeprecated
	// with ML-KEM/ML-DSA/SLH-DSA migration targets, so they need snippets —
	// early-outing here contradicted the classifier (wave-2 review C27).
	// XMSS/LMS stay: SP 800-208 final standards, genuinely nothing to migrate.
	for _, prefix := range []string{
		"ML-DSA", "ML-KEM", "SLH-DSA",
		"XMSS", "LMS",
		"HQC",
	} {
		if upper == prefix || strings.HasPrefix(upper, prefix+"-") {
			return true
		}
	}
	return false
}

// familyFromTargetAlg infers snippet family ("sign" or "kem") from the PQC target
// algorithm. ML-KEM → "kem", ML-DSA/SLH-DSA → "sign". Returns "" when the target
// does not map to a known PQC family.
//
// Used by GenerateSnippet as an override: when the primitive hint disagrees with
// the classical algorithm's hardcoded family (e.g. quantum pkg recommends ML-KEM
// for RSA used as encryption, but classicalAlgFamily("RSA") returns "sign"), the
// target-derived family wins so the emitted code matches the recommended algorithm.
func familyFromTargetAlg(targetAlg string) string {
	upper := strings.ToUpper(targetAlg)
	switch {
	case strings.HasPrefix(upper, "ML-KEM") || strings.HasPrefix(upper, "MLKEM"):
		return "kem"
	case strings.HasPrefix(upper, "ML-DSA") || strings.HasPrefix(upper, "MLDSA"),
		strings.HasPrefix(upper, "SLH-DSA") || strings.HasPrefix(upper, "SLHDSA"):
		return "sign"
	}
	return ""
}

// pqcStdSuffix returns a parenthetical FIPS standard suffix for a PQC target,
// or an empty string when the target is unknown. Used to build explanation
// strings without hardcoding the standard number — so SLH-DSA targets render
// as "(FIPS 205)" instead of the incorrect "(FIPS 204)".
func pqcStdSuffix(targetAlg string) string {
	std := fipsStandardFor(targetAlg)
	if std == "" {
		return ""
	}
	return " (" + std + ")"
}

// fipsStandardFor returns the NIST FIPS publication that standardises targetAlg.
// ML-KEM → FIPS 203, ML-DSA → FIPS 204, SLH-DSA → FIPS 205. Returns "" otherwise.
func fipsStandardFor(targetAlg string) string {
	upper := strings.ToUpper(targetAlg)
	switch {
	case strings.HasPrefix(upper, "ML-KEM") || strings.HasPrefix(upper, "MLKEM"):
		return "FIPS 203"
	case strings.HasPrefix(upper, "ML-DSA") || strings.HasPrefix(upper, "MLDSA"):
		return "FIPS 204"
	case strings.HasPrefix(upper, "SLH-DSA") || strings.HasPrefix(upper, "SLHDSA"):
		return "FIPS 205"
	}
	return ""
}

// classicalAlgFamily maps an arbitrary classical algorithm name (case-insensitive)
// to a canonical two-value family: "sign" or "kem".
// Returns "" when the algorithm is already PQC-safe or is unrecognised.
func classicalAlgFamily(alg string) string {
	switch strings.ToUpper(alg) {
	// Signing
	case "RSA", "RSASSA-PKCS1", "RSASSA-PSS",
		"DSA", "ECDSA", "EDDSA", "ED25519", "ED448",
		"KCDSA", "EC-KCDSA":
		return "sign"

	// Key encapsulation / key exchange
	case "ECDH", "ECDHE", "X25519", "X448",
		"DH", "FFDH", "DIFFIE-HELLMAN",
		"RSAES-PKCS1", "RSAES-OAEP",
		"ELGAMAL", "ECIES", "MQV", "ECMQV":
		return "kem"

	// Pre-standard PQC names — no migration needed, they already map to PQC.
	// Also catches DILITHIUM / KYBER / ML-DSA / ML-KEM / SLH-DSA etc.
	default:
		return ""
	}
}

// extractBaseAlg strips key-size or curve suffixes from compound algorithm names.
// "RSA-2048" → "RSA", "ECDSA-P256" → "ECDSA", "AES-256-GCM" → "AES",
// "X25519" → "X25519" (no hyphen-digit boundary).
func extractBaseAlg(alg string) string {
	// Find the first hyphen followed by a digit — everything before it is the base.
	for i := 0; i < len(alg)-1; i++ {
		if alg[i] == '-' && alg[i+1] >= '0' && alg[i+1] <= '9' {
			return alg[:i]
		}
	}
	// Also handle "ECDSA-P256" — hyphen followed by 'P' + digits
	for i := 0; i < len(alg)-2; i++ {
		if alg[i] == '-' && (alg[i+1] == 'P' || alg[i+1] == 'p') && alg[i+2] >= '0' && alg[i+2] <= '9' {
			return alg[:i]
		}
	}
	return alg
}

// langFromExt maps a file extension (dot included, lower-cased) to a language
// token. Config-like extensions all collapse to "config". Every source
// extension that pkg/engines/langext.go scans has a mapping, so a finding in
// a scanned source file always gets a snippet.
func langFromExt(ext string) string {
	switch ext {
	case ".go":
		return "go"
	case ".py", ".pyi", ".pyw":
		return "python"
	case ".java":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".scala", ".sbt":
		return "scala"
	case ".rs":
		return "rust"
	case ".js", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".c", ".h":
		return "c"
	case ".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".inl":
		return "cpp"
	case ".m", ".mm":
		return "objc"
	case ".cs", ".csx":
		return "csharp"
	case ".vb", ".fs":
		return "dotnet"
	case ".swift":
		return "swift"
	case ".php", ".php3", ".php4", ".php5", ".phtml":
		return "php"
	case ".rb", ".rake", ".gemspec":
		return "ruby"
	case ".yml", ".yaml", ".conf", ".nginx", ".cnf", ".cfg",
		".properties", ".toml", ".json", ".xml", ".ini", ".hcl", ".env",
		".tf", ".tfvars":
		return "config"
	default:
		return ""
	}
}

// GenerateSnippet returns a language-specific PQC migration snippet.
//
// Parameters:
//   - filePath     – path of the source file (extension determines language)
//   - classicalAlg – detected classical algorithm name, e.g. "RSA", "ECDSA",
//     "X25519"
//   - primitive     – cryptographic primitive hint, e.g. "signature",
//     "key-exchange" (may be empty)
//   - targetAlg     – recommended PQC algorithm, e.g. "ML-DSA-65",
//     "ML-KEM-768"
//
// Returns nil when:
//   - the file extension is not recognised
//   - the algorithm is already PQC-safe (classicalAlgFamily returns "")
//   - no snippet exists for the language/primitive combination
func GenerateSnippet(filePath, classicalAlg, primitive, targetAlg string) *Snippet {
	lang := langFromExt(strings.ToLower(filepath.Ext(filePath)))
	if lang == "" {
		// Extensionless server config files are common on Debian/Ubuntu
		// (e.g. /etc/nginx/sites-available/default, /etc/haproxy/haproxy).
		// Detect them by path so configSnippet can still run.
		if isExtensionlessConfigPath(filePath) {
			lang = "config"
		} else {
			return nil
		}
	}

	// Bail out immediately for PQC-safe algorithms — no migration needed.
	if isSafePQC(classicalAlg) {
		return nil
	}

	// Normalize compound names like "RSA-2048" or "ECDSA-P256" to base form
	// for family lookup. Take first segment before any hyphen-digit boundary.
	baseAlg := extractBaseAlg(classicalAlg)
	family := classicalAlgFamily(baseAlg)
	if family == "" {
		// Resolve ambiguity using the primitive hint when the algorithm name
		// alone is not enough (e.g. generic "RSA" used for encryption vs.
		// signing). We also allow the caller to override via primitive.
		if isSigning(primitive) {
			family = "sign"
		} else if isKEM(primitive) {
			family = "kem"
		} else {
			return nil
		}
	}

	// targetAlg may be empty when the caller omits it; fall back to
	// sensible defaults per family so snippets are always useful.
	target := targetAlg
	if target == "" {
		if family == "sign" {
			target = "ML-DSA-65"
		} else {
			target = "ML-KEM-768"
		}
	}

	// Target-derived family overrides classical family when they disagree.
	// Prevents the bug where RSA (classicalAlgFamily="sign") paired with a
	// KEM target (e.g. ML-KEM-768, picked by pkg/quantum for RSA used in
	// encryption/KEM context) produced signing code calling oqs.Signature
	// on a KEM algorithm — runtime-invalid and misleading.
	if tf := familyFromTargetAlg(target); tf != "" && tf != family {
		family = tf
	}

	c := snippetCtx{
		lang:         lang,
		classicalAlg: classicalAlg,
		primitive:    primitive,
		family:       family,
		kind:         classicalKind(baseAlg, family),
		target:       target,
	}

	switch lang {
	case "go":
		return goSnippet(c)
	case "python":
		return pythonSnippet(c)
	case "java", "kotlin", "scala":
		return javaSnippet(c)
	case "rust":
		return rustSnippet(c)
	case "javascript", "typescript":
		return jsSnippet(c)
	case "c", "cpp", "objc":
		return cSnippet(c)
	case "csharp", "dotnet":
		return csharpSnippet(c)
	case "swift":
		return swiftSnippet(c)
	case "php":
		return phpSnippet(c)
	case "ruby":
		return rubySnippet(c)
	case "config":
		return configSnippet(c, filePath)
	}
	return nil
}
