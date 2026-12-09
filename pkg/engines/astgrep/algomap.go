package astgrep

import (
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// ruleMeta holds the algorithm/primitive metadata attached to a rule, sourced
// from the rule YAML's `metadata:` block (loaded at rule-flatten time) or the
// builtin table below. ast-grep's `scan --json` output does NOT echo rule
// metadata back per match, so the wrapper records it while flattening the rule
// files and consults it by ruleId when normalizing matches.
type ruleMeta struct {
	Algorithm string
	Primitive string
}

// builtinRuleMeta is the curated ruleID -> {algorithm, primitive} table for the
// embedded rule set. It mirrors the `metadata:` blocks in rules/*.yml and acts
// as a safety net when normalize runs without a loaded metadata map (unit
// tests, or a future caller that skips rule loading). An empty Algorithm means
// the rule is value-generic: the algorithm comes from a captured metavariable
// and no static name must ever be invented for it.
var builtinRuleMeta = map[string]ruleMeta{
	// Go
	"crypto-go-aes-new-cipher":            {"AES", "symmetric"},
	"crypto-go-rsa-generate-key":          {"RSA", "pke"},
	"crypto-go-rsa-encrypt-oaep":          {"RSA", "pke"},
	"crypto-go-rsa-encrypt-pkcs1v15":      {"RSA", "pke"},
	"crypto-go-rsa-sign-pkcs1v15":         {"RSA", "signature"},
	"crypto-go-rsa-sign-pss":              {"RSA", "signature"},
	"crypto-go-ecdsa-generate-key":        {"ECDSA", "signature"},
	"crypto-go-ecdsa-sign":                {"ECDSA", "signature"},
	"crypto-go-ecdsa-sign-asn1":           {"ECDSA", "signature"},
	"crypto-go-ed25519-generate-key":      {"Ed25519", "signature"},
	"crypto-go-des-new-cipher":            {"DES", "symmetric"},
	"crypto-go-des-new-triple-des-cipher": {"3DES", "symmetric"},
	"crypto-go-rc4-new-cipher":            {"RC4", "symmetric"},
	"crypto-go-chacha20poly1305-new":      {"ChaCha20-Poly1305", "ae"},
	"crypto-go-dsa-generate-parameters":   {"DSA", "signature"},
	"crypto-go-dsa-generate-key":          {"DSA", "signature"},
	"crypto-go-dsa-sign":                  {"DSA", "signature"},
	// Signature algorithm from the template or the signing key (captures).
	"crypto-go-x509-create-certificate": {"", "signature"},
	"crypto-go-sha256-new":              {"SHA-256", "hash"},
	"crypto-go-sha512-new":              {"SHA-512", "hash"},
	"crypto-go-sha1-new":                {"SHA-1", "hash"},
	"crypto-go-md5-new":                 {"MD5", "hash"},
	"crypto-go-hmac-new":                {"HMAC", "mac"},
	"crypto-go-tls-min-version":         {"", "protocol"},
	"crypto-go-tls-curve-preferences":   {"", "key-agree"},
	"crypto-go-tls-max-version":         {"", "protocol"},
	"crypto-go-ecdh-generate-key":       {"ECDH", "key-agree"},
	"crypto-go-mlkem-768":               {"ML-KEM-768", "kem"},
	"crypto-go-mlkem-1024":              {"ML-KEM-1024", "kem"},
	// golang-jwt signing-method constant ($JWA) and a circl PQC package
	// call (the package name is the parameter set, captured as $ALGO).
	"crypto-go-jwt-signing-method": {"", "signature"},
	"crypto-go-circl-pqc":          {"", "kem"},
	// Java (all value-generic: $ALGO carries the algorithm string)
	"crypto-java-cipher":             {"", "symmetric"},
	"crypto-java-message-digest":     {"", "hash"},
	"crypto-java-key-pair-generator": {"", "pke"},
	"crypto-java-key-generator":      {"", "symmetric"},
	"crypto-java-secret-key-factory": {"", "symmetric"},
	"crypto-java-mac":                {"", "mac"},
	"crypto-java-signature":          {"", "signature"},
	"crypto-java-key-agreement":      {"", "key-agree"},
	// getInstance(algorithm, provider) forms, and JCA KEM (Java 21).
	"crypto-java-cipher-provider":             {"", "symmetric"},
	"crypto-java-key-pair-generator-provider": {"", "pke"},
	"crypto-java-signature-provider":          {"", "signature"},
	"crypto-java-key-agreement-provider":      {"", "key-agree"},
	"crypto-java-kem":                         {"", "kem"},
	// jjwt SignatureAlgorithm.X / Jwts.SIG.X, nimbus JWSAlgorithm.X ($JWA).
	"crypto-java-jwt-signature-algorithm": {"", "signature"},
	// Agility observation, no algorithm (see pinnedProtocolRules).
	"crypto-java-ssl-context-max-version": {"", "protocol"},
	// Python
	"crypto-python-hashlib-new":                             {"", "hash"},
	"crypto-python-hashlib-sha256":                          {"SHA-256", "hash"},
	"crypto-python-hashlib-sha1":                            {"SHA-1", "hash"},
	"crypto-python-hashlib-md5":                             {"MD5", "hash"},
	"crypto-python-hashlib-other":                           {"", "hash"},
	"crypto-python-pycryptodome-aes":                        {"AES", "symmetric"},
	"crypto-python-pycryptodome-rsa-generate":               {"RSA", "pke"},
	"crypto-python-pycryptodome-legacy-cipher":              {"", "symmetric"},
	"crypto-python-pycryptodome-rsa-signature":              {"RSA", "signature"},
	"crypto-python-pycryptodome-rsa-cipher":                 {"RSA", "pke"},
	"crypto-python-cryptography-hazmat-rsa-sign":            {"RSA", "signature"},
	"crypto-python-cryptography-hazmat-ecdsa-sign":          {"ECDSA", "signature"},
	"crypto-python-cryptography-hazmat-rsa-encrypt":         {"RSA", "pke"},
	"crypto-python-pyjwt-encode":                            {"", "signature"},
	"crypto-python-cryptography-hazmat-aes":                 {"AES", "symmetric"},
	"crypto-python-cryptography-hazmat-legacy-cipher":       {"", "symmetric"},
	"crypto-python-cryptography-hazmat-rsa":                 {"RSA", "pke"},
	"crypto-python-cryptography-hazmat-ec":                  {"ECDSA", "signature"},
	"crypto-python-cryptography-hazmat-dsa":                 {"DSA", "signature"},
	"crypto-python-cryptography-hazmat-dh":                  {"DH", "key-agree"},
	"crypto-python-cryptography-hazmat-curve25519-generate": {"", "key-agree"},
	"crypto-python-cryptography-pqc-generate":               {"", "kem"},
	"crypto-python-oqs-key-encapsulation":                   {"", "kem"},
	"crypto-python-oqs-signature":                           {"", "signature"},
	"crypto-python-ssl-wrap-socket":                         {"TLS", "protocol"},
	// OpenSSL (cipher/digest selectors are parsed from captures). The C++
	// twins in crypto-cpp.yml ("-cpp" ids) resolve via lookupBuiltinRuleMeta.
	"crypto-openssl-evp-encrypt-init":           {"", "symmetric"},
	"crypto-openssl-evp-encrypt-init-ex":        {"", "symmetric"},
	"crypto-openssl-evp-decrypt-init":           {"", "symmetric"},
	"crypto-openssl-evp-decrypt-init-ex":        {"", "symmetric"},
	"crypto-openssl-evp-digest-init":            {"", "hash"},
	"crypto-openssl-evp-digest-init-ex":         {"", "hash"},
	"crypto-openssl-ssl-ctx-new":                {"TLS", "protocol"},
	"crypto-openssl-rsa-generate-key-ex":        {"RSA", "pke"},
	"crypto-openssl-evp-pkey-ctx-new-id":        {"", "pke"},
	"crypto-openssl-evp-cipher-fetch":           {"", "symmetric"},
	"crypto-openssl-evp-md-fetch":               {"", "hash"},
	"crypto-openssl-hmac-init-ex":               {"HMAC", "mac"},
	"crypto-openssl-evp-pkey-ctx-new-from-name": {"", "pke"},
	"crypto-openssl-tls-groups-list":            {"", "key-agree"},
	"crypto-openssl-evp-pkey-q-keygen":          {"", "pke"},
	// liboqs: the algorithm is the OQS_KEM_alg_* / OQS_SIG_alg_* argument.
	"crypto-openssl-oqs-kem-new": {"", "kem"},
	"crypto-openssl-oqs-sig-new": {"", "signature"},
	// C#
	"crypto-csharp-rsa-create":                  {"RSA", "pke"},
	"crypto-csharp-rsa-crypto-service-provider": {"RSA", "pke"},
	"crypto-csharp-ecdsa-create":                {"ECDSA", "signature"},
	"crypto-csharp-ecdh-create":                 {"ECDH", "key-agree"},
	"crypto-csharp-mlkem-generate-key":          {"ML-KEM", "kem"},
	"crypto-csharp-mldsa-generate-key":          {"ML-DSA", "signature"},
	// Microsoft.IdentityModel.Tokens SecurityAlgorithms.X ($JWA).
	"crypto-csharp-security-algorithms": {"", "signature"},
	// Rust
	"crypto-rust-rsa-private-key-new":    {"RSA", "pke"},
	"crypto-rust-ecdsa-crate":            {"ECDSA", "signature"},
	"crypto-rust-ring-signature-ecdsa":   {"ECDSA", "signature"},
	"crypto-rust-ring-signature-rsa":     {"RSA", "signature"},
	"crypto-rust-ring-signature-ed25519": {"Ed25519", "signature"},
	"crypto-rust-ring-agreement-ecdh":    {"ECDH", "key-agree"},
	"crypto-rust-ring-agreement-x25519":  {"X25519", "key-agree"},
	"crypto-rust-ml-kem":                 {"", "kem"},
	"crypto-rust-rustls-x25519mlkem768":  {"X25519MLKEM768", "kem"},
	// Node.js / TypeScript ("-ts" id variants resolve via lookupBuiltinRuleMeta)
	"crypto-node-create-hash":                    {"", "hash"},
	"crypto-node-generate-key-pair":              {"", "pke"},
	"crypto-node-generate-key-pair-sync":         {"", "pke"},
	"crypto-node-generate-key-pair-modulus":      {"", "pke"},
	"crypto-node-generate-key-pair-sync-modulus": {"", "pke"},
	"crypto-node-create-diffie-hellman":          {"DH", "key-agree"},
	"crypto-node-create-ecdh":                    {"ECDH", "key-agree"},
	"crypto-node-create-sign":                    {"", "signature"},
	"crypto-node-create-verify":                  {"", "signature"},
	"crypto-node-jwt-sign":                       {"", "signature"},
	"crypto-node-create-cipheriv":                {"", "symmetric"},
	"crypto-node-forge-rsa-generate-key-pair":    {"RSA", "pke"},
	// @noble/post-quantum: ml_kem768.keygen(), ml_dsa65.sign(), ...
	"crypto-node-noble-post-quantum": {"", "kem"},
	// One rule for every algorithm generateKey accepts (ECDSA, ECDH, RSA-PSS,
	// RSA-OAEP, AES-GCM, HMAC, ...): no static primitive — refinePrimitive
	// derives it from the captured algorithm name.
	"crypto-node-webcrypto-generate-key": {"", ""},
}

// lookupBuiltinRuleMeta resolves a ruleID in the builtin table, treating a
// trailing "-ts" as the TypeScript variant and a trailing "-cpp" as the C++
// variant of the same rule.
func lookupBuiltinRuleMeta(ruleID string) (ruleMeta, bool) {
	if rm, ok := builtinRuleMeta[ruleID]; ok {
		return rm, true
	}
	for _, suffix := range []string{"-ts", "-cpp"} {
		if trimmed := strings.TrimSuffix(ruleID, suffix); trimmed != ruleID {
			if rm, ok := builtinRuleMeta[trimmed]; ok {
				return rm, true
			}
		}
	}
	return ruleMeta{}, false
}

// algoTokenNames maps captured algorithm tokens (Node type strings, hashlib
// names, JWA signing tokens, ...) and ruleID tokens to canonical names the
// quantum classifier recognizes. Keys are lowercase.
var algoTokenNames = map[string]string{
	"rsa": "RSA", "dsa": "DSA",
	"ec": "ECDSA", "ecdsa": "ECDSA", "ecdh": "ECDH",
	"dh": "DH", "diffie-hellman": "DH", "diffiehellman": "DH",
	"ed25519": "Ed25519", "ed448": "Ed448",
	"x25519": "X25519", "x448": "X448",
	"md2": "MD2", "md4": "MD4", "md5": "MD5",
	"sha1": "SHA-1", "sha-1": "SHA-1",
	"sha224": "SHA-224", "sha-224": "SHA-224",
	"sha256": "SHA-256", "sha-256": "SHA-256",
	"sha384": "SHA-384", "sha-384": "SHA-384",
	"sha512": "SHA-512", "sha-512": "SHA-512",
	"sha3-224": "SHA3-224", "sha3-256": "SHA3-256",
	"sha3-384": "SHA3-384", "sha3-512": "SHA3-512",
	// OpenSSL 3 provider names for the SHA-2 family.
	"sha2-224": "SHA-224", "sha2-256": "SHA-256",
	"sha2-384": "SHA-384", "sha2-512": "SHA-512",
	"blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
	"shake128": "SHAKE128", "shake-128": "SHAKE128",
	"shake256": "SHAKE256", "shake-256": "SHAKE256",
	"aes": "AES", "des": "DES", "3des": "3DES",
	"des-ede3": "3DES", "desede": "3DES", "tripledes": "3DES",
	"rc2": "RC2", "rc4": "RC4", "blowfish": "Blowfish",
	// PyCryptodome cipher module names (DES3.new, ARC4.new, ...) and the
	// OpenSSL short name for Blowfish.
	"des3": "3DES", "arc4": "RC4", "arc2": "RC2", "cast": "CAST5", "cast5": "CAST5",
	"bf":       "Blowfish",
	"rsa-pss":  "RSA-PSS",
	"chacha20": "ChaCha20",
	"hmac":     "HMAC",
	"tls":      "TLS",
	// JWA signing tokens (RFC 7518) as used by jsonwebtoken / jose.
	"rs256": "RSA", "rs384": "RSA", "rs512": "RSA",
	"ps256": "RSA", "ps384": "RSA", "ps512": "RSA",
	"es256": "ECDSA", "es384": "ECDSA", "es512": "ECDSA", "es256k": "ECDSA",
	"hs256": "HMAC-SHA256", "hs384": "HMAC-SHA384", "hs512": "HMAC-SHA512",
	"eddsa": "Ed25519",
	// PQC tokens, mainly for ruleID inference over external rule packs.
	"mlkem": "ML-KEM", "ml-kem": "ML-KEM",
	"mlkem512": "MLKEM512", "mlkem768": "MLKEM768", "mlkem1024": "MLKEM1024",
	"mldsa": "ML-DSA", "ml-dsa": "ML-DSA",
	"kyber": "Kyber", "kyber512": "Kyber512", "kyber768": "Kyber768", "kyber1024": "Kyber1024",
	"dilithium": "Dilithium",
}

// canonicalAlgoName maps a captured token to a canonical algorithm name, or ""
// when the token is not recognized. Case-insensitive.
func canonicalAlgoName(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return ""
	}
	// Post-quantum names first: the table below keeps compact spellings
	// ("MLKEM768") for ruleID inference, but a captured value is normalized
	// to the FIPS 203/204 parameter-set name or the IANA hybrid group name.
	if name := canonicalPQCName(t); name != "" {
		return name
	}
	lower := strings.ToLower(t)
	if name, ok := algoTokenNames[lower]; ok {
		return name
	}
	// hashlib spells digests with underscores: sha3_256, shake_128.
	if strings.Contains(lower, "_") {
		if name, ok := algoTokenNames[strings.ReplaceAll(lower, "_", "-")]; ok {
			return name
		}
	}
	// Java JCA signature transforms: "SHA256withRSA", "SHA256withECDSA", ...
	// collapse to the signature scheme. One over a broken digest
	// ("SHA1withRSA", "MD5withRSA") keeps its own name, which the classifier
	// rates as forgeable today rather than as a plain RSA signature.
	if quantum.BrokenSignatureDigest(t) != "" {
		return t
	}
	upper := strings.ToUpper(t)
	switch {
	case strings.Contains(upper, "WITHRSA"):
		return "RSA"
	case strings.Contains(upper, "WITHECDSA"):
		return "ECDSA"
	case strings.Contains(upper, "WITHDSA"):
		return "DSA"
	}
	// Java JCA MAC names: "HmacSHA256" -> "HMAC-SHA256".
	if rest, ok := strings.CutPrefix(lower, "hmac"); ok {
		if rest == "" {
			return "HMAC"
		}
		return "HMAC-" + strings.ToUpper(rest)
	}
	return ""
}

// hybridGroupNames maps the compact lowercase spelling of the TLS hybrid
// key-exchange groups to their IANA names (the spelling pkg/quantum treats as
// quantum-safe).
var hybridGroupNames = map[string]string{
	"x25519mlkem768":     "X25519MLKEM768",
	"secp256r1mlkem768":  "SecP256r1MLKEM768",
	"secp384r1mlkem1024": "SecP384r1MLKEM1024",
	"curvesm2mlkem768":   "curveSM2MLKEM768",
}

// canonicalPQCName normalizes post-quantum algorithm spellings:
//
//	"ml-kem-768", "MLKEM768", "MLKem768", "ml_kem_768" -> "ML-KEM-768"
//	"ML-DSA-65", "MLDsa65", "mldsa65"                   -> "ML-DSA-65"
//	"SLH-DSA-SHA2-128s"                                 -> "SLH-DSA"
//	"x25519mlkem768"                                    -> "X25519MLKEM768"
//
// It returns "" for anything else, including the pre-standard Kyber and
// Dilithium names (those keep their own spelling so the classifier can tell
// them apart from the final standards).
func canonicalPQCName(s string) string {
	compact := strings.ToLower(strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == ' ' {
			return -1
		}
		return r
	}, strings.TrimSpace(s)))
	if compact == "" {
		return ""
	}
	if name, ok := hybridGroupNames[compact]; ok {
		return name
	}
	if rest, ok := strings.CutPrefix(compact, "mlkem"); ok {
		switch rest {
		case "":
			return "ML-KEM"
		case "512", "768", "1024":
			return "ML-KEM-" + rest
		}
		return ""
	}
	if rest, ok := strings.CutPrefix(compact, "mldsa"); ok {
		switch rest {
		case "":
			return "ML-DSA"
		case "44", "65", "87":
			return "ML-DSA-" + rest
		}
		return ""
	}
	if strings.HasPrefix(compact, "slhdsa") {
		return "SLH-DSA"
	}
	return ""
}

// classicalGroupNames maps lowercase TLS group tokens (Go tls.CurveID
// constants and OpenSSL group names) to the key-agreement algorithm they
// select.
var classicalGroupNames = map[string]string{
	"x25519": "X25519", "x448": "X448",
	"curvep256": "ECDH", "curvep384": "ECDH", "curvep521": "ECDH",
	"p-256": "ECDH", "p-384": "ECDH", "p-521": "ECDH",
	"p256": "ECDH", "p384": "ECDH", "p521": "ECDH",
	"prime256v1": "ECDH", "secp256r1": "ECDH", "secp384r1": "ECDH", "secp521r1": "ECDH",
	"secp256k1":       "ECDH",
	"brainpoolp256r1": "ECDH", "brainpoolp384r1": "ECDH", "brainpoolp512r1": "ECDH",
	"ffdhe2048": "DH", "ffdhe3072": "DH", "ffdhe4096": "DH",
	"ffdhe6144": "DH", "ffdhe8192": "DH",
}

// resolveGroupList reads a captured TLS key-exchange group list — a Go
// `[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}` literal or an OpenSSL
// "X25519MLKEM768:X25519" string — and returns the (algorithm, primitive) the
// finding should carry:
//
//   - a list that offers an ML-KEM hybrid (or pure ML-KEM) group anywhere is
//     reported as that group with primitive "kem": post-quantum key exchange
//     is available to a peer that supports it;
//   - a classical-only list is reported as its first recognized group with
//     primitive "key-agree": the list pins the connection to quantum-
//     vulnerable key exchange.
//
// Returns ("", "") when no token is a known group (e.g. a variable name).
func resolveGroupList(raw string) (string, string) {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ':', ',', '/', '{', '}', '[', ']', '(', ')', '"', '\'', '`', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	})
	classical := ""
	for _, tok := range tokens {
		// OpenSSL 3.5 group-list syntax: "?" (ignore if unknown), "*" (send a
		// key share), "-" (remove) prefixes. A removed group is not offered.
		if strings.HasPrefix(tok, "-") {
			continue
		}
		tok = strings.TrimLeft(tok, "?*+")
		// Go: tls.X25519MLKEM768 -> X25519MLKEM768.
		if i := strings.LastIndex(tok, "."); i >= 0 {
			tok = tok[i+1:]
		}
		if tok == "" {
			continue
		}
		if name := canonicalPQCName(tok); name != "" {
			return name, "kem"
		}
		if classical == "" {
			if name, ok := classicalGroupNames[strings.ToLower(tok)]; ok {
				classical = name
			}
		}
	}
	if classical != "" {
		return classical, "key-agree"
	}
	return "", ""
}

// refinePrimitive corrects a rule's static primitive when the resolved
// algorithm name says otherwise. Value-generic rules (Node generateKeyPair,
// EVP_PKEY_CTX_new_from_name, the pyca generate() rules) carry one primitive
// in metadata but match several algorithm families.
func refinePrimitive(name, primitive string) string {
	switch {
	case strings.HasPrefix(name, "ML-KEM"):
		return "kem"
	case strings.HasPrefix(name, "ML-DSA"), strings.HasPrefix(name, "SLH-DSA"):
		return "signature"
	}
	if _, ok := hybridGroupNames[strings.ToLower(name)]; ok {
		return "kem"
	}
	// Single-purpose families: the algorithm fixes the primitive whatever the
	// rule declared. generateKeyPair('ec'), KeyPairGenerator.getInstance("EC")
	// and WebCrypto generateKey({name: 'ECDSA'}) all come from rules that
	// match RSA too; tagging their ECDSA findings "pke" sent them to an
	// ML-KEM migration target.
	switch name {
	case "ECDSA", "DSA", "Ed25519", "Ed448":
		return "signature"
	case "ECDH", "DH", "X25519", "X448":
		return "key-agree"
	}
	// RSA is dual-use, so the rule's primitive stands unless the name spells
	// out the scheme (WebCrypto / JCA: RSA-PSS, RSASSA-PKCS1-v1_5, RSA-OAEP).
	upper := strings.ToUpper(name)
	switch {
	case upper == "RSA-PSS", strings.HasPrefix(upper, "RSASSA"):
		return "signature"
	case upper == "RSA-OAEP", strings.HasPrefix(upper, "RSAES"):
		return "pke"
	}
	// RSA is never a symmetric cipher, a hash or a MAC. A rule with one of
	// those primitives that resolves to RSA is a cipher-style API used for
	// RSA encryption — Java's Cipher.getInstance("RSA/ECB/PKCS1Padding") —
	// which is key transport.
	if upper == "RSA" || strings.HasPrefix(upper, "RSA/") {
		switch primitive {
		case "symmetric", "hash", "mac":
			return "pke"
		}
	}
	// A symmetric or MAC algorithm matched by a rule that has no primitive
	// of its own, or an asymmetric one (WebCrypto generateKey({name:
	// 'AES-GCM'}), jwt.sign with HS256).
	switch primitive {
	case "", "asymmetric", "pke", "kem", "key-agree", "signature":
		switch {
		case upper == "AES" || strings.HasPrefix(upper, "AES-") || strings.HasPrefix(upper, "AES/"):
			return "symmetric"
		case upper == "HMAC" || strings.HasPrefix(upper, "HMAC-"):
			return "mac"
		}
	}
	return primitive
}

// identifierSuffixes are type-name suffixes stripped from an unquoted capture
// before it is looked up: X25519PrivateKey -> X25519.
var identifierSuffixes = []string{"PrivateKey", "PublicKey", "KeyPair"}

// resolveIdentifier canonicalizes an unquoted identifier capture whose last
// path segment names an algorithm: `x25519.X25519PrivateKey` -> X25519,
// `MLKemAlgorithm.MLKem768` -> ML-KEM-768. Anything that is not a plain
// dotted/scoped identifier, or whose last segment is not a known algorithm
// token, resolves to "" — a variable name is never turned into an algorithm.
func resolveIdentifier(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\n(){}[],\"'`") {
		return ""
	}
	seg := s
	if i := strings.LastIndex(seg, "::"); i >= 0 {
		seg = seg[i+2:]
	}
	if i := strings.LastIndex(seg, "."); i >= 0 {
		seg = seg[i+1:]
	}
	for _, suffix := range identifierSuffixes {
		if trimmed := strings.TrimSuffix(seg, suffix); trimmed != seg && trimmed != "" {
			seg = trimmed
			break
		}
	}
	if seg == s {
		// Nothing was stripped: canonicalAlgoName already had its chance.
		return ""
	}
	return canonicalAlgoName(seg)
}

// evpFamilyNames maps the first identifier segment of OpenSSL EVP selector
// functions (EVP_aes_128_cbc, EVP_sha256, ...) to canonical algorithm names.
var evpFamilyNames = map[string]string{
	"aes": "AES", "aria": "ARIA", "camellia": "Camellia",
	"chacha20": "ChaCha20", "sm4": "SM4",
	"des": "DES", "des3": "3DES", "bf": "Blowfish",
	"rc2": "RC2", "rc4": "RC4", "rc5": "RC5",
	"cast5": "CAST5", "seed": "SEED", "idea": "IDEA",
	"md4": "MD4", "md5": "MD5",
	"sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
	"sha384": "SHA-384", "sha512": "SHA-512",
	"sha3": "SHA3", "shake128": "SHAKE128", "shake256": "SHAKE256",
	"sm3": "SM3", "ripemd160": "RIPEMD-160",
	"blake2b512": "BLAKE2b", "blake2s256": "BLAKE2s",
}

// cipherModes are block/stream cipher modes recognized in identifiers.
var cipherModes = map[string]bool{
	"cbc": true, "ecb": true, "gcm": true, "ctr": true,
	"cfb": true, "cfb1": true, "cfb8": true, "ofb": true,
	"ccm": true, "xts": true, "ocb": true, "siv": true, "wrap": true,
}

// parseCryptoIdentifier parses OpenSSL-style selector identifiers into
// (algorithm, keySize, mode):
//
//	EVP_aes_128_cbc()  -> ("AES", 128, "CBC")
//	EVP_sha256()       -> ("SHA-256", 0, "")
//	sha256.New         -> ("SHA-256", 0, "")   (Go hash constructor value)
//	"AES-128-CBC"      -> ("AES", 128, "CBC")  (EVP_CIPHER_fetch name)
//	TLS_client_method()-> ("TLS", 0, "")
//
// Returns ("", 0, "") for anything unrecognized (e.g. a variable name).
func parseCryptoIdentifier(s string) (string, int, string) {
	id := strings.ToLower(strings.TrimSpace(s))
	id = strings.TrimSuffix(id, "()")
	if id == "" || strings.ContainsAny(id, " \t\n(){},") {
		return "", 0, ""
	}
	if strings.HasSuffix(id, "_method") {
		return parseTLSMethod(id), 0, ""
	}
	id = strings.TrimPrefix(id, "evp_")
	parts := strings.FieldsFunc(id, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	if len(parts) == 0 {
		return "", 0, ""
	}
	// Node / OpenSSL aliases with the key size fused to the family:
	// "aes128", "aes192", "aes256" (CBC).
	if rest, ok := strings.CutPrefix(parts[0], "aes"); ok && len(parts) == 1 {
		switch rest {
		case "128", "192", "256":
			n, _ := strconv.Atoi(rest)
			return "AES", n, ""
		}
	}
	family, ok := evpFamilyNames[parts[0]]
	if !ok {
		return "", 0, ""
	}
	// EVP_des_ede3_cbc -> Triple DES.
	if parts[0] == "des" && len(parts) > 1 && strings.HasPrefix(parts[1], "ede") {
		family = "3DES"
	}
	// EVP_sha3_256 -> SHA3-256 (the digit segment is a variant, not a key size).
	if parts[0] == "sha3" && len(parts) > 1 {
		if _, err := strconv.Atoi(parts[1]); err == nil {
			return "SHA3-" + parts[1], 0, ""
		}
		return "SHA3", 0, ""
	}
	bits := 0
	mode := ""
	for _, p := range parts[1:] {
		if n, err := strconv.Atoi(p); err == nil {
			if bits == 0 && (n == 128 || n == 192 || n == 256) {
				bits = n
			}
			continue
		}
		if mode == "" && cipherModes[p] {
			mode = strings.ToUpper(p)
		}
	}
	return family, bits, mode
}

// parseTLSMethod maps OpenSSL *_method selector names to protocol names.
// SSLv23_method is the version-flexible selector, so it maps to plain "TLS"
// (checked before the sslv2/sslv3 prefixes it shares).
func parseTLSMethod(id string) string {
	base := strings.TrimSuffix(id, "_method")
	base = strings.TrimSuffix(base, "_client")
	base = strings.TrimSuffix(base, "_server")
	switch {
	case strings.HasPrefix(base, "sslv23"):
		return "TLS"
	case strings.HasPrefix(base, "sslv3"):
		return "SSLv3"
	case strings.HasPrefix(base, "sslv2"):
		return "SSLv2"
	case strings.HasPrefix(base, "tlsv1_3"):
		return "TLSv1.3"
	case strings.HasPrefix(base, "tlsv1_2"):
		return "TLSv1.2"
	case strings.HasPrefix(base, "tlsv1_1"):
		return "TLSv1.1"
	case strings.HasPrefix(base, "tlsv1"):
		return "TLSv1.0"
	}
	return "TLS"
}

// inferAlgorithmFromRuleID is the generic fallback for unknown external rules:
// it scans the ruleID tokens for a recognizable algorithm token. Unlike the old
// last-segment fallback, it never invents names like "NEW" or "CONFIG" — if no
// token maps, the finding carries no algorithm rather than a poisoned one.
// External rule authors should prefer an explicit `metadata: {algorithm: ...}`.
func inferAlgorithmFromRuleID(ruleID string) string {
	if ruleID == "" {
		return ""
	}
	// Hybrid KEM ids must not resolve to their classical component token.
	compact := strings.ToLower(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, ruleID))
	if strings.Contains(compact, "x25519mlkem768") {
		return "X25519MLKEM768"
	}
	tokens := strings.FieldsFunc(strings.ToLower(ruleID), func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/' || r == ':'
	})
	for _, tok := range tokens {
		if name, ok := algoTokenNames[tok]; ok {
			return name
		}
	}
	return ""
}

// isQuotedLiteral reports whether the raw capture text is a string literal
// (matching leading/trailing quote character).
func isQuotedLiteral(s string) bool {
	if len(s) < 2 {
		return false
	}
	q := s[0]
	return (q == '"' || q == '\'' || q == '`') && s[len(s)-1] == q
}

// isHashName reports whether the parsed algorithm names a hash function.
func isHashName(n string) bool {
	u := strings.ToUpper(n)
	return strings.HasPrefix(u, "SHA") || strings.HasPrefix(u, "MD") ||
		strings.HasPrefix(u, "SM3") || strings.HasPrefix(u, "RIPEMD") ||
		strings.HasPrefix(u, "BLAKE2")
}

// resolveCapture canonicalizes a captured metavariable value into an algorithm
// name plus optional key size and mode. Priority: known token > parseable
// crypto identifier > verbatim string literal. Unquoted unrecognized captures
// (usually variable names) resolve to "" so metadata fallbacks apply.
func resolveCapture(raw string) (string, int, string) {
	rawTrim := strings.TrimSpace(raw)
	lit := strings.Trim(rawTrim, "\"'`")
	if lit == "" {
		return "", 0, ""
	}
	if name := canonicalAlgoName(lit); name != "" {
		return name, 0, ""
	}
	if name, bits, mode := parseCryptoIdentifier(lit); name != "" {
		return name, bits, mode
	}
	if !isQuotedLiteral(rawTrim) {
		// liboqs algorithm identifiers: OQS_KEM_alg_ml_kem_768,
		// OQS_SIG_alg_ml_dsa_65.
		for _, prefix := range []string{"OQS_KEM_alg_", "OQS_SIG_alg_"} {
			if rest, ok := strings.CutPrefix(lit, prefix); ok {
				return oqsAlgorithmName(rest), 0, ""
			}
		}
		// OpenSSL key-type constants: EVP_PKEY_RSA, EVP_PKEY_ED25519,
		// NID_X25519, EVP_PKEY_ML_KEM_768.
		for _, prefix := range []string{"EVP_PKEY_", "NID_"} {
			if rest, ok := strings.CutPrefix(lit, prefix); ok {
				return canonicalAlgoName(rest), 0, ""
			}
		}
		// Qualified or suffixed identifier: x25519.X25519PrivateKey,
		// MLKemAlgorithm.MLKem768.
		return resolveIdentifier(lit), 0, ""
	}
	if isQuotedLiteral(rawTrim) {
		// The code's own algorithm spelling, e.g. "AES/CBC/PKCS5Padding" —
		// keep it verbatim; the quantum classifier resolves family prefixes.
		return lit, 0, ""
	}
	return "", 0, ""
}

// oqsAlgorithmFamilies maps the family part of a liboqs algorithm identifier
// (the text after OQS_KEM_alg_ / OQS_SIG_alg_, lowercase) to the name the
// quantum classifier knows. Longest prefix first where one is a prefix of
// another. The ML-KEM / ML-DSA / SLH-DSA parameter sets and the pre-standard
// Kyber / Dilithium levels are handled in oqsAlgorithmName. Only families the
// quantum classifier rates are listed: a liboqs algorithm it does not know
// (BIKE, FrodoKEM, Classic McEliece, ...) resolves to no name rather than to
// one the classifier would report as an unrecognized, vulnerable KEM.
var oqsAlgorithmFamilies = []struct{ prefix, name string }{
	{"hqc", "HQC"},
	{"falcon", "Falcon"},
	{"sphincs", "SPHINCS+"},
	{"mayo", "MAYO"},
	{"uov", "UOV"},
	{"snova", "SNOVA"},
}

// oqsAlgorithmName maps the suffix of a liboqs algorithm identifier to a
// canonical name:
//
//	ml_kem_768               -> ML-KEM-768
//	ml_dsa_65                -> ML-DSA-65
//	slh_dsa_pure_sha2_128s   -> SLH-DSA
//	kyber_768                -> Kyber768   (pre-standard, kept distinct)
//	dilithium_3              -> Dilithium3
//	falcon_512               -> Falcon
//
// Unknown identifiers resolve to "".
func oqsAlgorithmName(suffix string) string {
	lower := strings.ToLower(strings.TrimSpace(suffix))
	if lower == "" {
		return ""
	}
	if name := canonicalPQCName(lower); name != "" {
		return name
	}
	for _, pre := range []struct{ prefix, name string }{{"kyber_", "Kyber"}, {"dilithium_", "Dilithium"}} {
		if rest, ok := strings.CutPrefix(lower, pre.prefix); ok {
			if _, err := strconv.Atoi(rest); err == nil {
				return pre.name + rest
			}
			return pre.name
		}
	}
	for _, f := range oqsAlgorithmFamilies {
		if strings.HasPrefix(lower, f.prefix) {
			return f.name
		}
	}
	return ""
}

// resolveJWA names the algorithm behind a JOSE/JWT algorithm constant
// captured as $JWA:
//
//	jwt.SigningMethodRS256 (golang-jwt)             -> RSA
//	SignatureAlgorithm.ES256, Jwts.SIG.ES256 (jjwt) -> ECDSA
//	JWSAlgorithm.EdDSA (nimbus)                     -> Ed25519
//	SecurityAlgorithms.HmacSha256 (.NET)            -> HMAC-SHA256
//	SecurityAlgorithms.RsaOAEP (.NET)               -> RSA-OAEP
//
// The JWA tokens go through the same table as the Python and Node JWT rules
// (algoTokenNames). Anything else resolves to "".
func resolveJWA(raw string) string {
	seg := lastSelector(raw)
	seg = strings.TrimPrefix(seg, "SigningMethod")
	if seg == "" {
		return ""
	}
	if isJWAToken(seg) {
		return canonicalAlgoName(seg)
	}
	// .NET SecurityAlgorithms member names.
	lower := strings.ToLower(seg)
	lower = strings.TrimSuffix(lower, "signature")
	switch {
	case strings.HasPrefix(lower, "rsaoaep"):
		return "RSA-OAEP"
	case strings.HasPrefix(lower, "rsapkcs1"):
		return "RSAES-PKCS1"
	case strings.HasPrefix(lower, "rsassapsssha"), strings.HasPrefix(lower, "rsasha"):
		return "RSA"
	case strings.HasPrefix(lower, "ecdsasha"):
		return "ECDSA"
	}
	if rest, ok := strings.CutPrefix(lower, "hmacsha"); ok {
		switch rest {
		case "256", "384", "512":
			return "HMAC-SHA" + rest
		}
	}
	return ""
}

// isJWAToken reports whether s is an RFC 7518 / RFC 8037 signing token:
// RS/PS/ES/HS + 256/384/512, ES256K, EdDSA.
func isJWAToken(s string) bool {
	upper := strings.ToUpper(s)
	if upper == "EDDSA" || upper == "ES256K" {
		return true
	}
	if len(upper) != 5 {
		return false
	}
	switch upper[:2] {
	case "RS", "PS", "ES", "HS":
	default:
		return false
	}
	switch upper[2:] {
	case "256", "384", "512":
		return true
	}
	return false
}

// capturedKeySize reads a numeric key-size metavariable ($BITS in the RSA
// keygen rules, $KS in hazmat rsa.generate_private_key, modulusLength in the
// Node keygen rules).
//
// $BITS is the size argument as written at the call site; when that is an
// identifier, the rules that follow it to its declaration bind the integer
// literal found there as $KEYSIZE. $SIZES is a Go dsa.ParameterSizes constant
// (dsa.L2048N256), and $KEYSRC the keygen call a signing key was assigned
// from (rsa.GenerateKey(rand.Reader, 2048)).
func capturedKeySize(m rawMatch) int {
	for _, key := range []string{"BITS", "KS", "MODULUSLENGTH", "KEYSIZE"} {
		mv, ok := m.MetaVars[key]
		if !ok {
			continue
		}
		if n := parseKeySizeLiteral(mv.Text); n > 0 {
			return n
		}
	}
	if mv, ok := m.MetaVars["SIZES"]; ok {
		// dsa.L2048N256 -> 2048
		t := mv.Text
		if i := strings.LastIndex(t, "."); i >= 0 {
			t = t[i+1:]
		}
		if rest, ok := strings.CutPrefix(t, "L"); ok {
			if i := strings.Index(rest, "N"); i > 0 {
				if n := parseKeySizeLiteral(rest[:i]); n > 0 {
					return n
				}
			}
		}
	}
	if mv, ok := m.MetaVars["KEYSRC"]; ok {
		t := strings.TrimSpace(mv.Text)
		if strings.HasPrefix(t, "rsa.GenerateKey(") && strings.HasSuffix(t, ")") {
			if i := strings.LastIndex(t, ","); i >= 0 {
				if n := parseKeySizeLiteral(t[i+1 : len(t)-1]); n > 0 {
					return n
				}
			}
		}
	}
	return 0
}

// parseKeySizeLiteral reads a decimal integer literal as a key size in bits.
// Digit separators (2_048) are accepted; anything else, including an
// identifier or an expression, yields 0.
func parseKeySizeLiteral(s string) int {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 1<<20 {
		return n
	}
	return 0
}

// goTLSVersionNames maps Go crypto/tls version constants to the protocol
// names the classifier rates.
var goTLSVersionNames = map[string]string{
	"VersionSSL30": "SSLv3",
	"VersionTLS10": "TLSv1.0",
	"VersionTLS11": "TLSv1.1",
	"VersionTLS12": "TLSv1.2",
	"VersionTLS13": "TLSv1.3",
}

// goX509SignatureAlgorithms maps Go x509.SignatureAlgorithm constants to the
// spelling of their String() method, which the classifier resolves to the
// signature scheme and, for MD5/SHA-1, flags as a broken digest.
var goX509SignatureAlgorithms = map[string]string{
	"MD2WithRSA":       "MD2-RSA",
	"MD5WithRSA":       "MD5-RSA",
	"SHA1WithRSA":      "SHA1-RSA",
	"SHA256WithRSA":    "SHA256-RSA",
	"SHA384WithRSA":    "SHA384-RSA",
	"SHA512WithRSA":    "SHA512-RSA",
	"SHA256WithRSAPSS": "SHA256-RSAPSS",
	"SHA384WithRSAPSS": "SHA384-RSAPSS",
	"SHA512WithRSAPSS": "SHA512-RSAPSS",
	"DSAWithSHA1":      "DSA-SHA1",
	"DSAWithSHA256":    "DSA-SHA256",
	"ECDSAWithSHA1":    "ECDSA-SHA1",
	"ECDSAWithSHA256":  "ECDSA-SHA256",
	"ECDSAWithSHA384":  "ECDSA-SHA384",
	"ECDSAWithSHA512":  "ECDSA-SHA512",
	"PureEd25519":      "Ed25519",
}

// lastSelector returns the text after the final "." of a qualified
// identifier (tls.VersionTLS12 -> VersionTLS12).
func lastSelector(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "."); i >= 0 {
		return s[i+1:]
	}
	return s
}

// keySourceAlgorithm names the signature algorithm of a Go signing key from
// where the key comes from: the keygen call it was assigned from
// (rsa.GenerateKey(...)) or its declared type (*ecdsa.PrivateKey).
func keySourceAlgorithm(src string) string {
	t := strings.TrimLeft(strings.TrimSpace(src), "*&")
	switch {
	case strings.HasPrefix(t, "rsa."):
		return "RSA"
	case strings.HasPrefix(t, "ecdsa."):
		return "ECDSA"
	case strings.HasPrefix(t, "ed25519."):
		return "Ed25519"
	}
	return ""
}

// capturedMode reads a cipher-mode metavariable (e.g. PyCryptodome's
// AES.MODE_CBC in $MODE).
func capturedMode(m rawMatch) string {
	mv, ok := m.MetaVars["MODE"]
	if !ok {
		return ""
	}
	t := strings.ToLower(strings.Trim(strings.TrimSpace(mv.Text), "\"'`"))
	if i := strings.LastIndex(t, "mode_"); i >= 0 {
		t = t[i+len("mode_"):]
	}
	if cipherModes[t] {
		return strings.ToUpper(t)
	}
	return ""
}

// extractCurve reads an elliptic-curve metavariable ($CURVE) and maps common
// spellings (elliptic.P256(), ec.SECP256R1(), 'secp256k1') to curve names.
func extractCurve(m rawMatch) string {
	mv, ok := m.MetaVars["CURVE"]
	if !ok {
		// The keygen call a signing key was assigned from:
		// ecdsa.GenerateKey(elliptic.P384(), rand.Reader).
		if mv, ok = m.MetaVars["KEYSRC"]; !ok || !strings.HasPrefix(strings.TrimSpace(mv.Text), "ecdsa.GenerateKey(") {
			return ""
		}
	}
	t := strings.ToLower(mv.Text)
	switch {
	// secp256k1 contains the substring "p256" — check it first.
	case strings.Contains(t, "secp256k1"):
		return "secp256k1"
	case strings.Contains(t, "p224"), strings.Contains(t, "secp224r1"):
		return "P-224"
	case strings.Contains(t, "p256"), strings.Contains(t, "prime256v1"):
		return "P-256"
	case strings.Contains(t, "p384"):
		return "P-384"
	case strings.Contains(t, "p521"):
		return "P-521"
	case strings.Contains(t, "curve25519"), strings.Contains(t, "x25519"):
		return "Curve25519"
	case strings.Contains(t, "ed25519"):
		return "Ed25519"
	}
	return ""
}

// extractAlgorithmDetails derives (algorithm, keySize, mode) for a match.
// Priority:
//  1. captured metavariables ($ALGO / $TYPE / $CIPHER / $METHOD)
//  2. rule metadata from the rule file's `metadata:` block
//  3. curated builtin table for the embedded rule set
//  4. token-based ruleID inference (unknown external rules only)
//
// The old message-suffix fallback is gone: it poisoned names with message
// fragments like "2048-bit" or "elliptic.P256()", and the old last-ruleID-
// segment fallback minted garbage like "NEW"/"CONFIG" — both broke
// classification and cross-engine dedup (DedupeKey includes Algorithm.Name).
func extractAlgorithmDetails(m rawMatch, meta map[string]ruleMeta) (string, int, string) {
	keySize := capturedKeySize(m)
	mode := capturedMode(m)

	// 0. A captured TLS key-exchange group list decides on its own: the
	// rules that bind $GROUPS have no other algorithm source.
	if mv, ok := m.MetaVars["GROUPS"]; ok {
		name, _ := resolveGroupList(mv.Text)
		return name, keySize, mode
	}

	// Go tls.Config MinVersion: the version constant names the protocol.
	if mv, ok := m.MetaVars["MINVERSION"]; ok {
		return goTLSVersionNames[lastSelector(mv.Text)], 0, ""
	}
	// Go x509.CreateCertificate: a literal SignatureAlgorithm on the
	// template decides; otherwise the signing key does.
	if mv, ok := m.MetaVars["SIGALG"]; ok {
		if name := goX509SignatureAlgorithms[lastSelector(mv.Text)]; name != "" {
			return name, 0, ""
		}
	}
	if mv, ok := m.MetaVars["KEYSRC"]; ok {
		if name := keySourceAlgorithm(mv.Text); name != "" {
			return name, keySize, mode
		}
	}

	// A JOSE/JWT algorithm constant (golang-jwt, jjwt, nimbus, .NET
	// SecurityAlgorithms): the rules that bind $JWA have no other source.
	if mv, ok := m.MetaVars["JWA"]; ok {
		return resolveJWA(mv.Text), 0, ""
	}

	// 1. Captured metavariables, most-specific key first. ALGO/TYPE carry
	// quoted algorithm strings or digest selectors; CIPHER/METHOD carry
	// OpenSSL selector calls.
	for _, key := range []string{"ALGO", "CIPHER", "TYPE", "METHOD"} {
		mv, ok := m.MetaVars[key]
		if !ok {
			continue
		}
		if name, bits, md := resolveCapture(mv.Text); name != "" {
			if keySize == 0 {
				keySize = bits
			}
			if mode == "" {
				mode = md
			}
			return name, keySize, mode
		}
	}

	// 2-4. Static resolution by ruleID.
	name := ""
	if rm, ok := meta[m.RuleID]; ok && rm.Algorithm != "" {
		name = rm.Algorithm
	} else if rm, ok := lookupBuiltinRuleMeta(m.RuleID); ok {
		name = rm.Algorithm // may be "" for value-generic rules
	} else {
		name = inferAlgorithmFromRuleID(m.RuleID)
	}

	// Go's ecdh.X25519() shares a rule with the NIST curves; report it under
	// its own name so it is not labelled ECDH-with-an-unknown-curve.
	if name == "ECDH" {
		if mv, ok := m.MetaVars["CURVE"]; ok {
			switch strings.ToLower(strings.Trim(strings.TrimSpace(mv.Text), "\"'`")) {
			case "x25519":
				name = "X25519"
			case "x448":
				name = "X448"
			}
		}
	}

	// Refine bare HMAC with the captured underlying hash ($HASH in Go's
	// hmac.New, $MD in OpenSSL's HMAC_Init_ex): HMAC + SHA-256 -> HMAC-SHA256.
	if name == "HMAC" {
		for _, key := range []string{"MD", "HASH"} {
			mv, ok := m.MetaVars[key]
			if !ok {
				continue
			}
			if h, _, _ := parseCryptoIdentifier(strings.Trim(strings.TrimSpace(mv.Text), "\"'`")); h != "" && isHashName(h) {
				return "HMAC-" + strings.ReplaceAll(h, "-", ""), keySize, mode
			}
		}
	}

	return name, keySize, mode
}

// primitiveFor resolves the primitive for a normalized match: a captured
// group list states its own, otherwise the rule's primitive is refined by
// the resolved algorithm name.
func primitiveFor(m rawMatch, name string, meta map[string]ruleMeta) string {
	if mv, ok := m.MetaVars["GROUPS"]; ok {
		if _, prim := resolveGroupList(mv.Text); prim != "" {
			return prim
		}
	}
	return refinePrimitive(name, extractPrimitive(m.RuleID, meta))
}

// extractPrimitive resolves the primitive class for a finding: rule metadata >
// builtin table > ruleID heuristics.
func extractPrimitive(ruleID string, meta map[string]ruleMeta) string {
	if rm, ok := meta[ruleID]; ok && rm.Primitive != "" {
		return rm.Primitive
	}
	if rm, ok := lookupBuiltinRuleMeta(ruleID); ok && rm.Primitive != "" {
		return rm.Primitive
	}
	return primitiveFromRuleID(ruleID)
}
