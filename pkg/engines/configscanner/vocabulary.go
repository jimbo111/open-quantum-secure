package configscanner

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// CryptoParam defines a detectable crypto configuration parameter.
type CryptoParam struct {
	// KeyPattern is a substring that must appear in the lowercased config key.
	KeyPattern string
	// ValueHints, if non-empty, require the lowercased value to contain at
	// least one entry. When empty, the key alone is sufficient (e.g. key-size).
	ValueHints []string
	// Algorithm name to emit in the finding (e.g. "AES").
	Algorithm string
	// Primitive type (e.g. "symmetric", "hash").
	Primitive string
	// KeySize is a static hint. 0 means try to parse from value.
	KeySize int
	// Mode hint (e.g. "GCM").
	Mode string
}

// cryptoParams is the vocabulary of detectable crypto configuration entries.
// Entries are evaluated in order; the first matching entry for a key-value
// pair wins.
var cryptoParams = []CryptoParam{
	// --- PQC under 'algorithm' (NIST FIPS 203/204/205 + IETF hybrid KEMs) ---
	// These come BEFORE the classical names: values are normalized ('_' →
	// '-') before matching, so "X25519_MLKEM_768" would otherwise stop at the
	// classical "x25519" hint and "ML_DSA_65" / "SLH-DSA-..." at the word-bounded
	// "dsa" hint, reporting a PQC algorithm as its quantum-vulnerable namesake.
	// More-specific hints first so first-match-wins picks the canonical name.
	{KeyPattern: "algorithm", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"secp256r1mlkem768", "secp256r1-mlkem-768"}, Algorithm: "SecP256r1MLKEM768", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"secp384r1mlkem1024", "secp384r1-mlkem-1024"}, Algorithm: "SecP384r1MLKEM1024", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-kem-512", "mlkem512"}, Algorithm: "ML-KEM-512", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-kem-768", "mlkem768"}, Algorithm: "ML-KEM-768", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-kem-1024", "mlkem1024"}, Algorithm: "ML-KEM-1024", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-kem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-dsa-44", "mldsa44"}, Algorithm: "ML-DSA-44", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-dsa-65", "mldsa65"}, Algorithm: "ML-DSA-65", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-dsa-87", "mldsa87"}, Algorithm: "ML-DSA-87", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"ml-dsa"}, Algorithm: "ML-DSA", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"slh-dsa-sha2-128s"}, Algorithm: "SLH-DSA-SHA2-128s", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"slh-dsa-sha2-128f"}, Algorithm: "SLH-DSA-SHA2-128f", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"slh-dsa-sha2-192s"}, Algorithm: "SLH-DSA-SHA2-192s", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"slh-dsa-sha2-256s"}, Algorithm: "SLH-DSA-SHA2-256s", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"slh-dsa"}, Algorithm: "SLH-DSA", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"fn-dsa-512", "falcon-512"}, Algorithm: "Falcon-512", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"fn-dsa-1024", "falcon-1024"}, Algorithm: "Falcon-1024", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"falcon", "fn-dsa"}, Algorithm: "Falcon", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"hqc-128"}, Algorithm: "HQC-128", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"hqc-192"}, Algorithm: "HQC-192", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"hqc-256"}, Algorithm: "HQC-256", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"hqc"}, Algorithm: "HQC", Primitive: "kem"},
	// Legacy / draft Kyber names still appear in older configs.
	{KeyPattern: "algorithm", ValueHints: []string{"kyber"}, Algorithm: "Kyber", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"dilithium"}, Algorithm: "Dilithium", Primitive: "signature"},

	// --- algorithm name keys ---
	{KeyPattern: "algorithm", ValueHints: []string{"aes-256-gcm", "aes256gcm"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 256, Mode: "GCM"},
	{KeyPattern: "algorithm", ValueHints: []string{"aes-128-gcm", "aes128gcm"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 128, Mode: "GCM"},
	{KeyPattern: "algorithm", ValueHints: []string{"aes-256-cbc", "aes256cbc"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 256, Mode: "CBC"},
	{KeyPattern: "algorithm", ValueHints: []string{"aes-128-cbc", "aes128cbc"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 128, Mode: "CBC"},
	{KeyPattern: "algorithm", ValueHints: []string{"chacha20-poly1305"}, Algorithm: "ChaCha20-Poly1305", Primitive: "ae"},
	{KeyPattern: "algorithm", ValueHints: []string{"chacha20"}, Algorithm: "ChaCha20", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"3des", "desede", "tripledes"}, Algorithm: "3DES", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"aes"}, Algorithm: "AES", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"rsa"}, Algorithm: "RSA", Primitive: "asymmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"des"}, Algorithm: "DES", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"blowfish"}, Algorithm: "Blowfish", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"sha-256", "sha256"}, Algorithm: "SHA-256", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"sha-512", "sha512"}, Algorithm: "SHA-512", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"sha-1", "sha1"}, Algorithm: "SHA-1", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"md5"}, Algorithm: "MD5", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"hmac"}, Algorithm: "HMAC", Primitive: "mac"},
	{KeyPattern: "algorithm", ValueHints: []string{"ecdsa"}, Algorithm: "ECDSA", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"ecdh"}, Algorithm: "ECDH", Primitive: "key-exchange"},
	{KeyPattern: "algorithm", ValueHints: []string{"ed25519"}, Algorithm: "Ed25519", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"ed448"}, Algorithm: "Ed448", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"x25519"}, Algorithm: "X25519", Primitive: "key-exchange"},
	{KeyPattern: "algorithm", ValueHints: []string{"x448"}, Algorithm: "X448", Primitive: "key-exchange"},
	// AWS KMS SigningAlgorithm values (RSASSA_PSS_SHA_256, RSASSA_PKCS1_V1_5_SHA_384, ...).
	// The bare "rsa" hint cannot see them: "rsa" inside "rsassa" is not
	// word-bounded. ECDSA_SHA_256 is already covered by the "ecdsa" hint above.
	{KeyPattern: "algorithm", ValueHints: []string{"rsassa"}, Algorithm: "RSA", Primitive: "signature"},
	// "dsa" is word-bounded, so it cannot fire on "ecdsa"/"kcdsa" values, and
	// every PQC "*-dsa" name (ml-dsa, slh-dsa, fn-dsa) is matched by the PQC
	// block above before this entry is reached.
	{KeyPattern: "algorithm", ValueHints: []string{"dsa"}, Algorithm: "DSA", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"elgamal"}, Algorithm: "ElGamal", Primitive: "asymmetric"},
	// --- Korean KCMVP algorithms ---
	{KeyPattern: "algorithm", ValueHints: []string{"aria-256-gcm", "aria256gcm"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 256, Mode: "GCM"},
	{KeyPattern: "algorithm", ValueHints: []string{"aria-128-gcm", "aria128gcm"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 128, Mode: "GCM"},
	{KeyPattern: "algorithm", ValueHints: []string{"aria-256-cbc", "aria256cbc"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 256, Mode: "CBC"},
	{KeyPattern: "algorithm", ValueHints: []string{"aria-128-cbc", "aria128cbc"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 128, Mode: "CBC"},
	{KeyPattern: "algorithm", ValueHints: []string{"aria-192"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 192},
	{KeyPattern: "algorithm", ValueHints: []string{"aria-256"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 256},
	{KeyPattern: "algorithm", ValueHints: []string{"aria-128"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 128},
	{KeyPattern: "algorithm", ValueHints: []string{"aria"}, Algorithm: "ARIA", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"seed-cbc"}, Algorithm: "SEED", Primitive: "symmetric", KeySize: 128, Mode: "CBC"},
	{KeyPattern: "algorithm", ValueHints: []string{"seed-ecb"}, Algorithm: "SEED", Primitive: "symmetric", KeySize: 128, Mode: "ECB"},
	{KeyPattern: "algorithm", ValueHints: []string{"seed"}, Algorithm: "SEED", Primitive: "symmetric", KeySize: 128},
	{KeyPattern: "algorithm", ValueHints: []string{"lea-256-gcm", "lea256gcm"}, Algorithm: "LEA", Primitive: "symmetric", KeySize: 256, Mode: "GCM"},
	{KeyPattern: "algorithm", ValueHints: []string{"lea-128-gcm", "lea128gcm"}, Algorithm: "LEA", Primitive: "symmetric", KeySize: 128, Mode: "GCM"},
	{KeyPattern: "algorithm", ValueHints: []string{"lea-256"}, Algorithm: "LEA", Primitive: "symmetric", KeySize: 256},
	{KeyPattern: "algorithm", ValueHints: []string{"lea-192"}, Algorithm: "LEA", Primitive: "symmetric", KeySize: 192},
	{KeyPattern: "algorithm", ValueHints: []string{"lea-128"}, Algorithm: "LEA", Primitive: "symmetric", KeySize: 128},
	{KeyPattern: "algorithm", ValueHints: []string{"lea"}, Algorithm: "LEA", Primitive: "symmetric"},
	{KeyPattern: "algorithm", ValueHints: []string{"eckcdsa", "ec-kcdsa"}, Algorithm: "EC-KCDSA", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"kcdsa"}, Algorithm: "KCDSA", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"has-160", "has160"}, Algorithm: "HAS-160", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"lsh-512", "lsh512"}, Algorithm: "LSH-512", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"lsh-256", "lsh256"}, Algorithm: "LSH-256", Primitive: "hash"},
	{KeyPattern: "algorithm", ValueHints: []string{"lsh"}, Algorithm: "LSH", Primitive: "hash"},
	// K-PQC Round 4 finalists
	{KeyPattern: "algorithm", ValueHints: []string{"smaug-t", "smaug"}, Algorithm: "SMAUG-T", Primitive: "kem"},
	{KeyPattern: "algorithm", ValueHints: []string{"haetae"}, Algorithm: "HAETAE", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"aimer"}, Algorithm: "AIMer", Primitive: "signature"},
	{KeyPattern: "algorithm", ValueHints: []string{"ntru+", "ntruplus"}, Algorithm: "NTRU+", Primitive: "kem"},

	// Korean algorithms in cipher/encryption keys
	{KeyPattern: "cipher", ValueHints: []string{"aria-256-gcm"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 256, Mode: "GCM"},
	{KeyPattern: "cipher", ValueHints: []string{"aria-128-gcm"}, Algorithm: "ARIA", Primitive: "symmetric", KeySize: 128, Mode: "GCM"},
	{KeyPattern: "cipher", ValueHints: []string{"aria"}, Algorithm: "ARIA", Primitive: "symmetric"},
	{KeyPattern: "cipher", ValueHints: []string{"seed"}, Algorithm: "SEED", Primitive: "symmetric", KeySize: 128},
	{KeyPattern: "cipher", ValueHints: []string{"lea"}, Algorithm: "LEA", Primitive: "symmetric"},
	{KeyPattern: "encryption", ValueHints: []string{"aria"}, Algorithm: "ARIA", Primitive: "symmetric"},
	{KeyPattern: "encryption", ValueHints: []string{"seed"}, Algorithm: "SEED", Primitive: "symmetric", KeySize: 128},
	{KeyPattern: "encryption", ValueHints: []string{"lea"}, Algorithm: "LEA", Primitive: "symmetric"},
	{KeyPattern: "hash", ValueHints: []string{"has-160", "has160"}, Algorithm: "HAS-160", Primitive: "hash"},
	{KeyPattern: "hash", ValueHints: []string{"lsh-512", "lsh512"}, Algorithm: "LSH-512", Primitive: "hash"},
	{KeyPattern: "hash", ValueHints: []string{"lsh-256", "lsh256"}, Algorithm: "LSH-256", Primitive: "hash"},
	{KeyPattern: "signature", ValueHints: []string{"eckcdsa", "ec-kcdsa"}, Algorithm: "EC-KCDSA", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"kcdsa"}, Algorithm: "KCDSA", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"haetae"}, Algorithm: "HAETAE", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"aimer"}, Algorithm: "AIMer", Primitive: "signature"},

	// --- cipher suite keys (must appear before bare "cipher" entries) ---
	// These use longer KeyPattern substrings (ciphersuite/cipher-suite/cipher_suite)
	// and will only match keys that contain those exact substrings.
	// PQC hybrid + pure KEMs come first so first-match-wins picks the canonical name.
	{KeyPattern: "ciphersuite", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "cipher-suite", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "cipher_suite", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "ciphersuite", ValueHints: []string{"mlkem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "cipher-suite", ValueHints: []string{"mlkem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "cipher_suite", ValueHints: []string{"mlkem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "ciphersuite", ValueHints: []string{"ecdhe"}, Algorithm: "ECDHE", Primitive: "key-exchange"},
	{KeyPattern: "cipher-suite", ValueHints: []string{"ecdhe"}, Algorithm: "ECDHE", Primitive: "key-exchange"},
	{KeyPattern: "cipher_suite", ValueHints: []string{"ecdhe"}, Algorithm: "ECDHE", Primitive: "key-exchange"},
	{KeyPattern: "ciphersuite", ValueHints: []string{"rsa"}, Algorithm: "RSA", Primitive: "asymmetric"},
	{KeyPattern: "cipher-suite", ValueHints: []string{"rsa"}, Algorithm: "RSA", Primitive: "asymmetric"},
	{KeyPattern: "cipher_suite", ValueHints: []string{"rsa"}, Algorithm: "RSA", Primitive: "asymmetric"},

	// --- key-exchange keys (PQC-aware) ---
	// "groups" / "curves" keys are list directives (see listValueKeyPatterns)
	// and are decomposed token by token instead.
	// Longer hints first; pure ML-KEM and hybrids classify as RiskSafe via pqcSafeFamilies.
	{KeyPattern: "kex", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "kex", ValueHints: []string{"mlkem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "kex", ValueHints: []string{"ecdhe"}, Algorithm: "ECDHE", Primitive: "key-exchange"},
	{KeyPattern: "key_exchange", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "key_exchange", ValueHints: []string{"mlkem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "key_exchange", ValueHints: []string{"ecdhe"}, Algorithm: "ECDHE", Primitive: "key-exchange"},

	// --- cipher mode keys ---
	// PQC hints under bare 'cipher' come before classical so first-match-wins picks PQC.
	{KeyPattern: "cipher", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "cipher", ValueHints: []string{"mlkem", "ml-kem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "cipher", ValueHints: []string{"mldsa", "ml-dsa"}, Algorithm: "ML-DSA", Primitive: "signature"},
	{KeyPattern: "cipher", ValueHints: []string{"slh-dsa", "slhdsa"}, Algorithm: "SLH-DSA", Primitive: "signature"},
	{KeyPattern: "cipher", ValueHints: []string{"falcon", "fn-dsa"}, Algorithm: "Falcon", Primitive: "signature"},
	{KeyPattern: "cipher", ValueHints: []string{"hqc"}, Algorithm: "HQC", Primitive: "kem"},
	{KeyPattern: "cipher", ValueHints: []string{"aes-256-gcm", "aes256gcm"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 256, Mode: "GCM"},
	{KeyPattern: "cipher", ValueHints: []string{"aes-128-gcm", "aes128gcm"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 128, Mode: "GCM"},
	{KeyPattern: "cipher", ValueHints: []string{"aes-256-cbc", "aes256cbc"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 256, Mode: "CBC"},
	{KeyPattern: "cipher", ValueHints: []string{"aes-128-cbc", "aes128cbc"}, Algorithm: "AES", Primitive: "symmetric", KeySize: 128, Mode: "CBC"},
	{KeyPattern: "cipher", ValueHints: []string{"chacha20-poly1305"}, Algorithm: "ChaCha20-Poly1305", Primitive: "ae"},
	{KeyPattern: "cipher", ValueHints: []string{"rc4"}, Algorithm: "RC4", Primitive: "stream-cipher"},
	{KeyPattern: "cipher", ValueHints: []string{"des"}, Algorithm: "DES", Primitive: "symmetric"},
	{KeyPattern: "cipher", ValueHints: []string{"aes"}, Algorithm: "AES", Primitive: "symmetric"},

	// --- SSL/TLS protocol version keys ---
	// PQC hybrid names occasionally appear in 'protocol' / 'named_groups' style configs.
	{KeyPattern: "protocol", ValueHints: []string{"x25519mlkem768", "x25519-mlkem-768"}, Algorithm: "X25519MLKEM768", Primitive: "kem"},
	{KeyPattern: "protocol", ValueHints: []string{"mlkem", "ml-kem"}, Algorithm: "ML-KEM", Primitive: "kem"},
	{KeyPattern: "protocol", ValueHints: []string{"sslv3", "ssl3", "ssl 3"}, Algorithm: "SSLv3", Primitive: "protocol"},
	// TLS entries carry the version in Algorithm.Name itself (not just a Mode
	// hint) because pkg/quantum.ClassifyAlgorithm classifies on (name,
	// primitive, keySize) and has no Mode parameter — Mode is populated
	// elsewhere (cipherscope's AES-GCM/CBC) but is never read by the
	// classifier, so a Mode-only encoding would leave the version unusable
	// downstream. Distinct names let ClassifyAlgorithm tell TLSv1.0/1.1
	// (classically deprecated), TLSv1.2 (classically fine but no PQC
	// key-exchange option), and TLSv1.3 (current baseline) apart. See review
	// finding B6 (previously all four emitted the same Algorithm:"TLS").
	{KeyPattern: "protocol", ValueHints: []string{"tlsv1.0", "tls1.0", "tls 1.0"}, Algorithm: "TLSv1.0", Primitive: "protocol"},
	{KeyPattern: "protocol", ValueHints: []string{"tlsv1.1", "tls1.1", "tls 1.1"}, Algorithm: "TLSv1.1", Primitive: "protocol"},
	{KeyPattern: "protocol", ValueHints: []string{"tlsv1.2", "tls1.2", "tls 1.2"}, Algorithm: "TLSv1.2", Primitive: "protocol"},
	{KeyPattern: "protocol", ValueHints: []string{"tlsv1.3", "tls1.3", "tls 1.3"}, Algorithm: "TLSv1.3", Primitive: "protocol"},

	// Key-size keys (key-size, keyLength, rsa_bits, ...) are not vocabulary
	// entries: the algorithm is inferred from context, see keySizeFinding.

	// --- encryption keys ---
	{KeyPattern: "encryption", ValueHints: []string{"aes"}, Algorithm: "AES", Primitive: "symmetric"},
	{KeyPattern: "encryption", ValueHints: []string{"rsa"}, Algorithm: "RSA", Primitive: "asymmetric"},
	{KeyPattern: "encryption", ValueHints: []string{"des"}, Algorithm: "DES", Primitive: "symmetric"},
	{KeyPattern: "encryption", ValueHints: []string{"chacha20"}, Algorithm: "ChaCha20", Primitive: "symmetric"},

	// --- hash/digest keys ---
	{KeyPattern: "hash", ValueHints: []string{"sha-256", "sha256"}, Algorithm: "SHA-256", Primitive: "hash"},
	{KeyPattern: "hash", ValueHints: []string{"sha-512", "sha512"}, Algorithm: "SHA-512", Primitive: "hash"},
	{KeyPattern: "hash", ValueHints: []string{"sha-1", "sha1"}, Algorithm: "SHA-1", Primitive: "hash"},
	{KeyPattern: "hash", ValueHints: []string{"md5"}, Algorithm: "MD5", Primitive: "hash"},
	{KeyPattern: "digest", ValueHints: []string{"sha-256", "sha256"}, Algorithm: "SHA-256", Primitive: "hash"},
	{KeyPattern: "digest", ValueHints: []string{"sha-512", "sha512"}, Algorithm: "SHA-512", Primitive: "hash"},
	{KeyPattern: "digest", ValueHints: []string{"sha-1", "sha1"}, Algorithm: "SHA-1", Primitive: "hash"},
	{KeyPattern: "digest", ValueHints: []string{"md5"}, Algorithm: "MD5", Primitive: "hash"},

	// --- signature keys ---
	// PQC first, for the same reason as under 'algorithm'.
	{KeyPattern: "signature", ValueHints: []string{"ml-dsa-44", "mldsa44"}, Algorithm: "ML-DSA-44", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"ml-dsa-65", "mldsa65"}, Algorithm: "ML-DSA-65", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"ml-dsa-87", "mldsa87"}, Algorithm: "ML-DSA-87", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"ml-dsa", "mldsa"}, Algorithm: "ML-DSA", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"slh-dsa", "slhdsa"}, Algorithm: "SLH-DSA", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"fn-dsa-512", "falcon-512"}, Algorithm: "Falcon-512", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"fn-dsa-1024", "falcon-1024"}, Algorithm: "Falcon-1024", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"falcon", "fn-dsa"}, Algorithm: "Falcon", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"rsa"}, Algorithm: "RSA", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"ecdsa"}, Algorithm: "ECDSA", Primitive: "signature"},
	{KeyPattern: "signature", ValueHints: []string{"ed25519"}, Algorithm: "Ed25519", Primitive: "signature"},

	// --- JWT/JWS 'alg' claim (RFC 7518 §3.1) ---
	// The registered claim name is the 3-character key "alg" (e.g. {"alg":
	// "RS256"}), which is shorter than the 9-character substring "algorithm"
	// that every entry above requires — strings.Contains("alg", "algorithm")
	// can never be true, so this extremely common, security-relevant key was
	// previously unreachable by any vocabulary entry (review finding B7/audit
	// §2). Adding a standalone "alg" KeyPattern is only safe now that key
	// matching is segment-boundary-aware (keyMatchesPattern): "alg" matches
	// the whole segment "alg" in "jwt.alg" but does NOT match as a substring
	// of "algorithm" (no boundary after "alg" inside "algorithm").
	{KeyPattern: "alg", ValueHints: []string{"rs256", "rs384", "rs512"}, Algorithm: "RSA", Primitive: "signature"},
	{KeyPattern: "alg", ValueHints: []string{"ps256", "ps384", "ps512"}, Algorithm: "RSASSA-PSS", Primitive: "signature"},
	{KeyPattern: "alg", ValueHints: []string{"es256", "es384", "es512"}, Algorithm: "ECDSA", Primitive: "signature"},
	// One entry per HS* value: bare "HMAC" classifies RiskUnknown (the
	// classifier needs the inner hash to judge the digest), so each hint
	// carries its digest into Algorithm.Name (wave-2 review V19/V20).
	{KeyPattern: "alg", ValueHints: []string{"hs256"}, Algorithm: "HMAC-SHA256", Primitive: "mac"},
	{KeyPattern: "alg", ValueHints: []string{"hs384"}, Algorithm: "HMAC-SHA384", Primitive: "mac"},
	{KeyPattern: "alg", ValueHints: []string{"hs512"}, Algorithm: "HMAC-SHA512", Primitive: "mac"},

	// Cloud KMS enum identifiers (AWS key_spec / signing_algorithm, GCP
	// version_template.algorithm) are resolved by exact match in
	// kms_enums.go before these hints run.
}

// keySizeKeyPatterns are key patterns whose value is a key size in bits.
// They are not vocabulary entries because a size alone does not name an
// algorithm — see keySizeFinding.
var keySizeKeyPatterns = []string{
	"key.size", "keysize", "key-size", "key_size",
	"keylength", "key-length", "key_length",
}

// rsaBitsKeyPatterns name an RSA modulus size outright (Terraform
// tls_private_key.rsa_bits).
var rsaBitsKeyPatterns = []string{"rsa_bits", "rsabits"}

// ecdsaCurveKeyPattern is Terraform tls_private_key.ecdsa_curve.
const ecdsaCurveKeyPattern = "ecdsa_curve"

func (p *keyProbe) matchesAny(patterns []string) bool {
	for _, pattern := range patterns {
		if p.matches(pattern) {
			return true
		}
	}
	return false
}

// keyFamily is an algorithm family a key size can belong to.
type keyFamily struct {
	name      string
	primitive string
}

var (
	familyRSA   = keyFamily{"RSA", "asymmetric"}
	familyECDSA = keyFamily{"ECDSA", "signature"}
	familyECDH  = keyFamily{"ECDH", "key-exchange"}
	familyDSA   = keyFamily{"DSA", "signature"}
	familyDH    = keyFamily{"DH", "key-exchange"}
	familyAES   = keyFamily{"AES", "symmetric"}
	familyHMAC  = keyFamily{"HMAC", "mac"}
	// familyEdDSA keys have a fixed size; a size next to one is never a
	// key size of it (and never of anything else).
	familyEdDSA = keyFamily{"EdDSA", "signature"}
)

// plausible reports whether bits is a key size the family can have. It keeps
// a stray sibling ("algorithm: AES" next to "key_size: 2048") from producing
// an impossible algorithm.
func (f keyFamily) plausible(bits int) bool {
	switch f {
	case familyAES:
		return bits == 128 || bits == 192 || bits == 256
	case familyECDSA, familyECDH:
		return bits >= 160 && bits <= 521
	case familyHMAC:
		return bits >= 64 && bits <= 8192
	case familyEdDSA:
		return false
	default: // RSA, DSA, DH
		return bits >= 512 && bits <= 16384
	}
}

// familyFromKeySegment maps one key segment to the family it names.
func familyFromKeySegment(seg string) (keyFamily, bool) {
	switch seg {
	case "rsa":
		return familyRSA, true
	case "ec", "ecc", "ecdsa":
		return familyECDSA, true
	case "ecdh", "ecdhe":
		return familyECDH, true
	case "dsa":
		return familyDSA, true
	case "dh", "dhe":
		return familyDH, true
	case "aes":
		return familyAES, true
	case "hmac":
		return familyHMAC, true
	}
	return keyFamily{}, false
}

// familyFromSiblingValue maps the value of a key-type / algorithm sibling
// (azurerm key_type "RSA-HSM", tls_private_key algorithm "ECDSA", JWK kty
// "oct", JCA "RSA/ECB/OAEPPadding") to a family, using its leading word.
func familyFromSiblingValue(value string) (keyFamily, bool) {
	v := strings.ToLower(strings.TrimSpace(value))
	end := 0
	for end < len(v) && isAlphaNumeric(v[end]) {
		end++
	}
	word := v[:end]
	if strings.HasPrefix(word, "hmac") { // HmacSHA256, hmac-sha256
		return familyHMAC, true
	}
	switch word {
	case "ed25519", "ed448", "eddsa":
		return familyEdDSA, true
	case "rsa", "rsassa", "rsaes":
		return familyRSA, true
	case "ec", "ecc", "ecdsa":
		return familyECDSA, true
	case "ecdh", "ecdhe":
		return familyECDH, true
	case "dsa":
		return familyDSA, true
	case "dh", "dhe":
		return familyDH, true
	case "aes", "aes128", "aes192", "aes256", "oct":
		return familyAES, true
	}
	return keyFamily{}, false
}

// siblingAlgorithmKeys are the last key segments (glued, lower case) that
// name the algorithm of the key whose size is given next to them.
var siblingAlgorithmKeys = map[string]bool{
	"keytype": true, "kty": true, "algorithm": true, "keyalgorithm": true,
	"keyalg": true, "alg": true,
}

// keyParent returns the block a flattened key lives in: everything before
// the last '.' (empty for a top-level key).
func keyParent(key string) string {
	if i := strings.LastIndexByte(key, '.'); i >= 0 {
		return key[:i]
	}
	return ""
}

// siblingFamily looks for a key-type / algorithm key in the same block as
// the key-size pair kvPairs[idx] and returns the first family it names that
// accept allows.
func siblingFamily(kvPairs []KeyValue, idx int, accept func(keyFamily) bool) (keyFamily, bool) {
	parent := keyParent(kvPairs[idx].Key)
	// Siblings are adjacent in every parser's output; a bounded window keeps
	// this linear on files with many key-size keys.
	const window = 32
	lo, hi := idx-window, idx+window
	if lo < 0 {
		lo = 0
	}
	if hi >= len(kvPairs) {
		hi = len(kvPairs) - 1
	}
	for i := lo; i <= hi; i++ {
		if i == idx || keyParent(kvPairs[i].Key) != parent {
			continue
		}
		last := kvPairs[i].Key[len(parent):]
		if !siblingAlgorithmKeys[glueKey(strings.ToLower(last))] {
			continue
		}
		if f, ok := familyFromSiblingValue(kvPairs[i].Value); ok && accept(f) {
			return f, true
		}
	}
	return keyFamily{}, false
}

// keySizeFinding turns a "key size" pair into a finding. The key says how
// big the key is but not what it is a key FOR; every such pair used to be
// reported as AES, so "jwt.rsa.key-size=1024" and an Azure Key Vault
// "key_size = 2048" came out as quantum-resistant symmetric keys. The
// algorithm is inferred, in order, from:
//
//  1. a family named in the key itself (jwt.rsa.key-size, tls.ec.key_size);
//  2. a key-type / algorithm sibling in the same block (azurerm key_type,
//     tls_private_key algorithm);
//  3. the size alone: 128/192/256 are AES sizes, 1024–16384 can only be a
//     finite-field or RSA key and are reported as RSA at low confidence.
//
// Any other size is ambiguous (384 and 521 are curve sizes, 512 is as likely
// an HMAC key as a broken RSA modulus) and yields nothing rather than a
// guess. AES is never reported above 256 bits.
func keySizeFinding(filePath string, kvPairs []KeyValue, idx int, probe *keyProbe, part string) (findings.UnifiedFinding, bool) {
	bits := parseIntValue(part)
	if bits == 0 {
		return findings.UnifiedFinding{}, false
	}
	kv := kvPairs[idx]
	emit := func(f keyFamily, conf findings.Confidence) (findings.UnifiedFinding, bool) {
		out := newConfigFinding(filePath, kv, findings.Algorithm{
			Name: f.name, Primitive: f.primitive, KeySize: bits,
		})
		out.Confidence = conf
		return out, true
	}
	for _, seg := range probe.segments() {
		if f, ok := familyFromKeySegment(seg); ok && f.plausible(bits) {
			return emit(f, findings.ConfidenceMedium)
		}
	}
	if f, ok := siblingFamily(kvPairs, idx, func(f keyFamily) bool { return f.plausible(bits) }); ok {
		return emit(f, findings.ConfidenceMedium)
	}
	switch {
	case familyAES.plausible(bits):
		return emit(familyAES, findings.ConfidenceMedium)
	case bits >= 1024 && bits <= 16384:
		return emit(familyRSA, findings.ConfidenceLow)
	}
	return findings.UnifiedFinding{}, false
}

// ecdsaCurves maps Terraform tls_private_key.ecdsa_curve values.
var ecdsaCurves = map[string]findings.Algorithm{
	"P224": {Name: "ECDSA", Primitive: "signature", KeySize: 224, Curve: "P-224"},
	"P256": {Name: "ECDSA", Primitive: "signature", KeySize: 256, Curve: "P-256"},
	"P384": {Name: "ECDSA", Primitive: "signature", KeySize: 384, Curve: "P-384"},
	"P521": {Name: "ECDSA", Primitive: "signature", KeySize: 521, Curve: "P-521"},
}

// normalizeHintValue prepares a value part for hint matching: lower case,
// with '_' treated as '-'. Hints are written with '-', so enum-style
// spellings (ML_DSA_65, SHA_256, X25519_MLKEM_768) reach the same hints as
// their hyphenated forms.
func normalizeHintValue(part string) string {
	return strings.ReplaceAll(strings.ToLower(part), "_", "-")
}

// parseIntValue parses an integer from a string value, stripping common
// suffixes like "bits" or "b". Returns 0 when the value cannot be parsed.
func parseIntValue(s string) int {
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	// Strip common suffixes.
	for _, suffix := range []string{"bits", "bit", "b"} {
		if strings.HasSuffix(s, suffix) {
			s = strings.TrimSuffix(s, suffix)
			s = strings.TrimSpace(s)
			break
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 65536 {
		return 0
	}
	return n
}

// containsWordBoundary checks whether hint appears in s bounded by non-alphanumeric
// characters, start/end of string, or common separators (prevents "des" matching "description").
func containsWordBoundary(s, hint string) bool {
	idx := strings.Index(s, hint)
	for idx >= 0 {
		end := idx + len(hint)
		leftOK := idx == 0 || !isAlphaNumeric(s[idx-1])
		rightOK := end >= len(s) || !isAlphaNumeric(s[end])
		if leftOK && rightOK {
			return true
		}
		// Search for next occurrence.
		if end >= len(s) {
			break
		}
		next := strings.Index(s[end:], hint)
		if next < 0 {
			break
		}
		idx = end + next
	}
	return false
}

func isAlphaNumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// insertCamelCaseBoundaries inserts a '.' separator before each ASCII
// lower-or-digit-to-upper transition in s (e.g. "sslProtocol" ->
// "ssl.Protocol", "expectedAlgorithms" -> "expected.Algorithms"). This must
// run on the ORIGINAL-case string — the case transition that marks a
// camelCase boundary is destroyed by strings.ToLower, so this has to happen
// before lowering, not after. Non-ASCII runes are left untouched (never
// treated as upper/lower for this purpose), which is conservative: it never
// invents a boundary that could turn a false positive into a false negative
// for non-Latin keys.
func insertCamelCaseBoundaries(s string) string {
	runes := []rune(s)
	if len(runes) < 2 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteRune(runes[0])
	for i := 1; i < len(runes); i++ {
		prev, cur := runes[i-1], runes[i]
		if isASCIIUpper(cur) && (isASCIILower(prev) || isASCIIDigit(prev)) {
			b.WriteByte('.')
		} else if isASCIIUpper(prev) && isASCIIUpper(cur) &&
			i+1 < len(runes) && isASCIILower(runes[i+1]) {
			// Acronym-run end: "SSLProtocol" → boundary before the 'P'
			// (the last upper of a run followed by a lower starts a new
			// word). Without this, acronym-prefixed keys collapse into a
			// single segment and never match (wave-2 review V6).
			b.WriteByte('.')
		}
		b.WriteRune(cur)
	}
	return b.String()
}

func isASCIIUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isASCIILower(r rune) bool { return r >= 'a' && r <= 'z' }
func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }

// keyMatchesPattern reports whether pattern matches a whole segment of key,
// where segments are separated by ./[/]/_/- or a camelCase transition. This
// replaces a bare strings.Contains(lowerKey, pattern) check, which
// false-positived on any key that merely contained pattern as a substring
// regardless of word boundaries — e.g. the flattened JSON key
// "expectedAlgorithms[0]" (from a ground-truth manifest's OWN
// {"expectedAlgorithms": [...]} schema) matched the "algorithm" vocabulary
// entry purely because "expectedAlgorithms" contains "algorithm" as a
// substring (review finding B7). Segment-bounding preserves the intended
// matches — "encryption_algorithm", "spring.ssl.algorithm", camelCase
// "sslProtocol" — while rejecting unrelated glued compounds.
//
// Multi-token patterns that embed their own separator (e.g. "cipher-suite",
// "key_size") are handled the same way: containsWordBoundary requires the
// pattern's own separator characters to appear literally in key too, so
// these still only match when the full compound substring is present and
// bounded on both ends.
//
// Compound patterns additionally tolerate a single trailing plural "s" (e.g.
// "cipher-suite" matches the real-world key "cipher-suites"), since strict
// boundary matching would otherwise regress that common plural form relative
// to the old bare-substring behavior. This tolerance is deliberately NOT
// extended to single-word patterns like "algorithm"/"cipher"/"protocol" --
// doing so would resurrect exactly the bug this function fixes: "algorithm"
// is a substring of "algorithms", and "expectedAlgorithms" (camelCase-split
// to segment "algorithms") must NOT match. Gating the plural tolerance on
// "pattern contains its own separator" cleanly distinguishes the two cases.
func keyMatchesPattern(key, pattern string) bool {
	return newKeyProbe(key).matches(pattern)
}

// keyProbe is a config key prepared for repeated pattern matching. A key is
// tested against every distinct KeyPattern in the vocabulary plus the
// list-directive patterns, so the camelCase segmentation, lowering and
// segment split are done once per key instead of once per (key, pattern)
// pair — the latter made matching O(vocabulary) allocations per key and
// dominated scan time on large configs.
type keyProbe struct {
	key       string   // the key as written
	segmented string   // lowercased key with camelCase boundaries as '.'
	glued     string   // segmented with every separator removed
	segs      []string // segmented split on separators (lazy)
	segsReady bool
}

func isKeySeparator(r rune) bool {
	return r == '.' || r == '[' || r == ']' || r == '_' || r == '-'
}

func newKeyProbe(key string) *keyProbe {
	segmented := strings.ToLower(insertCamelCaseBoundaries(key))
	return &keyProbe{key: key, segmented: segmented, glued: glueKey(segmented)}
}

// glueKey removes every key separator from s.
func glueKey(s string) string {
	if !strings.ContainsAny(s, ".[]_-") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '.', '[', ']', '_', '-':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// mayMatchAny is a cheap pre-filter: it reports false only when the key
// cannot match ANY vocabulary or list-directive pattern. Every way a pattern
// can match (bounded substring of the segmented key, or equality with a
// re-joined run of segments) implies the separator-free pattern is a
// substring of the separator-free key, so a key containing none of the
// patterns' leading stems is rejected without running the matcher at all.
// Real configs are overwhelmingly non-crypto keys, which exit here.
func (p *keyProbe) mayMatchAny() bool {
	for _, stem := range patternStems {
		if strings.Contains(p.glued, stem) {
			return true
		}
	}
	return false
}

// segments returns the key's separator-delimited segments (computed once).
func (p *keyProbe) segments() []string {
	if !p.segsReady {
		p.segs = strings.FieldsFunc(p.segmented, isKeySeparator)
		p.segsReady = true
	}
	return p.segs
}

// matches reports whether pattern matches a whole segment (run) of the key.
// See keyMatchesPattern for the matching rules.
func (p *keyProbe) matches(pattern string) bool {
	if containsWordBoundary(p.segmented, pattern) {
		return true
	}
	if strings.ContainsAny(pattern, "-_.") {
		return containsWordBoundary(p.segmented, pattern+"s")
	}
	// Glued compound patterns ("ciphersuite", "keylength") vs camelCase
	// keys: "cipherSuite" segments to "cipher.suite", which no longer
	// contains the glued pattern. Re-join contiguous MULTI-segment runs
	// and compare for equality (plus a plural form). Single segments are
	// deliberately excluded from the plural comparison — "algorithms"
	// must not match "algorithm" (that is the B7 fix) — but a ≥2-segment
	// join like "ciphersuites" cannot be a B7-style glued compound of an
	// unrelated word, so the plural is safe there (wave-2 review V12).
	if !strings.Contains(p.glued, pattern) {
		return false // no run of segments can re-join to the pattern
	}
	segs := p.segments()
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

// namesSetting reports whether pattern matches the key AND the match involves
// the key's final path component — the name of the value being set — rather
// than only a container above it. "tls.groups" and "tls.cipher_suites[2]"
// set a list; "curves[0].curves[1].name" is a field of an object that
// happens to sit under something called "curves" (a registry or schema
// file, not a TLS setting).
func (p *keyProbe) namesSetting(pattern string) bool {
	if !p.matches(pattern) {
		return false
	}
	i := strings.LastIndexByte(p.key, '.')
	if i < 0 {
		return true
	}
	return !newKeyProbe(p.key[:i]).matches(pattern)
}

// genericKeyPatterns are key patterns that say "an algorithm is named here"
// without saying what kind of thing is being configured. Data files use the
// same words for anything (rule metadata, registries, API schemas), so on
// their own they are only believed in a file that is a configuration file
// by its path; elsewhere the key path must show a cryptographic context
// (see hasCryptoContext).
var genericKeyPatterns = map[string]bool{"algorithm": true, "alg": true}

// cryptoContextStems are fragments of key-path segments that place a
// generic "algorithm" key in a cryptographic setting: tls.algorithm,
// jwt.signing.alg, kms.key.algorithm, spring.security.crypto.algorithm.
var cryptoContextStems = []string{
	"tls", "ssl", "kms", "hsm", "jwt", "jws", "jwe", "jwk", "jose", "oidc", "oauth", "saml",
	"key", "cipher", "crypt", "sign", "cert", "x509", "pki", "ssh", "kex", "curve",
	"hash", "digest", "hmac", "mac", "secur", "auth", "token", "secret", "password",
	"kerberos", "krb", "ipsec", "ike", "vpn", "vault", "seal", "kdf", "pbkdf",
}

// contextNeutralSegments are key segments that carry no context of their
// own: the generic patterns themselves and structural words.
var contextNeutralSegments = map[string]bool{
	"algorithm": true, "algorithms": true, "alg": true, "algs": true,
	"name": true, "type": true, "id": true, "value": true, "metadata": true,
}

// hasCryptoContext reports whether the key path, apart from the generic
// word itself, mentions something cryptographic.
func (p *keyProbe) hasCryptoContext() bool {
	for _, seg := range p.segments() {
		if contextNeutralSegments[seg] {
			continue
		}
		for _, stem := range cryptoContextStems {
			if strings.Contains(seg, stem) {
				return true
			}
		}
	}
	return false
}

// Vocabulary index, built once at init:
//
//   - distinctPatterns: every distinct CryptoParam.KeyPattern, so a key is
//     tested once per distinct pattern (a couple of dozen) rather than once
//     per vocabulary entry (~200).
//   - paramPatternID: cryptoParams[i] → index into distinctPatterns.
//   - patternStems: leading stems of all vocabulary and list-directive
//     patterns, for keyProbe.mayMatchAny.
var (
	distinctPatterns []string
	paramPatternID   []int
	patternStems     []string
)

// patternStemLen is the stem length used by the pre-filter. Three bytes is
// the length of the shortest patterns ("alg", "kex", "ike", "esp").
const patternStemLen = 3

// preferServerCiphersKey is the nginx cipher-order policy directive.
const preferServerCiphersKey = "ssl_prefer_server_ciphers"

func init() { buildVocabularyIndex() }

func buildVocabularyIndex() {
	distinctPatterns = nil
	paramPatternID = make([]int, len(cryptoParams))
	ids := map[string]int{}
	for i, p := range cryptoParams {
		id, ok := ids[p.KeyPattern]
		if !ok {
			id = len(distinctPatterns)
			ids[p.KeyPattern] = id
			distinctPatterns = append(distinctPatterns, p.KeyPattern)
		}
		paramPatternID[i] = id
	}

	stemSeen := map[string]bool{}
	patternStems = nil
	addStem := func(pattern string) {
		stem := glueKey(pattern)
		if len(stem) > patternStemLen {
			stem = stem[:patternStemLen]
		}
		if stem != "" && !stemSeen[stem] {
			stemSeen[stem] = true
			patternStems = append(patternStems, stem)
		}
	}
	for _, p := range distinctPatterns {
		addStem(p)
	}
	for _, p := range listValueKeyPatterns {
		addStem(p)
	}
	addStem(preferServerCiphersKey)
	for _, list := range [][]string{kmsEnumKeyPatterns, keySizeKeyPatterns, rsaBitsKeyPatterns, {ecdsaCurveKeyPattern}} {
		for _, p := range list {
			addStem(p)
		}
	}
}

// KeyValue represents a parsed config key-value pair with its source location.
type KeyValue struct {
	Key   string
	Value string
	Line  int
}

// splitCompoundValue splits a multi-algorithm value on ',' and ':' so every
// listed algorithm is matched, not just the first (previously a single
// first-match-wins pass over the whole value dropped everything after the
// first hit for values like "AES-256-GCM,ChaCha20-Poly1305"). Values without
// either separator are returned unchanged as a single part. No ValueHint
// contains ',' or ':', so per-part matching never loses a match the
// whole-value pass would have found — part boundaries are word boundaries.
func splitCompoundValue(value string) []string {
	if !strings.ContainsAny(value, ",:") {
		return []string{value}
	}
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ':'
	})
}

// newConfigFinding assembles the standard config-scanner finding shape.
func newConfigFinding(filePath string, kv KeyValue, alg findings.Algorithm) findings.UnifiedFinding {
	a := alg
	return findings.UnifiedFinding{
		Location: findings.Location{
			File: filePath,
			Line: kv.Line,
		},
		Algorithm:     &a,
		Confidence:    findings.ConfidenceMedium,
		SourceEngine:  "config-scanner",
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: kv.Key + "=" + kv.Value,
	}
}

// matchCryptoParams scans a slice of key-value pairs against the crypto
// vocabulary and returns a finding for each match.
//
// Matching runs in three layers per key-value pair:
//  1. ssl_prefer_server_ciphers emits a single info-level finding.
//  2. Algorithm-list keys (ssl_ciphers, KexAlgorithms, enctypes, ike/esp,
//     ... — see listValueKeyPatterns) are decomposed into per-algorithm
//     crypto atoms, one finding per distinct atom. Authoritative — no
//     fall-through (see the exclusion-token comment below).
//  3. Single-algorithm keys: the value is split on ','/':' and each part is
//     resolved as a cloud KMS enum identifier (exact match), else by the
//     first matching CryptoParam, else as a key size / curve whose algorithm
//     is inferred from context (duplicate algorithms across parts collapse
//     to one finding).
func matchCryptoParams(filePath string, kvPairs []KeyValue) []findings.UnifiedFinding {
	var result []findings.UnifiedFinding
	patternHit := make([]bool, len(distinctPatterns))
	// A generic "algorithm" key is taken at its word only in a file that is
	// a configuration file by its path. YAML/JSON that got here because its
	// content looked interesting (see needsContentSniff) is as often data
	// as configuration; there the file name ("jwt.json") or the key path
	// has to supply the context.
	trustGenericKeys := isConfigFile(filePath) || newKeyProbe(filepath.Base(filePath)).hasCryptoContext()
	for idx, kv := range kvPairs {
		probe := newKeyProbe(kv.Key)
		if !probe.mayMatchAny() {
			continue
		}

		// Layer 1: cipher-order policy directive (nginx). Checked BEFORE the
		// list-key layer — "ssl_prefer_server_ciphers" ends in the segment
		// "ciphers" and would otherwise be swallowed by the "ciphers" list
		// pattern (whose "on"/"off" value decomposes to nothing). Not a
		// crypto algorithm — surfaced as an info-level configuration note.
		if probe.matches(preferServerCiphersKey) {
			f := newConfigFinding(filePath, kv, findings.Algorithm{
				Name:      "ssl_prefer_server_ciphers",
				Primitive: "config-directive",
			})
			f.Severity = findings.SevInfo
			f.Recommendation = "Server cipher-order preference detected. With modern TLS 1.3-capable clients prefer client ordering (off); ensure the ssl_ciphers list itself contains no quantum-vulnerable-only suites."
			result = append(result, f)
			continue
		}

		// Layer 2: algorithm-list directives → cipher-suite decomposition.
		// Decomposition is AUTHORITATIVE for these keys — no fall-through to
		// the generic vocabulary. Falling through would resurrect exclusion
		// tokens as findings: "SSLProtocol all -SSLv3" disables SSLv3, but a
		// generic substring pass over the whole value would report SSLv3 as
		// enabled. A value whose tokens are all unknown/excluded correctly
		// yields nothing.
		if kind, ok := probe.listValueKind(); ok {
			signatureList := probe.namesSignatureList()
			for _, a := range decomposeListKeyValue(kind, kv.Value) {
				if signatureList && a.Primitive == "asymmetric" {
					a.Primitive = "signature"
				}
				result = append(result, newConfigFinding(filePath, kv, findings.Algorithm{
					Name:      a.Name,
					Primitive: a.Primitive,
					KeySize:   a.KeySize,
					Mode:      a.Mode,
				}))
			}
			continue
		}

		// Layer 3: single-algorithm keys. Per value part, in order: an exact
		// cloud KMS enum identifier, the generic vocabulary (first match
		// wins), then the context-dependent key-size / curve keys.
		// Each distinct key pattern is evaluated once for this key.
		anyHit := false
		needContext := !trustGenericKeys && !probe.hasCryptoContext()
		for id, pattern := range distinctPatterns {
			patternHit[id] = probe.matches(pattern) && !(needContext && genericKeyPatterns[pattern])
			anyHit = anyHit || patternHit[id]
		}
		kmsKey := probe.matchesAny(kmsEnumKeyPatterns)
		rsaBitsKey := probe.matchesAny(rsaBitsKeyPatterns)
		keySizeKey := rsaBitsKey || probe.matchesAny(keySizeKeyPatterns)
		curveKey := probe.matches(ecdsaCurveKeyPattern)
		if !anyHit && !kmsKey && !keySizeKey && !curveKey {
			continue
		}
		seen := map[string]bool{}
		emit := func(f findings.UnifiedFinding) {
			a := f.Algorithm
			dedupe := a.Name + "|" + a.Primitive + "|" + strconv.Itoa(a.KeySize) + "|" + a.Mode + "|" + a.Curve
			if !seen[dedupe] {
				seen[dedupe] = true
				result = append(result, f)
			}
		}
		for _, part := range splitCompoundValue(kv.Value) {
			if kmsKey {
				if alg, ok := lookupKMSEnum(part); ok {
					emit(newConfigFinding(filePath, kv, alg))
					continue
				}
			}

			matched := false
			if anyHit {
				lowerVal := normalizeHintValue(part)
				for i := range cryptoParams {
					if !patternHit[paramPatternID[i]] {
						continue
					}
					param := &cryptoParams[i]
					hit := false
					for _, hint := range param.ValueHints {
						if containsWordBoundary(lowerVal, hint) {
							hit = true
							break
						}
					}
					if !hit {
						continue
					}
					emit(newConfigFinding(filePath, kv, findings.Algorithm{
						Name:      param.Algorithm,
						Primitive: param.Primitive,
						KeySize:   param.KeySize,
						Mode:      param.Mode,
					}))
					matched = true
					break // first match wins per value part
				}
			}
			if matched {
				continue
			}

			switch {
			case rsaBitsKey:
				// tls_private_key ignores rsa_bits unless algorithm = "RSA";
				// next to ECDSA / ED25519 it is a leftover, not an RSA key.
				nonRSA := func(f keyFamily) bool { return f != familyRSA }
				if _, other := siblingFamily(kvPairs, idx, nonRSA); other {
					break
				}
				if bits := parseIntValue(part); familyRSA.plausible(bits) {
					emit(newConfigFinding(filePath, kv, findings.Algorithm{
						Name: "RSA", Primitive: "asymmetric", KeySize: bits,
					}))
				}
			case keySizeKey:
				if f, ok := keySizeFinding(filePath, kvPairs, idx, probe, part); ok {
					emit(f)
				}
			case curveKey:
				if alg, ok := ecdsaCurves[strings.ToUpper(strings.TrimSpace(part))]; ok {
					emit(newConfigFinding(filePath, kv, alg))
				}
			}
		}
	}
	return result
}
