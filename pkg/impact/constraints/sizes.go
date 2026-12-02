package constraints

import (
	"sort"
	"strconv"
	"strings"
)

// AlgorithmSizeProfile holds byte sizes for a cryptographic algorithm's key artifacts.
// Fields are zero when not applicable (e.g. KEM has no SignatureBytes).
type AlgorithmSizeProfile struct {
	PublicKeyBytes    int
	PrivateKeyBytes   int
	SignatureBytes    int
	CiphertextBytes   int
	SharedSecretBytes int
	// SymmetricKeyBytes and DigestBytes describe symmetric ciphers and hash
	// functions, whose migration (AES-128 → AES-256, SHA-1 → SHA-256) changes
	// stored key and digest widths rather than a public-key artifact.
	SymmetricKeyBytes int
	DigestBytes       int
}

// algorithmSizes is the static lookup table with FIPS 203/204/205 and classical algorithms.
var algorithmSizes = map[string]AlgorithmSizeProfile{
	// FIPS 204 — ML-DSA (signatures)
	"ML-DSA-44": {PublicKeyBytes: 1312, PrivateKeyBytes: 2560, SignatureBytes: 2420},
	"ML-DSA-65": {PublicKeyBytes: 1952, PrivateKeyBytes: 4032, SignatureBytes: 3309},
	"ML-DSA-87": {PublicKeyBytes: 2592, PrivateKeyBytes: 4896, SignatureBytes: 4627},

	// FIPS 203 — ML-KEM (key encapsulation)
	"ML-KEM-512":  {PublicKeyBytes: 800, PrivateKeyBytes: 1632, CiphertextBytes: 768, SharedSecretBytes: 32},
	"ML-KEM-768":  {PublicKeyBytes: 1184, PrivateKeyBytes: 2400, CiphertextBytes: 1088, SharedSecretBytes: 32},
	"ML-KEM-1024": {PublicKeyBytes: 1568, PrivateKeyBytes: 3168, CiphertextBytes: 1568, SharedSecretBytes: 32},

	// FIPS 205 — SLH-DSA (signatures). These short keys predate the final
	// standard; init() also registers every FIPS 205 parameter-set name
	// (SLH-DSA-SHA2-* and SLH-DSA-SHAKE-*), which share these sizes.
	"SLH-DSA-128s": {PublicKeyBytes: 32, PrivateKeyBytes: 64, SignatureBytes: 7856},
	"SLH-DSA-128f": {PublicKeyBytes: 32, PrivateKeyBytes: 64, SignatureBytes: 17088},
	"SLH-DSA-192s": {PublicKeyBytes: 48, PrivateKeyBytes: 96, SignatureBytes: 16224},
	"SLH-DSA-192f": {PublicKeyBytes: 48, PrivateKeyBytes: 96, SignatureBytes: 35664},
	"SLH-DSA-256s": {PublicKeyBytes: 64, PrivateKeyBytes: 128, SignatureBytes: 29792},
	"SLH-DSA-256f": {PublicKeyBytes: 64, PrivateKeyBytes: 128, SignatureBytes: 49856},

	// TLS 1.3 hybrid key-exchange groups (draft-ietf-tls-ecdhe-mlkem).
	// PublicKeyBytes is the client key share, CiphertextBytes the server key
	// share: the classical share and the ML-KEM value are concatenated.
	"X25519MLKEM768":     {PublicKeyBytes: 1216, CiphertextBytes: 1120, SharedSecretBytes: 64},
	"SecP256r1MLKEM768":  {PublicKeyBytes: 1249, CiphertextBytes: 1153, SharedSecretBytes: 64},
	"SecP384r1MLKEM1024": {PublicKeyBytes: 1665, CiphertextBytes: 1665, SharedSecretBytes: 80},

	// Classical — RSA signatures (public key as DER SubjectPublicKeyInfo).
	"RSA-1024": {PublicKeyBytes: 162, SignatureBytes: 128},
	"RSA-2048": {PublicKeyBytes: 294, SignatureBytes: 256},
	"RSA-3072": {PublicKeyBytes: 422, SignatureBytes: 384},
	"RSA-4096": {PublicKeyBytes: 550, SignatureBytes: 512},

	// Classical — RSA encryption / key transport (RSAES-OAEP, RSAES-PKCS1-v1_5).
	// The ciphertext is one modulus wide.
	"RSA-OAEP-1024": {PublicKeyBytes: 162, CiphertextBytes: 128},
	"RSA-OAEP-2048": {PublicKeyBytes: 294, CiphertextBytes: 256},
	"RSA-OAEP-3072": {PublicKeyBytes: 422, CiphertextBytes: 384},
	"RSA-OAEP-4096": {PublicKeyBytes: 550, CiphertextBytes: 512},

	// Classical — DSA (FIPS 186-4 L=2048/3072, N=256): public value y is L
	// bits, the raw (r, s) signature is 2N bits.
	"DSA-2048": {PublicKeyBytes: 256, SignatureBytes: 64},
	"DSA-3072": {PublicKeyBytes: 384, SignatureBytes: 64},

	// Classical — ECDSA (uncompressed point, DER-encoded signature upper bound)
	"ECDSA-P256": {PublicKeyBytes: 65, SignatureBytes: 72},
	"ECDSA-P384": {PublicKeyBytes: 97, SignatureBytes: 104},
	"ECDSA-P521": {PublicKeyBytes: 133, SignatureBytes: 139},

	// Classical — ECDH
	"ECDH-P256": {PublicKeyBytes: 65, SharedSecretBytes: 32},
	"ECDH-P384": {PublicKeyBytes: 97, SharedSecretBytes: 48},
	"ECDH-P521": {PublicKeyBytes: 133, SharedSecretBytes: 66},

	// Classical — Montgomery-curve key agreement (RFC 7748)
	"X25519": {PublicKeyBytes: 32, SharedSecretBytes: 32},
	"X448":   {PublicKeyBytes: 56, SharedSecretBytes: 56},

	// Classical — finite-field Diffie-Hellman (RFC 7919 groups): the public
	// value and the shared secret are both one modulus wide.
	"FFDH-2048": {PublicKeyBytes: 256, SharedSecretBytes: 256},
	"FFDH-3072": {PublicKeyBytes: 384, SharedSecretBytes: 384},
	"FFDH-4096": {PublicKeyBytes: 512, SharedSecretBytes: 512},

	// Classical — Edwards curves
	"Ed25519": {PublicKeyBytes: 32, SignatureBytes: 64},
	"Ed448":   {PublicKeyBytes: 57, SignatureBytes: 114},

	// K-PQC Round 4 Finalists
	"SMAUG-T-128": {PublicKeyBytes: 672, CiphertextBytes: 768, SharedSecretBytes: 32},
	"SMAUG-T-192": {PublicKeyBytes: 992, CiphertextBytes: 1120, SharedSecretBytes: 32},
	"SMAUG-T-256": {PublicKeyBytes: 1312, CiphertextBytes: 1440, SharedSecretBytes: 32},
	"HAETAE-2":    {PublicKeyBytes: 1312, SignatureBytes: 2512},
	"HAETAE-3":    {PublicKeyBytes: 1952, SignatureBytes: 3504},
	"HAETAE-5":    {PublicKeyBytes: 2592, SignatureBytes: 4128},
	"AIMer-128f":  {PublicKeyBytes: 32, SignatureBytes: 5472},
	"AIMer-128s":  {PublicKeyBytes: 32, SignatureBytes: 2816},
	"AIMer-192f":  {PublicKeyBytes: 48, SignatureBytes: 11456},
	"AIMer-192s":  {PublicKeyBytes: 48, SignatureBytes: 7424},
	"AIMer-256f":  {PublicKeyBytes: 64, SignatureBytes: 17312},
	"AIMer-256s":  {PublicKeyBytes: 64, SignatureBytes: 12288},
	"NTRU+-576":   {PublicKeyBytes: 864, CiphertextBytes: 864, SharedSecretBytes: 32},
	"NTRU+-768":   {PublicKeyBytes: 1152, CiphertextBytes: 1152, SharedSecretBytes: 32},
	"NTRU+-864":   {PublicKeyBytes: 1312, CiphertextBytes: 1312, SharedSecretBytes: 32},
	"NTRU+-1277":  {PublicKeyBytes: 1920, CiphertextBytes: 1920, SharedSecretBytes: 32},

	// Korean legacy algorithms (KCMVP)
	"KCDSA-2048": {PublicKeyBytes: 256, SignatureBytes: 256},
	"KCDSA-3072": {PublicKeyBytes: 384, SignatureBytes: 384},

	// Symmetric ciphers and hashes. Grover-driven upgrades change the key or
	// digest width that downstream buffers and columns must hold.
	"AES-128":     {SymmetricKeyBytes: 16},
	"AES-192":     {SymmetricKeyBytes: 24},
	"AES-256":     {SymmetricKeyBytes: 32},
	"AES-256-GCM": {SymmetricKeyBytes: 32},
	"MD4":         {DigestBytes: 16},
	"MD5":         {DigestBytes: 16},
	"SHA-1":       {DigestBytes: 20},
	"SHA-256":     {DigestBytes: 32},
	"SHA-384":     {DigestBytes: 48},
	"SHA-512":     {DigestBytes: 64},
	"SHA-3-256":   {DigestBytes: 32},

	// Protocol-version targets ("upgrade to TLS 1.3") are not a key artifact:
	// the profile is deliberately empty so a lookup succeeds with no size
	// change instead of dropping the finding.
	"TLS 1.3": {},
}

// lookupAliases maps upper-cased identifiers that carry no parameter set (or
// use an alternative spelling) to the profile that represents them. Bare
// family names resolve to the most widely deployed parameter set so that the
// result does not depend on which keys happen to sort first.
var lookupAliases = map[string]string{
	"RSA":            "RSA-2048",
	"RSASSA-PSS":     "RSA-2048",
	"RSASSA-PKCS1":   "RSA-2048",
	"RSA-PSS":        "RSA-2048",
	"DSA":            "DSA-2048",
	"ECDSA":          "ECDSA-P256",
	"EDDSA":          "Ed25519",
	"ECDH":           "ECDH-P256",
	"ECDHE":          "ECDH-P256",
	"ECC":            "ECDH-P256",
	"DH":             "FFDH-2048",
	"DHE":            "FFDH-2048",
	"FFDH":           "FFDH-2048",
	"FFDHE":          "FFDH-2048",
	"DIFFIE-HELLMAN": "FFDH-2048",
	"CURVE25519":     "X25519",
	"CURVE448":       "X448",
	"ML-KEM":         "ML-KEM-768",
	"ML-DSA":         "ML-DSA-65",
	"SLH-DSA":        "SLH-DSA-SHA2-128s",
	"AES":            "AES-128",
	"SHA1":           "SHA-1",
	"SHA256":         "SHA-256",
	"SHA384":         "SHA-384",
	"SHA512":         "SHA-512",
	"SHA3-256":       "SHA-3-256",
	"TLSV1.3":        "TLS 1.3",
	// SSH wire name of the X25519 + ML-KEM-768 hybrid (same share sizes).
	"MLKEM768X25519":        "X25519MLKEM768",
	"MLKEM768X25519-SHA256": "X25519MLKEM768",
}

// upperAlgoIndex maps the upper-cased form of every algorithmSizes key to the
// key itself, for case-insensitive exact matches.
var upperAlgoIndex map[string]string

// sortedAlgoKeys holds algorithmSizes keys sorted by length descending, then
// alphabetically ascending. Initialized in init() for deterministic prefix matching.
var sortedAlgoKeys []string

// sortedMigrationKeys holds migrationMap keys sorted by length descending, then
// alphabetically ascending. Initialized in init() for deterministic prefix matching.
var sortedMigrationKeys []string

func init() {
	// FIPS 205 names every parameter set by hash family: SLH-DSA-SHA2-128s,
	// SLH-DSA-SHAKE-128s, and so on. Both families share the sizes of the
	// short-form entry.
	for _, set := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
		p := algorithmSizes["SLH-DSA-"+set]
		algorithmSizes["SLH-DSA-SHA2-"+set] = p
		algorithmSizes["SLH-DSA-SHAKE-"+set] = p
	}

	// Build sortedAlgoKeys: longest key first, alphabetical tie-break.
	sortedAlgoKeys = make([]string, 0, len(algorithmSizes))
	upperAlgoIndex = make(map[string]string, len(algorithmSizes))
	for k := range algorithmSizes {
		sortedAlgoKeys = append(sortedAlgoKeys, k)
		upperAlgoIndex[strings.ToUpper(k)] = k
	}
	sort.Slice(sortedAlgoKeys, func(i, j int) bool {
		li, lj := len(sortedAlgoKeys[i]), len(sortedAlgoKeys[j])
		if li != lj {
			return li > lj
		}
		return sortedAlgoKeys[i] < sortedAlgoKeys[j]
	})
}

// migrationMap maps classical algorithm prefixes to their recommended PQC
// replacements. Targets are aligned with NIST IR 8547 §3 Cat-N strength
// mapping (matching the equivalent classical-bit security to ML-DSA / ML-KEM
// parameter sets):
//
//	Classical strength      | ML-DSA      | ML-KEM
//	------------------------|-------------|------------
//	≤ Category 1 (≤128-bit) | ML-DSA-44   | ML-KEM-512
//	Category 3   (~192-bit) | ML-DSA-65   | ML-KEM-768
//	Category 5   (256-bit)  | ML-DSA-87   | ML-KEM-1024
//
// Specific curve / RSA-size mappings (FIPS 204 / 203 selection criteria):
//
//	ECDSA-P256 / Ed25519 ≈ Cat-3  → ML-DSA-65
//	ECDSA-P384            ≈ Cat-3 → ML-DSA-65 (or ML-DSA-87 for headroom)
//	ECDSA-P521 / Ed448    ≈ Cat-5 → ML-DSA-87
//	RSA-2048              ≈ Cat-1 → ML-DSA-65 / ML-KEM-768 (Cat-3 floor)
//	RSA-3072              ≈ Cat-3 → ML-DSA-65 / ML-KEM-768
//	RSA-4096+             ≈ Cat-5 → ML-DSA-87 / ML-KEM-1024
//
// Note ordering: the FIRST target is the recommended default; callers that
// pick `MigrationTargets[0]` get the standards-aligned baseline.
var migrationMap = map[string][]string{
	// Signature algorithms — RSA + EC + EdDSA.
	"RSA":     {"ML-DSA-65", "ML-DSA-87"},
	"ECDSA":   {"ML-DSA-65", "ML-DSA-87"},
	"Ed25519": {"ML-DSA-65"},
	"Ed448":   {"ML-DSA-87"},
	"DSA":     {"ML-DSA-65", "ML-DSA-87"},
	"KCDSA":   {"HAETAE-3", "ML-DSA-65"},

	// Key-agreement / KEM transitions.
	"ECDH":           {"ML-KEM-768", "ML-KEM-1024"},
	"ECDHE":          {"ML-KEM-768", "ML-KEM-1024"},
	"DH":             {"ML-KEM-768", "ML-KEM-1024"},
	"Diffie-Hellman": {"ML-KEM-768", "ML-KEM-1024"},
	"FFDH":           {"ML-KEM-768", "ML-KEM-1024"},
	"X25519":         {"ML-KEM-768"},
	"X448":           {"ML-KEM-1024"},

	// RSA encryption (PKE) — distinct from RSA signing.
	"RSA-OAEP":         {"ML-KEM-768", "ML-KEM-1024"},
	"RSAES-OAEP":       {"ML-KEM-768", "ML-KEM-1024"},
	"RSAES":            {"ML-KEM-768", "ML-KEM-1024"},
	"RSAES-PKCS1":      {"ML-KEM-768", "ML-KEM-1024"},
	"RSAES-PKCS1-v1_5": {"ML-KEM-768", "ML-KEM-1024"},

	// Symmetric / hash — Grover halves the security margin. Migrate to a
	// larger primitive in the same family (NOT a PQC swap, but documented
	// here so `--impact-graph` produces a recommendation).
	"AES-128": {"AES-256"},
	"AES":     {"AES-256"},
	"SHA-1":   {"SHA-256", "SHA-3-256"},
	"SHA1":    {"SHA-256", "SHA-3-256"},
	"MD5":     {"SHA-256", "SHA-3-256"},
	"MD4":     {"SHA-256", "SHA-3-256"},
}

func init() {
	// Build sortedMigrationKeys: longest key first, alphabetical tie-break.
	sortedMigrationKeys = make([]string, 0, len(migrationMap))
	for k := range migrationMap {
		sortedMigrationKeys = append(sortedMigrationKeys, k)
	}
	sort.Slice(sortedMigrationKeys, func(i, j int) bool {
		li, lj := len(sortedMigrationKeys[i]), len(sortedMigrationKeys[j])
		if li != lj {
			return li > lj
		}
		return sortedMigrationKeys[i] < sortedMigrationKeys[j]
	})
}

// Lookup returns the AlgorithmSizeProfile for the given identifier.
//
// Resolution order:
//  1. exact match, then case-insensitive exact match;
//  2. alias / family normalization (ECDHE → ECDH-P256, DH → FFDH-2048,
//     RSA-OAEP and RSAES-* → the RSA encryption profile, "P-256" → "P256");
//  3. case-insensitive prefix match in either direction (e.g. "RSA-30" →
//     "RSA-3072", "RSA-2048-SHA256" → "RSA-2048"), iterating sortedAlgoKeys
//     longest-first for deterministic results.
//
// An empty identifier is never found.
func Lookup(identifier string) (AlgorithmSizeProfile, bool) {
	if p, ok := algorithmSizes[identifier]; ok {
		return p, true
	}
	upper := strings.ToUpper(strings.TrimSpace(identifier))
	if upper == "" {
		return AlgorithmSizeProfile{}, false
	}
	if key, ok := resolveKey(upper); ok {
		return algorithmSizes[key], true
	}
	for _, k := range sortedAlgoKeys {
		kUpper := strings.ToUpper(k)
		// Match when the identifier starts with the DB key (e.g. "RSA-2048-SHA256" → "RSA-2048"),
		// or when the DB key starts with the identifier (e.g. "RSA-30" → "RSA-3072").
		if strings.HasPrefix(upper, kUpper) || strings.HasPrefix(kUpper, upper) {
			return algorithmSizes[k], true
		}
	}
	return AlgorithmSizeProfile{}, false
}

// resolveKey maps an upper-cased identifier to an algorithmSizes key using
// exact, alias and family rules (no prefix matching).
func resolveKey(upper string) (string, bool) {
	if k, ok := upperAlgoIndex[upper]; ok {
		return k, true
	}
	if k, ok := lookupAliases[upper]; ok {
		return k, true
	}
	// RSA encryption / key transport in any spelling: RSA-OAEP, RSA-OAEP-SHA256,
	// RSAES, RSAES-OAEP, RSAES-PKCS1-v1_5, optionally carrying a modulus size.
	if strings.HasPrefix(upper, "RSA-OAEP") || strings.HasPrefix(upper, "RSAES") {
		for _, bits := range []string{"1024", "3072", "4096"} {
			if strings.Contains(upper, bits) {
				return "RSA-OAEP-" + bits, true
			}
		}
		return "RSA-OAEP-2048", true
	}
	// Family qualified by a Montgomery or Edwards curve, as engines report
	// it: ECDH-X25519, DH-CURVE25519, ED-ED25519, EdDSA-Ed448.
	if fam, curve, ok := strings.Cut(upper, "-"); ok && curveQualifiedFamilies[fam] {
		if k, ok := namedCurveProfiles[curve]; ok {
			return k, true
		}
	}
	// NIST curve spelled with a hyphen: ECDSA-P-256 → ECDSA-P256.
	if strings.Contains(upper, "-P-") {
		if k, ok := upperAlgoIndex[strings.Replace(upper, "-P-", "-P", 1)]; ok {
			return k, true
		}
	}
	return "", false
}

// sizedFamilies maps an upper-cased algorithm family to the key prefix of its
// sized profiles and whether those are keyed by curve ("-P384") or bit length
// ("-3072").
var sizedFamilies = map[string]struct {
	prefix string
	curve  bool
}{
	"RSA":            {"RSA-", false},
	"RSASSA-PSS":     {"RSA-", false},
	"RSASSA-PKCS1":   {"RSA-", false},
	"RSA-PSS":        {"RSA-", false},
	"RSA-OAEP":       {"RSA-OAEP-", false},
	"RSAES":          {"RSA-OAEP-", false},
	"RSAES-OAEP":     {"RSA-OAEP-", false},
	"RSAES-PKCS1":    {"RSA-OAEP-", false},
	"DSA":            {"DSA-", false},
	"KCDSA":          {"KCDSA-", false},
	"DH":             {"FFDH-", false},
	"DHE":            {"FFDH-", false},
	"FFDH":           {"FFDH-", false},
	"FFDHE":          {"FFDH-", false},
	"DIFFIE-HELLMAN": {"FFDH-", false},
	"AES":            {"AES-", false},
	"ECDSA":          {"ECDSA-P", true},
	"ECDH":           {"ECDH-P", true},
	"ECDHE":          {"ECDH-P", true},
	"ECC":            {"ECDH-P", true},
}

// curveBits maps upper-cased curve names to the NIST prime-curve bit length
// used in profile keys.
var curveBits = map[string]int{
	"P-256": 256, "P256": 256, "SECP256R1": 256, "PRIME256V1": 256, "NISTP256": 256,
	"P-384": 384, "P384": 384, "SECP384R1": 384, "NISTP384": 384,
	"P-521": 521, "P521": 521, "SECP521R1": 521, "NISTP521": 521,
}

// namedCurveProfiles maps upper-cased Montgomery and Edwards curve names to
// the profile of the algorithm that uses them. Unlike the NIST prime curves
// these are not keyed by bit length, so a key size alone cannot select them.
var namedCurveProfiles = map[string]string{
	"X25519": "X25519", "CURVE25519": "X25519",
	"X448": "X448", "CURVE448": "X448",
	"ED25519": "Ed25519", "ED448": "Ed448",
}

// curveQualifiedFamilies lists the upper-cased family names that engines
// qualify with a named curve ("ECDH-X25519", "ED-ED25519") or report next
// to a separate Curve field.
var curveQualifiedFamilies = map[string]bool{
	"ECDH": true, "ECDHE": true, "ECC": true, "DH": true, "DHE": true,
	"ED": true, "EDDSA": true,
}

// LookupSized is Lookup for a finding that reports its parameters separately
// from the algorithm name: Algorithm{Name: "RSA", KeySize: 4096} resolves to
// the RSA-4096 profile and {Name: "ECDSA", Curve: "secp384r1"} to ECDSA-P384.
// When the size or curve has no dedicated profile it falls back to
// Lookup(name).
func LookupSized(name string, keySize int, curve string) (AlgorithmSizeProfile, bool) {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if curveQualifiedFamilies[upper] {
		if k, ok := namedCurveProfiles[strings.ToUpper(strings.TrimSpace(curve))]; ok {
			return algorithmSizes[k], true
		}
	}
	if fam, ok := sizedFamilies[upper]; ok {
		bits := keySize
		if fam.curve {
			if b, ok := curveBits[strings.ToUpper(strings.TrimSpace(curve))]; ok {
				bits = b
			}
		}
		if bits > 0 {
			if p, ok := algorithmSizes[fam.prefix+strconv.Itoa(bits)]; ok {
				return p, true
			}
		}
	}
	return Lookup(name)
}

// MigrationTargets returns the recommended PQC target algorithm names for a classical
// algorithm. The identifier is matched by exact key then by case-insensitive prefix.
// The prefix fallback iterates sortedMigrationKeys (longest match first) for
// deterministic results. Returns nil when no migration path is known.
//
// Identifiers that already are the recommended target ("AES-256-GCM" under the
// "AES" → AES-256 rule) and PQC hybrids that merely start with a classical
// name ("X25519MLKEM768") have no migration path and return nil.
func MigrationTargets(from string) []string {
	if targets, ok := migrationMap[from]; ok {
		out := make([]string, len(targets))
		copy(out, targets)
		return out
	}
	upper := strings.ToUpper(from)
	for _, marker := range []string{"MLKEM", "ML-KEM", "KYBER", "SNTRUP"} {
		if strings.Contains(upper, marker) {
			return nil
		}
	}
	for _, k := range sortedMigrationKeys {
		if strings.HasPrefix(upper, strings.ToUpper(k)) {
			var out []string
			for _, t := range migrationMap[k] {
				if !strings.HasPrefix(upper, strings.ToUpper(t)) {
					out = append(out, t)
				}
			}
			return out
		}
	}
	return nil
}
