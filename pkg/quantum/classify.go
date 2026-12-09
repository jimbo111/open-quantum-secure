package quantum

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Risk represents the quantum risk level of a cryptographic algorithm.
type Risk string

const (
	RiskVulnerable Risk = "quantum-vulnerable" // Broken by Shor's algorithm (RSA, ECDSA, ECDH, etc.)
	RiskWeakened   Risk = "quantum-weakened"   // Weakened by Grover's (AES-128, SHA-1, etc.)
	RiskSafe       Risk = "quantum-safe"       // PQC algorithms (ML-KEM, ML-DSA, etc.)
	RiskResistant  Risk = "quantum-resistant"  // Symmetric with sufficient key size (AES-256, SHA-3-256+)
	RiskDeprecated Risk = "deprecated"         // Classically broken regardless of quantum (MD5, DES, SHA-1)
	RiskUnknown    Risk = "unknown"
)

// Severity maps quantum risk to severity level for policy/reporting.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Classification holds the quantum risk assessment for a single finding.
type Classification struct {
	Risk            Risk     `json:"quantumRisk"`
	Severity        Severity `json:"severity"`
	Recommendation  string   `json:"recommendation,omitempty"`
	HNDLRisk        string   `json:"hndlRisk,omitempty"`        // "immediate", "deferred", or "" for non-asymmetric
	MigrationEffort string   `json:"migrationEffort,omitempty"` // "simple", "moderate", or "complex"
	TargetAlgorithm string   `json:"targetAlgorithm,omitempty"` // PQC replacement (e.g. "ML-DSA-65", "ML-KEM-768")
	TargetStandard  string   `json:"targetStandard,omitempty"`  // NIST standard (e.g. "FIPS 204", "FIPS 203")
}

// HNDL risk levels for Harvest Now, Decrypt Later attacks.
//
// PFS (ECDHE) does NOT lower HNDL risk when the KEM is classical. The ephemeral
// ECDH public key is captured in the recorded handshake and is Shor-breakable;
// PFS protects against long-term key compromise, not quantum decryption of the
// ephemeral exchange itself. Only a PQ-KEM session (ML-KEM, X25519MLKEM768, etc.)
// is HNDL-resistant. See: Mosca, IEEE S&P 2018; Blanco-Romero et al., arXiv:2603.01091 (2026).
const (
	HNDLImmediate = "immediate" // Classical key exchange — recorded data can be decrypted when CRQC arrives
	HNDLDeferred  = "deferred"  // Signatures — only future signatures at risk, not past data
)

// pqcSafeFamilies are NIST post-quantum standard families, K-PQC Round 4 finalists,
// and IETF-standardized hybrid KEMs that pair a classical primitive with ML-KEM.
// Hybrid KEMs must be listed here with their full name so that extractBaseName
// (longest-prefix-first) returns the full hybrid name rather than the classical
// component prefix (e.g. "X25519"), which would incorrectly flag them as vulnerable.
//
// HNDL safety of hybrids: even though the classical component (X25519, P-256, etc.)
// is Shor-breakable, the ML-KEM component provides an independent PQ-secure shared
// secret. An attacker with a CRQC can break X25519 but still cannot break ML-KEM,
// so the session key remains confidential. HNDL risk is therefore LOW.
var pqcSafeFamilies = map[string]bool{
	"ML-KEM":  true, // FIPS 203
	"ML-DSA":  true, // FIPS 204
	"SLH-DSA": true, // FIPS 205
	"HQC":     true, // NIST's 5th PQC selection (March 2025); FIPS 207 (HQC-KEM) pending
	// Stateful hash-based signatures (NIST SP 800-208). "XMSS" also covers
	// XMSS^MT / XMSSMT by prefix; "HSS" covers the "HSS-LMS" / "HSS/LMS"
	// spellings. They get a dedicated branch in ClassifyAlgorithm because
	// SP 800-208 restricts where they may be used.
	"XMSS": true,
	"LMS":  true,
	"HSS":  true,
	// X-Wing: X25519 + ML-KEM-768 hybrid KEM (draft-connolly-cfrg-xwing-kem),
	// the general-purpose hybrid used by HPKE. Both spellings are listed so
	// "XWing" is not reduced to an unknown first segment.
	"X-Wing": true,
	"XWing":  true,
	// Falcon: NIST-selected (IR 8413) lattice signature, same "selected but
	// FIPS not yet final" situation as HQC above — gets the same dedicated
	// RiskSafe + informational-recommendation branch in ClassifyAlgorithm
	// (NOT RiskDeprecated: Kyber/Dilithium/SPHINCS+ are superseded by
	// ALREADY-FINAL FIPS 203/204/205 and stay deprecated; Falcon has no
	// finalized replacement yet to be superseded by). See fix-g2-report.md.
	"Falcon": true,
	"FN-DSA": true, // FIPS 206 standardised name for Falcon; FIPS 206 itself is still draft/pending
	// K-PQC Round 4 finalists
	"SMAUG-T": true, // KEM, lattice-based
	"HAETAE":  true, // Signature, lattice-based
	"AIMer":   true, // Signature, AES-based MPC-in-the-head
	"NTRU+":   true, // KEM, NTRU variant
	// Hybrid KEMs: classical + ML-KEM (RFC 10024 for 0x11EB–0x11ED)
	// TLS codepoint classification is handled in Sprint 1 (S1.3); name-based
	// classification is added here so source/config findings are correct too.
	"X25519MLKEM768":     true, // 0x11EC — production dominant (>50% Cloudflare, Oct 2025)
	"SecP256r1MLKEM768":  true, // 0x11EB
	"SecP384r1MLKEM1024": true, // 0x11ED
	"curveSM2MLKEM768":   true, // 0x11EE — SM2 hybrid (Chinese national standard pairing; separate I-D)
	// ML-KEM-512 hybrids (draft-rosomakho-tls-ecdhe-mlkem512). Quantum-safe,
	// but ML-KEM-512 is below the CNSA 2.0 parameter set.
	"SecP256r1MLKEM512": true, // 0x11E9
	"MLKEM512X25519":    true, // 0x11EA
	// OpenSSH hybrid KEX methods. sntrup761x25519 (Streamlined NTRU Prime +
	// X25519) has been OpenSSH's default since 9.0; mlkem768x25519 since 9.9.
	// Listed under their SSH wire names so sshd_config / KEXINIT findings
	// classify safe. The prefix match also covers the -sha256/-sha512 and
	// @openssh.com suffixed forms.
	"sntrup761x25519": true,
	"mlkem768x25519":  true,
	// Pure ML-KEM (FIPS 203) — listed with full names so extractBaseName's
	// longest-prefix match returns the correct base (MLKEM1024 > MLKEM768/MLKEM512).
	"MLKEM512":  true, // 0x0200
	"MLKEM768":  true, // 0x0201
	"MLKEM1024": true, // 0x0202
	// ML-DSA OID-derived short names (cert signature algorithms, Sprint 9).
	// Go's x509 package returns "UnknownSignatureAlgorithm" for these; the
	// tlsprobe engine resolves them via OID lookup to these lowercase names.
	// extractBaseName cannot match them via the "ML-DSA" prefix (no hyphens in
	// the name), so they are listed explicitly here.
	"mldsa44": true, // FIPS 204, id-ml-dsa-44
	"mldsa65": true, // FIPS 204, id-ml-dsa-65
	"mldsa87": true, // FIPS 204, id-ml-dsa-87
	// SLH-DSA OID-derived names (cert signature algorithms, Sprint 9).
	// These have hyphens ("slhdsa-sha2-128s"), so the strippedHyphens path in
	// extractBaseName already maps them to "SLH-DSA" → classified as safe.
	// Listed explicitly as a belt-and-suspenders guard against future refactors.
	"slhdsa-sha2-128s": true, "slhdsa-sha2-128f": true,
	"slhdsa-sha2-192s": true, "slhdsa-sha2-192f": true,
	"slhdsa-sha2-256s": true, "slhdsa-sha2-256f": true,
	"slhdsa-shake-128s": true, "slhdsa-shake-128f": true,
	"slhdsa-shake-192s": true, "slhdsa-shake-192f": true,
	"slhdsa-shake-256s": true, "slhdsa-shake-256f": true,
	// Pre-hash variants (HashML-DSA / HashSLH-DSA), under both the FIPS
	// spelling and the OID-derived names of pqc_oids.go
	// ("hash-mldsa44-sha512", "hash-slhdsa-sha2-128s").
	"HashML-DSA": true, "HashSLH-DSA": true,
	"hash-mldsa": true, "hash-slhdsa": true,
}

// pqcCandidateFamilies are the schemes still in round 3 of NIST's additional
// digital signature process (advanced 2026-05-14, NIST IR 8610). They are
// post-quantum designs, so findings classify RiskSafe, but none is a
// standard: the dedicated branch in ClassifyAlgorithm says so. init() also
// registers them in pqcSafeFamilies for prefix matching ("MAYO-2", "UOV-Ip").
//
// HAWK advanced with them but was withdrawn on 2026-07-29 after a
// vulnerability was found; it is in deprecatedAlgorithms instead.
var pqcCandidateFamilies = map[string]bool{
	"FAEST": true, "MAYO": true, "MQOM": true, "QR-UOV": true,
	"SDitH": true, "SNOVA": true, "SQIsign": true, "UOV": true,
}

// kpqcEliminatedCandidates are K-PQC candidates eliminated in earlier rounds.
// These are quantum-vulnerable despite being post-quantum candidates.
var kpqcEliminatedCandidates = map[string]bool{
	"GCKSign":  true,
	"NCC-Sign": true,
	"SOLMAE":   true,
	"TiGER":    true,
	"PALOMA":   true,
	"REDOG":    true,
}

// Pre-sorted keys for deterministic longest-prefix matching in extractBaseName.
var (
	pqcSafeFamiliesSorted           []string
	quantumVulnerableFamiliesSorted []string
	kpqcEliminatedCandidatesSorted  []string
	deprecatedAlgorithmsSorted      []string
)

// familyKey is a family-table key with its match forms precomputed, so the
// prefix scans in extractBaseName compare ready-made strings instead of
// upper-casing and hyphen-stripping every table entry on every call.
type familyKey struct {
	key      string // canonical spelling, returned as the base name
	upper    string // strings.ToUpper(key)
	stripped string // upper with hyphens removed
}

func familyKeys(keys []string) []familyKey {
	out := make([]familyKey, len(keys))
	for i, k := range keys {
		u := strings.ToUpper(k)
		out[i] = familyKey{key: k, upper: u, stripped: strings.ReplaceAll(u, "-", "")}
	}
	return out
}

// prefixIndex buckets a longest-first key table by the first byte of the
// form being matched, so a lookup only walks the handful of keys that can
// match instead of the whole table. Order inside a bucket is preserved, so
// longest-prefix-first semantics are unchanged.
type prefixIndex [256][]familyKey

func buildPrefixIndex(keys []familyKey, form func(familyKey) string) *prefixIndex {
	var idx prefixIndex
	for _, k := range keys {
		if f := form(k); f != "" {
			idx[f[0]] = append(idx[f[0]], k)
		}
	}
	return &idx
}

func upperForm(k familyKey) string    { return k.upper }
func strippedForm(k familyKey) string { return k.stripped }

// Match tables derived in init() from the *Sorted slices (same order:
// longest key first).
var (
	pqcSafeKeys        []familyKey
	pqcSafeByUpper     *prefixIndex // pqcSafeKeys bucketed by upper[0]
	pqcSafeByStripped  *prefixIndex // pqcSafeKeys bucketed by stripped[0]
	vulnerableKeys     []familyKey
	vulnerableByUpper  *prefixIndex
	kpqcEliminatedKeys []familyKey
	preStandardKeys    []familyKey // preStandardPQCPrefixes
	koreanKeys         []familyKey // koreanMultiPartNames
	// preStandardUpper maps the uppercase form of each preStandardPQC key
	// to the key, for the case-insensitive exact match.
	preStandardUpper map[string]string
)

// koreanMultiPartNames are Korean multi-part names that must be matched as
// complete base names before any generic prefix or separator handling.
var koreanMultiPartNames = []string{
	"SMAUG-T", "NTRU+", "EC-KCDSA", "HAS-160", "NCC-Sign",
}

func init() {
	for k := range pqcCandidateFamilies {
		pqcSafeFamilies[k] = true
	}
	defer func() {
		pqcSafeKeys = familyKeys(pqcSafeFamiliesSorted)
		pqcSafeByUpper = buildPrefixIndex(pqcSafeKeys, upperForm)
		pqcSafeByStripped = buildPrefixIndex(pqcSafeKeys, strippedForm)
		vulnerableKeys = familyKeys(quantumVulnerableFamiliesSorted)
		vulnerableByUpper = buildPrefixIndex(vulnerableKeys, upperForm)
		kpqcEliminatedKeys = familyKeys(kpqcEliminatedCandidatesSorted)
		preStandardKeys = familyKeys(preStandardPQCPrefixes)
		koreanKeys = familyKeys(koreanMultiPartNames)
		preStandardUpper = make(map[string]string, len(preStandardPQC))
		for k := range preStandardPQC {
			preStandardUpper[strings.ToUpper(k)] = k
		}
	}()
	pqcSafeFamiliesSorted = sortedMapKeys(pqcSafeFamilies)
	quantumVulnerableFamiliesSorted = sortedMapKeys(quantumVulnerableFamilies)
	kpqcEliminatedCandidatesSorted = sortedMapKeys(kpqcEliminatedCandidates)
	// Sort deprecated algorithms by length descending so that longer keys (e.g.
	// "SHA-1") are checked before shorter ones (e.g. "SHA1") when both would
	// match the same input via EqualFold. This makes extractBaseName deterministic
	// regardless of map iteration order.
	deprecatedAlgorithmsSorted = sortedMapKeys(deprecatedAlgorithms)
	deprecatedUpper = make(map[string]string, len(deprecatedAlgorithms)+len(deprecatedAliases))
	for k := range deprecatedAlgorithms {
		deprecatedUpper[strings.ToUpper(k)] = k
	}
	for alias, canonical := range deprecatedAliases {
		deprecatedUpper[alias] = canonical
	}
	// preStandardPQCPrefixes is hand-written (small, fixed list) but re-sorted
	// here defensively so a future edit that appends out of length order can't
	// silently break longest-prefix-first matching (e.g. "SPHINCS" before
	// "SPHINCS+" would truncate the "+" for parameterized SPHINCS+ names).
	sort.Slice(preStandardPQCPrefixes, func(i, j int) bool {
		return len(preStandardPQCPrefixes[i]) > len(preStandardPQCPrefixes[j])
	})
}

// sortedMapKeys returns map keys sorted by length descending (longest match first).
func sortedMapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return len(keys[i]) > len(keys[j])
	})
	return keys
}

// quantumVulnerableFamilies are asymmetric algorithms broken by Shor's algorithm.
var quantumVulnerableFamilies = map[string]bool{
	"RSA": true, "RSASSA-PKCS1": true, "RSASSA-PSS": true,
	"RSAES-PKCS1": true, "RSAES-OAEP": true,
	"DSA": true, "ECDSA": true, "ECDH": true, "ECDHE": true,
	"EdDSA": true, "Ed25519": true, "Ed448": true,
	"X25519": true, "X448": true,
	"FFDH": true, "DH": true, "Diffie-Hellman": true,
	"ElGamal": true, "ECIES": true, "MQV": true, "ECMQV": true,
	"KCDSA": true, "EC-KCDSA": true,
	// Generic elliptic-curve identifier. cryptoscan emits the literal "ECC"
	// for crypto.createECDH / crypto/ecdsa imports / ssl_ecdh_curve; without
	// this entry those findings fell through to RiskUnknown/P4 — a silent
	// HNDL false negative on real key-exchange code. Bare "EC" is deliberately
	// NOT added: the longest-prefix scan would swallow "ECB" (cipher mode).
	"ECC": true,
	// SRP (RFC 5054) is a Diffie-Hellman-based PAKE — Shor-breakable.
	"SRP": true,
	// HPKE (RFC 9180) base suites key-wrap with DHKEM(X25519/P-256/P-384),
	// all Shor-breakable. PQ/hybrid HPKE KEMs (X-Wing, ML-KEM) are separate
	// names and classify via pqcSafeFamilies.
	"HPKE": true,
	// Chinese national standard (GM/T 0003-2012). ECC-based signature/key
	// exchange, Shor-breakable exactly like ECDSA/ECDH. Its PQC hybrid pairing
	// (curveSM2MLKEM768) is modeled separately in pqcSafeFamilies and MUST
	// stay RiskSafe — that hybrid's full name is checked first in
	// extractBaseName (pqcSafeFamiliesSorted runs before this map's prefix
	// scan), so adding "SM2" here cannot shadow it. See review finding B2.
	"SM2": true,
	// Russian national standard (GOST R 34.10-2012), ECC-based signature,
	// Shor-breakable. Deliberately NO bare "GOST" entry: the prefix scan
	// would swallow the hash (R 34.11/Streebog) and symmetric (28147-89,
	// R 34.12 Kuznyechik/Magma) families, which are Grover-class, not
	// Shor-class (wave-2 review V1-V3). Bare "GOST" stays RiskUnknown.
	"GOST R 34.10": true, "GOST3410": true,
}

// deprecatedAlgorithms are classically broken regardless of quantum computing.
// Pre-standard PQC names (Kyber, Dilithium, the draft Kyber hybrids) live in
// preStandardPQC below: they are superseded, not broken. Lookups go through
// deprecatedUpper, so matching is case-insensitive and alias-aware.
var deprecatedAlgorithms = map[string]bool{
	"MD5": true, "MD4": true, "MD2": true,
	"SHA-1": true, "SHA1": true,
	"DES": true, "3DES": true, "DES-EDE3": true, "Triple-DES": true, "TDEA": true,
	"RC2": true, "RC4": true, "RC5": true,
	"Blowfish": true,
	"HAS-160":  true,
	// TLS 1.0/1.1 are formally deprecated (RFC 8996) — classically broken
	// (POODLE/BEAST-class weaknesses) regardless of quantum computing.
	// configscanner's "protocol" vocabulary emits these exact names (see
	// pkg/engines/configscanner/vocabulary.go) so the version distinction
	// survives into classification instead of collapsing into a single
	// undifferentiated "TLS" finding (review finding B6). TLSv1.2/1.3 are
	// NOT classically broken and get a dedicated branch below instead.
	"TLSv1.0": true,
	"TLSv1.1": true,
	// SSLv3/SSLv2 already had a distinct Algorithm.Name ("SSLv3") before the
	// B6 fix above (vocabulary.go's "protocol" entry never collapsed it into
	// "TLS"), but there was no corresponding deprecatedAlgorithms entry, so it
	// fell through to RiskUnknown/SeverityLow — the same undifferentiated-risk
	// gap as TLSv1.0/1.1, just missed by the original B6 finding because it
	// wasn't one of the four entries that collapsed together. SSLv3 is
	// classically broken (POODLE); SSLv2 is even worse (DROWN) and listed
	// for the same reason even though configscanner has no vocabulary entry
	// for it today — cheap to cover here for any caller that passes the
	// literal name directly.
	"SSLv3": true,
	"SSLv2": true,
	// CAST5 / CAST-128 (RFC 2144): 64-bit block cipher, same Sweet32 birthday
	// exposure as Blowfish and 3DES.
	"CAST5": true,
	// HAWK: lattice signature that reached round 3 of NIST's additional
	// signature process (2026-05-14) and was withdrawn on 2026-07-29 after a
	// mathematical vulnerability was found. Broken as a design, not merely
	// superseded, so it belongs here rather than in preStandardPQC.
	"HAWK": true,
}

// deprecatedAliases maps alternative spellings of classically broken
// algorithms (JCA, OpenSSL and OpenSSH names) to their canonical key in
// deprecatedAlgorithms. Keys are uppercase; lookups are case-insensitive.
// Without these, "DESede" (Java), "des-ede3-cbc" / "bf-cbc" (OpenSSL) and
// "3des-cbc" / "arcfour" (OpenSSH) fell through to RiskUnknown.
var deprecatedAliases = map[string]string{
	"DESEDE": "3DES", "TRIPLEDES": "3DES", "DES3": "3DES",
	"DES-EDE": "3DES", "DES-EDE-CBC": "3DES", "DES-EDE3-CBC": "3DES",
	"DES-CBC": "DES", "DESX": "DES",
	"BF": "Blowfish", "BF-CBC": "Blowfish",
	"CAST128": "CAST5",
	"ARCFOUR": "RC4", "ARCFOUR128": "RC4", "ARCFOUR256": "RC4", "ARC4": "RC4",
	"HAWK256": "HAWK", "HAWK512": "HAWK", "HAWK1024": "HAWK",
}

// deprecatedUpper maps the uppercase form of every deprecatedAlgorithms key
// and every deprecatedAliases key to the canonical deprecatedAlgorithms key.
// Built in init(); makes the deprecated lookup case-insensitive in O(1).
var deprecatedUpper map[string]string

// preStandardPQC are pre-standardisation post-quantum names: the NIST
// Round 3 submission names (superseded by the final FIPS 203/204/205) and
// the draft TLS hybrids that paired a classical group with round-3 Kyber
// (superseded by the ML-KEM hybrids of RFC 10024).
//
// These are NOT classically broken and still resist a quantum attacker, so
// they do not belong with MD5/DES in deprecatedAlgorithms: they classify as
// RiskDeprecated with SeverityMedium and no HNDL exposure. The finding tells
// the user "this is the superseded name/codepoint, here is the current one".
//
// The draft hybrids must be matched before the vulnerable-family prefix scan
// so "X25519Kyber768Draft00" is not reduced to its classical "X25519" prefix.
//
// Falcon is intentionally NOT here: its eventual FIPS 206 standard (FN-DSA)
// is still pending, so it doesn't fit "superseded by an already-final
// standard" — it gets the HQC-style RiskSafe + informational-recommendation
// treatment instead (pqcSafeFamilies above, dedicated branch in
// ClassifyAlgorithm).
var preStandardPQC = map[string]bool{
	"Kyber":     true,
	"Dilithium": true,
	"SPHINCS+":  true,
	"SPHINCS":   true,
	// Draft hybrid KEMs (TLS codepoints 0x6399 / 0x639A and relatives).
	// Callers should migrate to X25519MLKEM768 (codepoint 0x11EC).
	"X25519Kyber768Draft00":  true,
	"X25519Kyber512Draft00":  true,
	"X25519Kyber1024Draft00": true,
	// 0x639A, obsoleted by SecP256r1MLKEM768 (RFC 10024).
	"SecP256r1Kyber768Draft00": true,
}

// preStandardPQCPrefixes enables longest-prefix matching (in extractBaseName)
// for pre-standard PQC names whose parameterized forms have no '-'/'_'
// separator before the digit suffix (liboqs naming: "Kyber512", "Dilithium2").
// Hyphenated forms ("SPHINCS+-128s") already resolve via extractBaseName's
// default '-'/'_' split and don't strictly need this list, but are included
// for robustness. Every entry here MUST also be a key in preStandardPQC
// — TestPreStandardPQCPrefixes_AllInPreStandardPQC guards against
// drift. Sorted by length descending in init(). Falcon is deliberately
// absent (see preStandardPQC doc comment above) — its parameterized
// forms ("Falcon-512"/"Falcon-1024"/"Falcon512") resolve via the
// pqcSafeFamiliesSorted prefix match instead, since "Falcon" lives in
// pqcSafeFamilies now.
var preStandardPQCPrefixes = []string{"Kyber", "Dilithium", "SPHINCS+", "SPHINCS"}

// ClassifyAlgorithm assesses the quantum risk of a cryptographic algorithm.
//
// Results are memoized: the orchestrator classifies every finding, and a
// scan repeats a small set of (name, primitive, keySize) triples many times.
// Classification is a pure function of those three inputs, so a cached
// answer is always identical to a recomputed one.
func ClassifyAlgorithm(name, primitive string, keySize int) Classification {
	if len(name) > classifyMemoMaxNameLen {
		return classifyAlgorithm(name, primitive, keySize)
	}
	key := classifyKey{name: name, primitive: primitive, keySize: keySize}
	if v, ok := classifyMemo.Load(key); ok {
		return v.(Classification)
	}
	c := classifyAlgorithm(name, primitive, keySize)
	// Bound the memo: a flood of distinct names (fuzzing, hostile input)
	// resets it rather than growing it without limit.
	if classifyMemoCount.Load() >= classifyMemoMax {
		classifyMemo.Clear()
		classifyMemoCount.Store(0)
	}
	if _, loaded := classifyMemo.LoadOrStore(key, c); !loaded {
		classifyMemoCount.Add(1)
	}
	return c
}

// classifyKey is the memo key for ClassifyAlgorithm.
type classifyKey struct {
	name      string
	primitive string
	keySize   int
}

const (
	// classifyMemoMax bounds the number of memoized classifications.
	classifyMemoMax = 4096
	// classifyMemoMaxNameLen keeps oversized names out of the memo so its
	// memory stays bounded by entries × a small key.
	classifyMemoMaxNameLen = 128
)

var (
	classifyMemo      sync.Map // classifyKey → Classification
	classifyMemoCount atomic.Int64
)

// classifyMemoLen reports the number of memoized classifications.
func classifyMemoLen() int { return int(classifyMemoCount.Load()) }

// classifyAlgorithm is the uncached classification.
func classifyAlgorithm(name, primitive string, keySize int) Classification {
	// Trim surrounding whitespace that AST/grep engines sometimes surface on
	// tokenised names. Without this, " RSA " fell through to RiskUnknown.
	name = strings.TrimSpace(name)
	upperName := strings.ToUpper(name)

	// Wire-format and library spellings that the family tables cannot reach
	// by prefix are rewritten to their canonical name first: TLS group
	// codepoints, SSH KEX / host-key names, JCA-style "<digest>with<scheme>"
	// signature names and the PBKDF2With<prf> wrapper.
	var brokenSigDigest string
	if resolved, ok := resolveTLSGroupName(upperName, primitive); ok {
		name = resolved
		upperName = strings.ToUpper(name)
	}
	if kex, ok := resolveWeakSSHKex(upperName); ok {
		return classifyWeakSSHKex(kex)
	}
	if upperName == strings.ToUpper(TLS12FallbackName) {
		return classifyTLS12Fallback()
	}
	if sig, ok := goX509SignatureNames[upperName]; ok {
		// Go's x509.SignatureAlgorithm.String() spelling ("SHA256-RSA",
		// "ECDSA-SHA384"): always a certificate signature, whatever the
		// engine tagged it as.
		name = sig.family
		upperName = strings.ToUpper(name)
		primitive = "signature"
		brokenSigDigest = sig.brokenDigest
	} else if family, bits, ok := resolveSSHName(upperName); ok {
		name = family
		upperName = strings.ToUpper(name)
		if keySize == 0 {
			keySize = bits
		}
	} else if family, broken, ok := resolveCompoundSignature(name, upperName); ok {
		name = family
		upperName = strings.ToUpper(name)
		// "<digest>with<scheme>" / "<scheme>-with-<digest>" is always a
		// signature, whatever the engine tagged it as (several tag it "hash"
		// because of the leading digest).
		primitive = "signature"
		brokenSigDigest = broken
	} else if strings.HasPrefix(upperName, pbkdf2WithPrefix) && len(upperName) > len(pbkdf2WithPrefix) {
		// "PBKDF2WithHmacSHA1" (JCA SecretKeyFactory): classify by the PRF.
		name = name[len(pbkdf2WithPrefix):]
		upperName = upperName[len(pbkdf2WithPrefix):]
	}

	// Bare curve identifiers ("secp256r1", "P-384", "Curve25519") resolve to
	// their EC family with the curve's bit size backfilled, so tiered target
	// selection (ML-KEM-1024 / ML-DSA-87 for >=384/521-bit curves) works even
	// when the engine reported no key size.
	if family, bits, ok := resolveCurveName(upperName, primitive, keySize); ok {
		name = family
		keySize = bits
		upperName = strings.ToUpper(name)
	}

	baseName := extractBaseNameUpper(name, upperName)

	// 0. HMAC over a collision-broken hash. HMAC's security does not rest on
	// collision resistance, so HMAC-SHA-1 / HMAC-MD5 are not "broken" the way
	// the bare hashes are; they are legacy constructions on a transition
	// clock. extractBaseName has already unwrapped the HMAC prefix, so the
	// base name is the inner hash.
	if strings.HasPrefix(upperName, "HMAC") && len(upperName) > len("HMAC") {
		switch baseName {
		case "SHA-1", "SHA1":
			return Classification{
				Risk:            RiskWeakened,
				Severity:        SeverityMedium,
				Recommendation:  "HMAC-SHA-1 is not collision-dependent but is disallowed after 2030 (SP 800-131A r3 draft / NIST IR 8547). Migrate to HMAC-SHA-256 or HMAC-SHA-384.",
				TargetAlgorithm: "HMAC-SHA-256",
			}
		case "MD5":
			return Classification{
				Risk:            RiskWeakened,
				Severity:        SeverityMedium,
				Recommendation:  "HMAC-MD5 is not collision-dependent, but MD5 is not an approved hash and gives at most 128-bit keys/tags. Migrate to HMAC-SHA-256 or HMAC-SHA-384.",
				TargetAlgorithm: "HMAC-SHA-256",
			}
		}
	}

	// 0a. A bare digest name on a signature finding (Node's
	// crypto.createSign('SHA256'), OpenSSL's EVP_DigestSign* with a digest):
	// the digest only picks the hash, the signing key decides the scheme.
	if normalizePrimitive(primitive) == "signature" {
		if broken, ok := bareSignatureDigest(upperName, baseName); ok {
			return classifyDigestSignature(name, broken)
		}
	}

	// 1. Pre-standard PQC names and draft hybrids: superseded by a final
	// standard, but neither classically broken nor HNDL-exposed.
	if preStandardPQC[baseName] {
		t := LookupTarget(baseName)
		return Classification{
			Risk:            RiskDeprecated,
			Severity:        SeverityMedium,
			Recommendation:  preStandardRecommendation(baseName),
			TargetAlgorithm: t.Algorithm,
			TargetStandard:  t.Standard,
		}
	}

	// 1. Check deprecated (classically broken). baseName is already the
	// canonical deprecatedAlgorithms key (extractBaseName resolves case and
	// aliases through deprecatedUpper).
	if deprecatedAlgorithms[baseName] {
		t := LookupTargetForKeySize(baseName, keySize)
		return Classification{
			Risk:            RiskDeprecated,
			Severity:        SeverityCritical,
			Recommendation:  deprecatedRecommendation(baseName),
			TargetAlgorithm: t.Algorithm,
			TargetStandard:  t.Standard,
		}
	}

	// 1a. TLS protocol version findings (config-scanner's "protocol"
	// vocabulary — see vocabulary.go). TLSv1.0/1.1 are handled above via
	// deprecatedAlgorithms (classically broken). TLSv1.2 is classically fine
	// but has no post-quantum key-exchange option of its own — flagged as a
	// note-level conditional risk, not a hard failure. TLSv1.3 is the current
	// baseline (info/ok) — whether a PQC hybrid group is actually negotiated
	// is a separate, more specific finding (tls-probe / the "groups"/"kex"
	// vocabulary), not something this protocol-version finding can see.
	switch baseName {
	case "TLSv1.2":
		return Classification{
			Risk:            RiskVulnerable,
			Severity:        SeverityMedium,
			HNDLRisk:        HNDLImmediate,
			Recommendation:  "TLS 1.2 has no post-quantum key-exchange option — its classical ECDHE/RSA key exchange is Harvest-Now-Decrypt-Later exposed. Migrate to TLS 1.3 and negotiate a hybrid PQC group (e.g. X25519MLKEM768).",
			TargetAlgorithm: "TLS 1.3",
		}
	case "TLSv1.3":
		return Classification{
			Risk:           RiskResistant,
			Severity:       SeverityInfo,
			Recommendation: "TLS 1.3 is the current protocol baseline (removes weak ciphers, mandates forward secrecy). For quantum-safe key exchange, verify a hybrid PQC group (e.g. X25519MLKEM768) is actually negotiated — see tls-probe findings for the handshake result.",
		}
	}

	// 2. Check PQC-safe families
	// HQC: NIST-selected 5th PQC standard (March 2025). Carry a recommendation
	// because the standard is still in draft and not yet CNSA 2.0 approved.
	if baseName == "HQC" {
		return Classification{
			Risk:           RiskSafe,
			Severity:       SeverityInfo,
			Recommendation: "HQC is a NIST-selected PQC KEM (code-based), the non-lattice backup to ML-KEM. FIPS 207 (HQC-KEM) pending, final expected 2027 — not yet FIPS-approved.",
		}
	}
	// Falcon: same "NIST-selected, FIPS not yet final" situation as HQC above
	// — RiskSafe with an informational recommendation, NOT RiskDeprecated.
	// Unlike Kyber/Dilithium/SPHINCS+ (deprecatedAlgorithms below), whose
	// replacement standards (FIPS 203/204/205) are already final, Falcon's
	// FN-DSA/FIPS 206 is still pending — there is no finalized name yet for
	// it to have been superseded BY.
	if baseName == "Falcon" {
		return Classification{
			Risk:           RiskSafe,
			Severity:       SeverityInfo,
			Recommendation: "Falcon is a NIST-selected PQC signature scheme (lattice-based). FIPS 206 (FN-DSA) pending — not yet FIPS-approved; plan migration to FN-DSA-512/1024 once final.",
		}
	}
	if baseName == "FN-DSA" {
		return Classification{
			Risk:           RiskSafe,
			Severity:       SeverityInfo,
			Recommendation: "FN-DSA is the standardized name for Falcon. FIPS 206 (FN-DSA) pending — not yet FIPS-approved; the final standard may differ from current implementations.",
		}
	}
	if pqcCandidateFamilies[baseName] {
		return Classification{
			Risk:           RiskSafe,
			Severity:       SeverityInfo,
			Recommendation: baseName + " is a NIST round-3 candidate in the additional digital signature process, not standardized/FIPS-approved. Parameters may still change; use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) where an approved algorithm is required.",
		}
	}
	// Stateful hash-based signatures: quantum-safe, but only when the signer
	// can guarantee a one-time key is never used twice.
	switch baseName {
	case "LMS", "HSS", "XMSS":
		return Classification{
			Risk:           RiskSafe,
			Severity:       SeverityInfo,
			Recommendation: "Stateful hash-based signature (NIST SP 800-208). Quantum-safe, but approved for firmware and code signing only: the signer must never reuse one-time key state (no key backup/cloning, no VM snapshots). Use ML-DSA or SLH-DSA for general-purpose signing.",
		}
	}
	if pqcSafeFamilies[baseName] {
		return Classification{
			Risk:     RiskSafe,
			Severity: SeverityInfo,
		}
	}

	// 2a. Check K-PQC eliminated candidates (quantum-vulnerable)
	if kpqcEliminatedCandidates[baseName] {
		t := LookupTarget(baseName)
		return Classification{
			Risk:            RiskVulnerable,
			Severity:        SeverityMedium,
			Recommendation:  "K-PQC eliminated candidate. Migrate to SMAUG-T (KEM) or HAETAE (signature).",
			TargetAlgorithm: t.Algorithm,
			TargetStandard:  t.Standard,
		}
	}

	// 3. Check quantum-vulnerable asymmetric algorithms (Shor's)
	if quantumVulnerableFamilies[baseName] {
		c := classifyVulnerable(baseName, primitive, keySize)
		if brokenSigDigest != "" {
			// A signature over a collision-broken digest is forgeable today,
			// before any quantum computer: classically broken, like the bare
			// digest. The target stays the signature scheme's ML-DSA level —
			// re-signing with SHA-256 fixes only the classical half.
			c.Risk = RiskDeprecated
			c.Severity = SeverityCritical
			c.Recommendation = "The " + brokenSigDigest + " digest in this signature is classically broken (collisions): signatures over it can be forged today. Reissue with SHA-256 or stronger now. " + c.Recommendation
		}
		return applyClassicallyWeak(c, baseName, keySize)
	}

	// 4. Check by primitive type
	switch normalizePrimitive(primitive) {
	case "signature":
		if !pqcSafeFamilies[baseName] {
			t := LookupTarget(baseName)
			return Classification{
				Risk:            RiskVulnerable,
				Severity:        SeverityHigh,
				HNDLRisk:        HNDLDeferred,
				Recommendation:  "HNDL risk: DEFERRED — unrecognized signature algorithm. Review for quantum safety.",
				TargetAlgorithm: t.Algorithm,
				TargetStandard:  t.Standard,
			}
		}
	case "pke", "key-agree", "kem":
		// Name evidence beats the primitive tag: a clearly symmetric or
		// hash name mislabeled with a pke-ish primitive (JOSE tooling,
		// loose engine metadata) must not take the Shor path (wave-2 C24).
		if bu := strings.ToUpper(baseName); isLikelySymmetric(bu) || isLikelySymmetric(upperName) {
			return classifySymmetric(baseName, upperName, keySize, false)
		} else if isLikelyHash(bu) || isLikelyHash(upperName) {
			return classifySymmetric(baseName, upperName, keySize, true)
		}
		if !pqcSafeFamilies[baseName] {
			t := LookupTarget(baseName)
			return Classification{
				Risk:            RiskVulnerable,
				Severity:        SeverityCritical,
				HNDLRisk:        HNDLImmediate,
				Recommendation:  "HNDL risk: IMMEDIATE — unrecognized key exchange algorithm. Review for quantum safety.",
				TargetAlgorithm: t.Algorithm,
				TargetStandard:  t.Standard,
			}
		}
	case "rng":
		return Classification{Risk: RiskResistant, Severity: SeverityInfo, Recommendation: "CSPRNG is quantum-resistant."}
	case "hash", "xof", "mac", "kdf":
		return classifySymmetric(baseName, upperName, keySize, true)
	case "symmetric", "block-cipher", "stream-cipher", "ae", "aead":
		return classifySymmetric(baseName, upperName, keySize, false)
	}

	// 5. Heuristic: check name patterns (both the raw name and the resolved
	// base name — JWA tokens like A256GCM resolve to base "AES" without the
	// raw name carrying an AES prefix).
	if isLikelySymmetric(upperName) || isLikelySymmetric(strings.ToUpper(baseName)) {
		return classifySymmetric(baseName, upperName, keySize, false)
	}
	if isLikelyHash(upperName) || isLikelyHash(strings.ToUpper(baseName)) {
		return classifySymmetric(baseName, upperName, keySize, true)
	}

	return Classification{
		Risk:     RiskUnknown,
		Severity: SeverityLow,
	}
}

// TLS12FallbackName is the algorithm name tls-probe puts on its
// "<host:port>#tls12-fallback" finding: a server that negotiates a
// post-quantum group in TLS 1.3 but still completes a classical TLS 1.2
// handshake.
const TLS12FallbackName = "TLS_1.2_Fallback"

// TLS12FallbackTarget is the migration target of the TLS 1.2 fallback
// finding: the hybrid group every client negotiates once TLS 1.2 is off.
// Standard names the PQ component's FIPS, like the draft-hybrid entries in
// migrationTargets.
var TLS12FallbackTarget = MigrationTarget{Algorithm: "X25519MLKEM768", Standard: "FIPS 203"}

// TLS12FallbackRemediation is the remediation sentence shared by the
// classifier and tls-probe's suite-specific recommendation.
const TLS12FallbackRemediation = "Disable TLS 1.2 on this endpoint (or, until legacy clients are gone, at least remove its static-RSA suites) so every client negotiates TLS 1.3 with a hybrid ML-KEM group (X25519MLKEM768)."

// classifyTLS12Fallback classifies the TLS 1.2 fallback finding. It is not
// an algorithm, so no family table can reach it; without this branch it was
// an "unrecognized key exchange" with no migration target. The exposure is
// limited to TLS-1.2-only clients (RFC 8446 downgrade protection covers the
// rest), hence medium — the same rating as the TLSv1.2 protocol finding.
func classifyTLS12Fallback() Classification {
	return Classification{
		Risk:     RiskVulnerable,
		Severity: SeverityMedium,
		HNDLRisk: HNDLImmediate,
		Recommendation: "HNDL risk: IMMEDIATE — the server negotiates a post-quantum group in TLS 1.3 but still accepts TLS 1.2, which has no post-quantum key exchange: sessions of TLS-1.2-only clients can be recorded now and decrypted later. " +
			TLS12FallbackRemediation,
		TargetAlgorithm: TLS12FallbackTarget.Algorithm,
		TargetStandard:  TLS12FallbackTarget.Standard,
	}
}

// classifyVulnerable returns classification for known quantum-vulnerable algorithms.
// kexOnlyFamilies / signatureOnlyFamilies let classifyVulnerable route
// findings whose primitive tag is ambiguous ("asymmetric", empty, engine
// noise) by what the algorithm can actually do. An algorithm that only ever
// performs key establishment is an HNDL-immediate finding regardless of how
// the engine tagged it; a signature-only algorithm can never be one.
var kexOnlyFamilies = map[string]bool{
	"ECDH": true, "ECDHE": true, "X25519": true, "X448": true,
	"DH": true, "FFDH": true, "Diffie-Hellman": true,
	"ElGamal": true, "ECIES": true, "MQV": true, "ECMQV": true,
	"RSAES-PKCS1": true, "RSAES-OAEP": true, "SRP": true, "HPKE": true,
}

var signatureOnlyFamilies = map[string]bool{
	"DSA": true, "ECDSA": true, "EdDSA": true, "Ed25519": true, "Ed448": true,
	"KCDSA": true, "EC-KCDSA": true, "RSASSA-PKCS1": true, "RSASSA-PSS": true,
	"GOST R 34.10": true, "GOST3410": true,
}

// EffectivePrimitive returns the primitive a finding should carry once the
// algorithm family is taken into account. It only corrects a tag that
// contradicts a single-purpose family — a signature-only algorithm tagged as
// encryption / key establishment becomes "signature", a
// key-establishment-only algorithm tagged "signature" becomes "key-agree" —
// which is the same correction classifyVulnerable applies internally. Every
// other combination, including the ambiguous "asymmetric" and empty tags and
// every dual-use family (RSA, ECC, SM2), is returned unchanged.
func EffectivePrimitive(name, primitive string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return primitive
	}
	switch normalizePrimitive(primitive) {
	case "signature":
		if kexOnlyFamilies[extractBaseName(name)] {
			return "key-agree"
		}
	case "key-agree", "kem", "pke":
		if signatureOnlyFamilies[extractBaseName(name)] {
			return "signature"
		}
	}
	return primitive
}

// applyClassicallyWeak raises a quantum-vulnerable classification to
// Critical when the key is below the SP 800-131A floor: it is breakable (or
// disallowed) today, without any quantum computer, whatever it is used for —
// signatures included. The quantum risk stays "quantum-vulnerable": the
// deprecated bucket would lower the score penalty and drop the critical
// grade ceiling (see score.go).
func applyClassicallyWeak(c Classification, baseName string, keySize int) Classification {
	what, ok := classicallyWeakKey(baseName, keySize)
	if !ok {
		return c
	}
	c.Severity = SeverityCritical
	c.Recommendation = findings.ClassicallyWeakPrefix + ": " + what +
		" offers less than 112 bits of classical security and has been disallowed since 2013. Replace it now, ahead of the general post-quantum migration. " +
		c.Recommendation
	return c
}

// Classical minimums of SP 800-131A: 2048-bit moduli for the
// finite-field / integer-factorisation families and 224-bit curves.
const (
	minClassicalModulusBits = 2048
	minClassicalCurveBits   = 224
)

// classicallyWeakKey reports whether a quantum-vulnerable family at this key
// size is below the SP 800-131A minimum, and describes the key ("1024-bit
// RSA"). An unknown size (0) is never weak. The elliptic-curve test only
// applies to families whose reported size is a curve size.
func classicallyWeakKey(baseName string, keySize int) (string, bool) {
	if keySize <= 0 {
		return "", false
	}
	switch strings.ToUpper(baseName) {
	case "RSA", "RSASSA-PKCS1", "RSASSA-PSS", "RSAES-PKCS1", "RSAES-OAEP",
		"DSA", "DH", "FFDH", "FFDHE", "DIFFIE-HELLMAN", "ELGAMAL":
		if keySize < minClassicalModulusBits {
			return strconv.Itoa(keySize) + "-bit " + baseName, true
		}
	case "ECDSA", "ECDH", "ECDHE", "ECC", "ECIES", "ECMQV":
		if keySize < minClassicalCurveBits {
			return strconv.Itoa(keySize) + "-bit " + baseName, true
		}
	}
	return "", false
}

func classifyVulnerable(baseName, primitive string, keySize int) Classification {
	p := normalizePrimitive(primitive)
	// When the primitive does not say signature vs key establishment — the
	// "asymmetric" tag (configscanner/astgrep/gobinary), an empty tag, or
	// engine noise — route by what the algorithm can actually do. Otherwise
	// ECDH/X25519 findings lose their Critical severity, and signature-only
	// algorithms (Ed25519, ECDSA, DSA) are reported as HNDL-immediate even
	// though recorded signatures give a future attacker nothing to decrypt.
	// Dual-use names (RSA, ECC, SM2) keep the conservative default branch.
	perName := false
	switch p {
	case "signature":
		// A key-establishment-only algorithm cannot sign: the tag is engine
		// noise, and following it would rate an HNDL-immediate finding as
		// deferred.
		if kexOnlyFamilies[baseName] {
			p = "key-agree"
		}
	case "key-agree", "kem", "pke":
		// A signature-only algorithm cannot encrypt or agree a key. Following
		// a mistaken pke/kem tag here sent ECDSA to ML-KEM-768 and reported
		// it HNDL-immediate. Dual-use names (RSA, ECC, SM2) are in neither
		// table and stay primitive-driven.
		if signatureOnlyFamilies[baseName] {
			p = "signature"
		}
	default:
		routed := ""
		switch {
		case kexOnlyFamilies[baseName]:
			routed = "key-agree"
		case signatureOnlyFamilies[baseName]:
			routed = "signature"
		}
		if routed != "" {
			// The "asymmetric" tag keeps the generic branch text; untagged
			// findings keep the richer per-name recommendation they had.
			perName = p != "asymmetric"
			p = routed
		}
	}
	t := LookupTargetForKeySize(baseName, keySize)
	// Override target when algorithm is used for encryption/KEM — LookupTarget
	// defaults RSA to signing, but RSA encryption should target ML-KEM.
	if (p == "key-agree" || p == "kem" || p == "pke") && t.Standard == "FIPS 204" {
		t = MigrationTarget{Algorithm: "ML-KEM-768", Standard: "FIPS 203"}
	}
	switch p {
	case "key-agree", "kem", "pke":
		rec := "HNDL risk: IMMEDIATE — encrypted data can be harvested now and decrypted when quantum computers arrive. Migrate to ML-KEM (FIPS 203). Transition: use a classical+ML-KEM-768 hybrid key exchange (deployed in TLS 1.3). NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
		if perName {
			if r, ok := perNameVulnerableRecommendation(baseName); ok {
				rec = r
			}
		}
		return Classification{
			Risk:            RiskVulnerable,
			Severity:        SeverityCritical,
			HNDLRisk:        HNDLImmediate,
			Recommendation:  rec,
			TargetAlgorithm: t.Algorithm,
			TargetStandard:  t.Standard,
		}
	case "signature":
		rec := "HNDL risk: DEFERRED — only future signatures are at risk (past signatures remain valid). Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Transition: use a composite classical+ML-DSA-65 signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility. NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
		if perName {
			if r, ok := perNameVulnerableRecommendation(baseName); ok {
				rec = r
			}
		}
		return Classification{
			Risk:            RiskVulnerable,
			Severity:        SeverityHigh,
			HNDLRisk:        HNDLDeferred,
			Recommendation:  rec,
			TargetAlgorithm: t.Algorithm,
			TargetStandard:  t.Standard,
		}
	default:
		// Dual-use algorithm with no usable primitive — assume immediate
		// (conservative). When the engine positively tagged the finding as
		// asymmetric crypto (just without saying signature vs key
		// establishment — RSA, ECC, SM2), the worst case is key
		// establishment: treat it Critical like the key-agree branch instead
		// of demoting to High.
		sev := SeverityHigh
		if p == "asymmetric" {
			sev = SeverityCritical
		}
		// The finding is rated HNDL-immediate, so the target has to be the
		// key-establishment replacement: a signature-only target (the
		// LookupTarget default for RSA / SM2) next to "harvest now, decrypt
		// later" contradicted itself. The recommendation names both paths.
		if t.Standard == "FIPS 204" {
			t = MigrationTarget{Algorithm: "ML-KEM-768", Standard: "FIPS 203"}
			if strings.HasSuffix(LookupTargetForKeySize(baseName, keySize).Algorithm, "-87") {
				t.Algorithm = "ML-KEM-1024"
			}
		}
		return Classification{
			Risk:            RiskVulnerable,
			Severity:        sev,
			HNDLRisk:        HNDLImmediate,
			Recommendation:  vulnerableRecommendation(baseName),
			TargetAlgorithm: t.Algorithm,
			TargetStandard:  t.Standard,
		}
	}
}

// quantumResistantHash lists hash / KDF families (uppercase) that classify
// as quantum-resistant when no sub-256-bit output size is evident.
var quantumResistantHash = map[string]bool{
	"SHA-3": true, "SHA3": true, "BLAKE2": true, "BLAKE2B": true,
	"BLAKE2S": true, "BLAKE3": true, "ARGON2": true, "SCRYPT": true,
	"HKDF": true, "PBKDF2": true,
	"SHA-2": true, "SHA-256": true, "SHA-384": true, "SHA-512": true,
	"SHA256": true, "SHA384": true, "SHA512": true,
	"LSH": true, // Korean standard
	"SM3": true, // Chinese national standard (GB/T 32905-2016), 256-bit output
	// Russian Streebog (GOST R 34.11-2012), 256/512-bit output —
	// Grover-class like SHA-2, NOT the Shor-breakable R 34.10 signature.
	"GOST R 34.11": true, "GOST3411": true, "STREEBOG": true,
}

// classifySymmetric classifies symmetric/hash algorithms based on key/output size.
func classifySymmetric(baseName, upperName string, keySize int, isHash bool) Classification {
	// SEED special handling: 128-bit only cipher (KCMVP approved)
	// SEED-ECB without MAC is deprecated (insecure mode)
	upperBase := strings.ToUpper(baseName)
	if upperBase == "SEED" {
		if strings.Contains(upperName, "ECB") {
			return Classification{
				Risk:           RiskDeprecated,
				Severity:       SeverityCritical,
				Recommendation: "SEED-ECB is deprecated (no authentication, ECB mode is insecure). Migrate to ARIA-256-GCM or AES-256-GCM.",
			}
		}
		// SEED is 128-bit only — quantum-weakened
		return Classification{
			Risk:           RiskWeakened,
			Severity:       SeverityLow,
			Recommendation: "SEED is 128-bit only (~64-bit effective under Grover's algorithm). Migrate to ARIA-256-GCM or AES-256-GCM.",
		}
	}

	// LSH variant classification: LSH-256-* variants → quantum-weakened, LSH-512-* → quantum-resistant
	if strings.HasPrefix(upperBase, "LSH") {
		size := hashOutputSize(baseName, upperName, keySize)
		if size >= 512 {
			return Classification{
				Risk:     RiskResistant,
				Severity: SeverityInfo,
			}
		}
		if size > 0 && size < 256 {
			return Classification{
				Risk:           RiskWeakened,
				Severity:       SeverityLow,
				Recommendation: "LSH output < 256 bits is quantum-weakened. Use LSH-512 variants for quantum safety.",
			}
		}
		if size == 256 {
			return Classification{
				Risk:           RiskWeakened,
				Severity:       SeverityLow,
				Recommendation: "LSH-256 provides ~128-bit quantum security. Consider LSH-512 for higher margin.",
			}
		}
	}

	if isHash {
		// Hash functions: output size matters (Grover halves effective security)
		effectiveSize := hashOutputSize(baseName, upperName, keySize)
		if effectiveSize == 224 {
			// SHA-224, SHA-512/224, SHA3-224.
			return Classification{
				Risk:            RiskWeakened,
				Severity:        SeverityLow,
				Recommendation:  "224-bit hash (112-bit collision strength). SP 800-131A r3 draft would disallow for applying protection after 2030; use SHA-256/384.",
				TargetAlgorithm: "SHA-256",
			}
		}
		if effectiveSize > 0 && effectiveSize < 256 {
			return Classification{
				Risk:            RiskWeakened,
				Severity:        SeverityLow,
				Recommendation:  "Consider upgrading to SHA-256+ or SHA-3 for quantum margin",
				TargetAlgorithm: "SHA-256",
			}
		}
		if quantumResistantHash[upperBase] {
			return Classification{
				Risk:     RiskResistant,
				Severity: SeverityInfo,
			}
		}
		// Unknown hash — default to resistant if >= 256
		if effectiveSize >= 256 {
			return Classification{
				Risk:     RiskResistant,
				Severity: SeverityInfo,
			}
		}
		return Classification{
			Risk:     RiskUnknown,
			Severity: SeverityLow,
		}
	}

	// Symmetric ciphers: key size matters (Grover halves effective security).
	// If keySize is 0 (unknown), try to infer from algorithm name.
	effectiveKeySize := keySize
	if effectiveKeySize == 0 {
		effectiveKeySize = symmetricKeySize(upperName)
	}

	if effectiveKeySize > 0 {
		if effectiveKeySize < 128 {
			return Classification{
				Risk:            RiskWeakened,
				Severity:        SeverityMedium,
				Recommendation:  "Key size too small. Upgrade to 256-bit key for quantum safety.",
				TargetAlgorithm: "AES-256",
			}
		}
		if effectiveKeySize < 256 {
			return Classification{
				Risk:     RiskWeakened,
				Severity: SeverityLow,
				Recommendation: fmt.Sprintf(
					"%d-bit symmetric keys are weakened by Grover's algorithm (~%d-bit effective). Upgrade to a 256-bit key.",
					effectiveKeySize, effectiveKeySize/2),
				TargetAlgorithm: "AES-256",
			}
		}
		// 256-bit+ is quantum-resistant
		return Classification{
			Risk:     RiskResistant,
			Severity: SeverityInfo,
		}
	}

	// No key size at all (not provided, not parseable from name).
	// Known symmetric families with unknown key size → RiskUnknown (conservative).
	// We can't assume 256-bit when it might be 128-bit.
	return Classification{
		Risk:           RiskUnknown,
		Severity:       SeverityLow,
		Recommendation: "Key size could not be determined. Verify >= 256-bit key for quantum safety.",
	}
}

// jwaAlgNames maps JWA (RFC 7518) tokens to their canonical base names.
// These are exact tokens, not prefixes of the names in the family tables,
// so without the explicit mapping the RSA forms fall through to the bare
// "RSA" prefix match and get signature migration text/target for an
// encryption finding (review finding A3), and the symmetric AEAD "enc"
// values (A256GCM = AES-256-GCM) carry no AES prefix at all and would be
// unrecognizable (wave-2 review C24). Package-level so it is built once,
// not per extractBaseName call (wave-2 C29).
var jwaAlgNames = map[string]string{
	"RSA-OAEP":     "RSAES-OAEP",
	"RSA-OAEP-256": "RSAES-OAEP",
	"RSA1_5":       "RSAES-PKCS1",
	// Content-encryption ("enc" header) and key-wrap values — all AES.
	"A128GCM": "AES", "A192GCM": "AES", "A256GCM": "AES",
	"A128CBC-HS256": "AES", "A192CBC-HS384": "AES", "A256CBC-HS512": "AES",
	"A128KW": "AES", "A192KW": "AES", "A256KW": "AES",
	"A128GCMKW": "AES", "A192GCMKW": "AES", "A256GCMKW": "AES",
	// JWS "alg" (RFC 7518 §3.1) signature tokens. Engines that surface the
	// raw token (jsonwebtoken/PyJWT/jjwt call sites, JWKS documents) rather
	// than a config "alg:" key previously classified these RiskUnknown.
	"RS256": "RSASSA-PKCS1", "RS384": "RSASSA-PKCS1", "RS512": "RSASSA-PKCS1",
	"PS256": "RSASSA-PSS", "PS384": "RSASSA-PSS", "PS512": "RSASSA-PSS",
	"ES256": "ECDSA", "ES384": "ECDSA", "ES512": "ECDSA", "ES256K": "ECDSA",
	// HMAC tokens follow the inner hash (same rule as the HMAC-* recursion).
	"HS256": "SHA-256", "HS384": "SHA-384", "HS512": "SHA-512",
	// JWE key-agreement tokens — ECDH-ES with or without AES key wrap.
	"ECDH-ES": "ECDH", "ECDH-ES+A128KW": "ECDH",
	"ECDH-ES+A192KW": "ECDH", "ECDH-ES+A256KW": "ECDH",
}

// curveInfo describes a bare elliptic-curve identifier: the family it
// resolves to when the primitive disambiguates usage, and the curve's bit
// size for key-size-tiered target selection.
type curveInfo struct {
	Bits int
	// KexFamily is used for key-agreement/unknown usage; signature usage
	// resolves to ECDSA (except Montgomery curves, which are kex-only).
	KexFamily string
	KexOnly   bool
}

// curveCatalog maps bare curve identifiers (as emitted by engines and found
// in configs: "secp256r1", "prime256v1", "P-256", "Curve25519", ...) to the
// vulnerable EC family plus the curve's bit size. Without this, a finding
// whose Algorithm.Name is just the curve fell through to RiskUnknown.
// Keys are uppercase.
var curveCatalog = map[string]curveInfo{
	"SECP256R1": {256, "ECDH", false}, "PRIME256V1": {256, "ECDH", false},
	"NISTP256": {256, "ECDH", false}, "P-256": {256, "ECDH", false},
	"SECP384R1": {384, "ECDH", false}, "NISTP384": {384, "ECDH", false},
	"P-384":     {384, "ECDH", false},
	"SECP521R1": {521, "ECDH", false}, "NISTP521": {521, "ECDH", false},
	"P-521":           {521, "ECDH", false},
	"SECP256K1":       {256, "ECDH", false},
	"BRAINPOOLP256R1": {256, "ECDH", false}, "BRAINPOOLP320R1": {320, "ECDH", false},
	"BRAINPOOLP384R1": {384, "ECDH", false}, "BRAINPOOLP512R1": {512, "ECDH", false},
	// TLS 1.3 brainpool group names (RFC 8734, codepoints 0x001F–0x0021).
	"BRAINPOOLP256R1TLS13": {256, "ECDH", false}, "BRAINPOOLP384R1TLS13": {384, "ECDH", false},
	"BRAINPOOLP512R1TLS13": {512, "ECDH", false},
	// Montgomery curves are key-exchange only; libsodium's symbol table
	// emits the literal "Curve25519".
	"CURVE25519": {256, "X25519", true}, "CURVE448": {448, "X448", true},
	// Curves below the 224-bit classical minimum (SP 800-131A): recognised
	// so their size is known and they are rated classically weak.
	"SECP192R1": {192, "ECDH", false}, "PRIME192V1": {192, "ECDH", false},
	"NISTP192": {192, "ECDH", false}, "P-192": {192, "ECDH", false},
	"SECP192K1": {192, "ECDH", false},
	"SECP160R1": {160, "ECDH", false}, "SECP160K1": {160, "ECDH", false},
	"SECP160R2": {160, "ECDH", false},
	// Compact spellings produced by some engines and the registry canonicalizer.
	"P256": {256, "ECDH", false}, "P384": {384, "ECDH", false}, "P521": {521, "ECDH", false},
}

// CurveBits returns the bit size of a known elliptic-curve identifier, for
// callers that carry the curve separately from the algorithm name (e.g. the
// orchestrator backfilling Algorithm.KeySize from Algorithm.Curve so tiered
// target selection works).
func CurveBits(curve string) (int, bool) {
	ci, ok := curveCatalog[strings.ToUpper(strings.TrimSpace(curve))]
	if !ok {
		return 0, false
	}
	return ci.Bits, true
}

// resolveCurveName maps a bare curve identifier to its vulnerable family,
// disambiguated by primitive, backfilling keySize from the curve when the
// caller had none. Returns ok=false when the name is not a known curve.
func resolveCurveName(upperName, primitive string, keySize int) (family string, bits int, ok bool) {
	ci, ok := curveCatalog[upperName]
	if !ok {
		return "", keySize, false
	}
	if keySize == 0 {
		keySize = ci.Bits
	}
	if !ci.KexOnly && normalizePrimitive(primitive) == "signature" {
		return "ECDSA", keySize, true
	}
	return ci.KexFamily, keySize, true
}

// protocolVersionNames canonicalizes TLS/SSL protocol-version spellings.
// Keys are uppercased with spaces removed.
var protocolVersionNames = map[string]string{
	"TLSV1.0": "TLSv1.0", "TLS1.0": "TLSv1.0",
	"TLSV1.1": "TLSv1.1", "TLS1.1": "TLSv1.1",
	"TLSV1.2": "TLSv1.2", "TLS1.2": "TLSv1.2",
	"TLSV1.3": "TLSv1.3", "TLS1.3": "TLSv1.3",
	"SSLV3": "SSLv3", "SSL3": "SSLv3", "SSL3.0": "SSLv3",
	"SSLV2": "SSLv2", "SSL2": "SSLv2", "SSL2.0": "SSLv2",
}

// AlgorithmFamily returns the family an algorithm name belongs to, for
// callers that need to tell whether two differently spelled findings are the
// same algorithm ("RSA-2048" and "RSA" → "RSA"; "secp256r1" → "ECDH").
func AlgorithmFamily(name string) string {
	name = strings.TrimSpace(name)
	upper := strings.ToUpper(name)
	if ci, ok := curveCatalog[upper]; ok {
		return ci.KexFamily
	}
	return extractBaseNameUpper(name, upper)
}

// extractBaseName gets the algorithm family name from a full identifier.
// "AES-256-GCM" → "AES", "RSA-2048" → "RSA", "SHA-256" → "SHA-256"
// Korean multi-part names: "SMAUG-T-128" → "SMAUG-T", "HAETAE-2" → "HAETAE",
// "AIMer-128f" → "AIMer", "NTRU+-576" → "NTRU+", "EC-KCDSA" → "EC-KCDSA", "HAS-160" → "HAS-160"
func extractBaseName(name string) string {
	return extractBaseNameUpper(name, strings.ToUpper(name))
}

// extractBaseNameUpper is extractBaseName for callers that already hold
// strings.ToUpper(name).
func extractBaseNameUpper(name, upper string) string {
	// Korean multi-part names that must be matched as complete base names
	for i := range koreanKeys {
		if strings.HasPrefix(upper, koreanKeys[i].upper) {
			// Preserve original casing from the list
			return koreanKeys[i].key
		}
	}

	if base, ok := jwaAlgNames[upper]; ok {
		return base
	}

	// Protocol-version tokens canonicalize case-insensitively and with or
	// without the 'v' ("tlsv1.2", "TLS1.2", "SSL 3.0" → "TLSv1.2"/"SSLv3").
	// Every other classification path is case-insensitive; the TLS/SSL
	// version switch must not be the one exact-case exception (wave-2 V9).
	if base, ok := protocolVersionNames[strings.ReplaceAll(upper, " ", "")]; ok {
		return base
	}

	// Handle known multi-part names first (sorted by length desc for longest match)
	if upper != "" {
		for _, k := range pqcSafeByUpper[upper[0]] {
			if strings.HasPrefix(upper, k.upper) {
				return k.key
			}
		}
	}

	// Hyphenated hybrid KEM normalization: config files and AST tokenisers sometimes
	// produce "X25519-MLKEM-768" instead of "X25519MLKEM768". Strip HYPHENS ONLY
	// from the input and retry the PQC prefix match.
	//
	// Underscores are intentionally NOT stripped: underscore-separated identifiers
	// (ML_KEM_768, SLH_DSA_SHA2_128s) are typically variable/constant names in
	// source code, not algorithm names, and should continue to be classified by
	// their first segment ("ML" → unknown). Stripping underscores would silently
	// misclassify those identifiers as PQC-safe.
	//
	// This pass fires ONLY when the input contained hyphens (strippedHyphens != upper)
	// so that bare classical names like "X25519" are never re-matched against their
	// hybrid superset, and must run BEFORE the quantumVulnerableFamilies check.
	strippedHyphens := strings.ReplaceAll(upper, "-", "")
	if strippedHyphens != upper && strippedHyphens != "" {
		for _, k := range pqcSafeByStripped[strippedHyphens[0]] {
			if strings.HasPrefix(strippedHyphens, k.stripped) {
				return k.key
			}
		}
	}

	// Classically broken algorithms, by exact name or alias, any case.
	if canonical, ok := deprecatedUpper[upper]; ok {
		return canonical
	}
	// Pre-standard PQC names. Exact draft-hybrid names first, then the
	// "X25519Kyber..." family in any spelling (hyphens ignored, so the SSH
	// "x25519-kyber-768-sha256@ietf.org" form resolves too), then the
	// parameterized round-3 names (Kyber512, Dilithium3, ...) that carry a
	// digit suffix with no separator, and finally any other name that embeds
	// a round-3 family ("CRYSTALS-Kyber", "ecdh-nistp256-kyber-512r3-...").
	// All of this runs before the vulnerable-family prefix scan so a Kyber
	// hybrid is never reduced to its classical component.
	if alg, ok := preStandardUpper[upper]; ok {
		return alg
	}
	if strings.Contains(upper, "KYBER") {
		// Underscores are ignored too: oqs-provider spells the groups
		// "x25519_kyber768" / "p256_kyber768".
		compact := strings.ReplaceAll(strippedHyphens, "_", "")
		if strings.HasPrefix(compact, "X25519KYBER") {
			switch {
			case strings.Contains(compact, "KYBER512"):
				return "X25519Kyber512Draft00"
			case strings.Contains(compact, "KYBER1024"):
				return "X25519Kyber1024Draft00"
			}
			return "X25519Kyber768Draft00"
		}
		if strings.HasPrefix(compact, "SECP256R1KYBER") || strings.HasPrefix(compact, "P256KYBER") {
			return "SecP256r1Kyber768Draft00"
		}
		return "Kyber"
	}
	for i := range preStandardKeys {
		if strings.HasPrefix(upper, preStandardKeys[i].upper) {
			return preStandardKeys[i].key
		}
	}
	if strings.Contains(upper, "DILITHIUM") {
		return "Dilithium"
	}
	if strings.Contains(upper, "SPHINCS") {
		return "SPHINCS+"
	}
	if upper != "" {
		for _, k := range vulnerableByUpper[upper[0]] {
			if strings.HasPrefix(upper, k.upper) {
				return k.key
			}
		}
	}
	for i := range kpqcEliminatedKeys {
		// Exact name, or the name followed by a "-<parameter>" suffix.
		ku := kpqcEliminatedKeys[i].upper
		if strings.HasPrefix(upper, ku) && (len(upper) == len(ku) || upper[len(ku)] == '-') {
			return kpqcEliminatedKeys[i].key
		}
	}

	// HMAC composite names ("HMAC-MD5", "HmacSHA1", "HMAC-SHA256") wrap an
	// inner hash; classification should follow the INNER hash's risk, not a
	// generic "HMAC" bucket that never reaches the hash-family checks (review
	// finding B1/F3). Strip a "HMAC-" or bare "Hmac"/"HMAC" prefix (Java's
	// Mac.getInstance uses no separator: "HmacSHA1") and recurse on the
	// remainder. Bare "HMAC" (no inner algorithm) falls through unchanged to
	// the default segment split below, same as before this fix.
	const hmacHyphenPrefix = "HMAC-"
	switch {
	case strings.HasPrefix(upper, hmacHyphenPrefix) && len(name) > len(hmacHyphenPrefix):
		return extractBaseNameUpper(name[len(hmacHyphenPrefix):], upper[len(hmacHyphenPrefix):])
	case strings.HasPrefix(upper, "HMAC") && len(name) > len("HMAC"):
		return extractBaseNameUpper(name[len("HMAC"):], upper[len("HMAC"):])
	}

	// Default: take first segment before '-', '_' or '/' (the latter for JCA
	// transformation strings such as "DESede/CBC/PKCS5Padding").
	first := name
	if i := strings.IndexAny(name, "-_/"); i >= 0 {
		first = strings.TrimLeft(name, "-_/")
		if j := strings.IndexAny(first, "-_/"); j >= 0 {
			first = first[:j]
		}
	}
	if first == "" {
		return name
	}
	// A deprecated family followed by a mode or padding suffix ("des-cbc",
	// "3des-cbc", "blowfish-cbc", "DESede/CBC/PKCS5Padding").
	if canonical, ok := deprecatedUpper[strings.ToUpper(first)]; ok {
		return canonical
	}
	return first
}

// hashOutputSize infers the hash output size in bits.
func hashOutputSize(baseName, upperName string, keySize int) int {
	if keySize > 0 {
		return keySize
	}
	// Truncated SHA-512 variants (FIPS 180-4 SHA-512/224 and SHA-512/256) take
	// the truncated output size, not 512.
	if i := strings.Index(upperName, "512"); i >= 0 {
		rest := upperName[i+3:]
		if len(rest) >= 4 && (rest[0] == '/' || rest[0] == '-' || rest[0] == '_') {
			switch rest[1:4] {
			case "224":
				return 224
			case "256":
				return 256
			}
		}
	}
	// Infer from name
	switch {
	case strings.Contains(upperName, "512"):
		return 512
	case strings.Contains(upperName, "384"):
		return 384
	case strings.Contains(upperName, "256"):
		return 256
	case strings.Contains(upperName, "224"):
		return 224
	case strings.Contains(upperName, "160"):
		return 160
	case strings.Contains(upperName, "128"):
		return 128
	case strings.EqualFold(baseName, "MD5"):
		return 128
	case strings.EqualFold(baseName, "SHA-1") || strings.EqualFold(baseName, "SHA1"):
		return 160
	case strings.EqualFold(baseName, "HAS-160"):
		return 160
	}
	return 0
}

// symKeySizeFamilies are the cipher families whose key size is written next
// to the family name; symKeySizeModes are the mode tokens that may sit
// between the family and the size ("AES-GCM-256", "AES_CBC_128").
var (
	symKeySizeFamilies = []string{"AES", "CAMELLIA", "ARIA", "SEED", "LEA", "ASCON", "TWOFISH", "SERPENT"}
	symKeySizeModes    = []string{"GCM", "CBC", "CTR", "CCM", "ECB", "CFB", "OFB", "XTS", "KW", "WRAP", "SIV", "EAX", "OCB"}
)

// symmetricKeySize infers symmetric cipher key size from the (uppercase)
// algorithm name.
// "AES-256-GCM" → 256, "AES-128" → 128, "CHACHA20" → 256, "AES" → 0 (unknown).
//
// The size is read from the token attached to the cipher family, never from
// an arbitrary "256" elsewhere in the name: "A128CBC-HS256",
// "TLS_AES_128_GCM_SHA256" and "AES-128-CBC-HMAC-SHA256" are all 128-bit
// ciphers whose MAC/PRF hash happens to be SHA-256. Scanning the whole name
// for "256" first reported them as quantum-resistant.
//
// The scan is the hand-written equivalent of the pattern
//
//	(?:AES|CAMELLIA|ARIA|SEED|LEA|ASCON|TWOFISH|SERPENT)
//	  (?:[-_/ ]?(?:GCM|CBC|...))*[-_/ ]?(128|192|256)
//	| (?:^|[^A-Z0-9])A(128|192|256)
//
// with the leftmost match winning; it runs on every symmetric finding, and
// the regexp engine cost more than the rest of the classification together.
func symmetricKeySize(upperName string) int {
	// ChaCha20 always uses 256-bit keys.
	if strings.Contains(upperName, "CHACHA20") {
		return 256
	}
	// SM4 (Chinese national standard, GB/T 32907-2016) is always 128-bit —
	// same treatment as AES-128 (review finding B2/F5).
	if strings.Contains(upperName, "SM4") {
		return 128
	}
	for i := 0; i < len(upperName); i++ {
		rest := upperName[i:]
		for _, family := range symKeySizeFamilies {
			if strings.HasPrefix(rest, family) {
				if n := keySizeAfterFamily(rest[len(family):]); n != 0 {
					return n
				}
				break
			}
		}
		// JWA token ("A128GCM", "ECDH-ES+A256KW"): an 'A' that starts a
		// token, directly followed by the size.
		if rest[0] == 'A' && (i == 0 || !isUpperAlnum(upperName[i-1])) {
			if n := leadingKeySize(rest[1:]); n != 0 {
				return n
			}
		}
	}
	// Other families ("RC6-256", "THREEFISH-256"): accept a size only as the
	// token directly after the family name.
	if i := strings.IndexAny(upperName, "-_/ "); i > 0 {
		rest := upperName[i+1:]
		if j := strings.IndexAny(rest, "-_/ "); j >= 0 {
			rest = rest[:j]
		}
		return keySizeToken(rest)
	}
	return 0
}

// keySizeAfterFamily reads a key size that follows a cipher family name,
// skipping any mode tokens in between. rest is the text after the family.
func keySizeAfterFamily(rest string) int {
	for {
		if rest != "" && isKeySizeSep(rest[0]) {
			rest = rest[1:]
		}
		if n := leadingKeySize(rest); n != 0 {
			return n
		}
		matched := false
		for _, mode := range symKeySizeModes {
			if strings.HasPrefix(rest, mode) {
				rest = rest[len(mode):]
				matched = true
				break
			}
		}
		if !matched {
			return 0
		}
	}
}

// leadingKeySize returns the key size s starts with, or 0.
func leadingKeySize(s string) int {
	if len(s) < 3 {
		return 0
	}
	return keySizeToken(s[:3])
}

func isKeySizeSep(c byte) bool { return c == '-' || c == '_' || c == '/' || c == ' ' }

func isUpperAlnum(c byte) bool { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') }

func keySizeToken(tok string) int {
	switch tok {
	case "128":
		return 128
	case "192":
		return 192
	case "256":
		return 256
	}
	return 0
}

func normalizePrimitive(p string) string {
	switch strings.ToLower(p) {
	// NOTE: JOSE's "enc" header is deliberately ABSENT here — it names
	// symmetric AEAD content encryption (A256GCM etc.), not public-key
	// encryption (wave-2 review C24).
	case "pke", "public-key", "public_key", "encryption", "jwe", "key-encryption":
		return "pke"
	case "kem", "key-encapsulation":
		return "kem"
	case "key-agree", "key-exchange", "key_exchange", "keyexchange", "dh",
		"kex", "key-establishment", "key_establishment",
		"key-agreement", "key_agreement", "keyagreement":
		return "key-agree"
	case "signature", "sign", "digital-signature":
		return "signature"
	case "hash", "digest":
		return "hash"
	case "mac", "hmac":
		return "mac"
	case "kdf", "key-derivation":
		return "kdf"
	case "symmetric", "block-cipher", "block_cipher", "stream-cipher", "stream_cipher":
		return "symmetric"
	case "ae", "aead":
		return "ae"
	case "xof":
		return "xof"
	case "rng", "prng", "csprng", "random":
		return "rng"
	}
	return strings.ToLower(p)
}

var likelySymmetricPrefixes = []string{"AES", "CHACHA", "CAMELLIA", "ARIA", "SEED", "LEA", "ASCON", "TWOFISH", "SERPENT", "SM4", "DES", "GOST 28147", "GOST28147", "GOST R 34.12", "KUZNYECHIK", "MAGMA"}

var likelyHashPrefixes = []string{"SHA", "BLAKE", "MD5", "MD4", "RIPEMD", "WHIRLPOOL", "LSH", "HMAC", "HKDF", "PBKDF", "ARGON", "SCRYPT", "BCRYPT", "SM3", "GOST R 34.11", "GOST3411", "STREEBOG"}

func isLikelySymmetric(upper string) bool {
	for _, p := range likelySymmetricPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

func isLikelyHash(upper string) bool {
	for _, p := range likelyHashPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

// deprecatedRecommendation has no "FALCON" case: Falcon no longer reaches
// this function — it's RiskSafe via a dedicated branch in ClassifyAlgorithm
// (HQC-style; see that branch's comment for why Falcon isn't grouped with
// Kyber/Dilithium/SPHINCS+ below).
// ForNonSecurityUse adjusts the classification of an algorithm at a call
// site that declares a non-security use (Python hashlib's
// usedforsecurity=False: a checksum, a cache key, a content address). A
// classically broken algorithm is still named as deprecated, but there is
// nothing for an attacker to break and nothing to migrate: the finding is
// informational and carries no target. Any other classification is
// returned unchanged.
func ForNonSecurityUse(c Classification, name string) Classification {
	if c.Risk != RiskDeprecated {
		return c
	}
	c.Severity = SeverityInfo
	c.HNDLRisk = ""
	c.TargetAlgorithm, c.TargetStandard = "", ""
	c.Recommendation = "Non-security use (usedforsecurity=False): " + name +
		" is used here as a checksum or identifier, not as a security control, so no migration is needed. " +
		"Keep it away from signatures, password hashing, integrity checks against an attacker and anything else security-relevant."
	return c
}

func deprecatedRecommendation(name string) string {
	switch strings.ToUpper(name) {
	case "MD5", "MD4", "MD2":
		return "MD5 is cryptographically broken. Migrate to SHA-256 or SHA-3."
	case "SHA-1", "SHA1":
		return "SHA-1 is deprecated (collision attacks). Migrate to SHA-256 or SHA-3."
	case "DES", "3DES", "DES-EDE3", "TRIPLE-DES", "TDEA":
		return "DES/3DES is deprecated. Migrate to AES-256-GCM."
	case "CAST5":
		return "CAST5 (CAST-128) has a 64-bit block size (birthday attacks). Migrate to AES-256-GCM."
	case "HAWK":
		return "HAWK was withdrawn from NIST's additional signature process (2026-07-29) after a vulnerability was found. Do not deploy it. Migrate to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)."
	case "RC2", "RC4", "RC5":
		return "RC ciphers are broken. Migrate to AES-256-GCM or ChaCha20-Poly1305."
	case "BLOWFISH":
		return "Blowfish has a 64-bit block size (birthday attacks). Migrate to AES-256."
	case "HAS-160":
		return "HAS-160 is deprecated (equivalent to SHA-1). Migrate to SHA-256 or LSH-256."
	case "TLSV1.0", "TLSV1.1":
		return "TLS 1.0/1.1 are formally deprecated (RFC 8996) — classically broken (POODLE/BEAST-class weaknesses) regardless of quantum computing. Migrate to TLS 1.3 and negotiate a hybrid PQC group (e.g. X25519MLKEM768)."
	case "SSLV3":
		return "SSLv3 is broken (POODLE attack) regardless of quantum computing. Disable SSLv3 and migrate to TLS 1.3, negotiating a hybrid PQC group (e.g. X25519MLKEM768)."
	case "SSLV2":
		return "SSLv2 is severely broken (DROWN attack) regardless of quantum computing. Disable SSLv2 and migrate to TLS 1.3, negotiating a hybrid PQC group (e.g. X25519MLKEM768)."
	}
	return "This algorithm is deprecated. Migrate to a modern alternative."
}

// preStandardRecommendation returns the migration text for a preStandardPQC
// base name.
func preStandardRecommendation(name string) string {
	switch strings.ToUpper(name) {
	case "KYBER":
		return "Kyber is the pre-standardization NIST Round 3 name for this lattice KEM — quantum-safe cryptography, not classically broken — now finalized as ML-KEM (FIPS 203). Round-3 Kyber and ML-KEM do not interoperate. Migrate references/library calls to ML-KEM-768."
	case "DILITHIUM":
		return "Dilithium is the pre-standardization NIST Round 3 name for this lattice signature scheme — quantum-safe cryptography, not classically broken — now finalized as ML-DSA (FIPS 204). Round-3 Dilithium and ML-DSA do not interoperate. Migrate references/library calls to ML-DSA-65."
	case "SPHINCS+", "SPHINCS":
		return "SPHINCS+ is the pre-standardization name for this hash-based signature scheme — quantum-safe cryptography, not classically broken — now finalized as SLH-DSA (FIPS 205). Migrate references/library calls to SLH-DSA."
	}
	if strings.EqualFold(name, "SecP256r1Kyber768Draft00") {
		return "Pre-standard draft hybrid key exchange (P-256 ECDH + round-3 Kyber). The Kyber share still protects recorded traffic against a quantum attacker, but the draft codepoint (0x639A) is obsoleted by RFC 10024 and is being removed from TLS stacks. Migrate to SecP256r1MLKEM768 (FIPS 203 ML-KEM, TLS codepoint 0x11EB)."
	}
	return "Pre-standard draft hybrid key exchange (classical ECDH + round-3 Kyber). The Kyber share still protects recorded traffic against a quantum attacker, but the draft codepoint is obsoleted by RFC 10024 and is being removed from TLS stacks. Migrate to X25519MLKEM768 (FIPS 203 ML-KEM, TLS codepoint 0x11EC)."
}

// ClassifyEffort returns the base migration effort for a classification result.
// isConfig should be true when the finding originates from a config file
// (e.g., SourceEngine == "config-scanner"). Blast-radius upgrade (simple→moderate,
// moderate→complex) is applied separately in the orchestrator after BlastRadius is set.
//
// Rules:
//   - Safe / resistant / unknown: no effort (not actionable)
//   - Deprecated: simple — remove the algorithm
//   - Weakened hash (output < 256 bits): simple
//   - Weakened symmetric in config: simple (cipher-suite swap)
//   - Weakened symmetric in source: moderate (code change)
//   - Asymmetric signature: moderate
//   - Key exchange / KEM / PKE in config: moderate
//   - Key exchange / KEM / PKE in source: complex
func ClassifyEffort(c Classification, primitive string, isConfig bool) string {
	switch c.Risk {
	case RiskSafe, RiskResistant, RiskUnknown:
		return ""
	}

	p := normalizePrimitive(primitive)

	switch c.Risk {
	case RiskDeprecated:
		return "simple"

	case RiskWeakened:
		switch p {
		case "hash", "xof", "mac", "kdf":
			return "simple"
		}
		if isConfig {
			return "simple"
		}
		return "moderate"

	case RiskVulnerable:
		if p == "signature" {
			return "moderate"
		}
		if p == "key-agree" || p == "kem" || p == "pke" {
			if isConfig {
				return "moderate"
			}
			return "complex"
		}
		// Unknown primitive for a vulnerable asymmetric algorithm — conservative.
		return "complex"
	}

	return ""
}

// UpgradeEffort bumps effort up one level: simple→moderate, moderate→complex.
// Returns the input unchanged if it is already "complex" or empty.
func UpgradeEffort(effort string) string {
	switch effort {
	case "simple":
		return "moderate"
	case "moderate":
		return "complex"
	}
	return effort
}

// defaultVulnerableRecommendation is the fallback text of
// vulnerableRecommendation for families without a dedicated entry.
const defaultVulnerableRecommendation = "This algorithm is quantum-vulnerable. Migrate to NIST PQC standards (FIPS 203/204/205)."

// perNameVulnerableRecommendation returns the dedicated recommendation for a
// vulnerable family, or ok=false when only the generic fallback exists.
func perNameVulnerableRecommendation(name string) (string, bool) {
	r := vulnerableRecommendation(name)
	return r, r != defaultVulnerableRecommendation
}

func vulnerableRecommendation(name string) string {
	switch strings.ToUpper(name) {
	case "RSASSA-PKCS1", "RSASSA-PSS":
		return "RSA is quantum-vulnerable (Shor's algorithm). Migrate to ML-DSA-65 (FIPS 204) for signatures. Transition: use RSA-3072+ML-DSA-65 composite signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility."
	case "RSA":
		return "RSA is quantum-vulnerable (Shor's algorithm). Its use here is not known, so the worst case is assumed (HNDL risk: IMMEDIATE): where it encrypts or transports keys, migrate to ML-KEM-768 (FIPS 203) through an X25519+ML-KEM-768 hybrid. Where it only signs, migrate to ML-DSA-65 (FIPS 204). Transition: use RSA-3072+ML-DSA-65 composite signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility."
	case "RSAES-PKCS1", "RSAES-OAEP":
		return "RSA encryption is quantum-vulnerable (Shor's algorithm). Migrate to ML-KEM-768 (FIPS 203). Transition: use X25519+ML-KEM-768 hybrid key exchange (deployed in TLS 1.3). NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
	case "ECDSA":
		return "ECDSA is quantum-vulnerable. Migrate to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205). Transition: use ECDSA-P256+ML-DSA-65 composite signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility."
	case "KCDSA", "EC-KCDSA":
		return "Migrate to HAETAE or ML-DSA-65 (FIPS 204). Korean PQC transition deadline: 2028 (KS X 3262)."
	case "ECDH", "ECDHE":
		return "HNDL risk: IMMEDIATE. Key exchange is quantum-vulnerable. Migrate to ML-KEM-768 (FIPS 203). Transition: use ECDH-P256+ML-KEM-768 hybrid key exchange (deployed in TLS 1.3). NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
	case "X25519":
		return "HNDL risk: IMMEDIATE. Key exchange is quantum-vulnerable. Migrate to ML-KEM-768 (FIPS 203). Transition: use X25519+ML-KEM-768 hybrid (deployed in Chrome, Firefox, BoringSSL). NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
	case "X448", "DH", "FFDH", "DIFFIE-HELLMAN":
		return "HNDL risk: IMMEDIATE. Key exchange is quantum-vulnerable. Migrate to ML-KEM-768 (FIPS 203). Transition: use X25519+ML-KEM-768 hybrid key exchange (deployed in TLS 1.3). NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
	case "EDDSA":
		return "EdDSA is quantum-vulnerable. Migrate to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205). Transition: use Ed25519+ML-DSA-65 composite signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility."
	case "ED25519":
		return "Ed25519 (EdDSA) is quantum-vulnerable. Migrate to ML-DSA-65 (FIPS 204). Transition: use Ed25519+ML-DSA-65 composite signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility."
	case "ED448":
		return "Ed448 (EdDSA) is quantum-vulnerable. Migrate to ML-DSA-87 (FIPS 204). Transition: use Ed448+ML-DSA-87 composite signature (composite ML-DSA, draft-ietf-lamps-pq-composite-sigs; CMS profile in RFC 10082) for backward compatibility."
	case "DSA":
		return "DSA is quantum-vulnerable. Migrate to ML-DSA-65 (FIPS 204). DSA has no hybrid path — replace directly. See NIST PQC standards (FIPS 203/204/205)."
	case "ECC":
		return "Elliptic-curve cryptography is quantum-vulnerable (Shor's algorithm). For key exchange (HNDL risk: IMMEDIATE), migrate to ML-KEM-768 (FIPS 203) via an X25519+ML-KEM-768 hybrid. For signatures, migrate to ML-DSA-65 (FIPS 204). NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after 2035 (CNSA 2.0 for NSS: networking/firmware 2030, others 2033)."
	case "SRP":
		return "SRP is Diffie-Hellman-based and quantum-vulnerable (Shor's algorithm). Migrate password authentication to a PQC-safe mechanism (e.g. OPAQUE over an ML-KEM-hybrid channel, or TLS 1.3 with X25519MLKEM768)."
	case "HPKE":
		return "HNDL risk: IMMEDIATE. HPKE base suites (RFC 9180) use DHKEM(X25519/P-256/P-384), which is quantum-vulnerable. Migrate to a PQ or hybrid HPKE KEM (X-Wing or ML-KEM-768)."
	case "SM2":
		return "SM2 is quantum-vulnerable (ECC-based, Shor's algorithm). For key exchange, migrate to the curveSM2MLKEM768 hybrid (Chinese national standard pairing). For signatures, migrate to ML-DSA-65 (FIPS 204)."
	case "GOST R 34.10", "GOST3410":
		return "GOST R 34.10 (Russian ECC-based signature standard) is quantum-vulnerable (Shor's algorithm). Migrate to ML-DSA-65 (FIPS 204)."
	}
	return defaultVulnerableRecommendation
}

// pbkdf2WithPrefix is the JCA SecretKeyFactory spelling "PBKDF2With<PRF>",
// uppercased. The PRF decides the classification.
const pbkdf2WithPrefix = "PBKDF2WITH"

// resolveTLSGroupName maps a TLS SupportedGroup codepoint written as a
// string to its registry name, so network-log findings whose group was not
// named by the producer still classify: "0x11ec" (hex), "unknown-4588"
// (Zeek's rendering of a codepoint it has no name for) and a bare decimal
// "4588". Without this, a negotiated X25519MLKEM768 logged by an older Zeek
// came out as an unrecognized, quantum-vulnerable key exchange.
//
// A bare decimal is only read as a codepoint when the finding is positively
// tagged as key establishment; otherwise "512" would resolve to MLKEM512.
// The hex and "unknown-" forms are skipped only when the primitive says the
// finding is something else entirely (a cipher, hash or signature).
func resolveTLSGroupName(upper, primitive string) (string, bool) {
	if upper == "" {
		return "", false
	}
	var digits string
	base := 10
	switch {
	case strings.HasPrefix(upper, "0X"):
		digits, base = upper[2:], 16
	case strings.HasPrefix(upper, "UNKNOWN-"):
		digits = upper[len("UNKNOWN-"):]
	case upper[0] >= '0' && upper[0] <= '9':
		switch normalizePrimitive(primitive) {
		case "key-agree", "kem":
			digits = upper
		default:
			return "", false
		}
	default:
		return "", false
	}
	if digits == "" || len(digits) > 5 {
		return "", false
	}
	switch normalizePrimitive(primitive) {
	case "signature", "hash", "mac", "kdf", "symmetric", "ae", "xof", "rng":
		return "", false
	}
	id, err := strconv.ParseUint(digits, base, 16)
	if err != nil {
		return "", false
	}
	info, ok := ClassifyTLSGroup(uint16(id))
	if !ok {
		return "", false
	}
	return info.Name, true
}

// resolveSSHName maps SSH wire names (RFC 4253 / RFC 8709 / RFC 8731 /
// OpenSSH extensions) to the vulnerable family they use, plus the curve size
// when the name carries one. KEX names: "curve25519-sha256[@libssh.org]",
// "curve448-sha512". Host-key / public-key names: "ssh-rsa",
// "rsa-sha2-256/512", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp*", the
// FIDO "sk-" variants and the "-cert-v01@openssh.com" certificate forms.
// "ecdh-sha2-*" and "diffie-hellman-*" already resolve by family prefix, and
// the PQ hybrids (sntrup761x25519, mlkem768x25519) by their own entries.
// Input must be uppercase.
func resolveSSHName(upper string) (family string, bits int, ok bool) {
	u := strings.TrimPrefix(upper, "SK-")
	switch {
	case strings.HasPrefix(u, "SSH-RSA"), strings.HasPrefix(u, "RSA-SHA2-"):
		return "RSASSA-PKCS1", 0, true
	case strings.HasPrefix(u, "SSH-ED25519"):
		return "Ed25519", 0, true
	case strings.HasPrefix(u, "SSH-ED448"):
		return "Ed448", 0, true
	case strings.HasPrefix(u, "SSH-DSS"):
		return "DSA", 0, true
	case strings.HasPrefix(u, "ECDSA-SHA2-"):
		switch {
		case strings.Contains(u, "NISTP521"):
			return "ECDSA", 521, true
		case strings.Contains(u, "NISTP384"):
			return "ECDSA", 384, true
		case strings.Contains(u, "NISTP256"):
			return "ECDSA", 256, true
		}
		return "ECDSA", 0, true
	case strings.HasPrefix(u, "CURVE25519-SHA256"):
		return "X25519", 256, true
	case strings.HasPrefix(u, "CURVE448-SHA512"):
		return "X448", 448, true
	}
	return "", 0, false
}

// compoundSignatureRe matches the "<digest>with<scheme>" signature names used
// by JCA ("SHA256withRSA", "SHA256withRSAandMGF1", "SHA256withECDSA") and by
// X.509 / OpenSSL ("sha256WithRSAEncryption"). Longer alternatives first:
// Go regexps prefer the leftmost alternative.
var compoundSignatureRe = regexp.MustCompile(`(?i)with(RSAandMGF1|RSAEncryption|RSA|ECDSA|DSA|EdDSA|SM2)`)

// schemeFirstSignatureRe matches the "<scheme>-with-<digest>" signature names
// of the X.509 / OpenSSL object registry: "ecdsa-with-SHA1", "dsaWithSHA1",
// "dsa-with-sha1", "dsa_with_SHA256", "id-dsa-with-sha1",
// "ecdsa-with-Recommended". Input must be uppercase.
var schemeFirstSignatureRe = regexp.MustCompile(`^(?:ID[-_])?(ECDSA|DSA)[-_]?WITH[-_]?([A-Z0-9][A-Z0-9/_-]*)$`)

// resolveCompoundSignature maps a "<digest>with<scheme>" or
// "<scheme>-with-<digest>" name to the signature scheme's family. The first
// form starts with a hash, so without this the hash heuristic classified
// "SHA256withRSA" as a quantum-resistant SHA-256. brokenDigest is the display
// name of the digest when it is classically broken (MD2, MD4, MD5, SHA-0,
// SHA-1) and "" otherwise.
func resolveCompoundSignature(name, upper string) (family, brokenDigest string, ok bool) {
	if !strings.Contains(upper, "WITH") {
		return "", "", false
	}
	if m := schemeFirstSignatureRe.FindStringSubmatch(upper); m != nil {
		// OpenSSL's "dsaWithSHA1-old" is the same algorithm under its
		// pre-standard OIW OID.
		digest := strings.TrimSuffix(m[2], "-OLD")
		if digest == "SHA" {
			// "dsaWithSHA" (OIW 1.3.14.3.2.13) is DSA over the original SHA.
			return m[1], "SHA-0", true
		}
		return m[1], brokenSignatureDigest(digest), true
	}
	m := compoundSignatureRe.FindStringSubmatchIndex(name)
	if m == nil {
		return "", "", false
	}
	switch strings.ToUpper(name[m[2]:m[3]]) {
	case "RSAANDMGF1":
		family = "RSASSA-PSS"
	case "RSAENCRYPTION", "RSA":
		family = "RSASSA-PKCS1"
		if strings.Contains(upper[m[3]:], "PSS") {
			family = "RSASSA-PSS" // BouncyCastle "SHA256withRSA/PSS"
		}
	case "ECDSA":
		family = "ECDSA"
	case "DSA":
		family = "DSA"
	case "EDDSA":
		family = "EdDSA"
	case "SM2":
		family = "SM2"
	}
	return family, brokenSignatureDigest(upper[:m[0]]), true
}

// bareDigestPrefixes are the hash-family prefixes (uppercase) that mark a
// name as a plain message digest. MAC and KDF constructions (HMAC, HKDF,
// PBKDF2, ...) are deliberately absent: a MAC tagged "signature" (JWT HS256)
// is symmetric, not a key-determined public-key signature.
var bareDigestPrefixes = []string{"MD2", "MD4", "MD5", "RIPEMD", "WHIRLPOOL", "BLAKE", "SM3", "LSH", "HAS-160", "GOST R 34.11", "GOST3411", "STREEBOG"}

// signatureSchemeTokens are the scheme names whose presence means a name is
// more than a bare digest; such names are left to the family tables.
var signatureSchemeTokens = []string{"RSA", "DSA", "ECC", "ED25519", "ED448", "SM2", "MAC", "WITH"}

// bareSignatureDigest reports whether upper names nothing but a message
// digest ("SHA256", "SHA-512/256", "SHA3-384", "MD5"). broken is the display
// name of the digest when it is classically broken and "" otherwise. base is
// the extractBaseName result for the same name. Inputs must be uppercase /
// canonical as in classifyAlgorithm.
func bareSignatureDigest(upper, base string) (broken string, ok bool) {
	if pqcSafeFamilies[base] || preStandardPQC[base] || quantumVulnerableFamilies[base] {
		return "", false
	}
	for _, tok := range signatureSchemeTokens {
		if strings.Contains(upper, tok) {
			return "", false
		}
	}
	isDigest := false
	if rest, found := strings.CutPrefix(upper, "SHA"); found {
		// "SHA", "SHA1", "SHA-256", "SHA_384", "SHA3-256", "SHAKE128" — but
		// not an unrelated word that merely starts with the letters.
		isDigest = rest == "" || rest[0] == '-' || rest[0] == '_' ||
			(rest[0] >= '0' && rest[0] <= '9') || strings.HasPrefix(rest, "KE")
	} else {
		for _, p := range bareDigestPrefixes {
			if strings.HasPrefix(upper, p) {
				isDigest = true
				break
			}
		}
	}
	if !isDigest {
		return "", false
	}
	if b := brokenSignatureDigest(upper); b != "" {
		return b, true
	}
	if deprecatedAlgorithms[base] {
		return base, true
	}
	return "", true
}

// IsKeyDeterminedSignature reports whether a finding names only the message
// digest of a signature operation (name "SHA-256", primitive "signature"),
// so the signature scheme is decided by the signing key and is not known.
// Such a finding is a different asset from the hash of the same name.
func IsKeyDeterminedSignature(name, primitive string) bool {
	if normalizePrimitive(primitive) != "signature" {
		return false
	}
	name = strings.TrimSpace(name)
	upper := strings.ToUpper(name)
	if _, ok := goX509SignatureNames[upper]; ok {
		return false
	}
	_, ok := bareSignatureDigest(upper, extractBaseNameUpper(name, upper))
	return ok
}

// classifyDigestSignature classifies a signature finding that names only its
// digest. Every scheme the key can select (RSA, ECDSA, DSA, EdDSA) is
// classical, so the finding is quantum-vulnerable whichever it is; the
// target is the ML-DSA-65 floor used for signatures of unknown strength. A
// classically broken digest makes the signature forgeable today, like the
// compound "<digest>with<scheme>" names.
func classifyDigestSignature(digest, broken string) Classification {
	c := Classification{
		Risk:     RiskVulnerable,
		Severity: SeverityHigh,
		HNDLRisk: HNDLDeferred,
		Recommendation: "HNDL risk: DEFERRED — " + digest + " only selects the message digest of this signature; the signing key's type decides the scheme (RSA, ECDSA, DSA or EdDSA), and every one of them is classical and broken by Shor's algorithm. " +
			"Identify the key type, then migrate the signature to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205). Only future signatures are at risk (past signatures remain valid).",
		TargetAlgorithm: "ML-DSA-65",
		TargetStandard:  "FIPS 204",
	}
	if broken != "" {
		c.Risk = RiskDeprecated
		c.Severity = SeverityCritical
		c.Recommendation = "The " + broken + " digest in this signature is classically broken (collisions): signatures over it can be forged today. Re-sign with SHA-256 or stronger now. " + c.Recommendation
	}
	return c
}

// brokenSignatureDigest returns the display name of the digest part of a
// compound signature name when collisions for it are practical or known —
// "MD2", "MD4", "MD5", "SHA-1" — and "" for every other digest. A bare "SHA"
// is SHA-1 (the JCA "SHAwithDSA" alias). Input must be uppercase.
func brokenSignatureDigest(digest string) string {
	switch strings.Trim(digest, "-_ ") {
	case "MD2":
		return "MD2"
	case "MD4":
		return "MD4"
	case "MD5":
		return "MD5"
	case "SHA1", "SHA-1", "SHA_1", "SHA":
		return "SHA-1"
	}
	return ""
}

// goX509Signature is the resolution of one exact-match signature name.
type goX509Signature struct {
	family       string // key of quantumVulnerableFamilies / migrationTargets
	brokenDigest string // display name of a classically broken digest, or ""
}

// goX509SignatureNames maps the names Go's x509.SignatureAlgorithm.String()
// produces (uppercased) to their signature family. tls-probe and keyfile put
// these on certificate-signature findings. They lead with the digest
// ("SHA256-RSA"), so the family prefix scan cannot reach them: the SHA-2
// names fell through to "unrecognized signature algorithm" with no migration
// target, and the MD5 / SHA-1 names were reported as a bare hash to be
// replaced with SHA-256. "ED25519" needs no entry — it is the family name.
var goX509SignatureNames = map[string]goX509Signature{
	"MD2-RSA":       {"RSASSA-PKCS1", "MD2"},
	"MD5-RSA":       {"RSASSA-PKCS1", "MD5"},
	"SHA1-RSA":      {"RSASSA-PKCS1", "SHA-1"},
	"SHA256-RSA":    {"RSASSA-PKCS1", ""},
	"SHA384-RSA":    {"RSASSA-PKCS1", ""},
	"SHA512-RSA":    {"RSASSA-PKCS1", ""},
	"SHA256-RSAPSS": {"RSASSA-PSS", ""},
	"SHA384-RSAPSS": {"RSASSA-PSS", ""},
	"SHA512-RSAPSS": {"RSASSA-PSS", ""},
	"DSA-SHA1":      {"DSA", "SHA-1"},
	"DSA-SHA256":    {"DSA", ""},
	"ECDSA-SHA1":    {"ECDSA", "SHA-1"},
	"ECDSA-SHA256":  {"ECDSA", ""},
	"ECDSA-SHA384":  {"ECDSA", ""},
	"ECDSA-SHA512":  {"ECDSA", ""},

	// OpenSSL short names (and Node's crypto.createSign spellings) for the
	// same RSA signatures, scheme first. "DSA-SHA1" above is also OpenSSL's
	// spelling. As a bare prefix match these resolved to RSA with whatever
	// primitive the engine tagged, and the broken digest went unreported.
	"RSA-MD2":    {"RSASSA-PKCS1", "MD2"},
	"RSA-MD4":    {"RSASSA-PKCS1", "MD4"},
	"RSA-MD5":    {"RSASSA-PKCS1", "MD5"},
	"RSA-SHA1":   {"RSASSA-PKCS1", "SHA-1"},
	"RSA-SHA1-2": {"RSASSA-PKCS1", "SHA-1"}, // sha1WithRSA, OIW 1.3.14.3.2.29
	"RSA-SHA224": {"RSASSA-PKCS1", ""},
	"RSA-SHA256": {"RSASSA-PKCS1", ""},
	"RSA-SHA384": {"RSASSA-PKCS1", ""},
	"RSA-SHA512": {"RSASSA-PKCS1", ""},
}

// weakSSHKex describes an SSH key-exchange method that is broken or
// disallowed today, independent of any quantum computer.
type weakSSHKex struct {
	family   string   // underlying key-establishment family
	bits     int      // group / modulus size, 0 when negotiated
	severity Severity // critical when the group itself is breakable
	why      string
}

var (
	sshKexGroup1 = weakSSHKex{"DH", 1024, SeverityCritical,
		"uses the 1024-bit Oakley group 2 with a SHA-1 exchange hash: a 1024-bit group is within reach of a precomputation attack (Logjam), and it is SHOULD NOT in RFC 9142 and removed from OpenSSH defaults"}
	sshKexRSA1024 = weakSSHKex{"RSAES-PKCS1", 1024, SeverityCritical,
		"transports the session secret under a 1024-bit RSA key with a SHA-1 exchange hash (RFC 4432): 1024-bit RSA is classically breakable, and it is MUST NOT in RFC 9142"}
	sshKexGexSHA1 = weakSSHKex{"DH", 0, SeverityHigh,
		"uses a SHA-1 exchange hash, which is collision-broken (handshake transcript collisions), and may negotiate a group below 2048 bits: it is SHOULD NOT in RFC 9142"}
	sshKexGroup14SHA1 = weakSSHKex{"DH", 2048, SeverityHigh,
		"uses a SHA-1 exchange hash, which is collision-broken (handshake transcript collisions): RFC 9142 keeps it only as a MAY for legacy interoperability, and OpenSSH has removed it from its defaults"}
)

// resolveWeakSSHKex recognises the SSH key-exchange methods whose group size
// or SHA-1 exchange hash makes them weak today (RFC 9142): the group1,
// group14-sha1 and group-exchange-sha1 Diffie-Hellman methods, their GSS-API
// forms (RFC 8732, "gss-<method>-<base64 mechanism OID>") and the RFC 4432
// "rsa1024-sha1". The SHA-2 methods (group14-sha256, group16/18-sha512,
// group-exchange-sha256, rsa2048-sha256) are not matched. Input must be
// uppercase.
func resolveWeakSSHKex(upper string) (weakSSHKex, bool) {
	switch upper {
	case "DIFFIE-HELLMAN-GROUP1-SHA1":
		return sshKexGroup1, true
	case "DIFFIE-HELLMAN-GROUP14-SHA1":
		return sshKexGroup14SHA1, true
	case "DIFFIE-HELLMAN-GROUP-EXCHANGE-SHA1":
		return sshKexGexSHA1, true
	case "RSA1024-SHA1":
		return sshKexRSA1024, true
	}
	switch {
	case strings.HasPrefix(upper, "GSS-GROUP1-SHA1-"):
		return sshKexGroup1, true
	case strings.HasPrefix(upper, "GSS-GROUP14-SHA1-"):
		return sshKexGroup14SHA1, true
	case strings.HasPrefix(upper, "GSS-GEX-SHA1-"):
		return sshKexGexSHA1, true
	}
	return weakSSHKex{}, false
}

// classifyWeakSSHKex rates a weak SSH key exchange as deprecated (classically
// broken). It is still a classical key exchange, so it keeps the
// HNDL-immediate tag and the ML-KEM target of its family.
func classifyWeakSSHKex(k weakSSHKex) Classification {
	c := classifyVulnerable(k.family, "key-agree", k.bits)
	c.Risk = RiskDeprecated
	c.Severity = k.severity
	c.Recommendation = "This SSH key exchange " + k.why + ". Disable it now. Like every classical key exchange it is also HNDL-exposed: migrate to a hybrid ML-KEM method (mlkem768x25519-sha256; FIPS 203)."
	return c
}
