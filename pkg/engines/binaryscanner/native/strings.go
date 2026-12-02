package native

import (
	"bytes"
	"regexp"
	"strconv"
)

// StringMatch records string evidence for a cryptographic capability found
// in a binary's data: either a post-quantum algorithm name or an embedded
// library version string.
type StringMatch struct {
	// Algorithm is the canonical algorithm name the string is evidence for.
	// Empty for a pure library-version match.
	Algorithm string
	// Primitive is the primitive class of Algorithm ("kem", "signature").
	Primitive string
	// Evidence is the literal string that matched (e.g. "ML-KEM-768",
	// "OpenSSL 3.5.0").
	Evidence string
	// Library and Version are set for library version strings
	// (Library "OpenSSL", Version "3.0.13").
	Library string
	Version string
}

// pqcString maps a literal found in binary data to the algorithm it names.
type pqcString struct {
	needle    []byte
	algorithm string
	primitive string
}

// pqcStrings are the post-quantum algorithm identifiers searched for in
// binary data. Libraries that select algorithms by name at run time
// (OpenSSL 3.5+ EVP_PKEY_CTX_new_from_name, liboqs OQS_KEM_new, TLS group
// lists, SSH KEX lists) necessarily embed these names, so their presence is
// the evidence that a generic API symbol cannot give. Matching is
// case-sensitive on the exact spellings the libraries use.
var pqcStrings = []pqcString{
	// FIPS 203 ML-KEM: OpenSSL/liboqs spelling, then the BoringSSL/AWS-LC
	// and TLS-group spelling without hyphens.
	{[]byte("ML-KEM-512"), "ML-KEM-512", "kem"},
	{[]byte("ML-KEM-768"), "ML-KEM-768", "kem"},
	{[]byte("ML-KEM-1024"), "ML-KEM-1024", "kem"},
	{[]byte("MLKEM512"), "ML-KEM-512", "kem"},
	{[]byte("MLKEM768"), "ML-KEM-768", "kem"},
	{[]byte("MLKEM1024"), "ML-KEM-1024", "kem"},
	// FIPS 204 ML-DSA.
	{[]byte("ML-DSA-44"), "ML-DSA-44", "signature"},
	{[]byte("ML-DSA-65"), "ML-DSA-65", "signature"},
	{[]byte("ML-DSA-87"), "ML-DSA-87", "signature"},
	{[]byte("MLDSA44"), "ML-DSA-44", "signature"},
	{[]byte("MLDSA65"), "ML-DSA-65", "signature"},
	{[]byte("MLDSA87"), "ML-DSA-87", "signature"},
	// FIPS 205 SLH-DSA: any parameter set.
	{[]byte("SLH-DSA-"), "SLH-DSA", "signature"},
	// Hybrid TLS 1.3 groups.
	{[]byte("X25519MLKEM768"), "X25519MLKEM768", "kem"},
	{[]byte("SecP256r1MLKEM768"), "SecP256r1MLKEM768", "kem"},
	{[]byte("SecP384r1MLKEM1024"), "SecP384r1MLKEM1024", "kem"},
	// Hybrid SSH key-exchange methods (OpenSSH; RFC 10042 per the
	// research notes, formerly draft-ietf-sshm-mlkem-hybrid-kex).
	{[]byte("mlkem768x25519-sha256"), "mlkem768x25519", "kem"},
	{[]byte("mlkem768nistp256-sha256"), "mlkem768nistp256", "kem"},
	{[]byte("mlkem1024nistp384-sha384"), "mlkem1024nistp384", "kem"},
	{[]byte("sntrup761x25519-sha512"), "sntrup761x25519", "kem"},
}

// opensslVersionRE matches the version banner every OpenSSL libcrypto embeds
// (OPENSSL_VERSION_TEXT, e.g. "OpenSSL 3.0.13 30 Jan 2024"), and that
// applications embed when they print the version they were built against.
//
// The banner is "OpenSSL <version> <release date>". A release (including
// an alpha or beta) carries a "D Mon YYYY" date; a development build has a
// pre-release suffix and either no date or the "xx XXX xxxx" placeholder.
// Requiring one of those shapes keeps a version merely named in a message
// ("requires OpenSSL 3.5.0 or later") or BoringSSL's compatibility string
// ("OpenSSL 1.1.1 (compatible; BoringSSL)") from being taken for the
// banner of the linked library.
var opensslVersionRE = regexp.MustCompile(
	`OpenSSL (\d{1,2})\.(\d{1,2})\.(\d{1,3})[a-z]{0,2}` +
		`(?:(?:-[0-9A-Za-z]+)? +\d{1,2} [A-Z][a-z]{2} \d{4}` +
		`|-[0-9A-Za-z]+ *(?:xx XXX xxxx)?(?:\x00|$))`)

// opensslPQCAlgorithms are the algorithm families OpenSSL provides natively
// from 3.5.0 on (ML-KEM, ML-DSA and SLH-DSA in the default provider).
var opensslPQCAlgorithms = []pqcString{
	{nil, "ML-KEM", "kem"},
	{nil, "ML-DSA", "signature"},
	{nil, "SLH-DSA", "signature"},
}

// maxStringEvidenceLen bounds the length of any string the scanner looks
// for; chunked scans overlap by at least this many bytes.
const maxStringEvidenceLen = 48

// stringScanner accumulates string evidence across chunks of binary data.
type stringScanner struct {
	seenAlg     map[string]struct{}
	matches     []StringMatch
	versionSeen bool
}

func newStringScanner() *stringScanner {
	return &stringScanner{seenAlg: make(map[string]struct{})}
}

// scan searches chunk for PQC algorithm names and an OpenSSL version banner.
func (ss *stringScanner) scan(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	for _, ps := range pqcStrings {
		if _, ok := ss.seenAlg[ps.algorithm]; ok {
			continue
		}
		if !bytes.Contains(chunk, ps.needle) {
			continue
		}
		ss.addAlgorithm(ps.algorithm, ps.primitive, string(ps.needle))
	}

	if ss.versionSeen {
		return
	}
	// Cheap pre-filter before running the regexp over the chunk.
	if !bytes.Contains(chunk, []byte("OpenSSL ")) {
		return
	}
	m := opensslVersionRE.FindSubmatch(chunk)
	if m == nil {
		return
	}
	ss.versionSeen = true
	major, _ := strconv.Atoi(string(m[1]))
	minor, _ := strconv.Atoi(string(m[2]))
	version := string(m[1]) + "." + string(m[2]) + "." + string(m[3])
	banner := "OpenSSL " + version
	ss.matches = append(ss.matches, StringMatch{
		Evidence: banner,
		Library:  "OpenSSL",
		Version:  version,
	})
	if opensslHasNativePQC(major, minor) {
		for _, a := range opensslPQCAlgorithms {
			if _, ok := ss.seenAlg[a.algorithm]; ok {
				continue
			}
			ss.addAlgorithm(a.algorithm, a.primitive, banner)
		}
	}
}

func (ss *stringScanner) addAlgorithm(algorithm, primitive, evidence string) {
	ss.seenAlg[algorithm] = struct{}{}
	ss.matches = append(ss.matches, StringMatch{
		Algorithm: algorithm,
		Primitive: primitive,
		Evidence:  evidence,
	})
}

// opensslHasNativePQC reports whether an OpenSSL release ships ML-KEM,
// ML-DSA and SLH-DSA in its default provider: 3.5.0 and later.
func opensslHasNativePQC(major, minor int) bool {
	return major > 3 || (major == 3 && minor >= 5)
}

// ScanStrings searches data for string evidence of cryptographic
// capability: post-quantum algorithm names and the OpenSSL version banner.
func ScanStrings(data []byte) []StringMatch {
	ss := newStringScanner()
	ss.scan(data)
	return ss.matches
}
