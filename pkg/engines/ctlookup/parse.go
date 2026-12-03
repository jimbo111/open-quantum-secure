package ctlookup

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// crtShEntry is a single JSON record from the crt.sh search API
// (https://crt.sh/?q=<hostname>&output=json).
type crtShEntry struct {
	IssuerCAID     int    `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// certRecord holds normalised metadata for one certificate.
type certRecord struct {
	Serial          string
	NotBefore       time.Time
	NotAfter        time.Time
	IssuerName      string
	CommonName      string
	NameValue       string
	SigAlgorithm    string // name compatible with quantum.ClassifyAlgorithm: the family ("RSA", "ECDSA"), or a digest-qualified name when the digest is broken ("SHA1-RSA", "md2WithRSAEncryption")
	PubKeyAlgorithm string // same family; may differ from SigAlgorithm for cross-signed certs
	PubKeySize      int    // bits; 0 when unavailable
	PubKeyCurve     string // curve name for ECDSA (e.g. "P-256"); empty otherwise
	CertID          int64  // crt.sh internal cert ID
}

// parseCrtShJSON decodes a crt.sh JSON response body into crtShEntry records.
// An empty body or null JSON array yields nil without error.
func parseCrtShJSON(data []byte) ([]crtShEntry, error) {
	entries, _, err := decodeCrtShJSON(strings.NewReader(string(data)))
	return entries, err
}

// decodeCrtShJSON streams a crt.sh JSON array from r one element at a time,
// so the response is never held in memory as a single buffer and a body that
// is cut short still yields the entries that arrived intact.
//
// truncated is true when the array was not terminated (short read, size cap,
// dropped connection) but at least one entry was decoded; those entries are
// returned with a nil error. A body that is not a JSON array, or that fails
// before any entry is decoded, is an error.
func decodeCrtShJSON(r io.Reader) (entries []crtShEntry, truncated bool, err error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil, false, nil // empty body
	}
	if err != nil {
		return nil, false, fmt.Errorf("ctlookup: parse crt.sh JSON: %w", err)
	}
	if tok == nil {
		return nil, false, nil // JSON null
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, false, fmt.Errorf("ctlookup: parse crt.sh JSON: expected an array, got %v", tok)
	}
	for dec.More() {
		var e crtShEntry
		if err := dec.Decode(&e); err != nil {
			if len(entries) > 0 {
				return entries, true, nil
			}
			return nil, false, fmt.Errorf("ctlookup: parse crt.sh JSON: %w", err)
		}
		entries = append(entries, e)
	}
	if _, err := dec.Token(); err != nil { // closing ']'
		if len(entries) > 0 {
			return entries, true, nil
		}
		return nil, false, fmt.Errorf("ctlookup: parse crt.sh JSON: %w", err)
	}
	return entries, false, nil
}

// maxCertsPerIssuer bounds how many of the selected certificates may come
// from one issuing CA. Certificates from the same CA for the same hostname
// almost always share algorithms, so spending the whole DER budget on one
// issuer hides a second CA (for example an ECDSA and an RSA chain served
// side by side).
const maxCertsPerIssuer = 2

// selectEntries returns up to limit entries to fetch as DER: newest first
// (NotBefore, then crt.sh ID, descending), at most maxCertsPerIssuer per
// distinct issuer. crt.sh does not guarantee any response order, so taking
// the first N as returned could pick arbitrary, older certificates.
func selectEntries(entries []crtShEntry, limit int) []crtShEntry {
	if len(entries) == 0 || limit <= 0 {
		return nil
	}
	sorted := make([]crtShEntry, len(entries))
	copy(sorted, entries)
	notBefore := make(map[int64]time.Time, len(sorted))
	for _, e := range sorted {
		if _, ok := notBefore[e.ID]; !ok {
			notBefore[e.ID] = parseTime(e.NotBefore)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		ti, tj := notBefore[sorted[i].ID], notBefore[sorted[j].ID]
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return sorted[i].ID > sorted[j].ID
	})

	type issuerKey struct {
		id   int
		name string
	}
	perIssuer := make(map[issuerKey]int)
	seenID := make(map[int64]bool)
	var out []crtShEntry
	for _, e := range sorted {
		if len(out) >= limit {
			break
		}
		if seenID[e.ID] {
			continue
		}
		k := issuerKey{id: e.IssuerCAID}
		if e.IssuerCAID == 0 {
			k.name = e.IssuerName
		}
		// An entry with no issuer information cannot be grouped; do not let
		// such entries crowd each other out.
		if k.id != 0 || k.name != "" {
			if perIssuer[k] >= maxCertsPerIssuer {
				continue
			}
			perIssuer[k]++
		}
		seenID[e.ID] = true
		out = append(out, e)
	}
	return out
}

// crtShTimeLayouts lists timestamp formats used by crt.sh, in preference order.
var crtShTimeLayouts = []string{
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05.999",
	"2006-01-02 15:04:05",
	"2006-01-02",
}

func parseTime(s string) time.Time {
	for _, l := range crtShTimeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// entryToRecord converts a crtShEntry (no DER cert) into a partial certRecord.
// SigAlgorithm and PubKey fields are empty until enriched by x509ToRecord.
func entryToRecord(e crtShEntry) certRecord {
	return certRecord{
		Serial:     e.SerialNumber,
		NotBefore:  parseTime(e.NotBefore),
		NotAfter:   parseTime(e.NotAfter),
		IssuerName: e.IssuerName,
		CommonName: e.CommonName,
		NameValue:  e.NameValue,
		CertID:     e.ID,
	}
}

// x509ToRecord extracts algorithm metadata from a parsed x509 certificate.
// It is authoritative: when a DER cert is available it is always preferred over
// the partial JSON-only entryToRecord.
func x509ToRecord(cert *x509.Certificate) certRecord {
	rec := certRecord{
		Serial:     strings.ToUpper(cert.SerialNumber.Text(16)),
		NotBefore:  cert.NotBefore,
		NotAfter:   cert.NotAfter,
		IssuerName: cert.Issuer.String(),
		CommonName: cert.Subject.CommonName,
		NameValue:  cert.Subject.CommonName,
	}
	rec.SigAlgorithm = sigAlgoName(cert.SignatureAlgorithm)
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		// crypto/x509 has no constant for ML-DSA, SLH-DSA or other algorithms
		// it cannot verify; String() would yield "0". Name it from the OID.
		rec.SigAlgorithm = sigAlgorithmNameFromOID(tbsSignatureOID(cert.RawTBSCertificate))
	}
	rec.PubKeyAlgorithm, rec.PubKeySize, rec.PubKeyCurve = pubKeyDetails(cert.PublicKey)
	if rec.PubKeyAlgorithm == "unknown" {
		rec.PubKeyAlgorithm = algorithmNameFromOID(spkiAlgorithmOID(cert.RawSubjectPublicKeyInfo))
	}
	return rec
}

// tbsSignatureOID returns the dotted OID of the TBSCertificate.signature
// AlgorithmIdentifier, or "" when the structure cannot be decoded.
func tbsSignatureOID(rawTBS []byte) string {
	return tbsSignatureOIDManual(rawTBS)
}

// tbsSignatureOIDManual walks the TBSCertificate SEQUENCE element by element:
// [0] version (optional), serialNumber, then the signature AlgorithmIdentifier.
func tbsSignatureOIDManual(rawTBS []byte) string {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(rawTBS, &seq); err != nil || seq.Tag != asn1.TagSequence {
		return ""
	}
	rest := seq.Bytes
	var el asn1.RawValue
	var err error
	if rest, err = asn1.Unmarshal(rest, &el); err != nil {
		return ""
	}
	if el.Class == asn1.ClassContextSpecific && el.Tag == 0 { // explicit version
		if rest, err = asn1.Unmarshal(rest, &el); err != nil { // serialNumber
			return ""
		}
	}
	var alg pkix.AlgorithmIdentifier
	if _, err = asn1.Unmarshal(rest, &alg); err != nil || len(alg.Algorithm) == 0 {
		return ""
	}
	return alg.Algorithm.String()
}

// spkiAlgorithmOID returns the dotted algorithm OID of a DER-encoded
// SubjectPublicKeyInfo, or "" when it cannot be decoded.
func spkiAlgorithmOID(rawSPKI []byte) string {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(rawSPKI, &spki); err != nil || len(spki.Algorithm.Algorithm) == 0 {
		return ""
	}
	return spki.Algorithm.Algorithm.String()
}

// classicalOIDNames covers algorithm OIDs that crypto/x509 can leave
// unresolved (for example RSASSA-PSS with parameters it does not accept, or
// key-agreement keys in a certificate) but that are well-known classical
// algorithms. Longest-prefix entries end in "." and match a whole arc.
var classicalOIDNames = []struct{ oid, name string }{
	{"1.2.840.113549.1.1.", "RSA"}, // PKCS #1 arc: rsaEncryption, *WithRSA, RSASSA-PSS
	{"1.2.840.10045.2.1", "ECDSA"}, // id-ecPublicKey
	{"1.2.840.10045.4.", "ECDSA"},  // ecdsa-with-*
	{"1.2.840.10040.4.", "DSA"},    // id-dsa, dsa-with-sha1
	{"2.16.840.1.101.3.4.3.1", "DSA"},
	{"2.16.840.1.101.3.4.3.2", "DSA"},
	{"1.3.101.110", "X25519"},
	{"1.3.101.111", "X448"},
	{"1.3.101.112", "Ed25519"},
	{"1.3.101.113", "Ed448"},
}

// mlkemOIDNames are the id-alg-ml-kem-* SPKI OIDs (NIST CSOR kems arc,
// profiled for X.509 by RFC 9935).
var mlkemOIDNames = map[string]string{
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

// algorithmNameFromOID maps a dotted algorithm OID to a name the quantum
// classifier understands. PQC signature OIDs go through
// quantum.LookupPQCSigAlgName. An OID with no known name is returned as the
// dotted string itself, so the finding shows exactly what the certificate
// carries rather than a meaningless "0" or "unknown". An empty OID yields "".
func algorithmNameFromOID(oid string) string {
	if oid == "" {
		return ""
	}
	if name := quantum.LookupPQCSigAlgName(oid); name != "" {
		return canonicalPQCSigName(name)
	}
	if name, ok := mlkemOIDNames[oid]; ok {
		return name
	}
	for _, c := range classicalOIDNames {
		if oid == c.oid || (strings.HasSuffix(c.oid, ".") && strings.HasPrefix(oid, c.oid)) {
			return c.name
		}
	}
	return oid
}

// canonicalPQCSigName turns the compact registry spelling ("mldsa65",
// "slhdsa-sha2-128s") into the FIPS 204/205 parameter-set name
// ("ML-DSA-65", "SLH-DSA-SHA2-128s").
func canonicalPQCSigName(name string) string {
	switch {
	case strings.HasPrefix(name, "mldsa"):
		return "ML-DSA-" + strings.TrimPrefix(name, "mldsa")
	case strings.HasPrefix(name, "slhdsa-"):
		parts := strings.SplitN(strings.TrimPrefix(name, "slhdsa-"), "-", 2)
		if len(parts) == 2 {
			return "SLH-DSA-" + strings.ToUpper(parts[0]) + "-" + parts[1]
		}
	}
	return name
}

// isDottedOID reports whether name is a bare dotted OID, i.e. an algorithm
// that algorithmNameFromOID could not name.
func isDottedOID(name string) bool {
	if name == "" || !strings.Contains(name, ".") {
		return false
	}
	for _, r := range name {
		if r != '.' && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// sigAlgorithmNameFromOID names a certificate signature algorithm from its
// OID. It is algorithmNameFromOID, except that a signature over a classically
// broken digest (md2/md4WithRSAEncryption, which crypto/x509 does not parse,
// and the OIW md5WithRSA / dsaWithSHA forms) keeps its X.509 object name:
// the bare family would hide that the certificate is forgeable today.
func sigAlgorithmNameFromOID(oid string) string {
	if name := quantum.LookupClassicalSigAlgName(oid); quantum.BrokenSignatureDigest(name) != "" {
		return name
	}
	return algorithmNameFromOID(oid)
}

// sigAlgoName maps an x509.SignatureAlgorithm to a name recognised by
// quantum.ClassifyAlgorithm. A signature over a sound digest is reported as
// its family ("RSA", "ECDSA", "Ed25519"). One over a classically broken
// digest (MD2, MD5, SHA-1) keeps Go's digest-qualified spelling ("MD5-RSA",
// "SHA1-RSA", "ECDSA-SHA1", "DSA-SHA1"), which the classifier rates
// deprecated rather than merely quantum-vulnerable.
func sigAlgoName(alg x509.SignatureAlgorithm) string {
	full := alg.String()
	if alg == x509.MD2WithRSA {
		full = "MD2-RSA" // Go has the constant but no name for it
	}
	if quantum.BrokenSignatureDigest(full) != "" {
		return full
	}
	switch alg {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return "RSA"
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return "ECDSA"
	case x509.PureEd25519:
		return "Ed25519"
	case x509.DSAWithSHA256:
		return "DSA"
	default:
		return full
	}
}

// pubKeyDetails returns the algorithm family name, key size in bits, and curve
// name (ECDSA only) for a certificate public key.
func pubKeyDetails(pub interface{}) (algo string, bits int, curve string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize, k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519", 256, ""
	default:
		return "unknown", 0, ""
	}
}
