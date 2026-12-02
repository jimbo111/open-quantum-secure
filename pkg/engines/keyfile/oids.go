package keyfile

import (
	"encoding/asn1"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// Key-algorithm OIDs.
//
// crypto/x509 only understands RSA, ECDSA, Ed25519 and X25519 keys. For
// every other AlgorithmIdentifier — in a PKCS#8 PrivateKeyInfo, a
// SubjectPublicKeyInfo or a certificate — the OID is resolved here so that a
// committed ML-DSA private key or an ML-KEM certificate is inventoried
// instead of silently dropped.

// keyAlg is an algorithm resolved from a key AlgorithmIdentifier OID.
type keyAlg struct {
	name      string
	primitive string
}

// pqcKEMKeyOIDs are the ML-KEM public-key OIDs (FIPS 203; X.509 use in
// RFC 9935), NIST CSOR arc 2.16.840.1.101.3.4.4.
//
// TODO: switch to quantum.LookupPQCPublicKeyAlgName once pkg/quantum exports
// a KEM/SPKI OID table, and drop this map.
var pqcKEMKeyOIDs = map[string]string{
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

// classicalKeyOIDs are classical key OIDs that crypto/x509 either cannot
// parse at all (DSA, DH, RSASSA-PSS, Ed448, X448) or that are needed when
// only the AlgorithmIdentifier is readable.
var classicalKeyOIDs = map[string]keyAlg{
	"1.2.840.113549.1.1.1":  {"RSA", "asymmetric"},    // rsaEncryption (RFC 8017)
	"1.2.840.113549.1.1.10": {"RSA", "signature"},     // id-RSASSA-PSS (RFC 4055)
	"1.2.840.10040.4.1":     {"DSA", "signature"},     // id-dsa (RFC 3279)
	"1.2.840.10045.2.1":     {"ECDSA", "signature"},   // id-ecPublicKey (RFC 5480)
	"1.2.840.113549.1.3.1":  {"DH", "key-agree"},      // dhKeyAgreement (PKCS #3)
	"1.2.840.10046.2.1":     {"DH", "key-agree"},      // dhpublicnumber (RFC 3279)
	"1.3.101.110":           {"X25519", "key-agree"},  // RFC 8410
	"1.3.101.111":           {"X448", "key-agree"},    // RFC 8410
	"1.3.101.112":           {"Ed25519", "signature"}, // RFC 8410
	"1.3.101.113":           {"Ed448", "signature"},   // RFC 8410
}

// Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs, arc 1.3.6.1.5.5.7.6)
// and X-Wing key OIDs are deliberately not listed: their assignments could
// not be checked against a primary source. Such keys still produce a
// finding, carrying the raw OID and no algorithm.

// keyAlgFromOID resolves a key AlgorithmIdentifier OID. PQC signature OIDs
// (ML-DSA, SLH-DSA) come from pkg/quantum's table, which is shared with the
// TLS and CT engines.
func keyAlgFromOID(oid asn1.ObjectIdentifier) (keyAlg, bool) {
	s := oid.String()
	if short := quantum.LookupPQCSigAlgName(s); short != "" {
		return keyAlg{canonicalPQCName(short), "signature"}, true
	}
	if name, ok := pqcKEMKeyOIDs[s]; ok {
		return keyAlg{name, "kem"}, true
	}
	a, ok := classicalKeyOIDs[s]
	return a, ok
}

// canonicalPQCName turns pkg/quantum's short OID-derived names into the
// FIPS spellings used everywhere else in findings: "mldsa65" → "ML-DSA-65",
// "slhdsa-sha2-128s" → "SLH-DSA-SHA2-128s". Names of any other shape are
// returned unchanged.
func canonicalPQCName(short string) string {
	switch {
	case strings.HasPrefix(short, "mldsa") && len(short) == len("mldsa")+2:
		return "ML-DSA-" + short[len("mldsa"):]
	case strings.HasPrefix(short, "slhdsa-"):
		parts := strings.Split(short[len("slhdsa-"):], "-")
		if len(parts) == 2 {
			return "SLH-DSA-" + strings.ToUpper(parts[0]) + "-" + parts[1]
		}
	}
	return short
}
