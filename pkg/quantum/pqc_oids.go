package quantum

import "strings"

// pqcSigAlgOIDs maps PQC signature algorithm OIDs (dotted notation) to the
// name used for finding classification. Every name here classifies as
// quantum-safe through ClassifyAlgorithm.
//
// Sources:
//   - 2.16.840.1.101.3.4.3.17–.31: NIST CSOR sigAlgs arc; X.509 use in
//     RFC 9881 (ML-DSA; CMS in RFC 9882) and RFC 9909 (SLH-DSA).
//   - .32–.34: HashML-DSA, id-hash-ml-dsa-{44,65,87}-with-sha512 (NIST CSOR).
//   - .35–.46: HashSLH-DSA, id-hash-slh-dsa-* (NIST CSOR, reproduced in the
//     RFC 9909 ASN.1 module).
var pqcSigAlgOIDs = map[string]string{
	// ML-DSA (FIPS 204) – id-ml-dsa-44/65/87
	"2.16.840.1.101.3.4.3.17": "mldsa44",
	"2.16.840.1.101.3.4.3.18": "mldsa65",
	"2.16.840.1.101.3.4.3.19": "mldsa87",
	// SLH-DSA SHA-2 (FIPS 205) – id-slh-dsa-sha2-*
	"2.16.840.1.101.3.4.3.20": "slhdsa-sha2-128s",
	"2.16.840.1.101.3.4.3.21": "slhdsa-sha2-128f",
	"2.16.840.1.101.3.4.3.22": "slhdsa-sha2-192s",
	"2.16.840.1.101.3.4.3.23": "slhdsa-sha2-192f",
	"2.16.840.1.101.3.4.3.24": "slhdsa-sha2-256s",
	"2.16.840.1.101.3.4.3.25": "slhdsa-sha2-256f",
	// SLH-DSA SHAKE (FIPS 205) – id-slh-dsa-shake-*
	"2.16.840.1.101.3.4.3.26": "slhdsa-shake-128s",
	"2.16.840.1.101.3.4.3.27": "slhdsa-shake-128f",
	"2.16.840.1.101.3.4.3.28": "slhdsa-shake-192s",
	"2.16.840.1.101.3.4.3.29": "slhdsa-shake-192f",
	"2.16.840.1.101.3.4.3.30": "slhdsa-shake-256s",
	"2.16.840.1.101.3.4.3.31": "slhdsa-shake-256f",
	// HashML-DSA (FIPS 204 pre-hash mode) – id-hash-ml-dsa-*-with-sha512.
	// NIST registered a single (SHA-512) pre-hash per parameter set.
	"2.16.840.1.101.3.4.3.32": "hash-mldsa44-sha512",
	"2.16.840.1.101.3.4.3.33": "hash-mldsa65-sha512",
	"2.16.840.1.101.3.4.3.34": "hash-mldsa87-sha512",
	// HashSLH-DSA (FIPS 205 pre-hash mode) – id-hash-slh-dsa-*-with-*.
	// The pre-hash is SHA-256 / SHAKE128 for the 128-bit sets and
	// SHA-512 / SHAKE256 for the 192- and 256-bit sets.
	"2.16.840.1.101.3.4.3.35": "hash-slhdsa-sha2-128s",
	"2.16.840.1.101.3.4.3.36": "hash-slhdsa-sha2-128f",
	"2.16.840.1.101.3.4.3.37": "hash-slhdsa-sha2-192s",
	"2.16.840.1.101.3.4.3.38": "hash-slhdsa-sha2-192f",
	"2.16.840.1.101.3.4.3.39": "hash-slhdsa-sha2-256s",
	"2.16.840.1.101.3.4.3.40": "hash-slhdsa-sha2-256f",
	"2.16.840.1.101.3.4.3.41": "hash-slhdsa-shake-128s",
	"2.16.840.1.101.3.4.3.42": "hash-slhdsa-shake-128f",
	"2.16.840.1.101.3.4.3.43": "hash-slhdsa-shake-192s",
	"2.16.840.1.101.3.4.3.44": "hash-slhdsa-shake-192f",
	"2.16.840.1.101.3.4.3.45": "hash-slhdsa-shake-256s",
	"2.16.840.1.101.3.4.3.46": "hash-slhdsa-shake-256f",
}

// compositeMLDSAArc is the PKIX algorithms arc (id-pkix 6) under which the
// composite ML-DSA identifiers are assigned.
const compositeMLDSAArc = "1.3.6.1.5.5.7.6."

// compositeSigAlgOIDs maps composite ML-DSA signature OIDs (ML-DSA paired
// with a classical RSA / ECDSA / EdDSA signature) to their names without the
// "id-" prefix. The names start with "MLDSA44/65/87", which is what makes
// them classify as quantum-safe: a composite stays unforgeable while either
// component is unbroken.
//
// Source: draft-ietf-lamps-pq-composite-sigs (draft -19, submitted to the
// IESG as Proposed Standard). The same identifiers are reproduced in
// RFC 10082 (Composite ML-DSA in CMS, November 2026). Whether the base
// specification itself has an RFC number yet could not be confirmed, so
// these are reported as MaturityStandardizing rather than final. Values 37–40,
// 48, 50 and 54 were cross-checked against published text; the remaining
// rows were filled in from the same table without a reachable primary
// source and should be rechecked against the base specification.
var compositeSigAlgOIDs = map[string]string{
	"1.3.6.1.5.5.7.6.37": "MLDSA44-RSA2048-PSS-SHA256",
	"1.3.6.1.5.5.7.6.38": "MLDSA44-RSA2048-PKCS15-SHA256",
	"1.3.6.1.5.5.7.6.39": "MLDSA44-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.40": "MLDSA44-ECDSA-P256-SHA256",
	"1.3.6.1.5.5.7.6.41": "MLDSA65-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.42": "MLDSA65-RSA3072-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.43": "MLDSA65-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.44": "MLDSA65-RSA4096-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.45": "MLDSA65-ECDSA-P256-SHA512",
	"1.3.6.1.5.5.7.6.46": "MLDSA65-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.47": "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
	"1.3.6.1.5.5.7.6.48": "MLDSA65-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.49": "MLDSA87-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.50": "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
	"1.3.6.1.5.5.7.6.51": "MLDSA87-Ed448-SHAKE256",
	"1.3.6.1.5.5.7.6.52": "MLDSA87-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.53": "MLDSA87-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.54": "MLDSA87-ECDSA-P521-SHA512",
}

// pqcKEMOIDs maps ML-KEM public-key (SubjectPublicKeyInfo) OIDs to the
// FIPS 203 parameter-set name. Source: NIST CSOR kems arc
// (2.16.840.1.101.3.4.4); X.509 use in RFC 9935. A certificate carrying one
// of these has a post-quantum KEM key even when it is signed with a
// classical algorithm, so the signature OID alone does not reveal it.
var pqcKEMOIDs = map[string]string{
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

// LookupPQCSigAlgName returns the PQC signature algorithm name for a given
// OID string (pure, pre-hash or composite), or "" when the OID is unknown.
func LookupPQCSigAlgName(oid string) string {
	if name, ok := pqcSigAlgOIDs[oid]; ok {
		return name
	}
	return compositeSigAlgOIDs[oid]
}

// PQCSigAlgMaturity reports the standardization status of a PQC signature
// OID: MaturityFinal for the NIST-registered FIPS 204/205 identifiers,
// MaturityStandardizing for composite ML-DSA, "" for an unknown OID.
func PQCSigAlgMaturity(oid string) string {
	if _, ok := pqcSigAlgOIDs[oid]; ok {
		return MaturityFinal
	}
	if strings.HasPrefix(oid, compositeMLDSAArc) {
		if _, ok := compositeSigAlgOIDs[oid]; ok {
			return MaturityStandardizing
		}
	}
	return ""
}

// LookupPQCPublicKeyAlgName returns the PQC algorithm name for a
// SubjectPublicKeyInfo algorithm OID, or "" when the key is not
// post-quantum. ML-KEM keys resolve to "ML-KEM-512/768/1024"; signature keys
// use the same OID in SubjectPublicKeyInfo as in signatureAlgorithm, so they
// resolve exactly as LookupPQCSigAlgName does.
func LookupPQCPublicKeyAlgName(oid string) string {
	if name, ok := pqcKEMOIDs[oid]; ok {
		return name
	}
	return LookupPQCSigAlgName(oid)
}
