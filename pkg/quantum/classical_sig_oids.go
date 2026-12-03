package quantum

import "strings"

// classicalSigAlgOIDs maps well-known classical certificate-signature OIDs to
// their X.509 / OpenSSL object names. It exists for the OIDs Go's crypto/x509
// leaves as UnknownSignatureAlgorithm — MD2 and MD4 with RSA, the SHA-224
// forms, the pre-standard OIW identifiers, RSASSA-PSS with parameters Go
// rejects, Ed448 — so the engines that parse certificates can report a name
// ClassifyAlgorithm resolves instead of "unknown-<oid>". The MD5 and SHA-1
// entries are ones Go does name; they are listed so the table is complete
// for callers that start from the OID alone.
//
// Sources: RFC 3279 §2.2, RFC 4055, RFC 5758, RFC 8410, and the OIW
// (1.3.14.3.2) arc as registered in OpenSSL's objects.txt.
var classicalSigAlgOIDs = map[string]string{
	"1.2.840.113549.1.1.2":  "md2WithRSAEncryption",
	"1.2.840.113549.1.1.3":  "md4WithRSAEncryption",
	"1.2.840.113549.1.1.4":  "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5":  "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.10": "RSASSA-PSS",
	"1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
	"1.2.840.113549.1.1.14": "sha224WithRSAEncryption",

	"1.3.14.3.2.3":  "md5WithRSA",
	"1.3.14.3.2.13": "dsaWithSHA",
	"1.3.14.3.2.27": "dsaWithSHA1-old",
	"1.3.14.3.2.29": "sha1WithRSA",

	"1.2.840.10040.4.3":      "dsa-with-sha1",
	"2.16.840.1.101.3.4.3.1": "dsa-with-sha224",
	"2.16.840.1.101.3.4.3.2": "dsa-with-sha256",

	"1.2.840.10045.4.1":   "ecdsa-with-SHA1",
	"1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
	"1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4": "ecdsa-with-SHA512",

	"1.3.101.112": "Ed25519",
	"1.3.101.113": "Ed448",
}

// LookupClassicalSigAlgName returns the X.509 / OpenSSL object name of a
// classical signature-algorithm OID ("1.2.840.113549.1.1.2" →
// "md2WithRSAEncryption"), or "" when the OID is not in the table. Every
// name it returns is one ClassifyAlgorithm resolves to a signature family.
func LookupClassicalSigAlgName(oid string) string {
	return classicalSigAlgOIDs[oid]
}

// BrokenSignatureDigest returns the display name of the digest ("MD2", "MD4",
// "MD5", "SHA-0", "SHA-1") when name is a signature-algorithm name over a
// classically broken digest, in any spelling ClassifyAlgorithm recognises
// ("SHA1-RSA", "SHA1withRSA", "md2WithRSAEncryption", "ecdsa-with-SHA1"),
// and "" otherwise — including for a bare digest or a bare signature family.
func BrokenSignatureDigest(name string) string {
	name = strings.TrimSpace(name)
	upper := strings.ToUpper(name)
	if sig, ok := goX509SignatureNames[upper]; ok {
		return sig.brokenDigest
	}
	_, broken, _ := resolveCompoundSignature(name, upper)
	return broken
}
