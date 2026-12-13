package keyfile

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // read-only inventory of legacy DSA material
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// privateKeyRawID marks key material whose mere presence in a repository is a
// finding: an attacker with repo access holds the key, and the classifier
// additionally scores the algorithm's quantum risk from Algorithm.Name.
const privateKeyRawID = "private-key committed to repository"

// scanPEM walks every PEM block in data, tracking the line number of each
// BEGIN marker so findings carry accurate locations.
func scanPEM(path string, data []byte) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding
	line := 1
	rest := data
	for i := 0; i < 10000; i++ { // hard cap against pathological inputs
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		consumed := rest[:len(rest)-len(next)]
		blockLine := line
		if idx := bytes.Index(consumed, []byte("-----BEGIN ")); idx >= 0 {
			blockLine = line + bytes.Count(consumed[:idx], []byte("\n"))
		}
		out = append(out, findingsForPEMBlock(path, blockLine, block)...)
		line += bytes.Count(consumed, []byte("\n"))
		rest = next
	}
	return out
}

// findingsForPEMBlock maps one decoded PEM block to its findings. Certificate
// blocks can yield two (subject key and issuer signature) and PKCS#7 bundles
// one or two per contained certificate; every other block yields at most one.
func findingsForPEMBlock(path string, line int, block *pem.Block) []findings.UnifiedFinding {
	switch block.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		return certificateFindings(path, line, block.Bytes)
	case "PKCS7", "CMS":
		return pkcs7CertificateFindings(path, line, block.Bytes)
	}
	if f := findingForPEMBlock(path, line, block); f != nil {
		return []findings.UnifiedFinding{*f}
	}
	return nil
}

// findingForPEMBlock maps one decoded single-object PEM block to a finding,
// or nil when the block type is unrecognized or unparseable.
func findingForPEMBlock(path string, line int, block *pem.Block) *findings.UnifiedFinding {
	encrypted := block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["DEK-Info"] != ""

	switch block.Type {
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		return certificateRequestFinding(path, line, block.Bytes)

	case "PUBLIC KEY":
		if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			if f := publicKeyFinding(path, line, pub); f != nil {
				return f
			}
		}
		// A key type crypto/x509 does not know (ML-KEM, ML-DSA, ...):
		// resolve the SubjectPublicKeyInfo algorithm OID.
		if alg, _, ok := spkiAlgorithm(block.Bytes); ok {
			f := newFinding(path, line, &findings.Algorithm{Name: alg.name, Primitive: alg.primitive},
				"public-key", findings.ConfidenceHigh)
			return &f
		}
		return nil

	case "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil
		}
		return publicKeyFinding(path, line, pub)

	case "ENCRYPTED PRIVATE KEY":
		// PKCS#8 encrypted envelope — inner algorithm is opaque.
		f := newFinding(path, line, nil, "encrypted-private-key committed to repository", findings.ConfidenceMedium)
		return &f

	case "PRIVATE KEY":
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if f := privateKeyFinding(path, line, key); f != nil {
				return f
			}
		}
		// crypto/x509 rejects every PKCS#8 key whose algorithm it does not
		// implement, which used to make a committed ML-DSA private key
		// invisible. The algorithm OID is still readable.
		return pkcs8OIDFinding(path, line, block.Bytes)

	case "RSA PRIVATE KEY":
		if encrypted {
			return encryptedKeyFinding(path, line, "RSA", "asymmetric")
		}
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil
		}
		return privateKeyFinding(path, line, key)

	case "EC PRIVATE KEY":
		if encrypted {
			return encryptedKeyFinding(path, line, "ECDSA", "signature")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil
		}
		return privateKeyFinding(path, line, key)

	case "DSA PRIVATE KEY":
		if encrypted {
			return encryptedKeyFinding(path, line, "DSA", "signature")
		}
		if bits := dsaPrivateKeyBits(block.Bytes); bits > 0 {
			f := newFinding(path, line, &findings.Algorithm{
				Name: "DSA", Primitive: "signature", KeySize: bits,
			}, privateKeyRawID, findings.ConfidenceHigh)
			return &f
		}
		return encryptedKeyFinding(path, line, "DSA", "signature")

	case "OPENSSH PRIVATE KEY":
		return opensshPrivateKeyFinding(path, line, block.Bytes)
	}

	// Unknown block type carrying DEK-Info: still evidence of an encrypted key.
	if encrypted {
		f := newFinding(path, line, nil, "encrypted-private-key committed to repository", findings.ConfidenceMedium)
		return &f
	}
	return nil
}

// scanDERCertificate handles raw DER files (.der, and binary .cer/.crt).
func scanDERCertificate(path string, data []byte) []findings.UnifiedFinding {
	return certificateFindings(path, 1, data)
}

// scanDERCertificateRequest handles binary PKCS#10 files (.csr, .req).
func scanDERCertificateRequest(path string, data []byte) []findings.UnifiedFinding {
	if f := certificateRequestFinding(path, 1, data); f != nil {
		return []findings.UnifiedFinding{*f}
	}
	return nil
}

// scanDERPrivateKey handles binary private keys (.p8, .pk8, .pkcs8, .key,
// .der): PKCS#8, PKCS#1 RSA and SEC 1 EC.
func scanDERPrivateKey(path string, data []byte) []findings.UnifiedFinding {
	if len(data) == 0 || data[0] != 0x30 {
		return nil
	}
	var f *findings.UnifiedFinding
	if key, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		f = privateKeyFinding(path, 1, key)
	} else if key, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		f = privateKeyFinding(path, 1, key)
	} else if key, err := x509.ParseECPrivateKey(data); err == nil {
		f = privateKeyFinding(path, 1, key)
	}
	if f == nil {
		f = pkcs8OIDFinding(path, 1, data)
	}
	if f == nil {
		return nil
	}
	return []findings.UnifiedFinding{*f}
}

// certificateRequestFinding parses one DER PKCS#10 request and emits a
// finding for the key it asks to have certified.
func certificateRequestFinding(path string, line int, der []byte) *findings.UnifiedFinding {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil
	}
	alg := findings.Algorithm{Primitive: "signature"}
	alg.Name, alg.KeySize, alg.Curve = publicKeyInfo(csr.PublicKey)
	if alg.Name == "" {
		resolved, _, ok := spkiAlgorithm(csr.RawSubjectPublicKeyInfo)
		if !ok {
			return nil
		}
		alg.Name, alg.Primitive = resolved.name, resolved.primitive
	}
	f := newFinding(path, line, &alg,
		fmt.Sprintf("certificate-request cn=%q", csr.Subject.CommonName), findings.ConfidenceHigh)
	return &f
}

// NIST IR 8547 transition dates for quantum-vulnerable public-key
// algorithms: deprecated after 2030, disallowed after 2035. A certificate
// whose validity runs past these dates commits its relying parties to a
// classical key for longer than the transition allows.
var (
	nistDeprecationEnd = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
	nistDisallowEnd    = time.Date(2035, 12, 31, 23, 59, 59, 0, time.UTC)
)

// now is the clock used for expiry checks (a variable so it can be pinned).
var now = time.Now

// certificateFindings parses one DER certificate and emits:
//
//   - a finding for the SUBJECT key (algorithm, size, curve), with subject,
//     issuer and validity in RawIdentifier and a recommendation when the
//     certificate is expired or a quantum-vulnerable key stays valid past
//     the NIST IR 8547 dates;
//   - a second finding for the ISSUER's signature algorithm when the
//     certificate is not self-signed (a different key, to be migrated
//     separately) or when the signature uses a broken digest (MD2/MD4/MD5/SHA-1).
//
// The subject key is resolved from the SubjectPublicKeyInfo, never from the
// signature: an ML-KEM certificate signed with ML-DSA is an ML-KEM key, and
// an ML-DSA certificate issued by an RSA CA is an ML-DSA key.
func certificateFindings(path string, line int, der []byte) []findings.UnifiedFinding {
	cert, err := x509.ParseCertificate(der)
	strictErr := ""
	if err != nil {
		relaxed, rerr := relaxedCertificate(der)
		if rerr != nil {
			// Not parseable by crypto/x509 at all — fall back to the outer
			// signature-algorithm OID, which is all that can be read.
			if name := pqcSigAlgNameFromDER(der); name != "" {
				f := newFinding(path, line, &findings.Algorithm{Name: name, Primitive: "signature"},
					"certificate-signature (PQC signature algorithm)", findings.ConfidenceMediumHigh)
				return []findings.UnifiedFinding{f}
			}
			return nil
		}
		cert, strictErr = relaxed, strings.TrimPrefix(err.Error(), "x509: ")
	}

	// --- subject key ---
	alg := findings.Algorithm{Primitive: "signature"}
	alg.Name, alg.KeySize, alg.Curve = publicKeyInfo(cert.PublicKey)
	unknownOID := ""
	if alg.Name == "" {
		resolved, oid, ok := spkiAlgorithm(cert.RawSubjectPublicKeyInfo)
		switch {
		case ok:
			alg.Name, alg.Primitive = resolved.name, resolved.primitive
		case cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm:
			alg.Name = cert.PublicKeyAlgorithm.String()
		default:
			unknownOID = oid
		}
	}

	subject := nameLabel(cert.Subject)
	issuer := nameLabel(cert.Issuer)
	rawID := fmt.Sprintf("certificate cn=%q issuer=%q not-before=%s not-after=%s",
		subject, issuer, cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))

	vulnerable := alg.Name != "" &&
		quantum.ClassifyAlgorithm(alg.Name, alg.Primitive, alg.KeySize).Risk == quantum.RiskVulnerable
	note, recommendation := validityNote(cert.NotAfter, vulnerable)
	if note != "" {
		rawID += "; " + note
	}
	if strictErr != "" {
		rawID += "; rejected by strict X.509 parsing (" + strictErr + ")"
	}

	var out []findings.UnifiedFinding
	if alg.Name == "" {
		if unknownOID != "" {
			rawID += " (unknown key algorithm oid " + unknownOID + ")"
		} else {
			rawID += " (unknown algorithm)"
		}
		f := newFinding(path, line, nil, rawID, findings.ConfidenceMedium)
		f.Recommendation = recommendation
		out = append(out, f)
	} else {
		f := newFinding(path, line, &alg, rawID, findings.ConfidenceHigh)
		f.Recommendation = recommendation
		out = append(out, f)
	}

	// --- issuer signature ---
	sigName := ""
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		sigName = cert.SignatureAlgorithm.String()
	} else {
		sigName = sigAlgNameFromDER(der)
	}
	selfSigned := bytes.Equal(cert.RawIssuer, cert.RawSubject)
	weakDigest := weakSignatureDigest(cert.SignatureAlgorithm) || quantum.BrokenSignatureDigest(sigName) != ""
	if sigName != "" && (!selfSigned || weakDigest) {
		out = append(out, newFinding(path, line,
			&findings.Algorithm{Name: sigName, Primitive: "signature"},
			fmt.Sprintf("certificate-signature cn=%q issuer=%q", subject, issuer),
			findings.ConfidenceHigh))
	}
	return out
}

// nameLabel returns the common name of a distinguished name, or the whole
// name when it has none.
func nameLabel(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	return n.String()
}

// validityNote compares a certificate's expiry with the clock and with the
// NIST IR 8547 transition dates. It returns a short marker for
// RawIdentifier and the matching recommendation, or two empty strings.
// vulnerable says whether the subject key is quantum-vulnerable.
func validityNote(notAfter time.Time, vulnerable bool) (note, recommendation string) {
	date := notAfter.Format("2006-01-02")
	switch {
	case notAfter.Before(now()):
		return "expired",
			"Certificate expired on " + date + ". Remove it from the repository or replace it; do not reissue it with a quantum-vulnerable key."
	case vulnerable && notAfter.After(nistDisallowEnd):
		return "valid-beyond-2035",
			"Certificate validity (until " + date + ") extends beyond NIST IR 8547 deprecation (2030) and disallowance (2035) of quantum-vulnerable public-key algorithms. Reissue with a shorter lifetime and plan its replacement with an ML-DSA or hybrid certificate."
	case vulnerable && notAfter.After(nistDeprecationEnd):
		return "valid-beyond-2030",
			"Certificate validity (until " + date + ") extends beyond NIST IR 8547 deprecation (2030) of quantum-vulnerable public-key algorithms; they are disallowed after 2035. Reissue with a shorter lifetime and plan its replacement with an ML-DSA or hybrid certificate."
	}
	return "", ""
}

// weakSignatureDigest reports whether a certificate signature algorithm
// uses a digest that is broken today (MD2, MD5, SHA-1).
func weakSignatureDigest(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

// pkcs8Info mirrors PKCS#8 PrivateKeyInfo / RFC 5958 OneAsymmetricKey far
// enough to read the algorithm. Trailing optional fields are ignored.
type pkcs8Info struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// pkcs8OIDFinding emits a private-key finding for a PKCS#8 structure that
// crypto/x509 could not parse, resolving the algorithm from its OID. An
// OID this engine does not know still yields a finding (with no algorithm
// and the OID in RawIdentifier): the key is committed either way. Returns
// nil when der is not a PKCS#8 structure.
func pkcs8OIDFinding(path string, line int, der []byte) *findings.UnifiedFinding {
	var info pkcs8Info
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || info.Version < 0 || info.Version > 1 ||
		len(info.Algo.Algorithm) == 0 || len(info.PrivateKey) == 0 {
		return nil
	}
	if alg, ok := keyAlgFromOID(info.Algo.Algorithm); ok {
		f := newFinding(path, line, &findings.Algorithm{Name: alg.name, Primitive: alg.primitive},
			privateKeyRawID, findings.ConfidenceHigh)
		return &f
	}
	f := newFinding(path, line, nil,
		privateKeyRawID+" (unknown algorithm oid "+info.Algo.Algorithm.String()+")",
		findings.ConfidenceMedium)
	return &f
}

// spkiInfo mirrors X.509 SubjectPublicKeyInfo.
type spkiInfo struct {
	Algo      pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// spkiAlgorithm resolves the algorithm of a DER SubjectPublicKeyInfo from
// its OID. oid is returned (when readable) even if it is not a known key
// algorithm.
func spkiAlgorithm(der []byte) (alg keyAlg, oid string, ok bool) {
	var info spkiInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return keyAlg{}, "", false
	}
	oid = info.Algo.Algorithm.String()
	alg, ok = keyAlgFromOID(info.Algo.Algorithm)
	return alg, oid, ok
}

// PKCS#7 / CMS SignedData, as far as needed to reach the certificate set of
// a "certs-only" bundle (.p7b / .p7c).
type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue // [0] EXPLICIT SignedData
}

type pkcs7SignedData struct {
	Version      int
	DigestAlgs   asn1.RawValue
	ContentInfo  asn1.RawValue
	Certificates asn1.RawValue `asn1:"optional,tag:0"`
}

var oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// pkcs7CertificateFindings emits the findings of every certificate in a
// DER PKCS#7 SignedData bundle.
func pkcs7CertificateFindings(path string, line int, der []byte) []findings.UnifiedFinding {
	var ci pkcs7ContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil || !ci.ContentType.Equal(oidPKCS7SignedData) ||
		ci.Content.Class != asn1.ClassContextSpecific || ci.Content.Tag != 0 {
		return nil
	}
	var sd pkcs7SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil
	}
	var out []findings.UnifiedFinding
	rest := sd.Certificates.Bytes
	for i := 0; i < 1000 && len(rest) > 0; i++ {
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(rest, &raw)
		if err != nil {
			break
		}
		out = append(out, certificateFindings(path, line, raw.FullBytes)...)
		rest = next
	}
	return out
}

// certificateASN mirrors the top-level X.509 Certificate SEQUENCE just enough
// to extract the outer signature-algorithm OID without full parsing.
type certificateASN struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// relaxedCertificate parses a certificate crypto/x509 rejected, with the two
// parts it is strict about removed before a second parse: the extensions
// (one duplicate or malformed extension fails the whole certificate) and the
// serial number (negative serials are rejected since Go 1.23). Findings are
// built from the key, names, validity and signature algorithm, which are
// kept byte for byte. The signature no longer verifies; it is never checked.
func relaxedCertificate(der []byte) (*x509.Certificate, error) {
	outer, err := sequenceElements(der)
	if err != nil || len(outer) == 0 {
		return nil, fmt.Errorf("not a certificate: %v", err)
	}
	tbs, err := sequenceElements(outer[0].FullBytes)
	if err != nil {
		return nil, err
	}
	kept := tbs[:0]
	serialSeen := false
	for _, v := range tbs {
		switch {
		case v.Class == asn1.ClassContextSpecific && v.Tag == 3: // [3] Extensions
			continue
		case !serialSeen && v.Class == asn1.ClassUniversal && v.Tag == asn1.TagInteger:
			serialSeen = true
			v = asn1.RawValue{FullBytes: []byte{asn1.TagInteger, 1, 1}} // serial 1
		}
		kept = append(kept, v)
	}
	if outer[0].FullBytes, err = encodeSequence(kept); err != nil {
		return nil, err
	}
	reencoded, err := encodeSequence(outer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(reencoded)
}

// sequenceElements returns the elements of a DER SEQUENCE.
func sequenceElements(der []byte) ([]asn1.RawValue, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil {
		return nil, err
	} else if len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
		return nil, fmt.Errorf("not a single DER SEQUENCE")
	}
	var out []asn1.RawValue
	for rest := seq.Bytes; len(rest) > 0; {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// encodeSequence encodes elements, each kept as its original DER, as a SEQUENCE.
func encodeSequence(elems []asn1.RawValue) ([]byte, error) {
	var body []byte
	for _, e := range elems {
		body = append(body, e.FullBytes...)
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
}

// sigAlgOIDFromDER returns the dotted outer signature-algorithm OID of a
// DER certificate, or "" when it cannot be read.
func sigAlgOIDFromDER(der []byte) string {
	var c certificateASN
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return ""
	}
	return c.SignatureAlgorithm.Algorithm.String()
}

// pqcSigAlgNameFromDER extracts the certificate's signature-algorithm OID and
// resolves it against the PQC OID table, in canonical spelling ("ML-DSA-65").
// Returns "" when unknown.
func pqcSigAlgNameFromDER(der []byte) string {
	return canonicalPQCName(quantum.LookupPQCSigAlgName(sigAlgOIDFromDER(der)))
}

// sigAlgNameFromDER names a certificate signature algorithm crypto/x509 does
// not model, from its OID: a PQC algorithm in canonical spelling
// ("ML-DSA-65"), or a classical one Go leaves unnamed, such as
// "md2WithRSAEncryption". Returns "" when the OID is in neither table.
func sigAlgNameFromDER(der []byte) string {
	if name := pqcSigAlgNameFromDER(der); name != "" {
		return name
	}
	return quantum.LookupClassicalSigAlgName(sigAlgOIDFromDER(der))
}

// publicKeyFinding emits a finding for a parsed public key value.
func publicKeyFinding(path string, line int, pub any) *findings.UnifiedFinding {
	name, size, curve := publicKeyInfo(pub)
	if name == "" {
		return nil
	}
	f := newFinding(path, line, &findings.Algorithm{
		Name: name, Primitive: primitiveFor(name), KeySize: size, Curve: curve,
	}, "public-key", findings.ConfidenceHigh)
	return &f
}

// privateKeyFinding emits a finding for a parsed private key value.
func privateKeyFinding(path string, line int, key any) *findings.UnifiedFinding {
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case ed25519.PrivateKey:
		pub = k.Public()
	case *ecdh.PrivateKey:
		pub = k.PublicKey()
	default:
		return nil
	}
	name, size, curve := publicKeyInfo(pub)
	if name == "" {
		return nil
	}
	f := newFinding(path, line, &findings.Algorithm{
		Name: name, Primitive: primitiveFor(name), KeySize: size, Curve: curve,
	}, privateKeyRawID, findings.ConfidenceHigh)
	return &f
}

// encryptedKeyFinding emits a finding for an encrypted private key whose
// algorithm is determinable from the PEM type but whose size is opaque.
func encryptedKeyFinding(path string, line int, algName, primitive string) *findings.UnifiedFinding {
	f := newFinding(path, line, &findings.Algorithm{Name: algName, Primitive: primitive},
		"encrypted-private-key committed to repository", findings.ConfidenceHigh)
	return &f
}

// publicKeyInfo returns the algorithm name, key size in bits, and curve name
// for a stdlib public key value. Empty name means unrecognized.
func publicKeyInfo(pub any) (name string, size int, curve string) {
	switch p := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", p.N.BitLen(), ""
	case *ecdsa.PublicKey:
		if params := p.Params(); params != nil {
			return "ECDSA", params.BitSize, params.Name
		}
		return "ECDSA", 0, ""
	case ed25519.PublicKey:
		return "Ed25519", 256, ""
	case *ecdh.PublicKey:
		if p.Curve() == ecdh.X25519() {
			return "X25519", 256, "X25519"
		}
		return "ECDH", ecdhCurveBits(p.Curve()), fmt.Sprintf("%v", p.Curve())
	case *dsa.PublicKey:
		return "DSA", p.P.BitLen(), ""
	}
	return "", 0, ""
}

// primitiveFor maps an algorithm name to the UnifiedFinding primitive label.
func primitiveFor(name string) string {
	switch name {
	case "RSA":
		return "asymmetric"
	case "X25519", "ECDH":
		return "key-agree"
	default:
		return "signature"
	}
}

func ecdhCurveBits(c ecdh.Curve) int {
	switch c {
	case ecdh.P256():
		return 256
	case ecdh.P384():
		return 384
	case ecdh.P521():
		return 521
	case ecdh.X25519():
		return 256
	}
	return 0
}

// opensslDSAKey mirrors OpenSSL's traditional DSA private key ASN.1 layout.
type opensslDSAKey struct {
	Version int
	P, Q, G *big.Int
	Y, X    *big.Int
}

// dsaPrivateKeyBits returns the modulus bit length of an OpenSSL-format DSA
// private key, or 0 on parse failure.
func dsaPrivateKeyBits(der []byte) int {
	var k opensslDSAKey
	if _, err := asn1.Unmarshal(der, &k); err != nil || k.P == nil {
		return 0
	}
	return k.P.BitLen()
}
