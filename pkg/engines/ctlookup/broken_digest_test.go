package ctlookup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// patchedSigOIDDER issues a real self-signed RSA-2048 certificate with
// crypto/x509 (sha256WithRSAEncryption) and rewrites the last arc of both
// signature AlgorithmIdentifier OIDs, so the PKCS #1 arc can be walked
// (1.2.840.113549.1.1.<lastArc>) without Go having to sign with a digest it
// refuses. ct-lookup never verifies the signature, as with a crt.sh download.
func patchedSigOIDDER(t *testing.T, lastArc byte) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(0x5a17c0de),
		Subject:            pkix.Name{CommonName: "legacy.example"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	sha256RSA := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}
	if n := bytes.Count(der, sha256RSA); n != 2 {
		t.Fatalf("sha256WithRSAEncryption OID occurs %d times in the certificate, want 2", n)
	}
	patched := append(sha256RSA[:len(sha256RSA)-1:len(sha256RSA)-1], lastArc)
	return bytes.ReplaceAll(der, sha256RSA, patched)
}

// resignedOIDDER issues a real self-signed certificate with crypto/x509
// (ECDSA P-256 subject key when ec is true, RSA-2048 otherwise) and
// re-encodes it with both signature AlgorithmIdentifiers replaced by oid.
// Unlike patchedSigOIDDER it can express OIDs of a different length (the
// ecdsa-with-SHA1, DSA and OIW arcs).
func resignedOIDDER(t *testing.T, ec bool, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x0ddba11),
		Subject:      pkix.Name{CommonName: "legacy.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	var der []byte
	var err error
	if ec {
		key, kerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			t.Fatal(kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	} else {
		key, kerr := rsa.GenerateKey(rand.Reader, 2048)
		if kerr != nil {
			t.Fatal(kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	}
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	var outer struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatalf("unmarshal certificate: %v", err)
	}
	algID, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oid})
	if err != nil {
		t.Fatal(err)
	}
	// TBSCertificate: [0] version, serialNumber, signature, ... — swap the
	// third element and keep every other element byte for byte.
	var tbsBody []byte
	rest := outer.TBS.Bytes
	for i := 0; len(rest) > 0; i++ {
		var el asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &el); err != nil {
			t.Fatalf("walk TBSCertificate: %v", err)
		}
		if i == 2 {
			tbsBody = append(tbsBody, algID...)
		} else {
			tbsBody = append(tbsBody, el.FullBytes...)
		}
	}
	tbs, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: tbsBody})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, asn1.RawValue{FullBytes: algID}, outer.Signature})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

// sigAndKey splits the findings of one certificate.
func sigAndKey(t *testing.T, ff []findings.UnifiedFinding) (sig, key findings.UnifiedFinding) {
	t.Helper()
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2 (cert-sig and cert): %+v", len(ff), ff)
	}
	for _, f := range ff {
		switch {
		case strings.Contains(f.Location.File, "#cert-sig:"):
			sig = f
		case strings.Contains(f.Location.File, "#cert:"):
			key = f
		}
	}
	if sig.Algorithm == nil || key.Algorithm == nil {
		t.Fatalf("missing cert-sig or cert finding: %+v", ff)
	}
	return sig, key
}

// A certificate signed over a classically broken digest keeps the digest in
// the cert-sig finding and is rated deprecated/critical; the subject-key
// finding of the same certificate is unaffected.
func TestX509ToRecord_BrokenDigestSignatureKeepsDigest(t *testing.T) {
	tests := []struct {
		label   string
		der     []byte
		sigName string
		digest  string
		keyAlgo string
		keySize int
	}{
		// Named by crypto/x509: Go's spelling.
		{"md5WithRSAEncryption", patchedSigOIDDER(t, 0x04), "MD5-RSA", "MD5", "RSA", 2048},
		{"sha1WithRSAEncryption", patchedSigOIDDER(t, 0x05), "SHA1-RSA", "SHA-1", "RSA", 2048},
		{"ecdsa-with-SHA1", resignedOIDDER(t, true, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}), "ECDSA-SHA1", "SHA-1", "ECDSA", 256},
		{"dsa-with-sha1", resignedOIDDER(t, false, asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 3}), "DSA-SHA1", "SHA-1", "RSA", 2048},
		{"OIW sha1WithRSA", resignedOIDDER(t, false, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 29}), "SHA1-RSA", "SHA-1", "RSA", 2048},
		// Not named by crypto/x509: the X.509 object name from pkg/quantum.
		{"md2WithRSAEncryption", patchedSigOIDDER(t, 0x02), "md2WithRSAEncryption", "MD2", "RSA", 2048},
		{"md4WithRSAEncryption", patchedSigOIDDER(t, 0x03), "md4WithRSAEncryption", "MD4", "RSA", 2048},
		{"OIW md5WithRSA", resignedOIDDER(t, false, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 3}), "md5WithRSA", "MD5", "RSA", 2048},
		{"OIW dsaWithSHA", resignedOIDDER(t, false, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 13}), "dsaWithSHA", "SHA-0", "RSA", 2048},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			rec := x509ToRecord(mustParse(t, tt.der))
			if rec.SigAlgorithm != tt.sigName {
				t.Fatalf("SigAlgorithm = %q, want %q", rec.SigAlgorithm, tt.sigName)
			}
			if got := quantum.BrokenSignatureDigest(rec.SigAlgorithm); got != tt.digest {
				t.Errorf("BrokenSignatureDigest(%q) = %q, want %q", rec.SigAlgorithm, got, tt.digest)
			}
			if rec.PubKeyAlgorithm != tt.keyAlgo || rec.PubKeySize != tt.keySize {
				t.Errorf("public key = %s/%d, want %s/%d", rec.PubKeyAlgorithm, rec.PubKeySize, tt.keyAlgo, tt.keySize)
			}

			sig, key := sigAndKey(t, certRecordToFindings("legacy.example", rec))
			if sig.Algorithm.Name != tt.sigName || sig.Algorithm.Primitive != "signature" || sig.Algorithm.KeySize != 0 {
				t.Errorf("cert-sig algorithm = %+v, want %s/signature", *sig.Algorithm, tt.sigName)
			}
			if sig.QuantumRisk != findings.QRDeprecated || sig.Severity != findings.SevCritical {
				t.Errorf("cert-sig rated %s/%s, want deprecated/critical", sig.QuantumRisk, sig.Severity)
			}
			c := quantum.ClassifyAlgorithm(sig.Algorithm.Name, sig.Algorithm.Primitive, sig.Algorithm.KeySize)
			if c.TargetAlgorithm != "ML-DSA-65" || !strings.Contains(c.Recommendation, "classically broken") {
				t.Errorf("cert-sig classification: target %q, recommendation %q", c.TargetAlgorithm, c.Recommendation)
			}
			// The subject key is a separate finding and stays what it was.
			if key.Algorithm.Name != tt.keyAlgo || key.Algorithm.KeySize != tt.keySize {
				t.Errorf("cert algorithm = %+v, want %s/%d", *key.Algorithm, tt.keyAlgo, tt.keySize)
			}
			if key.QuantumRisk != findings.QRVulnerable || key.Severity == findings.SevCritical {
				t.Errorf("cert rated %s/%s, want quantum-vulnerable and not critical", key.QuantumRisk, key.Severity)
			}
			if sig.Location.File == key.Location.File || sig.DedupeKey() == key.DedupeKey() {
				t.Errorf("cert-sig and cert share a location or dedupe key: %q", sig.Location.File)
			}
		})
	}
}

// Certificates signed over a sound digest are reported exactly as before:
// the bare signature family.
func TestX509ToRecord_SoundDigestSignatureUnchanged(t *testing.T) {
	tests := []struct {
		label string
		der   []byte
		want  string
	}{
		{"sha256WithRSAEncryption", patchedSigOIDDER(t, 0x0b), "RSA"},
		{"sha384WithRSAEncryption", patchedSigOIDDER(t, 0x0c), "RSA"},
		{"sha512WithRSAEncryption", patchedSigOIDDER(t, 0x0d), "RSA"},
		{"sha224WithRSAEncryption (unnamed by Go)", patchedSigOIDDER(t, 0x0e), "RSA"},
		{"ecdsa-with-SHA256", resignedOIDDER(t, true, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}), "ECDSA"},
		{"ecdsa-with-SHA224 (unnamed by Go)", resignedOIDDER(t, true, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 1}), "ECDSA"},
		{"dsa-with-sha256", resignedOIDDER(t, false, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 2}), "DSA"},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			rec := x509ToRecord(mustParse(t, tt.der))
			if rec.SigAlgorithm != tt.want {
				t.Fatalf("SigAlgorithm = %q, want %q", rec.SigAlgorithm, tt.want)
			}
			sig, _ := sigAndKey(t, certRecordToFindings("modern.example", rec))
			if sig.QuantumRisk != findings.QRVulnerable || sig.Severity != findings.SevHigh {
				t.Errorf("cert-sig rated %s/%s, want quantum-vulnerable/high", sig.QuantumRisk, sig.Severity)
			}
		})
	}
}

// sigAlgoName keeps the digest for every broken-digest constant crypto/x509
// defines, including MD2WithRSA, which has no String() spelling.
func TestSigAlgoName_BrokenDigests(t *testing.T) {
	for alg, want := range map[x509.SignatureAlgorithm]string{
		x509.MD2WithRSA:    "MD2-RSA",
		x509.MD5WithRSA:    "MD5-RSA",
		x509.SHA1WithRSA:   "SHA1-RSA",
		x509.DSAWithSHA1:   "DSA-SHA1",
		x509.ECDSAWithSHA1: "ECDSA-SHA1",
	} {
		got := sigAlgoName(alg)
		if got != want {
			t.Errorf("sigAlgoName(%d) = %q, want %q", int(alg), got, want)
		}
		if c := quantum.ClassifyAlgorithm(got, "signature", 0); c.Risk != quantum.RiskDeprecated || c.Severity != quantum.SeverityCritical {
			t.Errorf("%s classified %s/%s, want deprecated/critical", got, c.Risk, c.Severity)
		}
	}
}

// End to end through Scan: a SHA-1-signed certificate served by crt.sh
// produces a deprecated cert-sig finding next to the RSA key finding.
func TestScan_SHA1SignedCertificateEndToEnd(t *testing.T) {
	der := patchedSigOIDDER(t, 0x05)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("d") != "" {
			w.Write(der) //nolint:errcheck
			return
		}
		io.WriteString(w, `[{"id":77,"issuer_ca_id":5,"not_before":"2026-11-01T00:00:00"}]`) //nolint:errcheck
	}))
	defer srv.Close()

	e := NewWithBaseURL(srv.URL)
	e.client.httpClient = srv.Client()
	e.rl = newRateLimiter(1000, 1000)

	ff, err := e.Scan(context.Background(), engines.ScanOptions{CTLookupTargets: []string{"legacy.example"}})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	sig, key := sigAndKey(t, ff)
	if sig.Algorithm.Name != "SHA1-RSA" || sig.QuantumRisk != findings.QRDeprecated || sig.Severity != findings.SevCritical {
		t.Errorf("cert-sig = %s %s/%s, want SHA1-RSA deprecated/critical", sig.Algorithm.Name, sig.QuantumRisk, sig.Severity)
	}
	if key.Algorithm.Name != "RSA" || key.Algorithm.KeySize != 2048 || key.QuantumRisk != findings.QRVulnerable {
		t.Errorf("cert = %s/%d %s, want RSA/2048 quantum-vulnerable", key.Algorithm.Name, key.Algorithm.KeySize, key.QuantumRisk)
	}
}
