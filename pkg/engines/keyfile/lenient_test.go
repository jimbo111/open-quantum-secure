package keyfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// rewriteTBS re-encodes a DER certificate with its TBSCertificate elements
// passed through edit. The signature is left as it was: it no longer
// verifies, which parsing does not check.
func rewriteTBS(t *testing.T, der []byte, edit func([]asn1.RawValue) []asn1.RawValue) []byte {
	t.Helper()
	cert := mustElements(t, der)
	cert[0] = asn1.RawValue{FullBytes: mustSequence(t, edit(mustElements(t, cert[0].FullBytes)))}
	return mustSequence(t, cert)
}

func mustElements(t *testing.T, der []byte) []asn1.RawValue {
	t.Helper()
	elems, err := sequenceElements(der)
	if err != nil {
		t.Fatalf("sequenceElements: %v", err)
	}
	return elems
}

func mustSequence(t *testing.T, elems []asn1.RawValue) []byte {
	t.Helper()
	der, err := encodeSequence(elems)
	if err != nil {
		t.Fatalf("encodeSequence: %v", err)
	}
	return der
}

// caSignedECDSACert returns an ECDSA P-384 certificate issued by an RSA CA,
// the shape of a typical leaf certificate in a test-data directory.
func caSignedECDSACert(t *testing.T) []byte {
	t.Helper()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, rsaTestKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

// Certificates crypto/x509 rejects on strictness grounds that do not touch
// the key, names, validity or signature algorithm are still inventoried.
func TestCert_StrictParseRejectionsStillReported(t *testing.T) {
	tests := []struct {
		name string
		edit func([]asn1.RawValue) []asn1.RawValue
	}{
		{
			// OpenSSL-made test certificates sometimes repeat an extension;
			// crypto/x509 rejects the whole certificate for it.
			name: "duplicate extension",
			edit: func(tbs []asn1.RawValue) []asn1.RawValue {
				ext := tbs[len(tbs)-1] // [3] EXPLICIT Extensions
				list := mustElements(t, ext.Bytes)
				inner := mustSequence(t, append(list, list[0]))
				wrapped, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: inner})
				if err != nil {
					t.Fatal(err)
				}
				tbs[len(tbs)-1] = asn1.RawValue{FullBytes: wrapped}
				return tbs
			},
		},
		{
			// Go 1.23+ rejects negative serial numbers, which some CAs issued.
			name: "negative serial number",
			edit: func(tbs []asn1.RawValue) []asn1.RawValue {
				tbs[1] = asn1.RawValue{FullBytes: []byte{0x02, 0x01, 0xff}} // INTEGER -1
				return tbs
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der := rewriteTBS(t, caSignedECDSACert(t), tt.edit)
			if _, err := x509.ParseCertificate(der); err == nil {
				t.Fatal("fixture is accepted by crypto/x509; it must exercise a strict-parse rejection")
			}

			dir := t.TempDir()
			writeFile(t, dir, "leaf.pem", pemEncode("CERTIFICATE", der))
			ff := runScan(t, dir)

			key := findByAlg(ff, "ECDSA")
			if key == nil {
				t.Fatalf("no ECDSA subject-key finding; got %s", describe(ff))
			}
			if key.Algorithm.KeySize != 384 || key.Algorithm.Curve != "P-384" {
				t.Errorf("subject key = %d-bit %q, want 384-bit P-384", key.Algorithm.KeySize, key.Algorithm.Curve)
			}
			if !strings.Contains(key.RawIdentifier, `cn="leaf.example"`) || !strings.Contains(key.RawIdentifier, `issuer="Test CA"`) {
				t.Errorf("RawIdentifier = %q, want subject and issuer", key.RawIdentifier)
			}
			if !strings.Contains(key.RawIdentifier, "rejected by strict X.509 parsing") {
				t.Errorf("RawIdentifier = %q, want a note that strict parsing rejected it", key.RawIdentifier)
			}
			if findByAlg(ff, "SHA256-RSA") == nil {
				t.Errorf("no issuer-signature finding; got %s", describe(ff))
			}
		})
	}
}
