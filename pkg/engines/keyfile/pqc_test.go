package keyfile

// PQC key / certificate tests built from synthetic ASN.1. The Go standard
// library cannot generate ML-DSA / ML-KEM keys in X.509 form, so the
// structures are assembled by hand: only the AlgorithmIdentifier OIDs matter
// to the scanner, the key bytes are placeholders.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

var (
	oidMLDSA65  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidSLHDSA   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
	oidMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidUnknown  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 2, 3}
)

type testPKCS8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type testSPKI struct {
	Algo      pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("asn1.Marshal: %v", err)
	}
	return der
}

func syntheticPKCS8(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	return mustMarshal(t, testPKCS8{
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oid},
		PrivateKey: []byte("placeholder-seed-0123456789abcdef"),
	})
}

func syntheticSPKI(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	key := make([]byte, 64)
	return mustMarshal(t, testSPKI{
		Algo:      pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: key, BitLength: len(key) * 8},
	})
}

// testTBS mirrors crypto/x509's tbsCertificate so a real certificate can be
// re-assembled with a different subject public key or signature algorithm.
type testTBS struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           asn1.RawValue
	Subject            asn1.RawValue
	PublicKey          asn1.RawValue
	Extensions         asn1.RawValue `asn1:"optional,explicit,tag:3"`
}

type testCert struct {
	TBS                testTBS
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// certOpts describes a test certificate. It is issued by an RSA CA
// ("Test RSA CA") unless selfSigned is set; spkiOID / sigOID, when set,
// replace the subject public key algorithm and the signature algorithm.
type certOpts struct {
	cn         string
	notBefore  time.Time
	notAfter   time.Time
	selfSigned bool
	sigAlg     x509.SignatureAlgorithm
	spkiOID    asn1.ObjectIdentifier
	sigOID     asn1.ObjectIdentifier
}

func buildCert(t *testing.T, o certOpts) []byte {
	t.Helper()
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(365 * 24 * time.Hour)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(42),
		Subject:            pkix.Name{CommonName: o.cn},
		NotBefore:          o.notBefore,
		NotAfter:           o.notAfter,
		SignatureAlgorithm: o.sigAlg,
	}
	parent := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test RSA CA"},
	}
	var pub any = &leafKey.PublicKey
	if o.selfSigned {
		parent = tmpl
		pub = &rsaTestKey.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, rsaTestKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if o.spkiOID == nil && o.sigOID == nil {
		return der
	}
	var c testCert
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		t.Fatalf("unmarshal cert: %v", err)
	}
	if o.spkiOID != nil {
		c.TBS.PublicKey = asn1.RawValue{FullBytes: syntheticSPKI(t, o.spkiOID)}
	}
	if o.sigOID != nil {
		c.TBS.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: o.sigOID}
		c.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: o.sigOID}
	}
	return mustMarshal(t, c)
}

func findByAlg(ff []findings.UnifiedFinding, name string) *findings.UnifiedFinding {
	for i := range ff {
		if ff[i].Algorithm != nil && ff[i].Algorithm.Name == name {
			return &ff[i]
		}
	}
	return nil
}

func describe(ff []findings.UnifiedFinding) string {
	var parts []string
	for _, f := range ff {
		name := "<nil>"
		if f.Algorithm != nil {
			name = f.Algorithm.Name + "/" + f.Algorithm.Primitive
		}
		parts = append(parts, filepath.Base(f.Location.File)+":"+name+" ["+f.RawIdentifier+"]")
	}
	return strings.Join(parts, "\n  ")
}

func TestPQC_MLDSAPrivateKey(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "signing.key", pemEncode("PRIVATE KEY", syntheticPKCS8(t, oidMLDSA65)))
	ff := runScan(t, dir)
	if len(ff) != 1 {
		t.Fatalf("got %d findings, want 1:\n  %s", len(ff), describe(ff))
	}
	f := ff[0]
	if f.Algorithm == nil || f.Algorithm.Name != "ML-DSA-65" || f.Algorithm.Primitive != "signature" {
		t.Errorf("algorithm = %+v, want ML-DSA-65/signature", f.Algorithm)
	}
	if !strings.Contains(f.RawIdentifier, privateKeyRawID) {
		t.Errorf("RawIdentifier = %q, want the private-key marker", f.RawIdentifier)
	}
	if r := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, 0).Risk; r != quantum.RiskSafe {
		t.Errorf("risk = %q, want quantum-safe", r)
	}
}

func TestPQC_PrivateKeyDERFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "slh.pk8", syntheticPKCS8(t, oidSLHDSA))
	ff := runScan(t, dir)
	if len(ff) != 1 || ff[0].Algorithm == nil || ff[0].Algorithm.Name != "SLH-DSA-SHA2-128s" {
		t.Fatalf("want one SLH-DSA-SHA2-128s finding, got:\n  %s", describe(ff))
	}
}

func TestPQC_MLKEMPublicKey(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "kem.pem", pemEncode("PUBLIC KEY", syntheticSPKI(t, oidMLKEM768)))
	ff := runScan(t, dir)
	if len(ff) != 1 {
		t.Fatalf("got %d findings, want 1:\n  %s", len(ff), describe(ff))
	}
	if a := ff[0].Algorithm; a == nil || a.Name != "ML-KEM-768" || a.Primitive != "kem" {
		t.Errorf("algorithm = %+v, want ML-KEM-768/kem", a)
	}
}

func TestPQC_UnknownOIDPrivateKeyStillReported(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "mystery.pem", pemEncode("PRIVATE KEY", syntheticPKCS8(t, oidUnknown)))
	ff := runScan(t, dir)
	if len(ff) != 1 {
		t.Fatalf("got %d findings, want 1:\n  %s", len(ff), describe(ff))
	}
	if ff[0].Algorithm != nil {
		t.Errorf("algorithm = %+v, want nil for an unknown OID", ff[0].Algorithm)
	}
	if !strings.Contains(ff[0].RawIdentifier, privateKeyRawID) || !strings.Contains(ff[0].RawIdentifier, "1.3.6.1.4.1.99999.1.2.3") {
		t.Errorf("RawIdentifier = %q, want private-key marker and the OID", ff[0].RawIdentifier)
	}
	// An unknown public key is not sensitive and names nothing: no finding.
	dir = t.TempDir()
	writeFile(t, dir, "mystery-pub.pem", pemEncode("PUBLIC KEY", syntheticSPKI(t, oidUnknown)))
	if ff := runScan(t, dir); len(ff) != 0 {
		t.Errorf("unknown public key produced findings:\n  %s", describe(ff))
	}
}

// An ML-DSA subject key in a certificate issued by an RSA CA used to come
// out as "unknown algorithm": the key was resolved from the ISSUER's
// signature OID.
func TestPQC_MLDSACertSignedByRSA(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "leaf.crt", pemEncode("CERTIFICATE", buildCert(t, certOpts{cn: "pq.example", spkiOID: oidMLDSA65})))
	ff := runScan(t, dir)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want key + signature:\n  %s", len(ff), describe(ff))
	}
	key := findByAlg(ff, "ML-DSA-65")
	if key == nil || !strings.HasPrefix(key.RawIdentifier, "certificate ") {
		t.Fatalf("no ML-DSA-65 subject-key finding:\n  %s", describe(ff))
	}
	sig := findByAlg(ff, "SHA256-RSA")
	if sig == nil || !strings.HasPrefix(sig.RawIdentifier, "certificate-signature ") {
		t.Fatalf("no RSA issuer-signature finding:\n  %s", describe(ff))
	}
	if !strings.Contains(sig.RawIdentifier, `issuer="Test RSA CA"`) {
		t.Errorf("signature RawIdentifier = %q, want the issuer", sig.RawIdentifier)
	}
	if r := quantum.ClassifyAlgorithm(sig.Algorithm.Name, sig.Algorithm.Primitive, 0).Risk; r != quantum.RiskVulnerable {
		t.Errorf("signature risk = %q, want quantum-vulnerable", r)
	}
}

// An ML-KEM certificate signed with ML-DSA used to be reported as mldsa65.
func TestPQC_MLKEMCertSignedByMLDSA(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "kem.der", buildCert(t, certOpts{cn: "kem.example", spkiOID: oidMLKEM768, sigOID: oidMLDSA65}))
	ff := runScan(t, dir)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want key + signature:\n  %s", len(ff), describe(ff))
	}
	if key := findByAlg(ff, "ML-KEM-768"); key == nil || key.Algorithm.Primitive != "kem" {
		t.Errorf("no ML-KEM-768/kem subject-key finding:\n  %s", describe(ff))
	}
	if sig := findByAlg(ff, "ML-DSA-65"); sig == nil || !strings.HasPrefix(sig.RawIdentifier, "certificate-signature ") {
		t.Errorf("no ML-DSA-65 signature finding:\n  %s", describe(ff))
	}
}

func TestCert_SHA1SignatureFlagged(t *testing.T) {
	// crypto/x509 refuses to CREATE SHA-1 signatures, so only the parse side
	// can be exercised: the name the engine emits must classify deprecated.
	if r := quantum.ClassifyAlgorithm(x509.SHA1WithRSA.String(), "signature", 0).Risk; r != quantum.RiskDeprecated {
		t.Fatalf("%s classifies %q, want deprecated", x509.SHA1WithRSA, r)
	}
	if !weakSignatureDigest(x509.SHA1WithRSA) || !weakSignatureDigest(x509.MD5WithRSA) || weakSignatureDigest(x509.SHA256WithRSA) {
		t.Error("weakSignatureDigest misclassifies SHA-1/MD5/SHA-256")
	}
}

// Go's crypto/x509 no longer parses the md2WithRSAEncryption and
// md4WithRSAEncryption OIDs (the certificate comes back with
// UnknownSignatureAlgorithm), so the issuer signature used to go unreported.
// It is now named from the OID and rated like every other signature over a
// broken digest — for a self-signed certificate too.
func TestCert_UnnamedClassicalSignatureOID(t *testing.T) {
	tests := []struct {
		oid    asn1.ObjectIdentifier
		name   string
		broken bool
	}{
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 2}, "md2WithRSAEncryption", true},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 3}, "md4WithRSAEncryption", true},
		{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 27}, "dsaWithSHA1-old", true},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 14}, "sha224WithRSAEncryption", false},
	}
	for _, tt := range tests {
		for _, selfSigned := range []bool{false, true} {
			der := buildCert(t, certOpts{cn: "legacy.example", sigOID: tt.oid, selfSigned: selfSigned})
			if cert, err := x509.ParseCertificate(der); err != nil || cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
				t.Fatalf("%s: test premise: crypto/x509 parsed it as %v (err %v), want UnknownSignatureAlgorithm", tt.name, cert.SignatureAlgorithm, err)
			}
			dir := t.TempDir()
			writeFile(t, dir, "leaf.crt", pemEncode("CERTIFICATE", der))
			ff := runScan(t, dir)
			sig := findByAlg(ff, tt.name)
			if selfSigned && !tt.broken {
				// A sound self-signature is the subject key's own: no second finding.
				if sig != nil || len(ff) != 1 {
					t.Errorf("%s self-signed: want the key finding only, got:\n  %s", tt.name, describe(ff))
				}
				continue
			}
			if sig == nil || len(ff) != 2 || !strings.HasPrefix(sig.RawIdentifier, "certificate-signature ") {
				t.Fatalf("%s (self-signed=%v): want key + %s signature findings, got:\n  %s", tt.name, selfSigned, tt.name, describe(ff))
			}
			c := quantum.ClassifyAlgorithm(sig.Algorithm.Name, sig.Algorithm.Primitive, 0)
			wantRisk, wantSev := quantum.RiskVulnerable, quantum.SeverityHigh
			if tt.broken {
				wantRisk, wantSev = quantum.RiskDeprecated, quantum.SeverityCritical
			}
			if c.Risk != wantRisk || c.Severity != wantSev || c.TargetAlgorithm != "ML-DSA-65" || c.HNDLRisk != quantum.HNDLDeferred {
				t.Errorf("%s: classified %s/%s/%s → %q", tt.name, c.Risk, c.Severity, c.HNDLRisk, c.TargetAlgorithm)
			}
			if tt.broken != strings.Contains(c.Recommendation, "classically broken") {
				t.Errorf("%s: recommendation = %q", tt.name, c.Recommendation)
			}
		}
	}
	// An OID in neither table still yields no signature finding.
	dir := t.TempDir()
	writeFile(t, dir, "leaf.crt", pemEncode("CERTIFICATE",
		buildCert(t, certOpts{cn: "odd.example", sigOID: asn1.ObjectIdentifier{1, 2, 3, 4, 5}})))
	if ff := runScan(t, dir); len(ff) != 1 {
		t.Errorf("unknown signature OID: want the key finding only, got:\n  %s", describe(ff))
	}
}

// A self-signed certificate is signed by its own key: one finding, not two.
func TestCert_SelfSignedSingleFinding(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "ca.pem", pemEncode("CERTIFICATE", buildCert(t, certOpts{cn: "root", selfSigned: true})))
	ff := runScan(t, dir)
	if len(ff) != 1 || ff[0].Algorithm.Name != "RSA" {
		t.Fatalf("want a single RSA finding, got:\n  %s", describe(ff))
	}
}

func TestCert_ValidityAgainstDeadlines(t *testing.T) {
	day := func(y int) time.Time { return time.Date(y, 6, 1, 0, 0, 0, 0, time.UTC) }
	// Pin the clock: with the real one the 2032 case turns "expired" once
	// that date passes.
	origNow := now
	now = func() time.Time { return day(2026) }
	t.Cleanup(func() { now = origNow })
	tests := []struct {
		name       string
		opts       certOpts
		wantRec    string
		wantRaw    string
		notWantRec string
	}{
		{
			name:    "rsa cert valid until 2032",
			opts:    certOpts{cn: "long.example", selfSigned: true, notBefore: day(2025), notAfter: day(2032)},
			wantRec: "beyond NIST IR 8547 deprecation (2030)",
			wantRaw: "not-after=2032-06-01",
		},
		{
			name:    "rsa cert valid until 2040",
			opts:    certOpts{cn: "ca.example", selfSigned: true, notBefore: day(2020), notAfter: day(2040)},
			wantRec: "disallowance (2035)",
			wantRaw: "valid-beyond-2035",
		},
		{
			name:    "expired",
			opts:    certOpts{cn: "old.example", selfSigned: true, notBefore: day(2015), notAfter: day(2020)},
			wantRec: "expired",
			wantRaw: "expired",
		},
		{
			name:       "rsa cert expiring before 2030",
			opts:       certOpts{cn: "short.example", selfSigned: true, notBefore: day(2026), notAfter: day(2029)},
			notWantRec: "8547",
			wantRaw:    "not-before=2026-06-01",
		},
		{
			name:       "pqc cert valid until 2040 is fine",
			opts:       certOpts{cn: "pq.example", spkiOID: oidMLDSA65, sigOID: oidMLDSA65, notBefore: day(2026), notAfter: day(2040)},
			notWantRec: "8547",
			wantRaw:    `issuer="Test RSA CA"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "c.pem", pemEncode("CERTIFICATE", buildCert(t, tc.opts)))
			ff := runScan(t, dir)
			var f *findings.UnifiedFinding
			for i := range ff {
				if strings.HasPrefix(ff[i].RawIdentifier, "certificate ") {
					f = &ff[i]
				}
			}
			if f == nil {
				t.Fatalf("no certificate finding:\n  %s", describe(ff))
			}
			if tc.wantRec != "" && !strings.Contains(f.Recommendation, tc.wantRec) {
				t.Errorf("Recommendation = %q, want it to contain %q", f.Recommendation, tc.wantRec)
			}
			if tc.notWantRec != "" && strings.Contains(f.Recommendation, tc.notWantRec) {
				t.Errorf("Recommendation = %q, must not contain %q", f.Recommendation, tc.notWantRec)
			}
			if !strings.Contains(f.RawIdentifier, tc.wantRaw) {
				t.Errorf("RawIdentifier = %q, want it to contain %q", f.RawIdentifier, tc.wantRaw)
			}
		})
	}
}

func TestScan_DotDirectories(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pemEncode("EC PRIVATE KEY", ecDER)
	dir := t.TempDir()
	writeFile(t, dir, filepath.Join(".ssh", "id_ecdsa"), keyPEM)
	writeFile(t, dir, filepath.Join(".certs", "server.key"), keyPEM)
	writeFile(t, dir, filepath.Join(".secrets", "nested", "signing.pem"), keyPEM)
	for _, skipped := range []string{".git", ".hg", ".svn", ".terraform", ".venv", "node_modules"} {
		writeFile(t, dir, filepath.Join(skipped, "x", "server.key"), keyPEM)
	}
	ff := runScan(t, dir)
	got := map[string]bool{}
	for _, f := range ff {
		rel, _ := filepath.Rel(dir, f.Location.File)
		got[filepath.ToSlash(rel)] = true
	}
	for _, want := range []string{".ssh/id_ecdsa", ".certs/server.key", ".secrets/nested/signing.pem"} {
		if !got[want] {
			t.Errorf("%s not scanned", want)
		}
	}
	if len(ff) != 3 {
		t.Errorf("got %d findings, want 3:\n  %s", len(ff), describe(ff))
	}
}

func TestScan_CSRFiles(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "csr.example"},
	}, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, dir, "server.csr", pemEncode("CERTIFICATE REQUEST", csrDER))
	writeFile(t, dir, "binary.req", csrDER)
	ff := runScan(t, dir)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2:\n  %s", len(ff), describe(ff))
	}
	for _, f := range ff {
		if f.Algorithm == nil || f.Algorithm.Name != "ECDSA" || f.Algorithm.KeySize != 384 ||
			!strings.Contains(f.RawIdentifier, `cn="csr.example"`) {
			t.Errorf("unexpected CSR finding: %s", describe([]findings.UnifiedFinding{f}))
		}
	}
}

func TestScan_Keystores(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"identity.p12", "client.pfx", "app.jks", "release.keystore", "android.bks"} {
		writeFile(t, dir, name, []byte{0x30, 0x82, 0x01, 0x02, 0x03})
	}
	ff := runScan(t, dir)
	if len(ff) != 5 {
		t.Fatalf("got %d findings, want 5:\n  %s", len(ff), describe(ff))
	}
	for _, f := range ff {
		if f.Algorithm != nil || !strings.Contains(f.RawIdentifier, "keystore committed to repository") {
			t.Errorf("unexpected keystore finding: %s", describe([]findings.UnifiedFinding{f}))
		}
	}
}

func TestScan_PKCS7Bundle(t *testing.T) {
	type signedData struct {
		Version      int
		DigestAlgs   asn1.RawValue
		ContentInfo  asn1.RawValue
		Certificates asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos  asn1.RawValue
	}
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}
	certs := append(buildCert(t, certOpts{cn: "one.example", selfSigned: true}),
		buildCert(t, certOpts{cn: "two.example", selfSigned: true})...)
	emptySet := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true}
	oidData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	sd := mustMarshal(t, signedData{
		Version:      1,
		DigestAlgs:   emptySet,
		ContentInfo:  asn1.RawValue{FullBytes: mustMarshal(t, struct{ T asn1.ObjectIdentifier }{oidData})},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs},
		SignerInfos:  emptySet,
	})
	p7 := mustMarshal(t, contentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd},
	})
	dir := t.TempDir()
	writeFile(t, dir, "chain.p7b", pemEncode("PKCS7", p7))
	writeFile(t, dir, "chain.p7c", p7)
	ff := runScan(t, dir)
	if len(ff) != 4 {
		t.Fatalf("got %d findings, want 2 certs from each bundle:\n  %s", len(ff), describe(ff))
	}
	for _, f := range ff {
		if f.Algorithm == nil || f.Algorithm.Name != "RSA" {
			t.Errorf("unexpected finding: %s", describe([]findings.UnifiedFinding{f}))
		}
	}
}

func TestScan_KubernetesSecretAndEmbeddedPEM(t *testing.T) {
	certPEM := pemEncode("CERTIFICATE", buildCert(t, certOpts{cn: "k8s.example", selfSigned: true}))
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pemEncode("EC PRIVATE KEY", ecDER)

	secret := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls\ntype: kubernetes.io/tls\ndata:\n" +
		"  tls.crt: " + base64.StdEncoding.EncodeToString(certPEM) + "\n" +
		"  tls.key: " + base64.StdEncoding.EncodeToString(keyPEM) + "\n"

	// stringData with a YAML block scalar: PEM lines are indented.
	indented := "    " + strings.ReplaceAll(strings.TrimSpace(string(keyPEM)), "\n", "\n    ")
	stringData := "apiVersion: v1\nkind: Secret\nstringData:\n  tls.key: |\n" + indented + "\n"

	// JSON: PEM inside a string with escaped newlines.
	jsonDoc := `{"name": "svc", "private_key": "` + strings.ReplaceAll(strings.TrimSpace(string(keyPEM)), "\n", `\n`) + `\n"}` + "\n"

	dir := t.TempDir()
	writeFile(t, dir, "secret.yaml", []byte(secret))
	writeFile(t, dir, "string-secret.yml", []byte(stringData))
	writeFile(t, dir, "service-account.json", []byte(jsonDoc))
	writeFile(t, dir, "plain.yaml", []byte("a: 1\nb: two\n"))
	ff := runScan(t, dir)

	byFile := map[string][]findings.UnifiedFinding{}
	for _, f := range ff {
		byFile[filepath.Base(f.Location.File)] = append(byFile[filepath.Base(f.Location.File)], f)
	}
	if got := byFile["secret.yaml"]; len(got) != 2 {
		t.Errorf("secret.yaml: got %d findings, want cert + key:\n  %s", len(got), describe(got))
	} else {
		if got[0].Algorithm.Name != "RSA" || got[0].Location.Line != 7 || !strings.Contains(got[0].RawIdentifier, `cn="k8s.example"`) {
			t.Errorf("tls.crt finding wrong: line=%d %s", got[0].Location.Line, describe(got[:1]))
		}
		if got[1].Algorithm.Name != "ECDSA" || got[1].Location.Line != 8 || !strings.Contains(got[1].RawIdentifier, privateKeyRawID) {
			t.Errorf("tls.key finding wrong: line=%d %s", got[1].Location.Line, describe(got[1:]))
		}
	}
	if got := byFile["string-secret.yml"]; len(got) != 1 || got[0].Algorithm.Name != "ECDSA" || got[0].Location.Line != 5 {
		t.Errorf("string-secret.yml: want one ECDSA key on line 5, got:\n  %s", describe(got))
	}
	if got := byFile["service-account.json"]; len(got) != 1 || got[0].Algorithm.Name != "ECDSA" || got[0].Location.Line != 1 {
		t.Errorf("service-account.json: want one ECDSA key on line 1, got:\n  %s", describe(got))
	}
	if len(byFile["plain.yaml"]) != 0 {
		t.Errorf("plain.yaml produced findings")
	}
}
