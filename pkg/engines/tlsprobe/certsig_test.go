package tlsprobe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// TestLookupPQCSigAlgName verifies the OID → name mapping table.
func TestLookupPQCSigAlgName(t *testing.T) {
	tests := []struct {
		oid  string
		want string
	}{
		{"2.16.840.1.101.3.4.3.17", "mldsa44"},
		{"2.16.840.1.101.3.4.3.18", "mldsa65"},
		{"2.16.840.1.101.3.4.3.19", "mldsa87"},
		{"2.16.840.1.101.3.4.3.20", "slhdsa-sha2-128s"},
		{"2.16.840.1.101.3.4.3.31", "slhdsa-shake-256f"},
		{"1.2.3.4.5.6", ""},         // unknown OID → empty
		{"", ""},                    // empty OID → empty
	}
	for _, tc := range tests {
		got := quantum.LookupPQCSigAlgName(tc.oid)
		if got != tc.want {
			t.Errorf("LookupPQCSigAlgName(%q) = %q, want %q", tc.oid, got, tc.want)
		}
	}
}

// TestClassifyAlgorithm_PQCSigAlgNames verifies that ML-DSA and SLH-DSA OID-derived
// names (as produced by the TLS probe cert-sig extraction) classify as quantum-safe.
func TestClassifyAlgorithm_PQCSigAlgNames(t *testing.T) {
	pqcNames := []string{
		"mldsa44", "mldsa65", "mldsa87",
		"slhdsa-sha2-128s", "slhdsa-sha2-256f",
		"slhdsa-shake-128s", "slhdsa-shake-256f",
	}
	for _, name := range pqcNames {
		c := quantum.ClassifyAlgorithm(name, "digital-signature", 0)
		if c.Risk != quantum.RiskSafe {
			t.Errorf("ClassifyAlgorithm(%q, digital-signature, 0) risk = %q, want %q",
				name, c.Risk, quantum.RiskSafe)
		}
	}
}

// TestClassifyAlgorithm_ClassicalSigAlg verifies that classical cert sig alg key
// components (RSA, ECDSA) classify as quantum-vulnerable.
func TestClassifyAlgorithm_ClassicalSigAlg(t *testing.T) {
	cases := []struct {
		name string
		want quantum.Risk
	}{
		{"RSA", quantum.RiskVulnerable},
		{"ECDSA", quantum.RiskVulnerable},
		{"Ed25519", quantum.RiskVulnerable},
	}
	for _, tc := range cases {
		c := quantum.ClassifyAlgorithm(tc.name, "signature", 0)
		if c.Risk != tc.want {
			t.Errorf("ClassifyAlgorithm(%q) risk = %q, want %q", tc.name, c.Risk, tc.want)
		}
	}
}

// TestObservationToFindings_CertSigFinding verifies that observationToFindings
// emits a #cert-sig finding when LeafCertSigAlgo is set.
func TestObservationToFindings_CertSigFinding(t *testing.T) {
	result := ProbeResult{
		Target:          "example.com:443",
		ResolvedIP:      "93.184.216.34",
		TLSVersion:      0x0303, // TLS 1.2 negotiated (no separate kex finding for 1.2)
		CipherSuiteID:   0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA (known but not in default registry)
		CipherSuiteName: "TLS_RSA_WITH_AES_128_CBC_SHA",
		LeafCertKeyAlgo: "RSA",
		LeafCertKeySize: 2048,
		LeafCertSigAlgo: "SHA256-RSA",
	}

	ff := observationToFindings(result)

	var certSigFinding *findings.UnifiedFinding
	for i := range ff {
		if strings.HasSuffix(ff[i].Location.File, "#cert-sig") {
			certSigFinding = &ff[i]
			break
		}
	}
	if certSigFinding == nil {
		t.Fatal("expected a #cert-sig finding, got none")
	}
	if certSigFinding.Algorithm == nil {
		t.Fatal("#cert-sig finding has nil Algorithm")
	}
	if certSigFinding.Algorithm.Name != "SHA256-RSA" {
		t.Errorf("#cert-sig Algorithm.Name = %q, want %q", certSigFinding.Algorithm.Name, "SHA256-RSA")
	}
	if certSigFinding.Algorithm.Primitive != "digital-signature" {
		t.Errorf("#cert-sig Primitive = %q, want %q", certSigFinding.Algorithm.Primitive, "digital-signature")
	}
}

// TestObservationToFindings_PQCCertSigFinding verifies #cert-sig for a PQC sig alg.
func TestObservationToFindings_PQCCertSigFinding(t *testing.T) {
	result := ProbeResult{
		Target:             "pqc.example.com:443",
		ResolvedIP:         "192.0.2.1",
		TLSVersion:         0x0304,
		CipherSuiteID:      0x1302,
		CipherSuiteName:    "TLS_AES_256_GCM_SHA384",
		NegotiatedGroupID:  0x11EC, // X25519MLKEM768
		LeafCertKeyAlgo:    "RSA",
		LeafCertKeySize:    2048,
		LeafCertSigAlgo:    "mldsa65",
		LeafCertSigAlgOID:  "2.16.840.1.101.3.4.3.18",
	}

	ff := observationToFindings(result)

	var certSigFinding *findings.UnifiedFinding
	for i := range ff {
		if strings.HasSuffix(ff[i].Location.File, "#cert-sig") {
			certSigFinding = &ff[i]
			break
		}
	}
	if certSigFinding == nil {
		t.Fatal("expected a #cert-sig finding for PQC cert, got none")
	}
	if certSigFinding.Algorithm.Name != "mldsa65" {
		t.Errorf("#cert-sig Algorithm.Name = %q, want %q", certSigFinding.Algorithm.Name, "mldsa65")
	}
}

// TestObservationToFindings_UnknownCertSigAlg verifies graceful handling when
// the cert has an unrecognized signature algorithm OID.
func TestObservationToFindings_UnknownCertSigAlg(t *testing.T) {
	result := ProbeResult{
		Target:            "unknown.example.com:443",
		ResolvedIP:        "192.0.2.2",
		TLSVersion:        0x0303,
		CipherSuiteID:     0x002f,
		CipherSuiteName:   "TLS_RSA_WITH_AES_128_CBC_SHA",
		LeafCertKeyAlgo:   "RSA",
		LeafCertKeySize:   2048,
		LeafCertSigAlgo:   "unknown-9.9.9.9.9",
		LeafCertSigAlgOID: "9.9.9.9.9",
	}

	// Must not panic.
	ff := observationToFindings(result)

	var certSigFinding *findings.UnifiedFinding
	for i := range ff {
		if strings.HasSuffix(ff[i].Location.File, "#cert-sig") {
			certSigFinding = &ff[i]
			break
		}
	}
	if certSigFinding == nil {
		t.Fatal("expected a #cert-sig finding even for unknown OID")
	}
	// Name should start with "unknown-"
	if !strings.HasPrefix(certSigFinding.Algorithm.Name, "unknown-") {
		t.Errorf("#cert-sig Algorithm.Name = %q, want prefix 'unknown-'", certSigFinding.Algorithm.Name)
	}
}

// TestExtractSigAlgOIDFromRawTBS_ECDSACert verifies that extractSigAlgOIDFromRawTBS
// returns the correct OID for a real ECDSA self-signed certificate.
func TestExtractSigAlgOIDFromRawTBS_ECDSACert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	got := extractSigAlgOIDFromRawTBS(cert.RawTBSCertificate)
	// ecdsa-with-SHA256 OID per RFC 5480 / ANSI X9.62
	const wantOID = "1.2.840.10045.4.3.2"
	if got != wantOID {
		t.Errorf("extractSigAlgOIDFromRawTBS = %q, want %q", got, wantOID)
	}
}

// TestExtractSigAlgOIDFromRawTBS verifies the ASN.1 parser on a known cert DER snippet.
// We use an empty/nil input to verify graceful error handling (no panic).
func TestExtractSigAlgOIDFromRawTBS_InvalidInput(t *testing.T) {
	// Empty input → must return "" without panicking.
	oid := extractSigAlgOIDFromRawTBS(nil)
	if oid != "" {
		t.Errorf("extractSigAlgOIDFromRawTBS(nil) = %q, want empty", oid)
	}

	oid = extractSigAlgOIDFromRawTBS([]byte{0x30, 0x00}) // empty SEQUENCE
	if oid != "" {
		// Parsing an empty TBSCertificate may fail gracefully; either "" is fine.
		t.Logf("extractSigAlgOIDFromRawTBS(empty SEQUENCE) = %q", oid)
	}
}

// patchedSigOIDCert returns a parsed RSA-signed certificate whose signature
// algorithm OID (sha256WithRSAEncryption, 1.2.840.113549.1.1.11) has its last
// arc replaced in both the TBSCertificate and the outer AlgorithmIdentifier.
// The signature no longer verifies, which the probe never checks.
func patchedSigOIDCert(t *testing.T, lastArc byte) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(7),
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
	cert, err := x509.ParseCertificate(bytes.ReplaceAll(der, sha256RSA, patched))
	if err != nil {
		t.Fatalf("ParseCertificate (patched): %v", err)
	}
	return cert
}

// TestCertInfoFrom_UnnamedClassicalSigOID: a real certificate carrying a
// signature OID crypto/x509 does not name — md2WithRSAEncryption (Go prints
// the MD2WithRSA constant as "1" and never parses the OID), md4, sha224 — is
// reported under its object name rather than "unknown-<oid>", and the
// resulting cert-sig finding classifies as a signature over that digest.
func TestCertInfoFrom_UnnamedClassicalSigOID(t *testing.T) {
	tests := []struct {
		arc    byte
		oid    string
		name   string
		broken bool
	}{
		{0x02, "1.2.840.113549.1.1.2", "md2WithRSAEncryption", true},
		{0x03, "1.2.840.113549.1.1.3", "md4WithRSAEncryption", true},
		{0x0e, "1.2.840.113549.1.1.14", "sha224WithRSAEncryption", false},
	}
	for _, tt := range tests {
		cert := patchedSigOIDCert(t, tt.arc)
		if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			t.Fatalf("%s: test premise: crypto/x509 names it %v", tt.name, cert.SignatureAlgorithm)
		}
		ci := certInfoFrom(cert)
		if ci.SigAlgo != tt.name || ci.SigAlgOID != tt.oid {
			t.Fatalf("certInfoFrom: SigAlgo = %q (OID %q), want %q (%s)", ci.SigAlgo, ci.SigAlgOID, tt.name, tt.oid)
		}

		ff := observationToFindings(ProbeResult{
			Target: "legacy.example:443", ResolvedIP: "192.0.2.1",
			TLSVersion: 0x0303, CipherSuiteID: 0x002f, CipherSuiteName: "TLS_RSA_WITH_AES_128_CBC_SHA",
			LeafCertKeyAlgo: ci.KeyAlgo, LeafCertKeySize: ci.KeySize,
			LeafCertSigAlgo: ci.SigAlgo, LeafCertSigAlgOID: ci.SigAlgOID,
		})
		var sig *findings.UnifiedFinding
		for i := range ff {
			if strings.HasSuffix(ff[i].Location.File, "#cert-sig") {
				sig = &ff[i]
			}
		}
		if sig == nil || sig.Algorithm == nil || sig.Algorithm.Name != tt.name {
			t.Fatalf("%s: no #cert-sig finding under that name: %+v", tt.name, sig)
		}
		c := quantum.ClassifyAlgorithm(sig.Algorithm.Name, sig.Algorithm.Primitive, sig.Algorithm.KeySize)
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

	// MD5 and SHA-1 are named by crypto/x509 itself and keep Go's spelling.
	for arc, want := range map[byte]string{0x04: "MD5-RSA", 0x05: "SHA1-RSA"} {
		if ci := certInfoFrom(patchedSigOIDCert(t, arc)); ci.SigAlgo != want {
			t.Errorf("arc %d: SigAlgo = %q, want %q", arc, ci.SigAlgo, want)
		}
	}
	// An OID in neither table is still reported as unknown-<oid>.
	if ci := certInfoFrom(patchedSigOIDCert(t, 0x7f)); ci.SigAlgo != "unknown-1.2.840.113549.1.1.127" {
		t.Errorf("unlisted OID: SigAlgo = %q, want unknown-1.2.840.113549.1.1.127", ci.SigAlgo)
	}
}
