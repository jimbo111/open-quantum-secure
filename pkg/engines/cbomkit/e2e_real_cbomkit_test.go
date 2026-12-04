package cbomkit

// End-to-end test against a real cbomkit-theia binary on PATH (written
// against cbomkit-theia v1.1.2). Opt-in via OQS_CBOMKIT_E2E=1; skipped
// otherwise. Pins the command line (`cbomkit-theia dir <path>`, CBOM on
// stdout) and the normalization of the CycloneDX components cbomkit-theia
// emits for a certificate, a private key and an openssl.cnf.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

const e2eOpenSSLConf = `openssl_conf = default_conf

[default_conf]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.2
MaxProtocol = TLSv1.3
CipherString = ECDHE-ECDSA-AES256-GCM-SHA384
Ciphersuites = TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
`

// writeE2EFixture creates, under dir:
//
//	certs/server.crt     RSA-2048 leaf certificate signed by an ECDSA P-256 CA
//	keys/server.key      the leaf's RSA private key (PKCS#1 PEM)
//	etc/ssl/openssl.cnf  TLS 1.2-1.3 with two cipher suites
//	src/main.go          no cryptographic assets
//
// The key material is generated per run; nothing secret is committed.
func writeE2EFixture(t *testing.T, dir string) {
	t.Helper()
	write := func(rel string, data []byte) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OQS E2E Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "server.oqs-e2e.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		DNSNames:     []string{"server.oqs-e2e.test"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	write("certs/server.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	write("keys/server.key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(leafKey)}))
	write("etc/ssl/openssl.cnf", []byte(e2eOpenSSLConf))
	write("src/main.go", []byte("package main\n\nfunc main() {}\n"))
}

func TestE2E_RealCbomkitTheia(t *testing.T) {
	if os.Getenv("OQS_CBOMKIT_E2E") == "" {
		t.Skip("set OQS_CBOMKIT_E2E=1 to run against a real cbomkit-theia binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_CBOMKIT_E2E is set but cbomkit-theia is not on PATH")
	}

	dir := t.TempDir()
	writeE2EFixture(t, dir)

	fs, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	type row struct {
		file, name, primitive, mode string
		line, keySize               int
		rawID                       string
	}
	var rows []row
	for _, f := range fs {
		if f.Algorithm == nil {
			t.Errorf("finding without algorithm: %+v", f)
			continue
		}
		if f.SourceEngine != "cbomkit-theia" {
			t.Errorf("SourceEngine = %q", f.SourceEngine)
		}
		rel, err := filepath.Rel(dir, f.Location.File)
		if err != nil || strings.HasPrefix(rel, "..") {
			t.Errorf("finding outside the scan root: %s", f.Location.File)
		}
		r := row{filepath.ToSlash(rel), f.Algorithm.Name, f.Algorithm.Primitive, f.Algorithm.Mode,
			f.Location.Line, f.Algorithm.KeySize, f.RawIdentifier}
		rows = append(rows, r)
		t.Logf("%-20s line %d  %-12s %-12s size=%d mode=%s  [%s]", r.file, r.line, r.name, r.primitive, r.keySize, r.mode, r.rawID)
	}

	has := func(desc string, match func(row) bool) {
		t.Helper()
		for _, r := range rows {
			if match(r) {
				return
			}
		}
		t.Errorf("missing finding: %s", desc)
	}

	// Certificate: the RSA-2048 subject key and the CA's ECDSA signature.
	has("certs/server.crt RSA 2048 subject key", func(r row) bool {
		return r.file == "certs/server.crt" && r.line == 1 && r.name == "RSA" && r.keySize == 2048 &&
			r.rawID == `certificate cn="server.oqs-e2e.test" issuer="OQS E2E Test CA"`
	})
	has("certs/server.crt ECDSA-SHA256 issuer signature", func(r row) bool {
		return r.file == "certs/server.crt" && r.line == 1 && r.name == "ECDSA-SHA256" && r.primitive == "signature" &&
			strings.HasPrefix(r.rawID, "certificate-signature ")
	})
	// Private key, found by the secrets plugin.
	has("keys/server.key RSA 2048 private key", func(r row) bool {
		return r.file == "keys/server.key" && r.line == 1 && r.name == "RSA" && r.keySize == 2048 &&
			r.primitive == "asymmetric" && r.rawID == "private-key"
	})
	// openssl.cnf: both protocol versions and the cipher suites' algorithms.
	for _, proto := range []string{"TLSv1.2", "TLSv1.3"} {
		has("etc/ssl/openssl.cnf "+proto, func(r row) bool {
			return r.file == "etc/ssl/openssl.cnf" && r.name == proto && r.primitive == "protocol"
		})
	}
	has("etc/ssl/openssl.cnf AES-128-GCM", func(r row) bool {
		return r.file == "etc/ssl/openssl.cnf" && r.name == "AES" && r.keySize == 128 && r.mode == "GCM" && r.primitive == "symmetric"
	})
	has("etc/ssl/openssl.cnf AES-256-GCM", func(r row) bool {
		return r.file == "etc/ssl/openssl.cnf" && r.name == "AES" && r.keySize == 256 && r.mode == "GCM"
	})
	has("etc/ssl/openssl.cnf ECDHE", func(r row) bool {
		return r.file == "etc/ssl/openssl.cnf" && r.name == "ECDHE" && r.primitive == "key-exchange"
	})
	has("etc/ssl/openssl.cnf SHA-256", func(r row) bool {
		return r.file == "etc/ssl/openssl.cnf" && r.name == "SHA-256" && r.primitive == "hash"
	})

	// The components that only describe the certificate (its public key
	// material, "SHA256", the CA's "ECDSA") and the secrets plugin's generic
	// "private-key" row must not surface as findings of their own.
	seen := map[string]int{}
	for _, r := range rows {
		seen[fmt.Sprintf("%s|%d|%s|%d", r.file, r.line, r.name, r.keySize)]++
		if r.file == "src/main.go" {
			t.Errorf("finding in a file with no cryptographic asset: %+v", r)
		}
		if r.name == "private-key" || r.name == "server.oqs-e2e.test" {
			t.Errorf("non-algorithm component surfaced as a finding: %+v", r)
		}
	}
	for key, n := range seen {
		if n > 1 {
			t.Errorf("duplicate finding %s (%d times)", key, n)
		}
	}
	certRows := 0
	for _, r := range rows {
		if r.file == "certs/server.crt" {
			certRows++
		}
	}
	if certRows != 2 {
		t.Errorf("certs/server.crt: %d findings, want 2 (subject key, issuer signature)", certRows)
	}
}

// An empty directory yields an empty CBOM, not an error.
func TestE2E_RealCbomkitTheia_NoAssets(t *testing.T) {
	if os.Getenv("OQS_CBOMKIT_E2E") == "" {
		t.Skip("set OQS_CBOMKIT_E2E=1 to run against a real cbomkit-theia binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_CBOMKIT_E2E is set but cbomkit-theia is not on PATH")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("nothing to see\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("got %d findings in a directory with no cryptographic assets: %+v", len(fs), fs)
	}
}
