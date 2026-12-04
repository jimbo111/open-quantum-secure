package cryptoscan

// End-to-end test against a real cryptoscan binary on PATH (verified with
// cryptoscan 1.5.0). Opt-in via OQS_CRYPTOSCAN_E2E=1; skipped otherwise.
// Pins the command line, the JSON schema, and the mapping from cryptoscan's
// algorithm families to specific algorithms.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

var e2eFixture = map[string]string{
	"a.go": `package main

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kex, _ := ecdh.P256().GenerateKey(rand.Reader)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := md5.New()
	s := sha256.Sum256(data)
	_ = tls.CurveID(tls.X25519MLKEM768)
}
`,
	"b.py": `import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
h = hashlib.sha1(data)
d = hashlib.sha3_256(data)
kem = oqs.KeyEncapsulation("ML-KEM-768")
sig = oqs.Signature("ML-DSA-65")
old = oqs.KeyEncapsulation("Kyber768")
`,
	"c.js": `const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
`,
	"nginx.conf": `server {
    ssl_protocols TLSv1.2;
    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
}
`,
	// Present in the tree but not an algorithm finding: must not surface.
	"settings.py": `key_size=2048
`,
}

func TestE2E_RealCryptoscan(t *testing.T) {
	if os.Getenv("OQS_CRYPTOSCAN_E2E") == "" {
		t.Skip("set OQS_CRYPTOSCAN_E2E=1 to run")
	}
	e := New()
	if !e.Available() {
		t.Fatal("cryptoscan not on PATH")
	}
	if v := e.Version(); !strings.Contains(strings.ToLower(v), "cryptoscan") {
		t.Errorf("Version() = %q, want the cryptoscan --version banner", v)
	}

	dir := t.TempDir()
	for name, content := range e2eFixture {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A repository-supplied config must not be able to switch findings off:
	// without --no-config this one hides every RSA and MD5 finding.
	if err := os.WriteFile(filepath.Join(dir, ".cryptoscan.yaml"), []byte("ignore:\n  patterns:\n    - \"RSA-*\"\n  categories:\n    - \"Broken Hash\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	// got: "file:line name" -> "primitive/keySize/mode/curve raw=<family>"
	got := map[string]string{}
	for _, f := range res {
		if f.Algorithm == nil {
			t.Errorf("finding without an algorithm: %+v", f)
			continue
		}
		if f.SourceEngine != "cryptoscan" {
			t.Errorf("sourceEngine = %q", f.SourceEngine)
		}
		if !filepath.IsAbs(f.Location.File) {
			t.Errorf("file %q is not absolute", f.Location.File)
		}
		a := f.Algorithm
		key := fmt.Sprintf("%s:%d %s", filepath.Base(f.Location.File), f.Location.Line, a.Name)
		val := fmt.Sprintf("%s/%d/%s/%s raw=%s", a.Primitive, a.KeySize, a.Mode, a.Curve, f.RawIdentifier)
		t.Logf("%-32s %s", key, val)
		if _, dup := got[key]; !dup || a.KeySize > 0 {
			got[key] = val
		}
	}

	want := map[string]string{
		// Go: the ECC family is split into what the source actually names.
		"a.go:4 RSA":             "asymmetric/0// raw=RSA",
		"a.go:5 ECDSA":           "signature/0// raw=ECC",
		"a.go:6 ECDH":            "key-exchange/0// raw=ECC",
		"a.go:7 Ed25519":         "signature/0// raw=ECC",
		"a.go:8 MD5":             "hash/0// raw=MD5",
		"a.go:9 SHA-256":         "hash/0// raw=SHA-2", // only with --include-quantum-safe
		"a.go:10 X25519MLKEM768": "kem/0// raw=Hybrid-KEM",
		// Python: PQC parameter sets, and draft Kyber kept apart from ML-KEM.
		"b.py:3 SHA-1":      "hash/0// raw=SHA-1",
		"b.py:4 SHA3-256":   "hash/0// raw=SHA-3",
		"b.py:5 ML-KEM-768": "kem/0// raw=ML-KEM",
		"b.py:6 ML-DSA-65":  "signature/0// raw=ML-DSA",
		"b.py:7 Kyber768":   "kem/0// raw=ML-KEM",
		// JavaScript: key sizes.
		"c.js:1 AES": "symmetric/256/GCM/ raw=AES",
		"c.js:2 RSA": "asymmetric/2048// raw=RSA",
		// Config: protocol version, and ECDHE not reported as finite-field DH.
		"nginx.conf:2 TLSv1.2": "protocol/0// raw=TLS",
		"nginx.conf:3 ECDH":    "key-exchange/0// raw=DH",
	}
	for key, val := range want {
		if got[key] != val {
			t.Errorf("%s: got %q, want %q", key, got[key], val)
		}
	}
	for key := range got {
		if strings.HasPrefix(key, "settings.py:") {
			t.Errorf("unexpected finding %s (a bare key size names no algorithm)", key)
		}
		for _, family := range []string{" ECC", " Hybrid-KEM", " SHA-2", " SHA-3", " TLS"} {
			if strings.HasSuffix(key, family) && !strings.HasPrefix(key, "a.go:5 ") && !strings.HasPrefix(key, "a.go:6 ") {
				t.Errorf("%s: family name %q was not refined", key, strings.TrimSpace(family))
			}
		}
	}
}
