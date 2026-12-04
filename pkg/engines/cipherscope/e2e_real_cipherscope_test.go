package cipherscope

// End-to-end test against a real cipherscope binary on PATH (verified with
// cipherscope 0.3.0, built from the v0.3.0 tag). Opt-in via
// OQS_CIPHERSCOPE_E2E=1; skipped otherwise. Pins the command line
// (--roots/--output -/--max-file-mb), the JSONL schema (assetType,
// identifier, path, evidence.line/column, metadata.primitive/keySize/mode)
// and the normalization of identifiers and primitives.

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

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kex, _ := ecdh.X25519().GenerateKey(rand.Reader)
	h := md5.Sum(data)
	s := sha256.Sum256(data)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
}
`,
	"b.py": `import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
xk = x25519.X25519PrivateKey.generate()
digest = hashlib.sha1(data).hexdigest()
aead = AESGCM(AESGCM.generate_key(bit_length=256))
`,
	"C.java": `import javax.crypto.Cipher;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;

class C {
    void m() throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        Signature s = Signature.getInstance("SHA256withRSA");
        KeyPairGenerator kg = KeyPairGenerator.getInstance("RSA");
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
`,
	"d.c": `#include <openssl/evp.h>
#include <openssl/rsa.h>

void f(void) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_DigestInit_ex(md, EVP_sha1(), NULL);
    RSA_generate_key_ex(rsa, 2048, e, NULL);
}
`,
}

func TestE2E_RealCipherscope(t *testing.T) {
	if os.Getenv("OQS_CIPHERSCOPE_E2E") == "" {
		t.Skip("set OQS_CIPHERSCOPE_E2E=1 to run")
	}
	e := New()
	if !e.Available() {
		t.Fatal("cipherscope not on PATH")
	}
	if v := e.Version(); !strings.HasPrefix(v, "cipherscope ") {
		t.Errorf("Version() = %q, want the cipherscope --version banner", v)
	}

	dir := t.TempDir()
	for name, content := range e2eFixture {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// --max-file-mb is passed through: a 2 MB source file is skipped at 1.
	big := "package main\n\nfunc big() { _ = des.NewCipher }\n// " + strings.Repeat("x", 2<<20) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "big.go"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir, MaxFileMB: 1})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	// got: "file:line name" -> "primitive/keySize/mode raw=<identifier>" for
	// algorithms, "file library" -> "" for libraries.
	got := map[string]string{}
	for _, f := range res {
		if f.SourceEngine != "cipherscope" {
			t.Errorf("sourceEngine = %q", f.SourceEngine)
		}
		if !filepath.IsAbs(f.Location.File) {
			t.Errorf("file %q is not absolute", f.Location.File)
		}
		base := filepath.Base(f.Location.File)
		switch {
		case f.Algorithm != nil:
			a := f.Algorithm
			key := fmt.Sprintf("%s:%d %s", base, f.Location.Line, a.Name)
			got[key] = fmt.Sprintf("%s/%d/%s raw=%s", a.Primitive, a.KeySize, a.Mode, f.RawIdentifier)
			t.Logf("%-28s col=%-3d %s", key, f.Location.Column, got[key])
			if f.Location.Column <= 0 {
				t.Errorf("%s: column = %d", key, f.Location.Column)
			}
		case f.Dependency != nil:
			got[base+" library "+f.Dependency.Library] = ""
			t.Logf("%-28s library %s", base, f.Dependency.Library)
		default:
			t.Errorf("finding with neither algorithm nor dependency: %+v", f)
		}
	}

	want := map[string]string{
		"a.go:16 RSA":     "signature/2048/ raw=RSA",
		"a.go:17 ECDSA":   "signature/0/ raw=ECDSA",
		"a.go:18 X25519":  "key-exchange/0/ raw=X25519", // cipherscope says "keyexchange"
		"a.go:19 MD5":     "hash/0/ raw=MD5",
		"a.go:20 SHA-256": "hash/256/ raw=SHA-256",
		"a.go:21 AES":     "symmetric/0/ raw=AES",
		"a.go:22 AES-GCM": "symmetric/0/GCM raw=AES-GCM",

		"b.py:5 RSA":     "signature/4096/ raw=RSA",
		"b.py:6 X25519":  "key-exchange/0/ raw=X25519",
		"b.py:7 SHA-1":   "hash/0/ raw=SHA-1",
		"b.py:8 AES-GCM": "symmetric/0/GCM raw=AES-GCM",

		"C.java:8 AES-GCM":       "symmetric/0/GCM raw=AES-GCM",
		"C.java:9 SHA256withRSA": "signature/0/ raw=SHA256withRSA",
		"C.java:10 RSA":          "signature/0/ raw=RSA",
		"C.java:11 MD5":          "hash/0/ raw=MD5",
		"C.java:12 3DES":         "symmetric/0/CBC raw=3DES",

		"d.c:5 AES-CBC": "symmetric/128/CBC raw=AES-CBC",
		"d.c:6 SHA-1":   "hash/0/ raw=SHA-1",
		"d.c:7 RSA":     "signature/2048/ raw=RSA",

		"a.go library Go std crypto":     "",
		"b.py library PyCA cryptography": "",
		"C.java library Java JCA/JCE":    "",
		"d.c library OpenSSL":            "",
	}
	for key, val := range want {
		v, ok := got[key]
		if !ok {
			t.Errorf("%s: finding missing", key)
		} else if v != val {
			t.Errorf("%s: got %q, want %q", key, v, val)
		}
	}
	for key := range got {
		if strings.HasPrefix(key, "big.go") {
			t.Errorf("%s: big.go exceeds --max-file-mb 1 and must be skipped", key)
		}
	}
}
