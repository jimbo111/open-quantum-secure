package python

import (
	"context"
	"reflect"
	"sort"
	"testing"
)

func scanSource(t *testing.T, src string) (libs, algs []string) {
	t.Helper()
	data := buildWheel(t, map[string]string{"app/mod.py": src})
	got, err := ScanWheel(context.Background(), writeWheelFile(t, data, "app-1.0-py3-none-any.whl"))
	if err != nil {
		t.Fatalf("ScanWheel: %v", err)
	}
	for _, f := range got {
		if f.Dependency == nil && f.Algorithm == nil {
			t.Errorf("finding with neither dependency nor algorithm: %+v", f)
		}
		if f.Dependency != nil {
			if f.Dependency.Library == "" {
				t.Errorf("finding with an empty library name: %+v", f)
			}
			libs = append(libs, f.Dependency.Library)
		}
		if f.Algorithm != nil {
			algs = append(algs, f.Algorithm.Name+"/"+f.Algorithm.Primitive)
		}
	}
	sort.Strings(libs)
	sort.Strings(algs)
	return libs, algs
}

// Import names that differ from the distribution name used to produce a
// finding with an empty library, and indented imports were missed.
func TestScanWheel_ImportAliasesAndIndentation(t *testing.T) {
	src := "import os\n" +
		"import jwt\n" +
		"def f():\n" +
		"    import nacl.secret\n" +
		"try:\n" +
		"\tfrom jose import jws\n" +
		"except ImportError:\n" +
		"    pass\n" +
		"import argon2, OpenSSL\n" +
		"import cryptographyx\n" + // not the cryptography package
		"import sslutils\n" +
		"# import paramiko is only mentioned in a comment\n"
	libs, algs := scanSource(t, src)
	want := []string{"PyJWT", "PyNaCl", "argon2-cffi", "pyOpenSSL", "python-jose"}
	if !reflect.DeepEqual(libs, want) {
		t.Errorf("libraries = %v, want %v", libs, want)
	}
	if len(algs) != 0 {
		t.Errorf("unexpected algorithms %v", algs)
	}
}

func TestScanWheel_SubmoduleAlgorithms(t *testing.T) {
	src := "from cryptography.hazmat.primitives.asymmetric import rsa, ec as _ec\n" +
		"from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n" +
		"import cryptography.hazmat.primitives.asymmetric.mlkem\n" +
		"from cryptography.hazmat.primitives import hashes\n" +
		"from Crypto.PublicKey import RSA\n" +
		"from Cryptodome.PublicKey import ECC\n"
	libs, algs := scanSource(t, src)
	wantLibs := []string{"Crypto", "cryptography", "pycryptodomex"}
	wantAlgs := []string{"EC/signature", "ML-KEM/kem", "RSA/pke", "X25519/key-exchange"}
	if !reflect.DeepEqual(libs, wantLibs) {
		t.Errorf("libraries = %v, want %v", libs, wantLibs)
	}
	if !reflect.DeepEqual(algs, wantAlgs) {
		t.Errorf("algorithms = %v, want %v", algs, wantAlgs)
	}
}

func TestScanWheel_LibOQS(t *testing.T) {
	src := "import oqs\n" +
		"kem = oqs.KeyEncapsulation(\"ML-KEM-768\")\n" +
		"sig = oqs.Signature('ML-DSA-65')\n"
	libs, algs := scanSource(t, src)
	if !reflect.DeepEqual(libs, []string{"liboqs-python"}) {
		t.Errorf("libraries = %v", libs)
	}
	if !reflect.DeepEqual(algs, []string{"ML-DSA-65/signature", "ML-KEM-768/kem"}) {
		t.Errorf("algorithms = %v", algs)
	}

	// The constructor names alone, without the oqs import, are not evidence.
	libs, algs = scanSource(t, "x = Signature('invoice')\n")
	if len(libs) != 0 || len(algs) != 0 {
		t.Errorf("got %v %v, want nothing", libs, algs)
	}
}
