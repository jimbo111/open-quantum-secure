package cryptoscan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Every row is an (algorithm, primitive, match) triple cryptoscan 1.5.0
// emitted for the scanner's fixture corpus, unless marked otherwise.
func TestRefine(t *testing.T) {
	tests := []struct {
		alg, prim, match string
		keySize          int
		want             findings.Algorithm
	}{
		// ECC: one family, three different things.
		{"ECC", "pke", "ecdsa", 0, findings.Algorithm{Name: "ECDSA", Primitive: "signature"}},
		{"ECC", "pke", "ECDSA", 0, findings.Algorithm{Name: "ECDSA", Primitive: "signature"}},
		{"ECC", "pke", "ed25519", 0, findings.Algorithm{Name: "Ed25519", Primitive: "signature"}},
		{"ECC", "pke", "ecdh", 0, findings.Algorithm{Name: "ECDH", Primitive: "key-exchange"}},
		{"ECC", "pke", "x25519", 0, findings.Algorithm{Name: "X25519", Primitive: "key-exchange"}}, // not in corpus
		{"ECC", "pke", "P-256", 0, findings.Algorithm{Name: "ECC", Primitive: "asymmetric", Curve: "P-256"}},
		{"ECC", "pke", "secp256r1", 0, findings.Algorithm{Name: "ECC", Primitive: "asymmetric", Curve: "P-256"}},
		{"ECC", "pke", "prime256v1", 0, findings.Algorithm{Name: "ECC", Primitive: "asymmetric", Curve: "P-256"}},
		{"ECC", "pke", "nistp256", 0, findings.Algorithm{Name: "ECC", Primitive: "asymmetric", Curve: "P-256"}},
		{"ECC", "pke", "secp384r1", 0, findings.Algorithm{Name: "ECC", Primitive: "asymmetric", Curve: "P-384"}},
		{"ECC", "pke", "elliptic", 0, findings.Algorithm{Name: "ECC", Primitive: "asymmetric"}}, // not in corpus

		// The DH pattern fires on ECDHE cipher-suite names.
		{"DH", "key-exchange", "ECDHE-", 0, findings.Algorithm{Name: "ECDH", Primitive: "key-exchange"}},
		{"DH", "key-exchange", "DHE-RSA", 0, findings.Algorithm{Name: "DH", Primitive: "key-exchange"}}, // not in corpus

		// PQC parameter sets; draft Kyber is not ML-KEM.
		{"ML-KEM", "kem", "ML-KEM-768", 0, findings.Algorithm{Name: "ML-KEM-768", Primitive: "kem"}},
		{"ML-KEM", "kem", "ml-kem-1024", 0, findings.Algorithm{Name: "ML-KEM-1024", Primitive: "kem"}},
		{"ML-KEM", "kem", `oqs.KeyEncapsulation("ML-KEM-768")  # want`, 0, findings.Algorithm{Name: "ML-KEM-768", Primitive: "kem"}},
		{"ML-KEM", "kem", "mlkem", 0, findings.Algorithm{Name: "ML-KEM", Primitive: "kem"}},
		{"ML-KEM", "kem", "Kyber768", 0, findings.Algorithm{Name: "Kyber768", Primitive: "kem"}},
		{"ML-KEM", "kem", "kyber", 0, findings.Algorithm{Name: "Kyber", Primitive: "kem"}}, // not in corpus
		{"ML-DSA", "signature", "ML-DSA-65", 0, findings.Algorithm{Name: "ML-DSA-65", Primitive: "signature"}},
		{"ML-DSA", "signature", "mldsa", 0, findings.Algorithm{Name: "ML-DSA", Primitive: "signature"}},
		{"ML-DSA", "signature", "Dilithium3", 0, findings.Algorithm{Name: "Dilithium3", Primitive: "signature"}}, // not in corpus
		{"Hybrid-KEM", "kem", "X25519MLKEM768", 0, findings.Algorithm{Name: "X25519MLKEM768", Primitive: "kem"}},
		{"Hybrid-KEM", "kem", "SecP256r1MLKEM768", 0, findings.Algorithm{Name: "SecP256r1MLKEM768", Primitive: "kem"}},   // not in corpus
		{"Hybrid-KEM", "kem", "x25519_kyber768", 0, findings.Algorithm{Name: "X25519Kyber768Draft00", Primitive: "kem"}}, // not in corpus
		{"Hybrid-KEM", "kem", "hybrid", 0, findings.Algorithm{Name: "Hybrid-KEM", Primitive: "kem"}},                     // not in corpus

		// Symmetric: key size and mode come from the match.
		{"AES-GCM", "aead", "aes-256-gcm", 0, findings.Algorithm{Name: "AES-GCM", Primitive: "symmetric", KeySize: 256, Mode: "GCM"}},
		{"AES-GCM", "aead", "AES128-GCM", 0, findings.Algorithm{Name: "AES-GCM", Primitive: "symmetric", KeySize: 128, Mode: "GCM"}},
		{"AES-GCM", "aead", "AES-GCM", 0, findings.Algorithm{Name: "AES-GCM", Primitive: "symmetric", Mode: "GCM"}},
		{"AES", "block-cipher", "aes-256-gcm", 0, findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 256, Mode: "GCM"}},
		{"AES", "block-cipher", "AES", 0, findings.Algorithm{Name: "AES", Primitive: "symmetric"}},
		{"AES", "block-cipher", "aes-256-gcm", 192, findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 192, Mode: "GCM"}}, // an upstream keySize wins
		{"ChaCha20", "stream-cipher", "chacha20", 0, findings.Algorithm{Name: "ChaCha20", Primitive: "symmetric"}},

		// Hashes and MACs.
		{"SHA-2", "hash", "sha256", 0, findings.Algorithm{Name: "SHA-256", Primitive: "hash"}},
		{"SHA-2", "hash", "SHA-256", 0, findings.Algorithm{Name: "SHA-256", Primitive: "hash"}},
		{"SHA-2", "hash", "hashlib.sha512", 0, findings.Algorithm{Name: "SHA-512", Primitive: "hash"}},
		{"SHA-2", "hash", "sha2", 0, findings.Algorithm{Name: "SHA-2", Primitive: "hash"}}, // not in corpus
		{"SHA-3", "hash", "sha3_256", 0, findings.Algorithm{Name: "SHA3-256", Primitive: "hash"}},
		{"SHAKE", "xof", "shake_128", 0, findings.Algorithm{Name: "SHAKE128", Primitive: "hash"}},
		{"HMAC-SHA2", "mac", "HmacSHA256", 0, findings.Algorithm{Name: "HMAC-SHA256", Primitive: "mac"}},
		{"BLAKE2", "hash", "blake2b", 0, findings.Algorithm{Name: "BLAKE2b", Primitive: "hash"}},
		{"MD5", "hash", "hashlib.md5", 0, findings.Algorithm{Name: "MD5", Primitive: "hash"}},
		{"SHA-1", "hash", "sha1", 0, findings.Algorithm{Name: "SHA-1", Primitive: "hash"}},
		{"PBKDF2", "kdf", "pbkdf2_hmac", 0, findings.Algorithm{Name: "PBKDF2", Primitive: "kdf"}},

		// Protocol versions.
		{"TLS", "", "TLSv1.2", 0, findings.Algorithm{Name: "TLSv1.2", Primitive: "protocol"}},
		{"TLS", "", "TLSv1", 0, findings.Algorithm{Name: "TLSv1.0", Primitive: "protocol"}},        // not in corpus
		{"TLS", "", "tls_1_3", 0, findings.Algorithm{Name: "TLSv1.3", Primitive: "protocol"}},      // not in corpus
		{"TLS", "", "ssl_protocols", 0, findings.Algorithm{Name: "TLS", Primitive: "protocol"}},    // not in corpus
		{"TLS", "", "tls.VersionTLS12", 0, findings.Algorithm{Name: "TLS", Primitive: "protocol"}}, // not in corpus

		// Families the match adds nothing to.
		{"RSA", "pke", "rsa", 0, findings.Algorithm{Name: "RSA", Primitive: "asymmetric"}},
		{"RSA", "pke", "modulusLength: 2048", 2048, findings.Algorithm{Name: "RSA", Primitive: "asymmetric", KeySize: 2048}},
	}
	for _, tc := range tests {
		got := refine(rawFinding{FindingType: "algorithm", Algorithm: tc.alg, Primitive: tc.prim, Match: tc.match, KeySize: tc.keySize})
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("refine(%s, %s, %q) = %+v, want %+v", tc.alg, tc.prim, tc.match, got, tc.want)
		}
	}
}

// Some patterns stop matching at the family name; the parameter set is then
// the text that follows the match on the source line.
func TestRefine_ParameterSetAfterMatch(t *testing.T) {
	tests := []struct {
		alg, prim, match, context, want string
	}{
		{"ML-KEM", "kem", `oqs.KeyEncapsulation("ML-KEM`, `kem = oqs.KeyEncapsulation("ML-KEM-768")`, "ML-KEM-768"},
		{"ML-DSA", "signature", `oqs.Signature("ML-DSA`, `sig = oqs.Signature("ML-DSA-65")`, "ML-DSA-65"},
		{"ML-KEM", "kem", "mlkem", `k, _ := mlkem.GenerateKey768()`, "ML-KEM"},            // ".GenerateKey768" is not a suffix
		{"ML-KEM", "kem", "mlkem", `use mlkem1024::KeyPair;`, "ML-KEM-1024"},              // not in corpus
		{"ML-KEM", "kem", "ML-KEM", `// ML-KEM is FIPS 203; AES-256 elsewhere`, "ML-KEM"}, // a number later on the line is not picked up
		{"ML-KEM", "kem", "ML-KEM", ``, "ML-KEM"},
		{"SHA-2", "hash", "sha", `x = sha_512(data)`, "SHA-512"}, // not in corpus
	}
	for _, tc := range tests {
		got := refine(rawFinding{FindingType: "algorithm", Algorithm: tc.alg, Primitive: tc.prim, Match: tc.match, Context: tc.context})
		if got.Name != tc.want {
			t.Errorf("refine(%s, match %q, context %q).Name = %q, want %q", tc.alg, tc.match, tc.context, got.Name, tc.want)
		}
	}
}

// RawIdentifier keeps what cryptoscan called the finding.
func TestNormalize_RawIdentifierIsUpstreamFamily(t *testing.T) {
	uf := normalize(rawFinding{FindingType: "algorithm", Algorithm: "ECC", Primitive: "pke", Match: "ecdsa", File: "a.go", Line: 3})
	if uf.Algorithm == nil || uf.Algorithm.Name != "ECDSA" {
		t.Fatalf("Algorithm = %+v", uf.Algorithm)
	}
	if uf.RawIdentifier != "ECC" {
		t.Errorf("RawIdentifier = %q, want ECC", uf.RawIdentifier)
	}
}

func TestScanArgs(t *testing.T) {
	got := scanArgs("/some/dir")
	want := []string{"scan", "--format", "json", "--include-quantum-safe", "--no-config", "--no-color", "--", "/some/dir"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("scanArgs = %v, want %v", got, want)
	}
}

// Scan drops findings that name no algorithm, whatever their findingType,
// and tolerates the exit status 1 cryptoscan uses when it has findings.
func TestScan_DropsFindingsWithoutAlgorithm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "cryptoscan")
	script := `#!/bin/sh
cat <<'JSON'
{"tool":{"name":"CryptoScan","version":"1.5.0"},"findings":[
 {"id":"CERT-001-1-1","findingType":"algorithm","category":"Certificate","file":"/p/a.crt","line":1,"match":"-----BEGIN CERTIFICATE-----","confidence":"HIGH"},
 {"id":"KEYSIZE-001-4-2","findingType":"config","category":"Configuration","file":"/p/a.py","line":4,"match":"key_size=2048","confidence":"LOW"},
 {"id":"KEY-001-1-1","findingType":"secret","category":"Secret Detection","file":"/p/a.key","line":1,"match":"-----BEGIN PRIVATE KEY-----","confidence":"HIGH"},
 {"id":"PQC-LIB-001-2-8","findingType":"algorithm","category":"PQC Library Import","file":"/p/a.py","line":2,"match":"oqs.Signature","confidence":"MEDIUM"},
 {"id":"ECC-001-9-3","findingType":"algorithm","algorithm":"ECC","primitive":"pke","file":"/p/a.go","line":9,"column":3,"match":"ecdsa","confidence":"MEDIUM"},
 {"id":"TLS-002-6-5","findingType":"protocol","algorithm":"TLS","file":"/p/nginx.conf","line":6,"column":5,"match":"TLSv1.2","confidence":"HIGH"}
]}
JSON
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	e := &Engine{binaryPath: bin}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(res), res)
	}
	for _, f := range res {
		if f.Algorithm == nil {
			t.Errorf("finding without algorithm emitted: %+v", f)
		}
	}
	if res[0].Algorithm.Name != "ECDSA" || res[0].Location.Line != 9 || res[0].Location.Column != 3 {
		t.Errorf("first finding = %+v at %+v", res[0].Algorithm, res[0].Location)
	}
	if res[1].Algorithm.Name != "TLSv1.2" || res[1].Algorithm.Primitive != "protocol" || res[1].Confidence != findings.ConfidenceHigh {
		t.Errorf("second finding = %+v (%s)", res[1].Algorithm, res[1].Confidence)
	}
}
