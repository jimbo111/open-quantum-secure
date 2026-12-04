package astgrep

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func mvs(kv ...string) rawMetaVars {
	out := rawMetaVars{}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = rawMetaVar{Text: kv[i+1]}
	}
	return out
}

// Captures added for variable-held key sizes, Go TLS/x509 constants, OpenSSL
// key-type constants and cipher-name strings.
func TestNormalize_ResolvedCaptures(t *testing.T) {
	cases := []struct {
		name     string
		m        rawMatch
		wantAlgo string // "" = no algorithm
		wantKS   int
		wantPrim string
		wantMode string
		wantSrc  string
	}{
		{"go rsa bits from a local variable",
			rawMatch{RuleID: "crypto-go-rsa-generate-key", MetaVars: mvs("BITS", "bits", "KEYSIZE", "1024")},
			"RSA", 1024, "pke", "", findings.AlgSourceHardcoded},
		{"go rsa bits unresolved",
			rawMatch{RuleID: "crypto-go-rsa-generate-key", MetaVars: mvs("BITS", "bits")},
			"RSA", 0, "pke", "", findings.AlgSourceHardcoded},
		{"literal bits win over a resolved name",
			rawMatch{RuleID: "crypto-go-rsa-generate-key", MetaVars: mvs("BITS", "2048", "KEYSIZE", "1024")},
			"RSA", 2048, "pke", "", findings.AlgSourceHardcoded},
		{"go dsa parameter sizes",
			rawMatch{RuleID: "crypto-go-dsa-generate-parameters", MetaVars: mvs("SIZES", "dsa.L3072N256")},
			"DSA", 3072, "signature", "", findings.AlgSourceHardcoded},
		{"go tls min version 1.2",
			rawMatch{RuleID: "crypto-go-tls-min-version", MetaVars: mvs("MINVERSION", "tls.VersionTLS12")},
			"TLSv1.2", 0, "protocol", "", findings.AlgSourceHardcoded},
		{"go tls min version ssl3",
			rawMatch{RuleID: "crypto-go-tls-min-version", MetaVars: mvs("MINVERSION", "tls.VersionSSL30")},
			"SSLv3", 0, "protocol", "", findings.AlgSourceHardcoded},
		{"go x509 template signature algorithm",
			rawMatch{RuleID: "crypto-go-x509-create-certificate", MetaVars: mvs("SIGALG", "x509.SHA1WithRSA", "PRIV", "key")},
			"SHA1-RSA", 0, "signature", "", findings.AlgSourceHardcoded},
		{"go x509 key from rsa keygen",
			rawMatch{RuleID: "crypto-go-x509-create-certificate", MetaVars: mvs("KEYSRC", "rsa.GenerateKey(rand.Reader, 3072)", "PRIV", "key")},
			"RSA", 3072, "signature", "", findings.AlgSourceHardcoded},
		{"go x509 key by declared type",
			rawMatch{RuleID: "crypto-go-x509-create-certificate", MetaVars: mvs("KEYSRC", "*ecdsa.PrivateKey", "PRIV", "key")},
			"ECDSA", 0, "signature", "", findings.AlgSourceHardcoded},
		{"go x509 unresolved signer",
			rawMatch{RuleID: "crypto-go-x509-create-certificate", MetaVars: mvs("ALGO", "signer")},
			"", 0, "", "", findings.AlgSourceVariable},
		{"openssl key type constant",
			rawMatch{RuleID: "crypto-openssl-evp-pkey-ctx-new-id", MetaVars: mvs("ALGO", "EVP_PKEY_RSA", "BITS", "4096")},
			"RSA", 4096, "pke", "", findings.AlgSourceHardcoded},
		{"openssl key type constant, pqc",
			rawMatch{RuleID: "crypto-openssl-evp-pkey-ctx-new-id-cpp", MetaVars: mvs("ALGO", "EVP_PKEY_ML_KEM_768")},
			"ML-KEM-768", 0, "kem", "", findings.AlgSourceHardcoded},
		{"openssl key type from a variable",
			rawMatch{RuleID: "crypto-openssl-evp-pkey-ctx-new-id", MetaVars: mvs("ALGO", "key_type")},
			"", 0, "", "", findings.AlgSourceVariable},
		{"node cipher name 3des",
			rawMatch{RuleID: "crypto-node-create-cipheriv", MetaVars: mvs("ALGO", "'des-ede3-cbc'")},
			"3DES", 0, "symmetric", "CBC", findings.AlgSourceHardcoded},
		{"node cipher name blowfish",
			rawMatch{RuleID: "crypto-node-create-cipheriv-ts", MetaVars: mvs("ALGO", "'bf-cbc'")},
			"Blowfish", 0, "symmetric", "CBC", findings.AlgSourceHardcoded},
		{"node cipher alias with fused key size",
			rawMatch{RuleID: "crypto-node-create-cipheriv", MetaVars: mvs("ALGO", "'aes256'")},
			"AES", 256, "symmetric", "", findings.AlgSourceHardcoded},
		{"pycryptodome module name",
			rawMatch{RuleID: "crypto-python-pycryptodome-legacy-cipher", MetaVars: mvs("ALGO", "DES3", "MODE", "DES3.MODE_CBC")},
			"3DES", 0, "symmetric", "CBC", findings.AlgSourceHardcoded},
		{"pycryptodome qualified module name",
			rawMatch{RuleID: "crypto-python-pycryptodome-legacy-cipher", MetaVars: mvs("ALGO", "Crypto.Cipher.ARC4")},
			"RC4", 0, "symmetric", "", findings.AlgSourceHardcoded},
		{"pyjwt hmac token is a mac",
			rawMatch{RuleID: "crypto-python-pyjwt-encode", MetaVars: mvs("ALGO", `"HS384"`)},
			"HMAC-SHA384", 0, "mac", "", findings.AlgSourceHardcoded},
		{"pyjwt runtime algorithm",
			rawMatch{RuleID: "crypto-python-pyjwt-encode", MetaVars: mvs("ALGO", "settings.JWT_ALG")},
			"", 0, "", "", findings.AlgSourceVariable},
		{"java key size through a constant",
			rawMatch{RuleID: "crypto-java-key-pair-generator", MetaVars: mvs("ALGO", `"RSA"`, "BITS", "KEY_BITS", "KEYSIZE", "3072")},
			"RSA", 3072, "pke", "", findings.AlgSourceHardcoded},
	}
	meta := embeddedRuleMetaForTest(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uf := normalize(tc.m, meta)
			if tc.wantAlgo == "" {
				if uf.Algorithm != nil {
					t.Fatalf("algorithm = %+v, want none", uf.Algorithm)
				}
			} else {
				if uf.Algorithm == nil {
					t.Fatalf("no algorithm, want %s", tc.wantAlgo)
				}
				a := uf.Algorithm
				if a.Name != tc.wantAlgo || a.KeySize != tc.wantKS || a.Primitive != tc.wantPrim || a.Mode != tc.wantMode {
					t.Errorf("got %s ks=%d prim=%s mode=%s, want %s ks=%d prim=%s mode=%s",
						a.Name, a.KeySize, a.Primitive, a.Mode, tc.wantAlgo, tc.wantKS, tc.wantPrim, tc.wantMode)
				}
			}
			if uf.AlgorithmSource != tc.wantSrc {
				t.Errorf("algorithmSource = %q, want %q", uf.AlgorithmSource, tc.wantSrc)
			}
		})
	}
}

// An ECDSA signing key carries its curve from the keygen call it came from.
func TestExtractCurve_FromKeySource(t *testing.T) {
	m := rawMatch{RuleID: "crypto-go-x509-create-certificate", MetaVars: mvs("KEYSRC", "ecdsa.GenerateKey(elliptic.P384(), rand.Reader)")}
	if got := extractCurve(m); got != "P-384" {
		t.Errorf("curve = %q, want P-384", got)
	}
	m = rawMatch{RuleID: "crypto-go-x509-create-certificate", MetaVars: mvs("KEYSRC", "*rsa.PrivateKey")}
	if got := extractCurve(m); got != "" {
		t.Errorf("curve = %q, want none for an RSA key", got)
	}
}
