package astgrep

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// Value-generic rules carry one static primitive but match several algorithm
// families; the primitive must follow the algorithm the code actually names.
// The WebCrypto generateKey rule used to tag everything "pke", which sent
// ECDSA to an ML-KEM migration target.
func TestNormalize_WebCryptoPrimitiveFollowsAlgorithm(t *testing.T) {
	cases := []struct {
		algo     string // captured $ALGO text, quotes included
		wantName string
		wantPrim string
	}{
		{`'ECDSA'`, "ECDSA", "signature"},
		{`"RSASSA-PKCS1-v1_5"`, "RSASSA-PKCS1-v1_5", "signature"},
		{`'RSA-PSS'`, "RSA-PSS", "signature"},
		{`'Ed25519'`, "Ed25519", "signature"},
		{`'ECDH'`, "ECDH", "key-agree"},
		{`'X25519'`, "X25519", "key-agree"},
		{`'RSA-OAEP'`, "RSA-OAEP", "pke"},
		{`'AES-GCM'`, "AES", "symmetric"},
		{`'AES-CBC'`, "AES", "symmetric"},
		{`'AES-KW'`, "AES", "symmetric"},
		{`'HMAC'`, "HMAC", "mac"},
		{`'ML-KEM-768'`, "ML-KEM-768", "kem"},
		{`'ML-DSA-65'`, "ML-DSA-65", "signature"},
	}
	for _, ruleID := range []string{"crypto-node-webcrypto-generate-key", "crypto-node-webcrypto-generate-key-ts"} {
		for _, tc := range cases {
			m := rawMatch{
				RuleID:   ruleID,
				File:     "auth.js",
				MetaVars: rawMetaVars{"ALGO": {Text: tc.algo}},
			}
			// Both with the metadata loaded from the rule files and with the
			// builtin table alone.
			for _, meta := range []map[string]ruleMeta{nil, embeddedRuleMetaForTest(t)} {
				uf := normalize(m, meta)
				if uf.Algorithm == nil {
					t.Errorf("%s %s: no algorithm", ruleID, tc.algo)
					continue
				}
				if uf.Algorithm.Name != tc.wantName || uf.Algorithm.Primitive != tc.wantPrim {
					t.Errorf("%s %s: got %s / %s, want %s / %s", ruleID, tc.algo,
						uf.Algorithm.Name, uf.Algorithm.Primitive, tc.wantName, tc.wantPrim)
				}
			}
		}
	}
}

// Node generateKeyPair('ec'), Java KeyPairGenerator.getInstance("EC") and
// OpenSSL EVP_PKEY_CTX_new_from_name(.., "EC", ..) come from rules whose
// static primitive is "pke".
func TestNormalize_KeygenPrimitiveFollowsAlgorithm(t *testing.T) {
	cases := []struct {
		ruleID, metaVar, text string
		wantName, wantPrim    string
	}{
		{"crypto-node-generate-key-pair", "TYPE", `'ec'`, "ECDSA", "signature"},
		{"crypto-node-generate-key-pair-sync-ts", "TYPE", `'ec'`, "ECDSA", "signature"},
		{"crypto-node-generate-key-pair-sync", "TYPE", `'dsa'`, "DSA", "signature"},
		{"crypto-node-generate-key-pair-sync", "TYPE", `'ed448'`, "Ed448", "signature"},
		{"crypto-node-generate-key-pair-sync", "TYPE", `'dh'`, "DH", "key-agree"},
		{"crypto-node-generate-key-pair-sync", "TYPE", `'x448'`, "X448", "key-agree"},
		{"crypto-node-generate-key-pair-sync", "TYPE", `'rsa'`, "RSA", "pke"}, // dual-use: rule primitive stands
		{"crypto-java-key-pair-generator", "ALGO", `"EC"`, "ECDSA", "signature"},
		{"crypto-java-key-pair-generator", "ALGO", `"DSA"`, "DSA", "signature"},
		{"crypto-java-key-pair-generator", "ALGO", `"DiffieHellman"`, "DH", "key-agree"},
		{"crypto-java-key-pair-generator", "ALGO", `"RSA"`, "RSA", "pke"},
		{"crypto-openssl-evp-pkey-ctx-new-from-name", "ALGO", `"EC"`, "ECDSA", "signature"},
		{"crypto-openssl-evp-pkey-ctx-new-from-name-cpp", "ALGO", `"DH"`, "DH", "key-agree"},
	}
	for _, tc := range cases {
		m := rawMatch{RuleID: tc.ruleID, MetaVars: rawMetaVars{tc.metaVar: {Text: tc.text}}}
		for _, meta := range []map[string]ruleMeta{nil, embeddedRuleMetaForTest(t)} {
			uf := normalize(m, meta)
			if uf.Algorithm == nil || uf.Algorithm.Name != tc.wantName || uf.Algorithm.Primitive != tc.wantPrim {
				t.Errorf("%s %s: got %+v, want %s / %s", tc.ruleID, tc.text, uf.Algorithm, tc.wantName, tc.wantPrim)
			}
		}
	}
}

func TestRefinePrimitive(t *testing.T) {
	cases := []struct{ name, prim, want string }{
		{"ECDSA", "pke", "signature"},
		{"ECDSA", "asymmetric", "signature"},
		{"DSA", "", "signature"},
		{"ECDH", "signature", "key-agree"},
		{"DH", "pke", "key-agree"},
		{"RSA", "pke", "pke"},
		{"RSA", "signature", "signature"},
		{"RSA-PSS", "pke", "signature"},
		{"RSASSA-PKCS1-v1_5", "pke", "signature"},
		{"RSA-OAEP", "signature", "pke"},
		// RSA is never a cipher, hash or MAC primitive (DQ-08).
		{"RSA", "symmetric", "pke"},
		{"RSA/ECB/PKCS1Padding", "symmetric", "pke"},
		{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "symmetric", "pke"},
		{"RSA", "hash", "pke"},
		{"RSA", "mac", "pke"},
		{"RSA", "asymmetric", "asymmetric"},
		{"RSA", "", ""},
		{"AES", "pke", "symmetric"},
		{"AES", "symmetric", "symmetric"},
		{"HMAC", "pke", "mac"},
		{"HMAC-SHA256", "mac", "mac"},
		{"SHA-256", "signature", "signature"}, // createSign('sha256'): the rule knows better
		{"SHA-256", "hash", "hash"},
		{"RSA-SHA256", "signature", "signature"},
		{"AES/CBC/PKCS5Padding", "symmetric", "symmetric"},
	}
	for _, tc := range cases {
		if got := refinePrimitive(tc.name, tc.prim); got != tc.want {
			t.Errorf("refinePrimitive(%q, %q) = %q, want %q", tc.name, tc.prim, got, tc.want)
		}
	}
}

// The embedded WebCrypto rule matches every algorithm generateKey accepts,
// so it must not declare an asymmetric-encryption primitive of its own.
func TestWebCryptoRuleDeclaresNoStaticPrimitive(t *testing.T) {
	meta := embeddedRuleMetaForTest(t)
	for _, id := range []string{"crypto-node-webcrypto-generate-key", "crypto-node-webcrypto-generate-key-ts"} {
		if p := extractPrimitive(id, meta); p != "" {
			t.Errorf("%s: static primitive = %q, want none", id, p)
		}
	}
}

func embeddedRuleMetaForTest(t *testing.T) map[string]ruleMeta {
	t.Helper()
	path, cleanup, meta, err := concatEmbeddedRules()
	if err != nil {
		t.Fatalf("load embedded rules: %v", err)
	}
	_ = path
	if cleanup != nil {
		cleanup()
	}
	return meta
}

// Java Cipher.getInstance("RSA/ECB/PKCS1Padding") comes from the cipher
// rule, whose static primitive is "symmetric": RSA encryption is key
// transport, so the finding is pke and migrates to ML-KEM (DQ-08).
func TestNormalize_JavaRSACipherIsPKE(t *testing.T) {
	for _, tc := range []struct{ ruleID, text, wantPrim string }{
		{"crypto-java-cipher", `"RSA/ECB/PKCS1Padding"`, "pke"},
		{"crypto-java-cipher", `"RSA"`, "pke"},
		{"crypto-java-cipher-provider", `"RSA/ECB/OAEPPadding"`, "pke"},
		{"crypto-java-cipher", `"AES/GCM/NoPadding"`, "symmetric"},
	} {
		m := rawMatch{RuleID: tc.ruleID, MetaVars: rawMetaVars{"ALGO": {Text: tc.text}}}
		for _, meta := range []map[string]ruleMeta{nil, embeddedRuleMetaForTest(t)} {
			uf := normalize(m, meta)
			if uf.Algorithm == nil || uf.Algorithm.Primitive != tc.wantPrim {
				t.Fatalf("%s %s: got %+v, want primitive %s", tc.ruleID, tc.text, uf.Algorithm, tc.wantPrim)
			}
			if tc.wantPrim != "pke" {
				continue
			}
			c := quantum.ClassifyAlgorithm(uf.Algorithm.Name, uf.Algorithm.Primitive, uf.Algorithm.KeySize)
			if c.Severity != quantum.SeverityCritical || c.TargetAlgorithm != "ML-KEM-768" || c.HNDLRisk != quantum.HNDLImmediate {
				t.Errorf("%s: classified %s / %s / %s, want critical / ML-KEM-768 / immediate", tc.text, c.Severity, c.TargetAlgorithm, c.HNDLRisk)
			}
		}
	}
}
