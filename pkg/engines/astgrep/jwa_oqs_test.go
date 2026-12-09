package astgrep

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func TestResolveJWA(t *testing.T) {
	for in, want := range map[string]string{
		// golang-jwt
		"SigningMethodRS256": "RSA", "SigningMethodPS512": "RSA",
		"SigningMethodES384": "ECDSA", "SigningMethodHS256": "HMAC-SHA256",
		"SigningMethodEdDSA": "Ed25519", "jwt.SigningMethodRS384": "RSA",
		"SigningMethodNone": "", "SigningMethod": "",
		// jjwt / nimbus
		"RS256": "RSA", "PS256": "RSA", "ES256": "ECDSA", "ES256K": "ECDSA",
		"HS384": "HMAC-SHA384", "EdDSA": "Ed25519", "NONE": "", "forName": "",
		// .NET SecurityAlgorithms
		"RsaSha256": "RSA", "RsaSha512Signature": "RSA", "RsaSsaPssSha384": "RSA",
		"EcdsaSha256": "ECDSA", "HmacSha512": "HMAC-SHA512", "HmacSha256Signature": "HMAC-SHA256",
		"RsaOAEP": "RSA-OAEP", "RsaOaepKeyWrap": "RSA-OAEP", "RsaPKCS1": "RSAES-PKCS1",
		"Sha256": "", "Aes256CbcHmacSha512": "", "": "",
		// A hash or cipher token of the shared table is not a JWA token.
		"sha256": "", "aes": "",
	} {
		if got := resolveJWA(in); got != want {
			t.Errorf("resolveJWA(%q) = %q, want %q", in, got, want)
		}
	}
}

// The JWT rules of every language resolve name and primitive through $JWA.
func TestNormalize_JWTAlgorithmConstants(t *testing.T) {
	cases := []struct{ ruleID, text, wantName, wantPrim string }{
		{"crypto-go-jwt-signing-method", "SigningMethodRS256", "RSA", "signature"},
		{"crypto-go-jwt-signing-method", "SigningMethodES256", "ECDSA", "signature"},
		{"crypto-go-jwt-signing-method", "SigningMethodHS256", "HMAC-SHA256", "mac"},
		{"crypto-go-jwt-signing-method", "SigningMethodEdDSA", "Ed25519", "signature"},
		{"crypto-java-jwt-signature-algorithm", "RS256", "RSA", "signature"},
		{"crypto-java-jwt-signature-algorithm", "HS512", "HMAC-SHA512", "mac"},
		{"crypto-csharp-security-algorithms", "RsaSha256", "RSA", "signature"},
		{"crypto-csharp-security-algorithms", "EcdsaSha384", "ECDSA", "signature"},
		{"crypto-csharp-security-algorithms", "HmacSha256", "HMAC-SHA256", "mac"},
		{"crypto-csharp-security-algorithms", "RsaOAEP", "RSA-OAEP", "pke"},
	}
	for _, tc := range cases {
		m := rawMatch{RuleID: tc.ruleID, MetaVars: rawMetaVars{"JWA": {Text: tc.text}}}
		for _, meta := range []map[string]ruleMeta{nil, embeddedRuleMetaForTest(t)} {
			uf := normalize(m, meta)
			if uf.Algorithm == nil || uf.Algorithm.Name != tc.wantName || uf.Algorithm.Primitive != tc.wantPrim {
				t.Errorf("%s %s: got %+v, want %s / %s", tc.ruleID, tc.text, uf.Algorithm, tc.wantName, tc.wantPrim)
			}
		}
	}
	// An RS256 JWT is a signature: high / deferred, never HNDL-immediate.
	c := quantum.ClassifyAlgorithm("RSA", "signature", 0)
	if c.Severity != quantum.SeverityHigh || c.HNDLRisk != quantum.HNDLDeferred {
		t.Errorf("RSA signature classified %s / %s", c.Severity, c.HNDLRisk)
	}
}

func TestOQSAlgorithmName(t *testing.T) {
	for in, want := range map[string]string{
		"ml_kem_512": "ML-KEM-512", "ml_kem_768": "ML-KEM-768", "ml_kem_1024": "ML-KEM-1024",
		"ml_dsa_44": "ML-DSA-44", "ml_dsa_65": "ML-DSA-65", "ml_dsa_87": "ML-DSA-87",
		"slh_dsa_pure_sha2_128s": "SLH-DSA", "slh_dsa_pure_shake_256f": "SLH-DSA",
		"kyber_512": "Kyber512", "kyber_768": "Kyber768", "kyber_1024": "Kyber1024",
		"dilithium_2": "Dilithium2", "dilithium_3": "Dilithium3", "dilithium_5": "Dilithium5",
		"falcon_512": "Falcon", "falcon_padded_1024": "Falcon",
		"sphincs_sha2_128f_simple": "SPHINCS+",
		"hqc_128":                  "HQC",
		"mayo_1":                   "MAYO",
		// Families the classifier does not rate get no name.
		"bike_l1": "", "frodokem_640_aes": "", "classic_mceliece_348864": "", "": "",
	} {
		if got := oqsAlgorithmName(in); got != want {
			t.Errorf("oqsAlgorithmName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every name the liboqs map can produce must be one the classifier rates
// as post-quantum (safe) or pre-standard post-quantum (deprecated, medium):
// never "unrecognized, quantum-vulnerable".
func TestOQSAlgorithmNamesClassifyAsPQC(t *testing.T) {
	names := []string{"ML-KEM-768", "ML-DSA-65", "SLH-DSA", "Kyber768", "Dilithium3"}
	for _, f := range oqsAlgorithmFamilies {
		names = append(names, f.name)
	}
	for _, name := range names {
		for _, prim := range []string{"kem", "signature"} {
			c := quantum.ClassifyAlgorithm(name, prim, 0)
			ok := c.Risk == quantum.RiskSafe || (c.Risk == quantum.RiskDeprecated && c.Severity == quantum.SeverityMedium)
			if !ok {
				t.Errorf("%s/%s classified %s/%s", name, prim, c.Risk, c.Severity)
			}
		}
	}
}

func TestNormalize_LiboqsAndQKeygen(t *testing.T) {
	cases := []struct{ ruleID, text, wantName, wantPrim string }{
		{"crypto-openssl-oqs-kem-new", "OQS_KEM_alg_ml_kem_768", "ML-KEM-768", "kem"},
		{"crypto-openssl-oqs-kem-new-cpp", "OQS_KEM_alg_kyber_768", "Kyber768", "kem"},
		{"crypto-openssl-oqs-kem-new", `"ML-KEM-1024"`, "ML-KEM-1024", "kem"},
		{"crypto-openssl-oqs-sig-new", "OQS_SIG_alg_ml_dsa_65", "ML-DSA-65", "signature"},
		{"crypto-openssl-oqs-sig-new", "OQS_SIG_alg_slh_dsa_pure_sha2_128s", "SLH-DSA", "signature"},
		{"crypto-openssl-evp-pkey-q-keygen", `"ML-KEM-768"`, "ML-KEM-768", "kem"},
		{"crypto-openssl-evp-pkey-q-keygen-cpp", `"RSA"`, "RSA", "pke"},
		{"crypto-go-circl-pqc", "mlkem768", "ML-KEM-768", "kem"},
		{"crypto-go-circl-pqc", "mldsa65", "ML-DSA-65", "signature"},
		{"crypto-go-circl-pqc", "kyber768", "Kyber768", "kem"},
		{"crypto-rust-ml-kem", "MlKem768", "ML-KEM-768", "kem"},
		{"crypto-rust-ml-kem", "ml_kem::MlKem1024", "ML-KEM-1024", "kem"},
		{"crypto-node-noble-post-quantum", "ml_kem768", "ML-KEM-768", "kem"},
		{"crypto-node-noble-post-quantum-ts", "ml_dsa65", "ML-DSA-65", "signature"},
		{"crypto-node-noble-post-quantum", "slh_dsa_sha2_128f", "SLH-DSA", "signature"},
		{"crypto-java-key-pair-generator-provider", `"ML-KEM"`, "ML-KEM", "kem"},
		{"crypto-java-kem", `"ML-KEM-768"`, "ML-KEM-768", "kem"},
	}
	for _, tc := range cases {
		m := rawMatch{RuleID: tc.ruleID, MetaVars: rawMetaVars{"ALGO": {Text: tc.text}}}
		for _, meta := range []map[string]ruleMeta{nil, embeddedRuleMetaForTest(t)} {
			uf := normalize(m, meta)
			if uf.Algorithm == nil || uf.Algorithm.Name != tc.wantName || uf.Algorithm.Primitive != tc.wantPrim {
				t.Errorf("%s %s: got %+v, want %s / %s", tc.ruleID, tc.text, uf.Algorithm, tc.wantName, tc.wantPrim)
			}
		}
	}
	// A variable algorithm argument names nothing.
	uf := normalize(rawMatch{RuleID: "crypto-openssl-oqs-kem-new", MetaVars: rawMetaVars{"ALGO": {Text: "alg"}}}, nil)
	if uf.Algorithm != nil {
		t.Errorf("OQS_KEM_new(alg): algorithm = %+v, want none", uf.Algorithm)
	}
}
