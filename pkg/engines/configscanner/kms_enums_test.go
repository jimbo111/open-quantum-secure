package configscanner

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// findAlg returns the first finding with the given algorithm name.
func findAlg(fds []findings.UnifiedFinding, name string) *findings.UnifiedFinding {
	for i := range fds {
		if fds[i].Algorithm != nil && fds[i].Algorithm.Name == name {
			return &fds[i]
		}
	}
	return nil
}

func algNames(fds []findings.UnifiedFinding) []string {
	var out []string
	for _, f := range fds {
		if f.Algorithm != nil {
			out = append(out, f.Algorithm.Name)
		}
	}
	return out
}

func riskOf(f *findings.UnifiedFinding) quantum.Risk {
	return quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, f.Algorithm.KeySize).Risk
}

// Key-size keys used to emit AES/symmetric unconditionally, so an RSA-1024
// JWT key or an Azure RSA-2048 vault key was reported as quantum-resistant.
func TestKeySize_InfersAlgorithm(t *testing.T) {
	tests := []struct {
		name     string
		pairs    []KeyValue
		wantAlg  string
		wantSize int
		wantConf findings.Confidence
		wantRisk quantum.Risk
	}{
		{
			name:     "spring jwt.rsa.key-size",
			pairs:    []KeyValue{{Key: "jwt.rsa.key-size", Value: "1024", Line: 1}},
			wantAlg:  "RSA",
			wantSize: 1024,
			wantConf: findings.ConfidenceMedium,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name: "azurerm key vault key: key_type sibling",
			pairs: []KeyValue{
				{Key: "resource.azurerm_key_vault_key.k.key_type", Value: "RSA", Line: 1},
				{Key: "resource.azurerm_key_vault_key.k.key_size", Value: "2048", Line: 2},
			},
			wantAlg:  "RSA",
			wantSize: 2048,
			wantConf: findings.ConfidenceMedium,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name:     "azurerm key_size with no sibling falls back to RSA at low confidence",
			pairs:    []KeyValue{{Key: "resource.azurerm_key_vault_key.k.key_size", Value: "2048", Line: 2}},
			wantAlg:  "RSA",
			wantSize: 2048,
			wantConf: findings.ConfidenceLow,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name:     "encryption key-size 256 stays AES",
			pairs:    []KeyValue{{Key: "encryption.key-size", Value: "256", Line: 1}},
			wantAlg:  "AES",
			wantSize: 256,
			wantConf: findings.ConfidenceMedium,
			wantRisk: quantum.RiskResistant,
		},
		{
			name: "sibling algorithm in the same block",
			pairs: []KeyValue{
				{Key: "signing.algorithm", Value: "RSA", Line: 1},
				{Key: "signing.keySize", Value: "4096", Line: 2},
			},
			wantAlg:  "RSA",
			wantSize: 4096,
			wantConf: findings.ConfidenceMedium,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name: "sibling in a DIFFERENT block is not used",
			pairs: []KeyValue{
				{Key: "storage.algorithm", Value: "AES", Line: 1},
				{Key: "signing.key_size", Value: "3072", Line: 2},
			},
			wantAlg:  "RSA",
			wantSize: 3072,
			wantConf: findings.ConfidenceLow,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name: "AES sibling contradicting a 2048-bit size is ignored",
			pairs: []KeyValue{
				{Key: "x.algorithm", Value: "AES", Line: 1},
				{Key: "x.key_size", Value: "2048", Line: 2},
			},
			wantAlg:  "RSA",
			wantSize: 2048,
			wantConf: findings.ConfidenceLow,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name:     "terraform tls_private_key rsa_bits",
			pairs:    []KeyValue{{Key: "resource.tls_private_key.ca.rsa_bits", Value: "4096", Line: 3}},
			wantAlg:  "RSA",
			wantSize: 4096,
			wantConf: findings.ConfidenceMedium,
			wantRisk: quantum.RiskVulnerable,
		},
		{
			name:     "ec segment",
			pairs:    []KeyValue{{Key: "tls.ec.key_size", Value: "256", Line: 3}},
			wantAlg:  "ECDSA",
			wantSize: 256,
			wantConf: findings.ConfidenceMedium,
			wantRisk: quantum.RiskVulnerable,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fds := matchCryptoParams("x.yml", tc.pairs)
			var got *findings.UnifiedFinding
			for i := range fds {
				if fds[i].Algorithm.KeySize == tc.wantSize && fds[i].Location.Line == tc.pairs[len(tc.pairs)-1].Line {
					got = &fds[i]
				}
			}
			if got == nil {
				t.Fatalf("no finding with key size %d; got %v", tc.wantSize, algNames(fds))
			}
			if got.Algorithm.Name != tc.wantAlg {
				t.Errorf("algorithm = %q, want %q", got.Algorithm.Name, tc.wantAlg)
			}
			if got.Confidence != tc.wantConf {
				t.Errorf("confidence = %q, want %q", got.Confidence, tc.wantConf)
			}
			if r := riskOf(got); r != tc.wantRisk {
				t.Errorf("risk = %q, want %q", r, tc.wantRisk)
			}
		})
	}
}

// A key size above 256 bits is never a symmetric AES key.
func TestKeySize_NeverAESAbove256(t *testing.T) {
	for _, v := range []string{"384", "512", "1024", "2048", "3072", "4096", "8192", "16384", "32768"} {
		for _, key := range []string{"key.size", "keysize", "key-size", "key_size", "keylength", "key-length", "key_length"} {
			for _, f := range matchCryptoParams("x.yml", []KeyValue{{Key: key, Value: v, Line: 1}}) {
				if f.Algorithm.Name == "AES" {
					t.Errorf("%s=%s reported as AES-%d", key, v, f.Algorithm.KeySize)
				}
			}
		}
	}
}

// Cloud KMS algorithm enums are UPPER_SNAKE identifiers. Before the enum
// table, PQ_SIGN_ML_DSA_65 hit the word-bounded "dsa" hint (classical DSA,
// quantum-vulnerable) and AWS ML_DSA_65 produced nothing.
func TestKMSEnums(t *testing.T) {
	const gcpKey = "resource.google_kms_crypto_key.k.version_template.algorithm"
	const awsKey = "resource.aws_kms_key.k.key_spec"
	tests := []struct {
		key, value string
		wantAlg    string
		wantPrim   string
		wantSize   int
		wantCurve  string
		wantRisk   quantum.Risk
	}{
		{gcpKey, "PQ_SIGN_ML_DSA_44", "ML-DSA-44", "signature", 0, "", quantum.RiskSafe},
		{gcpKey, "PQ_SIGN_ML_DSA_65", "ML-DSA-65", "signature", 0, "", quantum.RiskSafe},
		{gcpKey, "PQ_SIGN_ML_DSA_87", "ML-DSA-87", "signature", 0, "", quantum.RiskSafe},
		{gcpKey, "PQ_SIGN_SLH_DSA_SHA2_128S", "SLH-DSA-SHA2-128s", "signature", 0, "", quantum.RiskSafe},
		{gcpKey, "ML_KEM_768", "ML-KEM-768", "kem", 0, "", quantum.RiskSafe},
		{gcpKey, "ML_KEM_1024", "ML-KEM-1024", "kem", 0, "", quantum.RiskSafe},
		{gcpKey, "EC_SIGN_P256_SHA256", "ECDSA", "signature", 256, "P-256", quantum.RiskVulnerable},
		{gcpKey, "EC_SIGN_P384_SHA384", "ECDSA", "signature", 384, "P-384", quantum.RiskVulnerable},
		{gcpKey, "EC_SIGN_SECP256K1_SHA256", "ECDSA", "signature", 256, "secp256k1", quantum.RiskVulnerable},
		{gcpKey, "EC_SIGN_ED25519", "Ed25519", "signature", 0, "", quantum.RiskVulnerable},
		{gcpKey, "RSA_SIGN_PSS_2048_SHA256", "RSA", "signature", 2048, "", quantum.RiskVulnerable},
		{gcpKey, "RSA_SIGN_PKCS1_4096_SHA512", "RSA", "signature", 4096, "", quantum.RiskVulnerable},
		{gcpKey, "RSA_SIGN_RAW_PKCS1_3072", "RSA", "signature", 3072, "", quantum.RiskVulnerable},
		{gcpKey, "RSA_DECRYPT_OAEP_3072_SHA256", "RSA", "asymmetric", 3072, "", quantum.RiskVulnerable},
		{gcpKey, "GOOGLE_SYMMETRIC_ENCRYPTION", "AES", "symmetric", 256, "", quantum.RiskResistant},
		{gcpKey, "HMAC_SHA256", "HMAC-SHA256", "mac", 0, "", quantum.RiskResistant},

		{awsKey, "ML_DSA_44", "ML-DSA-44", "signature", 0, "", quantum.RiskSafe},
		{awsKey, "ML_DSA_65", "ML-DSA-65", "signature", 0, "", quantum.RiskSafe},
		{awsKey, "ML_DSA_87", "ML-DSA-87", "signature", 0, "", quantum.RiskSafe},
		{awsKey, "ECC_NIST_EDWARDS25519", "Ed25519", "signature", 0, "", quantum.RiskVulnerable},
		{awsKey, "ECC_NIST_P384", "ECDSA", "signature", 384, "P-384", quantum.RiskVulnerable},
		{awsKey, "RSA_4096", "RSA", "asymmetric", 4096, "", quantum.RiskVulnerable},
		{awsKey, "SM2", "SM2", "asymmetric", 0, "", quantum.RiskVulnerable},
		{awsKey, "HMAC_384", "HMAC-SHA384", "mac", 0, "", quantum.RiskResistant},
		{awsKey, "SYMMETRIC_DEFAULT", "AES", "symmetric", 256, "", quantum.RiskResistant},
		{"resource.aws_kms_key.k.customer_master_key_spec", "ML_DSA_65", "ML-DSA-65", "signature", 0, "", quantum.RiskSafe},
		{"Resources.Key.Properties.KeySpec", "ML_DSA_87", "ML-DSA-87", "signature", 0, "", quantum.RiskSafe},
		{"signing_algorithm", "ML_DSA_SHAKE_256", "ML-DSA", "signature", 0, "", quantum.RiskSafe},
		{"signing_algorithm", "ECDSA_SHA_256", "ECDSA", "signature", 0, "", quantum.RiskVulnerable},
		{"signing_algorithm", "RSASSA_PSS_SHA_256", "RSA", "signature", 0, "", quantum.RiskVulnerable},
	}
	for _, tc := range tests {
		t.Run(tc.value, func(t *testing.T) {
			fds := matchCryptoParams("main.tf", []KeyValue{{Key: tc.key, Value: tc.value, Line: 4}})
			if len(fds) != 1 {
				t.Fatalf("got %d findings %v, want exactly 1", len(fds), algNames(fds))
			}
			a := fds[0].Algorithm
			if a.Name != tc.wantAlg || a.Primitive != tc.wantPrim || a.KeySize != tc.wantSize || a.Curve != tc.wantCurve {
				t.Errorf("got %+v, want name=%s prim=%s size=%d curve=%q", *a, tc.wantAlg, tc.wantPrim, tc.wantSize, tc.wantCurve)
			}
			if r := riskOf(&fds[0]); r != tc.wantRisk {
				t.Errorf("risk = %q, want %q", r, tc.wantRisk)
			}
		})
	}
}

// GOOGLE_SYMMETRIC_ENCRYPTION / SYMMETRIC_DEFAULT are AES-256-GCM.
func TestKMSEnums_SymmetricDefaultsCarryGCM(t *testing.T) {
	for _, kv := range []KeyValue{
		{Key: "version_template.algorithm", Value: "GOOGLE_SYMMETRIC_ENCRYPTION"},
		{Key: "key_spec", Value: "SYMMETRIC_DEFAULT"},
	} {
		fds := matchCryptoParams("main.tf", []KeyValue{kv})
		if len(fds) != 1 || fds[0].Algorithm.Mode != "GCM" || fds[0].Algorithm.KeySize != 256 {
			t.Errorf("%s: got %v", kv.Value, fds)
		}
	}
}

// KEM_XWING is the X-Wing hybrid KEM (X25519 + ML-KEM-768).
func TestKMSEnums_XWing(t *testing.T) {
	fds := matchCryptoParams("main.tf", []KeyValue{{Key: "version_template.algorithm", Value: "KEM_XWING"}})
	if len(fds) != 1 || fds[0].Algorithm.Name != "X-Wing" || fds[0].Algorithm.Primitive != "kem" {
		t.Fatalf("got %v", fds)
	}
}

// Underscore-separated PQC names must reach the PQC hints, and the
// word-bounded "dsa" hint must never win over a PQC signature name.
func TestValueNormalization_PQCBeforeClassical(t *testing.T) {
	tests := []struct{ key, value, want string }{
		{"signature.algorithm", "ML_DSA_65", "ML-DSA-65"},
		{"signature.algorithm", "ml-dsa-65", "ML-DSA-65"},
		{"signature.algorithm", "SLH_DSA_SHA2_128S", "SLH-DSA-SHA2-128s"},
		{"signature.algorithm", "slh-dsa-shake-256f", "SLH-DSA"},
		{"signature.algorithm", "FN-DSA-512", "Falcon-512"},
		{"kex.algorithm", "X25519_MLKEM_768", "X25519MLKEM768"},
		{"kex.algorithm", "x25519-mlkem-768", "X25519MLKEM768"},
		{"kem.algorithm", "ML_KEM_768", "ML-KEM-768"},
		{"hash.algorithm", "SHA_256", "SHA-256"},
		{"signature.scheme", "ML-DSA-87", "ML-DSA-87"},
		{"signature.scheme", "slh-dsa-sha2-128s", "SLH-DSA"},
		{"sign.algorithm", "DSA", "DSA"},
	}
	for _, tc := range tests {
		fds := matchCryptoParams("x.yml", []KeyValue{{Key: tc.key, Value: tc.value, Line: 1}})
		if len(fds) != 1 || fds[0].Algorithm.Name != tc.want {
			t.Errorf("%s=%s: got %v, want [%s]", tc.key, tc.value, algNames(fds), tc.want)
		}
	}
}

// A KMS-shaped value under a key that is not an algorithm/key-spec key must
// not produce a finding.
func TestKMSEnums_OnlyUnderAlgorithmKeys(t *testing.T) {
	fds := matchCryptoParams("x.yml", []KeyValue{
		{Key: "description", Value: "ML_DSA_65"},
		{Key: "tags.purpose", Value: "SYMMETRIC_DEFAULT"},
	})
	if len(fds) != 0 {
		t.Errorf("unexpected findings: %v", algNames(fds))
	}
}

func TestTerraformTLSPrivateKey_ECDSACurve(t *testing.T) {
	fds := matchCryptoParams("main.tf", []KeyValue{
		{Key: "resource.tls_private_key.k.ecdsa_curve", Value: "P384", Line: 2},
	})
	if len(fds) != 1 || fds[0].Algorithm.Name != "ECDSA" || fds[0].Algorithm.KeySize != 384 {
		t.Fatalf("got %v", fds)
	}
}

// End to end through the HCL parser: the key-size and enum fixes must hold
// for the flattened keys real Terraform produces.
func TestTerraform_KeyVaultAndKMS_EndToEnd(t *testing.T) {
	src := `
resource "azurerm_key_vault_key" "k" {
  name     = "generated"
  key_type = "RSA"
  key_size = 2048
}

resource "google_kms_crypto_key" "pq" {
  name = "pq"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}

resource "aws_kms_key" "sign" {
  key_spec = "ML_DSA_65"
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}
`
	kvs, err := parseHCL([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	fds := matchCryptoParams("main.tf", kvs)
	if f := findAlg(fds, "AES"); f != nil {
		t.Errorf("unexpected AES finding: %s", f.RawIdentifier)
	}
	if f := findAlg(fds, "DSA"); f != nil {
		t.Errorf("unexpected classical DSA finding: %s", f.RawIdentifier)
	}
	sizes := map[int]bool{}
	mldsa := 0
	for _, f := range fds {
		switch f.Algorithm.Name {
		case "RSA":
			sizes[f.Algorithm.KeySize] = true
		case "ML-DSA-65":
			mldsa++
		}
	}
	if !sizes[2048] || !sizes[4096] {
		t.Errorf("want RSA-2048 and RSA-4096, got %v", algNames(fds))
	}
	if mldsa != 2 {
		t.Errorf("want ML-DSA-65 from both GCP and AWS, got %v", algNames(fds))
	}
}

// An HMAC key length is not an AES key: "jwt.hmac.key-length: 256" used to
// fall through to the size-only guess and come out as AES-256.
func TestKeySize_HMACIsNotAES(t *testing.T) {
	for _, pairs := range [][]KeyValue{
		{{Key: "jwt.hmac.key-length", Value: "256", Line: 1}},
		{
			{Key: "token.algorithm", Value: "HmacSHA256", Line: 1},
			{Key: "token.key_size", Value: "256", Line: 2},
		},
	} {
		fds := matchCryptoParams("x.yml", pairs)
		if f := findAlg(fds, "AES"); f != nil {
			t.Errorf("%v: reported as AES-%d", pairs, f.Algorithm.KeySize)
		}
		f := findAlg(fds, "HMAC")
		if f == nil || f.Algorithm.KeySize != 256 || f.Algorithm.Primitive != "mac" {
			t.Errorf("%v: want HMAC mac 256, got %v", pairs, fds)
		}
	}
}

// Terraform tls_private_key.rsa_bits only applies when algorithm = "RSA";
// next to an ECDSA or ED25519 algorithm it is an ignored leftover and must
// not produce a phantom RSA key.
func TestRSABits_IgnoredForNonRSAAlgorithm(t *testing.T) {
	for _, alg := range []string{"ECDSA", "ED25519"} {
		fds := matchCryptoParams("main.tf", []KeyValue{
			{Key: "resource.tls_private_key.k.algorithm", Value: alg, Line: 1},
			{Key: "resource.tls_private_key.k.rsa_bits", Value: "4096", Line: 2},
		})
		if f := findAlg(fds, "RSA"); f != nil {
			t.Errorf("algorithm=%s: phantom RSA-%d finding", alg, f.Algorithm.KeySize)
		}
	}
	// algorithm = "RSA" (or no algorithm sibling) still reports the size.
	fds := matchCryptoParams("main.tf", []KeyValue{
		{Key: "resource.tls_private_key.k.algorithm", Value: "RSA", Line: 1},
		{Key: "resource.tls_private_key.k.rsa_bits", Value: "4096", Line: 2},
	})
	if f := findAlg(fds, "RSA"); f == nil {
		t.Errorf("algorithm=RSA: no RSA finding, got %v", algNames(fds))
	}
}
