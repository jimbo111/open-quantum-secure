package configscanner

import (
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Cloud KMS algorithm enums.
//
// Cloud KMS APIs (and the Terraform / CloudFormation resources that wrap
// them) name key algorithms with UPPER_SNAKE enum identifiers. The generic
// word-bounded hints read these badly: PQ_SIGN_ML_DSA_65 used to hit the
// classical "dsa" hint, EC_SIGN_P256_SHA256 was reported as a bare SHA-256
// hash, RSA_SIGN_PSS_2048_SHA256 lost its key size and AWS ML_DSA_65 produced
// nothing at all. An enum identifier is a closed vocabulary, so it is
// resolved by exact match here, before the generic hints run.
//
// Sources for the identifiers:
//   - Google Cloud KMS CryptoKeyVersion.CryptoKeyVersionAlgorithm
//     (cloud.google.com/kms/docs/reference/rest/v1/CryptoKeyVersionAlgorithm)
//   - AWS KMS KeySpec, SigningAlgorithmSpec, EncryptionAlgorithmSpec and
//     MacAlgorithmSpec (docs.aws.amazon.com/kms/latest/APIReference)

// kmsEnumKeyPatterns are the key patterns under which a value is looked up
// in the enum table. "algorithm" covers GCP version_template.algorithm and
// AWS signing_algorithm; "key_spec" is word-bounded inside the legacy
// "customer_master_key_spec" too; "keyspec" is the CloudFormation/API
// spelling (KeySpec segments to key.spec and re-joins to the glued pattern).
var kmsEnumKeyPatterns = []string{"algorithm", "key_spec", "keyspec"}

// kmsEnums maps an enum identifier (upper case, '_' separated) to the
// algorithm it names. Built once by init.
var kmsEnums map[string]findings.Algorithm

func init() { kmsEnums = buildKMSEnums() }

func buildKMSEnums() map[string]findings.Algorithm {
	m := map[string]findings.Algorithm{}
	rsa := func(prim string, bits int) findings.Algorithm {
		return findings.Algorithm{Name: "RSA", Primitive: prim, KeySize: bits}
	}
	ecdsa := func(bits int, curve string) findings.Algorithm {
		return findings.Algorithm{Name: "ECDSA", Primitive: "signature", KeySize: bits, Curve: curve}
	}
	aesGCM := findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 256, Mode: "GCM"}
	ed25519 := findings.Algorithm{Name: "Ed25519", Primitive: "signature"}

	// ---- Google Cloud KMS ----
	m["GOOGLE_SYMMETRIC_ENCRYPTION"] = aesGCM
	for _, bits := range []int{128, 256} {
		for _, mode := range []string{"GCM", "CBC", "CTR"} {
			m["AES_"+strconv.Itoa(bits)+"_"+mode] = findings.Algorithm{
				Name: "AES", Primitive: "symmetric", KeySize: bits, Mode: mode,
			}
		}
	}
	for _, bits := range []int{2048, 3072, 4096} {
		b := strconv.Itoa(bits)
		for _, digest := range []string{"SHA256", "SHA512"} {
			m["RSA_SIGN_PSS_"+b+"_"+digest] = rsa("signature", bits)
			m["RSA_SIGN_PKCS1_"+b+"_"+digest] = rsa("signature", bits)
		}
		m["RSA_SIGN_RAW_PKCS1_"+b] = rsa("signature", bits)
		for _, digest := range []string{"SHA1", "SHA256", "SHA512"} {
			m["RSA_DECRYPT_OAEP_"+b+"_"+digest] = rsa("asymmetric", bits)
		}
	}
	m["EC_SIGN_P256_SHA256"] = ecdsa(256, "P-256")
	m["EC_SIGN_P384_SHA384"] = ecdsa(384, "P-384")
	m["EC_SIGN_SECP256K1_SHA256"] = ecdsa(256, "secp256k1")
	m["EC_SIGN_ED25519"] = ed25519
	for _, digest := range []string{"SHA1", "SHA224", "SHA256", "SHA384", "SHA512"} {
		m["HMAC_"+digest] = findings.Algorithm{Name: "HMAC-" + digest, Primitive: "mac"}
	}
	for _, level := range []string{"44", "65", "87"} {
		a := findings.Algorithm{Name: "ML-DSA-" + level, Primitive: "signature"}
		m["PQ_SIGN_ML_DSA_"+level] = a
		m["PQ_SIGN_ML_DSA_"+level+"_EXTERNAL_MU"] = a
		// AWS KMS key spec uses the bare name.
		m["ML_DSA_"+level] = a
	}
	slh := findings.Algorithm{Name: "SLH-DSA-SHA2-128s", Primitive: "signature"}
	m["PQ_SIGN_SLH_DSA_SHA2_128S"] = slh
	m["PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256"] = slh
	for _, level := range []string{"512", "768", "1024"} {
		m["ML_KEM_"+level] = findings.Algorithm{Name: "ML-KEM-" + level, Primitive: "kem"}
	}
	// X-Wing: X25519 + ML-KEM-768 hybrid KEM.
	m["KEM_XWING"] = findings.Algorithm{Name: "X-Wing", Primitive: "kem"}

	// ---- AWS KMS key specs ----
	m["SYMMETRIC_DEFAULT"] = aesGCM
	for _, bits := range []int{2048, 3072, 4096} {
		m["RSA_"+strconv.Itoa(bits)] = rsa("asymmetric", bits)
	}
	m["ECC_NIST_P256"] = ecdsa(256, "P-256")
	m["ECC_NIST_P384"] = ecdsa(384, "P-384")
	m["ECC_NIST_P521"] = ecdsa(521, "P-521")
	m["ECC_SECG_P256K1"] = ecdsa(256, "secp256k1")
	m["ECC_NIST_EDWARDS25519"] = ed25519
	m["SM2"] = findings.Algorithm{Name: "SM2", Primitive: "asymmetric"}
	for _, bits := range []string{"224", "256", "384", "512"} {
		mac := findings.Algorithm{Name: "HMAC-SHA" + bits, Primitive: "mac"}
		m["HMAC_"+bits] = mac     // key spec
		m["HMAC_SHA_"+bits] = mac // MAC algorithm spec
		for _, scheme := range []string{"RSASSA_PSS_SHA_", "RSASSA_PKCS1_V1_5_SHA_"} {
			if bits != "224" {
				m[scheme+bits] = rsa("signature", 0)
			}
		}
		if bits != "224" {
			m["ECDSA_SHA_"+bits] = ecdsa(0, "")
		}
	}

	// ---- AWS KMS signing / encryption algorithm specs ----
	// ML_DSA_SHAKE_256 is the one signing algorithm shared by all three
	// ML-DSA key specs, so it carries no parameter set.
	m["ML_DSA_SHAKE_256"] = findings.Algorithm{Name: "ML-DSA", Primitive: "signature"}
	m["ED25519_SHA_512"] = ed25519
	m["ED25519_PH_SHA_512"] = ed25519
	m["SM2DSA"] = findings.Algorithm{Name: "SM2", Primitive: "signature"}
	m["SM2PKE"] = findings.Algorithm{Name: "SM2", Primitive: "asymmetric"}
	m["RSAES_OAEP_SHA_1"] = rsa("asymmetric", 0)
	m["RSAES_OAEP_SHA_256"] = rsa("asymmetric", 0)
	return m
}

// lookupKMSEnum resolves one value part as a cloud KMS enum identifier.
// Matching is exact (after trimming, upper-casing and '-' → '_'), never a
// substring test.
func lookupKMSEnum(part string) (findings.Algorithm, bool) {
	id := strings.ToUpper(strings.TrimSpace(part))
	if id == "" || len(id) > 48 {
		return findings.Algorithm{}, false
	}
	id = strings.ReplaceAll(id, "-", "_")
	a, ok := kmsEnums[id]
	return a, ok
}
