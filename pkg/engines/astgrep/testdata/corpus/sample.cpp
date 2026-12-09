// Fixture for the embedded ast-grep OpenSSL (C++) rules: sample.c with "-cpp"
// rule ids (TestFixtureCorpus_CppMirrorsC keeps the two files in step).
#include <openssl/evp.h>
#include <openssl/ssl.h>

void fixture(SSL_CTX *ctx, SSL *ssl, const char *groups) {
	EVP_EncryptInit(c, EVP_aes_128_cbc(), key, iv); // want: crypto-openssl-evp-encrypt-init-cpp => AES ks=128
	EVP_EncryptUpdate(c, out, &n, in, len); // nohit: crypto-openssl-evp-encrypt-init-cpp
	EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv); // want: crypto-openssl-evp-encrypt-init-ex-cpp => AES ks=256
	EVP_EncryptFinal_ex(c, out, &n); // nohit: crypto-openssl-evp-encrypt-init-ex-cpp
	EVP_DecryptInit(c, EVP_des_ede3_cbc(), key, iv); // want: crypto-openssl-evp-decrypt-init-cpp => 3DES
	EVP_DecryptUpdate(c, out, &n, in, len); // nohit: crypto-openssl-evp-decrypt-init-cpp
	EVP_DecryptInit_ex(c, EVP_aes_128_ctr(), NULL, key, iv); // want: crypto-openssl-evp-decrypt-init-ex-cpp => AES ks=128
	EVP_DecryptFinal_ex(c, out, &n); // nohit: crypto-openssl-evp-decrypt-init-ex-cpp
	EVP_DigestInit(md, EVP_md5()); // want: crypto-openssl-evp-digest-init-cpp => MD5
	EVP_DigestUpdate(md, in, len); // nohit: crypto-openssl-evp-digest-init-cpp
	EVP_DigestInit_ex(md, EVP_sha256(), NULL); // want: crypto-openssl-evp-digest-init-ex-cpp => SHA-256
	EVP_DigestFinal_ex(md, out, &n); // nohit: crypto-openssl-evp-digest-init-ex-cpp
	SSL_CTX_new(TLS_client_method()); // want: crypto-openssl-ssl-ctx-new-cpp => TLS
	SSL_CTX_free(ctx); // nohit: crypto-openssl-ssl-ctx-new-cpp
	RSA_generate_key_ex(rsa, 2048, e, NULL); // want: crypto-openssl-rsa-generate-key-ex-cpp => RSA ks=2048
	RSA_free(rsa); // nohit: crypto-openssl-rsa-generate-key-ex-cpp
	EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => Ed25519
	EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => ECDSA
	EVP_PKEY_CTX_new_id(NID_X25519, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => X25519
	EVP_PKEY_CTX_new_id(key_type, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => -
	EVP_PKEY_keygen(pctx, &pkey); // nohit: crypto-openssl-evp-pkey-ctx-new-id-cpp
	EVP_PKEY_keygen_init(pctx); // nohit: crypto-openssl-evp-pkey-ctx-new-id-cpp
	EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL); // want: crypto-openssl-evp-cipher-fetch-cpp => AES ks=256
	EVP_CIPHER_free(cipher); // nohit: crypto-openssl-evp-cipher-fetch-cpp
	EVP_MD_fetch(NULL, "SHA2-256", NULL); // want: crypto-openssl-evp-md-fetch-cpp => SHA-256
	EVP_MD_free(digest); // nohit: crypto-openssl-evp-md-fetch-cpp
	HMAC_Init_ex(h, key, klen, EVP_sha256(), NULL); // want: crypto-openssl-hmac-init-ex-cpp => HMAC-SHA256
	HMAC_Update(h, in, len); // nohit: crypto-openssl-hmac-init-ex-cpp
	EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL); // want: crypto-openssl-evp-pkey-ctx-new-from-name-cpp => ML-KEM-768
	EVP_PKEY_CTX_new_from_name(libctx, "RSA", propq); // want: crypto-openssl-evp-pkey-ctx-new-from-name-cpp => RSA
	EVP_PKEY_CTX_free(pctx); // nohit: crypto-openssl-evp-pkey-ctx-new-from-name-cpp
	SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519"); // want: crypto-openssl-tls-groups-list-cpp => X25519MLKEM768
	SSL_CTX_set1_curves_list(ctx, "P-256:P-384"); // want: crypto-openssl-tls-groups-list-cpp => ECDH
	SSL_set1_groups_list(ssl, "SecP384r1MLKEM1024"); // want: crypto-openssl-tls-groups-list-cpp => SecP384r1MLKEM1024
	SSL_CTX_set1_groups_list(ctx, groups); // nohit: crypto-openssl-tls-groups-list-cpp
	SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL"); // nohit: crypto-openssl-tls-groups-list-cpp
}

// RSA key size set on the context in the same function.
void rsa_keygen(void) {
	EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => RSA ks=3072
	EVP_PKEY_keygen_init(kctx);
	EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 3072);
	EVP_PKEY_keygen(kctx, &pkey);
}

void rsa_keygen_by_name(void) {
	EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL); // want: crypto-openssl-evp-pkey-ctx-new-from-name-cpp => RSA ks=4096
	EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 4096);
	EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => ECDSA
}

void rsa_keygen_default_size(void) {
	EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => RSA
}

void pqc_keygen(const char *alg) {
	EVP_PKEY *k1 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); // want: crypto-openssl-evp-pkey-q-keygen-cpp => ML-KEM-768 prim=kem
	EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048); // want: crypto-openssl-evp-pkey-q-keygen-cpp => RSA prim=pke
	EVP_PKEY *k3 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"); // want: crypto-openssl-evp-pkey-q-keygen-cpp => ECDSA prim=signature
	EVP_PKEY *k4 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"); // want: crypto-openssl-evp-pkey-q-keygen-cpp => ML-DSA-65 prim=signature
	EVP_PKEY_free(k1); // nohit: crypto-openssl-evp-pkey-q-keygen-cpp
	OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); // want: crypto-openssl-oqs-kem-new-cpp => ML-KEM-768 prim=kem
	OQS_KEM *kem2 = OQS_KEM_new(OQS_KEM_alg_kyber_768); // want: crypto-openssl-oqs-kem-new-cpp => Kyber768 prim=kem
	OQS_KEM *kem3 = OQS_KEM_new("ML-KEM-1024"); // want: crypto-openssl-oqs-kem-new-cpp => ML-KEM-1024 prim=kem
	OQS_KEM *kem4 = OQS_KEM_new(alg); // want: crypto-openssl-oqs-kem-new-cpp => -
	OQS_KEM_free(kem); // nohit: crypto-openssl-oqs-kem-new-cpp
	OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); // want: crypto-openssl-oqs-sig-new-cpp => ML-DSA-65 prim=signature
	OQS_SIG *sig2 = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s); // want: crypto-openssl-oqs-sig-new-cpp => SLH-DSA prim=signature
	OQS_SIG *sig3 = OQS_SIG_new(OQS_SIG_alg_falcon_512); // want: crypto-openssl-oqs-sig-new-cpp => Falcon prim=signature
	OQS_SIG_free(sig); // nohit: crypto-openssl-oqs-sig-new-cpp
}
