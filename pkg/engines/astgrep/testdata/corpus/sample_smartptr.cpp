// Fixture for the embedded ast-grep OpenSSL (C++) rules: a constructor call
// handed straight to a smart pointer, `bssl::UniquePtr<T> p(FN(args));`.
// C++ reads that line as a function declaration (the "most vexing parse"):
// tree-sitter emits no call_expression, only a parameter whose type is FN.
#include <memory>
#include <openssl/evp.h>
#include <openssl/ssl.h>

SSL_CTX *SSL_CTX_new(const SSL_METHOD *method); // nohit: crypto-openssl-ssl-ctx-new-cpp

void tls_contexts(const SSL_METHOD *method) {
	bssl::UniquePtr<SSL_CTX> client(SSL_CTX_new(TLS_client_method())); // want: crypto-openssl-ssl-ctx-new-cpp => TLS
	bssl::UniquePtr<SSL_CTX> server(SSL_CTX_new(method)); // want: crypto-openssl-ssl-ctx-new-cpp => TLS
	bssl::UniquePtr<SSL_CTX> braced{SSL_CTX_new(TLS_method())}; // want: crypto-openssl-ssl-ctx-new-cpp => TLS
	bssl::UniquePtr<SSL> ssl(SSL_new(client.get())); // nohit: crypto-openssl-ssl-ctx-new-cpp
}

void rsa_keygen(void) {
	bssl::UniquePtr<EVP_PKEY_CTX> gen_ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => RSA ks=2048
	EVP_PKEY_keygen_init(gen_ctx.get());
	EVP_PKEY_CTX_set_rsa_keygen_bits(gen_ctx.get(), 2048);
}

void ec_keygen(void) {
	bssl::UniquePtr<EVP_PKEY_CTX> ec_ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr)); // want: crypto-openssl-evp-pkey-ctx-new-id-cpp => ECDSA
	bssl::UniquePtr<EVP_PKEY_CTX> dup(EVP_PKEY_CTX_dup(ec_ctx.get())); // nohit: crypto-openssl-evp-pkey-ctx-new-id-cpp
}

void fetched(OSSL_LIB_CTX *libctx, const char *name, const char *propq) {
	bssl::UniquePtr<EVP_CIPHER> cipher(EVP_CIPHER_fetch(libctx, name, propq)); // want: crypto-openssl-evp-cipher-fetch-cpp => -
	bssl::UniquePtr<EVP_MD> md(EVP_MD_fetch(libctx, name, propq)); // want: crypto-openssl-evp-md-fetch-cpp => -
	bssl::UniquePtr<EVP_PKEY_CTX> named(EVP_PKEY_CTX_new_from_name(libctx, name, propq)); // want: crypto-openssl-evp-pkey-ctx-new-from-name-cpp => -
	bssl::UniquePtr<EVP_PKEY> key(EVP_PKEY_Q_keygen(libctx, propq, name)); // want: crypto-openssl-evp-pkey-q-keygen-cpp => -
	bssl::UniquePtr<EVP_MD> copy(EVP_MD_dup(md.get())); // nohit: crypto-openssl-evp-md-fetch-cpp
}

void liboqs(void) {
	std::unique_ptr<OQS_KEM, KemDeleter> kem(OQS_KEM_new(OQS_KEM_alg_ml_kem_768)); // want: crypto-openssl-oqs-kem-new-cpp => ML-KEM-768 prim=kem
	std::unique_ptr<OQS_SIG, SigDeleter> sig(OQS_SIG_new(OQS_SIG_alg_ml_dsa_65)); // want: crypto-openssl-oqs-sig-new-cpp => ML-DSA-65 prim=signature
}
