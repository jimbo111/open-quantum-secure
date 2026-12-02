package native

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"strings"
)

// SymbolMatch describes a crypto symbol found in a binary's symbol table.
type SymbolMatch struct {
	// Name is the normalised symbol name (lowercase, leading underscores stripped).
	Name string
	// Library is the source library family (e.g. "openssl", "bcrypt").
	Library string
	// Algorithm is the canonical algorithm name implied by this symbol.
	// Empty for generic API symbols.
	Algorithm string
	// Primitive is the primitive class (e.g. "symmetric", "hash").
	// Empty for generic API symbols.
	Primitive string
	// Generic is true for algorithm-agnostic API entry points (EVP_*, BCrypt*,
	// OQS_KEM_new, ...). These prove library usage, not a specific algorithm.
	Generic bool
	// IsDynamic is true when the symbol appears in the dynamic symbol table
	// (.dynsym / import table), confirming runtime linkage.
	IsDynamic bool
}

// knownSymbol holds a mapping from a normalised symbol name to its
// semantic description.
type knownSymbol struct {
	library   string
	algorithm string
	primitive string
	// generic marks algorithm-agnostic API symbols; algorithm and primitive
	// are empty for these.
	generic bool
}

// symbolDB is the database of recognisable crypto function names. Keys are
// lowercase with leading underscores removed.
//
// Entries come in two kinds:
//
//   - Algorithm-specific symbols (RSA_generate_key_ex, EVP_aes_256_gcm,
//     ECDSA_sign, MLKEM768_encap, ...) name the algorithm in the symbol itself,
//     so a match is evidence for that algorithm.
//   - Generic API symbols (generic: true) are algorithm-agnostic entry points
//     such as EVP_PKEY_CTX_new, EVP_EncryptInit_ex, BN_CTX_new, BCryptEncrypt
//     or OQS_KEM_new. The algorithm is chosen at run time by a name, NID or
//     handle, so a match proves only that the library is used. All generic
//     matches for one library collapse into a single dependency finding.
//
// In particular EVP_PKEY_encapsulate/decapsulate, EVP_KEM_fetch and
// EVP_SIGNATURE_fetch have existed since OpenSSL 3.0 (where they serve
// RSA-KEM, RSA, ECDSA, ...) and say nothing about ML-KEM or ML-DSA. PQC
// capability is decided from string evidence instead; see strings.go.
var symbolDB = map[string]knownSymbol{
	// --- OpenSSL / LibreSSL / BoringSSL: generic EVP, BN and TLS API ---
	"evp_encryptinit_ex":         {library: "openssl", generic: true},
	"evp_encryptinit_ex2":        {library: "openssl", generic: true},
	"evp_encryptupdate":          {library: "openssl", generic: true},
	"evp_encryptfinal_ex":        {library: "openssl", generic: true},
	"evp_decryptinit_ex":         {library: "openssl", generic: true},
	"evp_decryptinit_ex2":        {library: "openssl", generic: true},
	"evp_decryptupdate":          {library: "openssl", generic: true},
	"evp_decryptfinal_ex":        {library: "openssl", generic: true},
	"evp_cipherinit_ex":          {library: "openssl", generic: true},
	"evp_cipher_ctx_new":         {library: "openssl", generic: true},
	"evp_cipher_fetch":           {library: "openssl", generic: true},
	"evp_md_ctx_new":             {library: "openssl", generic: true},
	"evp_md_fetch":               {library: "openssl", generic: true},
	"evp_digestinit_ex":          {library: "openssl", generic: true},
	"evp_digestinit_ex2":         {library: "openssl", generic: true},
	"evp_digestupdate":           {library: "openssl", generic: true},
	"evp_digestfinal_ex":         {library: "openssl", generic: true},
	"evp_digestsigninit":         {library: "openssl", generic: true},
	"evp_digestverifyinit":       {library: "openssl", generic: true},
	"evp_signinit":               {library: "openssl", generic: true},
	"evp_verifyinit":             {library: "openssl", generic: true},
	"evp_signfinal":              {library: "openssl", generic: true},
	"evp_verifyfinal":            {library: "openssl", generic: true},
	"evp_pkey_ctx_new":           {library: "openssl", generic: true},
	"evp_pkey_ctx_new_id":        {library: "openssl", generic: true},
	"evp_pkey_ctx_new_from_name": {library: "openssl", generic: true},
	"evp_pkey_keygen":            {library: "openssl", generic: true},
	"evp_pkey_keygen_init":       {library: "openssl", generic: true},
	"evp_pkey_q_keygen":          {library: "openssl", generic: true},
	"evp_pkey_derive":            {library: "openssl", generic: true},
	"evp_pkey_derive_init":       {library: "openssl", generic: true},
	"evp_pkey_sign":              {library: "openssl", generic: true},
	"evp_pkey_verify":            {library: "openssl", generic: true},
	"evp_pkey_encrypt":           {library: "openssl", generic: true},
	"evp_pkey_decrypt":           {library: "openssl", generic: true},
	"evp_pkey_encapsulate_init":  {library: "openssl", generic: true},
	"evp_pkey_decapsulate_init":  {library: "openssl", generic: true},
	"evp_pkey_encapsulate":       {library: "openssl", generic: true},
	"evp_pkey_decapsulate":       {library: "openssl", generic: true},
	"evp_kem_fetch":              {library: "openssl", generic: true},
	"evp_signature_fetch":        {library: "openssl", generic: true},
	"evp_keyexch_fetch":          {library: "openssl", generic: true},
	"bn_ctx_new":                 {library: "openssl", generic: true},
	// --- OpenSSL: algorithm-specific symbols ---
	"aes_encrypt":                            {library: "openssl", algorithm: "AES", primitive: "symmetric"},
	"aes_decrypt":                            {library: "openssl", algorithm: "AES", primitive: "symmetric"},
	"aes_set_encrypt_key":                    {library: "openssl", algorithm: "AES", primitive: "symmetric"},
	"aes_set_decrypt_key":                    {library: "openssl", algorithm: "AES", primitive: "symmetric"},
	"aes_cbc_encrypt":                        {library: "openssl", algorithm: "AES", primitive: "symmetric"},
	"evp_aes_128_gcm":                        {library: "openssl", algorithm: "AES-128-GCM", primitive: "ae"},
	"evp_aes_256_gcm":                        {library: "openssl", algorithm: "AES-256-GCM", primitive: "ae"},
	"evp_aes_128_cbc":                        {library: "openssl", algorithm: "AES-128-CBC", primitive: "symmetric"},
	"evp_aes_256_cbc":                        {library: "openssl", algorithm: "AES-256-CBC", primitive: "symmetric"},
	"evp_chacha20_poly1305":                  {library: "openssl", algorithm: "ChaCha20-Poly1305", primitive: "ae"},
	"evp_des_ede3_cbc":                       {library: "openssl", algorithm: "3DES", primitive: "symmetric"},
	"des_ede3_cbc_encrypt":                   {library: "openssl", algorithm: "3DES", primitive: "symmetric"},
	"des_ecb_encrypt":                        {library: "openssl", algorithm: "DES", primitive: "symmetric"},
	"evp_des_cbc":                            {library: "openssl", algorithm: "DES", primitive: "symmetric"},
	"evp_des_ecb":                            {library: "openssl", algorithm: "DES", primitive: "symmetric"},
	"evp_rc4":                                {library: "openssl", algorithm: "RC4", primitive: "symmetric"},
	"rc4_set_key":                            {library: "openssl", algorithm: "RC4", primitive: "symmetric"},
	"evp_sha256":                             {library: "openssl", algorithm: "SHA-256", primitive: "hash"},
	"sha256_init":                            {library: "openssl", algorithm: "SHA-256", primitive: "hash"},
	"sha256_update":                          {library: "openssl", algorithm: "SHA-256", primitive: "hash"},
	"evp_sha384":                             {library: "openssl", algorithm: "SHA-384", primitive: "hash"},
	"sha384_init":                            {library: "openssl", algorithm: "SHA-384", primitive: "hash"},
	"evp_sha512":                             {library: "openssl", algorithm: "SHA-512", primitive: "hash"},
	"sha512_init":                            {library: "openssl", algorithm: "SHA-512", primitive: "hash"},
	"evp_sha1":                               {library: "openssl", algorithm: "SHA-1", primitive: "hash"},
	"sha1_init":                              {library: "openssl", algorithm: "SHA-1", primitive: "hash"},
	"evp_md5":                                {library: "openssl", algorithm: "MD5", primitive: "hash"},
	"md5_init":                               {library: "openssl", algorithm: "MD5", primitive: "hash"},
	"evp_sha3_256":                           {library: "openssl", algorithm: "SHA3-256", primitive: "hash"},
	"rsa_public_encrypt":                     {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"rsa_private_decrypt":                    {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"rsa_generate_key":                       {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"rsa_generate_key_ex":                    {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"rsa_new":                                {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"evp_pkey_ctx_set_rsa_keygen_bits":       {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"evp_pkey_ctx_set_rsa_padding":           {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"evp_rsa_gen":                            {library: "openssl", algorithm: "RSA", primitive: "pke"},
	"rsa_sign":                               {library: "openssl", algorithm: "RSA", primitive: "signature"},
	"rsa_verify":                             {library: "openssl", algorithm: "RSA", primitive: "signature"},
	"rsa_private_encrypt":                    {library: "openssl", algorithm: "RSA", primitive: "signature"},
	"rsa_public_decrypt":                     {library: "openssl", algorithm: "RSA", primitive: "signature"},
	"ec_key_new":                             {library: "openssl", algorithm: "EC", primitive: "key-exchange"},
	"ec_key_new_by_curve_name":               {library: "openssl", algorithm: "EC", primitive: "key-exchange"},
	"ec_key_generate_key":                    {library: "openssl", algorithm: "EC", primitive: "key-exchange"},
	"evp_pkey_ctx_set_ec_paramgen_curve_nid": {library: "openssl", algorithm: "EC", primitive: "key-exchange"},
	"ecdh_compute_key":                       {library: "openssl", algorithm: "ECDH", primitive: "key-exchange"},
	"ecdsa_sign":                             {library: "openssl", algorithm: "ECDSA", primitive: "signature"},
	"ecdsa_verify":                           {library: "openssl", algorithm: "ECDSA", primitive: "signature"},
	"ecdsa_do_sign":                          {library: "openssl", algorithm: "ECDSA", primitive: "signature"},
	"ecdsa_do_verify":                        {library: "openssl", algorithm: "ECDSA", primitive: "signature"},
	"dh_generate_parameters":                 {library: "openssl", algorithm: "DH", primitive: "key-exchange"},
	"dh_generate_parameters_ex":              {library: "openssl", algorithm: "DH", primitive: "key-exchange"},
	"dh_generate_key":                        {library: "openssl", algorithm: "DH", primitive: "key-exchange"},
	"dh_compute_key":                         {library: "openssl", algorithm: "DH", primitive: "key-exchange"},
	"evp_pkey_ctx_set_dh_paramgen_prime_len": {library: "openssl", algorithm: "DH", primitive: "key-exchange"},
	"dsa_generate_key":                       {library: "openssl", algorithm: "DSA", primitive: "signature"},
	"dsa_sign":                               {library: "openssl", algorithm: "DSA", primitive: "signature"},
	"dsa_verify":                             {library: "openssl", algorithm: "DSA", primitive: "signature"},
	"dsa_do_sign":                            {library: "openssl", algorithm: "DSA", primitive: "signature"},
	"x25519_keypair":                         {library: "openssl", algorithm: "X25519", primitive: "key-exchange"},
	"x25519_public_from_private":             {library: "openssl", algorithm: "X25519", primitive: "key-exchange"},
	"ed25519_sign":                           {library: "openssl", algorithm: "Ed25519", primitive: "signature"},
	"ed25519_verify":                         {library: "openssl", algorithm: "Ed25519", primitive: "signature"},
	"ed25519_keypair":                        {library: "openssl", algorithm: "Ed25519", primitive: "signature"},
	// SSL_CTX_set1_groups_list selects the TLS key-exchange groups by name;
	// the names themselves are run-time strings.
	"ssl_ctx_set1_groups_list": {library: "openssl", algorithm: "TLS", primitive: "protocol"},
	"ssl_ctx_set1_curves_list": {library: "openssl", algorithm: "TLS", primitive: "protocol"},
	"ssl_set1_groups_list":     {library: "openssl", algorithm: "TLS", primitive: "protocol"},
	"ssl_ctx_new":              {library: "openssl", algorithm: "TLS", primitive: "protocol"},

	// --- BoringSSL ML-KEM / ML-DSA (openssl/mlkem.h, openssl/mldsa.h) ---
	"mlkem768_generate_key":  {library: "boringssl", algorithm: "ML-KEM-768", primitive: "kem"},
	"mlkem768_encap":         {library: "boringssl", algorithm: "ML-KEM-768", primitive: "kem"},
	"mlkem768_decap":         {library: "boringssl", algorithm: "ML-KEM-768", primitive: "kem"},
	"mlkem1024_generate_key": {library: "boringssl", algorithm: "ML-KEM-1024", primitive: "kem"},
	"mlkem1024_encap":        {library: "boringssl", algorithm: "ML-KEM-1024", primitive: "kem"},
	"mlkem1024_decap":        {library: "boringssl", algorithm: "ML-KEM-1024", primitive: "kem"},
	"mldsa65_generate_key":   {library: "boringssl", algorithm: "ML-DSA-65", primitive: "signature"},
	"mldsa65_sign":           {library: "boringssl", algorithm: "ML-DSA-65", primitive: "signature"},
	"mldsa65_verify":         {library: "boringssl", algorithm: "ML-DSA-65", primitive: "signature"},
	"mldsa87_generate_key":   {library: "boringssl", algorithm: "ML-DSA-87", primitive: "signature"},
	"mldsa87_sign":           {library: "boringssl", algorithm: "ML-DSA-87", primitive: "signature"},
	"mldsa87_verify":         {library: "boringssl", algorithm: "ML-DSA-87", primitive: "signature"},

	// --- libgcrypt (algorithm is a run-time GCRY_* id) ---
	"gcry_cipher_open": {library: "libgcrypt", generic: true},
	"gcry_md_open":     {library: "libgcrypt", generic: true},
	"gcry_pk_encrypt":  {library: "libgcrypt", generic: true},
	"gcry_pk_decrypt":  {library: "libgcrypt", generic: true},
	"gcry_pk_sign":     {library: "libgcrypt", generic: true},
	"gcry_pk_verify":   {library: "libgcrypt", generic: true},
	"gcry_pk_genkey":   {library: "libgcrypt", generic: true},
	// --- Nettle ---
	"nettle_aes256_encrypt":       {library: "nettle", algorithm: "AES-256", primitive: "symmetric"},
	"nettle_sha256_digest":        {library: "nettle", algorithm: "SHA-256", primitive: "hash"},
	"nettle_rsa_encrypt":          {library: "nettle", algorithm: "RSA", primitive: "pke"},
	"nettle_rsa_decrypt":          {library: "nettle", algorithm: "RSA", primitive: "pke"},
	"nettle_rsa_generate_keypair": {library: "nettle", algorithm: "RSA", primitive: "pke"},
	"nettle_rsa_sha256_sign":      {library: "nettle", algorithm: "RSA", primitive: "signature"},
	"nettle_rsa_sha256_verify":    {library: "nettle", algorithm: "RSA", primitive: "signature"},
	"nettle_ecdsa_sign":           {library: "nettle", algorithm: "ECDSA", primitive: "signature"},
	"nettle_ecdsa_verify":         {library: "nettle", algorithm: "ECDSA", primitive: "signature"},
	// --- Windows CNG (bcrypt.dll; algorithm is a BCRYPT_*_ALGORITHM string) ---
	"bcryptopenalgorithmprovider": {library: "bcrypt", generic: true},
	"bcryptencrypt":               {library: "bcrypt", generic: true},
	"bcryptdecrypt":               {library: "bcrypt", generic: true},
	"bcryptgeneratekeypair":       {library: "bcrypt", generic: true},
	"bcryptcreatehash":            {library: "bcrypt", generic: true},
	"bcryptsignhash":              {library: "bcrypt", generic: true},
	"bcryptverifysignature":       {library: "bcrypt", generic: true},
	"bcryptsecretagreement":       {library: "bcrypt", generic: true},
	// --- Windows CryptoAPI (advapi32.dll; algorithm is a CALG_* id) ---
	"cryptacquirecontexta": {library: "cryptoapi", generic: true},
	"cryptacquirecontextw": {library: "cryptoapi", generic: true},
	"cryptgenkey":          {library: "cryptoapi", generic: true},
	"cryptencrypt":         {library: "cryptoapi", generic: true},
	"cryptdecrypt":         {library: "cryptoapi", generic: true},
	"cryptsignhasha":       {library: "cryptoapi", generic: true},
	"cryptsignhashw":       {library: "cryptoapi", generic: true},
	"cryptcreatehash":      {library: "cryptoapi", generic: true},
	"cryptderivekey":       {library: "cryptoapi", generic: true},
	"cryptimportkey":       {library: "cryptoapi", generic: true},
	// --- CommonCrypto / Security.framework (Apple) ---
	"cccrypt":                     {library: "commoncrypto", generic: true},
	"cccryptorcreate":             {library: "commoncrypto", generic: true},
	"cchmac":                      {library: "commoncrypto", algorithm: "HMAC", primitive: "mac"},
	"cckeyderivationpbkdf":        {library: "commoncrypto", algorithm: "PBKDF2", primitive: "kdf"},
	"seckeycreatesignature":       {library: "security.framework", generic: true},
	"seckeyverifysignature":       {library: "security.framework", generic: true},
	"seckeycreateencrypteddata":   {library: "security.framework", generic: true},
	"seckeycreatedecrypteddata":   {library: "security.framework", generic: true},
	"seckeycreaterandomkey":       {library: "security.framework", generic: true},
	"seckeycopykeyexchangeresult": {library: "security.framework", generic: true},
	// --- libsodium ---
	"crypto_secretbox_easy":                 {library: "libsodium", algorithm: "XSalsa20-Poly1305", primitive: "ae"},
	"crypto_sign_ed25519":                   {library: "libsodium", algorithm: "Ed25519", primitive: "signature"},
	"crypto_sign_ed25519_detached":          {library: "libsodium", algorithm: "Ed25519", primitive: "signature"},
	"crypto_sign_keypair":                   {library: "libsodium", algorithm: "Ed25519", primitive: "signature"},
	"crypto_box_curve25519xsalsa20poly1305": {library: "libsodium", algorithm: "X25519", primitive: "key-exchange"},
	"crypto_scalarmult_curve25519":          {library: "libsodium", algorithm: "X25519", primitive: "key-exchange"},
	"crypto_box_keypair":                    {library: "libsodium", algorithm: "X25519", primitive: "key-exchange"},
	"crypto_kx_keypair":                     {library: "libsodium", algorithm: "X25519", primitive: "key-exchange"},
	// --- Mbed TLS (see also symbolPrefixes) ---
	"mbedtls_dhm_make_public": {library: "mbedtls", algorithm: "DH", primitive: "key-exchange"},
	"mbedtls_dhm_calc_secret": {library: "mbedtls", algorithm: "DH", primitive: "key-exchange"},
	// --- wolfSSL / wolfCrypt (see also symbolPrefixes) ---
	"wc_rsapublicencrypt":     {library: "wolfssl", algorithm: "RSA", primitive: "pke"},
	"wc_rsaprivatedecrypt":    {library: "wolfssl", algorithm: "RSA", primitive: "pke"},
	"wc_makersakey":           {library: "wolfssl", algorithm: "RSA", primitive: "pke"},
	"wc_rsassl_sign":          {library: "wolfssl", algorithm: "RSA", primitive: "signature"},
	"wc_rsassl_verify":        {library: "wolfssl", algorithm: "RSA", primitive: "signature"},
	"wc_dhgeneratekeypair":    {library: "wolfssl", algorithm: "DH", primitive: "key-exchange"},
	"wc_dhagree":              {library: "wolfssl", algorithm: "DH", primitive: "key-exchange"},
	"wc_mlkemkey_makekey":     {library: "wolfssl", algorithm: "ML-KEM", primitive: "kem"},
	"wc_mlkemkey_encapsulate": {library: "wolfssl", algorithm: "ML-KEM", primitive: "kem"},
	"wc_mlkemkey_decapsulate": {library: "wolfssl", algorithm: "ML-KEM", primitive: "kem"},
	"wc_kyberkey_makekey":     {library: "wolfssl", algorithm: "Kyber", primitive: "kem"},
	"wc_kyberkey_encapsulate": {library: "wolfssl", algorithm: "Kyber", primitive: "kem"},
	"wc_kyberkey_decapsulate": {library: "wolfssl", algorithm: "Kyber", primitive: "kem"},
	"wc_dilithium_make_key":   {library: "wolfssl", algorithm: "ML-DSA", primitive: "signature"},
	"wc_dilithium_sign_msg":   {library: "wolfssl", algorithm: "ML-DSA", primitive: "signature"},
	"wc_dilithium_verify_msg": {library: "wolfssl", algorithm: "ML-DSA", primitive: "signature"},

	// --- liboqs ---
	// Generic API: the algorithm is chosen at run time via
	// OQS_KEM_new(method_name) / OQS_SIG_new(method_name).
	"oqs_kem_new":     {library: "liboqs", generic: true},
	"oqs_kem_keypair": {library: "liboqs", generic: true},
	"oqs_kem_encaps":  {library: "liboqs", generic: true},
	"oqs_kem_decaps":  {library: "liboqs", generic: true},
	"oqs_sig_new":     {library: "liboqs", generic: true},
	"oqs_sig_keypair": {library: "liboqs", generic: true},
	"oqs_sig_sign":    {library: "liboqs", generic: true},
	"oqs_sig_verify":  {library: "liboqs", generic: true},
	// oqs-provider (OpenSSL 3 provider) entry point.
	"oqs_provider_init": {library: "oqs-provider", generic: true},
	// liboqs per-algorithm constructors (FIPS 203 ML-KEM)
	"oqs_kem_ml_kem_512_new":  {library: "liboqs", algorithm: "ML-KEM-512", primitive: "kem"},
	"oqs_kem_ml_kem_768_new":  {library: "liboqs", algorithm: "ML-KEM-768", primitive: "kem"},
	"oqs_kem_ml_kem_1024_new": {library: "liboqs", algorithm: "ML-KEM-1024", primitive: "kem"},
	// FIPS 204 ML-DSA
	"oqs_sig_ml_dsa_44_new": {library: "liboqs", algorithm: "ML-DSA-44", primitive: "signature"},
	"oqs_sig_ml_dsa_65_new": {library: "liboqs", algorithm: "ML-DSA-65", primitive: "signature"},
	"oqs_sig_ml_dsa_87_new": {library: "liboqs", algorithm: "ML-DSA-87", primitive: "signature"},
	// FIPS 205 SLH-DSA (subset; SHA2 fast / small + SHAKE)
	"oqs_sig_slh_dsa_sha2_128s_new":  {library: "liboqs", algorithm: "SLH-DSA-SHA2-128s", primitive: "signature"},
	"oqs_sig_slh_dsa_sha2_128f_new":  {library: "liboqs", algorithm: "SLH-DSA-SHA2-128f", primitive: "signature"},
	"oqs_sig_slh_dsa_sha2_192s_new":  {library: "liboqs", algorithm: "SLH-DSA-SHA2-192s", primitive: "signature"},
	"oqs_sig_slh_dsa_sha2_192f_new":  {library: "liboqs", algorithm: "SLH-DSA-SHA2-192f", primitive: "signature"},
	"oqs_sig_slh_dsa_sha2_256s_new":  {library: "liboqs", algorithm: "SLH-DSA-SHA2-256s", primitive: "signature"},
	"oqs_sig_slh_dsa_sha2_256f_new":  {library: "liboqs", algorithm: "SLH-DSA-SHA2-256f", primitive: "signature"},
	"oqs_sig_slh_dsa_shake_128s_new": {library: "liboqs", algorithm: "SLH-DSA-SHAKE-128s", primitive: "signature"},
	"oqs_sig_slh_dsa_shake_128f_new": {library: "liboqs", algorithm: "SLH-DSA-SHAKE-128f", primitive: "signature"},
	// FIPS 206 (draft) Falcon / FN-DSA
	"oqs_sig_falcon_512_new":  {library: "liboqs", algorithm: "Falcon-512", primitive: "signature"},
	"oqs_sig_falcon_1024_new": {library: "liboqs", algorithm: "Falcon-1024", primitive: "signature"},
	// 5th NIST PQC standard — HQC (selected March 2025)
	"oqs_kem_hqc_128_new": {library: "liboqs", algorithm: "HQC-128", primitive: "kem"},
	"oqs_kem_hqc_192_new": {library: "liboqs", algorithm: "HQC-192", primitive: "kem"},
	"oqs_kem_hqc_256_new": {library: "liboqs", algorithm: "HQC-256", primitive: "kem"},
	// Pre-FIPS-203 Kyber draft names (still appear in older OQS-OpenSSL provider builds)
	"oqs_kem_kyber_512_new":  {library: "liboqs", algorithm: "Kyber-512", primitive: "kem"},
	"oqs_kem_kyber_768_new":  {library: "liboqs", algorithm: "Kyber-768", primitive: "kem"},
	"oqs_kem_kyber_1024_new": {library: "liboqs", algorithm: "Kyber-1024", primitive: "kem"},
}

// symbolPrefix maps a family of symbols sharing a lowercase prefix to one
// description. Used for libraries whose per-algorithm modules export many
// functions (mbedtls_rsa_*, wc_ecc_*), where listing each is impractical.
type symbolPrefix struct {
	prefix string
	sym    knownSymbol
}

// symbolPrefixes is consulted when a symbol has no exact symbolDB entry.
var symbolPrefixes = []symbolPrefix{
	{"mbedtls_rsa_", knownSymbol{library: "mbedtls", algorithm: "RSA", primitive: "pke"}},
	{"mbedtls_ecdh_", knownSymbol{library: "mbedtls", algorithm: "ECDH", primitive: "key-exchange"}},
	{"mbedtls_ecdsa_", knownSymbol{library: "mbedtls", algorithm: "ECDSA", primitive: "signature"}},
	// mbedtls_pk_* is the algorithm-agnostic public-key wrapper.
	{"mbedtls_pk_", knownSymbol{library: "mbedtls", generic: true}},
	{"wc_ecc_", knownSymbol{library: "wolfssl", algorithm: "ECC", primitive: "key-exchange"}},
}

// genericLibraryNames maps the library key of generic API symbols to the
// dependency name reported for it.
var genericLibraryNames = map[string]string{
	"openssl":            "OpenSSL EVP",
	"libgcrypt":          "libgcrypt",
	"bcrypt":             "Windows CNG (bcrypt.dll)",
	"cryptoapi":          "Windows CryptoAPI (advapi32.dll)",
	"commoncrypto":       "CommonCrypto",
	"security.framework": "Security.framework",
	"mbedtls":            "Mbed TLS",
	"liboqs":             "liboqs",
	"oqs-provider":       "oqs-provider",
}

// normalizeSymbol converts a raw symbol name into the canonical lookup form:
// lowercase with leading underscores stripped.
func normalizeSymbol(name string) string {
	return strings.ToLower(strings.TrimLeft(name, "_"))
}

// lookupSymbol searches symbolDB, then symbolPrefixes, for the normalised
// form of name. Returns the knownSymbol and true on a hit.
func lookupSymbol(name string) (knownSymbol, bool) {
	norm := normalizeSymbol(name)
	if norm == "" {
		return knownSymbol{}, false
	}
	if sym, ok := symbolDB[norm]; ok {
		return sym, true
	}
	for _, p := range symbolPrefixes {
		if strings.HasPrefix(norm, p.prefix) {
			return p.sym, true
		}
	}
	return knownSymbol{}, false
}

// matchSymbol returns the SymbolMatch for a raw symbol name, or false when
// the name is not a known crypto symbol.
func matchSymbol(name string, dynamic bool) (SymbolMatch, bool) {
	sym, ok := lookupSymbol(name)
	if !ok {
		return SymbolMatch{}, false
	}
	return SymbolMatch{
		Name:      normalizeSymbol(name),
		Library:   sym.library,
		Algorithm: sym.algorithm,
		Primitive: sym.primitive,
		Generic:   sym.generic,
		IsDynamic: dynamic,
	}, true
}

// matchSymbolNames matches a list of raw symbol names against the database.
func matchSymbolNames(names []string, dynamic bool) []SymbolMatch {
	var matches []SymbolMatch
	for _, n := range names {
		if m, ok := matchSymbol(n, dynamic); ok {
			matches = append(matches, m)
		}
	}
	return matches
}

// ScanELFSymbols opens an ELF binary at path and searches both the static
// (.symtab) and dynamic (.dynsym) symbol tables for known crypto symbols.
func ScanELFSymbols(path string) ([]SymbolMatch, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scanELFFile(f), nil
}

// scanELFFile searches the symbol tables of an already-opened ELF file.
func scanELFFile(f *elf.File) []SymbolMatch {
	var matches []SymbolMatch

	// .symtab — static symbols; not always present in stripped binaries.
	if syms, err := f.Symbols(); err == nil {
		for _, s := range syms {
			if m, ok := matchSymbol(s.Name, false); ok {
				matches = append(matches, m)
			}
		}
	}

	// .dynsym — dynamic symbols; present in almost all linked binaries.
	if dynSyms, err := f.DynamicSymbols(); err == nil {
		for _, s := range dynSyms {
			if m, ok := matchSymbol(s.Name, true); ok {
				matches = append(matches, m)
			}
		}
	}

	return matches
}

// ScanPESymbols opens a PE (Windows) binary at path and searches the import
// directory for known crypto function names.
func ScanPESymbols(path string) ([]SymbolMatch, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scanPEFile(f), nil
}

// scanPEFile searches the import directory of an already-opened PE file.
func scanPEFile(f *pe.File) []SymbolMatch {
	imports, err := f.ImportedSymbols()
	if err != nil {
		// Non-fatal: binary may have no imports (static linkage).
		return nil
	}
	return matchPEImports(imports)
}

// matchPEImports matches import names in the "Function:DLL.dll" form
// returned by pe.File.ImportedSymbols. PE imports are always dynamic.
func matchPEImports(imports []string) []SymbolMatch {
	var matches []SymbolMatch
	for _, imp := range imports {
		funcName := imp
		if idx := strings.Index(imp, ":"); idx >= 0 {
			funcName = imp[:idx]
		}
		if m, ok := matchSymbol(funcName, true); ok {
			matches = append(matches, m)
		}
	}
	return matches
}

// ScanMachOSymbols opens a Mach-O binary at path and searches the symbol
// table for known crypto function names.
func ScanMachOSymbols(path string) ([]SymbolMatch, error) {
	f, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return scanMachOFile(f), nil
}

// Mach-O nlist n_type bits (mach-o/nlist.h).
const (
	machoNStab = 0xe0 // any of these bits set: debugging (stab) entry
	machoNType = 0x0e // mask for the type bits
	machoNExt  = 0x01 // external symbol
	machoNUndf = 0x00 // undefined (n_sect == NO_SECT)
)

// machoSymbolIsImport reports whether s is an undefined external symbol,
// i.e. one the dynamic linker binds to another image at load time.
func machoSymbolIsImport(s macho.Symbol) bool {
	return s.Type&machoNStab == 0 &&
		s.Type&machoNExt != 0 &&
		s.Type&machoNType == machoNUndf &&
		s.Sect == 0
}

// scanMachOFile searches the symbol table of an already-opened *macho.File for
// known crypto function names. This helper is shared by ScanMachOSymbols (for
// single-arch files) and ScanFatMachO (for fat binary architecture slices).
// Undefined external symbols are imports resolved by dyld, so they are
// reported as dynamic; symbols defined in the image are static.
func scanMachOFile(f *macho.File) []SymbolMatch {
	if f.Symtab == nil {
		return nil
	}

	var matches []SymbolMatch
	for _, s := range f.Symtab.Syms {
		if m, ok := matchSymbol(s.Name, machoSymbolIsImport(s)); ok {
			matches = append(matches, m)
		}
	}

	return matches
}
