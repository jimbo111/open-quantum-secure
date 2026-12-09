// Fixture for the embedded ast-grep Go rules. Not compiled (testdata).
//
// Markers, read by TestE2E_FixtureCorpus and TestFixtureCorpusCoversEveryRule:
//
//	want: <rule-id> => <algorithm> [ks=<bits>]   a finding expected on this line
//	nohit: <rule-id>                             a near miss the rule must not report
package sample

func classical() {
	block, _ := aes.NewCipher(key)                                 // want: crypto-go-aes-new-cipher => AES
	_ = aes.BlockSize                                              // nohit: crypto-go-aes-new-cipher
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)                  // want: crypto-go-rsa-generate-key => RSA ks=2048
	_ = rsa.PublicKey{}                                            // nohit: crypto-go-rsa-generate-key
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, l) // want: crypto-go-rsa-encrypt-oaep => RSA | want: crypto-go-sha256-new => SHA-256
	pt, _ := rsa.DecryptOAEP(h, rand.Reader, priv, ct, l)          // nohit: crypto-go-rsa-encrypt-oaep
	c2, _ := rsa.EncryptPKCS1v15(rand.Reader, pub, m)              // want: crypto-go-rsa-encrypt-pkcs1v15 => RSA
	p2, _ := rsa.DecryptPKCS1v15(rand.Reader, priv, c2)            // nohit: crypto-go-rsa-encrypt-pkcs1v15
	s1, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d) // want: crypto-go-rsa-sign-pkcs1v15 => RSA
	_ = rsa.VerifyPKCS1v15(pub, crypto.SHA256, d, s1)              // nohit: crypto-go-rsa-sign-pkcs1v15
	s2, _ := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, d, nil) // want: crypto-go-rsa-sign-pss => RSA
	_ = rsa.VerifyPSS(pub, crypto.SHA256, d, s2, nil)              // nohit: crypto-go-rsa-sign-pss
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)       // want: crypto-go-ecdsa-generate-key => ECDSA
	_ = ecdsa.PublicKey{}                                          // nohit: crypto-go-ecdsa-generate-key
	r, s, _ := ecdsa.Sign(rand.Reader, ek, d)                      // want: crypto-go-ecdsa-sign => ECDSA
	_ = ecdsa.Verify(&ek.PublicKey, d, r, s)                       // nohit: crypto-go-ecdsa-sign
	sig, _ := ecdsa.SignASN1(rand.Reader, ek, d)                   // want: crypto-go-ecdsa-sign-asn1 => ECDSA
	_ = ecdsa.VerifyASN1(&ek.PublicKey, d, sig)                    // nohit: crypto-go-ecdsa-sign-asn1
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)           // want: crypto-go-ed25519-generate-key => Ed25519
	_ = ed25519.Sign(edPriv, m)                                    // nohit: crypto-go-ed25519-generate-key
}

func hashes() {
	h1 := sha256.New()               // want: crypto-go-sha256-new => SHA-256
	d1 := sha256.Sum256(data)        // want: crypto-go-sha256-new => SHA-256
	_ = sha256.Size                  // nohit: crypto-go-sha256-new
	h2 := sha512.New()               // want: crypto-go-sha512-new => SHA-512
	d2 := sha512.Sum512(data)        // want: crypto-go-sha512-new => SHA-512
	_ = sha512.Size                  // nohit: crypto-go-sha512-new
	h3 := sha1.New()                 // want: crypto-go-sha1-new => SHA-1
	d3 := sha1.Sum(data)             // want: crypto-go-sha1-new => SHA-1
	_ = sha1.Size                    // nohit: crypto-go-sha1-new
	h4 := md5.New()                  // want: crypto-go-md5-new => MD5
	d4 := md5.Sum(data)              // want: crypto-go-md5-new => MD5
	_ = md5.Size                     // nohit: crypto-go-md5-new
	mac := hmac.New(sha256.New, key) // want: crypto-go-hmac-new => HMAC-SHA256
	ok := hmac.Equal(mac1, mac2)     // nohit: crypto-go-hmac-new
}

func keyExchange() {
	k1, _ := ecdh.P256().GenerateKey(rand.Reader)   // want: crypto-go-ecdh-generate-key => ECDH
	k2, _ := ecdh.X25519().GenerateKey(rand.Reader) // want: crypto-go-ecdh-generate-key => X25519
	k3, _ := ecdh.P384().NewPrivateKey(raw)         // nohit: crypto-go-ecdh-generate-key
	dk, _ := mlkem.GenerateKey768()                 // want: crypto-go-mlkem-768 => ML-KEM-768
	dk2, _ := mlkem.NewDecapsulationKey768(seed)    // want: crypto-go-mlkem-768 => ML-KEM-768
	_ = mlkem.CiphertextSize768                     // nohit: crypto-go-mlkem-768
	dk3, _ := mlkem.GenerateKey1024()               // want: crypto-go-mlkem-1024 => ML-KEM-1024
	ek3, _ := mlkem.NewEncapsulationKey1024(raw)    // want: crypto-go-mlkem-1024 => ML-KEM-1024
	_ = mlkem.CiphertextSize1024                    // nohit: crypto-go-mlkem-1024
}

func tlsConfigs(groups []tls.CurveID) {
	a := tls.Config{MinVersion: tls.VersionTLS13}                                     // want: crypto-go-tls-min-version => TLSv1.3
	var b *tls.Config                                                                 // nohit: crypto-go-tls-min-version
	plain := &tls.Config{ServerName: "example.org"}                                   // nohit: crypto-go-tls-min-version
	c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // want: crypto-go-tls-curve-preferences => X25519MLKEM768
	d := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}      // want: crypto-go-tls-curve-preferences => X25519
	e := &tls.Config{CurvePreferences: groups}                                        // nohit: crypto-go-tls-curve-preferences
	b.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.CurveP384}                  // want: crypto-go-tls-curve-preferences => ECDH
	b.CurvePreferences = nil                                                          // nohit: crypto-go-tls-curve-preferences
	f := &tls.Config{MaxVersion: tls.VersionTLS12}                                    // want: crypto-go-tls-max-version => -
	b.MaxVersion = tls.VersionTLS12                                                   // want: crypto-go-tls-max-version => -
	b.MaxVersion = tls.VersionTLS13                                                   // nohit: crypto-go-tls-max-version
	g := &tls.Config{MinVersion: tls.VersionTLS12}                                    // want: crypto-go-tls-min-version => TLSv1.2 | nohit: crypto-go-tls-max-version
	b.MinVersion = tls.VersionTLS10                                                   // want: crypto-go-tls-min-version => TLSv1.0
	h := &tls.Config{MinVersion: minVersion}                                          // nohit: crypto-go-tls-min-version
}

func legacy(key []byte, params *dsa.Parameters) {
	d1, _ := des.NewCipher(key)                                    // want: crypto-go-des-new-cipher => DES
	_ = des.BlockSize                                              // nohit: crypto-go-des-new-cipher
	d3, _ := des.NewTripleDESCipher(key)                           // want: crypto-go-des-new-triple-des-cipher => 3DES
	_ = des.KeySizeError(8)                                        // nohit: crypto-go-des-new-triple-des-cipher
	r4, _ := rc4.NewCipher(key)                                    // want: crypto-go-rc4-new-cipher => RC4
	_ = rc4.KeySizeError(8)                                        // nohit: crypto-go-rc4-new-cipher
	_ = dsa.GenerateParameters(params, rand.Reader, dsa.L2048N256) // want: crypto-go-dsa-generate-parameters => DSA ks=2048
	_ = dsa.GenerateParameters(params, rand.Reader, sizes)         // want: crypto-go-dsa-generate-parameters => DSA
	var sizes dsa.ParameterSizes = dsa.L1024N160                   // nohit: crypto-go-dsa-generate-parameters
	_ = dsa.GenerateKey(&dsaPriv, rand.Reader)                     // want: crypto-go-dsa-generate-key => DSA
	_ = dsa.PrivateKey{}                                           // nohit: crypto-go-dsa-generate-key
	r, s, _ := dsa.Sign(rand.Reader, &dsaPriv, digest)             // want: crypto-go-dsa-sign => DSA
	_ = dsa.Verify(&dsaPriv.PublicKey, digest, r, s)               // nohit: crypto-go-dsa-sign
	aead, _ := chacha20poly1305.New(key)                           // want: crypto-go-chacha20poly1305-new => ChaCha20-Poly1305
	xaead, _ := chacha20poly1305.NewX(key)                         // want: crypto-go-chacha20poly1305-new => ChaCha20-Poly1305
	_ = chacha20poly1305.KeySize                                   // nohit: crypto-go-chacha20poly1305-new
}

const fileKeyBits = 4096

// Key sizes held in a local variable or a constant.
func keySizes(n int) {
	bits := 1024
	k1, _ := rsa.GenerateKey(rand.Reader, bits)        // want: crypto-go-rsa-generate-key => RSA ks=1024
	k2, _ := rsa.GenerateKey(rand.Reader, fileKeyBits) // want: crypto-go-rsa-generate-key => RSA ks=4096
	const localBits = 3072
	k3, _ := rsa.GenerateKey(rand.Reader, localBits) // want: crypto-go-rsa-generate-key => RSA ks=3072
	k4, _ := rsa.GenerateKey(rand.Reader, n)         // want: crypto-go-rsa-generate-key => RSA
	computed := pick(n)
	k5, _ := rsa.GenerateKey(rand.Reader, computed) // want: crypto-go-rsa-generate-key => RSA
}

// A bits variable of another function must not leak into this one.
func otherScope() {
	k6, _ := rsa.GenerateKey(rand.Reader, bits) // want: crypto-go-rsa-generate-key => RSA
}

// A curve held in a variable.
func curveVariable(c ecdh.Curve) {
	curve := ecdh.P256()
	k1, _ := curve.GenerateKey(rand.Reader) // want: crypto-go-ecdh-generate-key => ECDH
	var x = ecdh.X25519()
	k2, _ := x.GenerateKey(rand.Reader) // want: crypto-go-ecdh-generate-key => X25519
	k3, _ := c.GenerateKey(rand.Reader) // nohit: crypto-go-ecdh-generate-key
}

func certTemplateAlgorithm(pub crypto.PublicKey, signer crypto.Signer) {
	tmpl := &x509.Certificate{SerialNumber: serial, SignatureAlgorithm: x509.ECDSAWithSHA384}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer) // want: crypto-go-x509-create-certificate => ECDSA-SHA384 prim=signature
}

func certWeakDigest(tmpl *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) {
	tmpl.SignatureAlgorithm = x509.SHA1WithRSA
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer) // want: crypto-go-x509-create-certificate => SHA1-RSA
}

func certKeyParameter(tmpl *x509.Certificate, priv *rsa.PrivateKey) {
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv) // want: crypto-go-x509-create-certificate => RSA prim=signature
}

func certGeneratedKey(tmpl *x509.Certificate) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)                        // want: crypto-go-ecdsa-generate-key => ECDSA
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey) // want: crypto-go-x509-create-certificate => ECDSA
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)                                    // want: crypto-go-ed25519-generate-key => Ed25519
	der2, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edKey.Public(), edKey)  // want: crypto-go-x509-create-certificate => Ed25519
}

func certUnresolvedKey(tmpl *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) {
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer) // want: crypto-go-x509-create-certificate => -
	csr, _ := x509.CreateCertificateRequest(rand.Reader, req, signer)      // nohit: crypto-go-x509-create-certificate
}

func jwtSigning(claims jwt.Claims, method jwt.SigningMethod) {
	t1 := jwt.NewWithClaims(jwt.SigningMethodRS256, claims) // want: crypto-go-jwt-signing-method => RSA prim=signature
	t2 := jwt.NewWithClaims(jwt.SigningMethodPS384, claims) // want: crypto-go-jwt-signing-method => RSA prim=signature
	t3 := jwt.NewWithClaims(jwt.SigningMethodES256, claims) // want: crypto-go-jwt-signing-method => ECDSA prim=signature
	t4 := jwt.NewWithClaims(jwt.SigningMethodHS512, claims) // want: crypto-go-jwt-signing-method => HMAC-SHA512 prim=mac
	t5 := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims) // want: crypto-go-jwt-signing-method => Ed25519 prim=signature
	t6 := jwt.NewWithClaims(method, claims)                 // nohit: crypto-go-jwt-signing-method
	t7 := jwt.SigningMethodNone                             // nohit: crypto-go-jwt-signing-method
}

func circlPQC() {
	pk, sk, _ := mlkem768.GenerateKeyPair(rand.Reader) // want: crypto-go-circl-pqc => ML-KEM-768 prim=kem
	pub, priv, _ := mldsa65.GenerateKey(rand.Reader)   // want: crypto-go-circl-pqc => ML-DSA-65 prim=signature
	scheme := kyber768.Scheme()                        // want: crypto-go-circl-pqc => Kyber768 prim=kem
	ct := make([]byte, mlkem768.CiphertextSize)        // nohit: crypto-go-circl-pqc
	k4, _ := other.GenerateKey(rand.Reader)            // nohit: crypto-go-circl-pqc
}
