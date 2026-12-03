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
	a := tls.Config{MinVersion: tls.VersionTLS13}                                     // want: crypto-go-tls-config => TLS
	var b *tls.Config                                                                 // nohit: crypto-go-tls-config
	c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // want: crypto-go-tls-config => TLS | want: crypto-go-tls-curve-preferences => X25519MLKEM768
	d := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}      // want: crypto-go-tls-config => TLS | want: crypto-go-tls-curve-preferences => X25519
	e := &tls.Config{CurvePreferences: groups}                                        // want: crypto-go-tls-config => TLS | nohit: crypto-go-tls-curve-preferences
	b.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.CurveP384}                  // want: crypto-go-tls-curve-preferences => ECDH
	b.CurvePreferences = nil                                                          // nohit: crypto-go-tls-curve-preferences
	f := &tls.Config{MaxVersion: tls.VersionTLS12}                                    // want: crypto-go-tls-config => TLS | want: crypto-go-tls-max-version => -
	b.MaxVersion = tls.VersionTLS12                                                   // want: crypto-go-tls-max-version => -
	b.MaxVersion = tls.VersionTLS13                                                   // nohit: crypto-go-tls-max-version
	g := &tls.Config{MinVersion: tls.VersionTLS12}                                    // want: crypto-go-tls-config => TLS | nohit: crypto-go-tls-max-version
}
