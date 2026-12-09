// Fixture for the embedded ast-grep Java rules. See sample.go for the
// `want:` / `nohit:` marker format.
class Sample {
    void run(String algo) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding"); // want: crypto-java-cipher => AES/CBC/PKCS5Padding
        c.init(Cipher.ENCRYPT_MODE, key); // nohit: crypto-java-cipher
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // want: crypto-java-message-digest => SHA-1
        boolean same = MessageDigest.isEqual(a, b); // nohit: crypto-java-message-digest
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA ks=2048
        kpg.initialize(2048); // nohit: crypto-java-key-pair-generator
        KeyGenerator kg = KeyGenerator.getInstance("AES"); // want: crypto-java-key-generator => AES ks=256
        kg.init(256); // nohit: crypto-java-key-generator
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); // want: crypto-java-secret-key-factory => PBKDF2WithHmacSHA256
        SecretKey sk = f.generateSecret(spec); // nohit: crypto-java-secret-key-factory
        Mac mac = Mac.getInstance("HmacSHA256"); // want: crypto-java-mac => HMAC-SHA256
        mac.init(key); // nohit: crypto-java-mac
        Signature s = Signature.getInstance("SHA256withRSA"); // want: crypto-java-signature => RSA
        s.initSign(priv); // nohit: crypto-java-signature
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // want: crypto-java-key-agreement => ECDH
        ka.init(priv); // nohit: crypto-java-key-agreement
        Signature dyn = Signature.getInstance(algo); // want: crypto-java-signature => -
        SSLContext pinned = SSLContext.getInstance("TLSv1.2"); // want: crypto-java-ssl-context-max-version => -
        SSLContext current = SSLContext.getInstance("TLS"); // nohit: crypto-java-ssl-context-max-version
        SSLContext tls13 = SSLContext.getInstance("TLSv1.3"); // nohit: crypto-java-ssl-context-max-version
    }

    private static final int FIELD_BITS = 3072;

    // Key size taken from the initialize()/init() call on the same variable.
    void keySizes(int n) throws Exception {
        KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA ks=1024
        weak.initialize(1024);
        KeyPairGenerator seeded = KeyPairGenerator.getInstance("DSA"); // want: crypto-java-key-pair-generator => DSA ks=2048
        seeded.initialize(2048, new SecureRandom());
        KeyPairGenerator spec = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA ks=4096
        spec.initialize(new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4));
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // want: crypto-java-key-pair-generator => ECDSA
        ec.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPairGenerator field = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA ks=3072
        field.initialize(FIELD_BITS);
        int localBits = 1536;
        KeyPairGenerator local = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA ks=1536
        local.initialize(localBits);
        KeyPairGenerator param = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA
        param.initialize(n);
        KeyPairGenerator assigned;
        assigned = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA ks=2048
        assigned.initialize(2048);
        KeyGenerator aes = KeyGenerator.getInstance("AES"); // want: crypto-java-key-generator => AES ks=256
        aes.init(256);
        KeyGenerator aesDefault = KeyGenerator.getInstance("AES"); // want: crypto-java-key-generator => AES
    }

    // An initialize() on a generator of another method must not leak in.
    void otherMethod() throws Exception {
        KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA"); // want: crypto-java-key-pair-generator => RSA
    }

    // getInstance(algorithm, provider), JCA KEM and JWT algorithm constants.
    void providerForms(Provider bc, String algo) throws Exception {
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding"); // want: crypto-java-cipher => RSA/ECB/PKCS1Padding prim=pke
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding", "BC"); // want: crypto-java-cipher-provider => AES/GCM/NoPadding prim=symmetric
        Cipher rsaBc = Cipher.getInstance("RSA/ECB/OAEPPadding", bc); // want: crypto-java-cipher-provider => RSA/ECB/OAEPPadding prim=pke
        c.init(Cipher.ENCRYPT_MODE, key, spec); // nohit: crypto-java-cipher-provider
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM", "BC"); // want: crypto-java-key-pair-generator-provider => ML-KEM prim=kem
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("ML-DSA", bc); // want: crypto-java-key-pair-generator-provider => ML-DSA prim=signature
        KeyPairGenerator slh = KeyPairGenerator.getInstance("SLH-DSA", "BC"); // want: crypto-java-key-pair-generator-provider => SLH-DSA prim=signature
        KeyPairGenerator kyber = KeyPairGenerator.getInstance("Kyber", "BCPQC"); // want: crypto-java-key-pair-generator-provider => Kyber
        KeyPairGenerator rsaKpg = KeyPairGenerator.getInstance("RSA", "BC"); // want: crypto-java-key-pair-generator-provider => RSA prim=pke
        KeyPair kp = kem.generateKeyPair(); // nohit: crypto-java-key-pair-generator-provider
        Signature s = Signature.getInstance("ML-DSA-65", "BC"); // want: crypto-java-signature-provider => ML-DSA-65 prim=signature
        Signature s2 = Signature.getInstance("SHA256withECDSA", bc); // want: crypto-java-signature-provider => ECDSA prim=signature
        s.update(data, 0, 16); // nohit: crypto-java-signature-provider
        KeyAgreement ka = KeyAgreement.getInstance("X25519", "BC"); // want: crypto-java-key-agreement-provider => X25519 prim=key-agree
        ka.doPhase(pub, true); // nohit: crypto-java-key-agreement-provider
        KEM k = KEM.getInstance("ML-KEM"); // want: crypto-java-kem => ML-KEM prim=kem
        KEM k2 = KEM.getInstance("ML-KEM-768", "BC"); // want: crypto-java-kem => ML-KEM-768 prim=kem
        KEM.Encapsulator enc = k.newEncapsulator(pub); // nohit: crypto-java-kem
        String jws = Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact(); // want: crypto-java-jwt-signature-algorithm => RSA prim=signature
        String jws2 = Jwts.builder().signWith(key, Jwts.SIG.ES384).compact(); // want: crypto-java-jwt-signature-algorithm => ECDSA prim=signature
        JWSHeader h = new JWSHeader(JWSAlgorithm.EdDSA); // want: crypto-java-jwt-signature-algorithm => Ed25519 prim=signature
        JWSHeader h2 = new JWSHeader(JWSAlgorithm.HS256); // want: crypto-java-jwt-signature-algorithm => HMAC-SHA256 prim=mac
        SignatureAlgorithm picked = SignatureAlgorithm.forName(algo); // nohit: crypto-java-jwt-signature-algorithm
        JWSAlgorithm none = JWSAlgorithm.NONE; // nohit: crypto-java-jwt-signature-algorithm
    }
}
