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
}
