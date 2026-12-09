// Fixture for the embedded ast-grep TypeScript rules. See sample.go for the
// `want:` / `nohit:` marker format.
const h: Hash = crypto.createHash('sha256'); // want: crypto-node-create-hash-ts => SHA-256
const hs: string[] = crypto.getHashes(); // nohit: crypto-node-create-hash-ts
crypto.generateKeyPair('ec', { namedCurve: 'P-256' }, cb); // want: crypto-node-generate-key-pair-ts => ECDSA prim=signature
crypto.generateKeyPair('rsa', { modulusLength: 3072 }, cb); // want: crypto-node-generate-key-pair-ts => RSA | want: crypto-node-generate-key-pair-modulus-ts => RSA ks=3072
crypto.generateKey('aes', { length: 256 }, cb); // nohit: crypto-node-generate-key-pair-ts | nohit: crypto-node-generate-key-pair-modulus-ts
const a = crypto.generateKeyPairSync('ml-kem-1024'); // want: crypto-node-generate-key-pair-sync-ts => ML-KEM-1024
const b = crypto.generateKeyPairSync('x25519', {}); // want: crypto-node-generate-key-pair-sync-ts => X25519
const d = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 }); // want: crypto-node-generate-key-pair-sync-ts => RSA | want: crypto-node-generate-key-pair-sync-modulus-ts => RSA ks=4096
const e = crypto.generateKeySync('hmac', { length: 256 }); // nohit: crypto-node-generate-key-pair-sync-ts | nohit: crypto-node-generate-key-pair-sync-modulus-ts
const dh = crypto.createDiffieHellman(2048); // want: crypto-node-create-diffie-hellman-ts => DH
const dg = crypto.getDiffieHellman('modp14'); // nohit: crypto-node-create-diffie-hellman-ts
const ecdh = crypto.createECDH('prime256v1'); // want: crypto-node-create-ecdh-ts => ECDH
const curves = crypto.getCurves(); // nohit: crypto-node-create-ecdh-ts
const s = crypto.createSign('SHA256'); // want: crypto-node-create-sign-ts => SHA-256
const s2 = crypto.sign(null, data, key); // nohit: crypto-node-create-sign-ts
const v = crypto.createVerify('SHA256'); // want: crypto-node-create-verify-ts => SHA-256
const v2 = crypto.verify(null, data, key, sig); // nohit: crypto-node-create-verify-ts
const tok = jwt.sign(payload, key, { algorithm: 'ES256' }); // want: crypto-node-jwt-sign-ts => ECDSA
const tok4 = jsonwebtoken.sign(payload, key, { algorithm: 'PS256' }, cb); // want: crypto-node-jwt-sign-ts => RSA
const tok5 = sign(payload, key, { algorithm: 'HS256' }); // want: crypto-node-jwt-sign-ts => HMAC-SHA256 prim=mac
const tok6 = jwt.sign(payload, key, { algorithm: alg }); // want: crypto-node-jwt-sign-ts => -
const tok7 = sign(payload, key, { algorithm: alg }); // nohit: crypto-node-jwt-sign-ts
const tok8 = signer.sign(payload, key, { algorithm: 'RS256' }); // nohit: crypto-node-jwt-sign-ts
const dec = jwt.verify(tok, key); // nohit: crypto-node-jwt-sign-ts
const c1 = crypto.createCipheriv('des-ede3-cbc', key, iv); // want: crypto-node-create-cipheriv-ts => 3DES
const c2 = crypto.createCipheriv('des-cbc', key, iv); // want: crypto-node-create-cipheriv-ts => DES
const c3 = createCipheriv('rc4', key, ''); // want: crypto-node-create-cipheriv-ts => RC4
const c4 = crypto.createDecipheriv('bf-cbc', key, iv); // want: crypto-node-create-cipheriv-ts => Blowfish
const c5 = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 }); // want: crypto-node-create-cipheriv-ts => AES ks=256
const c6 = crypto.createCipher('aes192', password); // want: crypto-node-create-cipheriv-ts => AES ks=192
const c7 = crypto.createCipheriv(cipherName, key, iv); // want: crypto-node-create-cipheriv-ts => -
const cs = crypto.getCiphers(); // nohit: crypto-node-create-cipheriv-ts
const kp1 = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }); // want: crypto-node-forge-rsa-generate-key-pair-ts => RSA ks=2048
const kp2 = pki.rsa.generateKeyPair(1024); // want: crypto-node-forge-rsa-generate-key-pair-ts => RSA ks=1024
pki.rsa.generateKeyPair({ bits: 4096, workers: 2 }, cb); // want: crypto-node-forge-rsa-generate-key-pair-ts => RSA ks=4096
const kp3 = pki.rsa.generateKeyPair(opts); // want: crypto-node-forge-rsa-generate-key-pair-ts => RSA
const pk = pki.rsa.setPublicKey(n, e); // nohit: crypto-node-forge-rsa-generate-key-pair-ts
crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt']); // want: crypto-node-webcrypto-generate-key-ts => RSA-OAEP prim=pke
crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']); // want: crypto-node-webcrypto-generate-key-ts => ECDH prim=key-agree
crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: e, hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => RSASSA-PKCS1-v1_5 prim=signature
crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 3072, publicExponent: e, hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => RSA-PSS prim=signature
crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => Ed25519 prim=signature
crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']); // want: crypto-node-webcrypto-generate-key-ts => AES prim=symmetric
crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => HMAC prim=mac
crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => ECDSA prim=signature
crypto.subtle.importKey('raw', raw, { name: 'ECDSA' }, true, ['sign']); // nohit: crypto-node-webcrypto-generate-key-ts
const pqKeys = ml_kem768.keygen(); // want: crypto-node-noble-post-quantum-ts => ML-KEM-768 prim=kem
const pqEnc = ml_kem1024.encapsulate(pqKeys.publicKey); // want: crypto-node-noble-post-quantum-ts => ML-KEM-1024 prim=kem
const pqSig = ml_dsa65.sign(secretKey, msg); // want: crypto-node-noble-post-quantum-ts => ML-DSA-65 prim=signature
const slhKeys = slh_dsa_sha2_128f.keygen(); // want: crypto-node-noble-post-quantum-ts => SLH-DSA prim=signature
const pqLen = ml_kem768.lengths; // nohit: crypto-node-noble-post-quantum-ts
const notPq = wallet.sign(tx); // nohit: crypto-node-noble-post-quantum-ts
