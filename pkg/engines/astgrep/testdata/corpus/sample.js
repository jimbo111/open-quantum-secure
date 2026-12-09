// Fixture for the embedded ast-grep JavaScript rules. See sample.go for the
// `want:` / `nohit:` marker format.
const h = crypto.createHash('md5'); // want: crypto-node-create-hash => MD5
const hs = crypto.getHashes(); // nohit: crypto-node-create-hash
crypto.generateKeyPair('ec', { namedCurve: 'P-256' }, cb); // want: crypto-node-generate-key-pair => ECDSA prim=signature
crypto.generateKeyPair('rsa', { publicExponent: 65537, modulusLength: 3072 }, cb); // want: crypto-node-generate-key-pair => RSA | want: crypto-node-generate-key-pair-modulus => RSA ks=3072
crypto.generateKey('aes', { length: 256 }, cb); // nohit: crypto-node-generate-key-pair | nohit: crypto-node-generate-key-pair-modulus
const a = crypto.generateKeyPairSync('ml-kem-768'); // want: crypto-node-generate-key-pair-sync => ML-KEM-768
const b = crypto.generateKeyPairSync('ml-dsa-65', {}); // want: crypto-node-generate-key-pair-sync => ML-DSA-65
const c = crypto.generateKeyPairSync('ed25519'); // want: crypto-node-generate-key-pair-sync => Ed25519
const d = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // want: crypto-node-generate-key-pair-sync => RSA | want: crypto-node-generate-key-pair-sync-modulus => RSA ks=2048
const e = crypto.generateKeySync('hmac', { length: 256 }); // nohit: crypto-node-generate-key-pair-sync | nohit: crypto-node-generate-key-pair-sync-modulus
const dh = crypto.createDiffieHellman(2048); // want: crypto-node-create-diffie-hellman => DH
const dg = crypto.getDiffieHellman('modp14'); // nohit: crypto-node-create-diffie-hellman
const ecdh = crypto.createECDH('secp256k1'); // want: crypto-node-create-ecdh => ECDH
const curves = crypto.getCurves(); // nohit: crypto-node-create-ecdh
const s = crypto.createSign('RSA-SHA256'); // want: crypto-node-create-sign => RSA-SHA256
const s2 = crypto.sign(null, data, key); // nohit: crypto-node-create-sign
const v = crypto.createVerify('RSA-SHA256'); // want: crypto-node-create-verify => RSA-SHA256
const v2 = crypto.verify(null, data, key, sig); // nohit: crypto-node-create-verify
const tok = jwt.sign(payload, key, { algorithm: 'RS256', expiresIn: '1h' }); // want: crypto-node-jwt-sign => RSA
const tok2 = jwt.sign(payload, key, { expiresIn: '1h', algorithm: 'ES256' }); // want: crypto-node-jwt-sign => ECDSA
const tok3 = jwt.sign({ algorithm: 'none' }, key, { expiresIn: '1h' }); // nohit: crypto-node-jwt-sign
const tok4 = jsonwebtoken.sign(payload, key, { algorithm: 'PS256' }, cb); // want: crypto-node-jwt-sign => RSA
const tok5 = sign(payload, key, { algorithm: 'HS256' }); // want: crypto-node-jwt-sign => HMAC-SHA256 prim=mac
const tok6 = jwt.sign(payload, key, { algorithm: alg }); // want: crypto-node-jwt-sign => -
const tok7 = sign(payload, key, { algorithm: alg }); // nohit: crypto-node-jwt-sign
const tok8 = signer.sign(payload, key, { algorithm: 'RS256' }); // nohit: crypto-node-jwt-sign
const dec = jwt.verify(tok, key); // nohit: crypto-node-jwt-sign
const c1 = crypto.createCipheriv('des-ede3-cbc', key, iv); // want: crypto-node-create-cipheriv => 3DES
const c2 = crypto.createCipheriv('des-cbc', key, iv); // want: crypto-node-create-cipheriv => DES
const c3 = createCipheriv('rc4', key, ''); // want: crypto-node-create-cipheriv => RC4
const c4 = crypto.createDecipheriv('bf-cbc', key, iv); // want: crypto-node-create-cipheriv => Blowfish
const c5 = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 }); // want: crypto-node-create-cipheriv => AES ks=256
const c6 = crypto.createCipher('aes192', password); // want: crypto-node-create-cipheriv => AES ks=192
const c7 = crypto.createCipheriv(cipherName, key, iv); // want: crypto-node-create-cipheriv => -
const cs = crypto.getCiphers(); // nohit: crypto-node-create-cipheriv
const kp1 = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }); // want: crypto-node-forge-rsa-generate-key-pair => RSA ks=2048
const kp2 = pki.rsa.generateKeyPair(1024); // want: crypto-node-forge-rsa-generate-key-pair => RSA ks=1024
pki.rsa.generateKeyPair({ bits: 4096, workers: 2 }, cb); // want: crypto-node-forge-rsa-generate-key-pair => RSA ks=4096
const kp3 = pki.rsa.generateKeyPair(opts); // want: crypto-node-forge-rsa-generate-key-pair => RSA
const pk = pki.rsa.setPublicKey(n, e); // nohit: crypto-node-forge-rsa-generate-key-pair
crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key => ECDSA prim=signature
crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveKey']); // want: crypto-node-webcrypto-generate-key => X25519 prim=key-agree
crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']); // want: crypto-node-webcrypto-generate-key => ECDH prim=key-agree
crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: e, hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key => RSASSA-PKCS1-v1_5 prim=signature
crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 3072, publicExponent: e, hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key => RSA-PSS prim=signature
crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key => Ed25519 prim=signature
crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']); // want: crypto-node-webcrypto-generate-key => AES prim=symmetric
crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key => HMAC prim=mac
crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt']); // want: crypto-node-webcrypto-generate-key => RSA-OAEP prim=pke
crypto.subtle.importKey('raw', raw, { name: 'ECDSA' }, true, ['sign']); // nohit: crypto-node-webcrypto-generate-key
const pqKeys = ml_kem768.keygen(); // want: crypto-node-noble-post-quantum => ML-KEM-768 prim=kem
const pqEnc = ml_kem1024.encapsulate(pqKeys.publicKey); // want: crypto-node-noble-post-quantum => ML-KEM-1024 prim=kem
const pqSig = ml_dsa65.sign(secretKey, msg); // want: crypto-node-noble-post-quantum => ML-DSA-65 prim=signature
const slhKeys = slh_dsa_sha2_128f.keygen(); // want: crypto-node-noble-post-quantum => SLH-DSA prim=signature
const pqLen = ml_kem768.lengths; // nohit: crypto-node-noble-post-quantum
const notPq = wallet.sign(tx); // nohit: crypto-node-noble-post-quantum
