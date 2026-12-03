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
const dec = jwt.verify(tok, key); // nohit: crypto-node-jwt-sign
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
