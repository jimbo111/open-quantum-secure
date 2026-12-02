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
const dec = jwt.verify(tok, key); // nohit: crypto-node-jwt-sign-ts
crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt']); // want: crypto-node-webcrypto-generate-key-ts => RSA-OAEP prim=pke
crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']); // want: crypto-node-webcrypto-generate-key-ts => ECDH prim=key-agree
crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: e, hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => RSASSA-PKCS1-v1_5 prim=signature
crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 3072, publicExponent: e, hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => RSA-PSS prim=signature
crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => Ed25519 prim=signature
crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']); // want: crypto-node-webcrypto-generate-key-ts => AES prim=symmetric
crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => HMAC prim=mac
crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // want: crypto-node-webcrypto-generate-key-ts => ECDSA prim=signature
crypto.subtle.importKey('raw', raw, { name: 'ECDSA' }, true, ['sign']); // nohit: crypto-node-webcrypto-generate-key-ts
