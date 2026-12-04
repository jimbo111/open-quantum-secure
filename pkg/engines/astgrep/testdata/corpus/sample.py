# Fixture for the embedded ast-grep Python rules. See sample.go for the
# `want:` / `nohit:` marker format.
import hashlib

MODULE_BITS = 1024

h = hashlib.new("sha256")  # want: crypto-python-hashlib-new => SHA-256
h = hashlib.new("sha3_256", data)  # want: crypto-python-hashlib-new => SHA3-256
h = hashlib.new("md5", data, usedforsecurity=False)  # want: crypto-python-hashlib-new => MD5 nonsec
h = hashlib.new("md5", data, usedforsecurity=True)  # want: crypto-python-hashlib-new => MD5
names = hashlib.algorithms_available  # nohit: crypto-python-hashlib-new
h = hashlib.sha256()  # want: crypto-python-hashlib-sha256 => SHA-256
h = hashlib.sha256(data)  # want: crypto-python-hashlib-sha256 => SHA-256
h = hashlib.sha256(data, usedforsecurity=False)  # want: crypto-python-hashlib-sha256 => SHA-256 nonsec
f = hashlib.sha256  # nohit: crypto-python-hashlib-sha256
h = hashlib.sha1()  # want: crypto-python-hashlib-sha1 => SHA-1
h = hashlib.sha1(data)  # want: crypto-python-hashlib-sha1 => SHA-1
h = hashlib.sha1(data, usedforsecurity=False)  # want: crypto-python-hashlib-sha1 => SHA-1 nonsec
f = hashlib.sha1  # nohit: crypto-python-hashlib-sha1
h = hashlib.md5()  # want: crypto-python-hashlib-md5 => MD5
h = hashlib.md5(data)  # want: crypto-python-hashlib-md5 => MD5
h = hashlib.md5(data, usedforsecurity=False)  # want: crypto-python-hashlib-md5 => MD5 nonsec
h = hashlib.md5(usedforsecurity=False)  # want: crypto-python-hashlib-md5 => MD5 nonsec
h = hashlib.md5(data, usedforsecurity=flag)  # want: crypto-python-hashlib-md5 => MD5
h = hashlib.md5(tag(data, usedforsecurity=False))  # want: crypto-python-hashlib-md5 => MD5
f = hashlib.md5  # nohit: crypto-python-hashlib-md5
h = hashlib.sha512(data)  # want: crypto-python-hashlib-other => SHA-512
h = hashlib.sha512(data, usedforsecurity=False)  # want: crypto-python-hashlib-other => SHA-512 nonsec
h = hashlib.sha3_256()  # want: crypto-python-hashlib-other => SHA3-256
h = hashlib.blake2b(data, digest_size=32)  # want: crypto-python-hashlib-other => BLAKE2b
h = hashlib.shake_128(data)  # want: crypto-python-hashlib-other => SHAKE128
k = hashlib.pbkdf2_hmac("sha256", pw, salt, 100000)  # nohit: crypto-python-hashlib-other

c = AES.new(key, AES.MODE_CBC)  # want: crypto-python-pycryptodome-aes => AES
c = AES.new(key, AES.MODE_GCM, nonce=nonce)  # want: crypto-python-pycryptodome-aes => AES
n = AES.block_size  # nohit: crypto-python-pycryptodome-aes
k = RSA.generate(2048)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=2048
k = RSA.generate(3072, e=65537)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=3072
k = RSA.generate(bits=4096)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=4096
k = RSA.generate(MODULE_BITS)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=1024
k = RSA.generate(unknown_bits)  # want: crypto-python-pycryptodome-rsa-generate => RSA
k = RSA.import_key(pem)  # nohit: crypto-python-pycryptodome-rsa-generate
c = DES.new(key, DES.MODE_ECB)  # want: crypto-python-pycryptodome-legacy-cipher => DES
c = DES3.new(key, DES3.MODE_CBC, iv)  # want: crypto-python-pycryptodome-legacy-cipher => 3DES
c = ARC4.new(key)  # want: crypto-python-pycryptodome-legacy-cipher => RC4
c = Blowfish.new(key, Blowfish.MODE_CBC, iv=iv)  # want: crypto-python-pycryptodome-legacy-cipher => Blowfish
c = Crypto.Cipher.ARC2.new(key, ARC2.MODE_CBC)  # want: crypto-python-pycryptodome-legacy-cipher => RC2
c = ChaCha20.new(key=key)  # nohit: crypto-python-pycryptodome-legacy-cipher
n = DES3.block_size  # nohit: crypto-python-pycryptodome-legacy-cipher
s = pkcs1_15.new(rsa_key)  # want: crypto-python-pycryptodome-rsa-signature => RSA prim=signature
s = pss.new(rsa_key, salt_bytes=32)  # want: crypto-python-pycryptodome-rsa-signature => RSA
s = eddsa.new(ed_key, "rfc8032")  # nohit: crypto-python-pycryptodome-rsa-signature
e = PKCS1_OAEP.new(rsa_key)  # want: crypto-python-pycryptodome-rsa-cipher => RSA prim=pke
e = PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256)  # want: crypto-python-pycryptodome-rsa-cipher => RSA
e = PKCS1_v1_5.new(rsa_key)  # want: crypto-python-pycryptodome-rsa-cipher => RSA prim=pke | nohit: crypto-python-pycryptodome-rsa-signature
e = AES.new(key, AES.MODE_EAX)  # want: crypto-python-pycryptodome-aes => AES | nohit: crypto-python-pycryptodome-rsa-cipher

c = Cipher(algorithms.AES(key), modes.CBC(iv))  # want: crypto-python-cryptography-hazmat-aes => AES
c = Cipher(algorithms.ChaCha20(key, nonce), mode=None)  # nohit: crypto-python-cryptography-hazmat-aes
c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))  # want: crypto-python-cryptography-hazmat-legacy-cipher => 3DES
c = Cipher(algorithms.ARC4(key), mode=None)  # want: crypto-python-cryptography-hazmat-legacy-cipher => RC4
c = Cipher(algorithms.Blowfish(key), modes.CBC(iv))  # want: crypto-python-cryptography-hazmat-legacy-cipher => Blowfish
c = Cipher(algorithms.Camellia(key), modes.CBC(iv))  # nohit: crypto-python-cryptography-hazmat-legacy-cipher
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=2048
k = rsa.generate_private_key(key_size=4096, public_exponent=65537, backend=default_backend())  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=4096
k = rsa.generate_private_key(65537, 3072)  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=3072
k = rsa.generate_private_key(65537, 2048, default_backend())  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=2048
k = rsa.generate_private_key(**params)  # want: crypto-python-cryptography-hazmat-rsa => RSA
k = rsa.generate_private_key(public_exponent=65537, key_size=MODULE_BITS)  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=1024
k = rsa.generate_private_key(65537, unknown_bits)  # want: crypto-python-cryptography-hazmat-rsa => RSA
n = rsa.RSAPublicNumbers(e, n)  # nohit: crypto-python-cryptography-hazmat-rsa
sig = k.sign(data, padding.PKCS1v15(), hashes.SHA256())  # want: crypto-python-cryptography-hazmat-rsa-sign => RSA prim=signature
sig = k.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # want: crypto-python-cryptography-hazmat-rsa-sign => RSA
sig = ed_key.sign(data)  # nohit: crypto-python-cryptography-hazmat-rsa-sign | nohit: crypto-python-cryptography-hazmat-ecdsa-sign
sig = ec_key.sign(data, ec.ECDSA(hashes.SHA256()))  # want: crypto-python-cryptography-hazmat-ecdsa-sign => ECDSA
ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # want: crypto-python-cryptography-hazmat-rsa-encrypt => RSA prim=pke
ct = pub.encrypt(msg, padding.PKCS1v15())  # want: crypto-python-cryptography-hazmat-rsa-encrypt => RSA
ct = fernet.encrypt(msg)  # nohit: crypto-python-cryptography-hazmat-rsa-encrypt
k = ec.generate_private_key(ec.SECP256R1())  # want: crypto-python-cryptography-hazmat-ec => ECDSA
k = ec.generate_private_key(ec.SECP384R1(), default_backend())  # want: crypto-python-cryptography-hazmat-ec => ECDSA
k = ec.derive_private_key(value, ec.SECP256R1())  # nohit: crypto-python-cryptography-hazmat-ec
k = dsa.generate_private_key(key_size=2048)  # want: crypto-python-cryptography-hazmat-dsa => DSA ks=2048
k = dsa.generate_private_key(3072)  # want: crypto-python-cryptography-hazmat-dsa => DSA ks=3072
p = dsa.generate_parameters(key_size=2048)  # nohit: crypto-python-cryptography-hazmat-dsa
p = dh.generate_parameters(generator=2, key_size=2048)  # want: crypto-python-cryptography-hazmat-dh => DH ks=2048
p = dh.generate_parameters(2, 3072)  # want: crypto-python-cryptography-hazmat-dh => DH ks=3072
n = dh.DHParameterNumbers(p, g)  # nohit: crypto-python-cryptography-hazmat-dh

k = x25519.X25519PrivateKey.generate()  # want: crypto-python-cryptography-hazmat-curve25519-generate => X25519
k = X448PrivateKey.generate()  # want: crypto-python-cryptography-hazmat-curve25519-generate => X448
k = ed25519.Ed25519PrivateKey.generate()  # want: crypto-python-cryptography-hazmat-curve25519-generate => Ed25519
k = Ed448PrivateKey.generate()  # want: crypto-python-cryptography-hazmat-curve25519-generate => Ed448
k = X25519PrivateKey.from_private_bytes(raw)  # nohit: crypto-python-cryptography-hazmat-curve25519-generate
k = mlkem.MLKEM768PrivateKey.generate()  # want: crypto-python-cryptography-pqc-generate => ML-KEM-768
k = MLKEM1024PrivateKey.generate()  # want: crypto-python-cryptography-pqc-generate => ML-KEM-1024
k = mldsa.MLDSA65PrivateKey.generate()  # want: crypto-python-cryptography-pqc-generate => ML-DSA-65
k = SessionKey.generate()  # nohit: crypto-python-cryptography-pqc-generate

kem = oqs.KeyEncapsulation("ML-KEM-768")  # want: crypto-python-oqs-key-encapsulation => ML-KEM-768
kem = oqs.KeyEncapsulation("Kyber768", secret_key)  # want: crypto-python-oqs-key-encapsulation => Kyber768
kems = oqs.get_enabled_kem_mechanisms()  # nohit: crypto-python-oqs-key-encapsulation
sig = oqs.Signature("ML-DSA-65")  # want: crypto-python-oqs-signature => ML-DSA-65
sigs = oqs.get_enabled_sig_mechanisms()  # nohit: crypto-python-oqs-signature

t = jwt.encode(payload, key, algorithm="RS256")  # want: crypto-python-pyjwt-encode => RSA prim=signature
t = jwt.encode(payload, key, "ES256")  # want: crypto-python-pyjwt-encode => ECDSA prim=signature
t = jwt.encode(payload, key, algorithm="HS256", headers=h)  # want: crypto-python-pyjwt-encode => HMAC-SHA256 prim=mac
t = jwt.encode(payload, key, algorithm=alg)  # want: crypto-python-pyjwt-encode => -
t = jwt.encode(payload, key, headers=h)  # nohit: crypto-python-pyjwt-encode
d = jwt.decode(t, key, algorithms=["RS256"])  # nohit: crypto-python-pyjwt-encode


def scoped():
    size = 3072
    return RSA.generate(size)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=3072


def other_scope():
    return RSA.generate(size)  # want: crypto-python-pycryptodome-rsa-generate => RSA


s = ssl.wrap_socket(sock)  # want: crypto-python-ssl-wrap-socket => TLS
s = ssl.wrap_socket(sock, keyfile=k, certfile=c)  # want: crypto-python-ssl-wrap-socket => TLS
ctx = ssl.create_default_context()  # nohit: crypto-python-ssl-wrap-socket
