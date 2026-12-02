# Fixture for the embedded ast-grep Python rules. See sample.go for the
# `want:` / `nohit:` marker format.
import hashlib

h = hashlib.new("sha256")  # want: crypto-python-hashlib-new => SHA-256
h = hashlib.new("sha3_256", data)  # want: crypto-python-hashlib-new => SHA3-256
h = hashlib.new("md5", data, usedforsecurity=False)  # want: crypto-python-hashlib-new => MD5
names = hashlib.algorithms_available  # nohit: crypto-python-hashlib-new
h = hashlib.sha256()  # want: crypto-python-hashlib-sha256 => SHA-256
h = hashlib.sha256(data)  # want: crypto-python-hashlib-sha256 => SHA-256
h = hashlib.sha256(data, usedforsecurity=False)  # want: crypto-python-hashlib-sha256 => SHA-256
f = hashlib.sha256  # nohit: crypto-python-hashlib-sha256
h = hashlib.sha1()  # want: crypto-python-hashlib-sha1 => SHA-1
h = hashlib.sha1(data)  # want: crypto-python-hashlib-sha1 => SHA-1
f = hashlib.sha1  # nohit: crypto-python-hashlib-sha1
h = hashlib.md5()  # want: crypto-python-hashlib-md5 => MD5
h = hashlib.md5(data)  # want: crypto-python-hashlib-md5 => MD5
f = hashlib.md5  # nohit: crypto-python-hashlib-md5
h = hashlib.sha512(data)  # want: crypto-python-hashlib-other => SHA-512
h = hashlib.sha3_256()  # want: crypto-python-hashlib-other => SHA3-256
h = hashlib.blake2b(data, digest_size=32)  # want: crypto-python-hashlib-other => BLAKE2b
h = hashlib.shake_128(data)  # want: crypto-python-hashlib-other => SHAKE128
k = hashlib.pbkdf2_hmac("sha256", pw, salt, 100000)  # nohit: crypto-python-hashlib-other

c = AES.new(key, AES.MODE_CBC)  # want: crypto-python-pycryptodome-aes => AES
c = AES.new(key, AES.MODE_GCM, nonce=nonce)  # want: crypto-python-pycryptodome-aes => AES
n = AES.block_size  # nohit: crypto-python-pycryptodome-aes
k = RSA.generate(2048)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=2048
k = RSA.generate(3072, e=65537)  # want: crypto-python-pycryptodome-rsa-generate => RSA ks=3072
k = RSA.import_key(pem)  # nohit: crypto-python-pycryptodome-rsa-generate

c = Cipher(algorithms.AES(key), modes.CBC(iv))  # want: crypto-python-cryptography-hazmat-aes => AES
c = Cipher(algorithms.ChaCha20(key, nonce), mode=None)  # nohit: crypto-python-cryptography-hazmat-aes
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=2048
k = rsa.generate_private_key(key_size=4096, public_exponent=65537, backend=default_backend())  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=4096
k = rsa.generate_private_key(65537, 3072)  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=3072
k = rsa.generate_private_key(65537, 2048, default_backend())  # want: crypto-python-cryptography-hazmat-rsa => RSA ks=2048
k = rsa.generate_private_key(**params)  # want: crypto-python-cryptography-hazmat-rsa => RSA
n = rsa.RSAPublicNumbers(e, n)  # nohit: crypto-python-cryptography-hazmat-rsa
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

s = ssl.wrap_socket(sock)  # want: crypto-python-ssl-wrap-socket => TLS
s = ssl.wrap_socket(sock, keyfile=k, certfile=c)  # want: crypto-python-ssl-wrap-socket => TLS
ctx = ssl.create_default_context()  # nohit: crypto-python-ssl-wrap-socket
