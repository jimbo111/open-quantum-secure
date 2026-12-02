package migration

import "strings"

// Classical usage kinds. The Before block and the explanation are templated
// on the kind so that an Ed25519 finding is not shown RSA code.
const (
	kindRSASign = "rsa-sign"
	kindECDSA   = "ecdsa"
	kindEdDSA   = "eddsa"
	kindDSA     = "dsa"
	kindRSAEnc  = "rsa-enc"
	kindDH      = "dh"
	kindECDH    = "ecdh"
	kindX25519  = "x25519"
	kindGeneric = "generic"
)

// classicalKind maps the detected base algorithm and the resolved snippet
// family ("sign" or "kem") to a usage kind. RSA is dual-use: with a KEM
// target it is RSA encryption / key transport, otherwise RSA signing.
func classicalKind(baseAlg, family string) string {
	upper := strings.ToUpper(baseAlg)
	if family == "sign" {
		switch upper {
		case "RSA", "RSASSA-PKCS1", "RSASSA-PSS":
			return kindRSASign
		case "ECDSA", "EC-KCDSA":
			return kindECDSA
		case "EDDSA", "ED25519", "ED448":
			return kindEdDSA
		case "DSA", "KCDSA":
			return kindDSA
		}
		return kindGeneric
	}
	switch upper {
	case "RSA", "RSAES", "RSAES-PKCS1", "RSAES-OAEP", "RSA-OAEP", "ELGAMAL":
		return kindRSAEnc
	case "DH", "DHE", "FFDH", "FFDHE", "DIFFIE-HELLMAN":
		return kindDH
	case "X25519", "X448":
		return kindX25519
	case "ECDH", "ECDHE", "ECIES", "ECC", "ECMQV":
		return kindECDH
	}
	return kindGeneric
}

// classicalLabel names the classical usage being replaced, for explanations.
func classicalLabel(classicalAlg, kind, family string) string {
	base := extractBaseAlg(classicalAlg)
	switch kind {
	case kindRSASign:
		return "RSA signing"
	case kindECDSA:
		return "ECDSA signing"
	case kindEdDSA:
		if strings.EqualFold(base, "EdDSA") {
			return "EdDSA signing"
		}
		return base + " signing"
	case kindDSA:
		return base + " signing"
	case kindRSAEnc:
		if strings.EqualFold(base, "ElGamal") {
			return "ElGamal encryption"
		}
		return "RSA encryption / key transport"
	case kindDH:
		return "finite-field Diffie-Hellman key agreement"
	case kindECDH:
		return "ECDH key agreement"
	case kindX25519:
		return base + " key agreement"
	}
	if family == "sign" {
		return classicalAlg + " signing"
	}
	return classicalAlg + " key establishment"
}

// beforeBlocks holds a short classical example per language and usage kind.
// Languages without an entry for a kind fall back to genericBefore.
var beforeBlocks = map[string]map[string]string{
	"go": {
		kindRSASign: `import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

priv, _ := rsa.GenerateKey(rand.Reader, 2048)
sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)`,
		kindECDSA: `import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest)`,
		kindEdDSA: `import "crypto/ed25519"

pub, priv, _ := ed25519.GenerateKey(nil)
sig := ed25519.Sign(priv, message)
ok := ed25519.Verify(pub, message, sig)`,
		kindRSAEnc: `import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

priv, _ := rsa.GenerateKey(rand.Reader, 2048)
wrapped, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, sessionKey, nil)`,
		kindECDH: `import (
	"crypto/ecdh"
	"crypto/rand"
)

priv, _ := ecdh.P256().GenerateKey(rand.Reader)
shared, _ := priv.ECDH(peerPub)`,
		kindX25519: `import (
	"crypto/ecdh"
	"crypto/rand"
)

priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
shared, _ := priv.ECDH(peerPub)`,
	},
	"python": {
		kindRSASign: `from cryptography.hazmat.primitives.asymmetric import rsa, padding

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())`,
		kindECDSA: `from cryptography.hazmat.primitives.asymmetric import ec

private_key = ec.generate_private_key(ec.SECP256R1())
signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))`,
		kindEdDSA: `from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

private_key = Ed25519PrivateKey.generate()
signature = private_key.sign(message)`,
		kindRSAEnc: `from cryptography.hazmat.primitives.asymmetric import rsa, padding

oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
wrapped_key = public_key.encrypt(session_key, oaep)`,
		kindDH: `from cryptography.hazmat.primitives.asymmetric import dh

parameters = dh.generate_parameters(generator=2, key_size=2048)
private_key = parameters.generate_private_key()
shared_key = private_key.exchange(peer_public_key)`,
		kindECDH: `from cryptography.hazmat.primitives.asymmetric import ec

private_key = ec.generate_private_key(ec.SECP256R1())
shared_key = private_key.exchange(ec.ECDH(), peer_public_key)`,
		kindX25519: `from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

private_key = X25519PrivateKey.generate()
shared_key = private_key.exchange(peer_public_key)`,
	},
	"java": {
		kindRSASign: `import java.security.KeyPairGenerator;
import java.security.Signature;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(2048);
KeyPair kp = kpg.generateKeyPair();
Signature signer = Signature.getInstance("SHA256withRSA");`,
		kindECDSA: `import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
kpg.initialize(new ECGenParameterSpec("secp256r1"));
KeyPair kp = kpg.generateKeyPair();
Signature signer = Signature.getInstance("SHA256withECDSA");`,
		kindEdDSA: `import java.security.KeyPairGenerator;
import java.security.Signature;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
KeyPair kp = kpg.generateKeyPair();
Signature signer = Signature.getInstance("Ed25519");`,
		kindDSA: `import java.security.KeyPairGenerator;
import java.security.Signature;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
kpg.initialize(2048);
KeyPair kp = kpg.generateKeyPair();
Signature signer = Signature.getInstance("SHA256withDSA");`,
		kindRSAEnc: `import javax.crypto.Cipher;

Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
cipher.init(Cipher.WRAP_MODE, publicKey);
byte[] wrappedKey = cipher.wrap(sessionKey);`,
		kindDH: `import javax.crypto.KeyAgreement;

KeyAgreement ka = KeyAgreement.getInstance("DH");
ka.init(privateKey);
ka.doPhase(peerPublicKey, true);
byte[] sharedSecret = ka.generateSecret();`,
		kindECDH: `import javax.crypto.KeyAgreement;

KeyAgreement ka = KeyAgreement.getInstance("ECDH");
ka.init(privateKey);
ka.doPhase(peerPublicKey, true);
byte[] sharedSecret = ka.generateSecret();`,
		kindX25519: `import javax.crypto.KeyAgreement;

KeyAgreement ka = KeyAgreement.getInstance("X25519");
ka.init(privateKey);
ka.doPhase(peerPublicKey, true);
byte[] sharedSecret = ka.generateSecret();`,
	},
	"rust": {
		kindRSASign: `use rsa::{RsaPrivateKey, pkcs1v15::SigningKey};

let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;
let signing_key = SigningKey::<Sha256>::new(priv_key);
let sig = signing_key.sign(message);`,
		kindEdDSA: `use ed25519_dalek::{Signer, SigningKey};

let signing_key = SigningKey::generate(&mut rng);
let sig = signing_key.sign(message);`,
		kindX25519: `use x25519_dalek::{EphemeralSecret, PublicKey};

let secret = EphemeralSecret::random_from_rng(rng);
let public = PublicKey::from(&secret);
let shared = secret.diffie_hellman(&peer_public);`,
	},
	"javascript": {
		kindRSASign: `const { createSign } = require('crypto');

const sign = createSign('RSA-SHA256');
sign.update(message);
const signature = sign.sign(privateKey);`,
		kindECDSA: `const { generateKeyPairSync, sign } = require('crypto');

const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const signature = sign('sha256', message, privateKey);`,
		kindEdDSA: `const { generateKeyPairSync, sign } = require('crypto');

const { privateKey } = generateKeyPairSync('ed25519');
const signature = sign(null, message, privateKey);`,
		kindRSAEnc: `const { publicEncrypt } = require('crypto');

const wrappedKey = publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, sessionKey);`,
		kindDH: `const { createDiffieHellman } = require('crypto');

const dh = createDiffieHellman(2048);
dh.generateKeys();
const sharedSecret = dh.computeSecret(peerPublicKey);`,
		kindECDH: `const { createECDH } = require('crypto');

const ecdh = createECDH('prime256v1');
ecdh.generateKeys();
const sharedSecret = ecdh.computeSecret(peerPublicKey);`,
		kindX25519: `const { generateKeyPairSync, diffieHellman } = require('crypto');

const { privateKey } = generateKeyPairSync('x25519');
const sharedSecret = diffieHellman({ privateKey, publicKey: peerPublicKey });`,
	},
	"c": {
		kindRSASign: `EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);`,
		kindECDSA: `EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);`,
		kindEdDSA: `EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);`,
		kindECDH: `EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);`,
		kindX25519: `EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);`,
	},
	"csharp": {
		kindRSASign: `using var rsa = RSA.Create(2048);
byte[] signature = rsa.SignData(
    message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);`,
		kindECDSA: `using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
byte[] signature = ecdsa.SignData(message, HashAlgorithmName.SHA256);`,
		kindRSAEnc: `using var rsa = RSA.Create(2048);
byte[] wrappedKey = rsa.Encrypt(sessionKey, RSAEncryptionPadding.OaepSHA256);`,
		kindECDH: `using var ecdh = ECDiffieHellman.Create();
byte[] publicKey = ecdh.PublicKey.ExportSubjectPublicKeyInfo();
byte[] sharedSecret = ecdh.DeriveKeyFromHash(
    peerPublicKey, HashAlgorithmName.SHA256);`,
	},
	"swift": {
		kindRSASign: `import Security

let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                                 kSecAttrKeySizeInBits as String: 2048]
let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, nil)!
let signature = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, nil)`,
		kindECDSA: `import CryptoKit

let privateKey = P256.Signing.PrivateKey()
let signature = try privateKey.signature(for: data)
let isValid = privateKey.publicKey.isValidSignature(signature, for: data)`,
		kindEdDSA: `import CryptoKit

let privateKey = Curve25519.Signing.PrivateKey()
let signature = try privateKey.signature(for: data)
let isValid = privateKey.publicKey.isValidSignature(signature, for: data)`,
		kindECDH: `import CryptoKit

let privateKey = P256.KeyAgreement.PrivateKey()
let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)`,
		kindX25519: `import CryptoKit

let privateKey = Curve25519.KeyAgreement.PrivateKey()
let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)`,
	},
	"php": {
		kindRSASign: `$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256);`,
		kindECDSA: `$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256);`,
		kindRSAEnc: `openssl_public_encrypt($sessionKey, $wrappedKey, $publicKey, OPENSSL_PKCS1_OAEP_PADDING);`,
	},
	"ruby": {
		kindRSASign: `require "openssl"

key = OpenSSL::PKey::RSA.generate(2048)
signature = key.sign("SHA256", message)`,
		kindECDSA: `require "openssl"

key = OpenSSL::PKey::EC.generate("prime256v1")
signature = key.sign("SHA256", message)`,
		kindEdDSA: `require "openssl"

key = OpenSSL::PKey.generate_key("ED25519")
signature = key.sign(nil, message)`,
		kindRSAEnc: `require "openssl"

wrapped_key = public_key.public_encrypt(session_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)`,
		kindECDH: `require "openssl"

key = OpenSSL::PKey::EC.generate("prime256v1")
shared_secret = key.dh_compute_key(peer_public_point)`,
	},
}

// beforeLang maps a snippet language to the beforeBlocks table it shares.
func beforeLang(lang string) string {
	switch lang {
	case "typescript":
		return "javascript"
	case "cpp", "objc":
		return "c"
	case "dotnet":
		return "csharp"
	case "kotlin", "scala":
		return "java"
	}
	return lang
}

// beforeFor returns the classical example for a language and usage kind,
// falling back to a one-line placeholder that names the detected algorithm
// when no specific example exists (never an example of a different algorithm).
func beforeFor(lang, kind, classicalAlg, family string) string {
	if blocks, ok := beforeBlocks[beforeLang(lang)]; ok {
		// The EdDSA and Montgomery examples are written for Ed25519/X25519;
		// an Ed448 or X448 finding gets the placeholder naming its curve.
		if b, ok := blocks[kind]; ok && !(strings.Contains(classicalAlg, "448") && strings.Contains(b, "25519")) {
			return jvmStyle(lang, b)
		}
	}
	return genericBefore(lang, classicalAlg, kind, family)
}

func genericBefore(lang, classicalAlg, kind, family string) string {
	text := "Existing " + classicalLabel(classicalAlg, kind, family) + " code (key generation and its sign/verify or key-agreement calls)."
	switch beforeLang(lang) {
	case "python", "ruby":
		return "# " + text
	case "c":
		return "/* " + text + " */"
	}
	return "// " + text
}
