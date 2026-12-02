// Fixture for the embedded ast-grep Rust rules. See sample.go for the
// `want:` / `nohit:` marker format.
use p256::ecdsa::SigningKey; // want: crypto-rust-ecdsa-crate => ECDSA
use p256::elliptic_curve::rand_core::OsRng; // nohit: crypto-rust-ecdsa-crate
use ring::signature; // nohit: crypto-rust-ring-signature-ecdsa
use ring::agreement; // nohit: crypto-rust-ring-agreement-ecdh

fn main() {
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap(); // want: crypto-rust-rsa-private-key-new => RSA ks=2048
    let key2 = rsa::RsaPrivateKey::new(&mut rng, 4096).unwrap(); // want: crypto-rust-rsa-private-key-new => RSA ks=4096
    let pubkey = RsaPublicKey::from(&key); // nohit: crypto-rust-rsa-private-key-new
    let sk = k256::ecdsa::SigningKey::random(&mut rng); // want: crypto-rust-ecdsa-crate => ECDSA
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING; // want: crypto-rust-ring-signature-ecdsa => ECDSA
    let kp = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8, &rng); // want: crypto-rust-ring-signature-ecdsa => ECDSA
    let valg = &ring::signature::RSA_PKCS1_2048_8192_SHA256; // want: crypto-rust-ring-signature-rsa => RSA
    let rkp = signature::RsaKeyPair::from_pkcs8(der); // want: crypto-rust-ring-signature-rsa => RSA
    let upk = signature::UnparsedPublicKey::new(valg, pk); // nohit: crypto-rust-ring-signature-rsa
    let ed = signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()); // want: crypto-rust-ring-signature-ed25519 => Ed25519
    let edv = &signature::ED25519; // want: crypto-rust-ring-signature-ed25519 => Ed25519
    let sig = signature::Signature::new(bytes); // nohit: crypto-rust-ring-signature-ed25519
    let e1 = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng); // want: crypto-rust-ring-agreement-x25519 => X25519
    let e2 = agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng); // want: crypto-rust-ring-agreement-ecdh => ECDH
    let peer = agreement::UnparsedPublicKey::new(alg2, bytes); // nohit: crypto-rust-ring-agreement-x25519
}
