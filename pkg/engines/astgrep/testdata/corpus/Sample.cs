// Fixture for the embedded ast-grep C# rules. See sample.go for the
// `want:` / `nohit:` marker format.
using System.Security.Cryptography;

class Sample {
    void Run(MLKemAlgorithm alg) {
        using var rsa = RSA.Create(2048); // want: crypto-csharp-rsa-create => RSA ks=2048
        using var rsa2 = RSA.Create(); // want: crypto-csharp-rsa-create => RSA
        var pem = rsa.ExportRSAPublicKeyPem(); // nohit: crypto-csharp-rsa-create
        var legacy = new RSACryptoServiceProvider(1024); // want: crypto-csharp-rsa-crypto-service-provider => RSA ks=1024
        var legacy2 = new RSACryptoServiceProvider(); // want: crypto-csharp-rsa-crypto-service-provider => RSA
        var p = new RSAParameters(); // nohit: crypto-csharp-rsa-crypto-service-provider
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // want: crypto-csharp-ecdsa-create => ECDSA
        var ecdsa2 = ECDsa.Create(); // want: crypto-csharp-ecdsa-create => ECDSA
        var curve = ECCurve.CreateFromFriendlyName("nistP256"); // nohit: crypto-csharp-ecdsa-create
        var ecdh = ECDiffieHellman.Create(); // want: crypto-csharp-ecdh-create => ECDH
        var shared = ecdh.DeriveKeyMaterial(peer); // nohit: crypto-csharp-ecdh-create
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // want: crypto-csharp-mlkem-generate-key => ML-KEM-768
        using var kem2 = MLKem.GenerateKey(alg); // want: crypto-csharp-mlkem-generate-key => ML-KEM
        var supported = MLKem.IsSupported; // nohit: crypto-csharp-mlkem-generate-key
        using var dsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); // want: crypto-csharp-mldsa-generate-key => ML-DSA-65
        var supported2 = MLDsa.IsSupported; // nohit: crypto-csharp-mldsa-generate-key
    }

    void Jwt(SecurityKey key, string alg) {
        var rs = new SigningCredentials(key, SecurityAlgorithms.RsaSha256); // want: crypto-csharp-security-algorithms => RSA prim=signature
        var ps = new SigningCredentials(key, SecurityAlgorithms.RsaSsaPssSha384); // want: crypto-csharp-security-algorithms => RSA prim=signature
        var es = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256); // want: crypto-csharp-security-algorithms => ECDSA prim=signature
        var hs = new SigningCredentials(key, SecurityAlgorithms.HmacSha256); // want: crypto-csharp-security-algorithms => HMAC-SHA256 prim=mac
        var enc = new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512); // want: crypto-csharp-security-algorithms => RSA-OAEP prim=pke
        var dyn = new SigningCredentials(key, alg); // nohit: crypto-csharp-security-algorithms
        var digest = SecurityAlgorithms.Sha256; // nohit: crypto-csharp-security-algorithms
    }
}
