// Package dotnet scans .NET assemblies (PE files with a CLI header) for
// cryptographic API references. It reads the type references in the
// assembly's metadata, matches them against known .NET crypto types and
// reports each match as a UnifiedFinding.
package dotnet

import "strings"

// cryptoTypeEntry describes a single .NET crypto type.
type cryptoTypeEntry struct {
	algorithm string
	primitive string
	pqcSafe   bool
}

// cryptoTypes maps fully-qualified .NET type names to their cryptographic
// metadata. A key is "<namespace>.<simple name>"; the two BouncyCastle PQC
// entries are namespaces and match every type inside them.
//
// Entries cover:
//   - System.Security.Cryptography (BCL built-ins)
//   - BouncyCastle for .NET (Org.BouncyCastle.*)
//   - Post-quantum candidates via BouncyCastle PQC namespace
var cryptoTypes = map[string]cryptoTypeEntry{
	// ---- System.Security.Cryptography — symmetric ----
	"System.Security.Cryptography.Aes": {
		algorithm: "AES",
		primitive: "symmetric",
	},
	"System.Security.Cryptography.AesGcm": {
		algorithm: "AES-GCM",
		primitive: "ae",
	},
	"System.Security.Cryptography.AesCcm": {
		algorithm: "AES-CCM",
		primitive: "ae",
	},
	"System.Security.Cryptography.TripleDES": {
		algorithm: "3DES",
		primitive: "symmetric",
	},
	"System.Security.Cryptography.TripleDESCryptoServiceProvider": {
		algorithm: "3DES",
		primitive: "symmetric",
	},
	"System.Security.Cryptography.DES": {
		algorithm: "DES",
		primitive: "symmetric",
	},
	"System.Security.Cryptography.DESCryptoServiceProvider": {
		algorithm: "DES",
		primitive: "symmetric",
	},
	"System.Security.Cryptography.RC2": {
		algorithm: "RC2",
		primitive: "symmetric",
	},
	"System.Security.Cryptography.RC2CryptoServiceProvider": {
		algorithm: "RC2",
		primitive: "symmetric",
	},

	// ---- System.Security.Cryptography — asymmetric / PKE ----
	"System.Security.Cryptography.RSA": {
		algorithm: "RSA",
		primitive: "pke",
	},
	"System.Security.Cryptography.RSACryptoServiceProvider": {
		algorithm: "RSA",
		primitive: "pke",
	},
	"System.Security.Cryptography.RSACng": {
		algorithm: "RSA",
		primitive: "pke",
	},

	// ---- System.Security.Cryptography — signatures ----
	"System.Security.Cryptography.DSA": {
		algorithm: "DSA",
		primitive: "signature",
	},
	"System.Security.Cryptography.DSACng": {
		algorithm: "DSA",
		primitive: "signature",
	},
	"System.Security.Cryptography.ECDsa": {
		algorithm: "ECDSA",
		primitive: "signature",
	},
	"System.Security.Cryptography.ECDsaCng": {
		algorithm: "ECDSA",
		primitive: "signature",
	},

	// ---- System.Security.Cryptography — key exchange ----
	"System.Security.Cryptography.ECDiffieHellman": {
		algorithm: "ECDH",
		primitive: "key-exchange",
	},
	"System.Security.Cryptography.ECDiffieHellmanCng": {
		algorithm: "ECDH",
		primitive: "key-exchange",
	},

	// ---- System.Security.Cryptography — hash ----
	"System.Security.Cryptography.SHA1": {
		algorithm: "SHA-1",
		primitive: "hash",
	},
	"System.Security.Cryptography.SHA256": {
		algorithm: "SHA-256",
		primitive: "hash",
	},
	"System.Security.Cryptography.SHA384": {
		algorithm: "SHA-384",
		primitive: "hash",
	},
	"System.Security.Cryptography.SHA512": {
		algorithm: "SHA-512",
		primitive: "hash",
	},
	"System.Security.Cryptography.MD5": {
		algorithm: "MD5",
		primitive: "hash",
	},

	// ---- System.Security.Cryptography — MAC ----
	"System.Security.Cryptography.HMACSHA1": {
		algorithm: "HMAC-SHA-1",
		primitive: "mac",
	},
	"System.Security.Cryptography.HMACSHA256": {
		algorithm: "HMAC-SHA-256",
		primitive: "mac",
	},
	"System.Security.Cryptography.HMACSHA384": {
		algorithm: "HMAC-SHA-384",
		primitive: "mac",
	},
	"System.Security.Cryptography.HMACSHA512": {
		algorithm: "HMAC-SHA-512",
		primitive: "mac",
	},
	"System.Security.Cryptography.HMACMD5": {
		algorithm: "HMAC-MD5",
		primitive: "mac",
	},

	// ---- System.Security.Cryptography — KDF ----
	"System.Security.Cryptography.Rfc2898DeriveBytes": {
		algorithm: "PBKDF2",
		primitive: "kdf",
	},

	// ---- System.Security.Cryptography — protocols / PKI ----
	"System.Security.Cryptography.Pkcs.SignedCms": {
		algorithm: "CMS",
		primitive: "protocol",
	},
	"System.Security.Cryptography.X509Certificates.X509Certificate2": {
		algorithm: "X.509",
		primitive: "protocol",
	},

	// ---- System.Security.Cryptography — RNG ----
	"System.Security.Cryptography.RandomNumberGenerator": {
		algorithm: "RNG",
		primitive: "rng",
	},

	// ---- BouncyCastle for .NET — symmetric ----
	"Org.BouncyCastle.Crypto.Engines.AesEngine": {
		algorithm: "AES",
		primitive: "symmetric",
	},
	"Org.BouncyCastle.Crypto.Engines.DesEngine": {
		algorithm: "DES",
		primitive: "symmetric",
	},

	// ---- BouncyCastle for .NET — asymmetric / PKE ----
	"Org.BouncyCastle.Crypto.Engines.RsaEngine": {
		algorithm: "RSA",
		primitive: "pke",
	},

	// ---- BouncyCastle for .NET — hash ----
	"Org.BouncyCastle.Crypto.Digests.Sha256Digest": {
		algorithm: "SHA-256",
		primitive: "hash",
	},

	// ---- BouncyCastle for .NET — signatures ----
	"Org.BouncyCastle.Crypto.Signers.Ed25519Signer": {
		algorithm: "Ed25519",
		primitive: "signature",
	},

	// ---- System.Security.Cryptography — post-quantum (.NET 10) ----
	"System.Security.Cryptography.MLKem": {
		algorithm: "ML-KEM",
		primitive: "kem",
		pqcSafe:   true,
	},
	"System.Security.Cryptography.MLDsa": {
		algorithm: "ML-DSA",
		primitive: "signature",
		pqcSafe:   true,
	},
	"System.Security.Cryptography.SlhDsa": {
		algorithm: "SLH-DSA",
		primitive: "signature",
		pqcSafe:   true,
	},
	"System.Security.Cryptography.CompositeMLDsa": {
		algorithm: "Composite ML-DSA",
		primitive: "signature",
		pqcSafe:   true,
	},

	// ---- BouncyCastle PQC — post-quantum safe ----
	"Org.BouncyCastle.Pqc.Crypto.Crystals.Kyber": {
		algorithm: "ML-KEM",
		primitive: "kem",
		pqcSafe:   true,
	},
	"Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium": {
		algorithm: "ML-DSA",
		primitive: "signature",
		pqcSafe:   true,
	},
}

// pqcTypePrefixes are simple-name prefixes that identify a post-quantum type
// family. .NET 10 and BouncyCastle name every related type after the
// algorithm (MLKem, MLKemAlgorithm, MLKemOpenSsl, MLKemParameters,
// MLKemKeyPairGenerator, ...), so the prefix covers them without listing
// each one. Longer prefixes come first.
var pqcTypePrefixes = []struct {
	prefix string
	base   string // key of the family's entry in cryptoTypes
}{
	{"CompositeMLDsa", "System.Security.Cryptography.CompositeMLDsa"},
	{"MLKem", "System.Security.Cryptography.MLKem"},
	{"MLDsa", "System.Security.Cryptography.MLDsa"},
	{"SlhDsa", "System.Security.Cryptography.SlhDsa"},
}

// lookupType classifies a type reference given as namespace and simple
// name, the way the metadata TypeRef table stores it. It returns the entry
// and the name to report it under.
func lookupType(namespace, name string) (entry cryptoTypeEntry, raw string, ok bool) {
	if namespace == "" || name == "" {
		return cryptoTypeEntry{}, "", false
	}
	full := namespace + "." + name
	if e, found := cryptoTypes[full]; found {
		return e, full, true
	}
	// Namespace-level entries (BouncyCastle Kyber and Dilithium packages).
	if e, found := cryptoTypes[namespace]; found {
		return e, namespace, true
	}
	if namespace == "System.Security.Cryptography" || namespace == "Org.BouncyCastle" ||
		strings.HasPrefix(namespace, "Org.BouncyCastle.") {
		for _, p := range pqcTypePrefixes {
			if strings.HasPrefix(name, p.prefix) {
				return cryptoTypes[p.base], full, true
			}
		}
	}
	return cryptoTypeEntry{}, "", false
}
