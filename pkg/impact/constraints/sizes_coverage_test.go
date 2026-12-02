package constraints

import (
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// TestLookup_CoversEveryMigrationSource asserts that every classical
// identifier with a known migration path also has a size profile. A missing
// source profile used to make forward.Analyze drop the finding silently, which
// hid most key-exchange (HNDL) findings from the impact graph.
func TestLookup_CoversEveryMigrationSource(t *testing.T) {
	for from, targets := range migrationMap {
		if _, ok := Lookup(from); !ok {
			t.Errorf("Lookup(%q) not found: migrationMap source has no size profile", from)
		}
		for _, target := range targets {
			if _, ok := Lookup(target); !ok {
				t.Errorf("Lookup(%q) not found: migrationMap target of %q has no size profile", target, from)
			}
		}
	}
}

// quantumClassifierInputs enumerates algorithm spellings that reach every
// TargetAlgorithm branch of pkg/quantum: the migrationTargets table in
// targets.go (one row per key), the key-size tiers of LookupTargetForKeySize,
// and the hard-coded targets in classify.go (TLS 1.3, SHA-256, AES-256).
var quantumClassifierInputs = []struct {
	name      string
	primitive string
	keySize   int
}{
	{"RSA", "signature", 2048}, {"RSA", "signature", 4096},
	{"RSASSA-PKCS1", "signature", 2048}, {"RSASSA-PSS", "signature", 3072},
	{"DSA", "signature", 2048},
	{"ECDSA", "signature", 256}, {"ECDSA", "signature", 521},
	{"EdDSA", "signature", 0}, {"Ed25519", "signature", 0}, {"Ed448", "signature", 0},
	{"KCDSA", "signature", 2048}, {"EC-KCDSA", "signature", 256},
	{"RSAES-PKCS1", "pke", 2048}, {"RSAES-OAEP", "pke", 2048}, {"RSA", "pke", 2048},
	{"ECDH", "key-agree", 256}, {"ECDH", "key-agree", 384},
	{"ECDHE", "key-agree", 256}, {"X25519", "key-agree", 0}, {"X448", "key-agree", 0},
	{"DH", "key-agree", 2048}, {"FFDH", "key-agree", 2048}, {"Diffie-Hellman", "key-agree", 2048},
	{"ElGamal", "pke", 2048}, {"ECIES", "pke", 256}, {"MQV", "key-agree", 0}, {"ECMQV", "key-agree", 0},
	{"ECC", "", 256}, {"ECC", "", 384}, {"SRP", "key-agree", 0}, {"HPKE", "kem", 0},
	{"MD5", "hash", 0}, {"MD4", "hash", 0}, {"MD2", "hash", 0}, {"SHA-1", "hash", 0}, {"SHA1", "hash", 0},
	{"HAS-160", "hash", 0},
	{"DES", "symmetric", 56}, {"3DES", "symmetric", 168}, {"DES-EDE3", "symmetric", 168},
	{"Triple-DES", "symmetric", 168}, {"TDEA", "symmetric", 168},
	{"RC2", "symmetric", 0}, {"RC4", "symmetric", 0}, {"RC5", "symmetric", 0}, {"Blowfish", "symmetric", 0},
	{"AES", "symmetric", 128}, {"AES-128", "symmetric", 128}, {"AES-128-CBC", "symmetric", 128},
	{"SHA-224", "hash", 0},
	{"TLSv1.0", "", 0}, {"TLSv1.1", "", 0}, {"TLSv1.2", "", 0}, {"SSLv3", "", 0}, {"SSLv2", "", 0},
	{"Dilithium", "signature", 0}, {"Kyber", "kem", 0}, {"SPHINCS+", "signature", 0}, {"SPHINCS", "signature", 0},
	{"SM2", "signature", 0}, {"SM2", "key-agree", 0}, {"GOST R 34.10", "signature", 0}, {"GOST3410", "signature", 0},
}

// TestLookup_CoversEveryQuantumTarget asserts a size profile exists for every
// TargetAlgorithm the classifier can recommend, so impact zones can always
// size the migration target.
func TestLookup_CoversEveryQuantumTarget(t *testing.T) {
	seen := map[string]bool{}
	for _, in := range quantumClassifierInputs {
		c := quantum.ClassifyAlgorithm(in.name, in.primitive, in.keySize)
		if c.TargetAlgorithm != "" {
			seen[c.TargetAlgorithm] = true
		}
	}

	// Guard against the enumeration silently shrinking: these are the targets
	// named in pkg/quantum/targets.go and classify.go today.
	for _, must := range []string{
		"ML-DSA-65", "ML-DSA-87", "ML-KEM-768", "ML-KEM-1024",
		"SLH-DSA-SHA2-128f", "SHA-256", "AES-256", "AES-256-GCM", "TLS 1.3",
	} {
		if !seen[must] {
			t.Errorf("enumeration did not reach target %q; update quantumClassifierInputs", must)
		}
	}

	for target := range seen {
		if _, ok := Lookup(target); !ok {
			t.Errorf("Lookup(%q) not found: classifier target has no size profile", target)
		}
	}
}

func TestLookup_NewClassicalProfiles(t *testing.T) {
	tests := []struct {
		id      string
		wantPK  int
		wantSig int
		wantCT  int
		wantSS  int
	}{
		{"X25519", 32, 0, 0, 32},
		{"X448", 56, 0, 0, 56},
		{"ECDH-P521", 133, 0, 0, 66},
		{"ECDSA-P521", 133, 139, 0, 0},
		{"RSA-1024", 162, 128, 0, 0},
		{"DSA-2048", 256, 64, 0, 0},
		{"FFDH-2048", 256, 0, 0, 256},
		{"FFDH-3072", 384, 0, 0, 384},
		// Aliases resolve to a base profile.
		{"ECDHE", 65, 0, 0, 32},
		{"ECDH", 65, 0, 0, 32},
		{"DH", 256, 0, 0, 256},
		{"FFDH", 256, 0, 0, 256},
		{"Diffie-Hellman", 256, 0, 0, 256},
		{"DSA", 256, 64, 0, 0},
		{"RSA", 294, 256, 0, 0},
		{"RSA-OAEP", 294, 0, 256, 0},
		{"RSAES-OAEP", 294, 0, 256, 0},
		{"RSAES-PKCS1-v1_5", 294, 0, 256, 0},
		{"RSA-OAEP-4096", 550, 0, 512, 0},
		{"ECDSA-P-384", 97, 104, 0, 0},
		// FIPS 205 names: SHA2 and SHAKE parameter sets share sizes.
		{"SLH-DSA-SHA2-128f", 32, 17088, 0, 0},
		{"SLH-DSA-SHAKE-128f", 32, 17088, 0, 0},
		{"SLH-DSA-SHA2-192s", 48, 16224, 0, 0},
		{"SLH-DSA-SHAKE-256s", 64, 29792, 0, 0},
		{"slh-dsa-sha2-256f", 64, 49856, 0, 0},
		// TLS hybrid groups must not prefix-match the bare X25519 profile.
		{"X25519MLKEM768", 1216, 0, 1120, 64},
		{"SecP256r1MLKEM768", 1249, 0, 1153, 64},
		{"SecP384r1MLKEM1024", 1665, 0, 1665, 80},
	}
	for _, tc := range tests {
		t.Run(tc.id, func(t *testing.T) {
			p, ok := Lookup(tc.id)
			if !ok {
				t.Fatalf("Lookup(%q) not found", tc.id)
			}
			if p.PublicKeyBytes != tc.wantPK || p.SignatureBytes != tc.wantSig ||
				p.CiphertextBytes != tc.wantCT || p.SharedSecretBytes != tc.wantSS {
				t.Errorf("Lookup(%q) = %+v, want pk=%d sig=%d ct=%d ss=%d",
					tc.id, p, tc.wantPK, tc.wantSig, tc.wantCT, tc.wantSS)
			}
		})
	}
}

func TestLookup_EmptyIdentifierNotFound(t *testing.T) {
	if p, ok := Lookup(""); ok {
		t.Errorf("Lookup(\"\") = %+v, ok=true; an empty identifier must not prefix-match", p)
	}
	if p, ok := Lookup("   "); ok {
		t.Errorf("Lookup(blank) = %+v, ok=true; want not found", p)
	}
}

func TestLookupSized(t *testing.T) {
	tests := []struct {
		name    string
		keySize int
		curve   string
		wantPK  int
	}{
		{"RSA", 4096, "", 550},
		{"RSA", 1024, "", 162},
		{"RSA", 0, "", 294},
		{"RSA", 7680, "", 294}, // no dedicated profile: fall back to the family default
		{"ECDSA", 384, "", 97},
		{"ECDSA", 0, "P-521", 133},
		{"ECDSA", 0, "secp384r1", 97},
		{"ECDH", 521, "", 133},
		{"ECDHE", 384, "", 97},
		{"DH", 3072, "", 384},
		{"X25519", 256, "", 32},
		{"RSA-OAEP", 3072, "", 422},
	}
	for _, tc := range tests {
		p, ok := LookupSized(tc.name, tc.keySize, tc.curve)
		if !ok {
			t.Errorf("LookupSized(%q,%d,%q) not found", tc.name, tc.keySize, tc.curve)
			continue
		}
		if p.PublicKeyBytes != tc.wantPK {
			t.Errorf("LookupSized(%q,%d,%q).PublicKeyBytes = %d, want %d",
				tc.name, tc.keySize, tc.curve, p.PublicKeyBytes, tc.wantPK)
		}
	}
}
