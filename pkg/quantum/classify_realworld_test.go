package quantum

import (
	"strings"
	"testing"
)

// TestClassifyAlgorithm_RealWorldNames pins the classification of names as
// they actually appear in the wild: JOSE tokens, TLS suite names, SSH KEXINIT
// and host-key names, JCA transformation strings, OpenSSL cipher names and
// TLS group codepoints as logged by Zeek. ClassifyAlgorithm is the last line
// of defence (the orchestrator re-classifies every finding), so every one of
// these has to come out right regardless of which engine produced the name.
func TestClassifyAlgorithm_RealWorldNames(t *testing.T) {
	tests := []struct {
		name      string
		primitive string
		keySize   int
		wantRisk  Risk
		wantSev   Severity
		wantHNDL  string
	}{
		// (a) Key size is the token after the cipher family, not any "256"
		// that appears later in the name (HS256, SHA256).
		{"A128CBC-HS256", "", 0, RiskWeakened, SeverityLow, ""},
		{"A128GCM", "", 0, RiskWeakened, SeverityLow, ""},
		{"A192CBC-HS384", "", 0, RiskWeakened, SeverityLow, ""},
		{"A256CBC-HS512", "", 0, RiskResistant, SeverityInfo, ""},
		{"A256GCM", "ae", 0, RiskResistant, SeverityInfo, ""},
		{"TLS_AES_128_GCM_SHA256", "ae", 0, RiskWeakened, SeverityLow, ""},
		{"TLS_AES_256_GCM_SHA384", "ae", 0, RiskResistant, SeverityInfo, ""},
		{"AES-128-CBC-HMAC-SHA256", "", 0, RiskWeakened, SeverityLow, ""},
		{"AES-128-GCM", "", 0, RiskWeakened, SeverityLow, ""},
		{"AES-256-GCM", "symmetric", 0, RiskResistant, SeverityInfo, ""},
		{"AES-GCM-256", "", 0, RiskResistant, SeverityInfo, ""},
		{"AES_128_CCM_8_SHA256", "ae", 0, RiskWeakened, SeverityLow, ""},
		{"aes128-gcm@openssh.com", "", 0, RiskWeakened, SeverityLow, ""},
		{"CAMELLIA-128-CBC-SHA256", "", 0, RiskWeakened, SeverityLow, ""},
		{"ARIA-256-GCM", "", 0, RiskResistant, SeverityInfo, ""},
		{"ChaCha20-Poly1305", "", 0, RiskResistant, SeverityInfo, ""},
		{"SM4-GCM", "", 0, RiskWeakened, SeverityLow, ""},
		// No size next to the family: unknown, never "resistant" by accident.
		{"AES-CBC-HMAC-SHA256", "", 0, RiskUnknown, SeverityLow, ""},
		// Truncated SHA-512 variants take the truncated output size.
		{"SHA-512/224", "hash", 0, RiskWeakened, SeverityLow, ""},
		{"SHA512/224", "", 0, RiskWeakened, SeverityLow, ""},
		{"SHA-512/256", "hash", 0, RiskResistant, SeverityInfo, ""},
		{"SHA-512", "hash", 0, RiskResistant, SeverityInfo, ""},

		// (b) kex primitive spellings and SSH KEX names.
		{"curve25519-sha256", "kex", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"curve25519-sha256@libssh.org", "kex", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"curve25519-sha256", "", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"curve448-sha512", "key-establishment", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"ecdh-sha2-nistp256", "kex", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"diffie-hellman-group14-sha256", "keyexchange", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"RSA", "kex", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"RSA", "digital-signature", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"RSA", "sign", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		// SSH hybrids must stay safe.
		{"sntrup761x25519-sha512@openssh.com", "kex", 0, RiskSafe, SeverityInfo, ""},
		{"mlkem768x25519-sha256", "kex", 0, RiskSafe, SeverityInfo, ""},

		// (c) Name-category routing with an empty / unhelpful primitive.
		{"Ed25519", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"ECDSA", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"DSA", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"X25519", "", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"ECDH", "", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"ECDH", "unknown", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},

		// (d) Deprecated ciphers under their JCA / OpenSSL spellings.
		{"DESede", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"DESede/CBC/PKCS5Padding", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"TripleDES", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"DES3", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"des-cbc", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"des-ede", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"des-ede3-cbc", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"DES-EDE3-CBC", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"bf-cbc", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"BF", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"CAST5", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"rc4", "", 0, RiskDeprecated, SeverityCritical, ""},
		{"md5", "hash", 0, RiskDeprecated, SeverityCritical, ""},

		// (e) Compound signature names and SSH host-key names.
		{"SHA256withRSA", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"SHA256withRSA", "signature", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"sha256WithRSAEncryption", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"sha1WithRSAEncryption", "", 0, RiskDeprecated, SeverityCritical, HNDLDeferred},
		{"SHA256withRSAandMGF1", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"SHA256withECDSA", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"SHA384withECDSA", "hash", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"SHA1withDSA", "", 0, RiskDeprecated, SeverityCritical, HNDLDeferred},
		{"ssh-rsa", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"rsa-sha2-256", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"rsa-sha2-512", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"ssh-ed25519", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"ssh-dss", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"ecdsa-sha2-nistp256", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"ecdsa-sha2-nistp384", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"sk-ssh-ed25519@openssh.com", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"sk-ecdsa-sha2-nistp256@openssh.com", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},
		{"ssh-ed25519-cert-v01@openssh.com", "", 0, RiskVulnerable, SeverityHigh, HNDLDeferred},

		// (f) TLS group codepoints as strings.
		{"0x11ec", "key-agree", 0, RiskSafe, SeverityInfo, ""},
		{"0x11EC", "", 0, RiskSafe, SeverityInfo, ""},
		{"4588", "key-agree", 0, RiskSafe, SeverityInfo, ""},
		{"unknown-4588", "key-agree", 0, RiskSafe, SeverityInfo, ""},
		{"unknown-4588", "", 0, RiskSafe, SeverityInfo, ""},
		{"0x001d", "key-agree", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},
		{"unknown-23", "key-agree", 0, RiskVulnerable, SeverityCritical, HNDLImmediate},

		// (g) Hybrid / stateful hash-based names.
		{"X-Wing", "kem", 0, RiskSafe, SeverityInfo, ""},
		{"XWing", "", 0, RiskSafe, SeverityInfo, ""},
		{"HSS", "signature", 0, RiskSafe, SeverityInfo, ""},
		{"HSS-LMS", "", 0, RiskSafe, SeverityInfo, ""},
		{"LMS", "signature", 0, RiskSafe, SeverityInfo, ""},
		{"XMSS", "signature", 0, RiskSafe, SeverityInfo, ""},
		{"XMSSMT", "signature", 0, RiskSafe, SeverityInfo, ""},

		// (h) Pre-standard PQC: superseded, not classically broken.
		{"Kyber768", "kem", 0, RiskDeprecated, SeverityMedium, ""},
		{"Kyber", "", 0, RiskDeprecated, SeverityMedium, ""},
		{"CRYSTALS-Kyber", "", 0, RiskDeprecated, SeverityMedium, ""},
		{"Dilithium3", "signature", 0, RiskDeprecated, SeverityMedium, ""},
		{"SPHINCS+-SHA2-128s", "signature", 0, RiskDeprecated, SeverityMedium, ""},
		{"X25519Kyber768", "kem", 0, RiskDeprecated, SeverityMedium, ""},
		{"X25519Kyber768Draft00", "kem", 0, RiskDeprecated, SeverityMedium, ""},
		{"x25519-kyber-768-sha256@ietf.org", "kex", 0, RiskDeprecated, SeverityMedium, ""},

		// (i) HMAC over a collision-broken hash is weakened, not broken.
		{"HMAC-SHA1", "", 0, RiskWeakened, SeverityMedium, ""},
		{"HmacSHA1", "mac", 0, RiskWeakened, SeverityMedium, ""},
		{"HMAC-MD5", "", 0, RiskWeakened, SeverityMedium, ""},
		{"PBKDF2WithHmacSHA1", "", 0, RiskWeakened, SeverityMedium, ""},
		{"PBKDF2WithHmacSHA256", "", 0, RiskResistant, SeverityInfo, ""},
		{"HMAC-SHA256", "", 0, RiskResistant, SeverityInfo, ""},
		// The bare hashes stay deprecated.
		{"SHA-1", "hash", 0, RiskDeprecated, SeverityCritical, ""},
		{"MD5", "", 0, RiskDeprecated, SeverityCritical, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.primitive, func(t *testing.T) {
			got := ClassifyAlgorithm(tt.name, tt.primitive, tt.keySize)
			if got.Risk != tt.wantRisk {
				t.Errorf("Risk = %q, want %q (rec: %s)", got.Risk, tt.wantRisk, got.Recommendation)
			}
			if got.Severity != tt.wantSev {
				t.Errorf("Severity = %q, want %q", got.Severity, tt.wantSev)
			}
			if got.HNDLRisk != tt.wantHNDL {
				t.Errorf("HNDLRisk = %q, want %q", got.HNDLRisk, tt.wantHNDL)
			}
		})
	}
}

func TestClassifyAlgorithm_RealWorldTargetsAndText(t *testing.T) {
	// Routed-by-name findings keep the per-name recommendation text.
	if c := ClassifyAlgorithm("Ed25519", "", 0); !strings.Contains(c.Recommendation, "Ed25519") {
		t.Errorf("Ed25519 recommendation lost its per-name text: %q", c.Recommendation)
	}
	if c := ClassifyAlgorithm("X25519", "", 0); !strings.Contains(c.Recommendation, "X25519") {
		t.Errorf("X25519 recommendation lost its per-name text: %q", c.Recommendation)
	}

	// Compound signature names resolve to the signature scheme's target.
	for _, name := range []string{"SHA256withRSA", "sha256WithRSAEncryption", "ssh-rsa", "rsa-sha2-512"} {
		c := ClassifyAlgorithm(name, "", 0)
		if c.TargetStandard != "FIPS 204" {
			t.Errorf("%s: TargetStandard = %q, want FIPS 204", name, c.TargetStandard)
		}
	}
	// An SSH kex name gets a KEM target, and the curve tier is honoured.
	if c := ClassifyAlgorithm("curve25519-sha256", "kex", 0); c.TargetAlgorithm != "ML-KEM-768" {
		t.Errorf("curve25519-sha256 target = %q, want ML-KEM-768", c.TargetAlgorithm)
	}
	if c := ClassifyAlgorithm("ecdsa-sha2-nistp521", "", 0); c.TargetAlgorithm != "ML-DSA-87" {
		t.Errorf("ecdsa-sha2-nistp521 target = %q, want ML-DSA-87", c.TargetAlgorithm)
	}

	// Stateful hash-based signatures carry the SP 800-208 usage caveat.
	for _, name := range []string{"LMS", "HSS", "XMSS", "XMSSMT"} {
		c := ClassifyAlgorithm(name, "signature", 0)
		if !strings.Contains(c.Recommendation, "SP 800-208") || !strings.Contains(c.Recommendation, "state") {
			t.Errorf("%s: recommendation should carry the SP 800-208 state caveat, got %q", name, c.Recommendation)
		}
	}

	// Pre-standard PQC names point at the final standard.
	if c := ClassifyAlgorithm("Kyber768", "kem", 0); c.TargetAlgorithm != "ML-KEM-768" {
		t.Errorf("Kyber768 target = %q, want ML-KEM-768", c.TargetAlgorithm)
	}
	if c := ClassifyAlgorithm("X25519Kyber768", "kem", 0); !strings.Contains(c.Recommendation, "X25519MLKEM768") {
		t.Errorf("X25519Kyber768 should recommend X25519MLKEM768, got %q", c.Recommendation)
	}

	// HMAC-SHA-1 carries the transition note rather than the collision text.
	c := ClassifyAlgorithm("HMAC-SHA1", "", 0)
	if !strings.Contains(c.Recommendation, "not collision-dependent") || !strings.Contains(c.Recommendation, "2030") {
		t.Errorf("HMAC-SHA1 recommendation = %q", c.Recommendation)
	}

	// A sha1WithRSA certificate signature also flags the broken digest.
	if c := ClassifyAlgorithm("sha1WithRSAEncryption", "", 0); !strings.Contains(c.Recommendation, "SHA-1") {
		t.Errorf("sha1WithRSAEncryption should mention the SHA-1 digest, got %q", c.Recommendation)
	}
}

// Bare decimal numbers are only treated as TLS group codepoints when the
// finding is positively tagged as key establishment: "512" on its own must
// never resolve to MLKEM512 (0x0200) and come out quantum-safe.
func TestClassifyAlgorithm_BareNumberIsNotACodepoint(t *testing.T) {
	for _, name := range []string{"512", "513", "4588", "256"} {
		if c := ClassifyAlgorithm(name, "", 0); c.Risk == RiskSafe {
			t.Errorf("ClassifyAlgorithm(%q, \"\") = safe; bare numbers need a kex primitive to be read as codepoints", name)
		}
	}
}

func TestSymmetricKeySize(t *testing.T) {
	tests := []struct {
		name string
		want int
	}{
		{"AES-256-GCM", 256},
		{"AES-128", 128},
		{"AES128", 128},
		{"AES_192_CBC", 192},
		{"A128CBC-HS256", 128},
		{"A256KW", 256},
		{"ECDH-ES+A128KW", 128},
		{"TLS_AES_128_GCM_SHA256", 128},
		{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 128},
		{"AES-128-CBC-HMAC-SHA256", 128},
		{"AES-GCM-256", 256},
		{"AES/GCM/NoPadding", 0},
		{"AES-CBC-HMAC-SHA256", 0},
		{"CAMELLIA-CBC-SHA256", 0},
		{"CAMELLIA128", 128},
		{"ARIA-192-CTR", 192},
		{"SEED-128", 128},
		{"ASCON-128", 128},
		{"TWOFISH-256", 256},
		{"CHACHA20", 256},
		{"CHACHA20-POLY1305", 256},
		{"SM4-CBC", 128},
		{"AES", 0},
		{"SHA256", 0},
	}
	for _, tt := range tests {
		if got := symmetricKeySize(tt.name); got != tt.want {
			t.Errorf("symmetricKeySize(%q) = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestNormalizePrimitive_KexSpellings(t *testing.T) {
	for _, p := range []string{"kex", "KEX", "key-establishment", "keyexchange", "key_exchange", "key-exchange", "key-agreement"} {
		if got := normalizePrimitive(p); got != "key-agree" {
			t.Errorf("normalizePrimitive(%q) = %q, want key-agree", p, got)
		}
	}
	for _, p := range []string{"digital-signature", "sign", "Signature"} {
		if got := normalizePrimitive(p); got != "signature" {
			t.Errorf("normalizePrimitive(%q) = %q, want signature", p, got)
		}
	}
}

// Draft Kyber hybrids are also spelled with underscores (oqs-provider TLS
// group names "x25519_kyber768", "p256_kyber768"). They must resolve to the
// draft hybrid, whose target is the standardized ML-KEM hybrid, not to bare
// Kyber with a pure ML-KEM target.
func TestClassifyAlgorithm_UnderscoreKyberHybrids(t *testing.T) {
	tests := []struct{ name, wantTarget string }{
		{"x25519_kyber768", "X25519MLKEM768"},
		{"X25519_Kyber_512", "X25519MLKEM768"},
		{"p256_kyber768", "SecP256r1MLKEM768"},
		{"secp256r1_kyber768", "SecP256r1MLKEM768"},
	}
	for _, tt := range tests {
		c := ClassifyAlgorithm(tt.name, "key-agree", 0)
		if c.Risk != RiskDeprecated || c.Severity != SeverityMedium {
			t.Errorf("%s: got %s/%s, want deprecated/medium", tt.name, c.Risk, c.Severity)
		}
		if c.TargetAlgorithm != tt.wantTarget {
			t.Errorf("%s: target = %q, want %q", tt.name, c.TargetAlgorithm, tt.wantTarget)
		}
	}
}
