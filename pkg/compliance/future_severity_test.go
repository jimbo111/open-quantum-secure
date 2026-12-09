package compliance

import (
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestClassicallyBroken(t *testing.T) {
	broken := []string{"MD5", "HMAC-MD5", "MD4", "SHA-1", "SHA1", "HMAC-SHA1", "HmacSHA1", "RIPEMD-160",
		"DES", "3DES", "DESede", "TDES", "DES-EDE3-CBC", "RC4", "ARC4", "RC2", "Blowfish", "IDEA"}
	fine := []string{"AES-128-GCM", "AES-256", "SHA-256", "SHA-384", "SHA-512/256", "SHA3-256", "HMAC-SHA256",
		"ChaCha20-Poly1305", "RSA", "ECDSA", "ECDH", "X25519", "Ed25519", "ML-KEM-768", "ML-DSA-65",
		"SLH-DSA-SHA2-128s", "X25519MLKEM768", "SecP384r1MLKEM1024", "LMS", "Kyber768", "SHA-160-ish"}
	for _, n := range broken {
		if !classicallyBroken(&findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: n}}) {
			t.Errorf("classicallyBroken(%q) = false, want true", n)
		}
	}
	for _, n := range fine {
		if classicallyBroken(&findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: n}}) {
			t.Errorf("classicallyBroken(%q) = true, want false", n)
		}
	}
	// Pre-standard PQC is deprecated by the classifier but is a migration.
	if classicallyBroken(&findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "Dilithium3"}, QuantumRisk: findings.QRDeprecated}) {
		t.Error("Dilithium3 must not count as classically broken")
	}
}

// Future CNSA 2.0 and NIST IR 8547 dates warn; they block from the day after
// the date; classically broken algorithms block today.
func TestFutureDeadlinesWarn(t *testing.T) {
	rsaKex := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "RSA", Primitive: "pke", KeySize: 2048},
		QuantumRisk: findings.QRVulnerable, HNDLRisk: "immediate"}
	ecdsa := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "ECDSA", Primitive: "signature"},
		QuantumRisk: findings.QRVulnerable, HNDLRisk: "deferred"}
	md5 := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "MD5", Primitive: "hash"},
		QuantumRisk: findings.QRDeprecated}
	sha1Unclassified := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "SHA-1", Primitive: "hash"}}
	aes128 := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "AES-128-GCM", Primitive: "symmetric", KeySize: 128},
		QuantumRisk: findings.QRWeakened}

	type want struct {
		fw       string
		f        findings.UnifiedFinding
		y        int
		m        time.Month
		d        int
		blocking bool
	}
	cases := map[string]want{
		"cnsa RSA kex, today":          {"cnsa-2.0", rsaKex, 2026, time.December, 9, false},
		"cnsa RSA kex, on the date":    {"cnsa-2.0", rsaKex, 2030, time.December, 31, false},
		"cnsa RSA kex, day after":      {"cnsa-2.0", rsaKex, 2031, time.January, 1, true},
		"cnsa ECDSA, before 2033 date": {"cnsa-2.0", ecdsa, 2033, time.December, 31, false},
		"cnsa ECDSA, after 2033 date":  {"cnsa-2.0", ecdsa, 2034, time.January, 1, true},
		"cnsa AES-128, today":          {"cnsa-2.0", aes128, 2026, time.December, 9, false},
		"cnsa MD5, today":              {"cnsa-2.0", md5, 2026, time.December, 9, true},
		"cnsa unclassified SHA-1":      {"cnsa-2.0", sha1Unclassified, 2026, time.December, 9, true},
		"nist RSA, today":              {"nist-ir-8547", rsaKex, 2026, time.December, 9, false},
		"nist RSA, after 2030":         {"nist-ir-8547", rsaKex, 2031, time.January, 1, true},
		"nist MD5, today":              {"nist-ir-8547", md5, 2026, time.December, 9, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			setClock(t, tc.y, tc.m, tc.d)
			fw, _ := Get(tc.fw)
			vs := fw.Evaluate([]findings.UnifiedFinding{tc.f})
			if len(vs) == 0 {
				t.Fatal("want a violation, got none")
			}
			for _, v := range vs {
				if v.IsBlocking() != tc.blocking {
					t.Errorf("%s: blocking = %v, want %v (deadline %s, severity %q)", v.Rule, v.IsBlocking(), tc.blocking, v.Deadline, v.Severity)
				}
			}
		})
	}
}
