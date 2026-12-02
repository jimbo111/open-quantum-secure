package constraints

import (
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/impact"
)

func TestCheck(t *testing.T) {
	// ML-DSA-65: SignatureBytes=3309, base64 encoded = ceil(3309/3)*4 = 1103*4 = 4412
	mldsa65 := AlgorithmSizeProfile{
		PublicKeyBytes:  1952,
		PrivateKeyBytes: 4032,
		SignatureBytes:  3309,
	}

	// ECDSA-P256: SignatureBytes=72
	ecdsaP256 := AlgorithmSizeProfile{
		PublicKeyBytes: 65,
		SignatureBytes: 72,
	}

	// ML-KEM-768: CiphertextBytes=1088 (no SignatureBytes)
	mlkem768 := AlgorithmSizeProfile{
		PublicKeyBytes:    1184,
		CiphertextBytes:   1088,
		SharedSecretBytes: 32,
	}

	tests := []struct {
		name          string
		profile       AlgorithmSizeProfile
		constraint    impact.ConstraintHit
		wantViolation bool
		wantProjected int
		wantOverflow  int
	}{
		{
			name:    "ML-DSA-65 base64 signature vs 4096B limit — violation",
			profile: mldsa65,
			constraint: impact.ConstraintHit{
				Type:     "http-header",
				MaxBytes: 4096,
				Encoding: "base64",
			},
			wantViolation: true,
			wantProjected: 4412, // ceil(3309/3)*4 = 1103*4 = 4412
			wantOverflow:  316,  // 4412 - 4096
		},
		{
			name:    "ECDSA-P256 raw signature vs 4096B limit — no violation",
			profile: ecdsaP256,
			constraint: impact.ConstraintHit{
				Type:     "http-header",
				MaxBytes: 4096,
				Encoding: "raw",
			},
			wantViolation: false,
			wantProjected: 72,
		},
		{
			name:    "ML-KEM-768 raw ciphertext vs 2048B limit — no violation",
			profile: mlkem768,
			constraint: impact.ConstraintHit{
				Type:     "buffer",
				MaxBytes: 2048,
				Encoding: "",
			},
			wantViolation: false,
			wantProjected: 1088,
		},
		{
			name:    "ML-DSA-65 raw signature vs 3309B exact limit — no violation",
			profile: mldsa65,
			constraint: impact.ConstraintHit{
				Type:     "buffer",
				MaxBytes: 3309,
				Encoding: "raw",
			},
			wantViolation: false,
			wantProjected: 3309,
		},
		{
			name:    "ML-DSA-65 raw signature vs 3308B limit — violation by 1",
			profile: mldsa65,
			constraint: impact.ConstraintHit{
				Type:     "buffer",
				MaxBytes: 3308,
				Encoding: "raw",
			},
			wantViolation: true,
			wantProjected: 3309,
			wantOverflow:  1,
		},
		{
			name:    "EffectiveMax overrides MaxBytes",
			profile: mldsa65,
			constraint: impact.ConstraintHit{
				Type:         "cookie",
				MaxBytes:     8192, // raw limit — would not violate
				EffectiveMax: 3000, // after overhead — violates
				Encoding:     "raw",
			},
			wantViolation: true,
			wantProjected: 3309,
			wantOverflow:  309,
		},
		{
			name: "fallback to PublicKeyBytes when no sig or ciphertext",
			profile: AlgorithmSizeProfile{
				PublicKeyBytes: 2000,
			},
			constraint: impact.ConstraintHit{
				Type:     "buffer",
				MaxBytes: 1024,
				Encoding: "raw",
			},
			wantViolation: true,
			wantProjected: 2000,
			wantOverflow:  976,
		},
		{
			name:    "ML-KEM-768 base64 ciphertext vs 2048B limit — violation",
			profile: mlkem768,
			constraint: impact.ConstraintHit{
				Type:     "cookie",
				MaxBytes: 2048,
				Encoding: "base64",
			},
			// base64(1088) = ceil(1088/3)*4 = 363*4 = 1452 — no violation
			wantViolation: false,
			wantProjected: 1452,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Check(tt.profile, tt.constraint)
			if tt.wantViolation {
				if got == nil {
					t.Fatalf("expected violation, got nil")
				}
				if got.ProjectedBytes != tt.wantProjected {
					t.Errorf("ProjectedBytes = %d, want %d", got.ProjectedBytes, tt.wantProjected)
				}
				if got.Overflow != tt.wantOverflow {
					t.Errorf("Overflow = %d, want %d", got.Overflow, tt.wantOverflow)
				}
			} else {
				if got != nil {
					t.Errorf("expected no violation, got %+v (projected=%d)", got, got.ProjectedBytes)
				}
			}
		})
	}
}

// Check must size the artifact the constrained location holds. ML-KEM-768
// has a 1184-byte encapsulation key and a 1088-byte ciphertext.
func TestCheck_ArtifactKind(t *testing.T) {
	mlkem, _ := Lookup("ML-KEM-768")
	mldsa, _ := Lookup("ML-DSA-65")
	tests := []struct {
		name      string
		profile   AlgorithmSizeProfile
		artifact  string
		max       int
		wantBytes int // 0 = no violation
	}{
		{"kem unknown kind uses larger public key", mlkem, "", 1100, 1184},
		{"kem ciphertext fits 1100", mlkem, impact.ArtifactCiphertext, 1100, 0},
		{"kem public key overflows 1100", mlkem, impact.ArtifactPublicKey, 1100, 1184},
		{"sig public key fits 2048", mldsa, impact.ArtifactPublicKey, 2048, 0},
		{"sig signature overflows 2048", mldsa, impact.ArtifactSignature, 2048, 3309},
		{"sig unknown kind uses max(pk, sig)", mldsa, "", 2048, 3309},
		{"kind absent from profile falls back to largest", mlkem, impact.ArtifactSignature, 1100, 1184},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := Check(tc.profile, impact.ConstraintHit{MaxBytes: tc.max, EffectiveMax: tc.max, Artifact: tc.artifact})
			if tc.wantBytes == 0 {
				if v != nil {
					t.Fatalf("unexpected violation: %+v", v)
				}
				return
			}
			if v == nil {
				t.Fatalf("expected violation with %d projected bytes", tc.wantBytes)
			}
			if v.ProjectedBytes != tc.wantBytes {
				t.Errorf("ProjectedBytes = %d, want %d", v.ProjectedBytes, tc.wantBytes)
			}
		})
	}
}

func TestDetectFromPath_ArtifactKind(t *testing.T) {
	tests := []struct {
		msg  string
		want string
	}{
		{"sigBuf := make([]byte, 256)", impact.ArtifactSignature},
		{"public_key VARCHAR(512)", impact.ArtifactPublicKey},
		{"ciphertext := make([]byte, 256)", impact.ArtifactCiphertext},
		{"buf := make([]byte, 256)", ""},
	}
	for _, tc := range tests {
		hits := DetectFromPath([]findings.FlowStep{{File: "a.go", Line: 1, Message: tc.msg}})
		if len(hits) != 1 {
			t.Fatalf("%q: hits = %d, want 1", tc.msg, len(hits))
		}
		if hits[0].Artifact != tc.want {
			t.Errorf("%q: Artifact = %q, want %q", tc.msg, hits[0].Artifact, tc.want)
		}
	}
}

func TestMigrationTargets_NoPathForHybridOrAlreadyStrong(t *testing.T) {
	for _, id := range []string{"X25519MLKEM768", "mlkem768x25519-sha256", "AES-256-GCM", "AES-256", "sntrup761x25519-sha512"} {
		if got := MigrationTargets(id); len(got) != 0 {
			t.Errorf("MigrationTargets(%q) = %v, want none", id, got)
		}
	}
	if got := MigrationTargets("AES-128-CBC"); len(got) != 1 || got[0] != "AES-256" {
		t.Errorf("MigrationTargets(AES-128-CBC) = %v, want [AES-256]", got)
	}
	if got := MigrationTargets("X25519"); len(got) != 1 || got[0] != "ML-KEM-768" {
		t.Errorf("MigrationTargets(X25519) = %v, want [ML-KEM-768]", got)
	}
}
