package quantum

import "testing"

func TestClassifyTLSGroup(t *testing.T) {
	tests := []struct {
		name       string
		id         uint16
		wantOK     bool
		wantPQC    bool
		wantName   string
		wantMature string
	}{
		// Hybrid KEMs — all final, PQC present
		{"SecP256r1MLKEM768", 0x11EB, true, true, "SecP256r1MLKEM768", "final"},
		{"X25519MLKEM768", 0x11EC, true, true, "X25519MLKEM768", "final"},
		{"SecP384r1MLKEM1024", 0x11ED, true, true, "SecP384r1MLKEM1024", "final"},
		// SM2 hybrid and pure ML-KEM: IANA-registered codepoints whose
		// specifications are still Internet-Drafts (FIPS 203 KEM underneath).
		{"curveSM2MLKEM768", 0x11EE, true, true, "curveSM2MLKEM768", "standardizing"},
		// ML-KEM-512 hybrids (draft-rosomakho-tls-ecdhe-mlkem512).
		{"SecP256r1MLKEM512", 0x11E9, true, true, "SecP256r1MLKEM512", "standardizing"},
		{"MLKEM512X25519", 0x11EA, true, true, "MLKEM512X25519", "standardizing"},
		{"MLKEM512", 0x0200, true, true, "MLKEM512", "standardizing"},
		{"MLKEM768", 0x0201, true, true, "MLKEM768", "standardizing"},
		{"MLKEM1024", 0x0202, true, true, "MLKEM1024", "standardizing"},
		// Draft Kyber — deprecated, PQC present but maturity=draft
		{"X25519Kyber768Draft00", 0x6399, true, true, "X25519Kyber768Draft00", "draft"},
		// 0x636D was once listed as an "alternate" X25519Kyber768Draft00
		// codepoint; no registry or implementation assigns it.
		{"0x636D is unassigned", 0x636D, false, false, "", ""},
		{"SecP256r1Kyber768Draft00", 0x639A, true, true, "SecP256r1Kyber768Draft00", "draft"},
		// TLS 1.3 brainpool groups (RFC 8734) — classical
		{"brainpoolP256r1tls13", 0x001F, true, false, "brainpoolP256r1tls13", ""},
		{"brainpoolP384r1tls13", 0x0020, true, false, "brainpoolP384r1tls13", ""},
		{"brainpoolP512r1tls13", 0x0021, true, false, "brainpoolP512r1tls13", ""},
		// Classical ECDH — no PQC
		{"X25519", 0x001d, true, false, "X25519", ""},
		{"secp256r1", 0x0017, true, false, "secp256r1", ""},
		{"secp384r1", 0x0018, true, false, "secp384r1", ""},
		{"secp521r1", 0x0019, true, false, "secp521r1", ""},
		// Classical FFDH
		{"ffdhe2048", 0x0100, true, false, "ffdhe2048", ""},
		// Unknown codepoint
		{"unknown", 0xFFFF, false, false, "", ""},
		// Zero (no named group / RSA KEM / TLS 1.2 without ECDHE)
		{"zero", 0x0000, false, false, "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, ok := ClassifyTLSGroup(tt.id)
			if ok != tt.wantOK {
				t.Errorf("ClassifyTLSGroup(0x%04x) ok=%v, want %v", tt.id, ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if info.PQCPresent != tt.wantPQC {
				t.Errorf("ClassifyTLSGroup(0x%04x).PQCPresent=%v, want %v", tt.id, info.PQCPresent, tt.wantPQC)
			}
			if info.Name != tt.wantName {
				t.Errorf("ClassifyTLSGroup(0x%04x).Name=%q, want %q", tt.id, info.Name, tt.wantName)
			}
			if info.Maturity != tt.wantMature {
				t.Errorf("ClassifyTLSGroup(0x%04x).Maturity=%q, want %q", tt.id, info.Maturity, tt.wantMature)
			}
		})
	}
}

func TestClassifyTLSGroup_DraftMaturity(t *testing.T) {
	// Draft Kyber codepoints must carry Maturity="draft" and PQCPresent=true.
	// Risk is derived by callers via ClassifyAlgorithm(groupInfo.Name).
	for _, id := range []uint16{0x6399, 0x639A} {
		info, ok := ClassifyTLSGroup(id)
		if !ok {
			t.Fatalf("expected known codepoint 0x%04x", id)
		}
		if info.Maturity != "draft" {
			t.Errorf("draft codepoint 0x%04x Maturity=%q, want %q", id, info.Maturity, "draft")
		}
		if !info.PQCPresent {
			t.Errorf("draft codepoint 0x%04x PQCPresent=false, want true", id)
		}
	}
}

func TestClassifyTLSGroup_PQCFinalMaturity(t *testing.T) {
	// The RFC 10024 hybrids carry Maturity="final"; the SM2 hybrid and pure
	// ML-KEM codepoints are "standardizing" (final FIPS 203 KEM, TLS
	// specification still an Internet-Draft). All are PQCPresent, and all
	// classify as quantum-safe by name.
	want := map[uint16]string{
		0x11EB: MaturityFinal, 0x11EC: MaturityFinal, 0x11ED: MaturityFinal,
		0x11EE: MaturityStandardizing,
		0x11E9: MaturityStandardizing, 0x11EA: MaturityStandardizing,
		0x0200: MaturityStandardizing, 0x0201: MaturityStandardizing, 0x0202: MaturityStandardizing,
	}
	for id, maturity := range want {
		info, ok := ClassifyTLSGroup(id)
		if !ok {
			t.Fatalf("expected known codepoint 0x%04x", id)
		}
		if !info.PQCPresent {
			t.Errorf("PQC codepoint 0x%04x PQCPresent=false, want true", id)
		}
		if info.Maturity != maturity {
			t.Errorf("PQC codepoint 0x%04x Maturity=%q, want %q", id, info.Maturity, maturity)
		}
		if c := ClassifyAlgorithm(info.Name, "kem", 0); c.Risk != RiskSafe {
			t.Errorf("0x%04x (%s): Risk=%q, want %q", id, info.Name, c.Risk, RiskSafe)
		}
	}
}

func TestClassifyTLSGroup_ClassicalNoPQC(t *testing.T) {
	classical := []uint16{0x0017, 0x0018, 0x0019, 0x001d, 0x001e, 0x0100}
	for _, id := range classical {
		info, ok := ClassifyTLSGroup(id)
		if !ok {
			t.Fatalf("expected known classical codepoint 0x%04x", id)
		}
		if info.PQCPresent {
			t.Errorf("classical codepoint 0x%04x should not have PQCPresent=true", id)
		}
	}
}

// The ML-KEM-512 hybrids must classify as quantum-safe hybrid KEMs however
// they are named: by registry name, by hex or decimal codepoint, and whatever
// primitive the producer attached.
func TestMLKEM512Hybrids_ClassifySafe(t *testing.T) {
	for _, name := range []string{
		"SecP256r1MLKEM512", "MLKEM512X25519",
		"secp256r1mlkem512", "mlkem512x25519",
		"0x11e9", "0x11EA", "unknown-4585", "unknown-4586",
	} {
		for _, prim := range []string{"kem", "key-exchange", ""} {
			c := ClassifyAlgorithm(name, prim, 0)
			if c.Risk != RiskSafe {
				t.Errorf("ClassifyAlgorithm(%q, %q) risk = %q, want %q", name, prim, c.Risk, RiskSafe)
			}
			if c.HNDLRisk != "" || c.TargetAlgorithm != "" {
				t.Errorf("ClassifyAlgorithm(%q, %q): HNDL=%q target=%q, want none", name, prim, c.HNDLRisk, c.TargetAlgorithm)
			}
		}
	}
	// The classical components alone stay vulnerable.
	if c := ClassifyAlgorithm("X25519", "key-exchange", 0); c.Risk != RiskVulnerable {
		t.Errorf("X25519 risk = %q, want vulnerable", c.Risk)
	}
}
