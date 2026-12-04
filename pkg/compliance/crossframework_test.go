package compliance

// crossframework_test.go runs every registered framework against one shared
// table of fixture findings whose names, primitives and risk buckets are the
// ones the engines and pkg/quantum really emit (OpenSSH KEX names from the
// ssh probe, TLS group names from the TLS probe, CycloneDX "key-agree"
// primitives from the classifier / astgrep, bare "HMAC" from API-level
// detections). Framework-specific tests cover each rule in depth; this file
// guards the name/primitive normalisation the frameworks share, where one
// helper bug shows up as wrong verdicts in several frameworks at once.

import (
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

type xfFixture struct {
	name    string
	prim    string
	risk    findings.QuantumRisk
	hndl    string
	keySize int
}

func (x xfFixture) finding() findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: x.name, Primitive: x.prim, KeySize: x.keySize},
		QuantumRisk: x.risk,
		HNDLRisk:    x.hndl,
	}
}

// xfFixtures: name → fixture. Risk buckets mirror quantum.ClassifyAlgorithm
// output for the same (name, primitive), except FrodoKEM / Classic McEliece,
// which are given the quantum-safe bucket they deserve so the default-deny
// rules (not the quantum-vulnerable rule) are what the test exercises.
var xfFixtures = []xfFixture{
	// OpenSSH hybrid KEX (ssh probe emits primitive "kex").
	{name: "mlkem768x25519-sha256", prim: "kex", risk: findings.QRSafe},
	{name: "mlkem768nistp256-sha256", prim: "kex", risk: findings.QRSafe},
	{name: "mlkem1024nistp384-sha384", prim: "kex", risk: findings.QRSafe},
	{name: "sntrup761x25519-sha512@openssh.com", prim: "kex", risk: findings.QRSafe},
	// TLS hybrid groups.
	{name: "X25519MLKEM768", prim: "key-agree", risk: findings.QRSafe},
	{name: "SecP384r1MLKEM1024", prim: "key-agree", risk: findings.QRSafe},
	// Pure PQC KEMs.
	{name: "ML-KEM-768", prim: "kem", risk: findings.QRSafe},
	{name: "ML-KEM-1024", prim: "kem", risk: findings.QRSafe},
	{name: "FrodoKEM-976", prim: "key-agree", risk: findings.QRSafe},
	{name: "Classic-McEliece", prim: "key-agree", risk: findings.QRSafe},
	// PQC signatures.
	{name: "ML-DSA-87", prim: "signature", risk: findings.QRSafe},
	{name: "SLH-DSA-SHA2-128s", prim: "signature", risk: findings.QRSafe},
	// Hashes / MACs.
	{name: "HMAC", prim: "mac", risk: findings.QRUnknown},
	{name: "HMAC-SHA256", prim: "mac", risk: findings.QRResistant},
	{name: "HmacSHA384", prim: "mac", risk: findings.QRResistant},
	{name: "SHA-384", prim: "hash", risk: findings.QRResistant},
	{name: "SHA-1", prim: "hash", risk: findings.QRDeprecated},
	{name: "MD5", prim: "hash", risk: findings.QRDeprecated},
	// Symmetric.
	{name: "AES-256-GCM", prim: "symmetric", risk: findings.QRResistant},
	// Classical public key.
	{name: "X25519", prim: "key-agree", risk: findings.QRVulnerable, hndl: "immediate"},
	{name: "ECDSA", prim: "signature", risk: findings.QRVulnerable, hndl: "deferred"},
	{name: "RSA-2048", prim: "pke", risk: findings.QRVulnerable, hndl: "immediate", keySize: 2048},
	{name: "RSA-1024", prim: "signature", risk: findings.QRVulnerable, hndl: "deferred", keySize: 1024},
}

func xfByName(t *testing.T, name string) xfFixture {
	t.Helper()
	for _, x := range xfFixtures {
		if x.name == name {
			return x
		}
	}
	t.Fatalf("no cross-framework fixture named %q", name)
	return xfFixture{}
}

// xfEval evaluates a single fixture under the framework with the given ID.
func xfEval(t *testing.T, fwID, name string) []Violation {
	t.Helper()
	fw, ok := Get(fwID)
	if !ok {
		t.Fatalf("framework %q is not registered", fwID)
	}
	return fw.Evaluate([]findings.UnifiedFinding{xfByName(t, name).finding()})
}

func xfHasRule(vs []Violation, rule string) bool {
	for _, v := range vs {
		if v.Rule == rule {
			return true
		}
	}
	return false
}

func xfErrors(vs []Violation) []Violation {
	var out []Violation
	for _, v := range vs {
		if v.Severity == "" || v.Severity == "error" {
			out = append(out, v)
		}
	}
	return out
}

func xfRules(vs []Violation) string {
	rules := make([]string, 0, len(vs))
	for _, v := range vs {
		sev := v.Severity
		if sev == "" {
			sev = "error"
		}
		rules = append(rules, v.Rule+"("+sev+")")
	}
	return "[" + strings.Join(rules, ", ") + "]"
}

// TestCrossFramework_ViolationsWellFormed: whatever a framework reports for
// any fixture must be a complete, renderable violation.
func TestCrossFramework_ViolationsWellFormed(t *testing.T) {
	// The table below runs over All(); make sure that really is every
	// framework the scanner ships.
	for _, id := range []string{
		"anssi-guide-pqc", "asd-ism", "bsi-tr-02102", "canada-cccs", "cnsa-2.0",
		"eu-pqc-roadmap", "ncsc-uk", "nist-ir-8547", "nsa-pqc-immediate-actions",
		"pci-dss-4.0", "us-eo-14412",
	} {
		if _, ok := Get(id); !ok {
			t.Fatalf("framework %q is not registered", id)
		}
	}
	if len(All()) < 11 {
		t.Fatalf("expected at least 11 registered frameworks, got %d", len(All()))
	}
	for _, fw := range All() {
		for _, x := range xfFixtures {
			vs := fw.Evaluate([]findings.UnifiedFinding{x.finding()})
			for _, v := range vs {
				where := fw.ID() + " / " + x.name + " / " + v.Rule
				if v.Rule == "" || v.Message == "" || v.Remediation == "" {
					t.Errorf("%s: incomplete violation %+v", where, v)
				}
				if _, err := time.Parse("2006-01-02", v.Deadline); err != nil {
					t.Errorf("%s: deadline %q is not an ISO date", where, v.Deadline)
				}
				if v.Severity != "" && v.Severity != "error" && v.Severity != "warn" {
					t.Errorf("%s: unknown severity %q", where, v.Severity)
				}
				if v.Algorithm != "" && v.Algorithm != x.name {
					t.Errorf("%s: violation names algorithm %q", where, v.Algorithm)
				}
			}
		}
	}
}

// TestCrossFramework_ClassicalPublicKeyAlwaysReported: no framework may stay
// silent about quantum-vulnerable public-key cryptography.
func TestCrossFramework_ClassicalPublicKeyAlwaysReported(t *testing.T) {
	for _, fw := range All() {
		for _, name := range []string{"X25519", "ECDSA", "RSA-2048"} {
			if vs := xfEval(t, fw.ID(), name); len(vs) == 0 {
				t.Errorf("%s: no violation for quantum-vulnerable %s", fw.ID(), name)
			}
		}
	}
}

// TestCrossFramework_ApprovedBaselineClean: algorithms every framework accepts
// must not produce a blocking violation anywhere.
func TestCrossFramework_ApprovedBaselineClean(t *testing.T) {
	for _, fw := range All() {
		for _, name := range []string{"AES-256-GCM", "SHA-384", "HmacSHA384", "SecP384r1MLKEM1024", "mlkem1024nistp384-sha384", "ML-DSA-87"} {
			if errs := xfErrors(xfEval(t, fw.ID(), name)); len(errs) != 0 {
				t.Errorf("%s: %s must not be a blocking violation, got %s", fw.ID(), name, xfRules(errs))
			}
		}
	}
}

// TestCrossFramework_SSHHybridsAreHybrid: OpenSSH's hybrid KEX names put the
// ML-KEM token first ("mlkem768x25519-sha256"); they are hybrids, not pure
// ML-KEM, so the BSI/ANSSI "use a hybrid" advisory must not fire.
func TestCrossFramework_SSHHybridsAreHybrid(t *testing.T) {
	sshHybrids := []string{
		"mlkem768x25519-sha256",
		"mlkem768nistp256-sha256",
		"mlkem1024nistp384-sha384",
		"sntrup761x25519-sha512@openssh.com",
	}
	for _, name := range sshHybrids {
		for fwID, rule := range map[string]string{
			"bsi-tr-02102":    "bsi-hybrid-kem-required",
			"anssi-guide-pqc": "anssi-hybrid-kem-required",
		} {
			vs := xfEval(t, fwID, name)
			if xfHasRule(vs, rule) {
				t.Errorf("%s: %s is a hybrid KEX but got the pure-PQC-KEM advisory %s", fwID, name, rule)
			}
			if errs := xfErrors(vs); len(errs) != 0 {
				t.Errorf("%s: %s must not be a blocking violation, got %s", fwID, name, xfRules(errs))
			}
		}
	}
	// The pure-KEM advisory itself must still work.
	if !xfHasRule(xfEval(t, "bsi-tr-02102", "ML-KEM-768"), "bsi-hybrid-kem-required") {
		t.Error("bsi-tr-02102: pure ML-KEM-768 should still get bsi-hybrid-kem-required")
	}
	if !xfHasRule(xfEval(t, "anssi-guide-pqc", "ML-KEM-768"), "anssi-hybrid-kem-required") {
		t.Error("anssi-guide-pqc: pure ML-KEM-768 should still get anssi-hybrid-kem-required")
	}
}

// TestCrossFramework_MLKEMLevelFromSSHNames: the ML-KEM parameter set must be
// read from the ML-KEM token, not from the trailing "-sha256"/"-sha384".
func TestCrossFramework_MLKEMLevelFromSSHNames(t *testing.T) {
	levels := map[string]int{
		"mlkem768x25519-sha256":    768,
		"mlkem768nistp256-sha256":  768,
		"mlkem1024nistp384-sha384": 1024,
		"X25519MLKEM768":           768,
		"SecP384r1MLKEM1024":       1024,
		"ML-KEM-512":               512,
		"MLKEM1024":                1024,
		"ML-DSA-65":                65,
		"mldsa87":                  87,
		"ML-KEM":                   0,
		"SHA-256":                  0,
	}
	for name, want := range levels {
		if got := mlVariantLevel(name); got != want {
			t.Errorf("mlVariantLevel(%q) = %d, want %d", name, got, want)
		}
	}

	for _, fwID := range []string{"cnsa-2.0", "asd-ism"} {
		if vs := xfEval(t, fwID, "mlkem1024nistp384-sha384"); len(vs) != 0 {
			t.Errorf("%s: mlkem1024nistp384-sha384 uses ML-KEM-1024 and must be clean, got %s", fwID, xfRules(vs))
		}
		if vs := xfEval(t, fwID, "SecP384r1MLKEM1024"); len(vs) != 0 {
			t.Errorf("%s: SecP384r1MLKEM1024 must be clean, got %s", fwID, xfRules(vs))
		}
	}
	// Sub-1024 hybrids are still reported, under the hybrid rule.
	if !xfHasRule(xfEval(t, "cnsa-2.0", "mlkem768x25519-sha256"), "cnsa2-hybrid-sub-1024") {
		t.Error("cnsa-2.0: mlkem768x25519-sha256 should get cnsa2-hybrid-sub-1024")
	}
	if !xfHasRule(xfEval(t, "asd-ism", "X25519MLKEM768"), "asd-hybrid-sub-1024") {
		t.Error("asd-ism: X25519MLKEM768 should get asd-hybrid-sub-1024")
	}
}

// TestCrossFramework_KeyAgreePrimitiveIsKEM: "key-agree" is the CycloneDX
// primitive the classifier emits for key establishment; quantum-safe KEMs that
// are not on the CNSA 2.0 / ASD ISM list must hit the default-deny with it.
func TestCrossFramework_KeyAgreePrimitiveIsKEM(t *testing.T) {
	for _, name := range []string{"FrodoKEM-976", "Classic-McEliece", "sntrup761x25519-sha512@openssh.com"} {
		if vs := xfEval(t, "cnsa-2.0", name); !xfHasRule(vs, "cnsa2-kem-not-approved") {
			t.Errorf("cnsa-2.0: %s should get cnsa2-kem-not-approved, got %s", name, xfRules(vs))
		}
		if vs := xfEval(t, "asd-ism", name); !xfHasRule(vs, "asd-kem-not-approved") {
			t.Errorf("asd-ism: %s should get asd-kem-not-approved, got %s", name, xfRules(vs))
		}
	}
	for _, prim := range []string{"kem", "key-agree", "key-exchange", "key_exchange", "keyexchange", "kex", "KEX"} {
		f := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "FrodoKEM-976", Primitive: prim}}
		if !isKEMPrimitive(&f) {
			t.Errorf("isKEMPrimitive(%q) = false, want true", prim)
		}
	}
	for _, prim := range []string{"signature", "sign", "digital-signature"} {
		f := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "FN-DSA-512", Primitive: prim}}
		if !isSignaturePrimitive(&f) {
			t.Errorf("isSignaturePrimitive(%q) = false, want true", prim)
		}
	}
	for _, prim := range []string{"", "hash", "mac", "symmetric", "signature"} {
		f := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: "x", Primitive: prim}}
		if isKEMPrimitive(&f) {
			t.Errorf("isKEMPrimitive(%q) = true, want false", prim)
		}
	}
}

// TestCrossFramework_BareHMAC: a bare "HMAC" says nothing about the inner
// hash; no framework may turn it into a violation.
func TestCrossFramework_BareHMAC(t *testing.T) {
	// Evaluated next to a classified finding so inventory-evidence frameworks
	// (PCI DSS) see a non-empty inventory.
	ff := []findings.UnifiedFinding{
		xfByName(t, "HMAC").finding(),
		xfByName(t, "AES-256-GCM").finding(),
	}
	for _, fw := range All() {
		if vs := fw.Evaluate(ff); len(vs) != 0 {
			t.Errorf("%s: bare HMAC must not produce a violation, got %s", fw.ID(), xfRules(vs))
		}
	}
	// HMAC over SHA-256 is a SHA-2 MAC: the strict frameworks object to the
	// output size, never to the family.
	for fwID, prefix := range map[string]string{"cnsa-2.0": "cnsa2", "asd-ism": "asd"} {
		vs := xfEval(t, fwID, "HMAC-SHA256")
		if xfHasRule(vs, prefix+"-hash-unapproved") {
			t.Errorf("%s: HMAC-SHA256 is SHA-2 based and must not be %s-hash-unapproved", fwID, prefix)
		}
		if !xfHasRule(vs, prefix+"-hash-output-size") {
			t.Errorf("%s: HMAC-SHA256 should get %s-hash-output-size, got %s", fwID, prefix, xfRules(vs))
		}
	}
}

// TestCrossFramework_SHA1IsNotSHA2: "SHA-1" starts with "SHA-" but is not a
// SHA-2 function. It must be a violation under the SHA-384/512-only
// frameworks even when the finding arrives unclassified.
func TestCrossFramework_SHA1IsNotSHA2(t *testing.T) {
	for _, name := range []string{"SHA-1", "SHA1", "HMAC-SHA1", "HmacSHA1"} {
		for _, risk := range []findings.QuantumRisk{findings.QRDeprecated, findings.QRUnknown, ""} {
			f := findings.UnifiedFinding{
				Algorithm:   &findings.Algorithm{Name: name, Primitive: "hash"},
				QuantumRisk: risk,
			}
			for _, fwID := range []string{"cnsa-2.0", "asd-ism"} {
				fw, _ := Get(fwID)
				if errs := xfErrors(fw.Evaluate([]findings.UnifiedFinding{f})); len(errs) == 0 {
					t.Errorf("%s: %s (risk %q) must be a violation", fwID, name, risk)
				}
			}
		}
	}
	if got := resolveHashOutputSize("SHA-1", 0); got != 160 {
		t.Errorf("resolveHashOutputSize(SHA-1) = %d, want 160", got)
	}
	if got := resolveHashOutputSize("HMAC-SHA1", 0); got != 160 {
		t.Errorf("resolveHashOutputSize(HMAC-SHA1) = %d, want 160", got)
	}
	if got := resolveHashOutputSize("SHA-512/256", 0); got != 256 {
		t.Errorf("resolveHashOutputSize(SHA-512/256) = %d, want 256", got)
	}
}

// TestMLVariantLevel_SeparatorVariants: the base-commit implementation took
// the trailing digits after stripping hyphens, so "MLKEM_512" (which
// isMLKEMName accepts) resolved to 512. Anchoring the number to the ML-KEM
// token must not lose underscore- or space-separated parameter sets, or a
// sub-1024 ML-KEM slips past the CNSA 2.0 / ASD grade checks.
func TestMLVariantLevel_SeparatorVariants(t *testing.T) {
	levels := map[string]int{
		"MLKEM_512":  512,
		"MLKEM 768":  768,
		"ML_KEM_512": 512,
		"ML-KEM_768": 768,
		"MLDSA_44":   44,
		"ML-DSA 65":  65,
	}
	for name, want := range levels {
		if got := mlVariantLevel(name); got != want {
			t.Errorf("mlVariantLevel(%q) = %d, want %d", name, got, want)
		}
	}
	f := findings.UnifiedFinding{
		Algorithm:   &findings.Algorithm{Name: "MLKEM_512", Primitive: "kem"},
		QuantumRisk: findings.QRSafe,
	}
	if !xfHasRule(cnsa20Framework{}.Evaluate([]findings.UnifiedFinding{f}), "cnsa2-ml-kem-key-size") {
		t.Error("cnsa-2.0: MLKEM_512 should get cnsa2-ml-kem-key-size")
	}
}

// TestCrossFramework_SessionGroupDoesNotMaskCipher: the TLS probe stamps the
// negotiated group (e.g. X25519MLKEM768) on every finding of a connection —
// cipher components, certificate key and signature included. isHybridKEM read
// that field for any finding, so under CNSA 2.0 and ASD ISM an AES-128-GCM or
// SHA-256 cipher component took the hybrid-KEM branch, matched no ML-KEM
// level in its own name and was skipped: the AES-256 / SHA-384 checks never
// ran for the most common PQC-enabled TLS session.
func TestCrossFramework_SessionGroupDoesNotMaskCipher(t *testing.T) {
	for _, group := range []string{"X25519MLKEM768", "SecP384r1MLKEM1024"} {
		mk := func(name, prim string, ks int) findings.UnifiedFinding {
			return findings.UnifiedFinding{
				Algorithm:           &findings.Algorithm{Name: name, Primitive: prim, KeySize: ks},
				QuantumRisk:         findings.QRResistant,
				NegotiatedGroupName: group,
			}
		}
		ff := []findings.UnifiedFinding{
			mk("AES-128-GCM", "ae", 128),
			mk("SHA-256", "hash", 256),
		}
		cnsa := cnsa20Framework{}.Evaluate(ff)
		if !xfHasRule(cnsa, "cnsa2-symmetric-key-size") || !xfHasRule(cnsa, "cnsa2-hash-output-size") {
			t.Errorf("cnsa-2.0 with session group %s: AES-128/SHA-256 must still be checked, got %s", group, xfRules(cnsa))
		}
		if xfHasRule(cnsa, "cnsa2-hybrid-sub-1024") {
			t.Errorf("cnsa-2.0 with session group %s: cipher components are not hybrid KEMs, got %s", group, xfRules(cnsa))
		}
		asd := asdISMFramework{}.Evaluate(ff)
		if !xfHasRule(asd, "asd-aes-key-size") || !xfHasRule(asd, "asd-hash-output-size") {
			t.Errorf("asd-ism with session group %s: AES-128/SHA-256 must still be checked, got %s", group, xfRules(asd))
		}
		if xfHasRule(asd, "asd-hybrid-sub-1024") {
			t.Errorf("asd-ism with session group %s: cipher components are not hybrid KEMs, got %s", group, xfRules(asd))
		}
	}

	// The key-exchange finding itself still resolves through the group name.
	kex := findings.UnifiedFinding{
		Algorithm:           &findings.Algorithm{Name: "X25519MLKEM768", Primitive: "key-exchange"},
		QuantumRisk:         findings.QRSafe,
		NegotiatedGroupName: "X25519MLKEM768",
	}
	if !xfHasRule(cnsa20Framework{}.Evaluate([]findings.UnifiedFinding{kex}), "cnsa2-hybrid-sub-1024") {
		t.Error("cnsa-2.0: the X25519MLKEM768 key-exchange finding must still get cnsa2-hybrid-sub-1024")
	}
}
