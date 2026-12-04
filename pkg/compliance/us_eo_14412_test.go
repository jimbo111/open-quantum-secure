package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// setClock pins complianceNow to the given UTC date for one test.
func setClock(t *testing.T, y int, m time.Month, d int) {
	t.Helper()
	orig := complianceNow
	complianceNow = func() time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { complianceNow = orig })
}

// tlsEndpointFinding builds a finding shaped like tls-probe output.
func tlsEndpointFinding(name, primitive, rawID string, qr findings.QuantumRisk, hndl string) findings.UnifiedFinding {
	f := algFinding(name, primitive, 0, qr, hndl)
	f.SourceEngine = "tls-probe"
	f.RawIdentifier = rawID
	f.Location = findings.Location{File: "(tls-probe)/example.gov:443", ArtifactType: "tls-endpoint"}
	return f
}

func noteFinding(rawID string) findings.UnifiedFinding {
	return findings.UnifiedFinding{RawIdentifier: rawID, SourceEngine: "config-scanner"}
}

type ruleWant struct {
	rule     string // "" = no violation expected
	deadline string
	warn     bool
}

// checkSingle evaluates f (plus any benign padding findings) under fwID and
// compares the outcome with want.
func checkSingle(t *testing.T, fwID string, f findings.UnifiedFinding, want ruleWant, padding ...findings.UnifiedFinding) {
	t.Helper()
	fw, ok := Get(fwID)
	if !ok {
		t.Fatalf("framework %q not registered", fwID)
	}
	vs := fw.Evaluate(append([]findings.UnifiedFinding{f}, padding...))
	if want.rule == "" {
		if len(vs) != 0 {
			t.Fatalf("want no violation, got %s", xfRules(vs))
		}
		return
	}
	if len(vs) != 1 {
		t.Fatalf("want exactly [%s], got %s", want.rule, xfRules(vs))
	}
	v := vs[0]
	if v.Rule != want.rule {
		t.Errorf("rule = %q, want %q", v.Rule, want.rule)
	}
	if v.Deadline != want.deadline {
		t.Errorf("deadline = %q, want %q", v.Deadline, want.deadline)
	}
	if v.IsBlocking() == want.warn {
		t.Errorf("blocking = %v, want warn = %v (severity %q)", v.IsBlocking(), want.warn, v.Severity)
	}
	if v.Message == "" || v.Remediation == "" {
		t.Errorf("incomplete violation: %+v", v)
	}
}

func TestEO14412_Rules(t *testing.T) {
	setClock(t, 2026, time.December, 4)
	const (
		tls = "2030-01-02"
		ke  = "2030-12-31"
		sig = "2031-12-31"
		now = "2026-12-04"
	)
	codePin := findings.UnifiedFinding{RawIdentifier: findings.RuleGoTLSMaxVersion, SourceEngine: "astgrep"}
	vulnDep := depFinding("libold", findings.QRVulnerable, "")
	sigDep := depFinding("libsig", findings.QRVulnerable, "deferred")

	cases := []struct {
		name string
		f    findings.UnifiedFinding
		want ruleWant
	}{
		// Key establishment → 2030-12-31.
		{"ECDH key-agree", algFinding("ECDH", "key-agree", 0, findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-key-establishment", ke, true}},
		{"X25519 no HNDL field", algFinding("X25519", "key-agree", 0, findings.QRVulnerable, ""), ruleWant{"us-eo14412-key-establishment", ke, true}},
		{"RSA pke", algFinding("RSA-2048", "pke", 2048, findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-key-establishment", ke, true}},
		{"RSA-3072 gets no stopgap", algFinding("RSA-3072", "pke", 3072, findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-key-establishment", ke, true}},
		{"tls-probe TLS 1.3 classical kex", tlsEndpointFinding("ECDHE", "key-exchange", "kex:ECDHE|example.gov:443", findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-key-establishment", ke, true}},
		// Signatures → 2031-12-31.
		{"ECDSA signature", algFinding("ECDSA", "signature", 0, findings.QRVulnerable, "deferred"), ruleWant{"us-eo14412-signature", sig, true}},
		{"RSA signature", algFinding("RSA", "signature", 0, findings.QRVulnerable, "deferred"), ruleWant{"us-eo14412-signature", sig, true}},
		{"Ed25519 by name only", algFinding("Ed25519", "", 0, findings.QRVulnerable, ""), ruleWant{"us-eo14412-signature", sig, true}},
		{"deferred HNDL, unknown primitive", algFinding("RSA", "asymmetric", 0, findings.QRVulnerable, "deferred"), ruleWant{"us-eo14412-signature", sig, true}},
		// Use not determinable → earlier date.
		{"RSA unknown use", algFinding("RSA", "asymmetric", 0, findings.QRVulnerable, ""), ruleWant{"us-eo14412-quantum-vulnerable", ke, true}},
		{"vulnerable dependency", vulnDep, ruleWant{"us-eo14412-quantum-vulnerable", ke, true}},
		{"vulnerable dependency, deferred", sigDep, ruleWant{"us-eo14412-quantum-vulnerable", sig, true}},
		// TLS below 1.3 → 2030-01-02 (already-deprecated versions: today).
		{"TLSv1.2 protocol", algFinding("TLSv1.2", "protocol", 0, findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-tls-below-1.3", tls, true}},
		{"TLS 1.2 spelling", algFinding("TLS 1.2", "protocol", 0, findings.QRUnknown, ""), ruleWant{"us-eo14412-tls-below-1.3", tls, true}},
		{"TLSv1.0 deprecated", algFinding("TLSv1.0", "protocol", 0, findings.QRDeprecated, ""), ruleWant{"us-eo14412-tls-below-1.3", now, false}},
		{"SSLv3 deprecated", algFinding("SSLv3", "protocol", 0, findings.QRDeprecated, ""), ruleWant{"us-eo14412-tls-below-1.3", now, false}},
		{"TLS_1.2_Fallback", tlsEndpointFinding("TLS_1.2_Fallback", "key-exchange", "tls12-fallback:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256|example.gov:443", findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-tls-below-1.3", tls, true}},
		{"tls-probe TLS 1.2 suite kex", tlsEndpointFinding("ECDHE", "key-exchange", "key-exchange:ECDHE|TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256|example.gov:443", findings.QRVulnerable, "immediate"), ruleWant{"us-eo14412-tls-below-1.3", tls, true}},
		{"config TLS pin note", noteFinding(findings.AgilityNoteTLSPinned + "ssl_protocols=TLSv1.2"), ruleWant{"us-eo14412-tls-below-1.3", tls, true}},
		{"code TLS pin", codePin, ruleWant{"us-eo14412-tls-below-1.3", tls, true}},
		// Passes.
		{"TLSv1.3", algFinding("TLSv1.3", "protocol", 0, findings.QRResistant, ""), ruleWant{}},
		{"bare TLS (version unknown)", algFinding("TLS", "protocol", 0, findings.QRUnknown, ""), ruleWant{}},
		{"X25519MLKEM768", algFinding("X25519MLKEM768", "kem", 0, findings.QRSafe, ""), ruleWant{}},
		{"SecP256r1MLKEM768", algFinding("SecP256r1MLKEM768", "key-exchange", 0, findings.QRSafe, ""), ruleWant{}},
		{"SecP384r1MLKEM1024", algFinding("SecP384r1MLKEM1024", "kem", 0, findings.QRSafe, ""), ruleWant{}},
		{"mlkem768x25519-sha256", algFinding("mlkem768x25519-sha256", "kex", 0, findings.QRSafe, ""), ruleWant{}},
		{"ML-KEM-512", algFinding("ML-KEM-512", "kem", 0, findings.QRSafe, ""), ruleWant{}},
		{"ML-KEM-768", algFinding("ML-KEM-768", "kem", 0, findings.QRSafe, ""), ruleWant{}},
		{"ML-KEM-1024", algFinding("ML-KEM-1024", "kem", 0, findings.QRSafe, ""), ruleWant{}},
		{"ML-DSA-44", algFinding("ML-DSA-44", "signature", 0, findings.QRSafe, ""), ruleWant{}},
		{"ML-DSA-87", algFinding("ML-DSA-87", "signature", 0, findings.QRSafe, ""), ruleWant{}},
		{"SLH-DSA", algFinding("SLH-DSA-SHA2-128s", "signature", 0, findings.QRSafe, ""), ruleWant{}},
		{"LMS", algFinding("LMS", "signature", 0, findings.QRSafe, ""), ruleWant{}},
		{"AES-128", algFinding("AES-128-GCM", "symmetric", 128, findings.QRWeakened, ""), ruleWant{}},
		{"SHA-256", algFinding("SHA-256", "hash", 256, findings.QRResistant, ""), ruleWant{}},
		{"no-hybrid note (classical groups are reported themselves)", noteFinding(findings.AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519"), ruleWant{}},
		{"safe dependency", depFinding("liboqs", findings.QRSafe, ""), ruleWant{}},
		// Classical / pre-standard.
		{"MD5", algFinding("MD5", "hash", 0, findings.QRDeprecated, ""), ruleWant{"us-eo14412-deprecated", now, false}},
		{"Kyber768 (warn)", algFinding("Kyber768", "kem", 0, findings.QRDeprecated, ""), ruleWant{"us-eo14412-pre-standard-pqc", ke, true}},
		{"Dilithium3 (warn)", algFinding("Dilithium3", "signature", 0, findings.QRDeprecated, ""), ruleWant{"us-eo14412-pre-standard-pqc", sig, true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkSingle(t, "us-eo-14412", tc.f, tc.want)
		})
	}
}

// TestEO14412_DeadlineBoundaries: a migration violation is a warning before
// and on its date and blocks from the day after, when the message also marks
// the deadline as passed.
func TestEO14412_DeadlineBoundaries(t *testing.T) {
	kex := algFinding("ECDH", "key-agree", 0, findings.QRVulnerable, "immediate")
	sig := algFinding("ECDSA", "signature", 0, findings.QRVulnerable, "deferred")
	tls12 := algFinding("TLSv1.2", "protocol", 0, findings.QRVulnerable, "immediate")

	cases := []struct {
		name        string
		f           findings.UnifiedFinding
		y           int
		m           time.Month
		d           int
		deadline    string
		wantOverdue bool
	}{
		{"kex, years ahead", kex, 2026, time.December, 4, "2030-12-31", false},
		{"kex, on the day", kex, 2030, time.December, 31, "2030-12-31", false},
		{"kex, day after", kex, 2031, time.January, 1, "2030-12-31", true},
		{"sig, day before", sig, 2031, time.December, 30, "2031-12-31", false},
		{"sig, on the day", sig, 2031, time.December, 31, "2031-12-31", false},
		{"sig, day after", sig, 2032, time.January, 1, "2031-12-31", true},
		{"sig, after the kex date but before its own", sig, 2031, time.June, 1, "2031-12-31", false},
		{"tls, day before", tls12, 2030, time.January, 1, "2030-01-02", false},
		{"tls, on the day", tls12, 2030, time.January, 2, "2030-01-02", false},
		{"tls, day after", tls12, 2030, time.January, 3, "2030-01-02", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setClock(t, tc.y, tc.m, tc.d)
			vs := usEO14412Framework{}.Evaluate([]findings.UnifiedFinding{tc.f})
			if len(vs) != 1 {
				t.Fatalf("want one violation, got %s", xfRules(vs))
			}
			v := vs[0]
			if v.Deadline != tc.deadline {
				t.Errorf("deadline = %q, want %q", v.Deadline, tc.deadline)
			}
			if v.IsBlocking() != tc.wantOverdue {
				t.Errorf("blocking = %v, want %v (severity %q)", v.IsBlocking(), tc.wantOverdue, v.Severity)
			}
			if got := strings.Contains(v.Message, "this deadline has passed"); got != tc.wantOverdue {
				t.Errorf("overdue marker = %v, want %v; message: %s", got, tc.wantOverdue, v.Message)
			}
		})
	}
}

func TestEO14412_TLSVersionNames(t *testing.T) {
	below := []string{"TLSV1.2", "TLS1.2", "TLS 1.2", "TLS_1_2", "TLS12", "TLSV1.1", "TLSV1.0", "TLSV1", "SSLV3", "SSLV2", "SSL 3.0", "SSL3"}
	notBelow := []string{"TLSV1.3", "TLS1.3", "TLS 1.3", "TLS13", "TLS", "SSL", "TLS_1.2_FALLBACK", "TLS_AES_128_GCM_SHA256", "DTLS", "TLSV2.0"}
	for _, n := range below {
		if !tlsVersionBelow13(n) {
			t.Errorf("tlsVersionBelow13(%q) = false, want true", n)
		}
	}
	for _, n := range notBelow {
		if tlsVersionBelow13(n) {
			t.Errorf("tlsVersionBelow13(%q) = true, want false", n)
		}
	}
}

func TestEO14412_AliasesAndMetadata(t *testing.T) {
	for _, alias := range []string{"us-eo-14412", "eo-14412", "omb-m-26-15", "us-federal"} {
		fw, ok := Get(alias)
		if !ok || fw.ID() != "us-eo-14412" {
			t.Errorf("Get(%q) did not resolve to us-eo-14412", alias)
		}
	}
	for _, id := range SupportedIDs() {
		if id == "omb-m-26-15" || id == "us-federal" || id == "eo-14412" {
			t.Errorf("alias %q must not be listed as a framework (\"all\" would run it twice)", id)
		}
	}

	fw := usEO14412Framework{}
	want := map[string]string{
		"2026-12-02": "Joint Statement",
		"2030-01-02": "EO 14306",
		"2030-12-31": "key establishment",
		"2031-12-31": "signatures",
		"2035-12-31": "other federal systems",
	}
	got := map[string]string{}
	for _, d := range fw.Deadlines() {
		got[d.Date] = d.Description
	}
	for date, token := range want {
		if !strings.Contains(strings.ToLower(got[date]), strings.ToLower(token)) {
			t.Errorf("Deadlines()[%s] = %q, want it to mention %q", date, got[date], token)
		}
	}
	// The NSA advisory is known from secondary sources only and must be
	// labelled as such wherever it is cited.
	if !strings.Contains(got["2026-12-02"], "reported") {
		t.Errorf("joint-statement row must mark the NSA advisory as reported: %q", got["2026-12-02"])
	}
	var sources []string
	for _, a := range fw.ApprovedAlgos() {
		sources = append(sources, a.Standard)
	}
	all := strings.Join(sources, "; ")
	for _, token := range []string{"EO 14412", "OMB M-26-15", "EO 14306", "FIPS 203", "FIPS 204"} {
		if !strings.Contains(all, token) {
			t.Errorf("ApprovedAlgos() sources do not cite %q: %s", token, all)
		}
	}
}

// TestEO14412_NoRSA3072Stopgap: the single-outlet "RSA-3072 stopgap" claim
// contradicts NIST IR 8547 (final) and must not be encoded: every RSA size
// gets the same date and the same severity (a warning until it passes).
func TestEO14412_NoRSA3072Stopgap(t *testing.T) {
	setClock(t, 2026, time.December, 4)
	for _, size := range []int{2048, 3072, 4096, 8192} {
		f := algFinding("RSA", "pke", size, findings.QRVulnerable, "immediate")
		vs := usEO14412Framework{}.Evaluate([]findings.UnifiedFinding{f})
		if len(vs) != 1 || vs[0].Deadline != "2030-12-31" || vs[0].Severity != SeverityWarn {
			t.Errorf("RSA-%d: got %+v, want one warning due 2030-12-31", size, vs)
		}
	}
}
