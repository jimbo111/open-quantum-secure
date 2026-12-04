package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func TestNSAActions_Rules(t *testing.T) {
	setClock(t, 2026, time.December, 4)
	const (
		tls = "2030-01-02"
		ke  = "2030-12-31"
		sig = "2031-12-31"
		now = "2026-12-04"
	)
	oldLib := findings.UnifiedFinding{
		Dependency:  &findings.Dependency{Library: "bcprov-jdk18on", Version: "1.70", PQCReady: "no", PQCMinVersion: "1.79", PQCNote: "ML-KEM and ML-DSA final in 1.79"},
		QuantumRisk: findings.QRVulnerable,
	}
	readyLib := findings.UnifiedFinding{
		Dependency:  &findings.Dependency{Library: "bcprov-jdk18on", Version: "1.80", PQCReady: "yes"},
		QuantumRisk: findings.QRSafe,
	}
	unknownLib := findings.UnifiedFinding{
		Dependency:  &findings.Dependency{Library: "somecrypto", PQCReady: "unknown"},
		QuantumRisk: findings.QRResistant,
	}
	keyfileCert := algFinding("RSA-2048", "signature", 2048, findings.QRVulnerable, "deferred")
	keyfileCert.RawIdentifier = `certificate cn="localhost" issuer="localhost" not-before=2026-01-01 not-after=2027-01-01`
	keyfileSig := algFinding("SHA256-RSA", "signature", 0, findings.QRVulnerable, "deferred")
	keyfileSig.RawIdentifier = `certificate-signature cn="svc" issuer="Corp CA"`
	pqCert := algFinding("ML-DSA-65", "signature", 0, findings.QRSafe, "")
	pqCert.RawIdentifier = `certificate cn="localhost" issuer="localhost" not-before=2026-01-01 not-after=2027-01-01`
	codePin := findings.UnifiedFinding{RawIdentifier: findings.RuleJavaSSLContextMaxVersion, SourceEngine: "astgrep"}
	pure768OnEndpoint := tlsEndpointFinding("MLKEM768", "key-exchange", "kex:MLKEM768|example.gov:443", findings.QRSafe, "")

	cases := []struct {
		name string
		f    findings.UnifiedFinding
		want ruleWant
	}{
		// Action 2 — TLS version.
		{"TLSv1.2 protocol", algFinding("TLSv1.2", "protocol", 0, findings.QRVulnerable, "immediate"), ruleWant{"nsa-action2-tls-below-1.3", tls, false}},
		{"TLSv1.1 deprecated", algFinding("TLSv1.1", "protocol", 0, findings.QRDeprecated, ""), ruleWant{"nsa-action2-tls-below-1.3", now, false}},
		{"TLS_1.2_Fallback", tlsEndpointFinding("TLS_1.2_Fallback", "key-exchange", "tls12-fallback:TLS_RSA_WITH_AES_128_GCM_SHA256|example.gov:443", findings.QRVulnerable, "immediate"), ruleWant{"nsa-action2-tls-below-1.3", tls, false}},
		{"TLS 1.2 session on endpoint", tlsEndpointFinding("RSA", "key-exchange", "key-exchange:RSA|TLS_RSA_WITH_AES_128_GCM_SHA256|example.gov:443", findings.QRVulnerable, "immediate"), ruleWant{"nsa-action2-tls-below-1.3", tls, false}},
		{"config TLS pin note", noteFinding(findings.AgilityNoteTLSPinned + "ssl_protocols=TLSv1.2"), ruleWant{"nsa-action2-tls-below-1.3", tls, false}},
		{"code TLS pin", codePin, ruleWant{"nsa-action2-tls-below-1.3", tls, false}},
		{"TLSv1.3", algFinding("TLSv1.3", "protocol", 0, findings.QRResistant, ""), ruleWant{}},
		// Action 2 — negotiated group.
		{"endpoint classical group", tlsEndpointFinding("ECDHE", "key-exchange", "kex:ECDHE|example.gov:443", findings.QRVulnerable, "immediate"), ruleWant{"nsa-action2-classical-key-exchange", ke, false}},
		{"no-hybrid kex note", noteFinding(findings.AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519:prime256v1"), ruleWant{"nsa-action2-no-pq-key-exchange", ke, false}},
		{"endpoint X25519MLKEM768 (transitional, warn)", tlsEndpointFinding("X25519MLKEM768", "key-exchange", "kex:X25519MLKEM768|example.gov:443", findings.QRSafe, ""), ruleWant{"nsa-action2-pq-group-below-cnsa", ke, true}},
		{"endpoint SecP256r1MLKEM768 (warn)", tlsEndpointFinding("SecP256r1MLKEM768", "key-exchange", "kex:SecP256r1MLKEM768|example.gov:443", findings.QRSafe, ""), ruleWant{"nsa-action2-pq-group-below-cnsa", ke, true}},
		{"endpoint pure MLKEM768 (warn)", pure768OnEndpoint, ruleWant{"nsa-action2-pq-group-below-cnsa", ke, true}},
		{"configured X25519MLKEM768 (warn)", algFinding("X25519MLKEM768", "kem", 0, findings.QRSafe, ""), ruleWant{"nsa-action2-pq-group-below-cnsa", ke, true}},
		{"endpoint SecP384r1MLKEM1024", tlsEndpointFinding("SecP384r1MLKEM1024", "key-exchange", "kex:SecP384r1MLKEM1024|example.gov:443", findings.QRSafe, ""), ruleWant{}},
		{"endpoint MLKEM1024", tlsEndpointFinding("MLKEM1024", "key-exchange", "kex:MLKEM1024|example.gov:443", findings.QRSafe, ""), ruleWant{}},
		{"library ML-KEM-768 (not a TLS setting)", algFinding("ML-KEM-768", "kem", 0, findings.QRSafe, ""), ruleWant{}},
		// Action 3 — CA / root of trust.
		{"intermediate CA key", tlsEndpointFinding("RSA", "signature", "cert:RSA|example.gov:443|chain=1|role=intermediate|notAfter=2031-01-01", findings.QRVulnerable, "deferred"), ruleWant{"nsa-action3-classical-ca", sig, false}},
		{"root CA key", tlsEndpointFinding("ECDSA", "signature", "cert:ECDSA|example.gov:443|chain=2|role=root", findings.QRVulnerable, "deferred"), ruleWant{"nsa-action3-classical-ca", sig, false}},
		{"issuer signature (probe)", tlsEndpointFinding("SHA256-RSA", "digital-signature", "cert-sig:SHA256-RSA|example.gov:443|chain=0|role=leaf", findings.QRVulnerable, "deferred"), ruleWant{"nsa-action3-classical-ca", sig, false}},
		{"issuer signature (file)", keyfileSig, ruleWant{"nsa-action3-classical-ca", sig, false}},
		{"issuer signature ML-DSA", tlsEndpointFinding("ML-DSA-87", "digital-signature", "cert-sig:ML-DSA-87|example.gov:443|chain=0|role=leaf", findings.QRSafe, ""), ruleWant{}},
		// Action 4 — reissue certificates.
		{"leaf key (probe)", tlsEndpointFinding("ECDSA", "signature", "cert:ECDSA|example.gov:443|chain=0|role=leaf|notAfter=2027-03-01", findings.QRVulnerable, "deferred"), ruleWant{"nsa-action4-reissue-certificate", sig, false}},
		{"certificate file", keyfileCert, ruleWant{"nsa-action4-reissue-certificate", sig, false}},
		{"ML-DSA certificate file", pqCert, ruleWant{}},
		// Action 5 — vendor updates.
		{"library below PQC release", oldLib, ruleWant{"nsa-action5-library-not-pqc-ready", ke, false}},
		{"library PQC-ready", readyLib, ruleWant{}},
		{"library readiness unknown", unknownLib, ruleWant{}},
		// Action 1 — everything else quantum-vulnerable is an inventory item.
		{"ECDH in code", algFinding("ECDH", "key-agree", 0, findings.QRVulnerable, "immediate"), ruleWant{"nsa-action1-inventory-item", ke, true}},
		{"ECDSA in code", algFinding("ECDSA", "signature", 0, findings.QRVulnerable, "deferred"), ruleWant{"nsa-action1-inventory-item", sig, true}},
		{"handshake signature on endpoint", tlsEndpointFinding("RSA", "signature", "signature:RSA|TLS_AES_128_GCM_SHA256|example.gov:443", findings.QRVulnerable, "deferred"), ruleWant{"nsa-action1-inventory-item", sig, true}},
		{"vulnerable dependency, readiness unknown", depFinding("libold", findings.QRVulnerable, ""), ruleWant{"nsa-action1-inventory-item", ke, true}},
		// Not the advisory's subject.
		{"MD5", algFinding("MD5", "hash", 0, findings.QRDeprecated, ""), ruleWant{}},
		{"AES-128", algFinding("AES-128-GCM", "symmetric", 128, findings.QRWeakened, ""), ruleWant{}},
		{"ML-DSA-65", algFinding("ML-DSA-65", "signature", 0, findings.QRSafe, ""), ruleWant{}},
		{"SLH-DSA", algFinding("SLH-DSA-SHA2-128s", "signature", 0, findings.QRSafe, ""), ruleWant{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The padding is a classified, compliant finding: without one,
			// algorithm-less notes alone are not inventory evidence.
			checkSingle(t, "nsa-pqc-immediate-actions", tc.f, tc.want,
				algFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant, ""))
		})
	}
}

// TestNSAActions_MessagesNameActionAndFix: every violation says which of the
// six actions it belongs to and gives a concrete fix.
func TestNSAActions_MessagesNameActionAndFix(t *testing.T) {
	oldLib := findings.UnifiedFinding{
		Dependency:  &findings.Dependency{Library: "openssl", Version: "3.0.2", PQCReady: "no", PQCMinVersion: "3.5.0"},
		QuantumRisk: findings.QRVulnerable,
	}
	ff := []findings.UnifiedFinding{
		algFinding("TLSv1.2", "protocol", 0, findings.QRVulnerable, "immediate"),
		tlsEndpointFinding("ECDHE", "key-exchange", "kex:ECDHE|example.gov:443", findings.QRVulnerable, "immediate"),
		tlsEndpointFinding("X25519MLKEM768", "key-exchange", "kex:X25519MLKEM768|example.gov:443", findings.QRSafe, ""),
		tlsEndpointFinding("RSA", "signature", "cert:RSA|example.gov:443|chain=1|role=intermediate", findings.QRVulnerable, "deferred"),
		tlsEndpointFinding("RSA", "signature", "cert:RSA|example.gov:443|chain=0|role=leaf", findings.QRVulnerable, "deferred"),
		oldLib,
		algFinding("ECDSA", "signature", 0, findings.QRVulnerable, "deferred"),
	}
	want := map[string]struct{ action, fix string }{
		"nsa-action2-tls-below-1.3":          {"Action 2", "TLS 1.3"},
		"nsa-action2-classical-key-exchange": {"Action 2", "X25519MLKEM768"},
		"nsa-action2-pq-group-below-cnsa":    {"Action 2", "SecP384r1MLKEM1024"},
		"nsa-action3-classical-ca":           {"Action 3", "PQC-capable CA"},
		"nsa-action4-reissue-certificate":    {"Action 4", "Reissue"},
		"nsa-action5-library-not-pqc-ready":  {"Action 5", "3.5.0"},
		"nsa-action1-inventory-item":         {"Action 1", "ML-DSA"},
	}
	vs := nsaPQCActionsFramework{}.Evaluate(ff)
	seen := map[string]bool{}
	for _, v := range vs {
		w, ok := want[v.Rule]
		if !ok {
			t.Errorf("unexpected rule %q", v.Rule)
			continue
		}
		seen[v.Rule] = true
		if !strings.HasPrefix(v.Message, w.action+" (") {
			t.Errorf("%s: message does not start with %q: %s", v.Rule, w.action, v.Message)
		}
		if !strings.Contains(v.Remediation, w.fix) {
			t.Errorf("%s: remediation does not name %q: %s", v.Rule, w.fix, v.Remediation)
		}
	}
	for rule := range want {
		if !seen[rule] {
			t.Errorf("rule %q did not fire; got %s", rule, xfRules(vs))
		}
	}
}

func TestNSAActions_Inventory(t *testing.T) {
	setClock(t, 2026, time.December, 4)
	fw := nsaPQCActionsFramework{}

	for name, ff := range map[string][]findings.UnifiedFinding{
		"no findings":           nil,
		"unclassified findings": {algFinding("AES", "symmetric", 0, findings.QRUnknown, ""), algFinding("TLS", "protocol", 0, "", "")},
	} {
		vs := fw.Evaluate(ff)
		if len(vs) != 1 || vs[0].Rule != "nsa-action1-no-inventory-evidence" || !vs[0].IsBlocking() || vs[0].Deadline != "2026-12-04" {
			t.Errorf("%s: got %+v, want one blocking nsa-action1-no-inventory-evidence due today", name, vs)
		}
	}

	// A classified, fully post-quantum inventory passes with nothing to report.
	clean := []findings.UnifiedFinding{
		algFinding("AES-256-GCM", "symmetric", 256, findings.QRResistant, ""),
		tlsEndpointFinding("SecP384r1MLKEM1024", "key-exchange", "kex:SecP384r1MLKEM1024|example.gov:443", findings.QRSafe, ""),
		tlsEndpointFinding("ML-DSA-87", "signature", "cert:ML-DSA-87|example.gov:443|chain=0|role=leaf", findings.QRSafe, ""),
	}
	if vs := fw.Evaluate(clean); vs != nil {
		t.Errorf("clean inventory: want nil, got %s", xfRules(vs))
	}
}

// TestNSAActions_NegotiatedGroupStampIgnored: tls-probe stamps the session's
// group on every finding of the connection. A certificate or cipher finding
// carrying NegotiatedGroupName "X25519MLKEM768" is not a key-exchange finding
// and must not get the group advisory.
func TestNSAActions_NegotiatedGroupStampIgnored(t *testing.T) {
	aes := tlsEndpointFinding("AES", "symmetric", "symmetric:AES|TLS_AES_256_GCM_SHA384|example.gov:443", findings.QRResistant, "")
	aes.NegotiatedGroupName = "X25519MLKEM768"
	cert := tlsEndpointFinding("ML-DSA-65", "signature", "cert:ML-DSA-65|example.gov:443|chain=0|role=leaf", findings.QRSafe, "")
	cert.NegotiatedGroupName = "X25519MLKEM768"
	if vs := (nsaPQCActionsFramework{}).Evaluate([]findings.UnifiedFinding{aes, cert}); vs != nil {
		t.Errorf("want nil, got %s", xfRules(vs))
	}
}

func TestNSAActions_AliasesAndMetadata(t *testing.T) {
	for _, alias := range []string{"nsa-pqc-immediate-actions", "nsa-immediate-actions", "nsa-pqc-actions"} {
		fw, ok := Get(alias)
		if !ok || fw.ID() != "nsa-pqc-immediate-actions" {
			t.Errorf("Get(%q) did not resolve to nsa-pqc-immediate-actions", alias)
		}
	}
	fw := nsaPQCActionsFramework{}
	// Known from secondary sources only: must be labelled as reported.
	if !strings.Contains(fw.Description(), "reported") {
		t.Errorf("Description() must mark the advisory as reported: %q", fw.Description())
	}
	dates := map[string]bool{}
	for _, d := range fw.Deadlines() {
		dates[d.Date] = true
	}
	for _, d := range []string{"2026-12-02", "2027-01-01", "2030-01-02", "2030-12-31", "2031-12-31"} {
		if !dates[d] {
			t.Errorf("Deadlines() is missing %s", d)
		}
	}
	var algos []string
	for _, a := range fw.ApprovedAlgos() {
		algos = append(algos, a.Algorithm)
	}
	all := strings.Join(algos, "; ")
	for _, token := range []string{"ML-KEM-1024", "SecP384r1MLKEM1024", "X25519MLKEM768", "ML-DSA-87", "LMS", "XMSS", "AES-256", "SHA-384"} {
		if !strings.Contains(all, token) {
			t.Errorf("ApprovedAlgos() does not list %q", token)
		}
	}
}

// TestNSAActions_LibraryReadinessFromAnnotation runs dependency findings
// through quantum.AnnotateAgility — the step that fills Dependency.PQCReady in
// a real scan — so Action 5 is tested against the values the readiness table
// really produces, not hand-written ones.
func TestNSAActions_LibraryReadinessFromAnnotation(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Dependency: &findings.Dependency{Library: "openssl", Version: "3.0.2"}, QuantumRisk: findings.QRVulnerable},
		{Dependency: &findings.Dependency{Library: "openssl", Version: "3.5.0"}, QuantumRisk: findings.QRSafe},
	}
	quantum.AnnotateAgility(ff)
	if got := ff[0].Dependency.PQCReady; got != quantum.PQCReadyNo {
		t.Fatalf("openssl 3.0.2: PQCReady = %q, want %q", got, quantum.PQCReadyNo)
	}

	vs := nsaPQCActionsFramework{}.Evaluate(ff)
	if len(vs) != 1 {
		t.Fatalf("want one violation (openssl 3.0.2), got %s", xfRules(vs))
	}
	v := vs[0]
	if v.Rule != "nsa-action5-library-not-pqc-ready" || !v.IsBlocking() || v.Algorithm != "openssl" {
		t.Errorf("got %+v, want a blocking nsa-action5-library-not-pqc-ready for openssl", v)
	}
	if !strings.Contains(v.Message, "openssl 3.0.2") || !strings.Contains(v.Remediation, "3.5.0") {
		t.Errorf("message/remediation must name the installed and the required version: %q / %q", v.Message, v.Remediation)
	}
}
