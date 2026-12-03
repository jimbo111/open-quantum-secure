package quantum

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
)

func agFinding(engine, file string, line int, alg, prim string, risk findings.QuantumRisk, source string) findings.UnifiedFinding {
	f := findings.UnifiedFinding{
		Location:        findings.Location{File: file, Line: line},
		SourceEngine:    engine,
		QuantumRisk:     risk,
		AlgorithmSource: source,
	}
	if alg != "" {
		f.Algorithm = &findings.Algorithm{Name: alg, Primitive: prim}
	}
	return f
}

func dimScore(t *testing.T, r *AgilityReport, id string) int {
	t.Helper()
	d := r.Dimension(id)
	if d == nil || !d.Assessed || d.Score == nil {
		t.Fatalf("dimension %s not assessed: %+v", id, d)
	}
	return *d.Score
}

func assertNotAssessed(t *testing.T, r *AgilityReport, id string) {
	t.Helper()
	d := r.Dimension(id)
	if d == nil {
		t.Fatalf("dimension %s missing", id)
	}
	if d.Assessed || d.Score != nil {
		t.Errorf("dimension %s must not be assessed, got score %v", id, d.Score)
	}
	if d.Reason == "" {
		t.Errorf("dimension %s: a not-assessed dimension must say why", id)
	}
}

func TestComputeAgility_EmptyScanIsNotAssessed(t *testing.T) {
	r := ComputeAgility(nil, nil, []string{"astgrep", "config-scanner"}, "/repo")
	if r.Assessed || r.Score != nil || r.Grade != "" {
		t.Fatalf("no findings: overall must be not assessed, got %+v", r)
	}
	for _, id := range []string{AgilityDimIndirection, AgilityDimNegotiation, AgilityDimLibraries, AgilityDimSize} {
		assertNotAssessed(t, r, id)
	}
	// Coverage is always known, but alone it does not make a score.
	if got := dimScore(t, r, AgilityDimCoverage); got != 40 {
		t.Errorf("coverage = %d, want 40 (code + config of five layers)", got)
	}
	if len(r.Dimensions) != 5 {
		t.Errorf("want 5 dimensions, got %d", len(r.Dimensions))
	}
}

func TestComputeAgility_Indirection(t *testing.T) {
	ff := []findings.UnifiedFinding{
		agFinding("astgrep", "/repo/src/a.java", 10, "RSA", "pke", findings.QRVulnerable, findings.AlgSourceHardcoded),
		agFinding("astgrep", "/repo/src/a.java", 20, "RSA-2048", "signature", findings.QRVulnerable, findings.AlgSourceHardcoded),
		agFinding("astgrep", "/repo/src/b.java", 5, "AES-256-GCM", "symmetric", findings.QRResistant, findings.AlgSourceHardcoded),
		agFinding("astgrep", "/repo/src/b.java", 9, "", "", "", findings.AlgSourceVariable),
		// Two atoms of one config line are one site.
		agFinding("config-scanner", "/repo/nginx.conf", 3, "ECDHE", "key-exchange", findings.QRVulnerable, findings.AlgSourceConfig),
		agFinding("config-scanner", "/repo/nginx.conf", 3, "AES-128-GCM", "symmetric", findings.QRWeakened, findings.AlgSourceConfig),
		// Not call sites: key material, binaries, network, dependencies, tests.
		agFinding("keyfile", "/repo/server.key", 1, "RSA-2048", "asymmetric", findings.QRVulnerable, findings.AlgSourceConfig),
		agFinding("tls-probe", "(tls-probe)/h:443#kex", 0, "ECDHE", "key-exchange", findings.QRVulnerable, findings.AlgSourceNegotiated),
		{Location: findings.Location{File: "/repo/app", ArtifactType: "go-binary"}, SourceEngine: "binary-scanner",
			Algorithm: &findings.Algorithm{Name: "RSA"}, QuantumRisk: findings.QRVulnerable, AlgorithmSource: findings.AlgSourceUnknown},
		func() findings.UnifiedFinding {
			f := agFinding("astgrep", "/repo/src/a_test.go", 4, "RSA", "pke", findings.QRVulnerable, findings.AlgSourceHardcoded)
			f.TestFile = true
			return f
		}(),
	}
	ff[0].TargetAlgorithm = "ML-KEM-768"
	ff[1].TargetAlgorithm = "ML-DSA-65"
	r := ComputeAgility(ff, nil, []string{"astgrep", "config-scanner", "keyfile"}, "/repo")

	d := r.Dimension(AgilityDimIndirection)
	want := map[string]int{"sites": 5, "hardcoded": 3, "hardcodedQuantumVulnerable": 2, "variable": 1, "config": 1}
	for k, v := range want {
		if d.Counts[k] != v {
			t.Errorf("counts[%s] = %d, want %d", k, d.Counts[k], v)
		}
	}
	if got := dimScore(t, r, AgilityDimIndirection); got != 40 {
		t.Errorf("indirection score = %d, want 40 (2 of 5 sites)", got)
	}
	if len(d.Evidence) != 2 || d.Evidence[0] != "src/a.java:10 RSA (hardcoded)" {
		t.Errorf("evidence = %q", d.Evidence)
	}

	var action *AgilityAction
	for i := range r.Actions {
		if r.Actions[i].Dimension == AgilityDimIndirection {
			action = &r.Actions[i]
			break
		}
	}
	if action == nil {
		t.Fatalf("no indirection action in %+v", r.Actions)
	}
	if !strings.HasPrefix(action.Action, "Replace 2 hardcoded RSA call sites in src/a.java") ||
		!strings.Contains(action.Action, "ML-KEM-768 / ML-DSA-65") || action.Count != 2 {
		t.Errorf("unexpected action: %+v", action)
	}
}

func TestComputeAgility_Negotiation(t *testing.T) {
	hybridKex := agFinding("tls-probe", "(tls-probe)/pq.example:443#kex", 0, "X25519MLKEM768", "key-exchange", findings.QRSafe, findings.AlgSourceNegotiated)
	hybridKex.PQCPresent = true
	fallbackKex := agFinding("tls-probe", "(tls-probe)/mixed.example:443#kex", 0, "X25519MLKEM768", "key-exchange", findings.QRSafe, findings.AlgSourceNegotiated)
	fallbackKex.PQCPresent = true
	fallback := agFinding("tls-probe", "(tls-probe)/mixed.example:443#tls12-fallback", 0, "TLS 1.2 fallback", "key-exchange", findings.QRVulnerable, findings.AlgSourceNegotiated)
	sshPQ := agFinding("ssh-probe", "(ssh-probe)/git.example:22#kex", 0, "mlkem768x25519-sha256", "kex", findings.QRSafe, findings.AlgSourceNegotiated)
	sshPQ.PQCPresent = true

	ff := []findings.UnifiedFinding{
		hybridKex,
		agFinding("tls-probe", "(tls-probe)/pq.example:443#sig", 0, "ECDSA", "signature", findings.QRVulnerable, findings.AlgSourceNegotiated),
		fallbackKex, fallback,
		agFinding("tls-probe", "(tls-probe)/old.example:443#kex", 0, "ECDHE", "key-exchange", findings.QRVulnerable, findings.AlgSourceNegotiated),
		sshPQ,
		agFinding("ssh-probe", "(ssh-probe)/git.example:22#kex", 0, "curve25519-sha256", "kex", findings.QRVulnerable, findings.AlgSourceNegotiated),
		// Certificate-only observations are not negotiation points.
		agFinding("ct-lookup", "(ct-lookup)/crt.example#cert", 0, "RSA-2048", "signature", findings.QRVulnerable, findings.AlgSourceUnknown),
		// Config: one classical-only list, one hybrid list, one TLS 1.2 pin.
		{Location: findings.Location{File: "/repo/nginx.conf", Line: 7}, SourceEngine: "config-scanner",
			RawIdentifier: AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519:prime256v1"},
		agFinding("config-scanner", "/repo/nginx.conf", 7, "X25519", "key-exchange", findings.QRVulnerable, findings.AlgSourceConfig),
		agFinding("config-scanner", "/repo/edge.conf", 4, "X25519MLKEM768", "kem", findings.QRSafe, findings.AlgSourceConfig),
		agFinding("config-scanner", "/repo/edge.conf", 4, "X25519", "key-exchange", findings.QRVulnerable, findings.AlgSourceConfig),
		{Location: findings.Location{File: "/repo/legacy.conf", Line: 2}, SourceEngine: "config-scanner",
			RawIdentifier: AgilityNoteTLSPinned + "ssl_protocols=TLSv1.2"},
		// Code: TLS capped in Go, classical-only CurvePreferences.
		{Location: findings.Location{File: "/repo/srv/main.go", Line: 30}, SourceEngine: "astgrep",
			RawIdentifier: findings.RuleGoTLSMaxVersion},
		func() findings.UnifiedFinding {
			f := agFinding("astgrep", "/repo/srv/tls.go", 12, "X25519", "key-agree", findings.QRVulnerable, findings.AlgSourceHardcoded)
			f.RawIdentifier = findings.RuleGoTLSCurvePreferences
			return f
		}(),
	}
	r := ComputeAgility(ff, nil, []string{"tls-probe", "ssh-probe", "config-scanner", "astgrep"}, "/repo")
	d := r.Dimension(AgilityDimNegotiation)
	want := map[string]int{"negotiationPoints": 9, "hybrid": 4, "classicalOnly": 3, "tls13Disabled": 2, "hybridWithTLS12": 1}
	for k, v := range want {
		if d.Counts[k] != v {
			t.Errorf("counts[%s] = %d, want %d (%v)", k, d.Counts[k], v, d.Counts)
		}
	}
	// 3 full hybrid points + 0.5 for the TLS 1.2 fallback endpoint, of 9.
	if got := dimScore(t, r, AgilityDimNegotiation); got != 39 {
		t.Errorf("negotiation score = %d, want 39", got)
	}
	joined := ""
	for _, a := range r.Actions {
		joined += a.Action + "\n"
	}
	// TLS 1.3 caps outrank missing hybrid groups (a group cannot help
	// without TLS 1.3) and take both per-dimension slots.
	for _, wantAction := range []string{
		"Enable TLS 1.3 at legacy.conf:2 (ssl_protocols=TLSv1.2)",
		"Enable TLS 1.3 at srv/main.go:30 (maximum TLS version set in code)",
	} {
		if !strings.Contains(joined, wantAction) {
			t.Errorf("actions missing %q:\n%s", wantAction, joined)
		}
	}
	n := 0
	for _, a := range r.Actions {
		if a.Dimension == AgilityDimNegotiation {
			n++
		}
	}
	if n > agilityMaxPerDimension || len(r.Actions) > agilityMaxActions {
		t.Errorf("action caps exceeded: %d negotiation, %d total", n, len(r.Actions))
	}
}

func TestComputeAgility_NegotiationActions(t *testing.T) {
	tests := []struct {
		name string
		f    findings.UnifiedFinding
		want string
	}{
		{"nginx curves", findings.UnifiedFinding{Location: findings.Location{File: "/repo/nginx.conf", Line: 7}, SourceEngine: "config-scanner",
			RawIdentifier: AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519:prime256v1"},
			"Add X25519MLKEM768 as the first entry of ssl_ecdh_curve at nginx.conf:7"},
		{"sshd kex", findings.UnifiedFinding{Location: findings.Location{File: "/repo/sshd_config", Line: 3}, SourceEngine: "config-scanner",
			RawIdentifier: AgilityNoteNoHybridKex + "KexAlgorithms=curve25519-sha256"},
			"Add mlkem768x25519-sha256 as the first entry of KexAlgorithms at sshd_config:3"},
		{"classical tls endpoint", agFinding("tls-probe", "(tls-probe)/old.example:443#kex", 0, "ECDHE", "key-exchange", findings.QRVulnerable, ""),
			"Offer the hybrid key exchange X25519MLKEM768 (TLS 1.3) on old.example:443"},
		{"classical ssh endpoint", agFinding("ssh-probe", "(ssh-probe)/git.example:22#kex", 0, "curve25519-sha256", "kex", findings.QRVulnerable, ""),
			"Offer the hybrid key exchange mlkem768x25519-sha256 (OpenSSH >= 9.9) on git.example:22"},
	}
	for _, tt := range tests {
		r := ComputeAgility([]findings.UnifiedFinding{tt.f}, nil, nil, "/repo")
		if got := dimScore(t, r, AgilityDimNegotiation); got != 0 {
			t.Errorf("%s: score = %d, want 0", tt.name, got)
		}
		if len(r.Actions) == 0 || !strings.HasPrefix(r.Actions[0].Action, tt.want) {
			t.Errorf("%s: first action = %+v, want prefix %q", tt.name, r.Actions, tt.want)
		}
	}
}

func TestComputeAgility_Libraries(t *testing.T) {
	dep := func(lib, ver, ready, min, note string) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location:     findings.Location{File: "/repo/pom.xml"},
			SourceEngine: "cdxgen",
			Dependency:   &findings.Dependency{Library: lib, Version: ver, PQCReady: ready, PQCMinVersion: min, PQCNote: note},
		}
	}
	ff := []findings.UnifiedFinding{
		dep("org.bouncycastle:bcprov-jdk18on", "1.78", PQCReadyNo, "1.79", "upgrade Bouncy Castle (bcprov) 1.78 to >= 1.79: ML-KEM, ML-DSA and SLH-DSA"),
		dep("org.bouncycastle:bcprov-jdk18on", "1.78", PQCReadyNo, "1.79", "dup"), // same library@version counted once
		dep("stdlib", "1.25.0", PQCReadyYes, "1.24", "ok"),
		dep("OpenSSL", "", PQCReadyUnknown, "3.5.0", "version not determined"),
		dep("com.google.guava:guava", "33.0", "", "", ""),
	}
	r := ComputeAgility(ff, nil, []string{"cdxgen"}, "/repo")
	d := r.Dimension(AgilityDimLibraries)
	want := map[string]int{"dependencies": 4, "ready": 1, "notReady": 1, "unknown": 1, "notInTable": 1}
	for k, v := range want {
		if d.Counts[k] != v {
			t.Errorf("counts[%s] = %d, want %d", k, d.Counts[k], v)
		}
	}
	if got := dimScore(t, r, AgilityDimLibraries); got != 50 {
		t.Errorf("library score = %d, want 50", got)
	}
	if len(r.Actions) == 0 || r.Actions[0].Dimension != AgilityDimLibraries ||
		!strings.HasPrefix(r.Actions[0].Action, "Upgrade Bouncy Castle (bcprov) 1.78 to >= 1.79") {
		t.Errorf("library upgrade must be the first action, got %+v", r.Actions)
	}

	// Only unknown / unlisted libraries: nothing to score.
	r = ComputeAgility(ff[3:], nil, []string{"cdxgen"}, "/repo")
	assertNotAssessed(t, r, AgilityDimLibraries)
	if r.Assessed {
		t.Errorf("overall must not be assessed when only coverage is: %+v", r)
	}
}

func TestComputeAgility_SizeHeadroom(t *testing.T) {
	// Impact analysis ran but saw no fixed-size constraint: not assessed.
	r := ComputeAgility(nil, &impact.Result{ImpactZones: []impact.ImpactZone{{FindingKey: "k"}}}, nil, "/repo")
	assertNotAssessed(t, r, AgilityDimSize)

	res := &impact.Result{
		Constraints: []impact.ConstraintHit{
			{Type: "db-column", File: "/repo/db/schema.sql", Line: 4, MaxBytes: 512, EffectiveMax: 512},
			{Type: "buffer-alloc", File: "/repo/src/sign.go", Line: 20, MaxBytes: 8192, EffectiveMax: 8192},
		},
		ImpactZones: []impact.ImpactZone{{
			FindingKey: "k", FromAlgorithm: "ECDSA", ToAlgorithm: "ML-DSA-65",
			BrokenConstraints: []impact.ConstraintViolation{{
				ConstraintHit:  impact.ConstraintHit{Type: "db-column", File: "/repo/db/schema.sql", Line: 4, MaxBytes: 512, EffectiveMax: 512},
				Algorithm:      "ML-DSA-65",
				ProjectedBytes: 3309,
				Overflow:       2797,
			}},
		}},
	}
	r = ComputeAgility(nil, res, nil, "/repo")
	d := r.Dimension(AgilityDimSize)
	if got := dimScore(t, r, AgilityDimSize); got != 50 {
		t.Errorf("size score = %d, want 50", got)
	}
	if d.Counts["constraints"] != 2 || d.Counts["tooSmallForPQC"] != 1 {
		t.Errorf("counts = %v", d.Counts)
	}
	if len(d.Evidence) != 1 || !strings.Contains(d.Evidence[0], "db/schema.sql:4 db-column of 512 bytes, ML-DSA-65 needs 3309") {
		t.Errorf("evidence = %q", d.Evidence)
	}
	if !r.Assessed {
		t.Error("a size dimension alone makes the report assessed")
	}
}

func TestComputeAgility_OverallIsMeanOfAssessed(t *testing.T) {
	ff := []findings.UnifiedFinding{
		agFinding("astgrep", "/repo/a.go", 1, "RSA", "pke", findings.QRVulnerable, findings.AlgSourceHardcoded),
		agFinding("config-scanner", "/repo/app.yaml", 1, "RSA", "pke", findings.QRVulnerable, findings.AlgSourceConfig),
	}
	r := ComputeAgility(ff, nil, []string{"astgrep", "config-scanner", "cryptodeps", "binary-scanner"}, "/repo")
	// indirection 50, coverage 80 (network missing); the rest not assessed.
	if !r.Assessed || r.Score == nil || *r.Score != 65 || r.Grade != "C" {
		t.Fatalf("overall = %v grade %q, want 65 C", r.Score, r.Grade)
	}
	last := r.Actions[len(r.Actions)-1]
	if last.Dimension != AgilityDimCoverage || !strings.Contains(last.Action, "--tls-targets") {
		t.Errorf("coverage action should come last and name the missing layer: %+v", last)
	}
}

func TestAgilityCoverage_NetworkCountsOnlyWhenObserved(t *testing.T) {
	// tls-probe is always registered; without a finding it observed nothing.
	r := ComputeAgility(nil, nil, []string{"tls-probe", "astgrep"}, "")
	if r.Dimension(AgilityDimCoverage).Counts["network"] != 0 {
		t.Error("network layer must not count without network findings")
	}
	ff := []findings.UnifiedFinding{agFinding("tls-probe", "(tls-probe)/h:443#kex", 0, "ECDHE", "key-exchange", findings.QRVulnerable, "")}
	r = ComputeAgility(ff, nil, []string{"tls-probe", "astgrep"}, "")
	if r.Dimension(AgilityDimCoverage).Counts["network"] != 1 {
		t.Error("network layer must count once an endpoint was observed")
	}
}

func TestAgilityGrade(t *testing.T) {
	for score, want := range map[int]string{100: "A+", 95: "A+", 94: "A", 85: "A", 84: "B", 70: "B", 69: "C", 50: "C", 49: "D", 30: "D", 29: "F", 0: "F"} {
		if got := agilityGrade(score); got != want {
			t.Errorf("agilityGrade(%d) = %q, want %q", score, got, want)
		}
	}
}

func TestDefaultAlgorithmSource(t *testing.T) {
	a := &findings.Algorithm{Name: "RSA"}
	tests := []struct {
		name string
		f    findings.UnifiedFinding
		want string
	}{
		{"semgrep literal", findings.UnifiedFinding{SourceEngine: "semgrep", Algorithm: a, Location: findings.Location{File: "a.py"}}, findings.AlgSourceHardcoded},
		{"source engine on a config file", findings.UnifiedFinding{SourceEngine: "cryptoscan", Algorithm: a, Location: findings.Location{File: "app.YAML"}}, findings.AlgSourceConfig},
		{"source engine without algorithm", findings.UnifiedFinding{SourceEngine: "astgrep"}, findings.AlgSourceUnknown},
		{"config scanner", findings.UnifiedFinding{SourceEngine: "config-scanner", Algorithm: a}, findings.AlgSourceConfig},
		{"key file", findings.UnifiedFinding{SourceEngine: "keyfile", Algorithm: a}, findings.AlgSourceConfig},
		{"tls probe", findings.UnifiedFinding{SourceEngine: "tls-probe", Algorithm: a}, findings.AlgSourceNegotiated},
		{"ssh probe", findings.UnifiedFinding{SourceEngine: "ssh-probe", Algorithm: a}, findings.AlgSourceNegotiated},
		{"zeek", findings.UnifiedFinding{SourceEngine: "zeek-log", Algorithm: a}, findings.AlgSourceNegotiated},
		{"suricata", findings.UnifiedFinding{SourceEngine: "suricata-log", Algorithm: a}, findings.AlgSourceNegotiated},
		{"ct lookup", findings.UnifiedFinding{SourceEngine: "ct-lookup", Algorithm: a}, findings.AlgSourceUnknown},
		{"sca dependency", findings.UnifiedFinding{SourceEngine: "syft", Dependency: &findings.Dependency{Library: "x"}}, findings.AlgSourceLibraryDefault},
		{"binary dependency", findings.UnifiedFinding{SourceEngine: "binary-scanner", Dependency: &findings.Dependency{Library: "OpenSSL"}, Location: findings.Location{ArtifactType: "elf"}}, findings.AlgSourceLibraryDefault},
		{"binary symbol", findings.UnifiedFinding{SourceEngine: "binary-scanner", Algorithm: a, Location: findings.Location{ArtifactType: "elf"}}, findings.AlgSourceUnknown},
		{"agility note", findings.UnifiedFinding{SourceEngine: "config-scanner", RawIdentifier: AgilityNoteTLSPinned + "x=y"}, findings.AlgSourceConfig},
	}
	for _, tt := range tests {
		if got := DefaultAlgorithmSource(&tt.f); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestAnnotateAgility(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{SourceEngine: "syft", RawIdentifier: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar",
			Dependency: &findings.Dependency{Library: "org.bouncycastle:bcprov-jdk18on", Version: "1.78"}},
		{SourceEngine: "binary-scanner", Location: findings.Location{ArtifactType: "elf"},
			Dependency: &findings.Dependency{Library: "OpenSSL", Version: "3.5.1"}},
		{SourceEngine: "cdxgen", Dependency: &findings.Dependency{Library: "lodash", Version: "4.17.21"}},
		{SourceEngine: "astgrep", Algorithm: &findings.Algorithm{Name: "RSA"}, AlgorithmSource: findings.AlgSourceVariable},
	}
	AnnotateAgility(ff)
	if d := ff[0].Dependency; d.PQCReady != PQCReadyNo || d.PQCMinVersion != "1.79" || !strings.Contains(ff[0].Recommendation, ">= 1.79") {
		t.Errorf("bcprov 1.78: %+v rec=%q", d, ff[0].Recommendation)
	}
	if d := ff[1].Dependency; d.PQCReady != PQCReadyYes || ff[1].Recommendation != "" {
		t.Errorf("openssl 3.5.1: %+v rec=%q", d, ff[1].Recommendation)
	}
	if d := ff[2].Dependency; d.PQCReady != "" || d.PQCMinVersion != "" {
		t.Errorf("a library outside the table must get no verdict: %+v", d)
	}
	for i, want := range []string{findings.AlgSourceLibraryDefault, findings.AlgSourceLibraryDefault, findings.AlgSourceLibraryDefault, findings.AlgSourceVariable} {
		if ff[i].AlgorithmSource != want {
			t.Errorf("finding %d: source %q, want %q (an engine-set source must be kept)", i, ff[i].AlgorithmSource, want)
		}
	}
}

func TestQRSIgnoresAgilityNotes(t *testing.T) {
	base := []findings.UnifiedFinding{
		{Location: findings.Location{File: "nginx.conf", Line: 7}, Algorithm: &findings.Algorithm{Name: "X25519", Primitive: "key-exchange"},
			QuantumRisk: findings.QRVulnerable, Severity: findings.SevHigh, SourceEngine: "config-scanner"},
	}
	withNote := append(append([]findings.UnifiedFinding{}, base...), findings.UnifiedFinding{
		Location: findings.Location{File: "nginx.conf", Line: 7}, SourceEngine: "config-scanner", Severity: findings.SevLow,
		RawIdentifier: AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519",
	})
	if a, b := CalculateQRS(base), CalculateQRS(withNote); a.Score != b.Score {
		t.Errorf("an agility note changed the QRS: %d -> %d", a.Score, b.Score)
	}
}
