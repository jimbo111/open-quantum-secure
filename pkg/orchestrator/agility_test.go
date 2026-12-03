package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/configscanner"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// TestAgility_Pipeline runs the real pipeline over a small fixture — real
// config-scanner on an nginx.conf and an sshd_config, mock source and SCA
// engines for the code and dependency layers — and checks the per-finding
// agility annotations and the report computed from the final findings.
func TestAgility_Pipeline(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) string {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("deploy/nginx.conf", `server {
    listen 443 ssl;
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve X25519:prime256v1;
}
`)
	write("deploy/sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	auth := write("src/Auth.java", "class Auth {}\n")
	sign := write("src/Sign.java", "class Sign {}\n")
	pom := write("pom.xml", "<project/>\n")

	source := &mockEngine{name: "astgrep", tier: engines.Tier1Pattern, available: true, results: []findings.UnifiedFinding{
		{Location: loc(auth, 10), Algorithm: alg("RSA", "pke", 2048), SourceEngine: "astgrep", RawIdentifier: "crypto-java-cipher",
			AlgorithmSource: findings.AlgSourceHardcoded},
		{Location: loc(auth, 22), Algorithm: alg("RSA", "signature", 0), SourceEngine: "astgrep", RawIdentifier: "crypto-java-signature",
			AlgorithmSource: findings.AlgSourceHardcoded},
		{Location: loc(sign, 7), SourceEngine: "astgrep", RawIdentifier: "crypto-java-signature",
			AlgorithmSource: findings.AlgSourceVariable},
	}}
	// A second source engine sees the same call site but states no source:
	// the merged finding must keep "hardcoded".
	second := &mockEngine{name: "semgrep", tier: engines.Tier1Pattern, available: true, results: []findings.UnifiedFinding{
		{Location: loc(auth, 10), Algorithm: alg("RSA", "pke", 0), SourceEngine: "semgrep", RawIdentifier: "java-rsa"},
	}}
	sca := &mockEngine{name: "syft", tier: engines.Tier1Pattern, available: true, results: []findings.UnifiedFinding{
		{Location: loc(pom, 0), SourceEngine: "syft", RawIdentifier: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar",
			Dependency: &findings.Dependency{Library: "org.bouncycastle:bcprov-jdk18on", Version: "1.78"}},
		{Location: loc(pom, 0), SourceEngine: "syft", RawIdentifier: "pkg:golang/stdlib@1.25.0",
			Dependency: &findings.Dependency{Library: "stdlib", Version: "1.25.0"}},
	}}

	o := New(second, source, sca, configscanner.New())
	ff, impactResult, err := o.ScanWithImpact(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull, NoSuppress: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	// --- per-finding annotations ---
	sources := map[string]string{}
	var bc, stdlib *findings.Dependency
	notes := 0
	for i := range ff {
		f := &ff[i]
		if f.AlgorithmSource == "" {
			t.Errorf("finding without algorithmSource: %s %s:%d", f.SourceEngine, f.Location.File, f.Location.Line)
		}
		rel, _ := filepath.Rel(dir, f.Location.File)
		if f.Algorithm != nil {
			sources[filepath.ToSlash(rel)+":"+f.Algorithm.Name] = f.AlgorithmSource
		}
		if f.IsAgilityNote() {
			notes++
		}
		if f.Dependency != nil {
			switch f.Dependency.Library {
			case "org.bouncycastle:bcprov-jdk18on":
				bc = f.Dependency
				if !strings.Contains(f.Recommendation, ">= 1.79") {
					t.Errorf("bcprov 1.78 needs an upgrade recommendation, got %q", f.Recommendation)
				}
			case "stdlib":
				stdlib = f.Dependency
			}
			if f.AlgorithmSource != findings.AlgSourceLibraryDefault {
				t.Errorf("dependency %s: source %q, want library-default", f.Dependency.Library, f.AlgorithmSource)
			}
		}
	}
	if got := sources["src/Auth.java:RSA"]; got != findings.AlgSourceHardcoded {
		t.Errorf("merged RSA call site: source %q, want hardcoded (sources: %v)", got, sources)
	}
	if got := sources["deploy/nginx.conf:X25519"]; got != findings.AlgSourceConfig {
		t.Errorf("nginx curve: source %q, want config (sources: %v)", got, sources)
	}
	if bc == nil || bc.PQCReady != quantum.PQCReadyNo || bc.PQCMinVersion != "1.79" {
		t.Errorf("bcprov readiness = %+v", bc)
	}
	if stdlib == nil || stdlib.PQCReady != quantum.PQCReadyYes {
		t.Errorf("go stdlib readiness = %+v", stdlib)
	}
	if notes != 2 {
		t.Errorf("want 2 agility notes (TLS 1.2 pin, classical curve list), got %d", notes)
	}

	// --- report ---
	r := quantum.ComputeAgility(ff, impactResult, []string{"semgrep", "astgrep", "syft", "config-scanner"}, dir)
	score := func(id string) int {
		t.Helper()
		d := r.Dimension(id)
		if d == nil || !d.Assessed || d.Score == nil {
			t.Fatalf("dimension %s not assessed: %+v", id, d)
		}
		return *d.Score
	}
	// Sites: Auth.java:10, Auth.java:22 hardcoded; Sign.java:7 variable;
	// nginx.conf:3, nginx.conf:4, sshd_config:1 config -> 4 of 6.
	if got := score(quantum.AgilityDimIndirection); got != 67 {
		t.Errorf("indirection = %d, want 67 (%v)", got, r.Dimension(quantum.AgilityDimIndirection).Counts)
	}
	// Negotiation points: nginx TLS pin, nginx classical curves, sshd hybrid -> 1 of 3.
	if got := score(quantum.AgilityDimNegotiation); got != 33 {
		t.Errorf("negotiation = %d, want 33 (%v)", got, r.Dimension(quantum.AgilityDimNegotiation).Counts)
	}
	if got := score(quantum.AgilityDimLibraries); got != 50 {
		t.Errorf("libraries = %d, want 50", got)
	}
	if d := r.Dimension(quantum.AgilityDimSize); d.Assessed || d.Score != nil || d.Reason == "" {
		t.Errorf("size headroom must be 'not assessed' with a reason, got %+v", d)
	}
	if got := score(quantum.AgilityDimCoverage); got != 60 {
		t.Errorf("coverage = %d, want 60 (code, dependencies, config)", got)
	}
	// Mean of the four assessed dimensions: (67 + 33 + 50 + 60) / 4.
	if !r.Assessed || r.Score == nil || *r.Score != 53 || r.Grade != "C" {
		t.Errorf("overall = %v %q, want 53 C", r.Score, r.Grade)
	}

	var actions []string
	for _, a := range r.Actions {
		actions = append(actions, a.Action)
	}
	joined := strings.Join(actions, "\n")
	for _, want := range []string{
		"Upgrade Bouncy Castle (bcprov) 1.78 to >= 1.79",
		"Enable TLS 1.3 at deploy/nginx.conf:3 (ssl_protocols=TLSv1.2)",
		"Add X25519MLKEM768 as the first entry of ssl_ecdh_curve at deploy/nginx.conf:4",
		"Replace 2 hardcoded RSA call sites in src/Auth.java",
		"--tls-targets",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("actions missing %q:\n%s", want, joined)
		}
	}
	if len(actions) > 5 {
		t.Errorf("want at most 5 actions, got %d", len(actions))
	}
	if !strings.HasPrefix(actions[0], "Upgrade Bouncy Castle") {
		t.Errorf("library upgrade should lead, got %q", actions[0])
	}
}

func TestDedupe_KeepsMostSpecificAlgorithmSource(t *testing.T) {
	all := []findings.UnifiedFinding{
		{Location: loc("/repo/a.go", 3), Algorithm: alg("RSA", "pke", 0), SourceEngine: "semgrep"},
		{Location: loc("/repo/a.go", 3), Algorithm: alg("RSA", "pke", 0), SourceEngine: "astgrep", AlgorithmSource: findings.AlgSourceHardcoded},
		{Location: loc("/repo/a.go", 3), Algorithm: alg("RSA", "pke", 0), SourceEngine: "other", AlgorithmSource: findings.AlgSourceUnknown},
	}
	got := dedupe(all)
	if len(got) != 1 || got[0].AlgorithmSource != findings.AlgSourceHardcoded {
		t.Fatalf("merged source = %+v, want one finding with hardcoded", got)
	}
}
