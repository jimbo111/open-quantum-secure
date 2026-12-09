package policy

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func ruleFinding(file string, alg findings.Algorithm) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:     findings.Location{File: file, Line: 3},
		Algorithm:    &alg,
		SourceEngine: "astgrep",
		QuantumRisk:  findings.QRVulnerable,
		Severity:     findings.SevCritical,
	}
}

func ruleIDs(res PolicyResult) []string {
	var out []string
	for _, v := range res.Violations {
		name := ""
		if v.Finding != nil && v.Finding.Algorithm != nil {
			name = v.Finding.Algorithm.Name
		}
		out = append(out, v.Rule+"|"+name+"|"+v.Finding.Location.File)
	}
	return out
}

func evalRules(t *testing.T, rules []Rule, ff []findings.UnifiedFinding, target string) PolicyResult {
	t.Helper()
	p := Policy{Rules: rules}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return Evaluate(p, ff, nil, ScanSummary{Target: target})
}

func TestRule_RSABelow3072(t *testing.T) {
	ff := []findings.UnifiedFinding{
		ruleFinding("/repo/a.go", findings.Algorithm{Name: "RSA-2048", Primitive: "pke", KeySize: 2048}),
		ruleFinding("/repo/b.go", findings.Algorithm{Name: "RSA-4096", Primitive: "pke", KeySize: 4096}),
		ruleFinding("/repo/c.go", findings.Algorithm{Name: "RSA", Primitive: "pke"}), // size unknown
		ruleFinding("/repo/d.go", findings.Algorithm{Name: "AES-128", Primitive: "symmetric", KeySize: 128}),
		ruleFinding("/repo/e.go", findings.Algorithm{Name: "RSA-3072", Primitive: "pke", KeySize: 3072}),
	}
	res := evalRules(t, []Rule{{
		ID:       "rsa-under-3072",
		Advisory: "NSA PP-26-4956",
		Match:    Match{Algorithm: []string{"RSA*"}, KeySizeBelow: 3072},
	}}, ff, "/repo")

	if res.Pass || len(res.Violations) != 1 {
		t.Fatalf("want exactly the RSA-2048 violation, got %v", ruleIDs(res))
	}
	v := res.Violations[0]
	if v.Rule != "rule:rsa-under-3072" || v.Finding != &ff[0] {
		t.Errorf("violation = %+v", v)
	}
	if v.Severity != "high" {
		t.Errorf("default severity = %q, want high", v.Severity)
	}
	if v.Advisory != "NSA PP-26-4956" {
		t.Errorf("advisory = %q", v.Advisory)
	}
	for _, want := range []string{"RSA-2048", "2048-bit", "rsa-under-3072", "NSA PP-26-4956"} {
		if !strings.Contains(v.Message, want) {
			t.Errorf("default message %q does not name %q", v.Message, want)
		}
	}
}

func TestRule_CurveMatchesECDSA(t *testing.T) {
	ff := []findings.UnifiedFinding{
		ruleFinding("/repo/a.go", findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "P-256"}),
		ruleFinding("/repo/b.go", findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "P-384"}),
		ruleFinding("/repo/c.go", findings.Algorithm{Name: "ECDSA", Primitive: "signature"}),
		ruleFinding("/repo/d.pem", findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "prime256v1"}),
	}
	for _, curve := range []string{"P-256", "p-256", "secp256r1", "P-25?"} {
		res := evalRules(t, []Rule{{
			ID: "no-p256", Severity: "Critical", Message: "P-256 is being retired",
			Match: Match{Curve: []string{curve}},
		}}, ff, "/repo")
		got := ruleIDs(res)
		want := []string{"rule:no-p256|ECDSA|/repo/a.go", "rule:no-p256|ECDSA|/repo/d.pem"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("curve %q: got %v, want %v", curve, got, want)
			continue
		}
		if v := res.Violations[0]; v.Severity != "critical" || v.Message != "P-256 is being retired" {
			t.Errorf("curve %q: severity/message = %q / %q", curve, v.Severity, v.Message)
		}
	}
}

func TestRule_PathScoping(t *testing.T) {
	rsa := findings.Algorithm{Name: "RSA-2048", KeySize: 2048}
	ff := []findings.UnifiedFinding{
		ruleFinding("/repo/services/payments/tls.go", rsa),
		ruleFinding("/repo/services/payments/internal/sign/key.go", rsa),
		ruleFinding("/repo/services/search/tls.go", rsa),
		ruleFinding("/repo/certs/server.pem", rsa),
		ruleFinding("/repo/top.pem", rsa),
	}
	cases := []struct {
		pattern string
		want    []string
	}{
		{"services/payments/**", []string{"services/payments/tls.go", "services/payments/internal/sign/key.go"}},
		{"./services/payments/*", []string{"services/payments/tls.go"}},
		{"**/*.pem", []string{"certs/server.pem", "top.pem"}},
		{"*.pem", []string{"top.pem"}},
		{"services/*/tls.go", []string{"services/payments/tls.go", "services/search/tls.go"}},
		{"**/internal/**", []string{"services/payments/internal/sign/key.go"}},
		{"**", []string{"services/payments/tls.go", "services/payments/internal/sign/key.go", "services/search/tls.go", "certs/server.pem", "top.pem"}},
		{"nothing/**", nil},
	}
	for _, tc := range cases {
		rules := []Rule{{ID: "scoped", Match: Match{Algorithm: []string{"rsa*"}, Path: []string{tc.pattern}}}}
		// Absolute paths under the target, and the relative paths a saved
		// report carries, must scope the same way.
		for _, target := range []string{"/repo", ""} {
			in := ff
			if target == "" {
				in = make([]findings.UnifiedFinding, len(ff))
				for i, f := range ff {
					f.Location.File = strings.TrimPrefix(f.Location.File, "/repo/")
					in[i] = f
				}
			}
			var got []string
			for _, v := range evalRules(t, rules, in, target).Violations {
				got = append(got, strings.TrimPrefix(v.Finding.Location.File, "/repo/"))
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("path %q (target %q): got %v, want %v", tc.pattern, target, got, tc.want)
			}
		}
	}
}

func TestRule_OtherMatchFields(t *testing.T) {
	rsa := ruleFinding("/repo/a.go", findings.Algorithm{Name: "RSA-2048", Primitive: "pke", KeySize: 2048})
	corroborated := ruleFinding("/repo/b.go", findings.Algorithm{Name: "ECDSA", Primitive: "signature"})
	corroborated.CorroboratedBy = []string{"semgrep"}
	aes := ruleFinding("/repo/c.go", findings.Algorithm{Name: "AES-256", Primitive: "symmetric", KeySize: 256})
	aes.QuantumRisk = findings.QRResistant
	dep := findings.UnifiedFinding{
		Location:     findings.Location{File: "/repo/go.mod", Line: 5},
		Dependency:   &findings.Dependency{Library: "openssl"},
		SourceEngine: "cryptodeps",
		QuantumRisk:  findings.QRVulnerable,
	}
	ff := []findings.UnifiedFinding{rsa, corroborated, aes, dep}

	cases := []struct {
		name  string
		match Match
		want  []string
	}{
		{"primitive", Match{Primitive: []string{"Signature"}}, []string{"b.go"}},
		{"primitive glob", Match{Primitive: []string{"p*"}}, []string{"a.go"}},
		{"quantum risk includes dependencies", Match{QuantumRisk: []string{"quantum-vulnerable"}}, []string{"a.go", "b.go", "go.mod"}},
		{"source", Match{Source: []string{"CryptoDeps"}}, []string{"go.mod"}},
		{"source via corroboration", Match{Source: []string{"semgrep"}}, []string{"b.go"}},
		{"fields are ANDed", Match{Primitive: []string{"pke", "signature"}, Source: []string{"semgrep"}}, []string{"b.go"}},
		{"algorithm fields skip dependencies", Match{KeySizeBelow: 4096, QuantumRisk: []string{"quantum-vulnerable"}}, []string{"a.go"}},
		{"list entries are ORed", Match{Algorithm: []string{"AES-256", "ECDSA"}}, []string{"b.go", "c.go"}},
	}
	for _, tc := range cases {
		var got []string
		for _, v := range evalRules(t, []Rule{{ID: "r", Match: tc.match}}, ff, "/repo").Violations {
			got = append(got, strings.TrimPrefix(v.Finding.Location.File, "/repo/"))
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRule_DefaultMessageWithoutAlgorithm(t *testing.T) {
	dep := findings.UnifiedFinding{
		Location:   findings.Location{File: "go.mod"},
		Dependency: &findings.Dependency{Library: "openssl"},
	}
	res := evalRules(t, []Rule{{ID: "deps", Match: Match{Path: []string{"go.mod"}}}}, []findings.UnifiedFinding{dep}, "")
	if len(res.Violations) != 1 || res.Violations[0].Message != `openssl is not allowed by policy rule "deps"` {
		t.Errorf("violations = %+v", res.Violations)
	}
}

func TestRule_SeveralRulesOneFinding(t *testing.T) {
	ff := []findings.UnifiedFinding{ruleFinding("/repo/a.go", findings.Algorithm{Name: "RSA-1024", KeySize: 1024})}
	res := evalRules(t, []Rule{
		{ID: "rsa-under-3072", Match: Match{Algorithm: []string{"RSA*"}, KeySizeBelow: 3072}},
		{ID: "rsa-under-2048", Severity: "critical", Match: Match{Algorithm: []string{"RSA*"}, KeySizeBelow: 2048}},
	}, ff, "/repo")
	if len(res.Violations) != 2 || res.Violations[0].Rule != "rule:rsa-under-3072" || res.Violations[1].Rule != "rule:rsa-under-2048" {
		t.Errorf("violations = %+v", res.Violations)
	}
}

func TestValidate_Rules(t *testing.T) {
	ok := Match{Algorithm: []string{"RSA*"}}
	cases := []struct {
		name    string
		rules   []Rule
		wantErr string
	}{
		{"valid", []Rule{{ID: "a", Match: ok}, {ID: "b.c_d-1", Severity: "LOW", Match: Match{KeySizeBelow: 2048}}}, ""},
		{"missing id", []Rule{{Match: ok}}, "policy.rules[0]: id is required"},
		{"blank id", []Rule{{ID: "  ", Match: ok}}, "id is required"},
		{"bad id characters", []Rule{{ID: "no spaces", Match: ok}}, "may only contain"},
		{"duplicate id", []Rule{{ID: "a", Match: ok}, {ID: "A", Match: ok}}, `policy.rules[1] (id "A"): duplicate id`},
		{"empty match", []Rule{{ID: "a"}}, "match is empty"},
		{"bad severity", []Rule{{ID: "a", Severity: "info", Match: ok}}, "severity must be one of"},
		{"negative key size", []Rule{{ID: "a", Match: Match{KeySizeBelow: -1}}}, "keySizeBelow must be >= 0"},
		{"malformed algorithm glob", []Rule{{ID: "a", Match: Match{Algorithm: []string{"RSA[*"}}}}, `match.algorithm: malformed glob "RSA[*"`},
		{"malformed curve glob", []Rule{{ID: "a", Match: Match{Curve: []string{"P-[256"}}}}, "match.curve: malformed glob"},
		{"malformed path glob", []Rule{{ID: "a", Match: Match{Path: []string{"src/**/[a"}}}}, "match.path: malformed glob"},
		{"empty list entry", []Rule{{ID: "a", Match: Match{Algorithm: []string{""}}}}, "match.algorithm contains an empty entry"},
		{"unknown quantum risk", []Rule{{ID: "a", Match: Match{QuantumRisk: []string{"vulnerable"}}}}, `unknown value "vulnerable"`},
	}
	for _, tc := range cases {
		err := Policy{Rules: tc.rules}.Validate()
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
}

// An unvalidated policy with an empty match must not turn every finding
// into a violation.
func TestEvaluate_SkipsRuleWithEmptyMatch(t *testing.T) {
	ff := []findings.UnifiedFinding{ruleFinding("a.go", findings.Algorithm{Name: "RSA-2048", KeySize: 2048})}
	if res := Evaluate(Policy{Rules: []Rule{{ID: "empty"}}}, ff, nil, ScanSummary{}); !res.Pass {
		t.Errorf("empty match fired: %+v", res.Violations)
	}
}

func TestPolicy_IsZero(t *testing.T) {
	if !(Policy{}).IsZero() {
		t.Error("zero policy must be IsZero")
	}
	zero := 0
	for name, p := range map[string]Policy{
		"failOn":  {FailOn: "high"},
		"blocked": {BlockedAlgorithms: []string{"MD5"}},
		"maxVuln": {MaxQuantumVulnerable: &zero},
		"rules":   {Rules: []Rule{{ID: "a"}}},
		"minQRS":  {MinQRS: 1},
	} {
		if p.IsZero() {
			t.Errorf("%s: policy must not be IsZero", name)
		}
	}
}

// A rule naming an algorithm family matches the size-qualified names engines
// report ("RSA-2048"), and keySizeBelow narrows it.
func TestRules_AlgorithmMatchesNameFamily(t *testing.T) {
	rule := Rule{ID: "rsa-below-3072", Severity: "critical", Match: Match{Algorithm: []string{"RSA"}, KeySizeBelow: 3072}}
	if err := validateRules([]Rule{rule}); err != nil {
		t.Fatal(err)
	}
	cr := compileRules([]Rule{rule})
	cases := []struct {
		name string
		size int
		want bool
	}{
		{"RSA-2048", 2048, true},
		{"RSA", 2048, true},
		{"rsa-1024", 1024, true},
		{"RSA-4096", 4096, false},
		{"MD5-RSA", 2048, false}, // a different algorithm, not the RSA family
		{"ECDSA", 256, false},
	}
	for _, tc := range cases {
		f := findings.UnifiedFinding{Algorithm: &findings.Algorithm{Name: tc.name, KeySize: tc.size}}
		if got := cr[0].matches(&f, "a.go"); got != tc.want {
			t.Errorf("%s/%d: matches = %v, want %v", tc.name, tc.size, got, tc.want)
		}
	}
}
