package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// writeSource writes lines to dir/name and returns the absolute path.
func writeSource(t *testing.T, dir, name string, lines ...string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func idFinding(file string, line int, name string, keySize int, sev findings.Severity) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:     findings.Location{File: file, Line: line, Column: 3},
		Algorithm:    &findings.Algorithm{Name: name, KeySize: keySize},
		SourceEngine: "astgrep",
		Severity:     sev,
		QuantumRisk:  findings.QRVulnerable,
	}
}

// A finding inserted above an existing one must get its own fingerprint and
// leave the existing one's untouched (the occurrence-index fingerprint handed
// the old fingerprint to the new finding).
func TestFingerprint_InsertionAboveDoesNotMoveIt(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "app.py",
		"import hashlib",
		"h = hashlib.md5(b'x').hexdigest()")
	before := FindingFingerprints([]findings.UnifiedFinding{
		idFinding(file, 2, "MD5", 0, findings.SevCritical),
	}, dir, "")

	writeSource(t, dir, "app.py",
		"import hashlib",
		"h0 = hashlib.md5(b'new').hexdigest()",
		"",
		"h = hashlib.md5(b'x').hexdigest()")
	after := FindingFingerprints([]findings.UnifiedFinding{
		idFinding(file, 2, "MD5", 0, findings.SevCritical),
		idFinding(file, 4, "MD5", 0, findings.SevCritical),
	}, dir, "")

	if after[1] != before[0] {
		t.Errorf("existing finding's fingerprint changed after an insertion above: %s -> %s", before[0], after[1])
	}
	if after[0] == before[0] {
		t.Error("the inserted finding took over the existing finding's fingerprint")
	}
}

func TestFingerprint_WhitespaceAndLineShiftInsensitive(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "a.go", "x := md5.New()")
	a := FindingFingerprints([]findings.UnifiedFinding{idFinding(file, 1, "MD5", 0, findings.SevHigh)}, dir, "")
	writeSource(t, dir, "a.go", "// comment", "", "\t\tx  :=   md5.New()  ")
	b := FindingFingerprints([]findings.UnifiedFinding{idFinding(file, 3, "MD5", 0, findings.SevHigh)}, dir, "")
	if a[0] != b[0] {
		t.Errorf("fingerprint changed with indentation/line shift: %s vs %s", a[0], b[0])
	}
	writeSource(t, dir, "a.go", "y := md5.Sum(data)")
	c := FindingFingerprints([]findings.UnifiedFinding{idFinding(file, 1, "MD5", 0, findings.SevHigh)}, dir, "")
	if c[0] == a[0] {
		t.Error("a different source line must give a different fingerprint")
	}
}

func TestFingerprint_IdenticalLinesGetDistinctStableFingerprints(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "a.go", "md5.New()", "other()", "md5.New()")
	ff := []findings.UnifiedFinding{
		idFinding(file, 3, "MD5", 0, findings.SevHigh),
		idFinding(file, 1, "MD5", 0, findings.SevHigh),
	}
	fps := FindingFingerprints(ff, dir, "")
	if fps[0] == fps[1] {
		t.Fatal("identical lines must still have distinct fingerprints")
	}
	// Order of the input slice must not matter.
	rev := FindingFingerprints([]findings.UnifiedFinding{ff[1], ff[0]}, dir, "")
	if rev[0] != fps[1] || rev[1] != fps[0] {
		t.Error("fingerprints depend on the order findings are listed in")
	}
}

// Scanning a subdirectory of a repository and scanning the repository root
// must agree on fingerprints, and neither may depend on the checkout path.
func TestFingerprint_SameForRootSubdirAndOtherCheckout(t *testing.T) {
	mk := func(root string) (string, string) {
		f := writeSource(t, root, "svc/tls.conf", "ssl_ciphers RSA;")
		return f, filepath.Join(root, "svc")
	}
	rootA, rootB := t.TempDir(), t.TempDir()
	fileA, subA := mk(rootA)
	fileB, _ := mk(rootB)

	fromRoot := FindingFingerprints([]findings.UnifiedFinding{idFinding(fileA, 1, "RSA", 0, findings.SevHigh)}, rootA, rootA)
	fromSub := FindingFingerprints([]findings.UnifiedFinding{idFinding(fileA, 1, "RSA", 0, findings.SevHigh)}, subA, rootA)
	other := FindingFingerprints([]findings.UnifiedFinding{idFinding(fileB, 1, "RSA", 0, findings.SevHigh)}, rootB, rootB)
	if fromRoot[0] != fromSub[0] {
		t.Errorf("root scan and subdirectory scan disagree: %s vs %s", fromRoot[0], fromSub[0])
	}
	if fromRoot[0] != other[0] {
		t.Errorf("fingerprint depends on the checkout path: %s vs %s", fromRoot[0], other[0])
	}
}

func TestRuleID_KeyedByFamilyNotParameters(t *testing.T) {
	cases := []struct {
		alg  findings.Algorithm
		want string
	}{
		{findings.Algorithm{Name: "RSA-2048", KeySize: 2048}, "OQS-ALG-RSA"},
		{findings.Algorithm{Name: "RSA-4096", KeySize: 4096}, "OQS-ALG-RSA"},
		{findings.Algorithm{Name: "RSA"}, "OQS-ALG-RSA"},
		{findings.Algorithm{Name: "AES-256-GCM", KeySize: 256, Mode: "GCM"}, "OQS-ALG-AES"},
		{findings.Algorithm{Name: "AES-128-CBC", KeySize: 128, Mode: "CBC"}, "OQS-ALG-AES"},
		{findings.Algorithm{Name: "ECDSA-P256", Curve: "P256"}, "OQS-ALG-ECDSA"},
		// The number is part of the algorithm, not a parameter of it.
		{findings.Algorithm{Name: "SHA-256"}, "OQS-ALG-SHA-256"},
		{findings.Algorithm{Name: "SHA-1"}, "OQS-ALG-SHA-1"},
		// ... whether or not the engine also filled in a key size.
		{findings.Algorithm{Name: "SHA-256", KeySize: 256}, "OQS-ALG-SHA-256"},
		{findings.Algorithm{Name: "SHA-512/256"}, "OQS-ALG-SHA-512"},
		{findings.Algorithm{Name: "SHA3-256", KeySize: 256}, "OQS-ALG-SHA3-256"},
		// The family comes from the name, not from the fields an engine set.
		{findings.Algorithm{Name: "RSA-2048"}, "OQS-ALG-RSA"},
		{findings.Algorithm{Name: "RSA-PSS"}, "OQS-ALG-RSA"},
		{findings.Algorithm{Name: "AES-GCM"}, "OQS-ALG-AES"},
		{findings.Algorithm{Name: "ML-KEM-768"}, "OQS-ALG-ML-KEM"},
		{findings.Algorithm{Name: "ML-KEM"}, "OQS-ALG-ML-KEM"},
		{findings.Algorithm{Name: "X25519MLKEM768"}, "OQS-ALG-X25519MLKEM768"},
		{findings.Algorithm{Name: "ECDSA-MLDSA65"}, "OQS-ALG-ECDSA-MLDSA65"},
		{findings.Algorithm{Name: "MD5-RSA"}, "OQS-ALG-MD5-RSA"},
		{findings.Algorithm{Name: "P-256"}, "OQS-ALG-P-256"},
		{findings.Algorithm{Name: "2048", KeySize: 2048}, "OQS-ALG-2048"},
	}
	for _, c := range cases {
		a := c.alg
		if got := RuleID(findings.UnifiedFinding{Algorithm: &a}); got != c.want {
			t.Errorf("RuleID(%+v) = %q, want %q", c.alg, got, c.want)
		}
	}
	note := findings.UnifiedFinding{RawIdentifier: findings.AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519:prime256v1"}
	other := findings.UnifiedFinding{RawIdentifier: findings.AgilityNoteNoHybridKex + "KexAlgorithms=curve25519-sha256"}
	if RuleID(note) != RuleID(other) || strings.Contains(RuleID(note), "X25519") {
		t.Errorf("agility notes must share one rule whatever the directive value: %q vs %q", RuleID(note), RuleID(other))
	}
}

// The same line of an unchanged tree must keep its fingerprint whichever
// engines ran: a merge across engines leaves the finding with the most
// specific name and the most specific primitive any of them reported.
func TestFingerprint_IndependentOfEngineSetAndNameSpecificity(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "app.js",
		"const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
		"const h = crypto.createHash('sha256');",
		"const c = crypto.createCipheriv('aes-256-gcm', key, iv);",
		"const kem = new MlKem768();")
	alg := func(line int, engine string, a findings.Algorithm) findings.UnifiedFinding {
		return findings.UnifiedFinding{Location: findings.Location{File: file, Line: line, Column: 1}, Algorithm: &a, SourceEngine: engine}
	}
	// What a run with every engine reports, and what ast-grep alone reports.
	all := []findings.UnifiedFinding{
		alg(1, "cipherscope", findings.Algorithm{Name: "RSA-2048", Primitive: "asymmetric", KeySize: 2048}),
		alg(2, "cipherscope", findings.Algorithm{Name: "SHA-256", Primitive: "hash", KeySize: 256}),
		alg(3, "cipherscope", findings.Algorithm{Name: "AES-256-GCM", Primitive: "ae", KeySize: 256, Mode: "GCM"}),
		alg(4, "cryptoscan", findings.Algorithm{Name: "ML-KEM", Primitive: "kem"}),
	}
	one := []findings.UnifiedFinding{
		alg(1, "astgrep", findings.Algorithm{Name: "RSA", Primitive: "pke"}),
		alg(2, "astgrep", findings.Algorithm{Name: "SHA-256", Primitive: "hash"}),
		alg(3, "astgrep", findings.Algorithm{Name: "AES", Primitive: "symmetric"}),
		alg(4, "astgrep", findings.Algorithm{Name: "ML-KEM-768"}),
	}
	a, b := FindingFingerprints(all, dir, ""), FindingFingerprints(one, dir, "")
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("line %d: %s (%s) and %s (%s) have different fingerprints",
				all[i].Location.Line, all[i].Algorithm.Name, all[i].SourceEngine, one[i].Algorithm.Name, one[i].SourceEngine)
		}
		if RuleID(all[i]) != RuleID(one[i]) {
			t.Errorf("line %d: rule %s vs %s", all[i].Location.Line, RuleID(all[i]), RuleID(one[i]))
		}
	}
}

// Different algorithms on one line are different findings.
func TestFingerprint_DistinctAlgorithmsOnOneLine(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "tls.conf", "ssl_ciphers ECDHE-ECDSA-AES128-SHA:RSA-SHA256:MD5;")
	names := []string{"RSA", "ECDSA", "ECDH", "SHA-1", "SHA-256", "MD5", "AES"}
	var ff []findings.UnifiedFinding
	for _, n := range names {
		ff = append(ff, idFinding(file, 1, n, 0, findings.SevHigh))
	}
	seen := map[string]string{}
	for i, fp := range FindingFingerprints(ff, dir, "") {
		if prev, dup := seen[fp]; dup {
			t.Errorf("%s and %s on one line share fingerprint %s", prev, names[i], fp)
		}
		seen[fp] = names[i]
	}
	// A second finding of the same family on the line is told apart by its
	// order, and does not disturb the first one.
	alone := FindingFingerprints(ff[:1], dir, "")
	twice := FindingFingerprints([]findings.UnifiedFinding{ff[0], func() findings.UnifiedFinding {
		f := idFinding(file, 1, "RSA-PSS", 0, findings.SevHigh)
		f.Location.Column = 40
		return f
	}()}, dir, "")
	if twice[0] != alone[0] || twice[1] == twice[0] {
		t.Errorf("same-family findings on one line: %v, alone %v", twice, alone)
	}
}

// The number of findings engines report for one use on one line varies with
// the engines that ran. A second finding of a family the baseline already
// has on that unchanged line is not new, and does not shift the
// fingerprints of identical lines further down.
func TestBaseline_ExtraSameFamilyFindingOnKnownLineIsNotNew(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "a.js", "subtle.generateKey({name: 'RSA-OAEP'})", "x()", "subtle.generateKey({name: 'RSA-OAEP'})")
	at := func(line, col int, name string) findings.UnifiedFinding {
		f := idFinding(file, line, name, 0, findings.SevHigh)
		f.Location.Column = col
		return f
	}
	merged := []findings.UnifiedFinding{at(1, 5, "RSA-2048"), at(3, 5, "RSA-2048")}
	split := []findings.UnifiedFinding{at(1, 9, "RSA"), at(1, 20, "RSA-2048"), at(3, 9, "RSA"), at(3, 20, "RSA-2048")}

	base := map[string]bool{}
	for _, fp := range FindingFingerprints(merged, dir, "") {
		base[fp] = true
	}
	r := BuildResult("1", dir, nil, split, WithBaseline(&Baseline{Fingerprints: base}))
	if n, u := r.BaselineCounts(); n != 0 || u != 4 {
		t.Errorf("split view against merged baseline: %d new, %d unchanged; want 0, 4", n, u)
	}
	fps := r.Fingerprints()
	if len(map[string]bool{fps[0]: true, fps[1]: true, fps[2]: true, fps[3]: true}) != 4 {
		t.Errorf("fingerprints must stay unique: %v", fps)
	}

	// The other way round, and a real addition (a third identical line).
	base = map[string]bool{}
	for _, fp := range fps {
		base[fp] = true
	}
	writeSource(t, dir, "a.js", "subtle.generateKey({name: 'RSA-OAEP'})", "x()", "subtle.generateKey({name: 'RSA-OAEP'})", "subtle.generateKey({name: 'RSA-OAEP'})")
	r = BuildResult("1", dir, nil, append(merged, at(4, 5, "RSA-2048")), WithBaseline(&Baseline{Fingerprints: base}))
	if n, u := r.BaselineCounts(); n != 1 || u != 2 {
		t.Errorf("merged view plus one added line: %d new, %d unchanged; want 1, 2", n, u)
	}
	if got := r.NewFindings(); len(got) != 1 || got[0].Location.Line != 4 {
		t.Errorf("NewFindings = %+v, want the finding on the added line", got)
	}

	// Without a source line there is no unchanged line to vouch for it.
	jar := func(raw string) findings.UnifiedFinding {
		return findings.UnifiedFinding{Location: findings.Location{File: filepath.Join(dir, "a.jar"), InnerPath: "A.class"},
			Algorithm: &findings.Algorithm{Name: "RSA"}, RawIdentifier: raw}
	}
	one := []findings.UnifiedFinding{jar("x")}
	r = BuildResult("1", dir, nil, []findings.UnifiedFinding{jar("x"), jar("y")},
		WithBaseline(&Baseline{Fingerprints: map[string]bool{FindingFingerprints(one, dir, "")[0]: true}}))
	if n, _ := r.BaselineCounts(); n != 1 {
		t.Errorf("second finding in an archive entry: %d new, want 1", n)
	}
}

func baselineFixture(t *testing.T) (ScanResult, string) {
	t.Helper()
	root := t.TempDir()
	app := writeSource(t, root, "svc/app.py",
		"key = rsa.generate_private_key(key_size=2048)",
		"h = hashlib.md5(b'x')",
		"c = AES.new(key, AES.MODE_GCM)")
	ff := []findings.UnifiedFinding{
		idFinding(app, 1, "RSA-2048", 2048, findings.SevCritical),
		idFinding(app, 2, "MD5", 0, findings.SevHigh),
		{
			Location:     findings.Location{File: app, Line: 3},
			Algorithm:    &findings.Algorithm{Name: "AES-256-GCM", KeySize: 256, Mode: "GCM"},
			SourceEngine: "astgrep", Severity: findings.SevInfo, QuantumRisk: findings.QRResistant,
		},
		{
			Location:     findings.Location{File: "(tls-probe)/example.com:443#kex"},
			Algorithm:    &findings.Algorithm{Name: "X25519"},
			SourceEngine: "tls-probe", Severity: findings.SevMedium, QuantumRisk: findings.QRVulnerable,
		},
	}
	return BuildResult("1.2.3", filepath.Join(root, "svc"), []string{"astgrep"}, ff, WithRepoRoot(root)), root
}

func TestBaseline_StatesCountsAndGating(t *testing.T) {
	r, root := baselineFixture(t)
	fps := r.Fingerprints()
	r = BuildResult("1.2.3", r.Target, r.Engines, r.Findings, WithRepoRoot(root), WithFailOn("HIGH"),
		WithBaseline(&Baseline{Source: "base.json", Fingerprints: map[string]bool{fps[0]: true}}))

	if n, u := r.BaselineCounts(); n != 3 || u != 1 {
		t.Fatalf("BaselineCounts = %d new, %d unchanged; want 3, 1", n, u)
	}
	if got := r.NewFindings(); len(got) != 3 || got[0].Algorithm.Name != "MD5" {
		t.Fatalf("NewFindings = %d findings (first %v), want the 3 not in the baseline", len(got), got[0].Algorithm)
	}
	e := r.Entries()
	if e[0].BaselineState != BaselineUnchanged || e[0].Failing {
		t.Errorf("critical finding in the baseline must be unchanged and not failing: %+v", e[0])
	}
	if e[1].BaselineState != BaselineNew || !e[1].Failing {
		t.Errorf("new high finding must fail --fail-on high: %+v", e[1])
	}
	if e[3].Failing {
		t.Error("medium finding must not fail --fail-on high")
	}
	if e[1].Path != "app.py" || e[1].RepoPath != "svc/app.py" {
		t.Errorf("paths: target-relative %q, repo-relative %q; want app.py, svc/app.py", e[1].Path, e[1].RepoPath)
	}
	if !e[3].Network || e[3].RepoPath != "example.com:443#kex" {
		t.Errorf("network entry = %+v", e[3])
	}
}

func TestJSON_SchemaVersionIdentityAndRelativePaths(t *testing.T) {
	r, root := baselineFixture(t)
	r.Findings[0].DataFlowPath = []findings.FlowStep{{File: filepath.Join(root, "svc", "lib", "k.py"), Line: 9}}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SchemaVersion string `json:"schemaVersion"`
		Tool          string `json:"tool"`
		Target        string `json:"target"`
		RepoRoot      string `json:"repoRoot"`
		Baseline      any    `json:"baseline"`
		Findings      []struct {
			RuleID      string `json:"ruleId"`
			Fingerprint string `json:"fingerprint"`
			Location    struct {
				File string `json:"file"`
				Line int    `json:"line"`
			} `json:"location"`
			DataFlowPath []findings.FlowStep `json:"dataFlowPath"`
			Algorithm    struct {
				Name string `json:"name"`
			} `json:"algorithm"`
			SourceEngine string `json:"sourceEngine"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != SchemaVersion || doc.Tool != ToolName {
		t.Errorf("schemaVersion=%q tool=%q", doc.SchemaVersion, doc.Tool)
	}
	if doc.Target != r.Target || !filepath.IsAbs(doc.Target) || doc.RepoRoot != root {
		t.Errorf("target must stay absolute: target=%q repoRoot=%q", doc.Target, doc.RepoRoot)
	}
	if doc.Baseline != nil {
		t.Error("baseline must be absent without --baseline")
	}
	fps := r.Fingerprints()
	for i, f := range doc.Findings {
		if f.Fingerprint != fps[i] || len(f.Fingerprint) != 32 {
			t.Errorf("finding %d fingerprint = %q, want %q", i, f.Fingerprint, fps[i])
		}
		if f.RuleID != RuleID(r.Findings[i]) {
			t.Errorf("finding %d ruleId = %q", i, f.RuleID)
		}
	}
	if doc.Findings[0].Location.File != "app.py" || doc.Findings[0].Location.Line != 1 {
		t.Errorf("file path must be relative to the target, got %q", doc.Findings[0].Location.File)
	}
	if doc.Findings[0].DataFlowPath[0].File != "lib/k.py" {
		t.Errorf("data-flow path must be relative to the target, got %q", doc.Findings[0].DataFlowPath[0].File)
	}
	if doc.Findings[3].Location.File != "(tls-probe)/example.com:443#kex" {
		t.Errorf("network path must be kept, got %q", doc.Findings[3].Location.File)
	}
	if doc.Findings[0].Algorithm.Name != "RSA-2048" || doc.Findings[0].SourceEngine != "astgrep" {
		t.Error("the finding's own fields must still be present")
	}
	if strings.Contains(strings.SplitN(buf.String(), `"findings"`, 2)[1], root) {
		t.Error("findings must not contain the absolute checkout path")
	}
	// The in-memory result is untouched (uploads, history and the dashboard read it).
	if r.Findings[0].Location.File != filepath.Join(root, "svc", "app.py") {
		t.Error("WriteJSON must not modify the ScanResult it is given")
	}
}

func TestSARIF_RepoRootURIsAutomationAndProperties(t *testing.T) {
	r, root := baselineFixture(t)
	fps := r.Fingerprints()
	r = BuildResult("1.2.3", r.Target, r.Engines, r.Findings, WithRepoRoot(root),
		WithBaseline(&Baseline{Fingerprints: map[string]bool{fps[0]: true}}))
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			AutomationDetails  struct{ ID string }             `json:"automationDetails"`
			OriginalURIBaseIDs map[string]struct{ URI string } `json:"originalUriBaseIds"`
			Tool               struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID              string            `json:"ruleId"`
				BaselineState       string            `json:"baselineState"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any    `json:"properties"`
				Locations           []struct {
					PhysicalLocation *struct {
						ArtifactLocation struct{ URI, URIBaseID string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if run.AutomationDetails.ID != "oqs-scanner/svc/" {
		t.Errorf("automationDetails.id = %q, want oqs-scanner/svc/", run.AutomationDetails.ID)
	}
	base := run.OriginalURIBaseIDs["%SRCROOT%"].URI
	if !strings.HasPrefix(base, "file:///") || !strings.HasSuffix(base, "/") || !strings.Contains(base, filepath.Base(root)) {
		t.Errorf("originalUriBaseIds[%%SRCROOT%%] = %q, want the repository root as a file URI with a trailing slash", base)
	}
	if len(run.Results) != 3 { // the info/quantum-resistant AES finding is left out
		t.Fatalf("results = %d, want 3", len(run.Results))
	}
	rsa := run.Results[0]
	loc := rsa.Locations[0].PhysicalLocation.ArtifactLocation
	if loc.URI != "svc/app.py" || loc.URIBaseID != "%SRCROOT%" {
		t.Errorf("artifactLocation = %+v, want svc/app.py relative to %%SRCROOT%% (the git toplevel, not the scanned subdirectory)", loc)
	}
	if rsa.RuleID != "OQS-ALG-RSA" || rsa.Properties["keySize"] != float64(2048) || rsa.Properties["algorithm"] != "RSA-2048" {
		t.Errorf("rule must be the family with parameters in properties: ruleId=%q props=%v", rsa.RuleID, rsa.Properties)
	}
	if rsa.PartialFingerprints[FingerprintKey] != fps[0] {
		t.Errorf("partialFingerprints = %v, want %s", rsa.PartialFingerprints, fps[0])
	}
	if rsa.BaselineState != "unchanged" || run.Results[1].BaselineState != "new" {
		t.Errorf("baselineState = %q, %q; want unchanged, new", rsa.BaselineState, run.Results[1].BaselineState)
	}
	for _, rule := range run.Tool.Driver.Rules {
		if strings.Contains(rule.ID, "2048") {
			t.Errorf("rule ID %q carries a key size", rule.ID)
		}
	}

	t.Setenv("OQS_SARIF_CATEGORY", "custom/cat")
	if got := sarifAutomationID(r); got != "custom/cat" {
		t.Errorf("OQS_SARIF_CATEGORY not honoured: %q", got)
	}
}

// Changing only the key size keeps the SARIF rule (no alert churn).
func TestSARIF_KeySizeChangeKeepsRule(t *testing.T) {
	rule := func(name string, size int) string {
		var buf bytes.Buffer
		r := BuildResult("1", "/repo", nil, []findings.UnifiedFinding{idFinding("/repo/a.go", 1, name, size, findings.SevHigh)})
		if err := WriteSARIF(&buf, r); err != nil {
			t.Fatal(err)
		}
		return sarifLogFrom(t, &buf).Runs[0].Results[0].RuleID
	}
	if a, b := rule("RSA-2048", 2048), rule("RSA-4096", 4096); a != b {
		t.Errorf("rule changed with the key size: %q vs %q", a, b)
	}
}

func TestSARIF_NoBaselineStateWithoutBaseline(t *testing.T) {
	r, _ := baselineFixture(t)
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "baselineState") {
		t.Error("baselineState must be omitted when no baseline was given")
	}
}

func TestCSV_IdentityColumnsAndRelativeDedupeKey(t *testing.T) {
	r, root := baselineFixture(t)
	var buf bytes.Buffer
	if err := WriteCSV(&buf, r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	for _, h := range []string{"ruleId", "fingerprint", "baselineState", "dedupeKey"} {
		if _, ok := col[h]; !ok {
			t.Fatalf("CSV header lacks %q: %v", h, rows[0])
		}
	}
	fps := r.Fingerprints()
	if rows[1][col["fingerprint"]] != fps[0] || rows[1][col["ruleId"]] != "OQS-ALG-RSA" {
		t.Errorf("row 1 identity = %q / %q", rows[1][col["ruleId"]], rows[1][col["fingerprint"]])
	}
	if got := rows[1][col["dedupeKey"]]; got != "app.py|1|alg|RSA-2048" {
		t.Errorf("dedupeKey = %q, want it relative to the scan target", got)
	}
	for _, row := range rows[1:] {
		if strings.Contains(row[col["dedupeKey"]], root) {
			t.Errorf("dedupeKey embeds the checkout path: %q", row[col["dedupeKey"]])
		}
	}
}

func TestJUnit_Structure(t *testing.T) {
	r, root := baselineFixture(t)
	r = BuildResult("1.2.3", r.Target, r.Engines, r.Findings, WithRepoRoot(root), WithFailOn("high"))
	var buf bytes.Buffer
	if err := WriteJUnit(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc junitTestsuites
	if err := xml.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("JUnit output is not well-formed XML: %v\n%s", err, buf.String())
	}
	if doc.Name != ToolName || doc.Tests != 4 || doc.Failures != 2 || len(doc.Suites) != 1 {
		t.Fatalf("testsuites = name %q tests %d failures %d suites %d; want oqs-scanner, 4, 2, 1", doc.Name, doc.Tests, doc.Failures, len(doc.Suites))
	}
	suite := doc.Suites[0]
	if suite.Tests != len(suite.Cases) || suite.Failures != 2 {
		t.Errorf("suite counts: tests=%d cases=%d failures=%d", suite.Tests, len(suite.Cases), suite.Failures)
	}
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$`).MatchString(suite.Timestamp) {
		t.Errorf("timestamp = %q", suite.Timestamp)
	}
	names := map[string]bool{}
	for i, tc := range suite.Cases {
		if names[tc.Name] {
			t.Errorf("duplicate testcase name %q", tc.Name)
		}
		names[tc.Name] = true
		wantFail := i < 2 // critical and high
		if (tc.Failure != nil) != wantFail {
			t.Errorf("testcase %q failure=%v, want %v", tc.Name, tc.Failure != nil, wantFail)
		}
	}
	first := suite.Cases[0]
	if first.Classname != "OQS-ALG-RSA" || first.File != "svc/app.py" || first.Line != 1 || first.Failure.Type != "critical" {
		t.Errorf("first testcase = %+v", first)
	}
	if !strings.Contains(first.Failure.Text, r.Fingerprints()[0]) {
		t.Error("failure text must carry the fingerprint")
	}

	// With a baseline, findings already in it pass.
	fps := r.Fingerprints()
	r = BuildResult("1.2.3", r.Target, r.Engines, r.Findings, WithRepoRoot(root), WithFailOn("high"),
		WithBaseline(&Baseline{Fingerprints: map[string]bool{fps[0]: true, fps[1]: true}}))
	buf.Reset()
	if err := WriteJUnit(&buf, r); err != nil {
		t.Fatal(err)
	}
	doc = junitTestsuites{}
	if err := xml.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Failures != 0 {
		t.Errorf("failures = %d with every gated finding in the baseline, want 0", doc.Failures)
	}
}

func TestJUnit_ControlCharactersDoNotBreakXML(t *testing.T) {
	f := idFinding("/repo/a\x01b.go", 1, "MD5\x00", 0, findings.SevCritical)
	f.Recommendation = "use <SHA-256> & \"friends\"\x1b[0m"
	var buf bytes.Buffer
	if err := WriteJUnit(&buf, BuildResult("1", "/repo", nil, []findings.UnifiedFinding{f})); err != nil {
		t.Fatal(err)
	}
	var doc junitTestsuites
	if err := xml.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not well-formed: %v", err)
	}
	if strings.ContainsRune(buf.String(), '\uFFFD') {
		t.Error("control characters must be dropped, not replaced")
	}
}

func TestGitLabSAST_Structure(t *testing.T) {
	r, _ := baselineFixture(t)
	var buf bytes.Buffer
	if err := WriteGitLabSAST(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if v, _ := doc["version"].(string); !strings.HasPrefix(v, "15.") {
		t.Errorf("version = %v, want a 15.x schema version", doc["version"])
	}
	scan := doc["scan"].(map[string]any)
	// Required by the 15.x SAST schema.
	for _, k := range []string{"analyzer", "scanner", "type", "start_time", "end_time", "status"} {
		if _, ok := scan[k]; !ok {
			t.Errorf("scan.%s missing", k)
		}
	}
	timeRe := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`)
	if s, _ := scan["start_time"].(string); !timeRe.MatchString(s) {
		t.Errorf("start_time = %v", scan["start_time"])
	}
	if s, _ := scan["end_time"].(string); !timeRe.MatchString(s) || s < scan["start_time"].(string) {
		t.Errorf("end_time = %v (start %v)", scan["end_time"], scan["start_time"])
	}
	if scan["type"] != "sast" || scan["status"] != "success" {
		t.Errorf("scan type/status = %v/%v", scan["type"], scan["status"])
	}
	for _, k := range []string{"analyzer", "scanner"} {
		tool := scan[k].(map[string]any)
		if tool["id"] != "oqs-scanner" || tool["version"] != "1.2.3" || tool["name"] == "" {
			t.Errorf("scan.%s = %v, want id oqs-scanner and the real version", k, tool)
		}
		if vendor, _ := tool["vendor"].(map[string]any); vendor["name"] == nil || vendor["name"] == "" {
			t.Errorf("scan.%s.vendor.name missing", k)
		}
	}
	vulns := doc["vulnerabilities"].([]any)
	if len(vulns) != 3 { // info/quantum-resistant finding left out
		t.Fatalf("vulnerabilities = %d, want 3", len(vulns))
	}
	ids := map[string]bool{}
	fps := map[string]bool{}
	for _, fp := range r.Fingerprints() {
		fps[fp] = true
	}
	severities := map[string]bool{"Critical": true, "High": true, "Medium": true, "Low": true, "Info": true, "Unknown": true}
	for _, raw := range vulns {
		v := raw.(map[string]any)
		id, _ := v["id"].(string)
		if id == "" || ids[id] || !fps[id] {
			t.Errorf("vulnerability id %q must be the finding's unique fingerprint", id)
		}
		ids[id] = true
		if !severities[v["severity"].(string)] {
			t.Errorf("severity %v not in the schema enum", v["severity"])
		}
		idents := v["identifiers"].([]any)
		if len(idents) == 0 {
			t.Error("identifiers must not be empty")
		}
		for _, k := range []string{"type", "name", "value"} {
			if s, _ := idents[0].(map[string]any)[k].(string); s == "" {
				t.Errorf("identifier.%s empty", k)
			}
		}
		if f, _ := v["location"].(map[string]any)["file"].(string); f == "" || filepath.IsAbs(f) {
			t.Errorf("location.file = %q, want a repository-relative path", f)
		}
	}
	first := vulns[0].(map[string]any)
	if first["severity"] != "Critical" || first["location"].(map[string]any)["file"] != "svc/app.py" || first["location"].(map[string]any)["start_line"] != float64(1) {
		t.Errorf("first vulnerability = %v", first)
	}

	// An empty scan still yields a valid report with an empty array.
	buf.Reset()
	if err := WriteGitLabSAST(&buf, BuildResult("", "/repo", nil, nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"vulnerabilities": []`) || !strings.Contains(buf.String(), `"version": "dev"`) {
		t.Errorf("empty report: %s", buf.String())
	}
}

func TestGitLabCodeQuality_Structure(t *testing.T) {
	r, _ := baselineFixture(t)
	var buf bytes.Buffer
	if err := WriteGitLabCodeQuality(&buf, r); err != nil {
		t.Fatal(err)
	}
	var issues []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &issues); err != nil {
		t.Fatalf("Code Quality report must be a JSON array: %v", err)
	}
	if len(issues) != 3 {
		t.Fatalf("issues = %d, want 3", len(issues))
	}
	sev := map[string]bool{"info": true, "minor": true, "major": true, "critical": true, "blocker": true}
	seen := map[string]bool{}
	for _, is := range issues {
		for _, k := range []string{"description", "check_name", "fingerprint", "severity"} {
			if s, _ := is[k].(string); s == "" {
				t.Errorf("issue.%s empty: %v", k, is)
			}
		}
		if !sev[is["severity"].(string)] {
			t.Errorf("severity %v not in the Code Quality enum", is["severity"])
		}
		fp := is["fingerprint"].(string)
		if seen[fp] {
			t.Errorf("duplicate fingerprint %s", fp)
		}
		seen[fp] = true
		loc := is["location"].(map[string]any)
		if p, _ := loc["path"].(string); p == "" {
			t.Error("location.path empty")
		}
		if begin, _ := loc["lines"].(map[string]any)["begin"].(float64); begin < 1 {
			t.Errorf("location.lines.begin = %v, want >= 1", loc["lines"])
		}
	}
	buf.Reset()
	if err := WriteGitLabCodeQuality(&buf, BuildResult("1", "/repo", nil, nil)); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(buf.String()) != "[]" {
		t.Errorf("empty report = %q, want []", buf.String())
	}
}

func TestGitHubAnnotations_LevelsEscapingAndCap(t *testing.T) {
	r, root := baselineFixture(t)
	r.Findings[1].Recommendation = "line one\nline two: 100% done"
	r = BuildResult("1", r.Target, r.Engines, r.Findings, WithRepoRoot(root), WithFailOn("high"))
	var buf bytes.Buffer
	if err := WriteGitHub(&buf, r); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("annotations = %d, want 3 (info finding skipped):\n%s", len(lines), buf.String())
	}
	if !strings.HasPrefix(lines[0], "::error file=svc/app.py,line=1,col=3,title=OQS-ALG-RSA%3A RSA-2048 (critical)::") {
		t.Errorf("first annotation = %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "::error file=svc/app.py,line=2,") || !strings.Contains(lines[1], "line one%0Aline two: 100%25 done") {
		t.Errorf("newlines and %% must be escaped: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "::warning title=") || strings.Contains(lines[2], "file=") {
		t.Errorf("network finding below the threshold must be a warning without a file: %q", lines[2])
	}

	// Cap with a "+N more" line; failing-only mode.
	var many []findings.UnifiedFinding
	for i := 1; i <= 60; i++ {
		many = append(many, idFinding("/repo/a.go", i, "MD5", 0, findings.SevCritical))
	}
	many = append(many, idFinding("/repo/a.go", 99, "SHA-1", 0, findings.SevLow))
	buf.Reset()
	big := BuildResult("1", "/repo", nil, many, WithFailOn("critical"))
	if err := WriteGitHubAnnotationsWithOptions(&buf, big, GitHubAnnotationOptions{FailingOnly: true, Limit: GitHubAnnotationLimit}); err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != GitHubAnnotationLimit+1 {
		t.Fatalf("lines = %d, want %d annotations plus one summary", len(lines), GitHubAnnotationLimit)
	}
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "::notice ") || !strings.Contains(last, "+10 more") {
		t.Errorf("summary line = %q, want +10 more", last)
	}
	if strings.Contains(buf.String(), "SHA-1") {
		t.Error("failing-only mode must not annotate findings below the threshold")
	}
	buf.Reset()
	if err := WriteGitHubAnnotationsWithOptions(&buf, big, GitHubAnnotationOptions{FailingOnly: true, FailingLevel: "warning"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "::error") || strings.Count(buf.String(), "::warning") != 60 {
		t.Error("advisory level must use ::warning for every gated finding, uncapped when Limit is 0")
	}
}

func TestFormatHelp_ListsEveryRegisteredFormat(t *testing.T) {
	help := FormatHelp()
	for _, f := range SupportedFormats() {
		if !regexp.MustCompile(`(^|[ ,(])` + regexp.QuoteMeta(f) + `($|[ ,)])`).MatchString(help) {
			t.Errorf("format help %q does not list %q", help, f)
		}
	}
	for _, f := range []string{"json", "table", "sarif", "cbom", "cyclonedx", "html", "csv", "junit", "github", "gitlab-sast", "gitlab-codequality"} {
		if _, ok := LookupWriter(f); !ok {
			t.Errorf("format %q is not registered", f)
		}
	}
}

// Every machine-readable report this package writes must be recognised by
// engines.IsOwnReport, or a report left in the scanned tree is scanned as if
// it were a configuration file.
func TestEveryReportFormatIsRecognisedAsOwnReport(t *testing.T) {
	r, _ := baselineFixture(t)
	ext := map[string]string{
		"json": ".json", "sarif": ".sarif", "cbom": ".json", "cyclonedx": ".json",
		"html": ".html", "csv": ".csv", "junit": ".xml",
		"gitlab-sast": ".json", "gitlab-codequality": ".json",
	}
	dir := t.TempDir()
	for _, format := range SupportedFormats() {
		if format == "table" || format == "github" {
			continue // plain text for people and for the Actions runner
		}
		e, ok := ext[format]
		if !ok {
			t.Errorf("format %q has no extension here: add it and a signature to engines.IsOwnReportHead", format)
			continue
		}
		var buf bytes.Buffer
		if err := WriteFormat(format, &buf, r); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		p := filepath.Join(dir, "report-"+format+e)
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if !engines.IsOwnReport(p) {
			t.Errorf("a %s report is not recognised as this scanner's own output", format)
		}
		// The compact form of the same document must be recognised too.
		if e == ".json" || e == ".sarif" {
			var compact bytes.Buffer
			if err := json.Compact(&compact, buf.Bytes()); err != nil {
				t.Fatal(err)
			}
			if !engines.IsOwnReportHead(compact.Bytes()) {
				t.Errorf("a compact %s report is not recognised", format)
			}
		}
	}
}

// A finding in a test or generated file is not gated, so it is not a
// failing entry (a JUnit failure, a GitHub ::error) — unless the scan
// counted such files.
func TestEntries_NonProductionFindingsAreNotFailing(t *testing.T) {
	mk := func(test, gen, count bool) findings.UnifiedFinding {
		f := idFinding("/repo/a_test.go", 1, "MD5", 0, findings.SevCritical)
		f.TestFile, f.GeneratedFile, f.CountNonProduction = test, gen, count
		return f
	}
	r := BuildResult("1", "/repo", nil, []findings.UnifiedFinding{
		mk(false, false, false), mk(true, false, false), mk(false, true, false), mk(true, false, true),
	}, WithFailOn("high"))
	want := []bool{true, false, false, true}
	for i, e := range r.Entries() {
		if e.Failing != want[i] {
			t.Errorf("entry %d: Failing = %v, want %v", i, e.Failing, want[i])
		}
	}
	var buf bytes.Buffer
	if err := WriteGitHubAnnotationsWithOptions(&buf, r, GitHubAnnotationOptions{FailingOnly: true, Limit: 10, FailingLevel: "error"}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "::error"); n != 2 {
		t.Errorf("%d ::error annotations, want 2:\n%s", n, buf.String())
	}
}
