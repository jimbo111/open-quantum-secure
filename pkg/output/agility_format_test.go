package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// agilityFixture is a small scan result exercising every agility output:
// hardcoded and variable call sites, a config list without a hybrid group,
// a library below its PQC-capable release and one above it.
func agilityFixture() ScanResult {
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "/repo/src/Auth.java", Line: 10}, SourceEngine: "astgrep",
			Algorithm: &findings.Algorithm{Name: "RSA", Primitive: "pke", KeySize: 2048}, QuantumRisk: findings.QRVulnerable,
			Severity: findings.SevHigh, TargetAlgorithm: "ML-KEM-768", AlgorithmSource: findings.AlgSourceHardcoded},
		{Location: findings.Location{File: "/repo/src/Sign.java", Line: 7}, SourceEngine: "astgrep",
			RawIdentifier: "crypto-java-signature", AlgorithmSource: findings.AlgSourceVariable},
		{Location: findings.Location{File: "/repo/nginx.conf", Line: 4}, SourceEngine: "config-scanner",
			Algorithm: &findings.Algorithm{Name: "X25519", Primitive: "key-exchange"}, QuantumRisk: findings.QRVulnerable,
			Severity: findings.SevHigh, AlgorithmSource: findings.AlgSourceConfig},
		{Location: findings.Location{File: "/repo/nginx.conf", Line: 4}, SourceEngine: "config-scanner", Severity: findings.SevLow,
			RawIdentifier:   quantum.AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519",
			Recommendation:  "Add the hybrid X25519MLKEM768 as the first entry.",
			AlgorithmSource: findings.AlgSourceConfig},
		{Location: findings.Location{File: "/repo/pom.xml"}, SourceEngine: "syft", QuantumRisk: findings.QRUnknown, Severity: findings.SevInfo,
			RawIdentifier:   "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78",
			Dependency:      &findings.Dependency{Library: "org.bouncycastle:bcprov-jdk18on", Version: "1.78"},
			AlgorithmSource: findings.AlgSourceLibraryDefault},
		{Location: findings.Location{File: "/repo/bin/app", ArtifactType: "go-binary"}, SourceEngine: "binary-scanner",
			QuantumRisk: findings.QRUnknown, Severity: findings.SevInfo, RawIdentifier: "pkg:golang/stdlib@1.25.0",
			Dependency: &findings.Dependency{Library: "stdlib", Version: "1.25.0"}},
	}
	quantum.AnnotateAgility(ff)
	return BuildResult("test", "/repo", []string{"astgrep", "config-scanner", "syft", "binary-scanner"}, ff)
}

func TestBuildResult_Agility(t *testing.T) {
	r := agilityFixture()
	a := r.Agility
	if a == nil || !a.Assessed || a.Score == nil {
		t.Fatalf("agility report missing or unassessed: %+v", a)
	}
	if len(a.Dimensions) != 5 {
		t.Fatalf("want 5 dimensions, got %d", len(a.Dimensions))
	}
	// indirection 2/3 = 67, negotiation 0, libraries 1/2 = 50, coverage 4/5 = 80; size not assessed.
	if *a.Score != 49 || a.Grade != "D" {
		t.Errorf("overall = %d %s, want 49 D", *a.Score, a.Grade)
	}
	if d := a.Dimension(quantum.AgilityDimSize); d.Assessed {
		t.Error("size headroom must not be assessed without impact data")
	}

	// JSON shape: "agility" object; an unassessed dimension has no score key.
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Agility struct {
			Score      *int   `json:"score"`
			Grade      string `json:"grade"`
			Dimensions []map[string]json.RawMessage
			Actions    []struct{ Dimension, Action string }
		} `json:"agility"`
		Findings []struct {
			AlgorithmSource string `json:"algorithmSource"`
			Dependency      *struct {
				PQCReady      string `json:"pqcReady"`
				PQCMinVersion string `json:"pqcMinVersion"`
			} `json:"dependency"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Agility.Score == nil || *doc.Agility.Score != 49 {
		t.Errorf("json agility.score = %v", doc.Agility.Score)
	}
	for _, d := range doc.Agility.Dimensions {
		var id string
		_ = json.Unmarshal(d["id"], &id)
		_, hasScore := d["score"]
		_, hasReason := d["reason"]
		if id == quantum.AgilityDimSize {
			if hasScore || !hasReason {
				t.Errorf("unassessed dimension must carry a reason and no score: %s", d)
			}
		} else if !hasScore {
			t.Errorf("assessed dimension %s has no score", id)
		}
	}
	if len(doc.Agility.Actions) == 0 || !strings.HasPrefix(doc.Agility.Actions[0].Action, "Upgrade Bouncy Castle") {
		t.Errorf("actions = %+v", doc.Agility.Actions)
	}
	if doc.Findings[0].AlgorithmSource != "hardcoded" || doc.Findings[4].Dependency.PQCReady != "no" || doc.Findings[4].Dependency.PQCMinVersion != "1.79" {
		t.Errorf("per-finding agility fields missing in JSON: %+v", doc.Findings)
	}
}

func TestCBOM_AgilityProperties(t *testing.T) {
	bom := buildCBOM(agilityFixture())
	meta := map[string]string{}
	for _, p := range bom.Metadata.Properties {
		meta[p.Name] = p.Value
	}
	for name, want := range map[string]string{
		"oqs:agility:score":                            "49",
		"oqs:agility:grade":                            "D",
		"oqs:agility:" + quantum.AgilityDimIndirection: "67",
		"oqs:agility:" + quantum.AgilityDimNegotiation: "0",
		"oqs:agility:" + quantum.AgilityDimLibraries:   "50",
		"oqs:agility:" + quantum.AgilityDimSize:        "not-assessed",
		"oqs:agility:" + quantum.AgilityDimCoverage:    "80",
	} {
		if meta[name] != want {
			t.Errorf("metadata %s = %q, want %q", name, meta[name], want)
		}
	}
	if meta["oqs:agility:"+quantum.AgilityDimSize+":summary"] == "" || !strings.HasPrefix(meta["oqs:agility:action:1"], "Upgrade Bouncy Castle") {
		t.Errorf("missing summary/action properties: %v", meta)
	}

	prop := func(c cdxComponent, name string) string {
		for _, p := range c.Properties {
			if p.Name == name {
				return p.Value
			}
		}
		return ""
	}
	var sawBC, sawGo, sawRSA bool
	for _, c := range bom.Components {
		switch {
		case c.Type == "library" && strings.Contains(c.Name, "bcprov"):
			sawBC = true
			if prop(c, "oqs:pqcReady") != "no" || prop(c, "oqs:pqcMinVersion") != "1.79" || prop(c, "oqs:algorithmSource") != "library-default" {
				t.Errorf("bcprov component properties: %+v", c.Properties)
			}
		case c.Type == "library" && c.Name == "stdlib":
			sawGo = true
			if prop(c, "oqs:pqcReady") != "yes" || prop(c, "oqs:pqcMinVersion") != "1.24" {
				t.Errorf("stdlib component properties: %+v", c.Properties)
			}
		case strings.HasPrefix(c.Name, "RSA"):
			sawRSA = true
			if prop(c, "oqs:algorithmSource") != "hardcoded" {
				t.Errorf("RSA component: oqs:algorithmSource = %q", prop(c, "oqs:algorithmSource"))
			}
		}
	}
	if !sawBC || !sawGo || !sawRSA {
		t.Errorf("components missing: bcprov=%v stdlib=%v rsa=%v", sawBC, sawGo, sawRSA)
	}
}

func TestSARIF_AgilityRunProperties(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, agilityFixture()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
			Results    []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	props := doc.Runs[0].Properties
	if props["oqs:agility:score"] != float64(49) || props["oqs:agility:grade"] != "D" {
		t.Errorf("run properties: %v", props)
	}
	if props["oqs:agility:"+quantum.AgilityDimSize] != "not-assessed" || props["oqs:agility:"+quantum.AgilityDimIndirection] != float64(67) {
		t.Errorf("dimension properties: %v", props)
	}
	if acts, ok := props["oqs:agility:actions"].([]any); !ok || len(acts) == 0 {
		t.Errorf("actions missing: %v", props["oqs:agility:actions"])
	}
	found := false
	for _, res := range doc.Runs[0].Results {
		if res.Properties["algorithmSource"] == "hardcoded" {
			found = true
		}
	}
	if !found {
		t.Error("no SARIF result carries algorithmSource=hardcoded")
	}
}

func TestCSV_AgilityColumns(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, agilityFixture()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	h := rows[0]
	// The identity columns (ruleId, fingerprint, baselineState) follow the
	// agility columns; everything before them keeps its position.
	n := len(h) - 3
	if h[n-3] != "algorithmSource" || h[n-2] != "pqcReady" || h[n-1] != "pqcMinVersion" {
		t.Fatalf("agility columns must follow relativeFile, header tail = %v", h[n-3:])
	}
	if h[0] != "severity" || h[n-4] != "relativeFile" {
		t.Errorf("existing column positions changed: %v", h)
	}
	if got := rows[1][n-3]; got != "hardcoded" {
		t.Errorf("row 1 algorithmSource = %q", got)
	}
	if got := rows[5]; got[n-3] != "library-default" || got[n-2] != "no" || got[n-1] != "1.79" {
		t.Errorf("bcprov row tail = %v", got[n-3:])
	}
}

func TestHTMLAndTable_AgilitySection(t *testing.T) {
	r := agilityFixture()
	var html bytes.Buffer
	if err := WriteHTML(&html, r); err != nil {
		t.Fatal(err)
	}
	out := html.String()
	for _, want := range []string{
		`id="crypto-agility"`, "Algorithm indirection", "Size headroom", "not assessed",
		"Upgrade Bouncy Castle (bcprov) 1.78 to &gt;= 1.79", "NIST CSWP 39",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
	if i, j := strings.Index(out, "Risk Breakdown"), strings.Index(out, `id="crypto-agility"`); i < 0 || j < i {
		t.Error("the agility section must follow the risk breakdown")
	}

	var table bytes.Buffer
	if err := WriteTable(&table, r); err != nil {
		t.Fatal(err)
	}
	tout := table.String()
	for _, want := range []string{"Crypto-Agility Score:    49/100 (Grade: D)", "size headroom n/a", "1. Upgrade Bouncy Castle"} {
		if !strings.Contains(tout, want) {
			t.Errorf("table summary missing %q in:\n%s", want, tout)
		}
	}

	// Nothing to assess: the table stays silent, HTML says so.
	empty := BuildResult("test", "/repo", []string{"astgrep"}, nil)
	table.Reset()
	if err := WriteTable(&table, empty); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(table.String(), "Crypto-Agility") {
		t.Error("an unassessed report must not print an agility score")
	}
	html.Reset()
	if err := WriteHTML(&html, empty); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "Overall: <span class=\"agility-na\">not assessed</span>") {
		t.Error("HTML must state that agility was not assessed")
	}
}
