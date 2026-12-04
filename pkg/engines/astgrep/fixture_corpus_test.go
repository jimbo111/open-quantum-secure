package astgrep

// Fixture corpus for the embedded rules: testdata/corpus holds one source
// file per rule language. Lines carry markers in a trailing comment:
//
//	want: <rule-id> => <algorithm> [ks=<bits>] [prim=<primitive>] [nonsec]
//	                                              a finding expected on this line;
//	                                              prim= additionally pins its primitive;
//	                                              nonsec: it is marked a non-security use
//	want: <rule-id> => -                          a finding with no algorithm
//	nohit: <rule-id>                              a near miss the rule must not report
//
// Several markers on one line are separated by " | ".
//
// TestFixtureCorpusCoversEveryRule always runs and keeps the corpus complete
// (every embedded rule has at least one positive and one negative example).
// TestE2E_FixtureCorpus runs the real ast-grep binary over the corpus and
// requires the findings to equal the `want:` markers exactly — so a `nohit:`
// line, or any unmarked line, that produces a finding fails the test. It is
// opt-in via OQS_ASTGREP_E2E=1 because it needs ast-grep on PATH.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const corpusDir = "testdata/corpus"

// corpusExpectation is one finding, in the form both the markers and the
// scan results are reduced to.
type corpusExpectation struct {
	File    string
	Line    int
	RuleID  string
	Algo    string // "-" when the finding carries no algorithm
	KeySize int
	Prim    string // "" unless the marker pins the primitive with prim=
	NonSec  bool   // the finding is marked a non-security use
}

func (e corpusExpectation) String() string {
	s := fmt.Sprintf("%s:%d %s => %s", e.File, e.Line, e.RuleID, e.Algo)
	if e.KeySize != 0 {
		s += fmt.Sprintf(" ks=%d", e.KeySize)
	}
	if e.Prim != "" {
		s += " prim=" + e.Prim
	}
	if e.NonSec {
		s += " nonsec"
	}
	return s
}

var (
	wantMarkerRE  = regexp.MustCompile(`want: (\S+) => (\S+)(?: ks=(\d+))?(?: prim=([a-z-]+))?( nonsec\b)?`)
	nohitMarkerRE = regexp.MustCompile(`nohit: (\S+)`)
)

// loadCorpus parses every marker in testdata/corpus. It returns the expected
// findings, and the set of rule ids that have a `nohit:` marker.
func loadCorpus(t *testing.T) (wants []corpusExpectation, nohits map[string]bool) {
	t.Helper()
	entries, err := os.ReadDir(corpusDir)
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	nohits = map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(corpusDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			for _, m := range wantMarkerRE.FindAllStringSubmatch(line, -1) {
				if strings.HasPrefix(m[1], "<") { // the format description itself
					continue
				}
				ks := 0
				if m[3] != "" {
					ks, _ = strconv.Atoi(m[3])
				}
				wants = append(wants, corpusExpectation{entry.Name(), i + 1, m[1], m[2], ks, m[4], m[5] != ""})
			}
			for _, m := range nohitMarkerRE.FindAllStringSubmatch(line, -1) {
				if strings.HasPrefix(m[1], "<") {
					continue
				}
				nohits[m[1]] = true
			}
		}
	}
	return wants, nohits
}

func TestFixtureCorpusCoversEveryRule(t *testing.T) {
	wants, nohits := loadCorpus(t)
	positive := map[string]bool{}
	for _, w := range wants {
		positive[w.RuleID] = true
	}
	known := map[string]bool{}
	for _, r := range embeddedRuleDocs(t) {
		known[r.ID] = true
		if !positive[r.ID] {
			t.Errorf("rule %q has no `want:` (positive) fixture in %s", r.ID, corpusDir)
		}
		if !nohits[r.ID] {
			t.Errorf("rule %q has no `nohit:` (negative) fixture in %s", r.ID, corpusDir)
		}
	}
	for id := range positive {
		if !known[id] {
			t.Errorf("corpus has a `want:` marker for unknown rule %q", id)
		}
	}
	for id := range nohits {
		if !known[id] {
			t.Errorf("corpus has a `nohit:` marker for unknown rule %q", id)
		}
	}
}

// sample.cpp must stay sample.c with "-cpp" rule ids, like the rule files.
func TestFixtureCorpus_CppMirrorsC(t *testing.T) {
	c, err := os.ReadFile(filepath.Join(corpusDir, "sample.c"))
	if err != nil {
		t.Fatal(err)
	}
	cpp, err := os.ReadFile(filepath.Join(corpusDir, "sample.cpp"))
	if err != nil {
		t.Fatal(err)
	}
	idRE := regexp.MustCompile(`((?:want|nohit): crypto-openssl-[a-z0-9-]+)`)
	cLines := strings.Split(string(c), "\n")
	cppLines := strings.Split(string(cpp), "\n")
	if len(cLines) != len(cppLines) {
		t.Fatalf("sample.c has %d lines, sample.cpp has %d", len(cLines), len(cppLines))
	}
	for i := range cLines {
		if i < 2 { // header comment differs
			continue
		}
		if want := idRE.ReplaceAllString(cLines[i], "${1}-cpp"); want != cppLines[i] {
			t.Errorf("sample.cpp line %d:\n got  %s\n want %s", i+1, cppLines[i], want)
		}
	}
}

func TestE2E_FixtureCorpus(t *testing.T) {
	if os.Getenv("OQS_ASTGREP_E2E") == "" {
		t.Skip("set OQS_ASTGREP_E2E=1 to run against a real ast-grep binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_ASTGREP_E2E is set but ast-grep is not on PATH")
	}
	t.Logf("ast-grep version: %s", e.Version())

	abs, err := filepath.Abs(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: abs})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	count := func(list []corpusExpectation) map[corpusExpectation]int {
		out := map[corpusExpectation]int{}
		for _, x := range list {
			out[x]++
		}
		return out
	}
	wants, _ := loadCorpus(t)
	// The primitive is compared only where a marker pins it.
	type site struct {
		file, rule string
		line       int
	}
	primPinned := map[site]bool{}
	for _, w := range wants {
		if w.Prim != "" {
			primPinned[site{w.File, w.RuleID, w.Line}] = true
		}
	}
	var got []corpusExpectation
	for _, f := range res {
		x := corpusExpectation{
			File:   filepath.Base(f.Location.File),
			Line:   f.Location.Line,
			RuleID: f.RawIdentifier,
			Algo:   "-",
			NonSec: f.NonSecurityUse,
		}
		if f.Algorithm != nil {
			x.Algo, x.KeySize = f.Algorithm.Name, f.Algorithm.KeySize
			if primPinned[site{x.File, x.RuleID, x.Line}] {
				x.Prim = f.Algorithm.Primitive
			}
		}
		got = append(got, x)
	}
	wantN, gotN := count(wants), count(got)

	var problems []string
	for x, n := range wantN {
		if gotN[x] != n {
			problems = append(problems, fmt.Sprintf("missing   %s (want %d, got %d)", x, n, gotN[x]))
		}
	}
	for x, n := range gotN {
		if wantN[x] == 0 {
			problems = append(problems, fmt.Sprintf("unexpected %s (x%d)", x, n))
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	t.Logf("%d findings, %d expected", len(got), len(wants))

	// Acceptance cases, end to end, including how the classifier reads them.
	type key struct{ file, snippet string }
	lineOf := func(file, snippet string) int {
		data, err := os.ReadFile(filepath.Join(corpusDir, file))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, snippet) {
				return i + 1
			}
		}
		t.Fatalf("%s: snippet %q not found", file, snippet)
		return 0
	}
	acceptance := []struct {
		k        key
		rule     string
		algo     string
		keySize  int
		wantRisk quantum.Risk
	}{
		{key{"sample.py", "h = hashlib.sha256()  #"}, "crypto-python-hashlib-sha256", "SHA-256", 0, ""},
		{key{"sample.py", "rsa.generate_private_key(public_exponent=65537, key_size=2048)"}, "crypto-python-cryptography-hazmat-rsa", "RSA", 2048, quantum.RiskVulnerable},
		{key{"sample.go", "ecdh.X25519().GenerateKey(rand.Reader)"}, "crypto-go-ecdh-generate-key", "X25519", 0, quantum.RiskVulnerable},
		{key{"sample.go", "mlkem.GenerateKey768()"}, "crypto-go-mlkem-768", "ML-KEM-768", 0, quantum.RiskSafe},
		{key{"sample.go", "tls.X25519MLKEM768, tls.X25519}"}, "crypto-go-tls-curve-preferences", "X25519MLKEM768", 0, quantum.RiskSafe},
		{key{"sample.cpp", "EVP_EncryptInit_ex(c, EVP_aes_256_gcm()"}, "crypto-openssl-evp-encrypt-init-ex-cpp", "AES", 256, ""},
		{key{"sample.cpp", `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")`}, "crypto-openssl-tls-groups-list-cpp", "X25519MLKEM768", 0, quantum.RiskSafe},
	}
	for _, a := range acceptance {
		line := lineOf(a.k.file, a.k.snippet)
		found := false
		for _, f := range res {
			if filepath.Base(f.Location.File) != a.k.file || f.Location.Line != line || f.RawIdentifier != a.rule {
				continue
			}
			found = true
			if f.Algorithm == nil || f.Algorithm.Name != a.algo || f.Algorithm.KeySize != a.keySize {
				t.Errorf("%s:%d %s: algorithm = %+v, want %s ks=%d", a.k.file, line, a.rule, f.Algorithm, a.algo, a.keySize)
				continue
			}
			if a.wantRisk != "" {
				c := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, f.Algorithm.KeySize)
				if c.Risk != a.wantRisk {
					t.Errorf("%s:%d %s (%s): risk = %s, want %s", a.k.file, line, a.rule, a.algo, c.Risk, a.wantRisk)
				}
			}
		}
		if !found {
			t.Errorf("acceptance: no %s finding at %s:%d (%s)", a.rule, a.k.file, line, a.k.snippet)
		}
	}
}

// Exclude patterns must reach the real CLI in a form it honours.
func TestE2E_ExcludePatterns(t *testing.T) {
	if os.Getenv("OQS_ASTGREP_E2E") == "" {
		t.Skip("set OQS_ASTGREP_E2E=1 to run against a real ast-grep binary")
	}
	e := New()
	if !e.Available() {
		t.Fatal("OQS_ASTGREP_E2E is set but ast-grep is not on PATH")
	}
	dir := t.TempDir()
	src := "import hashlib\nh = hashlib.md5()\n"
	for _, rel := range []string{"app/a.py", "vendor/lib/b.py"} {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(excludes []string) []string {
		res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: dir, ExcludePatterns: excludes})
		if err != nil {
			t.Fatalf("Scan(%v): %v", excludes, err)
		}
		var files []string
		for _, f := range res {
			rel, _ := filepath.Rel(dir, f.Location.File)
			files = append(files, filepath.ToSlash(rel))
		}
		sort.Strings(files)
		return files
	}
	if got := scan(nil); strings.Join(got, ",") != "app/a.py,vendor/lib/b.py" {
		t.Fatalf("without excludes: findings in %v, want both files", got)
	}
	if got := scan([]string{"vendor/**"}); strings.Join(got, ",") != "app/a.py" {
		t.Errorf("with vendor/** excluded: findings in %v, want only app/a.py", got)
	}
}

// The ast-grep release the rules were verified against is pinned in the
// engine manifest (`engines install`, and the CI e2e job, which reads the
// manifest) and in the Dockerfile. They must name the same version, and so
// must any rule comment that cites one.
func TestAstGrepVersionPinsAgree(t *testing.T) {
	read := func(rel string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(data)
	}
	docker := regexp.MustCompile(`ARG AST_GREP_VERSION=(\S+)`).FindStringSubmatch(read("Dockerfile"))
	if docker == nil {
		t.Fatal("Dockerfile has no ARG AST_GREP_VERSION")
	}
	manifest := regexp.MustCompile(`(?s)"astgrep":\s*\{\s*"version":\s*"([^"]+)"`).
		FindStringSubmatch(read(filepath.Join("pkg", "enginemgr", "manifest.json")))
	if manifest == nil {
		t.Fatal("engine manifest has no astgrep version")
	}
	if docker[1] != manifest[1] {
		t.Errorf("ast-grep pins differ: Dockerfile %s, engine manifest %s", docker[1], manifest[1])
	}
	entries, err := embeddedRules.ReadDir("rules")
	if err != nil {
		t.Fatal(err)
	}
	cite := regexp.MustCompile(`ast-grep (\d+\.\d+(?:\.\d+)?)`)
	for _, entry := range entries {
		data, _ := embeddedRules.ReadFile("rules/" + entry.Name())
		for _, m := range cite.FindAllStringSubmatch(string(data), -1) {
			if m[1] != manifest[1] {
				t.Errorf("%s cites ast-grep %s, pinned version is %s", entry.Name(), m[1], manifest[1])
			}
		}
	}
}
