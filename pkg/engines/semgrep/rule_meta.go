package semgrep

import (
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// Rule metadata resolution.
//
// semgrep's SARIF output does not carry a rule's custom `metadata` block: a
// rule descriptor's `properties` holds only `precision` and `tags`. It also
// prefixes every rule id with the dotted path of the rules directory, e.g.
// "tmp.oqs-semgrep-rules-109720327.js-node-ec-keygen". The algorithm and
// primitive a rule declares are therefore read from the rule YAML itself and
// looked up by the trailing part of the SARIF rule id.

// ruleFile is the subset of a semgrep rule file the engine needs.
type ruleFile struct {
	Rules []struct {
		ID        string   `yaml:"id"`
		Languages []string `yaml:"languages"`
		Metadata  struct {
			Algorithm string `yaml:"algorithm"`
			Primitive string `yaml:"primitive"`
		} `yaml:"metadata"`
	} `yaml:"rules"`
}

// walkRuleFiles calls fn with every .yaml/.yml rule file under root that
// parses. Files that cannot be read or parsed are skipped: semgrep reports
// those itself.
func walkRuleFiles(fsys fs.FS, root string, fn func(ruleFile)) {
	_ = fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".yaml") && !strings.HasSuffix(d.Name(), ".yml") {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return nil
		}
		var rf ruleFile
		if err := yaml.Unmarshal(data, &rf); err != nil {
			return nil
		}
		fn(rf)
		return nil
	})
}

// loadRuleMetaFromFS reads every rule file under root and returns rule id ->
// declared metadata. A finding whose rule has no metadata still falls back
// to rule-id inference.
func loadRuleMetaFromFS(fsys fs.FS, root string) map[string]ruleMetadata {
	meta := make(map[string]ruleMetadata)
	walkRuleFiles(fsys, root, func(rf ruleFile) {
		for _, r := range rf.Rules {
			if r.ID == "" {
				continue
			}
			meta[r.ID] = ruleMetadata{
				Algorithm: strings.TrimSpace(r.Metadata.Algorithm),
				Primitive: strings.TrimSpace(r.Metadata.Primitive),
			}
		}
	})
	return meta
}

// semgrepLanguageAliases maps semgrep's alternative language names to the
// names engines.LanguageExtensions uses.
var semgrepLanguageAliases = map[string]string{
	"js": "javascript", "ts": "typescript", "py": "python", "golang": "go",
	"c++": "cpp", "c#": "csharp", "kt": "kotlin", "rb": "ruby",
}

// loadRuleLanguagesFromFS returns the sorted languages the rules under root
// are written for, in engines.LanguageExtensions names. Languages the scanner
// has no file extensions for (generic, regex, ...) are left out, so a set of
// only such rules yields nil: no language filter.
func loadRuleLanguagesFromFS(fsys fs.FS, root string) []string {
	set := map[string]bool{}
	walkRuleFiles(fsys, root, func(rf ruleFile) {
		for _, r := range rf.Rules {
			for _, l := range r.Languages {
				l = strings.ToLower(strings.TrimSpace(l))
				if alias, ok := semgrepLanguageAliases[l]; ok {
					l = alias
				}
				if _, known := engines.LanguageExtensions[l]; known {
					set[l] = true
				}
			}
		}
	})
	var out []string
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

var (
	embeddedRuleMetaOnce sync.Once
	embeddedRuleMetaMap  map[string]ruleMetadata

	embeddedRuleLanguagesOnce sync.Once
	embeddedRuleLanguagesList []string
)

// embeddedRuleMeta returns the metadata declared by the embedded rules,
// parsed once. The returned map must not be modified.
func embeddedRuleMeta() map[string]ruleMetadata {
	embeddedRuleMetaOnce.Do(func() {
		embeddedRuleMetaMap = loadRuleMetaFromFS(embeddedRules, "rules/crypto-taint")
	})
	return embeddedRuleMetaMap
}

// embeddedRuleLanguages returns the languages of the embedded rules, parsed
// once. The returned slice must not be modified.
func embeddedRuleLanguages() []string {
	embeddedRuleLanguagesOnce.Do(func() {
		embeddedRuleLanguagesList = loadRuleLanguagesFromFS(embeddedRules, "rules/crypto-taint")
	})
	return embeddedRuleLanguagesList
}

// lookupRuleMeta finds ruleID in m by exact match or, failing that, by the
// longest rule id that is a dot-delimited suffix of it (semgrep prefixes rule
// ids with the rules directory path).
func lookupRuleMeta(m map[string]ruleMetadata, ruleID string) ruleMetadata {
	if meta, ok := m[ruleID]; ok {
		return meta
	}
	best := ""
	for id := range m {
		if len(id) > len(best) && strings.HasSuffix(ruleID, "."+id) {
			best = id
		}
	}
	return m[best]
}

// tempRulesDirPrefix matches the dotted path semgrep derives from the temp
// directory the embedded rules are extracted to, up to and including the
// random directory name: "tmp.oqs-semgrep-rules-784027657." (possibly with
// more leading components on systems whose temp dir is nested).
var tempRulesDirPrefix = regexp.MustCompile(`^(?:.*\.)?oqs-semgrep-rules-[0-9A-Za-z]+\.`)

// stableRuleID returns the rule id as written in the rule file. semgrep
// prefixes it with the dotted path of the rules directory, which for the
// embedded rules is a fresh temp directory on every run — the id, and with
// it every finding's rawIdentifier, changed from scan to scan. The prefix is
// removed by matching the known rule ids; an id from a rule that is not in
// yamlMeta only loses the temp-directory part.
func stableRuleID(ruleID string, yamlMeta map[string]ruleMetadata) string {
	if _, ok := yamlMeta[ruleID]; ok {
		return ruleID
	}
	best := ""
	for id := range yamlMeta {
		if len(id) > len(best) && strings.HasSuffix(ruleID, "."+id) {
			best = id
		}
	}
	if best != "" {
		return best
	}
	return tempRulesDirPrefix.ReplaceAllString(ruleID, "")
}

// resolveRuleMeta returns the metadata for a SARIF rule id. Values found in
// the SARIF rule descriptor (other semgrep versions or output modes may
// include them) take precedence field by field; the rule YAML fills the rest.
func resolveRuleMeta(ruleID string, sarifMeta, yamlMeta map[string]ruleMetadata) ruleMetadata {
	if ruleID == "" {
		return ruleMetadata{}
	}
	meta := sarifMeta[ruleID]
	fromYAML := lookupRuleMeta(yamlMeta, ruleID)
	if meta.Algorithm == "" {
		meta.Algorithm = fromYAML.Algorithm
	}
	if meta.Primitive == "" {
		meta.Primitive = fromYAML.Primitive
	}
	return meta
}

// algorithmMarker introduces an algorithm name captured by a rule
// metavariable. SARIF exposes no metavariable bindings, but semgrep
// interpolates them into the rule message, so a rule whose algorithm depends
// on the matched code ends its message with "[algorithm=$ALG]".
const algorithmMarker = "[algorithm="

// capturedAlgorithmRe bounds what is accepted as a captured algorithm name:
// the text comes from scanned source code.
var capturedAlgorithmRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/ -]{0,63}$`)

// algorithmFromMessage extracts the algorithm name from an
// "[algorithm=NAME]" marker in a result message. It returns "" when there is
// no marker, the metavariable was left unbound ("$ALG"), or the captured
// text does not look like an algorithm name.
func algorithmFromMessage(msg string) string {
	i := strings.LastIndex(msg, algorithmMarker)
	if i < 0 {
		return ""
	}
	rest := msg[i+len(algorithmMarker):]
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return ""
	}
	name := strings.TrimSpace(rest[:end])
	if !capturedAlgorithmRe.MatchString(name) {
		return ""
	}
	return name
}

// primitiveForCapturedAlgorithm maps an algorithm name captured from source
// (WebCrypto spellings) to a primitive. The rule's own primitive cannot be
// used: one rule matches signature, key-agreement, cipher and MAC algorithms.
// Unknown names get no primitive rather than a guessed one.
func primitiveForCapturedAlgorithm(name string) string {
	u := strings.ToUpper(name)
	switch {
	case u == "ECDSA" || u == "ED25519" || u == "ED448" || u == "RSA-PSS" || strings.HasPrefix(u, "RSASSA"):
		return "signature"
	case u == "ECDH" || u == "X25519" || u == "X448":
		return "key-exchange"
	case u == "RSA-OAEP":
		return "pke"
	case strings.HasPrefix(u, "AES"):
		return "symmetric"
	case u == "HMAC":
		return "mac"
	}
	return ""
}
