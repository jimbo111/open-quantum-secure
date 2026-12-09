package astgrep

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

//go:embed rules/*.yml
var embeddedRules embed.FS

// rawMatch mirrors a single entry in ast-grep's JSON array output.
type rawMatch struct {
	Text     string      `json:"text"`
	Range    rawRange    `json:"range"`
	File     string      `json:"file"`
	Language string      `json:"language"`
	RuleID   string      `json:"ruleId"`
	Message  string      `json:"message"`
	Severity string      `json:"severity"`
	MetaVars rawMetaVars `json:"metaVariables"`
}

type rawRange struct {
	Start rawPosition `json:"start"`
	End   rawPosition `json:"end"`
}

type rawPosition struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// rawMetaVars holds captured metavariable bindings from ast-grep rules.
type rawMetaVars map[string]rawMetaVar

type rawMetaVar struct {
	Text string `json:"text"`
}

// UnmarshalJSON accepts both metaVariables shapes: the real ast-grep CLI
// (>=0.12) nests single captures under a "single" key —
// {"single": {"BITS": {"text": "2048", ...}}, "multi": {...}, "transformed": {...}}
// — while older fixtures (and this package's earlier tests) used a flat
// {"BITS": {"text": "2048"}} map. Without the nested branch every capture is
// silently dropped against the real CLI, killing algorithm/key-size
// extraction. "multi" and "transformed" captures are intentionally ignored.
func (mv *rawMetaVars) UnmarshalJSON(data []byte) error {
	var nested struct {
		Single map[string]rawMetaVar `json:"single"`
	}
	if err := json.Unmarshal(data, &nested); err == nil && nested.Single != nil {
		*mv = nested.Single
		return nil
	}
	var flat map[string]rawMetaVar
	if err := json.Unmarshal(data, &flat); err != nil {
		return err
	}
	// A flat map that was actually the nested form (e.g. empty "single")
	// would leave junk keys, but rawMetaVar decoding of the nested objects
	// yields empty Text values which every consumer treats as absent.
	delete(flat, "single")
	delete(flat, "multi")
	delete(flat, "transformed")
	*mv = flat
	return nil
}

// Engine is the ast-grep engine wrapper.
type Engine struct {
	binaryPath string
	rulesDir   string // external rules dir, empty = use embedded
}

// New creates an ast-grep engine, searching for the binary and rules in known
// locations. ast-grep's `-r` flag accepts a single file (not a directory), so
// rules from the embedded set or an external rules dir are flattened into one
// multi-doc YAML file before invocation. See resolveRulesFile.
func New(engineDirs ...string) *Engine {
	e := &Engine{}
	e.binaryPath = e.findBinary(engineDirs)
	e.rulesDir = findRulesDir(engineDirs)
	return e
}

func (e *Engine) Name() string       { return "astgrep" }
func (e *Engine) Tier() engines.Tier { return engines.Tier1Pattern }
func (e *Engine) Available() bool    { return e.binaryPath != "" }
func (e *Engine) Version() string    { return engines.ProbeVersion(e.binaryPath) }

// SupportedLanguages returns the languages that have at least one embedded
// rule, read from the rules' own `language:` fields. ast-grep itself parses
// more languages, but advertising one with no rules would let the scanner
// report a clean result for code nothing looked at.
func (e *Engine) SupportedLanguages() []string {
	return embeddedRuleLanguages()
}

var (
	ruleLanguagesOnce sync.Once
	ruleLanguages     []string
)

// embeddedRuleLanguages returns the sorted, de-duplicated `language:` values
// of the embedded rule set.
func embeddedRuleLanguages() []string {
	ruleLanguagesOnce.Do(func() {
		set := map[string]bool{}
		entries, err := fs.ReadDir(embeddedRules, "rules")
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yml") {
				continue
			}
			data, err := embeddedRules.ReadFile("rules/" + entry.Name())
			if err != nil {
				continue
			}
			var wrapper struct {
				Rules []struct {
					Language string `yaml:"language"`
				} `yaml:"rules"`
			}
			if err := yaml.Unmarshal(data, &wrapper); err != nil {
				continue
			}
			for _, r := range wrapper.Rules {
				if lang := strings.ToLower(strings.TrimSpace(r.Language)); lang != "" {
					set[lang] = true
				}
			}
		}
		for lang := range set {
			ruleLanguages = append(ruleLanguages, lang)
		}
		sort.Strings(ruleLanguages)
	})
	return append([]string(nil), ruleLanguages...)
}

// scanArgs builds the ast-grep command line for one target (the scan root).
// See scanArgsFor.
func scanArgs(target, rulesFile string, excludes []string) []string {
	return scanArgsFor([]string{target}, rulesFile, excludes)
}

// scanArgsFor builds the ast-grep command line for targets: the scan root,
// or the individual files of a changed-file scan. Exclude patterns are
// passed as negated --globs so excluded trees are neither parsed nor
// reported; blank patterns and ones that are already negations are dropped.
//
// ast-grep resolves --globs like .gitignore lines relative to its working
// directory, not to the scan target, so a bare "vendor/**" excludes nothing
// when the target is an absolute path (verified against ast-grep 0.38.0).
// Unanchored patterns therefore get a "**/" prefix, which also gives them the
// any-depth meaning the orchestrator's own exclude filter applies.
//
// --json=compact: the default (pretty) style spends a third of the output
// on indentation that is parsed and thrown away.
func scanArgsFor(targets []string, rulesFile string, excludes []string) []string {
	args := make([]string, 0, len(targets)+4+2*len(excludes))
	args = append(args, "scan")
	args = append(args, targets...)
	args = append(args, "--json=compact")
	if rulesFile != "" {
		args = append(args, "--rule", rulesFile)
	}
	for _, pattern := range excludes {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" || strings.HasPrefix(pattern, "!") {
			continue
		}
		pattern = filepath.ToSlash(pattern)
		if !strings.HasPrefix(pattern, "**/") && !strings.HasPrefix(pattern, "/") {
			pattern = "**/" + pattern
		}
		args = append(args, "--globs", "!"+pattern)
	}
	return args
}

// changedTargets returns the files a changed-file scan hands to ast-grep.
// A file named on the command line bypasses everything ast-grep applies
// while walking a tree — --globs, hidden-file skipping and .gitignore — so
// the list is filtered here to what a walk of the scan root would visit,
// which keeps a changed-file scan identical to a full scan for those files.
func changedTargets(ctx context.Context, opts engines.ScanOptions) (files []string, restricted bool) {
	files, restricted = engines.ChangedTargets(opts)
	if !restricted {
		return nil, false
	}
	visible := files[:0]
	for _, f := range files {
		if !engines.HasHiddenComponent(opts.TargetPath, f) {
			visible = append(visible, f)
		}
	}
	return engines.DropGitIgnored(ctx, opts.TargetPath, visible, true), true
}

// Scan runs ast-grep and normalizes its JSON output into UnifiedFindings.
// With opts.ChangedFiles set, only those files are scanned.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if !e.Available() {
		return nil, fmt.Errorf("ast-grep binary not found")
	}

	files, restricted := changedTargets(ctx, opts)
	if restricted && len(files) == 0 {
		return nil, nil
	}

	rulesFile, tmpCleanup, ruleMetaByID, err := e.resolveRulesFile()
	if err != nil {
		return nil, fmt.Errorf("astgrep rules: %w", err)
	}
	if tmpCleanup != nil {
		defer tmpCleanup()
	}

	if !restricted {
		// Run inside the scan root: ast-grep matches --globs against paths
		// relative to its working directory, so from anywhere else an
		// exclude such as "build/**" also matches a directory ABOVE the
		// root (a checkout under /home/ci/build/ lost every finding).
		return e.run(ctx, engines.ScanRootDir(opts.TargetPath), scanArgs(opts.TargetPath, rulesFile, opts.ExcludePatterns), ruleMetaByID)
	}
	// Explicit files are already filtered against the exclude patterns, and
	// ast-grep does not apply --globs to them.
	var result []findings.UnifiedFinding
	for _, batch := range engines.BatchFileArgs(files) {
		ff, err := e.run(ctx, "", scanArgsFor(batch, rulesFile, nil), ruleMetaByID)
		if err != nil {
			return nil, err
		}
		result = append(result, ff...)
	}
	return result, nil
}

// run executes one ast-grep invocation in dir ("" = the scanner's own
// working directory) and normalizes its matches.
func (e *Engine) run(ctx context.Context, dir string, args []string, ruleMetaByID map[string]ruleMeta) ([]findings.UnifiedFinding, error) {
	out, stderrMsg, err := engines.RunSubprocessDir(ctx, dir, e.binaryPath, args...)
	if err != nil {
		// Propagate context cancellation before attempting to parse partial output.
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ast-grep: %w", ctx.Err())
		}
		// ast-grep exits non-zero when findings are present (similar to grep).
		// Only fail if output is empty.
		if len(out) == 0 {
			if stderrMsg != "" {
				return nil, fmt.Errorf("astgrep failed: %w: %s", err, stderrMsg)
			}
			return nil, fmt.Errorf("astgrep failed: %w", err)
		}
	}

	if len(out) == 0 {
		return nil, nil
	}

	var matches []rawMatch
	if err := json.Unmarshal(out, &matches); err != nil {
		return nil, fmt.Errorf("astgrep JSON parse: %w", err)
	}

	result := make([]findings.UnifiedFinding, 0, len(matches))
	for _, m := range matches {
		result = append(result, normalize(m, ruleMetaByID))
	}

	return result, nil
}

// resolveRulesFile returns the path to a single multi-doc YAML file that
// ast-grep can consume via `-r`. ast-grep's `-r/--rule` accepts one rule file,
// not a directory; passing a dir surfaces as `Is a directory (os error 21)`.
//
// Embedded rules use a `rules: [...]` wrapper format (one file groups many
// rules); ast-grep instead expects one rule per YAML document. We flatten the
// wrapper into multi-doc YAML so a single `-r tmpfile` call covers them all.
//
// External rule dirs (found via findRulesDir) are assumed to already use the
// ast-grep-native one-rule-per-file format; we still concatenate them into a
// multi-doc file so the caller has one clean argument.
//
// The second return value is a cleanup function (always non-nil for the embed
// path; nil-safe at the call site). The third is the ruleID -> metadata map
// harvested from the flattened docs; ast-grep's JSON output does not echo rule
// metadata per match, so it must be recorded here at rule-load time.
//
// An external rules dir (an `astgrep-rules` directory in an --engines-dir)
// is a rule pack that ADDS to the embedded rules: both sets are loaded, and
// an external rule whose id equals an embedded rule's id replaces that rule
// (and its metadata). A custom pack used to replace the whole built-in set,
// so adding one in-house rule silently switched off every built-in one.
func (e *Engine) resolveRulesFile() (string, func(), map[string]ruleMeta, error) {
	docs, err := loadEmbeddedRuleDocs()
	if err != nil {
		return "", nil, nil, err
	}
	if e.rulesDir != "" {
		external, err := loadExternalRuleDocs(e.rulesDir)
		if err != nil {
			return "", nil, nil, err
		}
		docs = mergeRuleDocs(docs, external)
	}
	path, cleanup, err := writeRulesTempFile(docs)
	if err != nil {
		return "", nil, nil, err
	}
	return path, cleanup, ruleMetaFromDocs(docs), nil
}

// mergeRuleDocs returns base with overlay applied: an overlay rule whose id
// matches a base rule takes that rule's place, every other overlay rule is
// appended in order. A later overlay rule with a repeated id wins. Docs
// without a readable id are appended as they are (ast-grep reports them).
func mergeRuleDocs(base, overlay [][]byte) [][]byte {
	merged := make([][]byte, 0, len(base)+len(overlay))
	index := make(map[string]int, len(base)+len(overlay))
	add := func(doc []byte, replace bool) {
		id := ruleDocID(doc)
		if i, seen := index[id]; id != "" && seen && replace {
			merged[i] = doc
			return
		}
		if id != "" {
			index[id] = len(merged)
		}
		merged = append(merged, doc)
	}
	for _, doc := range base {
		add(doc, false)
	}
	for _, doc := range overlay {
		add(doc, true)
	}
	return merged
}

// ruleDocID returns the `id` of a flattened rule doc, or "" when it cannot
// be read.
func ruleDocID(doc []byte) string {
	var h struct {
		ID string `yaml:"id"`
	}
	if err := yaml.Unmarshal(doc, &h); err != nil {
		return ""
	}
	return h.ID
}

// concatEmbeddedRules parses each embedded `rules:`-array YAML, flattens its
// rules into individual docs, joins them with `---` separators, and writes the
// result to a single temp file.
func concatEmbeddedRules() (string, func(), map[string]ruleMeta, error) {
	docs, err := loadEmbeddedRuleDocs()
	if err != nil {
		return "", nil, nil, err
	}
	path, cleanup, err := writeRulesTempFile(docs)
	if err != nil {
		return "", nil, nil, err
	}
	return path, cleanup, ruleMetaFromDocs(docs), nil
}

// loadEmbeddedRuleDocs returns the embedded rules, one YAML doc per rule.
func loadEmbeddedRuleDocs() ([][]byte, error) {
	entries, err := fs.ReadDir(embeddedRules, "rules")
	if err != nil {
		return nil, fmt.Errorf("read embedded rules: %w", err)
	}

	var docs [][]byte
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yml") {
			continue
		}
		data, err := embeddedRules.ReadFile("rules/" + entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded rule %s: %w", entry.Name(), err)
		}
		flat, err := flattenRulesArray(data)
		if err != nil {
			return nil, fmt.Errorf("flatten %s: %w", entry.Name(), err)
		}
		docs = append(docs, flat...)
	}
	return docs, nil
}

// concatExternalRules reads every .yml file in dir and joins them as multi-doc
// YAML. Files using the wrapper `rules:` format are flattened; bare single-rule
// files are passed through unchanged.
func concatExternalRules(dir string) (string, func(), map[string]ruleMeta, error) {
	docs, err := loadExternalRuleDocs(dir)
	if err != nil {
		return "", nil, nil, err
	}
	path, cleanup, err := writeRulesTempFile(docs)
	if err != nil {
		return "", nil, nil, err
	}
	return path, cleanup, ruleMetaFromDocs(docs), nil
}

// loadExternalRuleDocs returns the rules of every .yml file in dir, one YAML
// doc per rule.
func loadExternalRuleDocs(dir string) ([][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read external rules dir: %w", err)
	}

	var docs [][]byte
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read external rule %s: %w", entry.Name(), err)
		}
		flat, err := flattenRulesArray(data)
		if err != nil {
			return nil, fmt.Errorf("flatten %s: %w", entry.Name(), err)
		}
		docs = append(docs, flat...)
	}
	return docs, nil
}

// ruleMetaFromDocs harvests `id` + `metadata.{algorithm,primitive}` from each
// flattened rule doc. Best-effort: a doc that fails to parse (or carries no
// metadata) is skipped — ast-grep still runs it, and normalize falls back to
// the builtin table / ruleID inference for its findings.
func ruleMetaFromDocs(docs [][]byte) map[string]ruleMeta {
	meta := make(map[string]ruleMeta, len(docs))
	for _, doc := range docs {
		var h struct {
			ID       string `yaml:"id"`
			Metadata struct {
				Algorithm string `yaml:"algorithm"`
				Primitive string `yaml:"primitive"`
			} `yaml:"metadata"`
		}
		if err := yaml.Unmarshal(doc, &h); err != nil || h.ID == "" {
			continue
		}
		if h.Metadata.Algorithm == "" && h.Metadata.Primitive == "" {
			continue
		}
		meta[h.ID] = ruleMeta{Algorithm: h.Metadata.Algorithm, Primitive: h.Metadata.Primitive}
	}
	return meta
}

// flattenRulesArray returns one YAML doc per rule. If the input has a top-level
// `rules:` array, each entry is marshaled into its own doc; otherwise the input
// is returned as a single-doc slice (already in ast-grep-native format).
func flattenRulesArray(data []byte) ([][]byte, error) {
	var wrapper struct {
		Rules []yaml.Node `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &wrapper); err != nil {
		return nil, err
	}
	if len(wrapper.Rules) == 0 {
		// Not a wrapper file — pass through as a single doc.
		return [][]byte{data}, nil
	}
	docs := make([][]byte, 0, len(wrapper.Rules))
	for i := range wrapper.Rules {
		buf, err := yaml.Marshal(&wrapper.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("marshal rule index %d: %w", i, err)
		}
		docs = append(docs, buf)
	}
	return docs, nil
}

// writeRulesTempFile joins docs with `---\n` separators and writes them to a
// temp file. Caller must invoke the returned cleanup func (deferred).
func writeRulesTempFile(docs [][]byte) (string, func(), error) {
	if len(docs) == 0 {
		return "", nil, fmt.Errorf("no rules found")
	}
	tmp, err := os.CreateTemp("", "oqs-astgrep-rules-*.yml")
	if err != nil {
		return "", nil, fmt.Errorf("create temp rules file: %w", err)
	}
	cleanup := func() { os.Remove(tmp.Name()) }

	// A hand-written external rule file may lack a trailing newline; the
	// separator must start its own line.
	terminated := make([][]byte, len(docs))
	for i, doc := range docs {
		if len(doc) > 0 && doc[len(doc)-1] != '\n' {
			doc = append(append(make([]byte, 0, len(doc)+1), doc...), '\n')
		}
		terminated[i] = doc
	}
	multidoc := bytes.Join(terminated, []byte("---\n"))
	if _, err := tmp.Write(multidoc); err != nil {
		tmp.Close()
		cleanup()
		return "", nil, fmt.Errorf("write rules: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("close rules: %w", err)
	}
	return tmp.Name(), cleanup, nil
}

// normalize converts an ast-grep match into a UnifiedFinding. meta is the
// ruleID -> metadata map from resolveRulesFile (nil-safe: the builtin table
// and ruleID inference cover matches whose rules carry no loaded metadata).
func normalize(m rawMatch, meta map[string]ruleMeta) findings.UnifiedFinding {
	algName, keySize, mode := extractAlgorithmDetails(m, meta)

	uf := findings.UnifiedFinding{
		Location: findings.Location{
			File:   m.File,
			Line:   m.Range.Start.Line + 1, // ast-grep is 0-indexed
			Column: m.Range.Start.Column + 1,
		},
		Confidence:    confidenceFromSeverity(m.Severity),
		SourceEngine:  "astgrep",
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: m.RuleID,
	}

	if algName != "" {
		uf.Algorithm = &findings.Algorithm{
			Name:      algName,
			Primitive: primitiveFor(m, algName, meta),
			KeySize:   keySize,
			Mode:      mode,
			Curve:     extractCurve(m),
		}
	}

	// A hashlib call that passes usedforsecurity=False (captured by the
	// rule as $NONSEC) declares the digest is not a security control.
	if mv, ok := m.MetaVars[nonSecurityMetaVar]; ok && strings.TrimSpace(mv.Text) == "False" {
		uf.NonSecurityUse = true
	}

	// Crypto-agility: say where the algorithm at this call site comes from.
	var runtimeValue string
	uf.AlgorithmSource, runtimeValue = algorithmSource(m, algName)
	if PinnedProtocolRules[m.RuleID] {
		uf.AlgorithmSource = findings.AlgSourceHardcoded
		uf.Severity = findings.SevLow
		uf.Recommendation = "The TLS version is capped below TLS 1.3 in code. Hybrid ML-KEM key exchange (X25519MLKEM768) exists only in TLS 1.3, " +
			"so this connection cannot become quantum-safe by upgrading the library or changing configuration. Remove the cap or take the maximum version from configuration."
	}
	if uf.AlgorithmSource == findings.AlgSourceVariable {
		uf.Recommendation = "The algorithm is chosen at runtime from `" + runtimeValue + "`, not fixed at this call site, " +
			"so it could not be classified statically. This is the crypto-agile pattern when the value comes from configuration: " +
			"check where it is set, and make sure a post-quantum algorithm name can be supplied there without a code change."
	}

	return uf
}

// nonSecurityMetaVar is the metavariable a rule binds to the literal that
// declares a non-security use (Python hashlib's usedforsecurity=False).
const nonSecurityMetaVar = "NONSEC"

// PinnedProtocolRules are the rules that report a TLS version capped below
// 1.3 in code. Their findings carry no algorithm: they are crypto-agility
// observations (the cap blocks any post-quantum key exchange), identified by
// rule ID in RawIdentifier.
var PinnedProtocolRules = map[string]bool{
	findings.RuleGoTLSMaxVersion:          true,
	findings.RuleJavaSSLContextMaxVersion: true,
}

// algorithmSource classifies where the algorithm of a match comes from:
//
//   - hardcoded: the match resolved to an algorithm — a string literal or
//     constant captured at the call site, or an algorithm-specific API
//     (rsa.GenerateKey) whose rule names the algorithm;
//   - variable: a value-generic rule (Cipher.getInstance($ALGO)) captured an
//     argument that is not a literal and names no known algorithm, i.e. a
//     variable or expression evaluated at runtime. The captured text is
//     returned for the finding's note;
//   - unknown: no algorithm and no algorithm argument (the algorithm is
//     fixed elsewhere, e.g. by the EVP_PKEY_CTX passed to EVP_PKEY_keygen).
func algorithmSource(m rawMatch, algName string) (source, runtimeValue string) {
	if algName != "" {
		return findings.AlgSourceHardcoded, ""
	}
	for _, key := range []string{"ALGO", "CIPHER", "TYPE", "METHOD"} {
		mv, ok := m.MetaVars[key]
		if !ok {
			continue
		}
		text := strings.TrimSpace(mv.Text)
		if text == "" || isQuotedLiteral(text) {
			continue
		}
		// One line, bounded: the capture can be an arbitrary expression.
		text = strings.Join(strings.Fields(text), " ")
		if len(text) > 60 {
			text = text[:57] + "..."
		}
		return findings.AlgSourceVariable, strings.ReplaceAll(text, "`", "'")
	}
	return findings.AlgSourceUnknown, ""
}

// extractAlgorithm derives a canonical algorithm name from the match. Thin
// wrapper over extractAlgorithmDetails (see algomap.go for the priority order).
func extractAlgorithm(m rawMatch, meta map[string]ruleMeta) string {
	name, _, _ := extractAlgorithmDetails(m, meta)
	return name
}

// confidenceFromSeverity maps ast-grep severity to our Confidence enum.
func confidenceFromSeverity(sev string) findings.Confidence {
	switch strings.ToLower(sev) {
	case "error":
		return findings.ConfidenceHigh
	case "warning":
		return findings.ConfidenceMedium
	default:
		return findings.ConfidenceLow
	}
}

// primitiveFromRuleID makes a best-effort primitive classification from the rule ID.
func primitiveFromRuleID(ruleID string) string {
	id := strings.ToLower(ruleID)
	switch {
	case strings.Contains(id, "rsa") || strings.Contains(id, "ecdsa") || strings.Contains(id, "ecdh") || strings.Contains(id, "-ec-") || strings.HasSuffix(id, "-ec"):
		return "asymmetric"
	case strings.Contains(id, "aes") || strings.Contains(id, "cipher") || strings.Contains(id, "encrypt") || strings.Contains(id, "decrypt") || strings.Contains(id, "secret-key"):
		return "symmetric"
	// Check hmac/mac BEFORE hash: HMAC-SHA* rule IDs contain both "hmac" and "sha",
	// and the hash branch would otherwise swallow them.
	case strings.Contains(id, "hmac") || strings.Contains(id, "mac"):
		return "mac"
	case strings.Contains(id, "sha") || strings.Contains(id, "md5") || strings.Contains(id, "digest") || strings.Contains(id, "hash"):
		return "hash"
	case strings.Contains(id, "tls") || strings.Contains(id, "-ssl-") || strings.HasSuffix(id, "-ssl"):
		return "protocol"
	case strings.Contains(id, "kdf"):
		return "kdf"
	}
	return ""
}

// findBinary locates ast-grep, checking engineDirs then PATH.
// ast-grep ships as both "ast-grep" and the shorter "sg".
//
// "sg" is ALSO the Unix "substitute group ID" command (shadow-utils),
// present on virtually every Linux box including bare CI runners that
// never installed ast-grep. Blindly trusting exec.LookPath("sg") makes
// Available() a false positive there, and Scan() then runs the wrong
// binary — observed in CI as "sg: group 'scan' does not exist", because
// astgrep's first CLI arg ("scan") gets read as a Unix group name. The
// unambiguous "ast-grep" name is trusted outright; a resolved "sg" is
// verified via version probe before being trusted.
func (e *Engine) findBinary(extraDirs []string) string {
	if p := engines.FindBinary(extraDirs, "ast-grep"); p != "" {
		return p
	}
	if p := engines.FindBinary(extraDirs, "sg"); p != "" && looksLikeAstGrep(p) {
		return p
	}
	return ""
}

// looksLikeAstGrep reports whether the binary at path identifies itself as
// ast-grep in its version banner. Guards the ambiguous "sg" name against
// the unrelated Unix sg(1) command (see findBinary).
func looksLikeAstGrep(path string) bool {
	return strings.Contains(strings.ToLower(engines.ProbeVersion(path)), "ast-grep")
}

// findRulesDir returns the path to an external astgrep-rules directory if present.
func findRulesDir(extraDirs []string) string {
	for _, dir := range extraDirs {
		p := filepath.Join(dir, "astgrep-rules")
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
	}
	return ""
}

func isExecutable(path string) bool {
	return engines.IsExecutable(path)
}
