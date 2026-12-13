package semgrep

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

//go:embed rules/crypto-taint/*.yaml
var embeddedRules embed.FS

// Engine is the Semgrep engine wrapper for taint/flow analysis.
type Engine struct {
	binaryPath string
	rulesDir   string // external rules dir override, empty = use embedded
}

// New creates a Semgrep engine, searching for the binary and rules in the given dirs.
func New(engineDirs ...string) *Engine {
	e := &Engine{}
	e.binaryPath = findBinary(engineDirs)
	e.rulesDir = findRulesDir(engineDirs)
	return e
}

func (e *Engine) Name() string       { return "semgrep" }
func (e *Engine) Tier() engines.Tier { return engines.Tier2Flow }
func (e *Engine) Available() bool    { return e.binaryPath != "" }
func (e *Engine) Version() string    { return engines.ProbeVersion(e.binaryPath) }

// SupportedLanguages returns the languages of the rules the engine runs: the
// embedded crypto-taint rules, or the engines-dir semgrep-rules pack that
// replaces them. semgrep itself parses many more languages, but listing a
// language with no rules would present a scan of it as covered.
func (e *Engine) SupportedLanguages() []string {
	if e.rulesDir != "" {
		return loadRuleLanguagesFromFS(os.DirFS(e.rulesDir), ".")
	}
	return embeddedRuleLanguages()
}

// Scan runs semgrep and normalizes SARIF output into UnifiedFindings. With
// opts.ChangedFiles set, only those files are scanned.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if !e.Available() {
		return nil, fmt.Errorf("semgrep binary not found")
	}

	// A file named on the command line bypasses semgrep's ignore handling,
	// so the list is filtered to what a scan of the root would have read.
	files, restricted := engines.ChangedTargets(opts)
	if restricted {
		files = engines.DropGitIgnored(ctx, opts.TargetPath, files, false)
		if len(files) == 0 {
			return nil, nil
		}
	}

	rulesDir, tmpCleanup, err := e.resolveRulesDir()
	if err != nil {
		return nil, fmt.Errorf("semgrep rules: %w", err)
	}
	if tmpCleanup != nil {
		defer tmpCleanup()
	}

	// Rule metadata comes from the YAML of the rules that were actually run.
	yamlMeta := embeddedRuleMeta()
	if e.rulesDir != "" {
		yamlMeta = loadRuleMetaFromFS(os.DirFS(e.rulesDir), ".")
	}

	if !restricted {
		return e.run(ctx, rulesDir, opts, nil, yamlMeta)
	}
	var result []findings.UnifiedFinding
	for _, batch := range engines.BatchFileArgs(files) {
		ff, err := e.run(ctx, rulesDir, opts, batch, yamlMeta)
		if err != nil {
			return nil, err
		}
		result = append(result, ff...)
	}
	return result, nil
}

// ignoreSemgrepignoreFlag makes semgrep scan every file under the target
// instead of applying its built-in ignore list. That list silently drops
// *_test.go, test/, tests/, vendor/, node_modules/, build/ and more
// (verified against semgrep 1.113.0), so semgrep saw a different set of
// files than every other engine. What to leave out is decided in one place
// — the scanner's exclude patterns, passed as --exclude — and test files
// are reported and marked rather than hidden.
//
// The flag is outside semgrep's stable CLI; a build that rejects it is run
// again without it (see run).
const ignoreSemgrepignoreFlag = "--x-ignore-semgrepignore-files"

// run executes one semgrep invocation over the scan root (targets empty)
// or over the given files, and parses its SARIF.
func (e *Engine) run(ctx context.Context, rulesDir string, opts engines.ScanOptions, targets []string, yamlMeta map[string]ruleMetadata) ([]findings.UnifiedFinding, error) {
	tmpFile, err := os.CreateTemp("", "oqs-semgrep-sarif-*.json")
	if err != nil {
		return nil, fmt.Errorf("semgrep: create temp sarif file: %w", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	// A tree scan runs inside the scan root with "." as the target: semgrep
	// matches --exclude against the path it is given, so with an absolute
	// target an exclude such as "build/**" also matched a directory ABOVE
	// the root (a checkout under /home/ci/build/ lost every finding). The
	// relative paths it then reports are made absolute again below.
	dir := ""
	if len(targets) == 0 {
		if dir = engines.ScanRootDir(opts.TargetPath); dir != "" {
			opts.TargetPath = "."
			if abs, err := filepath.Abs(rulesDir); err == nil {
				rulesDir = abs
			}
		}
	}
	args := scanArgsFor(rulesDir, tmpPath, opts, targets, true)

	// Semgrep exits 1 when findings are present — tolerate non-zero exit.
	// But propagate context cancellation and detect real failures.
	stderrMsg, runErr := engines.RunSubprocessNoStdoutDir(ctx, dir, e.binaryPath, args...)
	if runErr != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("semgrep: %w", ctx.Err())
	}
	data, err := os.ReadFile(tmpPath)
	if runErr != nil && len(data) == 0 && strings.Contains(stderrMsg, strings.TrimPrefix(ignoreSemgrepignoreFlag, "--")) {
		// This semgrep does not know the flag: fall back to its default
		// file selection rather than losing the engine.
		args = scanArgsFor(rulesDir, tmpPath, opts, targets, false)
		stderrMsg, runErr = engines.RunSubprocessNoStdoutDir(ctx, dir, e.binaryPath, args...)
		if runErr != nil && ctx.Err() != nil {
			return nil, fmt.Errorf("semgrep: %w", ctx.Err())
		}
		data, err = os.ReadFile(tmpPath)
	}
	if err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("semgrep failed (stderr: %s): %w", stderrMsg, runErr)
		}
		return nil, fmt.Errorf("semgrep: read sarif output: %w", err)
	}

	if len(data) == 0 {
		if stderrMsg != "" {
			return nil, fmt.Errorf("semgrep: no output produced, stderr: %s", stderrMsg)
		}
		return nil, nil
	}
	ff, err := parseSARIFWithMeta(data, yamlMeta)
	if dir != "" {
		for i := range ff {
			ff[i].Location.File = absUnder(dir, ff[i].Location.File)
			for j := range ff[i].DataFlowPath {
				ff[i].DataFlowPath[j].File = absUnder(dir, ff[i].DataFlowPath[j].File)
			}
		}
	}
	return ff, err
}

// absUnder resolves a path semgrep reported relative to dir.
func absUnder(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, filepath.FromSlash(path))
}

// warnf reports a condition that makes the semgrep result incomplete. A
// variable so tests can capture it.
var warnf = func(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "WARNING: semgrep: "+format+"\n", args...)
}

// reportRuleErrors warns about error-level semgrep notifications. A rule
// with a pattern semgrep cannot parse is silently skipped by semgrep, so
// without this a broken rule (embedded or from an engines-dir semgrep-rules pack) looks the
// same as a rule that found nothing. The scan still succeeds with the
// remaining rules.
func reportRuleErrors(invs []sarifInputInvocation) {
	for _, inv := range invs {
		for _, n := range inv.Notifications {
			if n.Level != "error" {
				continue
			}
			msg := strings.TrimSpace(n.Message.Text)
			if i := strings.IndexByte(msg, '\n'); i >= 0 {
				msg = msg[:i]
			}
			if len(msg) > 300 {
				msg = msg[:300] + "..."
			}
			warnf("%s (results from this rule are missing)", msg)
		}
	}
}

// semgrepDefaultMaxTargetBytes is semgrep's built-in --max-target-bytes
// (DEFAULT_MAX_TARGET_SIZE = 1000000 in cli/src/semgrep/constants.py, v1.113.0).
// The scanner's --max-file-mb defaults to 50 MB; forwarding that verbatim would
// make semgrep parse the multi-megabyte minified bundles and generated files it
// skips by default, which can run the whole semgrep pass past the scan timeout.
const semgrepDefaultMaxTargetBytes int64 = 1_000_000

// scanArgs builds the semgrep command line.
//
//   - --metrics=off and --disable-version-check: the scanner runs on private
//     code, often in CI without egress; semgrep must not report usage metrics
//     or contact its update server.
//   - ExcludePatterns become --exclude so excluded trees are not parsed.
//   - MaxFileMB becomes --max-target-bytes, capped at semgrep's own default
//     (semgrepDefaultMaxTargetBytes): it may lower semgrep's limit but never
//     raise it. Nothing is passed when MaxFileMB is zero or negative.
//
// The target path is always the final argument.
func scanArgs(rulesDir, sarifPath string, opts engines.ScanOptions) []string {
	return scanArgsFor(rulesDir, sarifPath, opts, nil, false)
}

// scanArgsFor is scanArgs for an explicit list of target files (empty:
// opts.TargetPath) and, with ignoreSemgrepignore, with semgrep's built-in
// ignore list turned off (see ignoreSemgrepignoreFlag). The targets are
// always the final arguments.
func scanArgsFor(rulesDir, sarifPath string, opts engines.ScanOptions, targets []string, ignoreSemgrepignore bool) []string {
	args := []string{
		"scan",
		"--metrics=off",
		"--disable-version-check",
	}
	if ignoreSemgrepignore {
		args = append(args, ignoreSemgrepignoreFlag)
	}
	args = append(args,
		"--config", rulesDir,
		"--sarif",
		"--output", sarifPath,
	)
	// Files named explicitly are already filtered against the exclude
	// patterns, and semgrep does not apply --exclude to them.
	if len(targets) == 0 {
		for _, pattern := range opts.ExcludePatterns {
			if pattern = strings.TrimSpace(pattern); pattern != "" {
				args = append(args, "--exclude", pattern)
			}
		}
	}
	if opts.MaxFileMB > 0 {
		limit := min(int64(opts.MaxFileMB)*1024*1024, semgrepDefaultMaxTargetBytes)
		args = append(args, "--max-target-bytes", strconv.FormatInt(limit, 10))
	}
	if len(targets) == 0 {
		return append(args, opts.TargetPath)
	}
	return append(args, targets...)
}

// resolveRulesDir returns the directory of YAML rules to pass to semgrep.
func (e *Engine) resolveRulesDir() (string, func(), error) {
	if e.rulesDir != "" {
		return e.rulesDir, nil, nil
	}
	return extractEmbeddedRules()
}

// extractEmbeddedRules writes the embedded YAML files to a temp directory.
func extractEmbeddedRules() (string, func(), error) {
	tmp, err := os.MkdirTemp("", "oqs-semgrep-rules-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp rules dir: %w", err)
	}

	cleanup := func() { os.RemoveAll(tmp) }

	err = fs.WalkDir(embeddedRules, "rules/crypto-taint", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".yaml") {
			return nil
		}
		data, err := embeddedRules.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read embedded rule %s: %w", path, err)
		}
		dst := filepath.Join(tmp, d.Name())
		return os.WriteFile(dst, data, 0644)
	})
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("extract embedded rules: %w", err)
	}

	return tmp, cleanup, nil
}

// parseSARIF decodes SARIF produced with the embedded rules and normalizes it
// into UnifiedFindings.
func parseSARIF(data []byte) ([]findings.UnifiedFinding, error) {
	return parseSARIFWithMeta(data, embeddedRuleMeta())
}

// parseSARIFWithMeta decodes SARIF bytes and normalizes them into
// UnifiedFindings. yamlMeta is the metadata declared by the rule files that
// produced the SARIF (rule id -> algorithm/primitive); see rule_meta.go.
func parseSARIFWithMeta(data []byte, yamlMeta map[string]ruleMetadata) ([]findings.UnifiedFinding, error) {
	var sarif sarifInput
	if err := json.Unmarshal(data, &sarif); err != nil {
		return nil, fmt.Errorf("semgrep: parse sarif: %w", err)
	}

	var result []findings.UnifiedFinding
	for _, run := range sarif.Runs {
		reportRuleErrors(run.Invocations)
		// semgrep normally drops custom rule metadata from SARIF; keep
		// whatever the descriptors do carry and fill the rest from yamlMeta.
		sarifMeta := buildRuleMetaLookup(run.Tool.Driver.Rules)
		result = append(result, normalize(run.Results, sarifMeta, yamlMeta)...)
	}
	return result, nil
}

// normalize converts SARIF results into UnifiedFindings.
func normalize(results []sarifInputResult, sarifMeta, yamlMeta map[string]ruleMetadata) []findings.UnifiedFinding {
	out := make([]findings.UnifiedFinding, 0, len(results))

	for _, r := range results {
		uf := findings.UnifiedFinding{
			SourceEngine:  "semgrep",
			Reachable:     findings.ReachableUnknown,
			RawIdentifier: stableRuleID(r.RuleID, yamlMeta),
		}

		// Location from first entry.
		if len(r.Locations) > 0 {
			loc := r.Locations[0].PhysicalLocation
			line := 0
			col := 0
			if loc.Region != nil {
				line = loc.Region.StartLine
				col = loc.Region.StartColumn
			}
			uf.Location = findings.Location{
				File:   cleanURI(loc.ArtifactLocation.URI),
				Line:   line,
				Column: col,
			}
		}

		// Algorithm and primitive: a name captured from the matched code
		// (message marker) is the most specific; otherwise rule metadata,
		// with fallback to ruleID inference.
		meta := resolveRuleMeta(r.RuleID, sarifMeta, yamlMeta)
		algName := meta.Algorithm
		primitive := meta.Primitive
		if captured := algorithmFromMessage(r.Message.Text); captured != "" {
			algName = captured
			primitive = primitiveForCapturedAlgorithm(captured)
		} else {
			if algName == "" {
				algName = inferAlgorithmFromRuleID(r.RuleID)
			}
			if primitive == "" {
				primitive = primitiveFromRuleID(r.RuleID)
			}
		}

		if algName != "" {
			uf.Algorithm = &findings.Algorithm{
				Name:      algName,
				Primitive: primitive,
			}
		}

		// Confidence, DataFlowPath, and Reachability from codeFlows.
		flowPath := extractDataFlowPath(r.CodeFlows)
		if len(flowPath) > 0 {
			uf.Confidence = findings.ConfidenceHigh
			uf.DataFlowPath = flowPath
			uf.Reachable = findings.ReachableYes
		} else {
			uf.Confidence = findings.ConfidenceMedium
		}

		out = append(out, uf)
	}

	return out
}

// extractDataFlowPath converts SARIF codeFlows into FlowStep slice.
func extractDataFlowPath(codeFlows []sarifInputCodeFlow) []findings.FlowStep {
	if len(codeFlows) == 0 {
		return nil
	}
	// Use the first codeFlow and first threadFlow.
	cf := codeFlows[0]
	if len(cf.ThreadFlows) == 0 {
		return nil
	}
	tf := cf.ThreadFlows[0]
	steps := make([]findings.FlowStep, 0, len(tf.Locations))
	for _, tfl := range tf.Locations {
		phys := tfl.Location.PhysicalLocation
		step := findings.FlowStep{
			File: cleanURI(phys.ArtifactLocation.URI),
		}
		if phys.Region != nil {
			step.Line = phys.Region.StartLine
			step.Column = phys.Region.StartColumn
		}
		if tfl.Message != nil {
			step.Message = tfl.Message.Text
		}
		steps = append(steps, step)
	}
	return steps
}

// ruleMetadata holds extracted metadata fields from a SARIF rule descriptor.
type ruleMetadata struct {
	Algorithm string
	Primitive string
}

// buildRuleMetaLookup builds a map of ruleID -> ruleMetadata.
func buildRuleMetaLookup(rules []sarifInputRule) map[string]ruleMetadata {
	m := make(map[string]ruleMetadata, len(rules))
	for _, r := range rules {
		meta := ruleMetadata{}
		if r.Properties != nil {
			if v, ok := r.Properties["algorithm"]; ok {
				if s, ok := v.(string); ok {
					meta.Algorithm = s
				}
			}
			if v, ok := r.Properties["primitive"]; ok {
				if s, ok := v.(string); ok {
					meta.Primitive = s
				}
			}
		}
		m[r.ID] = meta
	}
	return m
}

// ruleIDTokenSep is the set of characters that separate tokens in a rule ID.
// Rule IDs are conventionally kebab-case but may also use underscores, dots,
// or slashes. Splitting on any of these gives the per-token view used by
// inferAlgorithmFromRuleID to avoid substring false positives.
const ruleIDTokenSep = "-_./"

// tokenizeRuleID splits ruleID into lowercase tokens. Empty tokens (from
// consecutive separators) are dropped.
func tokenizeRuleID(ruleID string) []string {
	lower := strings.ToLower(ruleID)
	parts := strings.FieldsFunc(lower, func(r rune) bool {
		return strings.ContainsRune(ruleIDTokenSep, r)
	})
	return parts
}

// ruleIDHasToken reports whether any of the supplied tokens appears in the
// rule ID's token list. Used to avoid substring matches like "rsa" inside
// "persaepe" (false positive) or "parser" (not containing "rsa" anyway).
func ruleIDHasToken(tokens []string, candidates ...string) bool {
	for _, t := range tokens {
		for _, c := range candidates {
			if t == c {
				return true
			}
		}
	}
	return false
}

// inferAlgorithmFromRuleID extracts a canonical algorithm name from the rule
// ID. Uses token-boundary matching (not substring) so e.g. "persaepe-latin"
// does NOT resolve to "RSA". Priority ordering is preserved from the prior
// implementation: more specific algorithms win.
func inferAlgorithmFromRuleID(ruleID string) string {
	tokens := tokenizeRuleID(ruleID)
	lower := strings.ToLower(ruleID)
	switch {
	case ruleIDHasToken(tokens, "rsa"):
		return "RSA"
	case ruleIDHasToken(tokens, "ecdsa"):
		return "ECDSA"
	case ruleIDHasToken(tokens, "ecdh"):
		return "ECDH"
	case ruleIDHasToken(tokens, "aes"):
		return "AES"
	case ruleIDHasToken(tokens, "hmac"):
		return "HMAC"
	case ruleIDHasToken(tokens, "sha256", "sha-256"):
		return "SHA-256"
	case ruleIDHasToken(tokens, "sha512", "sha-512"):
		return "SHA-512"
	case ruleIDHasToken(tokens, "sha1", "sha-1"):
		return "SHA-1"
	case ruleIDHasToken(tokens, "sha"):
		return "SHA"
	case ruleIDHasToken(tokens, "md5"):
		return "MD5"
	case ruleIDHasToken(tokens, "tls"):
		return "TLS"
	case ruleIDHasToken(tokens, "des", "3des") || strings.Contains(lower, "triple-des"):
		return "DES"
	}
	return ""
}

// primitiveFromRuleID makes a best-effort primitive classification from the rule ID.
func primitiveFromRuleID(ruleID string) string {
	id := strings.ToLower(ruleID)
	switch {
	case strings.Contains(id, "rsa") || strings.Contains(id, "ecdsa") || strings.Contains(id, "ecdh") || strings.Contains(id, "-ec-") || strings.HasSuffix(id, "-ec"):
		return "asymmetric"
	case strings.Contains(id, "aes") || strings.Contains(id, "cipher") || strings.Contains(id, "encrypt") || strings.Contains(id, "decrypt") || strings.Contains(id, "secret-key"):
		return "symmetric"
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

// findBinary locates semgrep, checking engineDirs then PATH.
func findBinary(extraDirs []string) string {
	return engines.FindBinary(extraDirs, "semgrep")
}

// cleanURI strips file:// scheme prefixes from SARIF artifact URIs.
// file:///home/user/path → /home/user/path (preserves leading /)
func cleanURI(uri string) string {
	return strings.TrimPrefix(uri, "file://")
}

// findRulesDir returns the path to an external semgrep-rules directory if present.
func findRulesDir(extraDirs []string) string {
	for _, dir := range extraDirs {
		p := filepath.Join(dir, "semgrep-rules")
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
	}
	return ""
}

func isExecutable(path string) bool {
	return engines.IsExecutable(path)
}

// --- Private SARIF input types (do NOT reuse output/sarif.go types) ---

type sarifInput struct {
	Runs []sarifInputRun `json:"runs"`
}

type sarifInputRun struct {
	Results     []sarifInputResult     `json:"results"`
	Tool        sarifInputTool         `json:"tool"`
	Invocations []sarifInputInvocation `json:"invocations"`
}

// sarifInputInvocation carries semgrep's own diagnostics. A rule that fails
// to parse is reported here as an error-level notification and then dropped
// from the run, while semgrep still produces output for the other rules.
type sarifInputInvocation struct {
	Notifications []sarifInputNotification `json:"toolExecutionNotifications"`
}

type sarifInputNotification struct {
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
}

type sarifInputTool struct {
	Driver sarifInputDriver `json:"driver"`
}

type sarifInputDriver struct {
	Rules []sarifInputRule `json:"rules"`
}

type sarifInputRule struct {
	ID                   string                 `json:"id"`
	Properties           map[string]interface{} `json:"properties,omitempty"`
	DefaultConfiguration *sarifInputConfig      `json:"defaultConfiguration,omitempty"`
}

type sarifInputConfig struct {
	Level string `json:"level"`
}

type sarifInputResult struct {
	RuleID    string               `json:"ruleId"`
	Message   sarifInputMessage    `json:"message"`
	Locations []sarifInputLocation `json:"locations"`
	CodeFlows []sarifInputCodeFlow `json:"codeFlows,omitempty"`
	Level     string               `json:"level"`
}

type sarifInputMessage struct {
	Text string `json:"text"`
}

type sarifInputLocation struct {
	PhysicalLocation sarifInputPhysical `json:"physicalLocation"`
}

type sarifInputPhysical struct {
	ArtifactLocation sarifInputArtifact `json:"artifactLocation"`
	Region           *sarifInputRegion  `json:"region,omitempty"`
}

type sarifInputArtifact struct {
	URI string `json:"uri"`
}

type sarifInputRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

type sarifInputCodeFlow struct {
	ThreadFlows []sarifInputThreadFlow `json:"threadFlows"`
}

type sarifInputThreadFlow struct {
	Locations []sarifInputThreadFlowLocation `json:"locations"`
}

type sarifInputThreadFlowLocation struct {
	Location sarifInputLocation `json:"location"`
	Message  *sarifInputMessage `json:"message,omitempty"`
}
