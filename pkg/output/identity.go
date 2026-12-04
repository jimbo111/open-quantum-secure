package output

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// identity.go holds what every report format needs to agree on about a
// finding: its rule ID, its fingerprint, its path, and whether it is new
// relative to a baseline and gated by the severity threshold.

// SchemaVersion is the version of the JSON report layout (the
// "schemaVersion" field). 2 introduced target-relative finding paths and
// the per-finding ruleId / fingerprint fields.
const SchemaVersion = "2"

// FingerprintKey is the SARIF partialFingerprints key carrying the finding
// fingerprint. The same value is the "fingerprint" of JSON, CSV, GitLab and
// JUnit output, and what --baseline matches on.
const FingerprintKey = "oqsFingerprint/v" + FingerprintVersion

// FingerprintVersion is the version of the fingerprint computation, the
// "fingerprintVersion" of the JSON report. 2 made fingerprints independent
// of which engines ran: the algorithm family replaced the full algorithm
// name. A baseline with version 1 fingerprints cannot be matched and is
// rejected.
const FingerprintVersion = "2"

// Baseline states, as in SARIF result.baselineState.
const (
	BaselineNew       = "new"
	BaselineUnchanged = "unchanged"
)

// Baseline is the set of finding fingerprints from an earlier report.
// Findings whose fingerprint is in it are "unchanged"; the rest are "new".
type Baseline struct {
	Source       string
	Fingerprints map[string]bool
}

// WithRepoRoot records the git toplevel of the scanned tree. Fingerprints
// and SARIF/annotation paths are taken relative to it, so they are the same
// whether the repository root or one of its subdirectories is scanned.
func WithRepoRoot(root string) BuildOption {
	return func(r *ScanResult) { r.RepoRoot = root }
}

// WithBaseline marks findings already present in an earlier report.
func WithBaseline(b *Baseline) BuildOption {
	return func(r *ScanResult) { r.Baseline = b }
}

// WithFailOn records the --fail-on severity threshold, which decides which
// findings the report formats present as failures.
func WithFailOn(severity string) BuildOption {
	return func(r *ScanResult) { r.FailOn = strings.ToLower(strings.TrimSpace(severity)) }
}

// fingerprintCache shares one fingerprint computation (which reads source
// lines from disk) between all the formats written from a ScanResult.
type fingerprintCache struct {
	once    sync.Once
	fps     []string
	anchors []string
}

// fingerprints returns the fingerprint and the anchor (see
// findingFingerprints) of each finding, index-aligned with r.Findings.
func (r ScanResult) fingerprints() (fps, anchors []string) {
	if r.fpCache == nil {
		return findingFingerprints(r.Findings, r.Target, r.RepoRoot)
	}
	r.fpCache.once.Do(func() {
		r.fpCache.fps, r.fpCache.anchors = findingFingerprints(r.Findings, r.Target, r.RepoRoot)
	})
	if len(r.fpCache.fps) != len(r.Findings) {
		return findingFingerprints(r.Findings, r.Target, r.RepoRoot)
	}
	return r.fpCache.fps, r.fpCache.anchors
}

// Fingerprints returns the fingerprint of each finding, index-aligned with
// r.Findings.
func (r ScanResult) Fingerprints() []string {
	fps, _ := r.fingerprints()
	return fps
}

// baselineMatches returns, per finding, whether it is in the baseline. A
// finding is in the baseline when its fingerprint is, or when its anchor
// is: the baseline already has a finding of the same algorithm family on
// that same, unchanged source line. How many findings a set of engines
// reports for one use on one line varies with the engines that ran, and an
// unchanged line holds no new use of cryptography.
func (r ScanResult) baselineMatches() []bool {
	fps, anchors := r.fingerprints()
	out := make([]bool, len(fps))
	if r.Baseline == nil {
		return out
	}
	for i := range fps {
		out[i] = r.Baseline.Fingerprints[fps[i]] || r.Baseline.Fingerprints[anchors[i]]
	}
	return out
}

// BaselineCounts returns how many findings are new and how many were
// already in the baseline. With no baseline every finding is new.
func (r ScanResult) BaselineCounts() (newCount, unchanged int) {
	if r.Baseline == nil {
		return len(r.Findings), 0
	}
	for _, known := range r.baselineMatches() {
		if known {
			unchanged++
		} else {
			newCount++
		}
	}
	return newCount, unchanged
}

// NewFindings returns the findings that are not in the baseline (all of
// them when there is none). Policy and compliance evaluation run on these.
func (r ScanResult) NewFindings() []findings.UnifiedFinding {
	if r.Baseline == nil {
		return r.Findings
	}
	known := r.baselineMatches()
	out := make([]findings.UnifiedFinding, 0, len(r.Findings))
	for i, f := range r.Findings {
		if !known[i] {
			out = append(out, f)
		}
	}
	return out
}

// Entry is one finding with the identity fields shared by every format.
type Entry struct {
	Finding     findings.UnifiedFinding
	RuleID      string
	Fingerprint string
	// Path is the finding's location relative to the scan target; RepoPath
	// is relative to the repository root (the target when not in a git
	// repository). Both use forward slashes. For a network finding both are
	// the endpoint ("host:443#kex").
	Path     string
	RepoPath string
	// Network is true when the location is an endpoint, not a file.
	Network bool
	// BaselineState is "" without a baseline, else "new" or "unchanged".
	BaselineState string
	// Failing is true when the finding is gated: at or above the failure
	// threshold, not already in the baseline, and not in test, fixture,
	// example or generated code (unless the scan counted those, see
	// findings.IsNonProduction).
	Failing bool
}

// DefaultFailureSeverity is the threshold the presentation formats (JUnit,
// GitHub annotations) use when no --fail-on was given.
const DefaultFailureSeverity = "high"

// Entries returns one Entry per finding, index-aligned with r.Findings.
func (r ScanResult) Entries() []Entry {
	fps := r.Fingerprints()
	known := r.baselineMatches()
	threshold := r.FailOn
	if threshold == "" {
		threshold = DefaultFailureSeverity
	}
	out := make([]Entry, len(r.Findings))
	for i, f := range r.Findings {
		e := Entry{Finding: f, RuleID: ruleIDForFinding(f), Fingerprint: fps[i]}
		if endpoint, frag, ok := splitSyntheticPath(f.Location.File); ok {
			e.Network = true
			e.Path = endpoint
			if frag != "" {
				e.Path += "#" + frag
			}
			e.RepoPath = e.Path
		} else {
			e.Path = targetRelativePath(f.Location.File, r.Target)
			e.RepoPath = repoRelativePath(f.Location.File, r.Target, r.RepoRoot)
			if f.Location.InnerPath != "" {
				e.Path += "!" + f.Location.InnerPath
				e.RepoPath += "!" + f.Location.InnerPath
			}
		}
		if r.Baseline != nil {
			if known[i] {
				e.BaselineState = BaselineUnchanged
			} else {
				e.BaselineState = BaselineNew
			}
		}
		e.Failing = e.BaselineState != BaselineUnchanged && severityAtLeast(f.Severity, threshold) &&
			!findings.IsNonProduction(&r.Findings[i])
		out[i] = e
	}
	return out
}

// severityAtLeast reports whether sev is at or above threshold
// (critical > high > medium > low). An unknown threshold gates nothing.
func severityAtLeast(sev findings.Severity, threshold string) bool {
	t, ok := sarifSeverityRank[findings.Severity(threshold)]
	if !ok || findings.Severity(threshold) == findings.SevInfo {
		return false
	}
	s, ok := sarifSeverityRank[sev]
	return ok && s <= t
}

// targetRelativePath returns file relative to the scan target. A file
// outside the target (an explicit --binary-path elsewhere on disk) keeps its
// absolute path rather than becoming a "../.." chain.
func targetRelativePath(file, target string) string {
	if target == "" {
		return filepath.ToSlash(file)
	}
	rel := relativePath(file, target)
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return filepath.ToSlash(file)
	}
	return rel
}

// repoRelativePath returns file relative to the repository root when it
// lies inside it, else relative to the scan target.
func repoRelativePath(file, target, repoRoot string) string {
	if repoRoot != "" {
		if rel, err := filepath.Rel(repoRoot, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return filepath.Base(file)
			}
			return filepath.ToSlash(rel)
		}
	}
	return targetRelativePath(file, target)
}

// algorithmFamily returns the algorithm name without its parameters:
// "RSA-2048" is "RSA", "AES-256-GCM" is "AES", "ML-KEM-768" is "ML-KEM".
// Qualifiers are recognised from the name itself (quantum.NameFamily), so
// the family does not depend on whether an engine also filled in the key
// size; a digest keeps its size ("SHA-256"), which names the algorithm. A
// trailing token that repeats the finding's own mode or curve is removed as
// well, for spellings the name vocabulary does not know.
func algorithmFamily(a *findings.Algorithm) string {
	name := quantum.NameFamily(a.Name)
	for {
		before := name
		for _, param := range []string{a.Mode, a.Curve} {
			if param == "" || len(name) <= len(param)+1 {
				continue
			}
			cut := len(name) - len(param)
			if strings.EqualFold(name[cut:], param) && strings.ContainsRune("-_/ ", rune(name[cut-1])) {
				name = name[:cut-1]
			}
		}
		if name == before {
			return name
		}
	}
}

// rawRuleName reduces a raw identifier to the part that names the rule.
// Agility notes carry the offending directive and value after the note
// kind ("agility:no-hybrid-kex:ssl_ecdh_curve=X25519"); only the kind
// identifies the rule.
func rawRuleName(raw string) string {
	if strings.HasPrefix(raw, findings.AgilityNotePrefix) {
		parts := strings.SplitN(raw, ":", 3)
		if len(parts) >= 2 {
			return parts[0] + ":" + parts[1]
		}
	}
	return raw
}

// RuleID returns the rule ID of a finding. Rules are keyed by algorithm
// family (or library, or detection rule), never by parameters such as key
// size: changing RSA-2048 to RSA-4096 stays the same rule.
func RuleID(f findings.UnifiedFinding) string { return ruleIDForFinding(f) }

// ruleIDForFinding returns the sanitized rule ID of a finding.
func ruleIDForFinding(f findings.UnifiedFinding) string {
	switch {
	case f.Dependency != nil && f.Dependency.Library != "":
		return "OQS-DEP-" + sanitizeID(f.Dependency.Library)
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return "OQS-ALG-" + sanitizeID(algorithmFamily(f.Algorithm))
	case f.RawIdentifier != "":
		return "OQS-RAW-" + sanitizeID(strings.ReplaceAll(rawRuleName(f.RawIdentifier), ":", "-"))
	}
	return "OQS-UNKNOWN"
}

// fingerprintIdentity is what a fingerprint says was detected. For an
// algorithm that is its family, taken from the name alone and without the
// engine-supplied primitive, key size, mode or curve: engines name one use
// with different precision ("RSA" / "RSA-2048") and tag it differently
// ("asymmetric" / "pke"), and which of them a merged finding ends up with
// depends on the engines that ran. Different algorithms on one line (RSA
// and ECDSA, SHA-1 and SHA-256) have different families. A dependency is
// identified by its library, anything else by its raw identifier.
func fingerprintIdentity(f findings.UnifiedFinding) string {
	switch {
	case f.Dependency != nil && f.Dependency.Library != "":
		return "dep\x00" + f.Dependency.Library
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return "alg\x00" + sanitizeID(quantum.NameFamily(f.Algorithm.Name))
	}
	return "raw\x00" + f.RawIdentifier
}

// maxFingerprintSourceBytes bounds the files read for line text. A finding
// in a larger file falls back to a fingerprint without line content.
const maxFingerprintSourceBytes = 16 << 20

// lineSource reads and caches source lines for fingerprinting.
type lineSource struct {
	files map[string][]string
}

// line returns the whitespace-collapsed text of a 1-based line, or "" when
// the file or line cannot be read.
func (s *lineSource) line(file string, n int) string {
	if n <= 0 || file == "" {
		return ""
	}
	lines, ok := s.files[file]
	if !ok {
		lines = readLines(file)
		s.files[file] = lines
	}
	if n > len(lines) {
		return ""
	}
	return strings.Join(strings.Fields(lines[n-1]), " ")
}

func readLines(file string) []string {
	fi, err := os.Stat(file)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFingerprintSourceBytes {
		return nil
	}
	fh, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer fh.Close()
	var lines []string
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if sc.Err() != nil {
		// A line too long to buffer (minified bundle): the text of later
		// lines is unknown, so use none of it.
		return nil
	}
	return lines
}

// FindingFingerprints computes the fingerprint of each finding: a hash of
// what was detected (the algorithm family, the library or the raw
// identifier), the repository-relative path and the whitespace-collapsed
// text of the source line. The line number is not part of it, so code
// inserted above a finding does not change its fingerprint, and a new
// finding elsewhere in the file cannot take over an existing one's.
// Identical source lines (the same call twice in a file) are told apart by
// their order in the file, and several findings of one family on one line
// by their order on that line. Findings without a source line (a file that
// cannot be read, an entry inside an archive, a network endpoint) are told
// apart by their order alone.
func FindingFingerprints(ff []findings.UnifiedFinding, target, repoRoot string) []string {
	fps, _ := findingFingerprints(ff, target, repoRoot)
	return fps
}

// findingFingerprints returns the fingerprints and, index-aligned, each
// finding's anchor: the fingerprint of the first finding of its family on
// its source line (its own fingerprint when it is that finding or has no
// source line).
func findingFingerprints(ff []findings.UnifiedFinding, target, repoRoot string) (fps, anchors []string) {
	type item struct {
		idx       int
		line, col int
	}
	type group struct {
		items   []item
		hasText bool
	}
	src := &lineSource{files: map[string][]string{}}
	groups := map[string]*group{}
	for i, f := range ff {
		var path, text string
		if endpoint, frag, ok := splitSyntheticPath(f.Location.File); ok {
			path = endpoint + "#" + frag
		} else {
			path = repoRelativePath(f.Location.File, target, repoRoot)
			if f.Location.InnerPath != "" {
				path += "!" + f.Location.InnerPath
			} else {
				text = src.line(f.Location.File, f.Location.Line)
			}
		}
		k := strings.Join([]string{fingerprintIdentity(f), path, text}, "\x00")
		g := groups[k]
		if g == nil {
			g = &group{hasText: text != ""}
			groups[k] = g
		}
		g.items = append(g.items, item{i, f.Location.Line, f.Location.Column})
	}
	hash := func(parts ...string) string {
		sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
		return hex.EncodeToString(sum[:16])
	}
	fps = make([]string, len(ff))
	anchors = make([]string, len(ff))
	for k, g := range groups {
		items := g.items
		sort.SliceStable(items, func(a, b int) bool {
			if items[a].line != items[b].line {
				return items[a].line < items[b].line
			}
			return items[a].col < items[b].col
		})
		if !g.hasText {
			for n, it := range items {
				fps[it.idx] = hash(k, strconv.Itoa(n))
				anchors[it.idx] = fps[it.idx]
			}
			continue
		}
		// n counts the identical lines, sub the findings on one of them.
		n, sub := -1, 0
		var anchor string
		for j, it := range items {
			if j == 0 || it.line != items[j-1].line {
				n, sub = n+1, 0
				anchor = hash(k, strconv.Itoa(n))
				fps[it.idx] = anchor
			} else {
				sub++
				fps[it.idx] = hash(k, strconv.Itoa(n), strconv.Itoa(sub))
			}
			anchors[it.idx] = anchor
		}
	}
	return fps, anchors
}

// scanTimes returns the start and end of the scan for formats that report
// them. A result built without BuildResult gets the current time for both.
func (r ScanResult) scanTimes() (start, end time.Time) {
	end = r.FinishedAt
	if end.IsZero() {
		end = time.Now()
	}
	start = end.Add(-r.duration)
	return start.UTC(), end.UTC()
}
