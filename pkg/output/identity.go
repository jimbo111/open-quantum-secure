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
const FingerprintKey = "oqsFingerprint/v1"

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
	once sync.Once
	fps  []string
}

// Fingerprints returns the fingerprint of each finding, index-aligned with
// r.Findings.
func (r ScanResult) Fingerprints() []string {
	if r.fpCache == nil {
		return FindingFingerprints(r.Findings, r.Target, r.RepoRoot)
	}
	r.fpCache.once.Do(func() {
		r.fpCache.fps = FindingFingerprints(r.Findings, r.Target, r.RepoRoot)
	})
	if len(r.fpCache.fps) != len(r.Findings) {
		return FindingFingerprints(r.Findings, r.Target, r.RepoRoot)
	}
	return r.fpCache.fps
}

// BaselineCounts returns how many findings are new and how many were
// already in the baseline. With no baseline every finding is new.
func (r ScanResult) BaselineCounts() (newCount, unchanged int) {
	if r.Baseline == nil {
		return len(r.Findings), 0
	}
	for _, fp := range r.Fingerprints() {
		if r.Baseline.Fingerprints[fp] {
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
	fps := r.Fingerprints()
	out := make([]findings.UnifiedFinding, 0, len(r.Findings))
	for i, f := range r.Findings {
		if !r.Baseline.Fingerprints[fps[i]] {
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
	// threshold and not already in the baseline.
	Failing bool
}

// DefaultFailureSeverity is the threshold the presentation formats (JUnit,
// GitHub annotations) use when no --fail-on was given.
const DefaultFailureSeverity = "high"

// Entries returns one Entry per finding, index-aligned with r.Findings.
func (r ScanResult) Entries() []Entry {
	fps := r.Fingerprints()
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
			if r.Baseline.Fingerprints[fps[i]] {
				e.BaselineState = BaselineUnchanged
			} else {
				e.BaselineState = BaselineNew
			}
		}
		e.Failing = e.BaselineState != BaselineUnchanged && severityAtLeast(f.Severity, threshold)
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
// "RSA-2048" (keySize 2048) is "RSA", "AES-256-GCM" is "AES". Only a
// suffix that repeats the finding's own key size, mode or curve is removed,
// so names whose number is part of the algorithm ("SHA-256", "ML-KEM-768")
// are left alone.
func algorithmFamily(a *findings.Algorithm) string {
	name := a.Name
	for {
		before := name
		for _, param := range []string{a.Mode, a.Curve, keySizeString(a.KeySize)} {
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

func keySizeString(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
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

// fingerprintSubject is the detected thing a fingerprint is about: the full
// algorithm name, the library, or the raw identifier.
func fingerprintSubject(f findings.UnifiedFinding) string {
	switch {
	case f.Dependency != nil && f.Dependency.Library != "":
		return f.Dependency.Library
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return f.Algorithm.Name
	}
	return f.RawIdentifier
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
// the rule ID, the repository-relative path, the whitespace-collapsed text
// of the source line and the detected algorithm or library. The line number
// is not part of it, so code inserted above a finding does not change its
// fingerprint, and a new finding elsewhere in the file cannot take over an
// existing one's. Findings whose content is identical (the same call on two
// identical lines, or a file that cannot be read) are told apart by their
// order in the file.
func FindingFingerprints(ff []findings.UnifiedFinding, target, repoRoot string) []string {
	type item struct {
		idx       int
		line, col int
	}
	src := &lineSource{files: map[string][]string{}}
	groups := map[string][]item{}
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
		k := strings.Join([]string{ruleIDForFinding(f), path, text, fingerprintSubject(f)}, "\x00")
		groups[k] = append(groups[k], item{i, f.Location.Line, f.Location.Column})
	}
	out := make([]string, len(ff))
	for k, items := range groups {
		sort.SliceStable(items, func(a, b int) bool {
			if items[a].line != items[b].line {
				return items[a].line < items[b].line
			}
			return items[a].col < items[b].col
		})
		for n, it := range items {
			sum := sha256.Sum256([]byte(k + "\x00" + strconv.Itoa(n)))
			out[it.idx] = hex.EncodeToString(sum[:16])
		}
	}
	return out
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
