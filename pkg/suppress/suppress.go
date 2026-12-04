// Package suppress implements inline suppression directives (// oqs:ignore) and
// .oqs-ignore file-based exclusion for the OQS Scanner.
package suppress

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Suppression represents a single suppression directive found in source code.
type Suppression struct {
	FilePath   string   // file where directive was found
	Line       int      // line number of the directive
	Algorithms []string // empty = suppress all; ["RSA"] = only RSA
	Reason     string   // optional reason text
	// Standalone is true when the directive comment is the only thing on
	// its line. Only a standalone directive also covers the next line; a
	// directive trailing code covers that line alone.
	Standalone bool
}

// Stats tracks suppression statistics for reporting.
type Stats struct {
	SuppressedByInline int
	SuppressedByIgnore int
	TotalDirectives    int
}

// Scanner scans source files for suppression directives and manages .oqs-ignore patterns.
type Scanner struct {
	ignorePatterns []string // glob patterns from .oqs-ignore
	rootPath       string

	mu          sync.Mutex
	suppressMap map[string][]Suppression // file → suppressions
	stats       Stats
}

// directivePattern matches oqs:ignore with optional algorithm list and reason.
// Matches:
//
//	// oqs:ignore
//	// oqs:ignore[RSA,DES]
//	// oqs:ignore — reason text
//	// oqs:ignore[RSA] — reason text
//	# oqs:ignore
//	/* oqs:ignore */
//	<!-- oqs:ignore -->
var directivePattern = regexp.MustCompile(
	`(?://|#|/\*|<!--)\s*oqs:ignore` +
		`(?:\[([^\]]*)\])?` + // optional algorithm list
		`(?:\s*(?:[—:—]\s*|\s*-+\s*)(.+?))?` + // optional reason
		`(?:\s*\*/|\s*-->)?` + // optional closing
		`\s*$`,
)

// Options selects which suppression sources a Scanner honours.
type Options struct {
	// SkipIgnoreFile disables <root>/.oqs-ignore. The file ships with the
	// scanned repository, so a caller that does not trust the repository's
	// own configuration can refuse to let it hide findings.
	SkipIgnoreFile bool
}

// NewScanner creates a suppression scanner. It loads .oqs-ignore from rootPath
// if the file exists.
func NewScanner(rootPath string) (*Scanner, error) {
	return NewScannerWithOptions(rootPath, Options{})
}

// NewScannerWithOptions is NewScanner with control over the suppression
// sources.
func NewScannerWithOptions(rootPath string, opts Options) (*Scanner, error) {
	s := &Scanner{
		rootPath:    rootPath,
		suppressMap: make(map[string][]Suppression),
	}

	// Load .oqs-ignore if present.
	if !opts.SkipIgnoreFile {
		ignorePath := filepath.Join(rootPath, ".oqs-ignore")
		if data, err := os.ReadFile(ignorePath); err == nil {
			s.ignorePatterns = parseIgnoreFile(string(data))
		}
	}

	return s, nil
}

// parseIgnoreFile parses a .oqs-ignore file into glob patterns.
func parseIgnoreFile(content string) []string {
	var patterns []string
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	return patterns
}

const (
	// maxInlineScanBytes bounds the files searched for inline directives.
	// Directives live in source and config text; a finding in a multi-megabyte
	// artifact (a binary, a minified bundle, a log) cannot carry one, and
	// reading such files once per scan is pure cost.
	maxInlineScanBytes = 2 << 20
	// binarySniffBytes is how much of a file is checked for NUL bytes.
	binarySniffBytes = 8 << 10
)

// ScanFile reads a source file and extracts suppression directives. Files
// that cannot hold a directive — larger than 2 MB, or binary (a NUL byte in
// the first 8 KB) — yield no suppressions without being read in full.
func (s *Scanner) ScanFile(filePath string) ([]Suppression, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxInlineScanBytes {
		return nil, nil
	}

	br := bufio.NewReaderSize(f, binarySniffBytes)
	head, err := br.Peek(binarySniffBytes)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, nil
	}
	return s.scanLines(filePath, br), nil
}

// scanContent extracts suppression directives from file content.
func (s *Scanner) scanContent(filePath, content string) []Suppression {
	return s.scanLines(filePath, strings.NewReader(content))
}

// scanLines extracts suppression directives from a stream, one line at a time.
func (s *Scanner) scanLines(filePath string, r io.Reader) []Suppression {
	var suppressions []Suppression
	sc := bufio.NewScanner(r)
	// A single line may be as long as the largest file ScanFile accepts.
	sc.Buffer(make([]byte, 0, 64<<10), maxInlineScanBytes+1)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Text()
		if !strings.Contains(line, "oqs:ignore") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		// Strip string-literal contents before matching so that a directive
		// appearing INSIDE "..." / `...` / '...' is not mistaken for a real
		// comment directive (F1).
		scannable := stripStringLiterals(trimmed)
		loc := directivePattern.FindStringSubmatchIndex(scannable)
		if loc == nil {
			continue
		}
		matches := directivePattern.FindStringSubmatch(scannable)

		sup := Suppression{
			FilePath:   filePath,
			Line:       lineNum,
			Standalone: loc[0] == 0 && trimmed[0] == scannable[0],
		}

		// Parse algorithm list
		if matches[1] != "" {
			algos := strings.Split(matches[1], ",")
			for _, a := range algos {
				a = strings.TrimSpace(a)
				if a != "" {
					sup.Algorithms = append(sup.Algorithms, a)
				}
			}
		}

		// Parse reason
		if len(matches) > 2 && matches[2] != "" {
			sup.Reason = strings.TrimSpace(matches[2])
		}

		suppressions = append(suppressions, sup)
	}
	return suppressions
}

// IsIgnoredPath reports whether filePath matches .oqs-ignore, counting the hit
// in Stats. It never opens filePath, so it is the right check for findings
// that have no line-addressable source: network endpoints and members of
// archives.
func (s *Scanner) IsIgnoredPath(filePath string) bool {
	if s.MatchesIgnorePattern(filePath) {
		s.mu.Lock()
		s.stats.SuppressedByIgnore++
		s.mu.Unlock()
		return true
	}
	return false
}

// isSyntheticPath reports whether a finding location is an engine-made label
// such as "(tls-probe)/host:443#kex" rather than a file on disk.
func isSyntheticPath(filePath string) bool {
	return strings.HasPrefix(filePath, "(")
}

// IsSuppressed checks if a finding at (filePath, line, algorithm) is suppressed.
// It checks both .oqs-ignore patterns and inline directives.
// A directive suppresses its own line. A directive alone on its line also
// suppresses the next line; one that trails code does not.
func (s *Scanner) IsSuppressed(filePath string, line int, algorithm string) bool {
	// Check .oqs-ignore patterns first
	if s.IsIgnoredPath(filePath) {
		return true
	}
	if isSyntheticPath(filePath) {
		return false
	}

	// Check inline directives with double-check pattern to prevent TOCTOU race.
	s.mu.Lock()
	suppressions, loaded := s.suppressMap[filePath]
	s.mu.Unlock()

	if !loaded {
		// Lazy-load suppressions for this file (outside lock for I/O).
		// A read error is remembered as "no directives" so an unreadable
		// file is not reopened for every finding located in it.
		sups, _ := s.ScanFile(filePath)
		// Double-check: another goroutine may have loaded this file while we
		// were reading it. Only store if still absent.
		s.mu.Lock()
		if existing, alreadyLoaded := s.suppressMap[filePath]; alreadyLoaded {
			suppressions = existing
		} else {
			s.suppressMap[filePath] = sups
			s.stats.TotalDirectives += len(sups)
			suppressions = sups
		}
		s.mu.Unlock()
	}

	for _, sup := range suppressions {
		if sup.Line != line && !(sup.Standalone && sup.Line == line-1) {
			continue
		}

		// Empty algorithm list = suppress all
		if len(sup.Algorithms) == 0 {
			s.mu.Lock()
			s.stats.SuppressedByInline++
			s.mu.Unlock()
			return true
		}

		// Check if the specific algorithm is in the suppression list
		for _, a := range sup.Algorithms {
			if strings.EqualFold(a, algorithm) {
				s.mu.Lock()
				s.stats.SuppressedByInline++
				s.mu.Unlock()
				return true
			}
			// Generic protocol directives cover versioned finding names:
			// `// oqs:ignore[TLS]` written before findings carried versions
			// must keep suppressing "TLSv1.2" (wave-2 review V14). Only
			// version-shaped suffixes qualify — [TLS] does not suppress a
			// cipher-suite-style "TLS_RSA_WITH_AES" name.
			if genericCoversVersioned(a, algorithm) {
				s.mu.Lock()
				s.stats.SuppressedByInline++
				s.mu.Unlock()
				return true
			}
		}
	}

	return false
}

// MatchesIgnorePattern checks if filePath matches any .oqs-ignore pattern.
//
// Patterns are evaluated top-to-bottom gitignore-style: each pattern either
// sets or clears the "ignored" flag. A leading `!` negates — it re-includes
// files that an earlier pattern matched. The final flag wins, so ordering
// matters (just like .gitignore).
func (s *Scanner) MatchesIgnorePattern(filePath string) bool {
	if len(s.ignorePatterns) == 0 {
		return false
	}

	// Normalize path for matching
	relPath := filePath
	if s.rootPath != "" {
		if rel, err := filepath.Rel(s.rootPath, filePath); err == nil {
			relPath = rel
		}
	}
	relPath = filepath.ToSlash(relPath)

	ignored := false
	for _, pattern := range s.ignorePatterns {
		negate := strings.HasPrefix(pattern, "!")
		if negate {
			pattern = pattern[1:]
			// Only negations can CLEAR an ignore; skip if not currently ignored.
			if !ignored {
				continue
			}
		} else {
			// Positive pattern only matters if not already ignored (short-circuit).
			if ignored {
				continue
			}
		}
		if patternMatchesPath(pattern, relPath) {
			ignored = !negate
		}
	}
	return ignored
}

// patternMatchesPath reports whether pattern matches relPath using the same
// matching rules as MatchesIgnorePattern's inner loop (handles `**`, whole
// path, basename, and path suffix forms).
func patternMatchesPath(pattern, relPath string) bool {
	pattern = filepath.ToSlash(pattern)

	if strings.Contains(pattern, "**") {
		return matchDoubleStar(pattern, relPath)
	}

	if matched, err := filepath.Match(pattern, relPath); err == nil && matched {
		return true
	}
	if matched, err := filepath.Match(pattern, filepath.Base(relPath)); err == nil && matched {
		return true
	}

	parts := strings.Split(relPath, "/")
	for i := range parts {
		suffix := strings.Join(parts[i:], "/")
		if matched, err := filepath.Match(pattern, suffix); err == nil && matched {
			return true
		}
	}
	return false
}

// matchDoubleStar reports whether path matches a glob pattern that may contain
// "**" segments. "**" matches zero or more path segments; other segments are
// matched with filepath.Match (so "*" matches any single-segment substring).
// Both pattern and path use forward slashes.
func matchDoubleStar(pattern, path string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(path, "/"))
}

func matchSegments(pat, path []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// Collapse consecutive ** to one.
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			// ** at end matches any remaining path (including empty).
			if len(pat) == 1 {
				return true
			}
			// Try matching the rest of pattern against every suffix of path.
			rest := pat[1:]
			for i := 0; i <= len(path); i++ {
				if matchSegments(rest, path[i:]) {
					return true
				}
			}
			return false
		}
		if len(path) == 0 {
			return false
		}
		matched, err := filepath.Match(pat[0], path[0])
		if err != nil || !matched {
			return false
		}
		pat = pat[1:]
		path = path[1:]
	}
	return len(path) == 0
}

// stripStringLiterals removes content between matched quote pairs so a
// subsequent regex scan doesn't treat text inside string data as a comment
// directive. Handles Go/Python/Ruby/C quote styles: "...", '...', and Go raw
// backtick strings. A backslash escapes the next character inside "..." and
// '...' but not inside `...` (raw strings). Unmatched openings consume the
// rest of the line, which is the safe choice — better to miss a possible
// trailing directive than to match one embedded in unterminated string data.
func stripStringLiterals(line string) string {
	var out strings.Builder
	out.Grow(len(line))
	i := 0
	for i < len(line) {
		c := line[i]
		if c == '"' || c == '\'' || c == '`' {
			quote := c
			i++
			for i < len(line) {
				if quote != '`' && line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				if line[i] == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String()
}

// Stats returns suppression statistics.
func (s *Scanner) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// PreloadFile caches suppression directives for a file.
// Safe to call multiple times — only the first call for a given file takes effect.
func (s *Scanner) PreloadFile(filePath string) {
	s.mu.Lock()
	if _, loaded := s.suppressMap[filePath]; loaded {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	sups, err := s.ScanFile(filePath)
	if err != nil {
		return
	}

	s.mu.Lock()
	if _, loaded := s.suppressMap[filePath]; !loaded {
		s.suppressMap[filePath] = sups
		s.stats.TotalDirectives += len(sups)
	}
	s.mu.Unlock()
}

// genericCoversVersioned reports whether directive is a generic protocol
// name ("TLS"/"SSL", any case) and algorithm is a versioned form of it
// ("TLSv1.2", "tls1.2", "SSL 3.0"). Cipher-suite-style names with an
// underscore suffix ("TLS_RSA_WITH_AES") never qualify.
func genericCoversVersioned(directive, algorithm string) bool {
	d := strings.ToLower(strings.TrimSpace(directive))
	if d != "tls" && d != "ssl" {
		return false
	}
	a := strings.ToLower(algorithm)
	if !strings.HasPrefix(a, d) || len(a) == len(d) {
		return false
	}
	rest := a[len(d):]
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	switch {
	case isDigit(rest[0]):
		return true
	case rest[0] == 'v' && len(rest) > 1 && isDigit(rest[1]):
		return true
	case rest[0] == ' ' && len(rest) > 1 && isDigit(rest[1]):
		return true
	}
	return false
}
