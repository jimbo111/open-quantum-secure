package engines

import (
	"path/filepath"
	"runtime"
	"strings"
)

// ExcludeMatcher decides whether a path is covered by a set of --exclude glob
// patterns. One matcher is shared by everything that honours the patterns —
// the result filter, the incremental-scan walk, constant resolution — so
// they cannot disagree about what "excluded" means.
//
// Paths are matched relative to the scan root, with forward slashes:
//
//   - "vendor/*" or "vendor/**" excludes everything under any directory named
//     vendor, at any depth.
//   - "*.min.js" excludes files with a matching base name at any depth.
//   - "test/*.go" is matched against the relative path and each of its
//     trailing sub-paths ("src/test/foo.go" matches).
//
// Matching is case-insensitive only where the filesystem is (Windows,
// macOS); on Linux "Vendor/" and "vendor/" are different directories.
type ExcludeMatcher struct {
	root     string
	dirGlobs []string // prefixes of "dir/*" and "dir/**" patterns
	globs    []string // every other pattern
	foldCase bool
}

// NewExcludeMatcher builds a matcher for patterns, rooted at targetPath. It
// returns nil when there are no patterns; a nil matcher matches nothing.
func NewExcludeMatcher(targetPath string, patterns []string) *ExcludeMatcher {
	if len(patterns) == 0 {
		return nil
	}
	m := &ExcludeMatcher{
		root:     targetPath,
		foldCase: runtime.GOOS == "windows" || runtime.GOOS == "darwin",
	}
	for _, p := range patterns {
		p = m.fold(filepath.ToSlash(strings.TrimSpace(p)))
		if p == "" {
			continue
		}
		// "dir/*" and "dir/**" mean "everything under dir/": filepath.Match
		// has no "**" and its "*" does not cross a separator.
		if strings.HasSuffix(p, "/**") || strings.HasSuffix(p, "/*") {
			if prefix := p[:strings.LastIndex(p, "/")]; prefix != "" {
				m.dirGlobs = append(m.dirGlobs, prefix)
				continue
			}
		}
		m.globs = append(m.globs, p)
	}
	return m
}

func (m *ExcludeMatcher) fold(s string) string {
	if m.foldCase {
		return strings.ToLower(s)
	}
	return s
}

// rel returns path relative to the scan root, slash-separated and
// case-folded where appropriate. A path outside the root is used as given.
func (m *ExcludeMatcher) rel(path string) string {
	if m.root != "" {
		if r, err := filepath.Rel(m.root, path); err == nil {
			path = r
		}
	}
	return m.fold(filepath.ToSlash(path))
}

// Match reports whether the file at path is excluded.
func (m *ExcludeMatcher) Match(path string) bool {
	if m == nil {
		return false
	}
	rel := m.rel(path)
	parts := strings.Split(rel, "/")

	// A file is under an excluded directory when some run of its leading
	// components — starting at any depth — spells an excluded prefix.
	if len(m.dirGlobs) > 0 {
		for i := range parts {
			suffix := strings.Join(parts[i:], "/")
			for _, prefix := range m.dirGlobs {
				if strings.HasPrefix(suffix, prefix+"/") {
					return true
				}
			}
		}
	}

	base := parts[len(parts)-1]
	for _, pattern := range m.globs {
		if ok, err := filepath.Match(pattern, rel); err == nil && ok {
			return true
		}
		if ok, err := filepath.Match(pattern, base); err == nil && ok {
			return true
		}
		for i := 1; i < len(parts); i++ {
			if ok, err := filepath.Match(pattern, strings.Join(parts[i:], "/")); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// MatchDir reports whether every file under the directory at path is
// excluded, so a tree walk can skip it without reading it. Only the
// directory-recursive patterns can promise that; file globs such as
// "*.min.js" never exclude a whole directory.
func (m *ExcludeMatcher) MatchDir(path string) bool {
	if m == nil || len(m.dirGlobs) == 0 {
		return false
	}
	rel := m.rel(path)
	if rel == "." {
		return false
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		suffix := strings.Join(parts[i:], "/")
		for _, prefix := range m.dirGlobs {
			if suffix == prefix || strings.HasPrefix(suffix, prefix+"/") {
				return true
			}
		}
	}
	return false
}
