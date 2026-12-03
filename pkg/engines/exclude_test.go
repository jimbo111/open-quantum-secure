package engines

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestExcludeMatcher_Match(t *testing.T) {
	root := filepath.FromSlash("/repo")
	m := NewExcludeMatcher(root, []string{"vendor/**", "third_party/*", "*.min.js", "test/*.go", " docs/api/** "})
	in := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }

	tests := []struct {
		rel  string
		want bool
	}{
		{"vendor/lib/a.go", true},
		{"pkg/vendor/lib/a.go", true},
		{"third_party/x/y/z.c", true},
		{"docs/api/v1/spec.json", true},
		{"docs/guide/intro.md", false},
		{"web/app.min.js", true},
		{"web/app.js", false},
		{"test/a.go", true},
		{"src/test/a.go", true},
		{"src/test/sub/a.go", false},
		{"vendored/a.go", false},
		{"src/main.go", false},
	}
	for _, tt := range tests {
		if got := m.Match(in(tt.rel)); got != tt.want {
			t.Errorf("Match(%q) = %v, want %v", tt.rel, got, tt.want)
		}
	}
}

func TestExcludeMatcher_MatchDir(t *testing.T) {
	root := filepath.FromSlash("/repo")
	m := NewExcludeMatcher(root, []string{"vendor/**", "docs/api/*", "*.min.js", "test/*.go"})
	in := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }

	tests := []struct {
		rel  string
		want bool
	}{
		{"vendor", true},
		{"vendor/lib", true},
		{"pkg/vendor", true},
		{"docs", false},
		{"docs/api", true},
		{"docs/api/v1", true},
		{"test", false}, // "test/*.go" does not cover test/data.json
		{"web", false},
		{"vendored", false},
		{".", false},
	}
	for _, tt := range tests {
		if got := m.MatchDir(in(tt.rel)); got != tt.want {
			t.Errorf("MatchDir(%q) = %v, want %v", tt.rel, got, tt.want)
		}
	}
	if m.MatchDir(root) {
		t.Error("the scan root itself is never excluded")
	}
}

func TestExcludeMatcher_NilAndCase(t *testing.T) {
	var none *ExcludeMatcher
	if none.Match("/x/vendor/a.go") || none.MatchDir("/x/vendor") {
		t.Error("nil matcher must match nothing")
	}
	if NewExcludeMatcher("/repo", nil) != nil {
		t.Error("no patterns must yield a nil matcher")
	}

	m := NewExcludeMatcher(filepath.FromSlash("/repo"), []string{"vendor/**"})
	got := m.Match(filepath.FromSlash("/repo/Vendor/a.go"))
	caseInsensitive := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	if got != caseInsensitive {
		t.Errorf("Match with different case = %v on %s, want %v", got, runtime.GOOS, caseInsensitive)
	}
}
