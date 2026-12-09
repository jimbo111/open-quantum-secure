package findings

import (
	"path/filepath"
	"sort"
	"strings"
)

// CalculatePriority computes a priority level (P1–P4) for a finding based on
// severity, reachability, blast radius, confidence, and source-file type.
//
// Priority matrix:
//
//	P1 (Critical): severity=critical AND (reachable=yes OR blastRadius≥70 OR confidence≥medium-high)
//	P2 (High):     severity=critical AND reachable=unknown; OR severity=high AND (reachable=yes OR blastRadius≥40)
//	P3 (Medium):   severity=high AND reachable=unknown; OR severity=medium AND reachable=yes
//	P4 (Low):      severity=low/info; OR severity=medium AND reachable≠yes; OR test/generated file
//
// Two findings are P1 whatever their reachability or confidence: a key
// below the classical minimum (IsClassicallyWeak — breakable today), and a
// critical harvest-now-decrypt-later exposure (traffic recorded today is
// what a later quantum computer decrypts, so waiting has a cost).
//
// Test-file and generated-file findings are always P4 regardless of other signals.
func CalculatePriority(f *UnifiedFinding) string {
	// Test and generated files are always low priority.
	if f.TestFile || f.GeneratedFile {
		return "P4"
	}
	if IsClassicallyWeak(f) {
		return "P1"
	}
	if f.Severity == SevCritical && f.HNDLRisk == hndlImmediate {
		return "P1"
	}

	switch f.Severity {
	case SevCritical:
		if f.Reachable == ReachableYes || f.BlastRadius >= 70 || confidenceRank(f.Confidence) >= 4 {
			return "P1"
		}
		return "P2"

	case SevHigh:
		if f.Reachable == ReachableYes || f.BlastRadius >= 40 {
			return "P2"
		}
		return "P3"

	case SevMedium:
		if f.Reachable == ReachableYes {
			return "P3"
		}
		return "P4"

	default: // SevLow, SevInfo, ""
		return "P4"
	}
}

// hndlImmediate mirrors quantum.HNDLImmediate (pkg/quantum imports this
// package, not the other way round).
const hndlImmediate = "immediate"

// ClassicallyWeakPrefix opens the recommendation of every finding whose key
// size is below the SP 800-131A minimum (RSA/DSA/DH under 2048 bits, curves
// under 224 bits). The classifier writes it; IsClassicallyWeak reads it.
const ClassicallyWeakPrefix = "Classically weak (below SP 800-131A minimum)"

// IsClassicallyWeak reports whether the classifier rated the finding's key
// size below the classical minimum: breakable or disallowed today, before
// any quantum computer. These are fixed first.
func IsClassicallyWeak(f *UnifiedFinding) bool {
	return f.Severity == SevCritical && strings.HasPrefix(f.Recommendation, ClassicallyWeakPrefix)
}

// confidenceRank returns a numeric rank for confidence level comparison.
func confidenceRank(c Confidence) int {
	switch c {
	case ConfidenceHigh:
		return 5
	case ConfidenceMediumHigh:
		return 4
	case ConfidenceMedium:
		return 3
	case ConfidenceMediumLow:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

// priorityRank returns a numeric rank for sort ordering (lower = higher priority).
func priorityRank(p string) int {
	switch p {
	case "P1":
		return 1
	case "P2":
		return 2
	case "P3":
		return 3
	case "P4":
		return 4
	default:
		return 5
	}
}

// severityRank returns a numeric rank for sort ordering (lower = higher severity).
func severityRank(s Severity) int {
	switch s {
	case SevCritical:
		return 1
	case SevHigh:
		return 2
	case SevMedium:
		return 3
	case SevLow:
		return 4
	case SevInfo:
		return 5
	default:
		return 6
	}
}

// SortByPriority sorts findings by priority (P1 first), then classically
// weak keys ahead of the rest of their priority, then severity, then file path.
func SortByPriority(ff []UnifiedFinding) {
	sort.SliceStable(ff, func(i, j int) bool {
		pi, pj := priorityRank(ff[i].Priority), priorityRank(ff[j].Priority)
		if pi != pj {
			return pi < pj
		}
		if wi, wj := IsClassicallyWeak(&ff[i]), IsClassicallyWeak(&ff[j]); wi != wj {
			return wi
		}
		si, sj := severityRank(ff[i].Severity), severityRank(ff[j].Severity)
		if si != sj {
			return si < sj
		}
		return ff[i].Location.File < ff[j].Location.File
	})
}

// IsTestFile returns true if the file path matches common test, fixture or
// example-code patterns: code that is not shipped to production.
//
// File names (the stem is the base name without its extension):
//
//	*_test.go *_test.py *_test.rb *_test.rs *_test.c *_test.cc *_test.cpp
//	test_*.py  conftest.py
//	*.test.{js,jsx,ts,tsx,mjs,cjs}  *.spec.{js,jsx,ts,tsx,mjs,cjs}
//	*Test.java *Tests.java *IT.java *Test.kt *Tests.kt *Test.scala
//	*Tests.cs *Test.cs  *Test.php  *_spec.rb
//
// Directories, anywhere in the path: test, tests, __tests__, testdata,
// test_fixtures, testutil, spec, specs, fixtures, __fixtures__, __mocks__,
// examples, example, e2e.
func IsTestFile(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	normalized := strings.ToLower(filepath.ToSlash(path))

	// Case-insensitive suffix patterns.
	for _, suffix := range testFileSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	// Python: test_*.py and conftest.py.
	if strings.HasSuffix(lower, ".py") && (strings.HasPrefix(lower, "test_") || lower == "conftest.py") {
		return true
	}
	// JVM / .NET / PHP class-name conventions. Matched case-sensitively on
	// the stem so "Contest.java" or "latest.cs" are not test files.
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if suffixes, ok := testClassSuffixes[strings.ToLower(ext)]; ok {
		for _, suffix := range suffixes {
			if len(stem) > len(suffix) && strings.HasSuffix(stem, suffix) {
				return true
			}
		}
	}

	// Directory patterns: a path component, at any depth.
	dir := normalized
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i]
	} else {
		dir = ""
	}
	for _, seg := range strings.Split(dir, "/") {
		if testDirNames[seg] {
			return true
		}
	}
	return false
}

// testFileSuffixes are lower-case base-name suffixes that mark a test file.
var testFileSuffixes = []string{
	"_test.go", "_test.py", "_test.rb", "_test.rs", "_test.c", "_test.cc", "_test.cpp",
	"_spec.rb",
	".test.js", ".test.jsx", ".test.ts", ".test.tsx", ".test.mjs", ".test.cjs",
	".spec.js", ".spec.jsx", ".spec.ts", ".spec.tsx", ".spec.mjs", ".spec.cjs",
}

// testClassSuffixes maps an extension to the class-name suffixes its test
// frameworks use (JUnit/Surefire/Failsafe, NUnit/xUnit, PHPUnit).
var testClassSuffixes = map[string][]string{
	".java":  {"Test", "Tests", "TestCase", "IT"},
	".kt":    {"Test", "Tests"},
	".scala": {"Test", "Tests", "Spec"},
	".cs":    {"Test", "Tests"},
	".php":   {"Test"},
}

// testDirNames are lower-case directory names whose content is test,
// fixture or example code.
var testDirNames = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "testdata": true,
	"test_fixtures": true, "testutil": true,
	"spec": true, "specs": true,
	"fixtures": true, "__fixtures__": true, "__mocks__": true,
	"examples": true, "example": true, "e2e": true,
}

// IsGeneratedFile returns true if the file path matches common generated file patterns.
func IsGeneratedFile(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	normalized := strings.ToLower(filepath.ToSlash(path))

	// Suffix patterns
	if strings.HasSuffix(lower, ".pb.go") ||
		strings.HasSuffix(lower, ".pb.cc") ||
		strings.HasSuffix(lower, ".pb.h") ||
		strings.HasSuffix(lower, "_generated.go") ||
		strings.HasSuffix(lower, ".generated.go") ||
		strings.HasSuffix(lower, ".generated.ts") ||
		strings.HasSuffix(lower, "_generated.ts") {
		return true
	}

	// Prefix patterns
	if strings.HasPrefix(lower, "mock_") ||
		strings.HasPrefix(lower, "zz_generated") {
		return true
	}

	// Directory patterns
	genDirs := []string{"/generated/", "/gen/", "/__generated__/", "/autogen/"}
	for _, d := range genDirs {
		if strings.Contains(normalized, d) {
			return true
		}
	}

	return false
}

// MarkTestAndGenerated marks findings from test/generated files with the
// appropriate flags. Findings are marked but not dropped — consumers can
// filter based on these flags.
//
// Paths are judged relative to targetPath (the scan root): a checkout under
// /home/ci/test/proj is not a test fixture, and matching the absolute path
// demoted every finding in it to P4. An empty targetPath, or a finding that
// lies outside it, falls back to the path as reported. Engine-made locations
// such as "(tls-probe)/host:443#kex" are never test or generated files.
func MarkTestAndGenerated(ff []UnifiedFinding, targetPath string) {
	for i := range ff {
		path := ff[i].Location.File
		if strings.HasPrefix(path, "(") {
			continue
		}
		path = scanRelative(path, targetPath)
		if IsTestFile(path) {
			ff[i].TestFile = true
		}
		if IsGeneratedFile(path) {
			ff[i].GeneratedFile = true
		}
	}
}

// scanRelative returns path as "/<path relative to targetPath>" so directory
// patterns like "/test/" match a leading component but nothing above the scan
// root. When targetPath is itself the file, only its base name is kept.
func scanRelative(path, targetPath string) string {
	if targetPath == "" {
		return path
	}
	rel, err := filepath.Rel(targetPath, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	if rel == "." {
		rel = filepath.Base(path)
	}
	return "/" + filepath.ToSlash(rel)
}

// IsNonProduction reports whether a finding sits in code that does not ship:
// a test, fixture or example file, or generated code. Such findings stay in
// every report (marked testFile / generatedFile) but by default do not count
// toward the readiness score, the agility actions, or the --fail-on and
// max-quantum-vulnerable policy gates.
//
// A scan run with --include-tests sets CountNonProduction on its findings,
// which makes this predicate false for them: they are then scored and gated
// like production code while keeping their markers.
func IsNonProduction(f *UnifiedFinding) bool {
	return (f.TestFile || f.GeneratedFile) && !f.CountNonProduction
}

// ProductionOnly returns the findings for which IsNonProduction is false. The
// input slice is not modified.
func ProductionOnly(ff []UnifiedFinding) []UnifiedFinding {
	n := 0
	for i := range ff {
		if IsNonProduction(&ff[i]) {
			n++
		}
	}
	if n == 0 {
		return ff
	}
	out := make([]UnifiedFinding, 0, len(ff)-n)
	for i := range ff {
		if !IsNonProduction(&ff[i]) {
			out = append(out, ff[i])
		}
	}
	return out
}

// SecurityUseOnly returns the findings that are neither declared non-security
// uses (NonSecurityUse) nor unproven dependency capabilities
// (CapabilityOnly): what the readiness score, the agility analysis and
// compliance evaluation look at. The input slice is not modified.
func SecurityUseOnly(ff []UnifiedFinding) []UnifiedFinding {
	n := 0
	for i := range ff {
		if ff[i].NonSecurityUse || ff[i].CapabilityOnly {
			n++
		}
	}
	if n == 0 {
		return ff
	}
	out := make([]UnifiedFinding, 0, len(ff)-n)
	for i := range ff {
		if !ff[i].NonSecurityUse && !ff[i].CapabilityOnly {
			out = append(out, ff[i])
		}
	}
	return out
}
