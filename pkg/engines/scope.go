package engines

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// This file defines what a source scan looks at: the directories and files
// every source engine leaves out by default, and the file list an engine
// restricts itself to when only some files changed (diff and incremental
// scans). One definition, used by the orchestrator, the engines and the CLI,
// so they cannot disagree.

// defaultExcludeDirs are directory names that hold third-party code, build
// output or tool state rather than the project's own source. They are
// skipped at any depth.
var defaultExcludeDirs = []string{
	"node_modules", "vendor", "third_party",
	"dist", "build", "target",
	"__pycache__", ".git", ".venv", "venv",
}

// defaultExcludeFiles are base-name globs excluded by default.
var defaultExcludeFiles = []string{"*.min.js"}

var defaultExcludeDirSet = func() map[string]bool {
	m := make(map[string]bool, len(defaultExcludeDirs))
	for _, d := range defaultExcludeDirs {
		m[d] = true
	}
	return m
}()

// IsDefaultExcludedDir reports whether a directory with this base name is
// left out of source scans by default.
func IsDefaultExcludedDir(name string) bool { return defaultExcludeDirSet[name] }

// DefaultExcludePatterns returns the default exclusions as --exclude style
// patterns ("node_modules/**", ..., "*.min.js"), understood by
// ExcludeMatcher and translated by each subprocess engine into its own
// syntax. The slice is a fresh copy.
func DefaultExcludePatterns() []string {
	out := make([]string, 0, len(defaultExcludeDirs)+len(defaultExcludeFiles))
	for _, d := range defaultExcludeDirs {
		out = append(out, d+"/**")
	}
	return append(out, defaultExcludeFiles...)
}

// UsesDefaultExcludes reports whether the default exclusions apply to an
// engine. They describe where source and configuration is NOT the
// project's own, so they apply to the pattern and flow engines (Tier 1 and
// 2). Dependency inventories (Tier 3) read vendor trees and lock files on
// purpose, and binary scanners (Tier 4) look for artifacts exactly where
// builds put them (target/, build/, dist/), so those keep the whole tree.
func UsesDefaultExcludes(e Engine) bool {
	t := e.Tier()
	return t == Tier1Pattern || t == Tier2Flow
}

// WithDefaultExcludes returns opts for running eng: the default exclusions
// are appended to the caller's ExcludePatterns unless opts.IncludeVendored
// is set or the engine is exempt (see UsesDefaultExcludes). The caller's
// slice is never modified.
func WithDefaultExcludes(eng Engine, opts ScanOptions) ScanOptions {
	if opts.IncludeVendored || !UsesDefaultExcludes(eng) {
		return opts
	}
	merged := make([]string, 0, len(opts.ExcludePatterns)+len(defaultExcludeDirs)+len(defaultExcludeFiles))
	merged = append(merged, opts.ExcludePatterns...)
	merged = append(merged, DefaultExcludePatterns()...)
	opts.ExcludePatterns = merged
	return opts
}

// MaxChangedTargets is the largest changed-file list an engine scans file by
// file. Above it a whole-tree scan is cheaper than the batched invocations,
// and the orchestrator filters the result to the changed files anyway.
const MaxChangedTargets = 2000

// ChangedTargets resolves opts.ChangedFiles for an engine that can scan a
// list of files instead of the whole tree.
//
// restricted is false when the scan is not limited to the changed files
// (neither diff mode nor opts.OnlyChangedFiles), there is no list, or it is
// longer than MaxChangedTargets: the engine scans opts.TargetPath as usual. When it is
// true the engine must scan exactly files — absolute paths of the changed
// files that still exist as regular files and are not covered by
// opts.ExcludePatterns — and nothing else; an empty list means there is
// nothing to scan.
func ChangedTargets(opts ScanOptions) (files []string, restricted bool) {
	if opts.Mode != ModeDiff && !opts.OnlyChangedFiles {
		return nil, false
	}
	if len(opts.ChangedFiles) == 0 || len(opts.ChangedFiles) > MaxChangedTargets {
		return nil, false
	}
	exclude := NewExcludeMatcher(opts.TargetPath, opts.ExcludePatterns)
	seen := make(map[string]bool, len(opts.ChangedFiles))
	for _, rel := range opts.ChangedFiles {
		if rel == "" {
			continue
		}
		abs := rel
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(opts.TargetPath, rel)
		}
		abs = filepath.Clean(abs)
		if seen[abs] {
			continue
		}
		seen[abs] = true
		// Lstat: a tree walk does not follow symlinks either.
		info, err := os.Lstat(abs)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if exclude.Match(abs) {
			continue
		}
		files = append(files, abs)
	}
	return files, true
}

// HasHiddenComponent reports whether path, taken relative to root, lies in
// a dot-directory or is a dot-file. Tools built on ripgrep's walker
// (ast-grep) skip those when walking a tree but not when handed the file
// directly.
func HasHiddenComponent(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return true
		}
	}
	return false
}

// DropGitIgnored removes the files git ignores from files (absolute paths
// under root). A tool that honours .gitignore while walking a tree does not
// apply it to a file named on its command line; filtering the list first
// keeps a file-list scan identical to a tree scan.
//
// With noIndex the .gitignore patterns apply to tracked files too (how
// ripgrep-style walkers behave); without it only untracked files can be
// ignored (how git itself and semgrep behave). When root is not inside a
// git work tree, or git is unavailable, files is returned unchanged — the
// walkers ignore .gitignore outside a repository as well.
func DropGitIgnored(ctx context.Context, root string, files []string, noIndex bool) []string {
	if len(files) == 0 {
		return files
	}
	git, err := exec.LookPath("git")
	if err != nil {
		return files
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	args := []string{"-C", root, "check-ignore", "-z", "--stdin"}
	if noIndex {
		args = append(args, "--no-index")
	}
	cmd := exec.CommandContext(ctx, git, args...)
	cmd.Stdin = strings.NewReader(strings.Join(files, "\x00") + "\x00")
	var out bytes.Buffer
	cmd.Stdout = &out
	// Exit 0: some ignored; 1: none ignored; anything else (128: not a
	// repository) means git could not answer.
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
			return files
		}
	}
	if out.Len() == 0 {
		return files
	}
	ignored := map[string]bool{}
	for _, p := range strings.Split(out.String(), "\x00") {
		if p != "" {
			ignored[p] = true
		}
	}
	kept := make([]string, 0, len(files))
	for _, f := range files {
		if !ignored[f] {
			kept = append(kept, f)
		}
	}
	return kept
}

// maxArgBatchBytes bounds the bytes of file arguments in one subprocess
// invocation. Windows limits a whole command line to 32,767 characters;
// elsewhere the limit is far higher, and fewer invocations are cheaper.
func maxArgBatchBytes() int {
	if runtime.GOOS == "windows" {
		return 24 * 1024
	}
	return 96 * 1024
}

// BatchFileArgs splits files into consecutive batches whose combined
// argument length stays within the platform's command-line limit. Every
// batch holds at least one file.
func BatchFileArgs(files []string) [][]string {
	limit := maxArgBatchBytes()
	var batches [][]string
	var cur []string
	size := 0
	for _, f := range files {
		n := len(f) + 1
		if len(cur) > 0 && size+n > limit {
			batches = append(batches, cur)
			cur, size = nil, 0
		}
		cur = append(cur, f)
		size += n
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

// UnderNamedDir reports whether path, taken relative to root, lies inside a
// directory whose base name is in names. It is the per-file equivalent of a
// tree walk that does not descend into those directories.
func UnderNamedDir(root, path string, names map[string]bool) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	for _, seg := range segs[:len(segs)-1] {
		if names[seg] {
			return true
		}
	}
	return false
}

// ScanRootDir returns target when it is an absolute path to a directory, and
// "" otherwise. Subprocess engines that take exclude globs run with this as
// their working directory (see RunSubprocessDir); for a relative target or a
// single file they keep the scanner's own directory.
func ScanRootDir(target string) string {
	if !filepath.IsAbs(target) {
		return ""
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		return ""
	}
	return target
}
