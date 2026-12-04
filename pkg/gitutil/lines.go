package gitutil

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// LineRange is an inclusive range of 1-based line numbers.
type LineRange struct {
	Start, End int
}

// ChangedLineSet maps a file (relative to the directory the diff was taken
// in, forward slashes) to the line ranges added or modified in it.
type ChangedLineSet map[string][]LineRange

// Contains reports whether line of file was added or modified. A line of 0
// (a finding about the file as a whole) counts as changed when the file has
// any changed line.
func (s ChangedLineSet) Contains(file string, line int) bool {
	ranges, ok := s[filepath.ToSlash(file)]
	if !ok {
		return false
	}
	if line <= 0 {
		return len(ranges) > 0
	}
	for _, r := range ranges {
		if line >= r.Start && line <= r.End {
			return true
		}
	}
	return false
}

// RepoRoot returns the top-level directory of the git work tree containing
// dir, or "" when dir is not inside one. The result keeps dir's own
// spelling (it is dir with the in-repository prefix removed), so paths
// under dir stay relative to it even when dir is reached through a symlink.
func RepoRoot(ctx context.Context, dir string) string {
	prefix, err := gitOutput(ctx, dir, "rev-parse", "--show-prefix")
	if err != nil {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	prefix = strings.TrimSuffix(filepath.FromSlash(strings.TrimSpace(prefix)), string(filepath.Separator))
	if prefix == "" {
		return abs
	}
	if strings.HasSuffix(abs, string(filepath.Separator)+prefix) {
		return strings.TrimSuffix(abs, string(filepath.Separator)+prefix)
	}
	top, err := gitOutput(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return ""
	}
	return filepath.FromSlash(strings.TrimSpace(top))
}

// IsShallow reports whether the repository containing dir is a shallow
// clone (as actions/checkout makes by default).
func IsShallow(ctx context.Context, dir string) bool {
	out, err := gitOutput(ctx, dir, "rev-parse", "--is-shallow-repository")
	return err == nil && strings.TrimSpace(out) == "true"
}

// RefExists reports whether ref names a commit in the repository at dir.
func RefExists(ctx context.Context, dir, ref string) bool {
	if validateRef(ref) != nil {
		return false
	}
	_, err := gitOutput(ctx, dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

// StagedFiles returns the files staged for commit (added, copied, modified
// or renamed in the index relative to HEAD), relative to repoDir and
// limited to files under it.
func StagedFiles(ctx context.Context, repoDir string) ([]string, error) {
	if err := validateGitRepo(ctx, repoDir); err != nil {
		return nil, err
	}
	out, err := runGitDiff(ctx, repoDir, "--cached", "--relative", "--name-only", "--diff-filter=ACMR")
	if err != nil {
		return nil, err
	}
	return parseFileList(out), nil
}

// ChangedLines returns the lines added or modified between diffBase and
// HEAD, per file (relative to repoDir). It uses the merge base
// (diffBase...HEAD) and falls back to a direct comparison when there is
// none, as ChangedFiles does.
func ChangedLines(ctx context.Context, repoDir, diffBase string) (ChangedLineSet, error) {
	if err := validateGitRepo(ctx, repoDir); err != nil {
		return nil, err
	}
	if err := validateRef(diffBase); err != nil {
		return nil, err
	}
	out, err := runGitDiff(ctx, repoDir, "--relative", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", diffBase+"...HEAD")
	if err != nil {
		out, err = runGitDiff(ctx, repoDir, "--relative", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", diffBase, "HEAD")
		if err != nil {
			return nil, err
		}
	}
	return ParseUnifiedDiff(out), nil
}

// StagedLines returns the lines added or modified in the index relative to
// HEAD, per file (relative to repoDir).
func StagedLines(ctx context.Context, repoDir string) (ChangedLineSet, error) {
	if err := validateGitRepo(ctx, repoDir); err != nil {
		return nil, err
	}
	out, err := runGitDiff(ctx, repoDir, "--cached", "--relative", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR")
	if err != nil {
		return nil, err
	}
	return ParseUnifiedDiff(out), nil
}

func runGitDiff(ctx context.Context, dir string, args ...string) (string, error) {
	// core.quotePath=false keeps non-ASCII file names verbatim instead of
	// octal-escaped and quoted.
	full := append([]string{"-c", "core.quotePath=false", "diff"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git diff failed: %s (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// ParseUnifiedDiff extracts the added/modified line ranges of the new side
// of each file from unified diff text (git diff -U0). A hunk that only
// deletes lines ("+12,0") contributes nothing. Files with changes but no
// added lines (a pure deletion, a mode change) are present with no ranges.
func ParseUnifiedDiff(diff string) ChangedLineSet {
	set := ChangedLineSet{}
	current := ""
	sc := bufio.NewScanner(strings.NewReader(diff))
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "+++ "):
			name := strings.TrimPrefix(line, "+++ ")
			if i := strings.IndexByte(name, '\t'); i >= 0 {
				name = name[:i]
			}
			name = strings.Trim(name, `"`)
			if name == "/dev/null" {
				current = ""
				continue
			}
			current = strings.TrimPrefix(name, "b/")
			if _, ok := set[current]; !ok {
				set[current] = nil
			}
		case strings.HasPrefix(line, "@@ ") && current != "":
			// @@ -a,b +c,d @@
			fields := strings.Fields(line)
			if len(fields) < 3 || !strings.HasPrefix(fields[2], "+") {
				continue
			}
			startStr, countStr, hasCount := strings.Cut(fields[2][1:], ",")
			start, err := strconv.Atoi(startStr)
			if err != nil {
				continue
			}
			count := 1
			if hasCount {
				if count, err = strconv.Atoi(countStr); err != nil {
					continue
				}
			}
			if count <= 0 {
				continue
			}
			set[current] = append(set[current], LineRange{Start: start, End: start + count - 1})
		}
	}
	return set
}
