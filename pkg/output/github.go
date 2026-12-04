package output

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// GitHub Actions workflow commands (::error / ::warning / ::notice). The
// runner turns each into an annotation on the named file and line.

// GitHubAnnotationLimit caps the annotations written in one run. GitHub
// shows at most 10 error and 10 warning annotations per step in the checks
// UI and 50 per API request; beyond the cap a single summary line reports
// how many were left out.
const GitHubAnnotationLimit = 50

// WriteGitHub writes GitHub Actions annotations for every actionable
// finding (quantum-safe and informational findings are skipped): ::error
// for findings at or above the --fail-on severity ("high" when unset) that
// are not in the --baseline, ::warning for the rest.
func WriteGitHub(w io.Writer, result ScanResult) error {
	return WriteGitHubAnnotationsWithOptions(w, result, GitHubAnnotationOptions{Limit: GitHubAnnotationLimit})
}

// GitHubAnnotationOptions controls WriteGitHubAnnotationsWithOptions.
type GitHubAnnotationOptions struct {
	// FailingOnly annotates only gated findings (see Entry.Failing).
	FailingOnly bool
	// Limit caps the annotations written; <= 0 means no cap.
	Limit int
	// FailingLevel is the workflow command for gated findings: "error"
	// (the default) or "warning" for advisory runs.
	FailingLevel string
}

// WriteGitHubAnnotationsWithOptions writes workflow-command annotations,
// most severe first, followed by one "+N more" notice when the limit cut
// some off.
func WriteGitHubAnnotationsWithOptions(w io.Writer, result ScanResult, opts GitHubAnnotationOptions) error {
	failingOnly, limit := opts.FailingOnly, opts.Limit
	failingLevel := opts.FailingLevel
	if failingLevel == "" {
		failingLevel = "error"
	}
	var picked []Entry
	for _, e := range result.Entries() {
		if failingOnly && !e.Failing {
			continue
		}
		if !e.Failing && isSafeOrInfo(e.Finding) {
			continue
		}
		picked = append(picked, e)
	}
	sort.SliceStable(picked, func(i, j int) bool {
		if picked[i].Failing != picked[j].Failing {
			return picked[i].Failing
		}
		return severityRank(picked[i].Finding.Severity) < severityRank(picked[j].Finding.Severity)
	})
	extra := 0
	if limit > 0 && len(picked) > limit {
		extra = len(picked) - limit
		picked = picked[:limit]
	}
	for _, e := range picked {
		f := e.Finding
		cmd := "warning"
		if e.Failing {
			cmd = failingLevel
		}
		var params []string
		if !e.Network {
			params = append(params, "file="+githubEscapeProperty(e.RepoPath))
			if f.Location.Line > 0 {
				params = append(params, fmt.Sprintf("line=%d", f.Location.Line))
				if f.Location.Column > 0 {
					params = append(params, fmt.Sprintf("col=%d", f.Location.Column))
				}
			}
		}
		title := fmt.Sprintf("%s: %s (%s)", e.RuleID, findingSubject(f), severityOrUnknown(f.Severity))
		params = append(params, "title="+githubEscapeProperty(title))
		msg := buildMessage(f)
		if e.Network {
			msg += " at " + e.RepoPath
		}
		if rem := remediationText(f); rem != "" {
			msg += "\n" + rem
		}
		if _, err := fmt.Fprintf(w, "::%s %s::%s\n", cmd, strings.Join(params, ","), githubEscapeData(msg)); err != nil {
			return err
		}
	}
	if extra > 0 {
		if _, err := fmt.Fprintf(w, "::notice title=%s::+%d more finding(s) not annotated (limit %d). See the SARIF or JSON report for the full list.\n",
			githubEscapeProperty(ToolName), extra, limit); err != nil {
			return err
		}
	}
	return nil
}

func severityOrUnknown(s findings.Severity) string {
	if s == "" {
		return "unknown"
	}
	return string(s)
}

// githubEscapeData escapes a workflow-command message. Without it a
// newline in finding text would end the command and let the rest of the
// line be parsed as another one.
func githubEscapeData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// githubEscapeProperty escapes a workflow-command property value.
func githubEscapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}
