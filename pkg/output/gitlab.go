package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// GitLab report formats: the SAST security report (artifacts:reports:sast)
// and the Code Quality report (artifacts:reports:codequality).

// gitlabSASTSchemaVersion is the security report schema the SAST writer
// targets.
const gitlabSASTSchemaVersion = "15.1.0"

const gitlabVendor = "Open Quantum Secure"

type gitlabSASTReport struct {
	Version         string                `json:"version"`
	Schema          string                `json:"schema"`
	Scan            gitlabScan            `json:"scan"`
	Vulnerabilities []gitlabVulnerability `json:"vulnerabilities"`
}

type gitlabScan struct {
	Analyzer  gitlabScanner `json:"analyzer"`
	Scanner   gitlabScanner `json:"scanner"`
	Type      string        `json:"type"`
	StartTime string        `json:"start_time"`
	EndTime   string        `json:"end_time"`
	Status    string        `json:"status"`
}

type gitlabScanner struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	URL     string        `json:"url,omitempty"`
	Version string        `json:"version"`
	Vendor  gitlabVendorT `json:"vendor"`
}

type gitlabVendorT struct {
	Name string `json:"name"`
}

type gitlabVulnerability struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Severity    string             `json:"severity"`
	Solution    string             `json:"solution,omitempty"`
	Identifiers []gitlabIdentifier `json:"identifiers"`
	Location    gitlabLocation     `json:"location"`
}

type gitlabIdentifier struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type gitlabLocation struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// gitlabSeverity maps finding severity to the SAST schema's enum.
func gitlabSeverity(s findings.Severity) string {
	switch s {
	case findings.SevCritical:
		return "Critical"
	case findings.SevHigh:
		return "High"
	case findings.SevMedium:
		return "Medium"
	case findings.SevLow:
		return "Low"
	case findings.SevInfo:
		return "Info"
	}
	return "Unknown"
}

// gitlabTime formats a time the way the security report schema requires
// (no zone suffix; UTC).
const gitlabTime = "2006-01-02T15:04:05"

// reportVersion is the tool version for report fields that must not be
// empty.
func reportVersion(v string) string {
	if v == "" {
		return "dev"
	}
	return v
}

// WriteGitLabSAST writes a GitLab SAST security report. Each vulnerability's
// id is the finding fingerprint, so GitLab tracks a finding across
// pipelines even when lines above it change. Quantum-safe and
// informational findings are inventory, not vulnerabilities, and are left
// out (as in SARIF); paths are relative to the repository root.
func WriteGitLabSAST(w io.Writer, result ScanResult) error {
	start, end := result.scanTimes()
	tool := gitlabScanner{
		ID:      ToolName,
		Name:    "OQS Scanner",
		URL:     "https://github.com/jimbo111/open-quantum-secure",
		Version: reportVersion(result.Version),
		Vendor:  gitlabVendorT{Name: gitlabVendor},
	}
	report := gitlabSASTReport{
		Version: gitlabSASTSchemaVersion,
		Schema:  "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v" + gitlabSASTSchemaVersion + "/dist/sast-report-format.json",
		Scan: gitlabScan{
			Analyzer:  tool,
			Scanner:   tool,
			Type:      "sast",
			StartTime: start.Format(gitlabTime),
			EndTime:   end.Format(gitlabTime),
			Status:    "success",
		},
		Vulnerabilities: []gitlabVulnerability{},
	}
	for _, e := range result.Entries() {
		f := e.Finding
		if isSafeOrInfo(f) {
			continue
		}
		desc := buildMessage(f)
		if f.QuantumRisk != "" && f.QuantumRisk != findings.QRUnknown {
			desc += fmt.Sprintf(" (quantum risk: %s)", f.QuantumRisk)
		}
		v := gitlabVulnerability{
			ID:          e.Fingerprint,
			Name:        shortFindingText(f),
			Description: desc,
			Severity:    gitlabSeverity(f.Severity),
			Solution:    remediationText(f),
			Identifiers: []gitlabIdentifier{{Type: "oqs_rule_id", Name: e.RuleID, Value: e.RuleID}},
			Location:    gitlabLocation{File: e.RepoPath},
		}
		if !e.Network && f.Location.Line > 0 {
			v.Location.StartLine = f.Location.Line
			v.Location.EndLine = f.Location.Line
		}
		report.Vulnerabilities = append(report.Vulnerabilities, v)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

type gitlabCodeQualityIssue struct {
	Description string                    `json:"description"`
	CheckName   string                    `json:"check_name"`
	Fingerprint string                    `json:"fingerprint"`
	Severity    string                    `json:"severity"`
	EngineName  string                    `json:"engine_name"`
	Location    gitlabCodeQualityLocation `json:"location"`
}

type gitlabCodeQualityLocation struct {
	Path  string                 `json:"path"`
	Lines gitlabCodeQualityLines `json:"lines"`
}

type gitlabCodeQualityLines struct {
	Begin int `json:"begin"`
}

// gitlabCodeQualitySeverity maps finding severity to the Code Quality enum
// (info, minor, major, critical, blocker).
func gitlabCodeQualitySeverity(s findings.Severity) string {
	switch s {
	case findings.SevCritical:
		return "blocker"
	case findings.SevHigh:
		return "critical"
	case findings.SevMedium:
		return "major"
	case findings.SevLow:
		return "minor"
	}
	return "info"
}

// WriteGitLabCodeQuality writes a GitLab Code Quality report: a JSON array
// with one issue per actionable finding (quantum-safe and informational
// findings are left out), fingerprinted like every other format so the
// merge request widget can tell new issues from existing ones.
func WriteGitLabCodeQuality(w io.Writer, result ScanResult) error {
	issues := []gitlabCodeQualityIssue{}
	for _, e := range result.Entries() {
		f := e.Finding
		if isSafeOrInfo(f) {
			continue
		}
		line := f.Location.Line
		if line <= 0 {
			line = 1
		}
		desc := shortFindingText(f)
		if f.Recommendation != "" {
			desc += ". " + f.Recommendation
		}
		issues = append(issues, gitlabCodeQualityIssue{
			Description: desc,
			CheckName:   e.RuleID,
			Fingerprint: e.Fingerprint,
			Severity:    gitlabCodeQualitySeverity(f.Severity),
			EngineName:  ToolName,
			Location: gitlabCodeQualityLocation{
				Path:  e.RepoPath,
				Lines: gitlabCodeQualityLines{Begin: line},
			},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(issues)
}
