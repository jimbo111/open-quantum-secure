package output

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

//go:embed templates/report.html.tmpl
var htmlTemplateFS embed.FS

// htmlMaxRows caps the per-occurrence table so a large scan stays a usable
// page; the full list is in the JSON and CSV outputs.
const htmlMaxRows = 2000

// htmlMaxGroups caps the executive summary table.
const htmlMaxGroups = 500

// htmlReport is the template view model: the scan result plus an
// executive summary grouped by algorithm and a capped, severity-sorted
// occurrence list.
type htmlReport struct {
	ScanResult
	Groups          []htmlAlgGroup
	GroupsTruncated int
	Rows            []findings.UnifiedFinding
	RowsTruncated   int
	MaxRows         int
}

// htmlAlgGroup is one executive-summary row.
type htmlAlgGroup struct {
	Name            string
	Count           int
	Files           int
	WorstSeverity   findings.Severity
	WorstRisk       findings.QuantumRisk
	TargetAlgorithm string
	TargetStandard  string
	HNDLRisk        string
	MigrationEffort string
	files           map[string]struct{}
}

func findingIdentifier(f findings.UnifiedFinding) string {
	switch {
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return f.Algorithm.Name
	case f.Dependency != nil && f.Dependency.Library != "":
		return f.Dependency.Library
	}
	return f.RawIdentifier
}

var hndlRank = map[string]int{"immediate": 0, "deferred": 1}
var effortRank = map[string]int{findings.EffortComplex: 0, findings.EffortModerate: 1, findings.EffortSimple: 2}

func rankIn(m map[string]int, k string) int {
	if v, ok := m[k]; ok {
		return v
	}
	return len(m) + 1
}

// buildHTMLReport groups findings by algorithm and selects the most severe
// occurrences for the detail table.
func buildHTMLReport(result ScanResult) htmlReport {
	groups := map[string]*htmlAlgGroup{}
	var order []string
	for _, f := range result.Findings {
		name := findingIdentifier(f)
		g := groups[name]
		if g == nil {
			g = &htmlAlgGroup{Name: name, WorstSeverity: f.Severity, WorstRisk: f.QuantumRisk, files: map[string]struct{}{}}
			groups[name] = g
			order = append(order, name)
		}
		g.Count++
		g.files[f.Location.File] = struct{}{}
		if severityRank(f.Severity) < severityRank(g.WorstSeverity) {
			g.WorstSeverity = f.Severity
		}
		if riskRank(f.QuantumRisk) < riskRank(g.WorstRisk) {
			g.WorstRisk = f.QuantumRisk
		}
		if g.TargetAlgorithm == "" && f.TargetAlgorithm != "" {
			g.TargetAlgorithm, g.TargetStandard = f.TargetAlgorithm, f.TargetStandard
		}
		if f.HNDLRisk != "" && rankIn(hndlRank, f.HNDLRisk) < rankIn(hndlRank, g.HNDLRisk) {
			g.HNDLRisk = f.HNDLRisk
		}
		if f.MigrationEffort != "" && rankIn(effortRank, f.MigrationEffort) < rankIn(effortRank, g.MigrationEffort) {
			g.MigrationEffort = f.MigrationEffort
		}
	}
	rep := htmlReport{ScanResult: result, MaxRows: htmlMaxRows}
	for _, name := range order {
		g := groups[name]
		g.Files = len(g.files)
		rep.Groups = append(rep.Groups, *g)
	}
	sort.SliceStable(rep.Groups, func(i, j int) bool {
		a, b := rep.Groups[i], rep.Groups[j]
		if ra, rb := severityRank(a.WorstSeverity), severityRank(b.WorstSeverity); ra != rb {
			return ra < rb
		}
		if ra, rb := riskRank(a.WorstRisk), riskRank(b.WorstRisk); ra != rb {
			return ra < rb
		}
		return a.Count > b.Count
	})
	if len(rep.Groups) > htmlMaxGroups {
		rep.GroupsTruncated = len(rep.Groups) - htmlMaxGroups
		rep.Groups = rep.Groups[:htmlMaxGroups]
	}

	rows := result.Findings
	if len(rows) > htmlMaxRows {
		idx := make([]int, len(rows))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(i, j int) bool {
			a, b := rows[idx[i]], rows[idx[j]]
			if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
				return ra < rb
			}
			return riskRank(a.QuantumRisk) < riskRank(b.QuantumRisk)
		})
		sel := make([]findings.UnifiedFinding, htmlMaxRows)
		for i := range sel {
			sel[i] = rows[idx[i]]
		}
		rep.RowsTruncated = len(rows) - htmlMaxRows
		rows = sel
	}
	rep.Rows = rows
	return rep
}

// WriteHTML writes findings as a self-contained HTML report.
func WriteHTML(w io.Writer, result ScanResult) error {
	funcMap := template.FuncMap{
		"sevRank":     func(s findings.Severity) int { return severityRank(s) },
		"riskRank":    func(r findings.QuantumRisk) int { return riskRank(r) },
		"joinStrings": joinStringsFunc,
		"gradeColor":  gradeColorFunc,
		"riskColor":   riskColorFunc,
		"riskLabel":   riskLabelFunc,
		"sevColor":    sevColorFunc,
		"now":         func() string { return time.Now().Format("2006-01-02 15:04:05 MST") },
		"hasFlowPath": func(path []findings.FlowStep) bool { return len(path) > 0 },
		"reachBadge":  reachBadgeFunc,
		"reachLabel":  reachLabelFunc,
		"reachSort":   reachSortFunc,
		"shortPath":   shortPathFunc,
		"agilityColor": func(score *int) string {
			if score == nil {
				return "#94a3b8"
			}
			switch {
			case *score >= 70:
				return "#22c55e"
			case *score >= 40:
				return "#f59e0b"
			}
			return "#ef4444"
		},
	}

	tmpl, err := template.New("report.html.tmpl").Funcs(funcMap).ParseFS(htmlTemplateFS, "templates/report.html.tmpl")
	if err != nil {
		return fmt.Errorf("parse HTML template: %w", err)
	}
	return tmpl.Execute(w, buildHTMLReport(result))
}

func joinStringsFunc(ss []string, sep string) string {
	return strings.Join(ss, sep)
}

// reachBadgeFunc returns the CSS class suffix for a reachability value.
// The returned value is used as: badge-{value}.
func reachBadgeFunc(r findings.Reachability) string {
	switch r {
	case findings.ReachableYes:
		return "reachable"
	case findings.ReachableNo:
		return "unreachable"
	default:
		return "unknown"
	}
}

// reachLabelFunc returns the human-readable label for a reachability value.
func reachLabelFunc(r findings.Reachability) string {
	switch r {
	case findings.ReachableYes:
		return "Yes"
	case findings.ReachableNo:
		return "No"
	default:
		return "Unknown"
	}
}

// reachSortFunc returns a numeric sort key for reachability.
// Yes=0 (most urgent — confirmed exposure), Unknown=1, No=2 (least urgent).
// Ascending sort surfaces actionable findings first for triage workflow.
func reachSortFunc(r findings.Reachability) int {
	switch r {
	case findings.ReachableYes:
		return 0
	case findings.ReachableNo:
		return 2
	default:
		return 1
	}
}

// gradeColorFunc returns a CSS color for a QRS grade letter.
func gradeColorFunc(grade string) string {
	switch {
	case strings.HasPrefix(grade, "A"):
		return "#22c55e"
	case strings.HasPrefix(grade, "B"):
		return "#3b82f6"
	case strings.HasPrefix(grade, "C"):
		return "#eab308"
	case strings.HasPrefix(grade, "D"):
		return "#f97316"
	default: // F
		return "#ef4444"
	}
}

// riskColorFunc returns the CSS class suffix for a quantum risk level.
// The returned value is used as: badge-{value}.
func riskColorFunc(risk findings.QuantumRisk) string {
	switch risk {
	case findings.QRVulnerable:
		return "vulnerable"
	case findings.QRWeakened:
		return "weakened"
	case findings.QRSafe:
		return "safe"
	case findings.QRResistant:
		return "resistant"
	case findings.QRDeprecated:
		return "deprecated"
	default:
		return "unknown"
	}
}

// riskLabelFunc returns the human-readable label for a quantum risk level.
func riskLabelFunc(risk findings.QuantumRisk) string {
	switch risk {
	case findings.QRVulnerable:
		return "Vulnerable"
	case findings.QRWeakened:
		return "Weakened"
	case findings.QRSafe:
		return "Safe"
	case findings.QRResistant:
		return "Resistant"
	case findings.QRDeprecated:
		return "Deprecated"
	default:
		return "Unknown"
	}
}

// sevColorFunc returns the CSS class suffix for a severity level.
// The returned value is used as: badge-{value}.
func sevColorFunc(sev findings.Severity) string {
	switch sev {
	case findings.SevCritical:
		return "critical"
	case findings.SevHigh:
		return "high"
	case findings.SevMedium:
		return "medium"
	case findings.SevLow:
		return "low"
	case findings.SevInfo:
		return "info"
	default:
		return "unknown"
	}
}

// shortPathFunc returns the last 2 path segments of p, prefixed with "…/".
// This ensures the table cell shows the meaningful tail of the path instead
// of a common prefix that gets clipped by CSS overflow: hidden truncation.
// If the path has 2 or fewer segments the original value is returned unchanged.
func shortPathFunc(p string) string {
	parts := strings.Split(filepath.ToSlash(p), "/")
	if len(parts) <= 2 {
		return p
	}
	return "\u2026/" + strings.Join(parts[len(parts)-2:], "/")
}
