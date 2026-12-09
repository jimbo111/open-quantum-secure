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

	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

//go:embed templates/report.html.tmpl
var htmlTemplateFS embed.FS

// htmlMaxRows caps the per-occurrence table so a large scan stays a usable
// page; the full list is in the JSON and CSV outputs.
const htmlMaxRows = 2000

// htmlMaxGroups caps the executive summary table.
const htmlMaxGroups = 500

// htmlReport is the template view model: the scan result plus the header
// fields, the "Fix first" list, an executive summary grouped by algorithm and
// a capped, severity-sorted occurrence list.
type htmlReport struct {
	ScanResult
	// Title is the <title>: "OQS Scanner Report: <basename of the target>".
	// It must keep the "OQS Scanner Report" prefix: engines.IsOwnReportHead
	// recognises the scanner's own HTML reports by it, so that a report
	// left in the tree is not scanned as input.
	Title string
	// TargetName is the basename shown in the header; the full target path
	// stays in .Target.
	TargetName string
	// Generated is when the scan finished (render time when unknown).
	Generated string
	// Partial is true when the score was computed without source analysis.
	Partial       bool
	PartialReason string
	// HasCritical is true when any finding is critical: no grade is then
	// rendered in the "good" style.
	HasCritical bool
	// GradeClass is the CSS class suffix of the readiness grade badge.
	GradeClass string

	FixFirst        []FixFirstItem
	Tiles           []htmlTile
	Groups          []htmlAlgGroup
	GroupsTruncated int
	Rows            []htmlRow
	RowsTruncated   int
	MaxRows         int
	Deadlines       []htmlDeadline
}

// htmlTile is one risk-breakdown tile.
type htmlTile struct {
	Label string
	Class string // marker class suffix: vulnerable, weakened, ...
	Count int
}

// htmlDeadline is one row of the "Deadlines" block.
type htmlDeadline struct {
	Date        string
	Description string
	Source      string
}

// htmlAlgGroup is one executive-summary row. The long migration guidance
// (recommendation and snippets) is shown here once per algorithm rather than
// on every occurrence.
type htmlAlgGroup struct {
	Name            string
	Anchor          string // element id of the guidance row
	Count           int
	Files           int
	WorstSeverity   findings.Severity
	WorstRisk       findings.QuantumRisk
	TargetAlgorithm string
	TargetStandard  string
	HNDLRisk        string
	MigrationEffort string
	Recommendation  string
	Snippets        []*findings.MigrationSnippet
	files           map[string]struct{}
}

// HasGuidance reports whether the group has anything to expand.
func (g htmlAlgGroup) HasGuidance() bool { return g.Recommendation != "" || len(g.Snippets) > 0 }

// htmlRow is one occurrence row of the findings table.
type htmlRow struct {
	findings.UnifiedFinding
	Idx  int
	Name string
	// GuideAnchor is the id of the algorithm's guidance row in the summary
	// table; empty when that algorithm has no guidance or was not listed.
	GuideAnchor string
	// LocShort is "path:line" relative to the target, shortened in the
	// middle; LocFull is the untruncated form for the title attribute.
	LocShort, LocFull string
	// RiskText and RiskClass are the single combined risk chip, e.g.
	// "Vulnerable · HNDL now".
	RiskText, RiskClass string
	// EffortText is the migration effort as plain text.
	EffortText string
	// OwnRecommendation is the finding's recommendation when it differs
	// from the algorithm-level guidance (which is then not repeated).
	OwnRecommendation string
}

// htmlTitlePrefix starts the <title> of every report (see htmlReport.Title).
const htmlTitlePrefix = "OQS Scanner Report"

// htmlMaxGroupSnippets caps the per-language examples kept per algorithm.
const htmlMaxGroupSnippets = 3

// htmlLocWidth is the rune budget of the Location cell before it is
// shortened in the middle.
const htmlLocWidth = 46

func findingIdentifier(f findings.UnifiedFinding) string {
	switch {
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return f.Algorithm.Name
	case f.Dependency != nil && f.Dependency.Library != "":
		return f.Dependency.Library
	case f.IsAgilityNote() || f.IsCodeTLSPin():
		return agilityNoteName(&f)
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

// htmlSlug turns an algorithm name into an id fragment ("RSA-2048" ->
// "rsa-2048"): ASCII letters and digits, everything else collapsed to "-".
func htmlSlug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// midEllipsis shortens s to at most max runes by cutting out the middle, so
// both the top-level directory and the file name with its line stay visible.
func midEllipsis(s string, max int) string {
	r := []rune(s)
	if max < 5 || len(r) <= max {
		return s
	}
	head := (max - 1) / 3
	tail := max - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}

// htmlRiskChip returns the text and class of the single combined risk chip.
func htmlRiskChip(f *findings.UnifiedFinding) (text, class string) {
	text, class = riskLabelFunc(f.QuantumRisk), riskColorFunc(f.QuantumRisk)
	switch f.HNDLRisk {
	case "immediate":
		text += " · HNDL now"
	case "deferred":
		text += " · HNDL later"
	}
	return text, class
}

// htmlEffortText renders the migration effort as neutral text.
func htmlEffortText(effort string) string {
	switch effort {
	case findings.EffortSimple:
		return "Simple"
	case findings.EffortModerate:
		return "Moderate"
	case findings.EffortComplex:
		return "Complex"
	}
	return ""
}

// htmlDeadlineFrameworks are the frameworks whose dates the "Deadlines"
// block lists, in display order for equal dates.
var htmlDeadlineFrameworks = []string{"us-eo-14412", "cnsa-2.0"}

// htmlDeadlines returns the regulatory dates still ahead of asOf, soonest
// first. The dates and their wording are read from pkg/compliance so the
// report cannot drift from what --compliance evaluates.
func htmlDeadlines(asOf time.Time) []htmlDeadline {
	var out []htmlDeadline
	for _, id := range htmlDeadlineFrameworks {
		fw, ok := compliance.Get(id)
		if !ok {
			continue
		}
		for _, d := range fw.Deadlines() {
			when, err := time.Parse("2006-01-02", d.Date)
			if err != nil || !when.After(asOf) {
				continue
			}
			out = append(out, htmlDeadline{Date: d.Date, Description: d.Description, Source: fw.Name()})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}

// htmlTargetName is the short name of the scan target for the title and
// header: its basename, or the target itself when that says nothing.
func htmlTargetName(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	base := filepath.Base(filepath.Clean(target))
	if base == "." || base == ".." || base == string(filepath.Separator) || base == "" {
		return target
	}
	return base
}

// buildHTMLReport groups findings by algorithm and selects the most severe
// occurrences for the detail table.
func buildHTMLReport(result ScanResult) htmlReport {
	groups := map[string]*htmlAlgGroup{}
	var order []string
	hasCritical := false
	for _, f := range result.Findings {
		if f.Severity == findings.SevCritical {
			hasCritical = true
		}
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
		if g.Recommendation == "" {
			g.Recommendation = f.Recommendation
		}
		if s := f.MigrationSnippet; s != nil && len(g.Snippets) < htmlMaxGroupSnippets {
			dup := false
			for _, have := range g.Snippets {
				if have.Language == s.Language {
					dup = true
					break
				}
			}
			if !dup {
				g.Snippets = append(g.Snippets, s)
			}
		}
	}

	finished := result.FinishedAt
	if finished.IsZero() {
		finished = time.Now()
	}
	name := htmlTargetName(result.Target)
	rep := htmlReport{
		ScanResult:  result,
		Title:       htmlTitlePrefix + ": " + name,
		TargetName:  name,
		Generated:   finished.Format("2006-01-02 15:04 MST"),
		HasCritical: hasCritical,
		MaxRows:     htmlMaxRows,
		FixFirst:    BuildFixFirst(result.Findings, result.Target, FixFirstMax),
		Deadlines:   htmlDeadlines(finished),
		Tiles: []htmlTile{
			{"Vulnerable", "vulnerable", result.Summary.QuantumVulnerable},
			{"Weakened", "weakened", result.Summary.QuantumWeakened},
			{"Deprecated", "deprecated", result.Summary.Deprecated},
			{"Safe", "safe", result.Summary.QuantumSafe},
			{"Resistant", "resistant", result.Summary.QuantumResistant},
		},
	}
	if q := result.QRS; q != nil {
		rep.Partial = q.Partial
		if q.Partial {
			rep.PartialReason = qrsPartialReason(q)
		}
		rep.GradeClass = gradeClassFunc(q.Grade, q.Partial, hasCritical)
	}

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
	// Guidance anchors: one stable id per listed algorithm.
	shown := make(map[string]*htmlAlgGroup, len(rep.Groups))
	usedIDs := map[string]bool{}
	for i := range rep.Groups {
		g := &rep.Groups[i]
		id := "guide-" + htmlSlug(g.Name)
		if id == "guide-" || usedIDs[id] {
			id = fmt.Sprintf("guide-%d", i+1)
		}
		usedIDs[id] = true
		g.Anchor = id
		shown[g.Name] = g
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
	rep.Rows = make([]htmlRow, len(rows))
	for i := range rows {
		f := rows[i]
		row := htmlRow{UnifiedFinding: f, Idx: i, Name: findingIdentifier(f), EffortText: htmlEffortText(f.MigrationEffort)}
		row.LocFull = tableLocation(&f, result.Target)
		row.LocShort = midEllipsis(row.LocFull, htmlLocWidth)
		row.RiskText, row.RiskClass = htmlRiskChip(&f)
		row.OwnRecommendation = f.Recommendation
		if g := shown[row.Name]; g != nil && g.HasGuidance() {
			row.GuideAnchor = g.Anchor
			if f.Recommendation == g.Recommendation {
				row.OwnRecommendation = ""
			}
		}
		rep.Rows[i] = row
	}
	return rep
}

// WriteHTML writes findings as a self-contained HTML report.
func WriteHTML(w io.Writer, result ScanResult) error {
	funcMap := template.FuncMap{
		"sevRank":     func(s findings.Severity) int { return severityRank(s) },
		"riskRank":    func(r findings.QuantumRisk) int { return riskRank(r) },
		"joinStrings": joinStringsFunc,
		"gradeClass":  gradeClassFunc,
		"riskColor":   riskColorFunc,
		"riskLabel":   riskLabelFunc,
		"sevColor":    sevColorFunc,
		"hasFlowPath": func(path []findings.FlowStep) bool { return len(path) > 0 },
		"reachBadge":  reachBadgeFunc,
		"reachLabel":  reachLabelFunc,
		"effortText":  htmlEffortText,
		"agilityBar":  agilityBarClass,
	}

	tmpl, err := template.New("report.html.tmpl").Funcs(funcMap).ParseFS(htmlTemplateFS, "templates/report.html.tmpl")
	if err != nil {
		return fmt.Errorf("parse HTML template: %w", err)
	}
	return tmpl.Execute(w, buildHTMLReport(result))
}

// agilityBarClass returns the CSS class suffix of a crypto-agility score bar.
func agilityBarClass(score *int) string {
	switch {
	case score == nil:
		return "none"
	case *score >= 70:
		return "good"
	case *score >= 40:
		return "mid"
	}
	return "bad"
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

// gradeClassFunc returns the CSS class suffix of a grade badge
// (grade-{value}). Grades render as dark text on a tint: A "good" (green,
// the colour reserved for quantum-safe / pass), B "neutral", C "mid", D
// "poor" and F "bad". A partial score, and an A while critical findings
// exist, are "neutral": neither may read as an all-clear.
func gradeClassFunc(grade string, partial, hasCritical bool) string {
	if partial {
		return "partial"
	}
	switch {
	case strings.HasPrefix(grade, "A"):
		if hasCritical {
			return "neutral"
		}
		return "good"
	case strings.HasPrefix(grade, "B"):
		return "neutral"
	case strings.HasPrefix(grade, "C"):
		return "mid"
	case strings.HasPrefix(grade, "D"):
		return "poor"
	default: // F
		return "bad"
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
