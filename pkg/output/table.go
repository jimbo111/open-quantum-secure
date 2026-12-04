package output

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// useColor forces colour on regardless of the writer. Tests set it; normal
// runs leave it false and rely on tableColorEnabled.
var useColor = false

// tableColorEnabled reports whether ANSI colour should be written to w:
// only for a terminal (character device), and never when NO_COLOR is set or
// TERM is "dumb". Files, pipes and buffers get plain text.
func tableColorEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// painter applies ANSI colour when enabled.
type painter bool

func (p painter) colorize(code, s string) string {
	if !p {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

// TableOptions controls what the table shows. The zero value is the default
// view: safe/informational rows hidden, no severity floor, no explanations.
// Options only change what is displayed; the summary block always counts
// every finding in the result.
type TableOptions struct {
	// ShowAll also lists quantum-safe, quantum-resistant and info-severity
	// findings, which are hidden behind a one-line count by default.
	ShowAll bool
	// MinSeverity hides rows below this severity (critical, high, medium,
	// low, info). Empty means no floor.
	MinSeverity string
	// Explain prints the recommendation and migration snippet under each row.
	Explain bool
	// ComplianceGiven is true when the run already evaluates a compliance
	// framework, so the "--compliance" tip is not shown.
	ComplianceGiven bool
	// PathBase is the directory file paths are shown relative to. Empty
	// means the scan target.
	PathBase string
	// Suppressed is the number of findings removed by .oqs-ignore and inline
	// oqs:ignore directives before the result was built.
	Suppressed int
}

// NewTableWriter returns a Writer that renders the table with opts.
func NewTableWriter(opts TableOptions) Writer {
	return WriterFunc(func(w io.Writer, result ScanResult) error {
		return WriteTableWithOptions(w, result, opts)
	})
}

// WriteTable writes findings as a human-readable table with default options.
func WriteTable(w io.Writer, result ScanResult) error {
	return WriteTableWithOptions(w, result, TableOptions{})
}

// severityOrder lists severities from most to least severe.
var severityOrder = []findings.Severity{
	findings.SevCritical, findings.SevHigh, findings.SevMedium, findings.SevLow, findings.SevInfo,
}

// SeverityRank orders severities for sorting and filtering: critical 5 down
// to info 1; an empty or unknown severity ranks 0.
func SeverityRank(s findings.Severity) int {
	switch findings.Severity(strings.ToLower(string(s))) {
	case findings.SevCritical:
		return 5
	case findings.SevHigh:
		return 4
	case findings.SevMedium:
		return 3
	case findings.SevLow:
		return 2
	case findings.SevInfo:
		return 1
	}
	return 0
}

// ValidSeverity reports whether s names a severity level (case-insensitive).
func ValidSeverity(s string) bool {
	return SeverityRank(findings.Severity(strings.TrimSpace(s))) > 0
}

// tableIsSafeOrInfo reports whether a finding needs no action: it is
// quantum-safe, quantum-resistant or informational.
func tableIsSafeOrInfo(f *findings.UnifiedFinding) bool {
	return f.Severity == findings.SevInfo ||
		f.QuantumRisk == findings.QRSafe || f.QuantumRisk == findings.QRResistant
}

// tableNonProdMarker returns "(test)" or "(generated)" for a finding in
// test/fixture or generated code, and "" for production code.
func tableNonProdMarker(f *findings.UnifiedFinding) string {
	switch {
	case f.TestFile:
		return "(test)"
	case f.GeneratedFile:
		return "(generated)"
	}
	return ""
}

// tableRelPath shows file relative to base when it lies under it. Synthetic
// network paths ("(tls-probe)/host:443#kex") and paths outside base are
// returned unchanged.
func tableRelPath(file, base string) string {
	if base == "" || file == "" || strings.HasPrefix(file, "(") || !filepath.IsAbs(file) {
		return file
	}
	rel, err := filepath.Rel(base, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return file
	}
	return filepath.ToSlash(rel)
}

// tableLocation renders "path:line", the form terminals and editors turn
// into a link. It is never truncated.
func tableLocation(f *findings.UnifiedFinding, base string) string {
	loc := tableRelPath(f.Location.File, base)
	if f.Location.InnerPath != "" {
		loc += "!" + f.Location.InnerPath
	}
	if f.Location.Line > 0 {
		loc += fmt.Sprintf(":%d", f.Location.Line)
	}
	return loc
}

// runtimeExprRe finds the expression quoted in backticks by the
// recommendation attached to runtime-chosen algorithms.
var runtimeExprRe = regexp.MustCompile("`([^`]+)`")

// tableName returns the ALGORITHM cell and, when the finding names no
// algorithm, a short note for DETAILS saying which rule matched.
func tableName(f *findings.UnifiedFinding) (name, note string) {
	switch {
	case f.IsAgilityNote() || f.IsCodeTLSPin():
		return strings.TrimPrefix(f.RawIdentifier, findings.AgilityNotePrefix), "agility setting"
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return f.Algorithm.Name, ""
	case f.Dependency != nil:
		note = "library"
		if f.Dependency.Version != "" {
			note += " " + f.Dependency.Version
		}
		return f.Dependency.Library, note
	case f.AlgorithmSource == findings.AlgSourceVariable:
		note = "algorithm chosen at runtime"
		if m := runtimeExprRe.FindStringSubmatch(f.Recommendation); m != nil {
			note += " (" + truncate(m[1], 40) + ")"
		}
		if f.RawIdentifier != "" {
			note += ", rule " + truncate(f.RawIdentifier, 40)
		}
		return "(runtime value)", note
	case f.RawIdentifier != "":
		// The engine matched something it could not map to an algorithm:
		// show the raw match, and say that it is not an algorithm name.
		return f.RawIdentifier, "algorithm not resolved"
	}
	return "(unknown)", ""
}

func (p painter) severityCell(sev findings.Severity, width int) string {
	label := strings.ToUpper(string(sev))
	if label == "" {
		label = "-"
	}
	cell := fmt.Sprintf("%-*s", width, label)
	switch sev {
	case findings.SevCritical:
		return p.colorize("1;31", cell)
	case findings.SevHigh:
		return p.colorize("31", cell)
	case findings.SevMedium:
		return p.colorize("33", cell)
	case findings.SevInfo:
		return p.colorize("90", cell)
	}
	return cell
}

// tableLegend maps the badges that can appear in DETAILS to their meaning,
// in display order. Only the ones used in a table are printed.
var tableLegend = []struct{ key, text string }{
	{"[QV]", "[QV]=quantum-vulnerable"},
	{"[QW]", "[QW]=quantum-weakened"},
	{"[QS]", "[QS]=quantum-safe"},
	{"[QR]", "[QR]=quantum-resistant"},
	{"[DEP]", "[DEP]=deprecated"},
	{"[HNDL:", "[HNDL:IMM/DEF]=harvest-now-decrypt-later exposure (immediate/deferred)"},
	{"[PQC", "[PQC]=PQC negotiated"},
	{"[NET]", "[NET]=network endpoint/log"},
	{"[BIN]", "[BIN]=binary artifact"},
	{"[CFG]", "[CFG]=config file"},
	{"[EFFORT:", "[EFFORT:S/M/C]=migration effort (simple/moderate/complex)"},
	{"(test)", "(test)=test or fixture code, not scored or gated unless --include-tests"},
	{"(generated)", "(generated)=generated code, not scored or gated unless --include-tests"},
	{"(non-security)", "(non-security)=declared non-security use (usedforsecurity=False), not scored"},
}

// severityBreakdown renders "69 critical, 42 high, 2 medium" for the
// non-zero levels, most severe first.
func severityBreakdown(counts map[findings.Severity]int) string {
	var parts []string
	for _, sev := range severityOrder {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if n := counts[""]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d unrated", n))
	}
	return strings.Join(parts, ", ")
}

func tablePlural(n int) string {
	if n == 1 {
		return "finding"
	}
	return "findings"
}

func pluralFindings(n int) string {
	if n == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", n)
}

// wrapText breaks s into lines of at most width runes at spaces.
func wrapText(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// WriteTableWithOptions writes findings as a human-readable table.
//
// Layout: a one-line verdict first (so it survives `| head` and a long
// scrollback), then the rows ordered by severity, file and line, then the
// full summary last, where an interactive terminal leaves the cursor.
func WriteTableWithOptions(w io.Writer, result ScanResult, opts TableOptions) error {
	p := painter(useColor || tableColorEnabled(w))
	colorize := p.colorize
	if len(result.Findings) == 0 {
		if opts.Suppressed > 0 {
			fmt.Fprintf(w, "No findings to report in %s: %s suppressed (.oqs-ignore or inline oqs:ignore).\n",
				result.Target, pluralFindings(opts.Suppressed))
			if len(result.Engines) > 0 {
				fmt.Fprintf(w, "Scanned with: %s\n", strings.Join(result.Engines, ", "))
			}
			return nil
		}
		fmt.Fprintf(w, "No findings detected in %s\n", result.Target)
		if len(result.Engines) > 0 {
			fmt.Fprintf(w, "Scanned with: %s\n", strings.Join(result.Engines, ", "))
		}
		fmt.Fprintf(w, "%s\n", colorize("90", "Tip: run 'oqs-scanner engines doctor' to verify engine coverage."))
		return nil
	}

	base := opts.PathBase
	if base == "" {
		base = result.Target
	}
	minRank := SeverityRank(findings.Severity(opts.MinSeverity))

	// Decide which rows to show and count the rest.
	sevCounts := map[findings.Severity]int{}
	var shown []int
	var hiddenSafe, hiddenBelow int
	for i := range result.Findings {
		f := &result.Findings[i]
		sevCounts[f.Severity]++
		switch {
		case minRank > 0 && SeverityRank(f.Severity) < minRank:
			hiddenBelow++
		case !opts.ShowAll && tableIsSafeOrInfo(f):
			hiddenSafe++
		default:
			shown = append(shown, i)
		}
	}
	sort.SliceStable(shown, func(a, b int) bool {
		fa, fb := &result.Findings[shown[a]], &result.Findings[shown[b]]
		if ra, rb := SeverityRank(fa.Severity), SeverityRank(fb.Severity); ra != rb {
			return ra > rb
		}
		if pa, pb := tableRelPath(fa.Location.File, base), tableRelPath(fb.Location.File, base); pa != pb {
			return pa < pb
		}
		if fa.Location.Line != fb.Location.Line {
			return fa.Location.Line < fb.Location.Line
		}
		na, _ := tableName(fa)
		nb, _ := tableName(fb)
		return na < nb
	})

	// Header and one-line verdict.
	fmt.Fprintf(w, "\nOQS Scanner v%s — %s\n", result.Version, result.Target)
	fmt.Fprintf(w, "Engines: %s\n", strings.Join(result.Engines, ", "))
	verdict := fmt.Sprintf("%s: %s", pluralFindings(len(result.Findings)), severityBreakdown(sevCounts))
	if result.QRS != nil {
		verdict += fmt.Sprintf(" · Quantum Readiness %d/100 (%s)", result.QRS.Score, result.QRS.Grade)
		if result.QRS.Partial {
			verdict += " [partial]"
		}
	}
	fmt.Fprintln(w, verdict)
	fmt.Fprintf(w, "%s\n", strings.Repeat("─", 80))

	type row struct {
		f              *findings.UnifiedFinding
		name, loc, det string
	}
	rows := make([]row, 0, len(shown))
	const (
		sevW    = 8
		nameW   = 22
		maxLocW = 48
	)
	locW := len("LOCATION")
	for _, i := range shown {
		f := &result.Findings[i]
		name, note := tableName(f)
		loc := tableLocation(f, base)
		if n := utf8.RuneCountInString(loc); n > locW && n <= maxLocW {
			locW = n
		}
		rows = append(rows, row{f: f, name: name, loc: loc, det: p.tableDetails(f, note)})
	}

	if len(rows) > 0 {
		fmt.Fprintf(w, "%-*s %-*s %-*s %s\n", sevW, "SEV", nameW, "ALGORITHM", locW, "LOCATION", "DETAILS")
		fmt.Fprintf(w, "%s\n", strings.Repeat("─", 80))
	}
	indent := strings.Repeat(" ", sevW+1)
	used := map[string]bool{}
	for _, r := range rows {
		for _, l := range tableLegend {
			if strings.Contains(r.det, l.key) {
				used[l.key] = true
			}
		}
		pad := ""
		if n := utf8.RuneCountInString(r.loc); n < locW {
			pad = strings.Repeat(" ", locW-n)
		}
		fmt.Fprintf(w, "%s %-*s %s%s %s\n",
			p.severityCell(r.f.Severity, sevW),
			nameW, truncate(r.name, nameW),
			r.loc, pad,
			r.det,
		)
		if opts.Explain {
			writeExplanation(w, r.f, indent, colorize)
		}
	}

	if hiddenSafe > 0 {
		fmt.Fprintf(w, "%s\n", colorize("90", fmt.Sprintf("%d safe/info %s hidden (--all to show)", hiddenSafe, tablePlural(hiddenSafe))))
	}
	if hiddenBelow > 0 {
		fmt.Fprintf(w, "%s\n", colorize("90", fmt.Sprintf("%d %s below --min-severity %s hidden", hiddenBelow, tablePlural(hiddenBelow), strings.ToLower(opts.MinSeverity))))
	}
	var legend []string
	for _, l := range tableLegend {
		if used[l.key] {
			legend = append(legend, l.text)
		}
	}
	if len(legend) > 0 {
		fmt.Fprintf(w, "%s\n", colorize("90", "Legend: "+strings.Join(legend, "  ")))
	}

	// Summary
	fmt.Fprintf(w, "\n%s\n", strings.Repeat("─", 80))
	summary := fmt.Sprintf("Total: %s (%d algorithms, %d dependencies",
		pluralFindings(result.Summary.TotalFindings),
		result.Summary.Algorithms,
		result.Summary.Dependencies,
	)
	if result.Summary.Corroborated > 0 {
		summary += fmt.Sprintf(", %d corroborated", result.Summary.Corroborated)
	}
	summary += ")"
	if hidden := hiddenSafe + hiddenBelow; hidden > 0 {
		summary += fmt.Sprintf(" — %d shown, %d hidden", len(rows), hidden)
	}
	fmt.Fprintln(w, summary)
	fmt.Fprintf(w, "Severity: %s\n", severityBreakdown(sevCounts))
	if opts.Suppressed > 0 {
		fmt.Fprintf(w, "Suppressed: %s (.oqs-ignore or inline oqs:ignore), not counted above\n", pluralFindings(opts.Suppressed))
	}

	// Quantum risk breakdown
	if result.Summary.QuantumVulnerable > 0 || result.Summary.Deprecated > 0 {
		fmt.Fprintf(w, "Quantum: %d vulnerable, %d weakened, %d safe/resistant, %d deprecated\n",
			result.Summary.QuantumVulnerable,
			result.Summary.QuantumWeakened,
			result.Summary.QuantumSafe+result.Summary.QuantumResistant,
			result.Summary.Deprecated,
		)
	}

	// HNDL count
	var hndlImm, hndlDef int
	for _, f := range result.Findings {
		switch f.HNDLRisk {
		case "immediate":
			hndlImm++
		case "deferred":
			hndlDef++
		}
	}
	if hndlImm > 0 || hndlDef > 0 {
		fmt.Fprintf(w, "HNDL Risk: %s immediate (key exchange, by 2030), %s deferred (signatures, by 2035)\n",
			colorize("1;31", fmt.Sprintf("%d", hndlImm)),
			colorize("33", fmt.Sprintf("%d", hndlDef)))
	}

	// QRS (Quantum Readiness Score)
	if result.QRS != nil {
		gradeColor := "0"
		switch {
		case result.QRS.Score >= 85:
			gradeColor = "1;32" // bold green
		case result.QRS.Score >= 70:
			gradeColor = "34" // blue
		case result.QRS.Score >= 50:
			gradeColor = "33" // yellow
		case result.QRS.Score >= 30:
			gradeColor = "1;33" // bold yellow
		default:
			gradeColor = "1;31" // bold red
		}
		partial := ""
		if result.QRS.Partial {
			partial = " " + colorize("1;33", "[partial: "+qrsPartialReason(result.QRS)+"]")
		}
		fmt.Fprintf(w, "Quantum Readiness Score: %s (Grade: %s)%s\n",
			colorize(gradeColor, fmt.Sprintf("%d/100", result.QRS.Score)),
			colorize(gradeColor, result.QRS.Grade), partial)

		writeAgilitySummary(w, result.Agility, colorize)

		var tips []string
		if !opts.Explain && len(rows) > 0 {
			tips = append(tips, "--explain shows the recommended fix for each finding")
		}
		if result.Summary.QuantumVulnerable > 0 {
			tips = append(tips, "--format html writes a detailed report")
			if !opts.ComplianceGiven {
				tips = append(tips, "--compliance cnsa-2.0 evaluates CNSA 2.0 posture")
			}
		}
		if len(tips) > 0 {
			fmt.Fprintf(w, "\n%s\n", colorize("90", "Tip: "+strings.Join(tips, "; ")+"."))
		}
	}

	return nil
}

// qrsPartialReason is the text shown next to a partial score.
func qrsPartialReason(q *quantum.QRS) string {
	if q.PartialReason != "" {
		return q.PartialReason
	}
	return "the scan did not cover everything"
}

// writeExplanation prints what to do about f under its row: the
// recommendation, the target algorithm and standard, and the migration
// snippet when one exists.
func writeExplanation(w io.Writer, f *findings.UnifiedFinding, indent string, colorize func(code, s string) string) {
	const width = 100
	if f.Recommendation != "" {
		for i, line := range wrapText(f.Recommendation, width) {
			prefix := "     "
			if i == 0 {
				prefix = "fix: "
			}
			fmt.Fprintf(w, "%s%s%s\n", indent, prefix, line)
		}
	}
	if f.TargetAlgorithm != "" {
		target := f.TargetAlgorithm
		if f.TargetStandard != "" {
			target += " (" + f.TargetStandard + ")"
		}
		fmt.Fprintf(w, "%starget: %s\n", indent, target)
	}
	if s := f.MigrationSnippet; s != nil {
		if s.Explanation != "" {
			fmt.Fprintf(w, "%sexample (%s): %s\n", indent, s.Language, s.Explanation)
		}
		for _, line := range strings.Split(strings.TrimRight(s.Before, "\n"), "\n") {
			fmt.Fprintf(w, "%s  %s\n", indent, colorize("31", "- "+line))
		}
		for _, line := range strings.Split(strings.TrimRight(s.After, "\n"), "\n") {
			fmt.Fprintf(w, "%s  %s\n", indent, colorize("32", "+ "+line))
		}
	}
}

// tableDetails builds the DETAILS cell: primitive and parameters, the
// migration target and the badges. note, when set, comes first.
func (p painter) tableDetails(f *findings.UnifiedFinding, note string) string {
	colorize := p.colorize
	var parts []string
	add := func(s string) {
		if s != "" {
			parts = append(parts, s)
		}
	}
	add(note)
	if f.Algorithm != nil {
		var attrs []string
		if f.Algorithm.Primitive != "" {
			attrs = append(attrs, f.Algorithm.Primitive)
		}
		if f.Algorithm.KeySize > 0 {
			attrs = append(attrs, fmt.Sprintf("%d-bit", f.Algorithm.KeySize))
		}
		if f.Algorithm.Mode != "" {
			attrs = append(attrs, f.Algorithm.Mode)
		}
		if f.Algorithm.Curve != "" {
			attrs = append(attrs, f.Algorithm.Curve)
		}
		add(strings.Join(attrs, ", "))
	}
	// Migration target hint (compact, e.g. "→ ML-KEM-768").
	if f.TargetAlgorithm != "" {
		add("→ " + f.TargetAlgorithm)
	}
	if f.QuantumRisk != "" && string(f.QuantumRisk) != "unknown" {
		add(p.riskBadge(string(f.QuantumRisk)))
	}
	switch f.HNDLRisk {
	case "":
	case "deferred":
		add("[HNDL:DEF]")
	default:
		add("[HNDL:IMM]")
	}
	// PQC-presence badge (tls-probe findings only)
	if f.PQCPresent {
		if f.PQCMaturity == "draft" {
			add(colorize("33", "[PQC:DRAFT]"))
		} else {
			add(colorize("32", "[PQC]"))
		}
	}
	// Live endpoints and network logs are [NET], files pulled from
	// binaries and archives are [BIN].
	if at := f.Location.ArtifactType; at != "" {
		if isNetworkArtifact(at) {
			add("[NET]")
		} else {
			add("[BIN]")
		}
	}
	if f.SourceEngine == "config-scanner" {
		add("[CFG]")
	}
	add(p.effortBadge(f.MigrationEffort))
	if len(f.CorroboratedBy) > 0 {
		add("[+" + strings.Join(f.CorroboratedBy, ",") + "]")
	}
	if m := tableNonProdMarker(f); m != "" {
		add(colorize("2", m))
	}
	if f.NonSecurityUse {
		add(colorize("2", "(non-security)"))
	}
	return strings.Join(parts, " ")
}

// truncate clips s so the visible width is at most maxLen runes, appending
// an ellipsis when truncation occurs. Width is measured in runes — not bytes
// — so multi-byte input (Korean filenames, accented identifiers) is never
// cut mid-rune. A naive byte slice was producing invalid UTF-8 in the table
// output for non-ASCII paths.
func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	// Reserve one rune for the ellipsis.
	runes := []rune(s)
	if maxLen == 1 {
		return "…"
	}
	return string(runes[:maxLen-1]) + "…"
}

func (p painter) riskBadge(risk string) string {
	colorize := p.colorize
	switch risk {
	case "quantum-vulnerable":
		return colorize("1;31", "[QV]") // bold red
	case "quantum-weakened":
		return colorize("33", "[QW]") // yellow
	case "quantum-safe":
		return colorize("32", "[QS]") // green
	case "quantum-resistant":
		return colorize("34", "[QR]") // blue
	case "deprecated":
		return colorize("90", "[DEP]") // gray
	default:
		return ""
	}
}

func (p painter) effortBadge(effort string) string {
	colorize := p.colorize
	switch effort {
	case "simple":
		return colorize("32", "[EFFORT:S]")
	case "moderate":
		return colorize("33", "[EFFORT:M]")
	case "complex":
		return colorize("1;31", "[EFFORT:C]")
	}
	return ""
}

// shortenPath returns a short rendering of path that fits within maxLen runes.
// Width is measured in runes (not bytes) so non-ASCII filenames render
// correctly and never split a multi-byte UTF-8 sequence.
func shortenPath(path string, maxLen int) string {
	if utf8.RuneCountInString(path) <= maxLen {
		return path
	}
	// Show just filename or last two components.
	short := filepath.Join("…", filepath.Base(filepath.Dir(path)), filepath.Base(path))
	if utf8.RuneCountInString(short) > maxLen {
		short = filepath.Base(path)
	}
	return truncate(short, maxLen)
}

// isNetworkArtifact reports whether a Location.ArtifactType names a network
// source (a probed TLS/SSH endpoint, a CT log entry, a captured handshake)
// rather than a binary or archive on disk.
func isNetworkArtifact(artifactType string) bool {
	switch artifactType {
	case "tls-endpoint", "ssh-endpoint", "ct-log", "tls-handshake":
		return true
	}
	return strings.HasSuffix(artifactType, "-endpoint")
}

// writeAgilitySummary prints the short crypto-agility block of the table
// summary: the overall score, one compact line of per-dimension sub-scores
// ("n/a" = not assessed) and the top three actions. Nothing is printed when
// no substantive dimension could be assessed.
func writeAgilitySummary(w io.Writer, a *quantum.AgilityReport, colorize func(code, s string) string) {
	if a == nil || !a.Assessed || a.Score == nil {
		return
	}
	color := "1;31"
	switch {
	case *a.Score >= 85:
		color = "1;32"
	case *a.Score >= 70:
		color = "34"
	case *a.Score >= 50:
		color = "33"
	case *a.Score >= 30:
		color = "1;33"
	}
	fmt.Fprintf(w, "Crypto-Agility Score:    %s (Grade: %s)\n",
		colorize(color, fmt.Sprintf("%d/100", *a.Score)), colorize(color, a.Grade))
	parts := make([]string, 0, len(a.Dimensions))
	for _, d := range a.Dimensions {
		v := "n/a"
		if d.Assessed && d.Score != nil {
			v = fmt.Sprintf("%d", *d.Score)
		}
		parts = append(parts, strings.ToLower(d.Name)+" "+v)
	}
	fmt.Fprintf(w, "  %s\n", colorize("90", strings.Join(parts, " · ")))
	if len(a.Actions) > 0 {
		fmt.Fprintln(w, "Top fixes for crypto-agility:")
	}
	for i, act := range a.Actions {
		if i == 3 {
			break
		}
		fmt.Fprintf(w, "  %d. %s\n", i+1, act.Action)
	}
}
