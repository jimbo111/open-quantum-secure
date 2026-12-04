package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// SARIF 2.1.0 structures
// https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool                        `json:"tool"`
	AutomationDetails  *sarifAutomationDetails          `json:"automationDetails,omitempty"`
	OriginalURIBaseIDs map[string]sarifArtifactLocation `json:"originalUriBaseIds,omitempty"`
	Invocations        []sarifInvocation                `json:"invocations,omitempty"`
	Results            []sarifResult                    `json:"results"`
	Properties         map[string]any                   `json:"properties,omitempty"`
}

// sarifAutomationDetails is a SARIF runAutomationDetails (§3.17). GitHub
// code scanning reads its id as the analysis category.
type sarifAutomationDetails struct {
	ID string `json:"id"`
}

// OmittedFingerprintsProperty is the run property listing the fingerprints
// of findings left out of the results (quantum-safe, informational, over
// the result cap). --baseline reads it.
const OmittedFingerprintsProperty = "oqs:omittedFingerprints"

// sarifSrcRoot is the uriBaseId every artifact URI is relative to.
const sarifSrcRoot = "%SRCROOT%"

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string                   `json:"id"`
	Name             string                   `json:"name,omitempty"`
	ShortDescription *sarifMessage            `json:"shortDescription,omitempty"`
	FullDescription  *sarifMessage            `json:"fullDescription,omitempty"`
	Help             *sarifMultiformatMessage `json:"help,omitempty"`
	HelpURI          string                   `json:"helpUri,omitempty"`
	Properties       map[string]any           `json:"properties,omitempty"`
}

// sarifMultiformatMessage is a SARIF multiformatMessageString (§3.12):
// plain text plus optional GitHub-rendered markdown.
type sarifMultiformatMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"` // "error", "warning", "note", "none"
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	CodeFlows           []sarifCodeFlow   `json:"codeFlows,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	BaselineState       string            `json:"baselineState,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location sarifLocation `json:"location"`
	Message  *sarifMessage `json:"message,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

// sarifLocation carries either a physicalLocation (a file in the scanned
// tree) or logicalLocations (a network endpoint, which is not a file).
type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// DefaultSARIFMaxResults caps the results in one SARIF run. GitHub code
// scanning rejects uploads above 25,000 results per run or 10 MB gzipped;
// 5000 keeps large monorepo scans uploadable. Override per call with
// SARIFOptions.MaxResults or globally with OQS_SARIF_MAX_RESULTS.
const DefaultSARIFMaxResults = 5000

// SARIFOptions controls WriteSARIFWithOptions.
type SARIFOptions struct {
	// MaxResults caps the number of results; 0 means DefaultSARIFMaxResults
	// (or OQS_SARIF_MAX_RESULTS), a negative value disables the cap.
	MaxResults int
	// IncludeSafe keeps quantum-safe/resistant and info-severity findings,
	// which are dropped by default because they are not actionable alerts.
	IncludeSafe bool
}

// sarifOptionsFromEnv returns the default options, honouring
// OQS_SARIF_MAX_RESULTS when it is a valid integer.
func sarifOptionsFromEnv() SARIFOptions {
	opts := SARIFOptions{MaxResults: DefaultSARIFMaxResults}
	if v := strings.TrimSpace(os.Getenv("OQS_SARIF_MAX_RESULTS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n != 0 {
			opts.MaxResults = n
		}
	}
	return opts
}

// WriteSARIF writes findings in SARIF 2.1.0 format with the default
// options: at most DefaultSARIFMaxResults results (OQS_SARIF_MAX_RESULTS
// overrides), quantum-safe and info findings left out.
func WriteSARIF(w io.Writer, result ScanResult) error {
	return WriteSARIFWithOptions(w, result, sarifOptionsFromEnv())
}

// isSafeOrInfo reports whether a finding is not an actionable alert.
func isSafeOrInfo(f findings.UnifiedFinding) bool {
	return f.Severity == findings.SevInfo || f.QuantumRisk == findings.QRSafe || f.QuantumRisk == findings.QRResistant
}

var sarifSeverityRank = map[findings.Severity]int{
	findings.SevCritical: 0, findings.SevHigh: 1, findings.SevMedium: 2, findings.SevLow: 3, findings.SevInfo: 4,
}

var sarifConfidenceRank = map[findings.Confidence]int{
	findings.ConfidenceHigh: 0, findings.ConfidenceMediumHigh: 1, findings.ConfidenceMedium: 2,
	findings.ConfidenceMediumLow: 3, findings.ConfidenceLow: 4,
}

// WriteSARIFWithOptions writes findings in SARIF 2.1.0 format.
//
// When the findings exceed the cap they are ordered by severity and then
// confidence, and the lowest-ranked are dropped. Dropped counts are recorded
// in run.properties and in a toolExecutionNotification so a truncated
// upload is never silent.
func WriteSARIFWithOptions(w io.Writer, result ScanResult, opts SARIFOptions) error {
	if opts.MaxResults == 0 {
		opts.MaxResults = DefaultSARIFMaxResults
	}

	// Entries carry the fingerprint and baseline state computed over the
	// whole finding list, so dropping or reordering results here never
	// changes them.
	all := result.Entries()
	kept := make([]Entry, 0, len(all))
	droppedSafe := 0
	for _, e := range all {
		if !opts.IncludeSafe && isSafeOrInfo(e.Finding) {
			droppedSafe++
			continue
		}
		kept = append(kept, e)
	}
	droppedCap := 0
	if opts.MaxResults > 0 && len(kept) > opts.MaxResults {
		sevRank := func(f findings.UnifiedFinding) int {
			if v, ok := sarifSeverityRank[f.Severity]; ok {
				return v
			}
			return 5
		}
		confRank := func(f findings.UnifiedFinding) int {
			if v, ok := sarifConfidenceRank[f.Confidence]; ok {
				return v
			}
			return 5
		}
		sort.SliceStable(kept, func(i, j int) bool {
			if a, b := sevRank(kept[i].Finding), sevRank(kept[j].Finding); a != b {
				return a < b
			}
			return confRank(kept[i].Finding) < confRank(kept[j].Finding)
		})
		droppedCap = len(kept) - opts.MaxResults
		kept = kept[:opts.MaxResults]
	}

	// Fingerprints of the findings this run leaves out, so the SARIF file is
	// still a complete --baseline (otherwise every quantum-safe or
	// informational finding would look new against it).
	emitted := make(map[string]bool, len(kept))
	for _, e := range kept {
		emitted[e.Fingerprint] = true
	}
	var omitted []string
	for _, e := range all {
		if !emitted[e.Fingerprint] {
			omitted = append(omitted, e.Fingerprint)
		}
	}

	keptFindings := make([]findings.UnifiedFinding, len(kept))
	for i, e := range kept {
		keptFindings[i] = e.Finding
	}
	rules := buildRules(keptFindings)
	srcRoot := sarifSourceRoot(result)

	results := make([]sarifResult, 0, len(kept))
	for _, e := range kept {
		results = append(results, findingToSARIF(e, srcRoot))
	}

	run := sarifRun{
		Tool: sarifTool{
			Driver: sarifDriver{
				Name:           ToolName,
				Version:        result.Version,
				InformationURI: "https://github.com/jimbo111/open-quantum-secure",
				Rules:          rules,
			},
		},
		AutomationDetails: &sarifAutomationDetails{ID: sarifAutomationID(result)},
		Results:           results,
	}
	if srcRoot != "" && filepath.IsAbs(srcRoot) {
		run.OriginalURIBaseIDs = map[string]sarifArtifactLocation{
			sarifSrcRoot: {URI: fileURI(srcRoot)},
		}
	}
	if a := result.Agility; a != nil {
		// Crypto-agility report as run properties: overall score plus each
		// dimension's sub-score ("not-assessed" when the scan could not
		// observe it) and the recommended actions.
		run.Properties = map[string]any{}
		if a.Assessed && a.Score != nil {
			run.Properties["oqs:agility:score"] = *a.Score
			run.Properties["oqs:agility:grade"] = a.Grade
		} else {
			run.Properties["oqs:agility:score"] = "not-assessed"
		}
		for _, d := range a.Dimensions {
			if d.Assessed && d.Score != nil {
				run.Properties["oqs:agility:"+d.ID] = *d.Score
				run.Properties["oqs:agility:"+d.ID+":summary"] = d.Summary
			} else {
				run.Properties["oqs:agility:"+d.ID] = "not-assessed"
				run.Properties["oqs:agility:"+d.ID+":summary"] = d.Reason
			}
		}
		if len(a.Actions) > 0 {
			actions := make([]string, 0, len(a.Actions))
			for _, act := range a.Actions {
				actions = append(actions, act.Action)
			}
			run.Properties["oqs:agility:actions"] = actions
		}
	}
	if result.Baseline != nil {
		// GitHub code scanning does its own new-vs-existing comparison per
		// branch and treats a result missing from an upload as fixed, so
		// baseline findings stay in the run, marked baselineState
		// "unchanged", instead of being removed.
		n, u := result.BaselineCounts()
		if run.Properties == nil {
			run.Properties = map[string]any{}
		}
		run.Properties["oqs:baseline:new"] = n
		run.Properties["oqs:baseline:unchanged"] = u
	}
	if droppedSafe > 0 || droppedCap > 0 {
		dropped := map[string]any{
			OmittedFingerprintsProperty: omitted,
			"oqs:totalFindings":         len(result.Findings),
			"oqs:emittedResults":        len(results),
			"oqs:droppedSafeOrInfo":     droppedSafe,
			"oqs:droppedOverCap":        droppedCap,
			"oqs:maxResults":            opts.MaxResults,
			"oqs:fullInventoryHint":     "Use --format json, csv or cbom for the complete inventory.",
		}
		if run.Properties == nil {
			run.Properties = map[string]any{}
		}
		for k, v := range dropped {
			run.Properties[k] = v
		}
		msg := fmt.Sprintf("SARIF output contains %d of %d findings: %d quantum-safe or info findings omitted",
			len(results), len(result.Findings), droppedSafe)
		if droppedCap > 0 {
			msg += fmt.Sprintf(", %d lower-severity findings dropped by the %d-result cap", droppedCap, opts.MaxResults)
		}
		msg += ". Use --format json, csv or cbom for the complete inventory."
		run.Invocations = []sarifInvocation{{
			ExecutionSuccessful: true,
			ToolExecutionNotifications: []sarifNotification{{
				Level:   "note",
				Message: sarifMessage{Text: msg},
			}},
		}}
	}

	log := sarifLog{
		// Pin $schema to the OASIS canonical errata-01 release URL rather
		// than the upstream GitHub `main` branch. The github branch is a
		// moving target — a SARIF 2.2 redesign would silently change what
		// strict validators reference. The OASIS-hosted errata01 URL is
		// the latest stable official 2.1.0 release and is content-frozen
		// per OASIS publication conventions.
		Schema:  "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// sarifArtifact returns the artifactLocation of a file, relative to srcRoot.
func sarifArtifact(file, srcRoot string) sarifArtifactLocation {
	uri := targetRelativePath(file, srcRoot)
	if filepath.IsAbs(uri) || srcRoot == "" {
		// Outside the source root: an absolute path has no base.
		return sarifArtifactLocation{URI: uri}
	}
	return sarifArtifactLocation{URI: uri, URIBaseID: sarifSrcRoot}
}

// findingToSARIF converts a finding to a SARIF result. srcRoot is the
// directory artifact URIs are relative to (see sarifSourceRoot).
func findingToSARIF(e Entry, srcRoot string) sarifResult {
	f := e.Finding
	msg := buildMessage(f)
	// GitHub code scanning renders result.message.text (and rule help) but
	// NOT the properties bag — append remediation guidance to the message so
	// alerts show what to do, not just what was found. First line stays the
	// detection summary; remediation follows on subsequent lines.
	if rem := remediationText(f); rem != "" {
		msg += "\n" + rem
	}
	level := levelForFinding(f)

	var loc sarifLocation
	if endpoint, frag, ok := splitSyntheticPath(f.Location.File); ok {
		// Network findings ("(tls-probe)/host:443#kex") describe an
		// endpoint, not a file; a fake URI would make GitHub show an alert
		// for a file that does not exist.
		loc.LogicalLocations = []sarifLogicalLocation{{
			Name:               frag,
			FullyQualifiedName: endpoint,
			Kind:               "resource",
		}}
	} else {
		art := sarifArtifact(f.Location.File, srcRoot)
		if f.Location.InnerPath != "" {
			art.URI += "!" + f.Location.InnerPath
		}
		physLoc := &sarifPhysicalLocation{ArtifactLocation: art}
		// SARIF 2.1.0 spec: startLine must be >= 1; omit region when line is unknown.
		// startColumn must also be >= 1 when present; omit when column is unknown (0).
		if f.Location.Line > 0 {
			region := &sarifRegion{StartLine: f.Location.Line}
			if f.Location.Column > 0 {
				region.StartColumn = f.Location.Column
			}
			physLoc.Region = region
		}
		loc.PhysicalLocation = physLoc
	}

	result := sarifResult{
		RuleID:    e.RuleID,
		Level:     level,
		Message:   sarifMessage{Text: msg},
		Locations: []sarifLocation{loc},
		// partialFingerprints keeps GitHub code scanning alerts stable
		// across scans: the fingerprint is built from the finding's content
		// (rule, path, source line text, algorithm), not its line number.
		PartialFingerprints: map[string]string{
			FingerprintKey: e.Fingerprint,
		},
		BaselineState: e.BaselineState,
	}

	// Add codeFlows from DataFlowPath (Tier 2 taint analysis)
	if len(f.DataFlowPath) > 0 {
		var tflocs []sarifThreadFlowLocation
		for _, step := range f.DataFlowPath {
			stepPhys := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifact(step.File, srcRoot),
			}
			if step.Line > 0 {
				region := &sarifRegion{StartLine: step.Line}
				if step.Column > 0 {
					region.StartColumn = step.Column
				}
				stepPhys.Region = region
			}
			tfl := sarifThreadFlowLocation{
				Location: sarifLocation{PhysicalLocation: &stepPhys},
			}
			if step.Message != "" {
				tfl.Message = &sarifMessage{Text: step.Message}
			}
			tflocs = append(tflocs, tfl)
		}
		result.CodeFlows = []sarifCodeFlow{
			{ThreadFlows: []sarifThreadFlow{{Locations: tflocs}}},
		}
	}

	// Always-emitted properties.
	props := map[string]any{
		"sourceEngine": f.SourceEngine,
		"confidence":   string(f.Confidence),
		"reachable":    string(f.Reachable),
	}
	// Conditional annotations shared with CBOM. See pkg/output/annotations.go.
	emitFindingAnnotations(f, func(a findingAnnotation) {
		props[a.Name] = a.Value
	})
	// The rule is keyed by algorithm family; the parameters of this
	// occurrence live here (and in the message), so a key-size change
	// updates an alert instead of closing one and opening another.
	if a := f.Algorithm; a != nil {
		if a.Name != "" {
			props["algorithm"] = a.Name
		}
		if a.KeySize > 0 {
			props["keySize"] = a.KeySize
		}
		if a.Mode != "" {
			props["mode"] = a.Mode
		}
		if a.Curve != "" {
			props["curve"] = a.Curve
		}
	}
	if d := f.Dependency; d != nil {
		props["library"] = d.Library
		if d.Version != "" {
			props["libraryVersion"] = d.Version
		}
	}
	// SARIF-specific annotations: artifactType, sourceType, target*,
	// migrationSnippet — not emitted by the shared helper.
	if f.Location.ArtifactType != "" {
		props["artifactType"] = f.Location.ArtifactType
	}
	if f.SourceEngine == "config-scanner" {
		props["sourceType"] = "config"
	}
	if f.TargetAlgorithm != "" {
		props["targetAlgorithm"] = f.TargetAlgorithm
	}
	if f.TargetStandard != "" {
		props["targetStandard"] = f.TargetStandard
	}
	if f.MigrationSnippet != nil {
		props["migrationSnippet"] = map[string]string{
			"language":    f.MigrationSnippet.Language,
			"before":      f.MigrationSnippet.Before,
			"after":       f.MigrationSnippet.After,
			"explanation": f.MigrationSnippet.Explanation,
		}
	}
	result.Properties = props

	return result
}

// remediationText builds the plain-text remediation lines for a finding:
// the per-algorithm recommendation plus the PQC migration target. Returns
// "" when the finding carries no remediation content.
func remediationText(f findings.UnifiedFinding) string {
	var lines []string
	if f.Recommendation != "" {
		lines = append(lines, "Recommendation: "+f.Recommendation)
	}
	if f.TargetAlgorithm != "" {
		line := "Migrate to: " + f.TargetAlgorithm
		if f.TargetStandard != "" {
			line += " (" + f.TargetStandard + ")"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// remediationMarkdown is the markdown twin of remediationText, rendered by
// GitHub code scanning in the rule help panel.
func remediationMarkdown(f findings.UnifiedFinding) string {
	var lines []string
	if f.Recommendation != "" {
		lines = append(lines, "**Recommendation:** "+f.Recommendation)
	}
	if f.TargetAlgorithm != "" {
		line := "**Migrate to:** `" + f.TargetAlgorithm + "`"
		if f.TargetStandard != "" {
			line += " (" + f.TargetStandard + ")"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n\n")
}

// ruleHelpFor populates fullDescription + help for a SARIF rule from the
// first finding seen for that rule. GitHub code scanning shows rule help in
// the alert detail view — without it, alerts carry no remediation guidance.
func ruleHelpFor(rule *sarifRule, f findings.UnifiedFinding, shortDesc string) {
	rem := remediationText(f)
	full := shortDesc
	if f.QuantumRisk != "" && string(f.QuantumRisk) != "unknown" {
		full += " (quantum risk: " + string(f.QuantumRisk) + ")"
	}
	if rem != "" {
		full += ". " + strings.ReplaceAll(rem, "\n", " ")
	}
	rule.FullDescription = &sarifMessage{Text: full}
	if rem != "" {
		rule.Help = &sarifMultiformatMessage{
			Text:     rem,
			Markdown: remediationMarkdown(f),
		}
	}
}

// buildMessage creates a human-readable description for a finding.
func buildMessage(f findings.UnifiedFinding) string {
	if f.Dependency != nil {
		msg := fmt.Sprintf("Cryptographic library detected: %s", f.Dependency.Library)
		if len(f.CorroboratedBy) > 0 {
			msg += fmt.Sprintf(" (confirmed by %s)", joinEngines(f.SourceEngine, f.CorroboratedBy))
		}
		return msg
	}

	if f.Algorithm != nil {
		var parts []string
		parts = append(parts, fmt.Sprintf("Cryptographic algorithm detected: %s", f.Algorithm.Name))
		if f.Algorithm.Primitive != "" {
			parts = append(parts, fmt.Sprintf("primitive=%s", f.Algorithm.Primitive))
		}
		if f.Algorithm.KeySize > 0 {
			parts = append(parts, fmt.Sprintf("keySize=%d", f.Algorithm.KeySize))
		}
		if f.Algorithm.Mode != "" {
			parts = append(parts, fmt.Sprintf("mode=%s", f.Algorithm.Mode))
		}
		if f.Algorithm.Curve != "" {
			parts = append(parts, fmt.Sprintf("curve=%s", f.Algorithm.Curve))
		}
		msg := strings.Join(parts, ", ")
		if len(f.CorroboratedBy) > 0 {
			msg += fmt.Sprintf(" (confirmed by %s)", joinEngines(f.SourceEngine, f.CorroboratedBy))
		}
		return msg
	}

	return "Cryptographic usage detected"
}

// levelForFinding maps severity and quantum risk to SARIF level.
func levelForFinding(f findings.UnifiedFinding) string {
	// Use severity if available (from quantum classification)
	switch f.Severity {
	case findings.SevCritical:
		return "error"
	case findings.SevHigh:
		return "warning"
	case findings.SevMedium:
		return "warning"
	case findings.SevLow:
		return "note"
	case findings.SevInfo:
		return "none"
	}
	// Fallback to confidence
	switch f.Confidence {
	case findings.ConfidenceHigh, findings.ConfidenceMediumHigh:
		return "warning"
	case findings.ConfidenceMedium:
		return "warning"
	case findings.ConfidenceMediumLow:
		return "note"
	default:
		return "note"
	}
}

// joinEngines builds a comma-separated list starting with the source engine
// followed by corroborating engines, without mutating the corroboratedBy slice.
func joinEngines(source string, corroboratedBy []string) string {
	all := make([]string, 0, 1+len(corroboratedBy))
	all = append(all, source)
	all = append(all, corroboratedBy...)
	return strings.Join(all, ", ")
}

// sanitizeID converts an algorithm/library name into a valid SARIF rule ID.
// SARIF 2.1.0 §3.49.3 requires ruleId to be a "stable, opaque identifier",
// which in practice means no angle brackets or quoting characters that
// would need XML/HTML escaping in downstream consumers.
//
// Every non-safe character is replaced with a readable token rather than
// dropped, so distinct inputs always produce distinct rule IDs. Previously
// both "A<B" and "A>B" sanitised to "AB" — rule IDs collapsed and SARIF
// consumers couldn't tell them apart.
func sanitizeID(name string) string {
	r := strings.NewReplacer(
		" ", "-",
		"/", "-",
		".", "-",
		"(", "-LP-",
		")", "-RP-",
		"<", "-LT-",
		">", "-GT-",
		`"`, "-DQ-",
		"'", "-SQ-",
		"&", "-AMP-",
		"+", "PLUS",
	)
	return strings.ToUpper(r.Replace(name))
}
