package output

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// securitySeverityScore is the GitHub code scanning "security-severity"
// value (0.0-10.0) per finding severity. GitHub maps >= 9.0 to Critical,
// 7.0-8.9 to High, 4.0-6.9 to Medium and 0.1-3.9 to Low.
var securitySeverityScore = map[findings.Severity]float64{
	findings.SevCritical: 9.5,
	findings.SevHigh:     7.5,
	findings.SevMedium:   5.0,
	findings.SevLow:      3.0,
	findings.SevInfo:     0.0,
}

// quantumRiskRank orders risks from most to least severe.
var quantumRiskRank = map[findings.QuantumRisk]int{
	findings.QRVulnerable: 0,
	findings.QRDeprecated: 1,
	findings.QRWeakened:   2,
	findings.QRUnknown:    3,
	findings.QRResistant:  4,
	findings.QRSafe:       5,
}

func severityRank(s findings.Severity) int {
	if v, ok := sarifSeverityRank[s]; ok {
		return v
	}
	return 5
}

func riskRank(r findings.QuantumRisk) int {
	if v, ok := quantumRiskRank[r]; ok {
		return v
	}
	return 6
}

// buildRules extracts unique rules from findings for the SARIF rules array.
//
// Rules are deduplicated by their sanitized ID, so names such as "SHA-1"
// and "sha.1" that sanitize to the same ID share one rule instead of
// emitting duplicate IDs. Each rule's help comes from its most severe
// finding, and its properties carry GitHub's security-severity (from the
// worst finding) and tags.
func buildRules(ff []findings.UnifiedFinding) []sarifRule {
	type agg struct {
		rep       findings.UnifiedFinding
		worstSev  findings.Severity
		hasSev    bool
		worstRisk findings.QuantumRisk
	}
	byID := make(map[string]*agg)
	var order []string

	for _, f := range ff {
		id := ruleIDForFinding(f)
		a, ok := byID[id]
		if !ok {
			a = &agg{rep: f, worstRisk: f.QuantumRisk}
			byID[id] = a
			order = append(order, id)
		}
		if f.Severity != "" && (!a.hasSev || severityRank(f.Severity) < severityRank(a.worstSev)) {
			a.rep = f
			a.worstSev = f.Severity
			a.hasSev = true
		}
		if f.QuantumRisk != "" && (a.worstRisk == "" || riskRank(f.QuantumRisk) < riskRank(a.worstRisk)) {
			a.worstRisk = f.QuantumRisk
		}
	}

	rules := make([]sarifRule, 0, len(order))
	for _, id := range order {
		a := byID[id]
		f := a.rep
		rule := sarifRule{ID: id}
		var shortDesc string
		props := map[string]any{}
		switch {
		case f.Dependency != nil && f.Dependency.Library != "":
			shortDesc = fmt.Sprintf("Cryptographic library: %s", f.Dependency.Library)
			rule.Name = f.Dependency.Library
		case f.Algorithm != nil && f.Algorithm.Name != "":
			if f.Algorithm.Primitive != "" {
				props["primitive"] = f.Algorithm.Primitive
			}
			family := algorithmFamily(f.Algorithm)
			shortDesc = fmt.Sprintf("Cryptographic algorithm: %s", family)
			rule.Name = family
		case f.RawIdentifier != "":
			shortDesc = fmt.Sprintf("Cryptographic usage: %s", rawRuleName(f.RawIdentifier))
		default:
			shortDesc = "Unknown cryptographic usage"
		}
		rule.ShortDescription = &sarifMessage{Text: shortDesc}

		if a.hasSev {
			props["security-severity"] = strconv.FormatFloat(securitySeverityScore[a.worstSev], 'f', 1, 64)
		}
		tags := []string{"security", "cryptography", "post-quantum"}
		if a.worstRisk != "" {
			tags = append(tags, string(a.worstRisk))
		}
		props["tags"] = tags
		rule.Properties = props

		// fullDescription + help from the per-algorithm recommendation
		// content — GitHub renders these, not the properties bag.
		ruleHelpFor(&rule, f, shortDesc)
		rules = append(rules, rule)
	}
	return rules
}

// sarifSourceRoot is the directory SARIF artifact URIs are relative to:
// the git toplevel when the scan ran inside a repository (so GitHub can
// place annotations when a subdirectory was scanned), else the scan target.
func sarifSourceRoot(result ScanResult) string {
	if result.RepoRoot != "" {
		return result.RepoRoot
	}
	return result.Target
}

// sarifAutomationID is runs[].automationDetails.id, which GitHub code
// scanning uses as the analysis category: "oqs-scanner/" for a scan of the
// repository root, "oqs-scanner/<subdir>/" for a scan of a subdirectory, so
// separate uploads for separate subtrees do not replace one another.
// OQS_SARIF_CATEGORY overrides it.
func sarifAutomationID(result ScanResult) string {
	if v := strings.TrimSpace(os.Getenv("OQS_SARIF_CATEGORY")); v != "" {
		return v
	}
	id := ToolName + "/"
	if result.RepoRoot != "" && result.Target != "" {
		if rel, err := filepath.Rel(result.RepoRoot, result.Target); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			id += filepath.ToSlash(rel) + "/"
		}
	}
	return id
}

// fileURI returns the file:// URI of a directory, with a trailing slash as
// SARIF requires of a uriBaseId value.
func fileURI(dir string) string {
	p := filepath.ToSlash(dir)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}
