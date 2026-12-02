package output

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"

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

// ruleIDForFinding returns the sanitized SARIF rule ID of a finding.
func ruleIDForFinding(f findings.UnifiedFinding) string {
	switch {
	case f.Dependency != nil && f.Dependency.Library != "":
		return "OQS-DEP-" + sanitizeID(f.Dependency.Library)
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return "OQS-ALG-" + sanitizeID(f.Algorithm.Name)
	case f.RawIdentifier != "":
		return "OQS-RAW-" + sanitizeID(f.RawIdentifier)
	}
	return "OQS-UNKNOWN"
}

// buildRules extracts unique rules from findings for the SARIF rules array.
// Returns the rules slice and a map from ruleKey → ruleID.
//
// Rules are deduplicated by their sanitized ID, so names such as "SHA-1"
// and "sha.1" that sanitize to the same ID share one rule instead of
// emitting duplicate IDs. Each rule's help comes from its most severe
// finding, and its properties carry GitHub's security-severity (from the
// worst finding) and tags.
func buildRules(ff []findings.UnifiedFinding) ([]sarifRule, map[string]string) {
	type agg struct {
		rep       findings.UnifiedFinding
		worstSev  findings.Severity
		hasSev    bool
		worstRisk findings.QuantumRisk
	}
	ruleIndex := make(map[string]string)
	byID := make(map[string]*agg)
	var order []string

	for _, f := range ff {
		key := ruleKeyForFinding(f)
		id := ruleIDForFinding(f)
		ruleIndex[key] = id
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
			shortDesc = fmt.Sprintf("Cryptographic algorithm: %s", f.Algorithm.Name)
			rule.Name = f.Algorithm.Name
		case f.RawIdentifier != "":
			shortDesc = fmt.Sprintf("Cryptographic usage: %s", f.RawIdentifier)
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
	return rules, ruleIndex
}

// sarifURI returns the target-relative, forward-slash URI of a finding's
// file, with the archive inner path appended for binary findings.
func sarifURI(f findings.UnifiedFinding, scanTarget string) string {
	uri := relativePath(f.Location.File, scanTarget)
	if f.Location.InnerPath != "" {
		uri += "!" + f.Location.InnerPath
	}
	return uri
}

// sarifFingerprints computes the oqsDedupeKey/v2 partial fingerprint of each
// finding: a hash of the target-relative location, the rule key and the
// finding's occurrence index among same-rule findings in that location
// (ordered by line and column). It is independent of the absolute checkout
// path and survives line drift.
func sarifFingerprints(ff []findings.UnifiedFinding, scanTarget string) []string {
	type item struct {
		idx       int
		line, col int
	}
	groups := map[string][]item{}
	for i, f := range ff {
		loc := sarifURI(f, scanTarget)
		if endpoint, frag, ok := splitSyntheticPath(f.Location.File); ok {
			loc = endpoint + "#" + frag
		}
		k := loc + "\x00" + ruleKeyForFinding(f)
		groups[k] = append(groups[k], item{i, f.Location.Line, f.Location.Column})
	}
	out := make([]string, len(ff))
	for k, items := range groups {
		sort.SliceStable(items, func(a, b int) bool {
			if items[a].line != items[b].line {
				return items[a].line < items[b].line
			}
			return items[a].col < items[b].col
		})
		for n, it := range items {
			sum := sha256.Sum256([]byte(k + "\x00" + strconv.Itoa(n)))
			out[it.idx] = hex.EncodeToString(sum[:16])
		}
	}
	return out
}
