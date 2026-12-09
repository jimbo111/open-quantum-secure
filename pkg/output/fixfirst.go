package output

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// FixFirstMax is the number of "Fix first" items the table and HTML reports
// show.
const FixFirstMax = 5

// fixFirstNameWidth clips one algorithm name in an item's change line.
const fixFirstNameWidth = 40

// FixFirstItem is one remediation unit of the "Fix first" list: every
// actionable finding at one file and line, which a single edit clears.
type FixFirstItem struct {
	// Location is "path:line", with the path relative to the scan target.
	Location string
	// File and Line are the unit's raw location (File is not relativized).
	File string
	Line int
	// Algorithms are the distinct algorithm (or library) names the fix
	// clears, most urgent first.
	Algorithms []string
	// Count is the number of findings in the unit.
	Count int
	// MaxSeverity is the most severe finding in the unit.
	MaxSeverity findings.Severity
	// SeverityCount is how many of the unit's findings have MaxSeverity.
	SeverityCount int
	// HNDLImmediate is the number of findings exposed to
	// harvest-now-decrypt-later today (classical key establishment).
	HNDLImmediate int
	// Priority is the lowest priority label (P1 first) set on any finding
	// of the unit; empty when none carries one.
	Priority string
	// Target is the first non-empty migration target of the unit, taken
	// from its most urgent finding. Targets lists every distinct target in
	// the same order.
	Target  string
	Targets []string
}

// Summary is the one-line reason the item is on the list, e.g.
// "5 findings, 4 critical, 2 HNDL immediate".
func (it FixFirstItem) Summary() string {
	parts := []string{pluralFindings(it.Count)}
	if it.MaxSeverity != "" {
		if it.SeverityCount == it.Count {
			parts = append(parts, string(it.MaxSeverity))
		} else {
			parts = append(parts, fmt.Sprintf("%d %s", it.SeverityCount, it.MaxSeverity))
		}
	}
	if it.HNDLImmediate > 0 {
		parts = append(parts, fmt.Sprintf("%d HNDL immediate", it.HNDLImmediate))
	}
	return strings.Join(parts, ", ")
}

// Change is the "what to change" half of the item, e.g.
// "ECDHE, RSA, 3DES → ML-KEM-768 (and 2 other targets)". At most maxAlgs
// names are listed; maxAlgs <= 0 lists all of them.
func (it FixFirstItem) Change(maxAlgs int) string {
	algs := it.Algorithms
	more := 0
	if maxAlgs > 0 && len(algs) > maxAlgs {
		more = len(algs) - maxAlgs
		algs = algs[:maxAlgs]
	}
	// Names can be raw, unresolved identifiers of any length.
	short := make([]string, len(algs))
	for i, a := range algs {
		short[i] = truncate(a, fixFirstNameWidth)
	}
	s := strings.Join(short, ", ")
	if more > 0 {
		s += fmt.Sprintf(" +%d more", more)
	}
	if it.Target == "" {
		return s
	}
	s += " → " + it.Target
	switch n := len(it.Targets) - 1; {
	case n == 1:
		s += " (and 1 other target)"
	case n > 1:
		s += fmt.Sprintf(" (and %d other targets)", n)
	}
	return s
}

// fixFirstActionable reports whether f belongs on the "Fix first" list:
// production code, rated above informational severity, and not already
// quantum-safe or negotiating post-quantum key exchange.
func fixFirstActionable(f *findings.UnifiedFinding) bool {
	if f.TestFile || f.GeneratedFile || f.Severity == findings.SevInfo || f.Severity == "" {
		return false
	}
	// A negotiated post-quantum (hybrid) group already protects the session
	// against harvest-now-decrypt-later; moving a draft group to the final
	// one is worth doing but is never the first fix.
	if f.PQCPresent {
		return false
	}
	return f.QuantumRisk != findings.QRSafe && f.QuantumRisk != findings.QRResistant
}

// fixFirstPriorityRank orders priority labels P1..P4; an unset or unknown
// label sorts last.
func fixFirstPriorityRank(p string) int {
	switch p {
	case "P1":
		return 1
	case "P2":
		return 2
	case "P3":
		return 3
	case "P4":
		return 4
	}
	return 5
}

func isHNDLImmediate(f *findings.UnifiedFinding) bool { return f.HNDLRisk == "immediate" }

// BuildFixFirst groups the actionable findings of ff by remediation unit
// (same file and line) and returns the units to fix first, at most max of
// them (max <= 0 returns all).
//
// Test-file, generated-file and info-severity findings are skipped. Units
// are ranked by: any harvest-now-decrypt-later "immediate" finding, then the
// highest severity, then the lowest priority label (P1 first) when set, then
// the number of findings the fix clears, then path and line. target is the
// scan target that locations are shown relative to.
func BuildFixFirst(ff []findings.UnifiedFinding, target string, max int) []FixFirstItem {
	type unitKey struct {
		file string
		line int
	}
	type unit struct {
		item    FixFirstItem
		members []*findings.UnifiedFinding
	}
	units := map[unitKey]*unit{}
	var order []*unit
	for i := range ff {
		f := &ff[i]
		if !fixFirstActionable(f) {
			continue
		}
		file := f.Location.File
		if f.Location.InnerPath != "" {
			file += "!" + f.Location.InnerPath
		}
		k := unitKey{file, f.Location.Line}
		u := units[k]
		if u == nil {
			u = &unit{item: FixFirstItem{
				Location: tableLocation(f, target),
				File:     f.Location.File,
				Line:     f.Location.Line,
			}}
			units[k] = u
			order = append(order, u)
		}
		u.members = append(u.members, f)
	}

	items := make([]FixFirstItem, 0, len(order))
	for _, u := range order {
		// Most urgent finding first, so the unit's headline algorithm and
		// target are the ones that put it on the list.
		sort.SliceStable(u.members, func(a, b int) bool {
			fa, fb := u.members[a], u.members[b]
			if ia, ib := isHNDLImmediate(fa), isHNDLImmediate(fb); ia != ib {
				return ia
			}
			return SeverityRank(fa.Severity) > SeverityRank(fb.Severity)
		})
		it := u.item
		it.Count = len(u.members)
		seenAlg := map[string]bool{}
		seenTarget := map[string]bool{}
		for _, f := range u.members {
			if isHNDLImmediate(f) {
				it.HNDLImmediate++
			}
			switch ra, rb := SeverityRank(f.Severity), SeverityRank(it.MaxSeverity); {
			case it.SeverityCount == 0 || ra > rb:
				it.MaxSeverity, it.SeverityCount = f.Severity, 1
			case ra == rb:
				it.SeverityCount++
			}
			if fixFirstPriorityRank(f.Priority) < fixFirstPriorityRank(it.Priority) {
				it.Priority = f.Priority
			}
			if name, _ := tableName(f); !seenAlg[name] {
				seenAlg[name] = true
				it.Algorithms = append(it.Algorithms, name)
			}
			if t := f.TargetAlgorithm; t != "" && !seenTarget[t] {
				seenTarget[t] = true
				it.Targets = append(it.Targets, t)
			}
		}
		if len(it.Targets) > 0 {
			it.Target = it.Targets[0]
		}
		items = append(items, it)
	}

	sort.SliceStable(items, func(a, b int) bool {
		ia, ib := items[a], items[b]
		if ha, hb := ia.HNDLImmediate > 0, ib.HNDLImmediate > 0; ha != hb {
			return ha
		}
		if ra, rb := SeverityRank(ia.MaxSeverity), SeverityRank(ib.MaxSeverity); ra != rb {
			return ra > rb
		}
		if pa, pb := fixFirstPriorityRank(ia.Priority), fixFirstPriorityRank(ib.Priority); pa != pb {
			return pa < pb
		}
		if ia.Count != ib.Count {
			return ia.Count > ib.Count
		}
		if ia.Location != ib.Location {
			if ia.File != ib.File {
				return ia.Location < ib.Location
			}
			return ia.Line < ib.Line
		}
		return false
	})
	if max > 0 && len(items) > max {
		items = items[:max]
	}
	return items
}
