package quantum

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
)

// Crypto-agility report.
//
// The Quantum Readiness Score says how much quantum-vulnerable cryptography
// an inventory holds. It does not say how hard that cryptography is to
// replace. NIST CSWP 39 (Considerations for Achieving Crypto Agility) defines
// crypto agility as the ability to replace algorithms in protocols,
// applications and infrastructure without disrupting operations; RFC 7696
// (BCP 201) asks protocols for algorithm identifiers, negotiation and a
// mandatory-to-implement transition path. This file turns what the scan
// already knows into evidence for those properties.
//
// CSWP 39 leaves a maturity model to future work, and reviews of the Crypto
// Agility Maturity Model argue a single level hides more than it shows. So
// the report is a set of independent dimensions, each a 0-100 sub-score with
// the counts and evidence it was computed from. A dimension the scan could
// not observe is reported as "not assessed" with the reason; it is never
// given a number and never enters the overall score.

// Agility dimension identifiers (stable: used in JSON, SARIF and CBOM
// property names).
const (
	AgilityDimIndirection = "algorithm-indirection"
	AgilityDimNegotiation = "negotiation-hybrid"
	AgilityDimLibraries   = "library-readiness"
	AgilityDimSize        = "size-headroom"
	AgilityDimCoverage    = "inventory-coverage"
)

// Raw-identifier prefixes of the agility notes the config scanner emits.
const (
	AgilityNoteNoHybridKex = findings.AgilityNoteNoHybridKex
	AgilityNoteTLSPinned   = findings.AgilityNoteTLSPinned
)

// AgilityMethod is the one-line statement of method carried in the report.
const AgilityMethod = "Per-dimension sub-scores (0-100) with evidence; overall = mean of assessed dimensions. " +
	"Basis: NIST CSWP 39 (crypto agility), RFC 7696 / BCP 201 (algorithm agility), NIST IR 8547 (transition timeline). " +
	"Not a maturity level: dimensions the scan could not observe are reported as not assessed."

const agilityMaxEvidence = 5
const agilityMaxActions = 5
const agilityMaxPerDimension = 2

// AgilityReport is the crypto-agility assessment of one scan.
type AgilityReport struct {
	// Assessed is false when none of the four substantive dimensions could
	// be assessed (no crypto call sites, endpoints, libraries or size
	// constraints were observed). Score and Grade are then absent.
	Assessed bool `json:"assessed"`
	// Score is the mean of the assessed dimensions, 0-100.
	Score *int `json:"score,omitempty"`
	// Grade uses the QRS scale: A+ 95, A 85, B 70, C 50, D 30, F below.
	Grade      string             `json:"grade,omitempty"`
	Dimensions []AgilityDimension `json:"dimensions"`
	// Actions are the highest-leverage concrete steps, at most five.
	Actions []AgilityAction `json:"actions,omitempty"`
	Method  string          `json:"method"`
}

// AgilityDimension is one independently scored aspect of crypto agility.
type AgilityDimension struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Assessed bool   `json:"assessed"`
	// Score is present only when Assessed.
	Score *int `json:"score,omitempty"`
	// Summary states the result in one sentence; Reason says why the
	// dimension was not assessed.
	Summary string `json:"summary,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Counts are the numbers the score was computed from.
	Counts map[string]int `json:"counts,omitempty"`
	// Evidence lists up to five locations behind the weakest part of the
	// score ("src/Auth.java:42 RSA").
	Evidence []string `json:"evidence,omitempty"`
}

// AgilityAction is one concrete step that raises a dimension's score.
type AgilityAction struct {
	Dimension string   `json:"dimension"`
	Action    string   `json:"action"`
	Count     int      `json:"count,omitempty"`
	Evidence  []string `json:"evidence,omitempty"`
}

// Dimension returns the dimension with the given ID, or nil.
func (r *AgilityReport) Dimension(id string) *AgilityDimension {
	if r == nil {
		return nil
	}
	for i := range r.Dimensions {
		if r.Dimensions[i].ID == id {
			return &r.Dimensions[i]
		}
	}
	return nil
}

// Engine classes for the inventory-coverage dimension: each looks at a
// different layer, and a layer nobody looked at is a blind spot.
var agilityEngineClass = map[string]string{
	"astgrep": "code", "semgrep": "code", "cipherscope": "code", "cryptoscan": "code",
	"cryptodeps": "dependencies", "syft": "dependencies", "cdxgen": "dependencies",
	"binary-scanner": "binaries",
	"config-scanner": "config", "keyfile": "config", "cbomkit-theia": "config",
	"tls-probe": "network", "ssh-probe": "network", "zeek-log": "network", "suricata-log": "network", "ct-lookup": "network",
}

var agilityClasses = []string{"code", "dependencies", "binaries", "config", "network"}

var agilityClassHint = map[string]string{
	"code":         "install a source engine (ast-grep or semgrep)",
	"dependencies": "install an SCA engine (cryptodeps, syft or cdxgen) so library versions can be checked for PQC support",
	"binaries":     "scan built artifacts with --scan-type all (or --binary-path)",
	"config":       "enable the config-scanner and keyfile engines",
	"network":      "probe deployed endpoints with --tls-targets / --ssh-targets",
}

// agilityActionCand is an action with the ordering key used to pick the top
// five: lower tier first, then higher weight.
type agilityActionCand struct {
	AgilityAction
	tier   int
	weight int
}

// ComputeAgility builds the agility report from the final findings of a
// scan. impactResult may be nil (impact analysis off or empty); engineNames
// are the engines that ran; target is the scan root, used to shorten paths
// in evidence.
func ComputeAgility(ff []findings.UnifiedFinding, impactResult *impact.Result, engineNames []string, target string) *AgilityReport {
	rel := func(file string) string { return agilityRelPath(file, target) }
	var cands []agilityActionCand

	// Test, fixture, example and generated code is not what gets migrated:
	// it feeds neither the dimensions nor the actions (unless the scan ran
	// with --include-tests). Coverage is about which engines ran, so it
	// still sees everything.
	// Declared non-security uses (hashlib usedforsecurity=False) are not
	// migrated either.
	prod := findings.SecurityUseOnly(findings.ProductionOnly(ff))

	dims := []AgilityDimension{
		agilityIndirection(prod, rel, &cands),
		agilityNegotiation(prod, rel, &cands),
		agilityLibraries(prod, &cands),
		agilitySize(impactResult, rel, &cands),
		agilityCoverage(ff, engineNames, &cands),
	}

	// Call sites in source code are only visible to a source engine. When
	// none ran, the sites counted above are configuration settings alone,
	// which always read their algorithm from configuration: scoring that
	// 100 would make a scan that never read the code look fully agile.
	if d := &dims[0]; d.Assessed && !agilityCodeEngineRan(engineNames) && d.Counts["hardcoded"]+d.Counts["variable"] == 0 {
		d.Assessed = false
		d.Score = nil
		d.Summary = ""
		d.Reason = "no source-code engine ran, so crypto call sites in source files were not inspected"
	}

	r := &AgilityReport{Dimensions: dims, Method: AgilityMethod}
	sum, n, substantive := 0, 0, 0
	for _, d := range dims {
		if !d.Assessed || d.Score == nil {
			continue
		}
		sum += *d.Score
		n++
		if d.ID != AgilityDimCoverage {
			substantive++
		}
	}
	// Coverage alone says which layers were looked at, not how agile what
	// was found is; without any substantive dimension there is no score.
	if substantive > 0 {
		score := (sum + n/2) / n
		r.Assessed = true
		r.Score = &score
		r.Grade = agilityGrade(score)
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].tier != cands[j].tier {
			return cands[i].tier < cands[j].tier
		}
		return cands[i].weight > cands[j].weight
	})
	// At most two actions per dimension, so one long list (hardcoded call
	// sites, usually) does not crowd out the others.
	perDim := map[string]int{}
	for _, c := range cands {
		if len(r.Actions) == agilityMaxActions {
			break
		}
		if perDim[c.Dimension] == agilityMaxPerDimension {
			continue
		}
		perDim[c.Dimension]++
		r.Actions = append(r.Actions, c.AgilityAction)
	}
	return r
}

// agilityCodeEngineRan reports whether any engine that reads source code is
// among engineNames.
func agilityCodeEngineRan(engineNames []string) bool {
	for _, n := range engineNames {
		if agilityEngineClass[n] == "code" {
			return true
		}
	}
	return false
}

func agilityGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 85:
		return "A"
	case score >= 70:
		return "B"
	case score >= 50:
		return "C"
	case score >= 30:
		return "D"
	}
	return "F"
}

func agilityRelPath(file, target string) string {
	if strings.HasPrefix(file, "(") { // "(tls-probe)/host:443#kex"
		if i := strings.Index(file, ")/"); i >= 0 {
			file = file[i+2:]
			if j := strings.IndexByte(file, '#'); j >= 0 {
				file = file[:j]
			}
		}
		return file
	}
	if target != "" {
		if r, err := filepath.Rel(target, file); err == nil && !strings.HasPrefix(r, "..") {
			return filepath.ToSlash(r)
		}
	}
	return filepath.ToSlash(file)
}

func pct(part, total int) int {
	if total <= 0 {
		return 0
	}
	return (part*100 + total/2) / total
}

func intPtr(n int) *int { return &n }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func appendEvidence(ev []string, s string) []string {
	if len(ev) < agilityMaxEvidence {
		ev = append(ev, s)
	}
	return ev
}

func agilityNeedsMigration(f *findings.UnifiedFinding) bool {
	switch f.QuantumRisk {
	case findings.QRVulnerable, findings.QRWeakened, findings.QRDeprecated:
		return true
	}
	return false
}

// algorithmFamily reduces "RSA-2048" / "ECDSA-P256" to the family name.
func algorithmFamily(name string) string {
	if i := strings.IndexAny(name, "-/"); i > 0 {
		name = name[:i]
	}
	return name
}

// --- (a) algorithm indirection --------------------------------------------

type agilitySite struct {
	file      string
	line      int
	source    string
	vulnAlg   string // a quantum-vulnerable algorithm at the site, if any
	target    string // its recommended replacement
	needsMove bool
}

// agilityIndirection scores how many crypto call sites take their algorithm
// from outside the code. A site is a distinct file:line in source or
// configuration; key material, binaries, dependencies and network
// observations are not call sites. Test and generated files are skipped.
func agilityIndirection(ff []findings.UnifiedFinding, rel func(string) string, cands *[]agilityActionCand) AgilityDimension {
	d := AgilityDimension{ID: AgilityDimIndirection, Name: "Algorithm indirection"}
	sites := map[string]*agilitySite{}
	var order []string
	for i := range ff {
		f := &ff[i]
		if findings.IsNonProduction(f) || f.IsAgilityNote() {
			continue
		}
		if f.Location.ArtifactType != "" || f.Location.InnerPath != "" {
			continue
		}
		if f.SourceEngine == "keyfile" || agilityEngineClass[f.SourceEngine] == "network" || agilityEngineClass[f.SourceEngine] == "dependencies" {
			continue
		}
		switch f.AlgorithmSource {
		case findings.AlgSourceHardcoded, findings.AlgSourceVariable, findings.AlgSourceConfig:
		default:
			continue
		}
		if f.Algorithm == nil && f.AlgorithmSource != findings.AlgSourceVariable {
			continue
		}
		key := f.Location.File + "\x00" + fmt.Sprint(f.Location.Line)
		s, ok := sites[key]
		if !ok {
			s = &agilitySite{file: f.Location.File, line: f.Location.Line}
			sites[key] = s
			order = append(order, key)
		}
		s.source = findings.MoreSpecificAlgSource(s.source, f.AlgorithmSource)
		if agilityNeedsMigration(f) {
			s.needsMove = true
		}
		if f.QuantumRisk == findings.QRVulnerable && f.Algorithm != nil && s.vulnAlg == "" {
			s.vulnAlg = f.Algorithm.Name
			s.target = f.TargetAlgorithm
		}
	}
	if len(order) == 0 {
		d.Reason = "no cryptographic call sites or configuration settings were found in source or configuration files"
		return d
	}

	// Findings arrive in priority order, which is not stable between runs
	// for equal priorities; order the sites so evidence and actions are.
	sort.Slice(order, func(i, j int) bool {
		a, b := sites[order[i]], sites[order[j]]
		if a.file != b.file {
			return a.file < b.file
		}
		return a.line < b.line
	})

	var hard, variable, config, hardVuln int
	type famGroup struct {
		family  string
		targets []string // distinct replacement algorithms, first-seen order
		sites   []*agilitySite
		files   map[string]bool
	}
	groups := map[string]*famGroup{}
	var groupOrder []string
	for _, key := range order {
		s := sites[key]
		switch s.source {
		case findings.AlgSourceHardcoded:
			hard++
			if s.vulnAlg != "" {
				hardVuln++
				d.Evidence = appendEvidence(d.Evidence, fmt.Sprintf("%s:%d %s (hardcoded)", rel(s.file), s.line, s.vulnAlg))
				fam := algorithmFamily(s.vulnAlg)
				g, ok := groups[fam]
				if !ok {
					g = &famGroup{family: fam, files: map[string]bool{}}
					groups[fam] = g
					groupOrder = append(groupOrder, fam)
				}
				if s.target != "" && len(g.targets) < 2 {
					dup := false
					for _, t := range g.targets {
						dup = dup || t == s.target
					}
					if !dup {
						g.targets = append(g.targets, s.target)
					}
				}
				g.sites = append(g.sites, s)
				g.files[rel(s.file)] = true
			}
		case findings.AlgSourceVariable:
			variable++
		case findings.AlgSourceConfig:
			config++
		}
	}
	total := hard + variable + config
	d.Assessed = true
	d.Score = intPtr(pct(variable+config, total))
	d.Counts = map[string]int{
		"sites":                      total,
		"hardcoded":                  hard,
		"hardcodedQuantumVulnerable": hardVuln,
		"variable":                   variable,
		"config":                     config,
	}
	d.Summary = fmt.Sprintf("%d of %d crypto call sites take their algorithm from configuration or a runtime value; %d are hardcoded (%d of those quantum-vulnerable).",
		variable+config, total, hard, hardVuln)

	sort.SliceStable(groupOrder, func(i, j int) bool {
		return len(groups[groupOrder[i]].sites) > len(groups[groupOrder[j]].sites)
	})
	for _, fam := range groupOrder {
		g := groups[fam]
		files := make([]string, 0, len(g.files))
		for f := range g.files {
			files = append(files, f)
		}
		sort.Strings(files)
		where := files[0]
		if len(files) > 1 {
			where = fmt.Sprintf("%d files", len(files))
			if dir := commonDir(files); dir != "" {
				where += " under " + dir + "/"
			}
		}
		goal := "a PQC algorithm"
		if len(g.targets) > 0 {
			goal = strings.Join(g.targets, " / ")
		}
		a := AgilityAction{
			Dimension: AgilityDimIndirection,
			Action: fmt.Sprintf("Replace %d hardcoded %s %s in %s with an algorithm name read from configuration (or one crypto wrapper), so %s can be switched on without touching every call site",
				len(g.sites), g.family, plural(len(g.sites), "call site", "call sites"), where, goal),
			Count: len(g.sites),
		}
		for _, s := range g.sites {
			a.Evidence = appendEvidence(a.Evidence, fmt.Sprintf("%s:%d", rel(s.file), s.line))
		}
		*cands = append(*cands, agilityActionCand{AgilityAction: a, tier: 2, weight: len(g.sites)})
	}
	return d
}

// commonDir returns the longest directory shared by all slash-separated
// relative paths, or "".
func commonDir(files []string) string {
	if len(files) == 0 {
		return ""
	}
	prefix := strings.Split(filepath.ToSlash(filepath.Dir(files[0])), "/")
	for _, f := range files[1:] {
		parts := strings.Split(filepath.ToSlash(filepath.Dir(f)), "/")
		n := 0
		for n < len(prefix) && n < len(parts) && prefix[n] == parts[n] {
			n++
		}
		prefix = prefix[:n]
	}
	dir := strings.Join(prefix, "/")
	if dir == "." {
		return ""
	}
	return dir
}

// --- (b) negotiation & hybrid readiness -------------------------------------

func isKexPrimitive(p string) bool {
	switch strings.ToLower(p) {
	case "key-exchange", "kem", "kex", "key-agree", "key-agreement":
		return true
	}
	return false
}

type agilityKexUnit struct {
	label    string // "nginx.conf:7 ssl_ecdh_curve" or "host:443"
	network  bool
	kex      bool // a key-exchange observation exists
	hybrid   bool
	noHybrid bool // explicit classical-only list note
	pinned   bool // TLS 1.3 excluded
	fallback bool // hybrid endpoint that still accepts TLS 1.2
	detail   string
	engine   string
}

// agilityNegotiation scores negotiation points — probed TLS/SSH endpoints
// and key-exchange group lists or protocol-version settings in configuration
// — by whether they offer a hybrid post-quantum key exchange. A hybrid
// endpoint that still accepts TLS 1.2 counts half: TLS 1.2 clients get no
// post-quantum key exchange.
func agilityNegotiation(ff []findings.UnifiedFinding, rel func(string) string, cands *[]agilityActionCand) AgilityDimension {
	d := AgilityDimension{ID: AgilityDimNegotiation, Name: "Negotiation & hybrid readiness"}
	units := map[string]*agilityKexUnit{}
	var order []string
	get := func(key, label string, network bool, engine string) *agilityKexUnit {
		u, ok := units[key]
		if !ok {
			u = &agilityKexUnit{label: label, network: network, engine: engine}
			units[key] = u
			order = append(order, key)
		}
		return u
	}
	for i := range ff {
		f := &ff[i]
		class := agilityEngineClass[f.SourceEngine]
		switch {
		case class == "network" && f.SourceEngine != "ct-lookup" && strings.HasPrefix(f.Location.File, "("):
			endpoint := rel(f.Location.File)
			u := get("net\x00"+endpoint, endpoint, true, f.SourceEngine)
			if f.Algorithm != nil && isKexPrimitive(f.Algorithm.Primitive) {
				u.kex = true
			}
			if f.PQCPresent {
				u.kex = true
				u.hybrid = true
			}
			if strings.HasSuffix(f.Location.File, "#tls12-fallback") {
				u.fallback = true
			}
		case f.IsCodeTLSPin():
			u := get(fmt.Sprintf("code\x00%s\x00%d", f.Location.File, f.Location.Line),
				fmt.Sprintf("%s:%d", rel(f.Location.File), f.Location.Line), false, f.SourceEngine)
			u.kex, u.pinned = true, true
			u.detail = "maximum TLS version set in code"
		case f.RawIdentifier == findings.RuleGoTLSCurvePreferences && f.Algorithm != nil:
			u := get(fmt.Sprintf("code\x00%s\x00%d", f.Location.File, f.Location.Line),
				fmt.Sprintf("%s:%d", rel(f.Location.File), f.Location.Line), false, f.SourceEngine)
			u.kex = true
			if f.QuantumRisk == findings.QRSafe {
				u.hybrid = true
			} else {
				u.noHybrid = true
				u.detail = "CurvePreferences=" + f.Algorithm.Name + ",..."
			}
		case f.SourceEngine == "config-scanner":
			key := "cfg\x00" + f.Location.File + "\x00" + fmt.Sprint(f.Location.Line)
			label := fmt.Sprintf("%s:%d", rel(f.Location.File), f.Location.Line)
			switch {
			case strings.HasPrefix(f.RawIdentifier, AgilityNoteNoHybridKex):
				u := get(key, label, false, f.SourceEngine)
				u.kex, u.noHybrid = true, true
				u.detail = strings.TrimPrefix(f.RawIdentifier, AgilityNoteNoHybridKex)
			case strings.HasPrefix(f.RawIdentifier, AgilityNoteTLSPinned):
				u := get(key, label, false, f.SourceEngine)
				u.kex, u.pinned = true, true
				u.detail = strings.TrimPrefix(f.RawIdentifier, AgilityNoteTLSPinned)
			case f.Algorithm != nil && isKexPrimitive(f.Algorithm.Primitive) && f.QuantumRisk == findings.QRSafe:
				// A post-quantum or hybrid group configured on this line.
				u := get(key, label, false, f.SourceEngine)
				u.kex, u.hybrid = true, true
			}
		}
	}

	sort.Slice(order, func(i, j int) bool { return units[order[i]].label < units[order[j]].label })

	var total, hybrid, classical, pinned, fallback int
	var points float64
	for _, key := range order {
		u := units[key]
		if !u.kex {
			continue
		}
		total++
		switch {
		case u.pinned:
			pinned++
			d.Evidence = appendEvidence(d.Evidence, u.label+" TLS 1.3 not enabled ("+u.detail+")")
			*cands = append(*cands, agilityActionCand{tier: 1, weight: 90, AgilityAction: AgilityAction{
				Dimension: AgilityDimNegotiation,
				Action:    fmt.Sprintf("Enable TLS 1.3 at %s (%s): hybrid ML-KEM key exchange exists only in TLS 1.3", u.label, u.detail),
				Evidence:  []string{u.label},
			}})
		case u.hybrid && !u.noHybrid:
			hybrid++
			if u.fallback {
				fallback++
				points += 0.5
				d.Evidence = appendEvidence(d.Evidence, u.label+" hybrid in TLS 1.3 but still accepts TLS 1.2")
				*cands = append(*cands, agilityActionCand{tier: 3, weight: 50, AgilityAction: AgilityAction{
					Dimension: AgilityDimNegotiation,
					Action:    fmt.Sprintf("Plan the retirement of TLS 1.2 on %s: clients that fall back to it get classical key exchange", u.label),
					Evidence:  []string{u.label},
				}})
			} else {
				points++
			}
		default:
			classical++
			if u.network {
				d.Evidence = appendEvidence(d.Evidence, u.label+" classical key exchange only")
				group := "X25519MLKEM768 (TLS 1.3)"
				if u.engine == "ssh-probe" {
					group = "mlkem768x25519-sha256 (OpenSSH >= 9.9)"
				}
				*cands = append(*cands, agilityActionCand{tier: 1, weight: 80, AgilityAction: AgilityAction{
					Dimension: AgilityDimNegotiation,
					Action:    fmt.Sprintf("Offer the hybrid key exchange %s on %s; it negotiated classical key exchange only", group, u.label),
					Evidence:  []string{u.label},
				}})
			} else {
				d.Evidence = appendEvidence(d.Evidence, u.label+" no hybrid group ("+u.detail+")")
				directive, _, _ := strings.Cut(u.detail, "=")
				group := "X25519MLKEM768"
				// A configuration list is the cheaper fix, so it ranks
				// ahead of a list fixed in code.
				weight, tail := 85, ""
				switch {
				case strings.Contains(strings.ToLower(directive), "kex"):
					group = "mlkem768x25519-sha256"
				case directive == "CurvePreferences":
					group = "tls.X25519MLKEM768"
					weight, tail = 84, " (or leave CurvePreferences unset: Go >= 1.24 then offers the hybrid by default)"
				}
				*cands = append(*cands, agilityActionCand{tier: 1, weight: weight, AgilityAction: AgilityAction{
					Dimension: AgilityDimNegotiation,
					Action:    fmt.Sprintf("Add %s as the first entry of %s at %s, keeping the classical entries as fallback%s", group, directive, u.label, tail),
					Evidence:  []string{u.label},
				}})
			}
		}
	}
	if total == 0 {
		d.Reason = "no TLS/SSH endpoints were probed and no key-exchange group lists or protocol-version settings were found in configuration"
		return d
	}
	d.Assessed = true
	d.Score = intPtr(int(points*100/float64(total) + 0.5))
	d.Counts = map[string]int{
		"negotiationPoints": total,
		"hybrid":            hybrid,
		"classicalOnly":     classical,
		"tls13Disabled":     pinned,
		"hybridWithTLS12":   fallback,
	}
	d.Summary = fmt.Sprintf("%d of %d negotiation %s (endpoints and key-exchange settings) offer a hybrid post-quantum key exchange; %d classical-only, %d without TLS 1.3.",
		hybrid, total, plural(total, "point", "points"), classical, pinned)
	return d
}

// --- (c) library readiness ---------------------------------------------------

func agilityLibraries(ff []findings.UnifiedFinding, cands *[]agilityActionCand) AgilityDimension {
	d := AgilityDimension{ID: AgilityDimLibraries, Name: "Library PQC readiness"}
	seen := map[string]bool{}
	var ready, notReady, unknown, deps int
	for i := range ff {
		dep := ff[i].Dependency
		if dep == nil || dep.Library == "" {
			continue
		}
		key := strings.ToLower(dep.Library) + "@" + dep.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		deps++
		label := dep.Library
		if dep.Version != "" {
			label += " " + dep.Version
		}
		switch dep.PQCReady {
		case PQCReadyYes:
			ready++
		case PQCReadyNo:
			notReady++
			d.Evidence = appendEvidence(d.Evidence, label+" (needs >= "+dep.PQCMinVersion+")")
			action := fmt.Sprintf("Upgrade %s to >= %s to make PQC algorithms available", label, dep.PQCMinVersion)
			if dep.PQCNote != "" {
				action = strings.ToUpper(dep.PQCNote[:1]) + dep.PQCNote[1:]
			}
			*cands = append(*cands, agilityActionCand{tier: 0, weight: 100, AgilityAction: AgilityAction{
				Dimension: AgilityDimLibraries,
				Action:    action,
				Evidence:  []string{agilityFindingRef(&ff[i])},
			}})
		case PQCReadyUnknown:
			unknown++
			if len(d.Evidence) < agilityMaxEvidence && dep.PQCNote != "" {
				d.Evidence = appendEvidence(d.Evidence, label+" (unknown: "+dep.PQCNote+")")
			}
		}
	}
	d.Counts = map[string]int{
		"dependencies": deps,
		"ready":        ready,
		"notReady":     notReady,
		"unknown":      unknown,
		"notInTable":   deps - ready - notReady - unknown,
	}
	if ready+notReady == 0 {
		switch {
		case deps == 0:
			d.Reason = "no library or toolchain dependencies were inventoried (no SCA or binary engine ran, or none found crypto libraries)"
			d.Counts = nil
		case unknown > 0:
			d.Reason = fmt.Sprintf("%d crypto %s found, but none with a version that can be checked against the PQC readiness table", deps, plural(deps, "dependency was", "dependencies were"))
		default:
			d.Reason = fmt.Sprintf("%d %s found, none of them in the PQC readiness table (OpenSSL, Go, JDK, Bouncy Castle, OpenSSH, liboqs, rustls, .NET, AWS-LC)", deps, plural(deps, "dependency was", "dependencies were"))
		}
		return d
	}
	d.Assessed = true
	d.Score = intPtr(pct(ready, ready+notReady))
	d.Summary = fmt.Sprintf("%d of %d crypto %s with a known PQC timeline at a PQC-capable version; %d to upgrade, %d undetermined.",
		ready, ready+notReady, plural(ready+notReady, "library", "libraries"), notReady, unknown)
	return d
}

func agilityFindingRef(f *findings.UnifiedFinding) string {
	ref := filepath.Base(f.Location.File)
	if f.Location.InnerPath != "" {
		ref += "!" + f.Location.InnerPath
	}
	if f.Location.Line > 0 {
		ref += fmt.Sprintf(":%d", f.Location.Line)
	}
	return ref
}

// --- (d) size headroom ---------------------------------------------------------

// agilitySize scores the fixed-size buffers, columns and limits the impact
// analysis found on crypto data-flow paths: the share that can hold the
// post-quantum replacement (ML-DSA signatures are 2420-4627 bytes, ML-KEM
// ciphertexts 1088-1568 bytes, against 64-512 bytes for ECDSA/RSA). Only
// constraints on a traced data-flow path are seen, so with no path data the
// dimension is not assessed rather than assumed fine.
func agilitySize(res *impact.Result, rel func(string) string, cands *[]agilityActionCand) AgilityDimension {
	d := AgilityDimension{ID: AgilityDimSize, Name: "Size headroom"}
	if res == nil {
		d.Reason = "no data-flow paths from crypto operations were traced (needs the impact graph and a taint-capable engine), so fixed-size buffers and columns were not examined"
		return d
	}
	type loc struct {
		file string
		line int
	}
	constraints := map[loc]bool{}
	for _, c := range res.Constraints {
		constraints[loc{c.File, c.Line}] = true
	}
	broken := map[loc]impact.ConstraintViolation{}
	var brokenOrder []loc
	protocolViolations := 0
	for _, z := range res.ImpactZones {
		for _, v := range z.BrokenConstraints {
			l := loc{v.File, v.Line}
			constraints[l] = true
			if _, ok := broken[l]; !ok {
				broken[l] = v
				brokenOrder = append(brokenOrder, l)
			}
		}
		protocolViolations += len(z.ViolatedProtocols)
	}
	if len(constraints) == 0 {
		d.Reason = "no fixed-size buffers, columns or length limits were found on the traced crypto data-flow paths (constraints off those paths are not examined)"
		return d
	}
	total := len(constraints)
	d.Assessed = true
	d.Score = intPtr(pct(total-len(broken), total))
	d.Counts = map[string]int{
		"constraints":       total,
		"tooSmallForPQC":    len(broken),
		"protocolLimitsHit": protocolViolations,
	}
	d.Summary = fmt.Sprintf("%d of %d fixed-size constraints on crypto data paths can hold the post-quantum replacement; %d are too small.",
		total-len(broken), total, len(broken))
	for _, l := range brokenOrder {
		v := broken[l]
		ref := fmt.Sprintf("%s:%d", rel(v.File), v.Line)
		d.Evidence = appendEvidence(d.Evidence, fmt.Sprintf("%s %s of %d bytes, %s needs %d", ref, v.Type, v.EffectiveMax, v.Algorithm, v.ProjectedBytes))
		*cands = append(*cands, agilityActionCand{tier: 2, weight: 60 + v.Overflow/100, AgilityAction: AgilityAction{
			Dimension: AgilityDimSize,
			Action:    fmt.Sprintf("Widen the %s at %s from %d to at least %d bytes (%s)", v.Type, ref, v.EffectiveMax, v.ProjectedBytes, v.Algorithm),
			Evidence:  []string{ref},
		}})
	}
	return d
}

// --- (e) inventory coverage -------------------------------------------------------

func agilityCoverage(ff []findings.UnifiedFinding, engineNames []string, cands *[]agilityActionCand) AgilityDimension {
	d := AgilityDimension{ID: AgilityDimCoverage, Name: "Inventory coverage"}
	ran := map[string]bool{}
	for _, e := range engineNames {
		if c := agilityEngineClass[e]; c != "" && c != "network" {
			ran[c] = true
		}
	}
	// Network engines are always registered but only observe something when
	// given targets or logs; count the layer only when they reported.
	for i := range ff {
		if agilityEngineClass[ff[i].SourceEngine] == "network" {
			ran["network"] = true
			break
		}
	}
	d.Assessed = true
	d.Counts = map[string]int{}
	var missing []string
	covered := 0
	for _, c := range agilityClasses {
		if ran[c] {
			covered++
			d.Counts[c] = 1
		} else {
			d.Counts[c] = 0
			missing = append(missing, c)
			d.Evidence = append(d.Evidence, c+": not scanned — "+agilityClassHint[c])
		}
	}
	d.Score = intPtr(pct(covered, len(agilityClasses)))
	d.Summary = fmt.Sprintf("%d of %d inventory layers were scanned (code, dependencies, binaries, config, network)", covered, len(agilityClasses))
	if len(missing) > 0 {
		d.Summary += "; not scanned: " + strings.Join(missing, ", ")
		hints := make([]string, 0, len(missing))
		for _, c := range missing {
			hints = append(hints, agilityClassHint[c])
		}
		*cands = append(*cands, agilityActionCand{tier: 4, weight: len(missing), AgilityAction: AgilityAction{
			Dimension: AgilityDimCoverage,
			Action:    "Widen the inventory — " + strings.Join(hints, "; "),
			Count:     len(missing),
		}})
	}
	d.Summary += "."
	return d
}
