package policy

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// RulePrefix starts the Violation.Rule of every violation raised by a
// user-defined rule: rule "rsa-under-3072" reports as "rule:rsa-under-3072".
const RulePrefix = "rule:"

// DefaultRuleSeverity is the severity of a rule that does not set one.
const DefaultRuleSeverity = "high"

// Rule is a user-defined policy rule: every finding its Match selects is a
// violation. Rules are how a new advisory ("no RSA below 3072 bits", "no
// P-256 in the payment service") becomes an enforced gate without a new
// scanner release.
type Rule struct {
	// ID identifies the rule. Required and unique within a policy; letters,
	// digits, '.', '_' and '-' only. Violations carry it as "rule:<ID>".
	ID string `yaml:"id"`

	// Message is the violation text. When empty a message naming the
	// algorithm, its key size and the advisory is generated.
	Message string `yaml:"message"`

	// Advisory is a free-text reference to what the rule enforces, such as
	// "NSA PP-26-4956".
	Advisory string `yaml:"advisory"`

	// Severity is critical, high, medium or low. Default: high.
	Severity string `yaml:"severity"`

	// Match selects the findings the rule applies to.
	Match Match `yaml:"match"`
}

// Match selects findings. Every field that is set must match (AND); within
// a list field any one entry matching is enough (OR). At least one field
// must be set. Comparisons ignore case, except for Path.
type Match struct {
	// Algorithm holds algorithm names or globs ("RSA*"), matched like
	// blockedAlgorithms.
	Algorithm []string `yaml:"algorithm"`

	// Primitive holds primitive names or globs as findings report them
	// (signature, pke, kem, key-agree, symmetric, hash, ...).
	Primitive []string `yaml:"primitive"`

	// Curve holds elliptic-curve names or globs. The common aliases of the
	// NIST curves are treated as one name: P-256, secp256r1 and prime256v1
	// all match each other.
	Curve []string `yaml:"curve"`

	// KeySizeBelow matches findings whose key size is known and smaller
	// than this many bits. A finding with no key size does not match.
	KeySizeBelow int `yaml:"keySizeBelow"`

	// QuantumRisk holds risk classes: quantum-vulnerable, quantum-weakened,
	// quantum-safe, quantum-resistant, deprecated, unknown.
	QuantumRisk []string `yaml:"quantumRisk"`

	// Path holds globs on the finding's file path relative to the scan
	// target, with '/' separators. '*' and '?' stay within one path
	// segment; '**' spans any number of segments ("services/payments/**",
	// "**/*.pem").
	Path []string `yaml:"path"`

	// Source holds engine names; a finding matches when it was reported or
	// corroborated by one of them.
	Source []string `yaml:"source"`
}

// isZero reports whether no field of m is set.
func (m Match) isZero() bool {
	return len(m.Algorithm) == 0 && len(m.Primitive) == 0 && len(m.Curve) == 0 &&
		m.KeySizeBelow == 0 && len(m.QuantumRisk) == 0 && len(m.Path) == 0 && len(m.Source) == 0
}

// needsAlgorithm reports whether m can only match a finding that names an
// algorithm.
func (m Match) needsAlgorithm() bool {
	return len(m.Algorithm) > 0 || len(m.Primitive) > 0 || len(m.Curve) > 0 || m.KeySizeBelow > 0
}

var ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

var validQuantumRisks = map[string]bool{
	string(findings.QRVulnerable): true,
	string(findings.QRWeakened):   true,
	string(findings.QRSafe):       true,
	string(findings.QRResistant):  true,
	string(findings.QRDeprecated): true,
	string(findings.QRUnknown):    true,
}

// validateRules checks rules for the mistakes that would otherwise make a
// rule silently match nothing (or everything).
func validateRules(rules []Rule) error {
	seen := make(map[string]int, len(rules))
	for i, r := range rules {
		where := fmt.Sprintf("policy.rules[%d]", i)
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return fmt.Errorf("%s: id is required", where)
		}
		where += fmt.Sprintf(" (id %q)", id)
		if !ruleIDPattern.MatchString(id) {
			return fmt.Errorf("%s: id may only contain letters, digits, '.', '_' and '-'", where)
		}
		if first, dup := seen[strings.ToLower(id)]; dup {
			return fmt.Errorf("%s: duplicate id, already used by policy.rules[%d]", where, first)
		}
		seen[strings.ToLower(id)] = i

		switch strings.ToLower(strings.TrimSpace(r.Severity)) {
		case "", "critical", "high", "medium", "low":
		default:
			return fmt.Errorf("%s: severity must be one of critical, high, medium, low (got %q)", where, r.Severity)
		}

		m := r.Match
		if m.KeySizeBelow < 0 {
			return fmt.Errorf("%s: match.keySizeBelow must be >= 0 (got %d)", where, m.KeySizeBelow)
		}
		if m.isZero() {
			return fmt.Errorf("%s: match is empty; set at least one of algorithm, primitive, curve, keySizeBelow, quantumRisk, path, source", where)
		}
		for field, patterns := range map[string][]string{
			"algorithm": m.Algorithm, "primitive": m.Primitive, "curve": m.Curve,
			"quantumRisk": m.QuantumRisk, "path": m.Path, "source": m.Source,
		} {
			for _, p := range patterns {
				if strings.TrimSpace(p) == "" {
					return fmt.Errorf("%s: match.%s contains an empty entry", where, field)
				}
			}
		}
		for field, patterns := range map[string][]string{
			"algorithm": m.Algorithm, "primitive": m.Primitive, "curve": m.Curve,
		} {
			for _, p := range patterns {
				if _, err := path.Match(strings.TrimSpace(p), ""); err != nil {
					return fmt.Errorf("%s: match.%s: malformed glob %q", where, field, p)
				}
			}
		}
		for _, p := range m.Path {
			for _, seg := range strings.Split(normalizePathPattern(p), "/") {
				if _, err := path.Match(seg, ""); err != nil {
					return fmt.Errorf("%s: match.path: malformed glob %q", where, p)
				}
			}
		}
		for _, q := range m.QuantumRisk {
			if !validQuantumRisks[strings.ToLower(strings.TrimSpace(q))] {
				return fmt.Errorf("%s: match.quantumRisk: unknown value %q (expected quantum-vulnerable, quantum-weakened, quantum-safe, quantum-resistant, deprecated or unknown)", where, q)
			}
		}
	}
	return nil
}

// compiledRule is a Rule with its patterns normalised once per Evaluate.
type compiledRule struct {
	rule       Rule
	severity   string
	algorithms []string
	primitives []string
	curves     []string
	risks      map[string]bool
	paths      []string
	sources    map[string]bool
}

func compileRules(rules []Rule) []compiledRule {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		// A rule without a match would select every finding; Validate
		// rejects it, and an unvalidated policy must not fail everything.
		if r.Match.isZero() || r.Match.KeySizeBelow < 0 {
			continue
		}
		c := compiledRule{
			rule:       r,
			severity:   strings.ToLower(strings.TrimSpace(r.Severity)),
			algorithms: buildPatternList(r.Match.Algorithm),
			primitives: buildPatternList(r.Match.Primitive),
			paths:      make([]string, 0, len(r.Match.Path)),
		}
		c.rule.ID = strings.TrimSpace(r.ID)
		if c.severity == "" {
			c.severity = DefaultRuleSeverity
		}
		for _, p := range buildPatternList(r.Match.Curve) {
			c.curves = append(c.curves, canonicalCurve(p))
		}
		for _, p := range r.Match.Path {
			if p = normalizePathPattern(p); p != "" {
				c.paths = append(c.paths, p)
			}
		}
		c.risks = lowerSet(r.Match.QuantumRisk)
		c.sources = lowerSet(r.Match.Source)
		out = append(out, c)
	}
	return out
}

func lowerSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]bool, len(items))
	for _, it := range items {
		if it = strings.ToLower(strings.TrimSpace(it)); it != "" {
			set[it] = true
		}
	}
	return set
}

// matches reports whether the rule selects f. relPath is f's file path
// relative to the scan target, with forward slashes.
func (c *compiledRule) matches(f *findings.UnifiedFinding, relPath string) bool {
	m := c.rule.Match
	if m.needsAlgorithm() {
		a := f.Algorithm
		if a == nil {
			return false
		}
		if len(c.algorithms) > 0 && !matchesAlgorithmOrFamily(a.Name, c.algorithms) {
			return false
		}
		if len(c.primitives) > 0 && !matchesAnyGlob(strings.ToLower(a.Primitive), c.primitives) {
			return false
		}
		if len(c.curves) > 0 && (a.Curve == "" || !matchesAnyGlob(canonicalCurve(strings.ToLower(a.Curve)), c.curves)) {
			return false
		}
		if m.KeySizeBelow > 0 && (a.KeySize <= 0 || a.KeySize >= m.KeySizeBelow) {
			return false
		}
	}
	if c.risks != nil && !c.risks[strings.ToLower(string(f.QuantumRisk))] {
		return false
	}
	if c.sources != nil && !c.sourceMatches(f) {
		return false
	}
	if len(c.paths) > 0 {
		matched := false
		for _, p := range c.paths {
			if matchPathGlob(p, relPath) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// matchesAlgorithmOrFamily matches a rule's algorithm patterns against the
// finding's name and against its name family, so a rule for "RSA" matches
// "RSA-2048" and "RSA-4096" (engines name the same use with different
// precision; keySizeBelow is how a rule narrows by size).
func matchesAlgorithmOrFamily(name string, patterns []string) bool {
	lower := strings.ToLower(name)
	if matchesAnyPattern(lower, patterns) {
		return true
	}
	fam := strings.ToLower(quantum.NameFamily(name))
	return fam != lower && matchesAnyPattern(fam, patterns)
}

func (c *compiledRule) sourceMatches(f *findings.UnifiedFinding) bool {
	if c.sources[strings.ToLower(f.SourceEngine)] {
		return true
	}
	for _, e := range f.CorroboratedBy {
		if c.sources[strings.ToLower(e)] {
			return true
		}
	}
	return false
}

// violation builds the Violation for f.
func (c *compiledRule) violation(f *findings.UnifiedFinding) Violation {
	msg := strings.TrimSpace(c.rule.Message)
	if msg == "" {
		msg = defaultRuleMessage(c.rule, f)
	}
	return Violation{
		Rule:     RulePrefix + c.rule.ID,
		Severity: c.severity,
		Message:  msg,
		Advisory: strings.TrimSpace(c.rule.Advisory),
		Finding:  f,
	}
}

// defaultRuleMessage names what was found, its key size or curve when
// known, the rule and the advisory behind it:
//
//	RSA-2048 (2048-bit) is not allowed by policy rule "rsa-under-3072" (NSA PP-26-4956)
func defaultRuleMessage(r Rule, f *findings.UnifiedFinding) string {
	subject := f.RawIdentifier
	var details []string
	switch {
	case f.Algorithm != nil:
		subject = f.Algorithm.Name
		if f.Algorithm.KeySize > 0 {
			details = append(details, fmt.Sprintf("%d-bit", f.Algorithm.KeySize))
		}
		if f.Algorithm.Curve != "" {
			details = append(details, "curve "+f.Algorithm.Curve)
		}
	case f.Dependency != nil:
		subject = f.Dependency.Library
	}
	if subject == "" {
		subject = "finding"
	}
	if len(details) > 0 {
		subject += " (" + strings.Join(details, ", ") + ")"
	}
	msg := fmt.Sprintf("%s is not allowed by policy rule %q", subject, strings.TrimSpace(r.ID))
	if adv := strings.TrimSpace(r.Advisory); adv != "" {
		msg += " (" + adv + ")"
	}
	return msg
}

// matchesAnyGlob reports whether lower-cased s equals, or matches as a
// shell glob, any of the lower-cased patterns.
func matchesAnyGlob(s string, patterns []string) bool {
	for _, p := range patterns {
		if p == s {
			return true
		}
		if strings.ContainsAny(p, "*?[") {
			if ok, err := path.Match(p, s); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// curveAliases maps the other spellings of the NIST prime curves to the
// P-nnn form.
var curveAliases = map[string]string{
	"p224": "p-224", "secp224r1": "p-224", "nistp224": "p-224",
	"p256": "p-256", "secp256r1": "p-256", "prime256v1": "p-256", "nistp256": "p-256",
	"p384": "p-384", "secp384r1": "p-384", "nistp384": "p-384",
	"p521": "p-521", "secp521r1": "p-521", "nistp521": "p-521",
}

// canonicalCurve returns the P-nnn spelling of a lower-cased NIST curve
// name, and any other name (or glob) unchanged.
func canonicalCurve(lower string) string {
	if c, ok := curveAliases[strings.ReplaceAll(lower, "_", "")]; ok {
		return c
	}
	return lower
}

// normalizePathPattern trims a path glob and gives it forward slashes and
// no leading "./" or "/", the form finding paths are compared in.
func normalizePathPattern(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	p = strings.TrimPrefix(p, "./")
	return strings.TrimPrefix(p, "/")
}

// matchPathGlob reports whether the '/'-separated path name matches
// pattern. Each pattern segment is a path.Match glob for one path segment;
// a "**" segment matches any number of segments, including none.
func matchPathGlob(pattern, name string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(name, "/"))
}

func matchSegments(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// Collapse consecutive "**" and try every split point.
			for len(pat) > 0 && pat[0] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if matchSegments(pat, name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if ok, err := path.Match(pat[0], name[0]); err != nil || !ok {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}

// relativePath returns file relative to target with forward slashes. A
// file that is not under target (an already relative path from a saved
// report, a network endpoint) is returned as is.
func relativePath(file, target string) string {
	file = strings.ReplaceAll(file, `\`, "/")
	target = strings.TrimSuffix(strings.ReplaceAll(target, `\`, "/"), "/")
	if target != "" && strings.HasPrefix(file, target+"/") {
		return file[len(target)+1:]
	}
	return strings.TrimPrefix(file, "./")
}
