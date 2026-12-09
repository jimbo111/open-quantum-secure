package output

import (
	"encoding/json"
	"io"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/impact"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// WithMetrics attaches pre-serialized scan metrics to the ScanResult.
// Use json.Marshal on an *orchestrator.ScanMetrics before passing here to
// avoid a circular import (output → orchestrator → output).
func WithMetrics(data json.RawMessage) BuildOption {
	return func(r *ScanResult) {
		r.Metrics = data
	}
}

// ScanResult is the top-level JSON output structure.
type ScanResult struct {
	Version      string       `json:"version"`
	Target       string       `json:"target"`
	Engines      []string     `json:"engines"`
	ScanDuration string       `json:"scanDuration,omitempty"`
	Summary      Summary      `json:"summary"`
	QRS          *quantum.QRS `json:"quantumReadinessScore,omitempty"`
	// Agility is the crypto-agility report: how hard the inventory is to
	// migrate, as per-dimension sub-scores with evidence.
	Agility      *quantum.AgilityReport    `json:"agility,omitempty"`
	Findings     []findings.UnifiedFinding `json:"findings"`
	ImpactResult *impact.Result            `json:"impact,omitempty"`
	Metrics      json.RawMessage           `json:"metrics,omitempty"`

	// LifetimeMult is applied during QRS calculation. It is not serialized to JSON.
	// Set via WithLifetimeMultiplier. A value of 0 is treated as 1.0 (no adjustment).
	LifetimeMult float64 `json:"-"`

	// Report identity and gating context (see identity.go). None of these
	// are serialized directly; WriteJSON emits them through its own view.
	//
	// RepoRoot is the git toplevel of the scanned tree ("" outside a git
	// repository). Baseline marks findings already present in an earlier
	// report. FailOn is the --fail-on severity threshold. FinishedAt is
	// when the scan ended.
	RepoRoot   string    `json:"-"`
	Baseline   *Baseline `json:"-"`
	FailOn     string    `json:"-"`
	FinishedAt time.Time `json:"-"`

	// Policy and Compliance are the gate verdicts for this scan, set by the
	// command once it has evaluated them (see verdicts.go). Policy is nil
	// when no policy applied; Compliance has one entry per --compliance
	// framework, in the order given. WriteJSON emits them as the top-level
	// "policy" and "compliance" keys.
	Policy     *PolicyVerdict      `json:"policy,omitempty"`
	Compliance []ComplianceVerdict `json:"compliance,omitempty"`

	duration time.Duration
	fpCache  *fingerprintCache
}

// Summary contains aggregate counts.
type Summary struct {
	TotalFindings     int `json:"totalFindings"`
	Algorithms        int `json:"algorithms"`
	Dependencies      int `json:"dependencies"`
	Corroborated      int `json:"corroborated"`
	QuantumVulnerable int `json:"quantumVulnerable"`
	QuantumWeakened   int `json:"quantumWeakened"`
	QuantumSafe       int `json:"quantumSafe"`
	QuantumResistant  int `json:"quantumResistant"`
	Deprecated        int `json:"deprecated"`
	Unknown           int `json:"unknown"`
}

// jsonFinding is a finding as the JSON report carries it: the finding's own
// fields (with paths relative to the scan target) plus its rule ID and
// fingerprint.
type jsonFinding struct {
	RuleID        string `json:"ruleId"`
	Fingerprint   string `json:"fingerprint"`
	BaselineState string `json:"baselineState,omitempty"`
	findings.UnifiedFinding
}

// jsonBaseline summarises the --baseline comparison.
type jsonBaseline struct {
	Source    string `json:"source,omitempty"`
	New       int    `json:"new"`
	Unchanged int    `json:"unchanged"`
}

// jsonReport is the JSON document. The leading schemaVersion and tool
// fields identify the file as an oqs-scanner report (see
// engines.IsOwnReport, which keeps the scanner from scanning its own output).
type jsonReport struct {
	SchemaVersion string `json:"schemaVersion"`
	Tool          string `json:"tool"`
	Version       string `json:"version"`
	// FingerprintVersion is the version of the per-finding fingerprints;
	// --baseline only matches fingerprints of the version it computes.
	FingerprintVersion string `json:"fingerprintVersion"`
	// Target is the absolute path that was scanned; finding paths are
	// relative to it. RepoRoot is the enclosing git toplevel, when any.
	Target       string   `json:"target"`
	RepoRoot     string   `json:"repoRoot,omitempty"`
	Engines      []string `json:"engines"`
	ScanDuration string   `json:"scanDuration,omitempty"`
	Summary      Summary  `json:"summary"`
	// IncludeTests is true for a scan run with --include-tests: findings
	// marked testFile / generatedFile were scored and gated like the rest.
	IncludeTests bool                   `json:"includeTests,omitempty"`
	Baseline     *jsonBaseline          `json:"baseline,omitempty"`
	QRS          *quantum.QRS           `json:"quantumReadinessScore,omitempty"`
	Agility      *quantum.AgilityReport `json:"agility,omitempty"`
	// Policy and Compliance are the gate verdicts; absent when the run
	// evaluated no policy / no compliance framework.
	Policy       *PolicyVerdict      `json:"policy,omitempty"`
	Compliance   []ComplianceVerdict `json:"compliance,omitempty"`
	Findings     []jsonFinding       `json:"findings"`
	ImpactResult *impact.Result      `json:"impact,omitempty"`
	Metrics      json.RawMessage     `json:"metrics,omitempty"`
}

// WriteJSON writes findings as a structured JSON document.
//
// Finding paths (location.file and data-flow steps) are relative to
// "target", which stays absolute; network findings keep their synthetic
// "(engine)/host:port#part" path. Every finding carries the same ruleId and
// fingerprint as the SARIF, CSV and GitLab outputs.
func WriteJSON(w io.Writer, result ScanResult) error {
	entries := result.Entries()
	report := jsonReport{
		SchemaVersion:      SchemaVersion,
		Tool:               ToolName,
		Version:            result.Version,
		FingerprintVersion: FingerprintVersion,
		Target:             result.Target,
		RepoRoot:           result.RepoRoot,
		Engines:            result.Engines,
		ScanDuration:       result.ScanDuration,
		Summary:            result.Summary,
		QRS:                result.QRS,
		Agility:            result.Agility,
		Policy:             normalizedPolicyVerdict(result.Policy),
		Compliance:         normalizedComplianceVerdicts(result.Compliance),
		Findings:           make([]jsonFinding, len(entries)),
		ImpactResult:       result.ImpactResult,
		Metrics:            result.Metrics,
	}
	for i := range result.Findings {
		if result.Findings[i].CountNonProduction {
			report.IncludeTests = true
			break
		}
	}
	if report.Engines == nil {
		report.Engines = []string{}
	}
	if result.Baseline != nil {
		n, u := result.BaselineCounts()
		report.Baseline = &jsonBaseline{Source: result.Baseline.Source, New: n, Unchanged: u}
	}
	for i, e := range entries {
		f := e.Finding
		if !e.Network {
			f.Location.File = targetRelativePath(f.Location.File, result.Target)
		}
		if len(f.DataFlowPath) > 0 {
			steps := make([]findings.FlowStep, len(f.DataFlowPath))
			for j, s := range f.DataFlowPath {
				if _, _, synthetic := splitSyntheticPath(s.File); !synthetic && s.File != "" {
					s.File = targetRelativePath(s.File, result.Target)
				}
				steps[j] = s
			}
			f.DataFlowPath = steps
		}
		report.Findings[i] = jsonFinding{
			RuleID:         e.RuleID,
			Fingerprint:    e.Fingerprint,
			BaselineState:  e.BaselineState,
			UnifiedFinding: f,
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// ToolName is the name this scanner gives itself in every report format.
const ToolName = "oqs-scanner"

// BuildResult constructs a ScanResult from findings.
func BuildResult(version, target string, engineNames []string, f []findings.UnifiedFinding, opts ...BuildOption) ScanResult {
	if f == nil {
		f = []findings.UnifiedFinding{}
	}
	// Normalise engineNames so JSON emits "engines": [] instead of "engines": null
	// when no engines ran. Consumers that type-check the field as an array would
	// otherwise reject the payload (the JSON struct tag is `engines` without
	// omitempty, so the field is always present — only its value needs guarding).
	if engineNames == nil {
		engineNames = []string{}
	}
	algCount := 0
	depCount := 0
	corrCount := 0
	qvCount := 0
	qwCount := 0
	qsCount := 0
	qrCount := 0
	deprcCount := 0
	unknCount := 0

	for _, finding := range f {
		if finding.Algorithm != nil {
			algCount++
		}
		if finding.Dependency != nil {
			depCount++
		}
		if len(finding.CorroboratedBy) > 0 {
			corrCount++
		}
		switch finding.QuantumRisk {
		case findings.QRVulnerable:
			qvCount++
		case findings.QRWeakened:
			qwCount++
		case findings.QRSafe:
			qsCount++
		case findings.QRResistant:
			qrCount++
		case findings.QRDeprecated:
			deprcCount++
		case findings.QRUnknown:
			unknCount++
		}
	}

	// Build a partial result so options (including WithImpactResult) can be
	// applied before QRS calculation, allowing CalculateQRSWithImpact to use
	// the impact result when available.
	result := ScanResult{
		Version: version,
		Target:  target,
		Engines: engineNames,
		Summary: Summary{
			TotalFindings:     len(f),
			Algorithms:        algCount,
			Dependencies:      depCount,
			Corroborated:      corrCount,
			QuantumVulnerable: qvCount,
			QuantumWeakened:   qwCount,
			QuantumSafe:       qsCount,
			QuantumResistant:  qrCount,
			Deprecated:        deprcCount,
			Unknown:           unknCount,
		},
		Findings:   f,
		FinishedAt: time.Now(),
		fpCache:    &fingerprintCache{},
	}

	for _, opt := range opts {
		opt(&result)
	}

	// Compute QRS. When a data-lifetime multiplier is set, apply it to the
	// per-finding penalty calculation before applying the blast-radius impact
	// adjustment. A zero LifetimeMult means "not set" and is treated as 1.0.
	var qrs quantum.QRS
	if result.LifetimeMult != 0 && result.LifetimeMult != 1.0 {
		qrs = quantum.CalculateQRSFull(f, result.ImpactResult, result.LifetimeMult)
	} else {
		qrs = quantum.CalculateQRSWithImpact(f, result.ImpactResult)
	}
	result.QRS = &qrs

	// Crypto-agility report over the same findings (cheap: one pass).
	result.Agility = quantum.ComputeAgility(f, result.ImpactResult, engineNames, target)

	return result
}

// BuildOption allows optional parameters for BuildResult.
type BuildOption func(*ScanResult)

// WithDuration sets the scan duration on the result.
func WithDuration(d time.Duration) BuildOption {
	return func(r *ScanResult) {
		r.ScanDuration = d.Round(time.Millisecond).String()
		r.duration = d
	}
}

// WithImpactResult attaches an impact analysis result to the ScanResult.
// When set, BuildResult uses CalculateQRSWithImpact instead of CalculateQRS
// so that migration difficulty is reflected in the Quantum Readiness Score.
func WithImpactResult(r *impact.Result) BuildOption {
	return func(s *ScanResult) {
		s.ImpactResult = r
	}
}

// WithLifetimeMultiplier sets a data-lifetime penalty multiplier on the result.
// Use quantum.DataLifetimeMultiplier to derive the value from years.
// A multiplier of 0 or 1.0 disables the adjustment.
func WithLifetimeMultiplier(mult float64) BuildOption {
	return func(s *ScanResult) {
		s.LifetimeMult = mult
	}
}
