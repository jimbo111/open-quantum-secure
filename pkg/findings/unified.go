package findings

import "strings"

// Confidence represents how certain a finding is.
type Confidence string

const (
	ConfidenceHigh       Confidence = "high"
	ConfidenceMediumHigh Confidence = "medium-high"
	ConfidenceMedium     Confidence = "medium"
	ConfidenceMediumLow  Confidence = "medium-low"
	ConfidenceLow        Confidence = "low"
)

// Reachability indicates whether a crypto usage is reachable from application code.
type Reachability string

const (
	ReachableYes     Reachability = "yes"
	ReachableNo      Reachability = "no"
	ReachableUnknown Reachability = "unknown"
)

// FlowStep represents a single step in a data-flow (taint) path.
type FlowStep struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message,omitempty"`
}

// Location pinpoints where a finding was detected.
type Location struct {
	File         string `json:"file"`
	Line         int    `json:"line"`
	Column       int    `json:"column"`
	InnerPath    string `json:"innerPath,omitempty"`    // path within archive (e.g. "com/foo/Bar.class")
	ArtifactType string `json:"artifactType,omitempty"` // binary artifact type (e.g. "jar", "elf", "go-binary")
}

// Algorithm describes a detected cryptographic algorithm.
type Algorithm struct {
	Name      string `json:"name"`
	Primitive string `json:"primitive,omitempty"` // symmetric, asymmetric, hash, signature, kdf, mac, rng
	KeySize   int    `json:"keySize,omitempty"`
	Mode      string `json:"mode,omitempty"` // GCM, CBC, CTR, etc.
	Curve     string `json:"curve,omitempty"`
}

// Dependency describes a detected cryptographic library import.
type Dependency struct {
	Library string `json:"library"`
	// Version is the declared or resolved version of the dependency, when
	// known. Participates in DedupeKey so two findings for the same library
	// at different versions don't collapse into one.
	Version string `json:"version,omitempty"`

	// PQC readiness of the library at this version (crypto-agility
	// analysis, see pkg/quantum/agility_libs.go). PQCReady is "yes", "no"
	// or "unknown"; empty when the library is not in the readiness table.
	// PQCMinVersion is the first release with standardized PQC support and
	// PQCNote says what that release provides / what to upgrade to.
	PQCReady      string `json:"pqcReady,omitempty"`
	PQCMinVersion string `json:"pqcMinVersion,omitempty"`
	PQCNote       string `json:"pqcNote,omitempty"`
}

// QuantumRisk represents the quantum computing threat level.
type QuantumRisk string

const (
	QRVulnerable QuantumRisk = "quantum-vulnerable"
	QRWeakened   QuantumRisk = "quantum-weakened"
	QRSafe       QuantumRisk = "quantum-safe"
	QRResistant  QuantumRisk = "quantum-resistant"
	QRDeprecated QuantumRisk = "deprecated"
	QRUnknown    QuantumRisk = "unknown"
)

// MigrationEffort constants classify how hard it is to migrate away from a finding.
const (
	EffortSimple   = "simple"   // Config change or cipher suite swap
	EffortModerate = "moderate" // Code change, replace API calls
	EffortComplex  = "complex"  // Protocol-level, PKI rebuild, library replacement
)

// Severity for policy/reporting.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// UnifiedFinding is the normalized output from any engine.
type UnifiedFinding struct {
	Location         Location          `json:"location"`
	Algorithm        *Algorithm        `json:"algorithm,omitempty"`
	Dependency       *Dependency       `json:"dependency,omitempty"`
	Confidence       Confidence        `json:"confidence"`
	SourceEngine     string            `json:"sourceEngine"`
	CorroboratedBy   []string          `json:"corroboratedBy,omitempty"`
	Reachable        Reachability      `json:"reachable"`
	RawIdentifier    string            `json:"rawIdentifier,omitempty"`
	QuantumRisk      QuantumRisk       `json:"quantumRisk,omitempty"`
	Severity         Severity          `json:"severity,omitempty"`
	Recommendation   string            `json:"recommendation,omitempty"`
	DataFlowPath     []FlowStep        `json:"dataFlowPath,omitempty"`
	HNDLRisk         string            `json:"hndlRisk,omitempty"`         // "immediate" (classical KEM), "deferred" (signature), or "" (PQC/symmetric/no risk). PFS/ECDHE does NOT lower this — see pkg/quantum classify.go.
	Priority         string            `json:"priority,omitempty"`         // P1, P2, P3, P4
	BlastRadius      int               `json:"blastRadius,omitempty"`      // 0-100, copied from impact analysis
	TestFile         bool              `json:"testFile,omitempty"`         // true when finding is from a test file
	GeneratedFile    bool              `json:"generatedFile,omitempty"`    // true when finding is from generated code
	MigrationEffort  string            `json:"migrationEffort,omitempty"`  // "simple", "moderate", or "complex"
	TargetAlgorithm  string            `json:"targetAlgorithm,omitempty"`  // PQC replacement algorithm
	TargetStandard   string            `json:"targetStandard,omitempty"`   // NIST standard reference
	MigrationSnippet *MigrationSnippet `json:"migrationSnippet,omitempty"` // language-specific PQC migration example

	// NonSecurityUse is true when the call site itself declares that the
	// algorithm is not used as a security control (Python hashlib's
	// usedforsecurity=False: a checksum or cache key). Such a finding is
	// reported, rated informational when the algorithm is a deprecated one,
	// and neither scored nor evaluated for compliance (see SecurityUseOnly).
	NonSecurityUse bool `json:"nonSecurityUse,omitempty"`

	// CapabilityOnly is true for an algorithm finding that only says a
	// dependency is able to perform the algorithm (a dependency scanner's
	// capability list at the manifest line): no call into it was shown
	// reachable and no source engine found the algorithm in the code. Such a
	// finding is informational and is neither scored nor evaluated for
	// compliance (see SecurityUseOnly).
	CapabilityOnly bool `json:"capabilityOnly,omitempty"`

	// CountNonProduction is set on every finding of a scan run with
	// --include-tests: test/generated findings are then scored and gated
	// like production code (see IsNonProduction). Never serialized.
	CountNonProduction bool `json:"-"`

	// AlgorithmSource says where the algorithm choice at this location comes
	// from, which decides how hard it is to swap (crypto-agility): one of the
	// AlgSource* constants. Not part of DedupeKey.
	AlgorithmSource string `json:"algorithmSource,omitempty"`

	// TLS network probe fields (populated by tls-probe engine, Sprint 1).
	NegotiatedGroup     uint16 `json:"negotiatedGroup,omitempty"`     // IANA TLS SupportedGroup codepoint (0 = none/unknown)
	NegotiatedGroupName string `json:"negotiatedGroupName,omitempty"` // human-readable name, e.g. "X25519MLKEM768"
	PQCPresent          bool   `json:"pqcPresent,omitempty"`          // true when an ML-KEM-based group was negotiated
	PQCMaturity         string `json:"pqcMaturity,omitempty"`         // "final", "draft", or "" (classical/unknown)

	// Partial-inventory annotation fields (populated by tls-probe ECH detection, Sprint 2).
	// When PartialInventory is true the finding is incomplete because some crypto
	// signals are hidden by ECH. Downstream steps (e.g., CT log lookup in Sprint 3)
	// should treat these findings as requiring further enrichment.
	PartialInventory       bool   `json:"partialInventory,omitempty"`       // true when inventory is known to be incomplete
	PartialInventoryReason string `json:"partialInventoryReason,omitempty"` // "ECH_ENABLED" or ""

	// Handshake volume fields (populated by tls-probe size-based detection, Sprint 2).
	// HandshakeVolumeClass is the classifier output: "classical", "hybrid-kem",
	// "full-pqc", or "unknown". HandshakeBytes is the sum of BytesIn+BytesOut for
	// the TLS handshake exchange.
	HandshakeVolumeClass string `json:"handshakeVolumeClass,omitempty"` // "classical", "hybrid-kem", "full-pqc", "unknown"
	HandshakeBytes       int64  `json:"handshakeBytes,omitempty"`       // total handshake bytes (in+out)

	// Deep-probe fields (populated by tls-probe --deep-probe raw ClientHello pass, Sprint 7).
	// DeepProbeSupportedGroups lists the IANA TLS SupportedGroup codepoints that the
	// server accepted (responded with ServerHello, not HRR or Alert) during the
	// raw probe. Only set on the kex finding for a target when --deep-probe is enabled.
	DeepProbeSupportedGroups []uint16 `json:"deepProbeSupportedGroups,omitempty"`
	// DeepProbeHRRGroups lists the IANA TLS SupportedGroup codepoints that the server
	// named via HelloRetryRequest (supported-but-not-preferred). Positive PQC evidence
	// distinct from full ServerHello acceptance. Populated by --deep-probe.
	DeepProbeHRRGroups []uint16 `json:"deepProbeHRRGroups,omitempty"`

	// Group + sig-alg enumeration fields (Sprint 8, --enumerate-groups / --enumerate-sigalgs).
	// Populated only on the kex finding for a target; empty when enumeration is disabled.

	// SupportedGroups lists IANA TLS SupportedGroup codepoints accepted by the server
	// (ServerHello) or signalled via HRR during full group enumeration.
	SupportedGroups []uint16 `json:"supportedGroups,omitempty"`
	// SupportedSigAlgs lists TLS SignatureScheme codepoints provisionally accepted by the
	// server (ServerHello received without an immediate post-SH alert) during sig-alg
	// enumeration. "Provisional" because TLS 1.3 encrypts CertificateVerify.
	SupportedSigAlgs []uint16 `json:"supportedSigAlgs,omitempty"`
	// ServerPreferredGroup is the IANA TLS SupportedGroup codepoint the server chose
	// in the forward-order probe during --detect-server-preference. 0 when not probed or on error.
	ServerPreferredGroup uint16 `json:"serverPreferredGroup,omitempty"`
	// ServerPreferenceMode classifies the server's group preference behaviour:
	// "server-fixed" (same group regardless of client ordering),
	// "client-order" (server mirrors client's offered ordering), or
	// "indeterminate" (probe inconclusive or not run).
	ServerPreferenceMode string `json:"serverPreferenceMode,omitempty"`
	// EnumerationMode records which Sprint 8 enumeration passes ran: "groups",
	// "sigalgs", "preference", or a combination joined by "+". Empty when none ran.
	EnumerationMode string `json:"enumerationMode,omitempty"`
}

// MigrationSnippet holds a language-specific PQC migration code example.
type MigrationSnippet struct {
	Language    string `json:"language"`
	Before      string `json:"before"`
	After       string `json:"after"`
	Explanation string `json:"explanation"`
}

// Clone returns a deep copy of f. Pointer fields (Algorithm, Dependency,
// MigrationSnippet) and slice fields (CorroboratedBy, DataFlowPath) are copied
// so that subsequent mutations on the clone do not affect the original. Used
// by the orchestrator before in-place pipeline stages (normalizeFindings,
// classifyFindings, attachMigrationSnippets) to keep concurrent Scan calls on
// the same Orchestrator safe when engines return shared result slices.
func (f *UnifiedFinding) Clone() UnifiedFinding {
	c := *f
	if f.Algorithm != nil {
		a := *f.Algorithm
		c.Algorithm = &a
	}
	if f.Dependency != nil {
		d := *f.Dependency
		c.Dependency = &d
	}
	if f.MigrationSnippet != nil {
		m := *f.MigrationSnippet
		c.MigrationSnippet = &m
	}
	if f.CorroboratedBy != nil {
		c.CorroboratedBy = append([]string(nil), f.CorroboratedBy...)
	}
	if f.DataFlowPath != nil {
		c.DataFlowPath = append([]FlowStep(nil), f.DataFlowPath...)
	}
	if f.DeepProbeSupportedGroups != nil {
		c.DeepProbeSupportedGroups = append([]uint16(nil), f.DeepProbeSupportedGroups...)
	}
	if f.DeepProbeHRRGroups != nil {
		c.DeepProbeHRRGroups = append([]uint16(nil), f.DeepProbeHRRGroups...)
	}
	if f.SupportedGroups != nil {
		c.SupportedGroups = append([]uint16(nil), f.SupportedGroups...)
	}
	if f.SupportedSigAlgs != nil {
		c.SupportedSigAlgs = append([]uint16(nil), f.SupportedSigAlgs...)
	}
	return c
}

// DedupeKey returns a string key for deduplication. Findings with the same key
// from different engines are considered duplicates and should be merged.
func (f *UnifiedFinding) DedupeKey() string {
	// Prefix with InnerPath when present (binary findings inside archives).
	// Format: "file!innerPath|..." — backward compatible when InnerPath is empty.
	fileKey := f.Location.File
	if f.Location.InnerPath != "" {
		fileKey = f.Location.File + "!" + f.Location.InnerPath
	}

	// For algorithms: file + line + algorithm name (ignore column — engines differ).
	//
	// KeySize/Mode/Curve are intentionally NOT in the key. Two engines that
	// agree on Name="AES" at the same file:line are pointing at the same
	// source-level algorithm even if one parsed `KeySize=0` and the other
	// `KeySize=128`. Excluding KeySize preserves cross-engine corroboration
	// for asymmetric-information cases. When engines disagree on a populated
	// keysize (rare but possible — e.g. one engine misparses), the merge
	// step in pkg/orchestrator picks the SMALLER positive keysize so the
	// resulting classification stays conservative (worst-case security).
	if f.Algorithm != nil && f.Algorithm.Name != "" {
		return fileKey + "|" + itoa(f.Location.Line) + "|alg|" + f.Algorithm.Name
	}
	// For package-level dependencies identified by a PURL: ecosystem +
	// namespace/name + version, WITHOUT the file. SCA engines attribute the
	// same package to different files (syft: the scan root, cdxgen: the
	// manifest), so a file-based key never lets them corroborate each other.
	// Findings located inside a binary artifact keep the file-based key —
	// there the artifact is the identity.
	if f.Dependency != nil && f.Dependency.Library != "" &&
		f.Location.InnerPath == "" && f.Location.ArtifactType == "" {
		if key, ok := purlDedupeKey(f.RawIdentifier); ok {
			return key
		}
	}
	// For other dependencies: file + library name + version (line varies
	// between engines). Including Version prevents the same library at two
	// different versions from collapsing into one finding.
	if f.Dependency != nil && f.Dependency.Library != "" {
		if f.Dependency.Version != "" {
			return fileKey + "|dep|" + f.Dependency.Library + "@" + f.Dependency.Version
		}
		return fileKey + "|dep|" + f.Dependency.Library
	}
	// Fallback: file + line + raw identifier + source engine to avoid collisions
	return fileKey + "|" + itoa(f.Location.Line) + "|" + f.RawIdentifier + "|" + f.SourceEngine
}

// purlDedupeKey derives a dependency dedupe key from a Package URL
// ("pkg:type/namespace/name@version?qualifiers#subpath"). Qualifiers and
// subpath are dropped: engines disagree on them for the same package.
func purlDedupeKey(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "pkg:") {
		return "", false
	}
	rest := raw[len("pkg:"):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" {
		return "", false
	}
	version := ""
	if at := strings.LastIndex(path, "@"); at > 0 {
		path, version = path[:at], path[at+1:]
	}
	// Percent-encoding varies between producers ("%40scope" vs "@scope").
	path = strings.ReplaceAll(path, "%40", "@")
	path = strings.ReplaceAll(path, "%2F", "/")
	path = strings.ReplaceAll(path, "%2f", "/")
	path = strings.Trim(path, "/")
	if path == "" {
		return "", false
	}
	typ = strings.ToLower(typ)
	// Ecosystems whose package names are case-insensitive.
	switch typ {
	case "pypi":
		path = strings.ReplaceAll(strings.ToLower(path), "_", "-")
	case "npm", "golang", "github", "nuget", "composer":
		path = strings.ToLower(path)
	}
	key := "dep|" + typ + "|" + path
	if version != "" {
		key += "@" + version
	}
	return key, true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	if n < 0 {
		// Use unsigned to handle math.MinInt without overflow
		return "-" + utoa(uint(-int64(n)))
	}
	return utoa(uint(n))
}

func utoa(n uint) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 20)
	for n > 0 {
		digits = append(digits, byte('0'+n%10))
		n /= 10
	}
	// reverse
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}
