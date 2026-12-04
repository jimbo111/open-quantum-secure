package engines

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// ansiEscapeRE matches ANSI CSI sequences (color/style codes). Tools like
// cdxgen wrap their --version banner in `\x1b[1m...\x1b[0m`; without
// stripping, those bytes leak into engine listings.
var ansiEscapeRE = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// Tier represents the analysis depth of an engine.
type Tier int

const (
	Tier1Pattern Tier = iota + 1 // Pattern/AST matching
	Tier2Flow                    // Data-flow / taint analysis
	Tier3Formal                  // Formal verification / deep semantic
	Tier4Binary                  // Binary artifact scanning
)

// Tier5Network is for engines that probe live network endpoints (e.g., TLS).
// Defined outside the iota block to avoid shifting existing tier values.
const Tier5Network Tier = 5

// Tier3SCA is an alias for Tier3Formal used by SCA/supply-chain engines.
const Tier3SCA = Tier3Formal

func (t Tier) String() string {
	switch t {
	case Tier1Pattern:
		return "pattern"
	case Tier2Flow:
		return "flow"
	case Tier3Formal:
		return "formal"
	case Tier4Binary:
		return "binary"
	case Tier5Network:
		return "network"
	default:
		return "unknown"
	}
}

// ScanMode represents the scan execution mode.
type ScanMode string

const (
	ModeFull  ScanMode = "full"  // Scan all files
	ModeQuick ScanMode = "quick" // Tier 1 only, no taint
	ModeDiff  ScanMode = "diff"  // Only changed files
)

// ScanOptions configures a scan run.
type ScanOptions struct {
	TargetPath string
	Languages  []string // empty = all supported
	Timeout    int      // seconds, 0 = no timeout
	// EngineTimeout is a time budget applied to each engine separately,
	// derived from the scan's context (0 = none). An engine that exceeds it
	// is cancelled and reported as timed out; engines that finished keep
	// their results and the scan is marked partial. The scan-wide deadline
	// still applies on top and aborts the whole scan when it fires.
	EngineTimeout   time.Duration
	MaxFileMB       int      // max file size in MB, 0 = engine default
	EngineNames     []string // empty = all available engines
	ExcludePatterns []string // glob patterns to exclude from scan
	Mode            ScanMode // full, quick, or diff
	ChangedFiles    []string // the files that changed (relative to TargetPath): the diff of a diff scan, the stale files of an incremental scan. See OnlyChangedFiles.
	ImpactGraph     bool     // enable Tier 2.5 forward impact analysis
	MaxImpactHops   int      // maximum forward hops for impact analysis (0 = default 10)
	ScanType        string   // "source" (default), "binary", or "all"
	BinaryPaths     []string // explicit binary artifact paths to scan

	// OnlyChangedFiles tells engines that ChangedFiles is the complete list
	// of files to scan: everything else is either out of scope (diff mode,
	// which implies it) or served from the incremental cache. Engines that
	// analyze files independently then scan just those files (see
	// ChangedTargets); the others scan the tree and the orchestrator
	// filters their output.
	OnlyChangedFiles bool
	// IncludeVendored turns off the default exclusions (dependency and
	// build-output directories, minified bundles — see
	// DefaultExcludePatterns). ExcludePatterns still apply.
	IncludeVendored bool
	// IncludeTests makes findings in test, fixture, example and generated
	// files count toward the readiness score and the policy gates. They are
	// reported (marked testFile / generatedFile) either way.
	IncludeTests bool

	// Incremental scan options (Phase 9).
	Incremental bool   // enable incremental mode: skip unchanged files using cache
	CachePath   string // override default cache path; default: <TargetPath>/.oqs-scanner-cache.json
	NoCache     bool   // force full scan, ignore and do not update cache

	// Suppression options (Phase 13).
	NoSuppress bool // disable oqs:ignore and .oqs-ignore filtering (for audits)
	// IgnoreRepoSuppressions skips <TargetPath>/.oqs-ignore. That file is
	// supplied by the scanned repository and can hide every finding; a caller
	// that does not trust repository-supplied configuration sets this. Inline
	// oqs:ignore directives still apply unless NoSuppress is also set.
	IgnoreRepoSuppressions bool

	// SkipFiles are absolute paths of files this run writes its reports to
	// (--output and friends). Findings located in them, or in any file
	// recognised as one of this scanner's own reports, are dropped — see
	// FilterOwnReports.
	SkipFiles []string

	// TLS probe options (Phase: TLS Network Scan).
	TLSTargets     []string // host:port targets to probe (empty = skip tls-probe engine)
	TLSInsecure    bool     // skip manual certificate verification after capture
	TLSDenyPrivate bool     // reject RFC 1918 / loopback / link-local target IPs
	TLSTimeout     int      // per-target dial+handshake timeout in seconds (0 = default 10s)
	TLSCACert      string   // path to custom CA cert PEM for manual verification
	TLSDetectECH   bool     // opt-in: emit a DNS HTTPS RR query per host to detect ECH (leaks hostname to resolver)

	// Network kill-switch: disables all outbound calls across all network engines.
	// Equivalent to running in an air-gapped environment.
	NoNetwork bool // when true, all Tier5Network engines return nil findings immediately

	// CT log lookup options (Sprint 3).
	CTLookupTargets []string // hostnames to query CT logs for cert algorithm discovery
	CTLookupFromECH bool     // auto-query CT logs for hostnames found via ECH partial-inventory findings

	// SSH probe options (Sprint 4).
	SSHTargets     []string // host:port targets to probe SSH KEX advertisement (empty = skip ssh-probe)
	SSHTimeout     int      // per-target dial+KEXINIT timeout in seconds (0 = default 10s)
	SSHDenyPrivate bool     // reject RFC 1918 / loopback / link-local target IPs (--ssh-strict)

	// Deep-probe options (Sprint 7).
	// When DeepProbe is true, the tls-probe engine opens a second raw TCP
	// connection per target and probes DefaultProbeGroups individually using
	// hand-crafted ClientHellos. This reveals PQC group support that Go's
	// stdlib crypto/tls does not expose via CurveID (e.g. pure ML-KEM groups).
	DeepProbe bool // enable raw ClientHello deep-probe for PQC group detection

	// Group + sig-alg enumeration options (Sprint 8).
	// These flags are additive — any combination can be enabled.
	// --deep-probe (Sprint 7) is the fast 6-group path; the Sprint 8 flags add
	// richer enumeration over a larger group/sigalg universe.
	EnumerateGroups        bool // probe all 13 groups in fullEnumGroups individually (--enumerate-groups)
	EnumerateSigAlgs       bool // probe each sig alg in fullSigAlgList individually (--enumerate-sigalgs)
	DetectServerPreference bool // send all accepted groups at once; record server's chosen group (--detect-server-preference)

	// MaxProbesPerTarget caps the total number of TCP probe connections opened
	// per target across all passes (initial probe + deep-probe + enumeration).
	// 0 = unlimited. Default 30 guards against runaway probe counts when all
	// Sprint 8 flags are enabled simultaneously (worst case ~39 connections).
	MaxProbesPerTarget int

	// SkipTLS12Fallback disables the TLS 1.2 fallback probe (Sprint 9, Feature 3).
	// When false (the default), after a primary TLS 1.3 probe that detects PQC
	// key exchange, the engine runs a secondary TLS 1.2 handshake to detect
	// downgrade vulnerabilities. Set to true to suppress this extra connection.
	SkipTLS12Fallback bool

	// SkipDualCertProbe disables the dual-certificate check: after a TLS 1.3
	// handshake that presented a classical certificate, one raw ClientHello
	// offering only the ML-DSA signature schemes asks whether the server also
	// holds an ML-DSA certificate. Set to true to suppress that extra
	// connection (and the follow-up probes when the server says yes).
	SkipDualCertProbe bool

	// Verbose enables detailed progress logging to stderr. When false (the
	// default), enum pass progress is suppressed to avoid leaking inventory
	// counts (accepted groups, preferred codepoints) into CI logs.
	Verbose bool

	// Zeek log ingestion options (Sprint 5).
	ZeekSSLPath  string // path to ssl.log (TSV, JSON, or .gz); empty = skip zeek-log engine
	ZeekX509Path string // path to x509.log (TSV, JSON, or .gz); empty = skip when no ssl path either

	// Suricata log ingestion options (Sprint 6).
	SuricataEvePath string // path to eve.json (plain or .gz); empty = skip suricata-log engine
}

// Engine is the interface every scanner engine must implement.
type Engine interface {
	// Name returns the engine identifier (e.g. "cipherscope").
	Name() string

	// Tier returns the analysis depth tier.
	Tier() Tier

	// SupportedLanguages returns the set of languages this engine can scan.
	SupportedLanguages() []string

	// Available reports whether the engine binary is accessible.
	Available() bool

	// Version returns the engine version string. Subprocess engines probe
	// the binary via --version; embedded engines return a fixed string.
	// Returns "unknown" if the version cannot be determined.
	Version() string

	// Scan runs the engine and returns normalized findings.
	Scan(ctx context.Context, opts ScanOptions) ([]findings.UnifiedFinding, error)
}

// ProbeVersion runs `<binaryPath> --version` with a 15-second timeout, strips
// ANSI escape sequences, and returns the trimmed first line of stdout. Returns
// "unknown" on any failure or empty output. The 15s budget covers cold-start
// tools (semgrep loads its Python rule cache on first invocation, regularly
// >5s after install). Stderr is dropped; see ProbeVersionCombined.
func ProbeVersion(binaryPath string) string {
	return probeVersionOutput(context.Background(), binaryPath, false)
}

// ProbeVersionCombined is ProbeVersion with two differences used by engine
// listings (`engines list` / `doctor`): the timeout derives from parent (a
// shorter parent deadline wins), and stderr counts toward the version banner
// (some tools print their version there).
func ProbeVersionCombined(parent context.Context, binaryPath string) string {
	return probeVersionOutput(parent, binaryPath, true)
}

// versionCacheKey identifies one binary file. Size and mtime are part of
// the key so an engine replaced on disk mid-process (engines install or
// update) is probed again.
type versionCacheKey struct {
	path     string
	combined bool
	size     int64
	mtime    int64
}

// versionCache memoizes --version probes for the life of the process. A scan
// asks each engine for its version several times (cache validation, cache
// stamping, metadata); without this, a tool whose --version is slow pays
// that cost on every call.
var versionCache sync.Map // versionCacheKey -> string

// probeEnv quiets tool-specific network checks during a version probe.
// semgrep's --version otherwise contacts semgrep.dev to look for updates,
// which takes about 25s to give up when the host is unreachable (offline,
// air-gapped or proxied CI) and so blew through the 15s probe timeout on
// every call. Unknown variables are ignored by other tools.
var probeEnv = []string{
	"SEMGREP_ENABLE_VERSION_CHECK=0",
	"SEMGREP_SEND_METRICS=off",
}

func probeVersionOutput(parent context.Context, binaryPath string, combined bool) string {
	if binaryPath == "" {
		return "unknown"
	}
	key := versionCacheKey{path: binaryPath, combined: combined}
	if fi, err := os.Stat(binaryPath); err == nil {
		key.size, key.mtime = fi.Size(), fi.ModTime().UnixNano()
	}
	if v, ok := versionCache.Load(key); ok {
		return v.(string)
	}
	v := runVersionProbe(parent, binaryPath, combined)
	// A probe cut short by the caller's own deadline or cancellation says
	// nothing about the binary, so only cache results the probe settled.
	if parent.Err() == nil {
		versionCache.Store(key, v)
	}
	return v
}

// versionProbeArgs returns the arguments that make a binary print its
// version. Almost every tool takes --version; cryptodeps 1.x rejects it
// ("unknown flag", exit 2) and only has a `version` subcommand.
func versionProbeArgs(binaryPath string) []string {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(binaryPath)), ".exe")
	if name == "cryptodeps" {
		return []string{"version"}
	}
	return []string{"--version"}
}

func runVersionProbe(parent context.Context, binaryPath string, combined bool) string {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()

	var buf bytes.Buffer
	err := runRetrying(ctx, func() (*exec.Cmd, error) {
		buf.Reset()
		cmd := exec.CommandContext(ctx, binaryPath, versionProbeArgs(binaryPath)...)
		cmd.Env = append(os.Environ(), probeEnv...)
		cmd.Stdout = &buf
		if combined {
			cmd.Stderr = &buf
		}
		return cmd, nil
	})
	out := buf.Bytes()
	if err != nil {
		return "unknown"
	}
	clean := ansiEscapeRE.ReplaceAllString(string(out), "")
	line, _, _ := strings.Cut(strings.TrimSpace(clean), "\n")
	line = strings.TrimSpace(line)
	if line == "" {
		return "unknown"
	}
	return line
}
