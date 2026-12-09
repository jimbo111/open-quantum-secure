package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/ctlookup"
)

// validateScanPath rejects a --path value that does not exist or cannot be
// accessed BEFORE any engine is launched. Without this check a typo'd path
// in CI runs every engine against nothing, prints a wall of child-engine
// stderr, reports "No findings detected", and exits 0 — a green build on a
// path that was never scanned. The returned error surfaces as exit code 2
// (scan could not complete).
func validateScanPath(absPath string) error {
	info, err := os.Stat(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("scan path does not exist: %s", absPath)
		}
		return fmt.Errorf("scan path is not accessible: %s: %v", absPath, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("scan path is not a directory: %s", absPath)
	}
	return nil
}

// scaEngineNames are the Tier 3 SCA / supply-chain engines that produce
// dependency + SBOM inventory findings. astEngineNames are the source-AST
// engines. Used by printUnavailableEnginesNote to explain coverage gaps.
var (
	scaEngineNames = []string{"cryptodeps", "cdxgen", "syft", "cbomkit-theia"}
	astEngineNames = []string{"astgrep", "semgrep"}
)

// printUnavailableEnginesNote prints a single stderr note when some
// registered engines are not installed, so a scan that silently runs with a
// reduced engine set (e.g. zero SBOM findings on a repo full of go.mod /
// package.json files) tells the user WHY and how to fix it.
func printUnavailableEnginesNote(w io.Writer, all []engines.Engine) {
	available := make(map[string]bool, len(all))
	var missing []string
	for _, e := range all {
		if e.Available() {
			available[e.Name()] = true
		} else {
			missing = append(missing, e.Name())
		}
	}
	if len(missing) == 0 {
		return
	}

	anyAvailable := func(names []string) bool {
		for _, n := range names {
			if available[n] {
				return true
			}
		}
		return false
	}

	var gaps []string
	if !anyAvailable(astEngineNames) {
		gaps = append(gaps, "source AST analysis")
	}
	if !anyAvailable(scaEngineNames) {
		gaps = append(gaps, "dependency/SBOM inventory")
	}

	note := fmt.Sprintf("Note: %d engine(s) unavailable (%s) — run 'oqs-scanner engines doctor'.",
		len(missing), strings.Join(missing, ", "))
	if len(gaps) > 0 {
		note += " Missing coverage: " + strings.Join(gaps, ", ")
	}
	fmt.Fprintln(w, note)
}

// validateLifetimeAndProbeFlags runs the shared validation prologue that
// scanCmd and diffCmd both perform on data-lifetime + TLS probe flags.
// dataLifetimeYears < 0 is rejected. An explicit --data-lifetime-years 0
// (vs an unset flag) is also rejected — 0 has no defensible interpretation.
// --detect-server-preference requires --enumerate-groups or --deep-probe so
// there is an accepted-group list to test ordering against.
func validateLifetimeAndProbeFlags(cmd *cobra.Command, dataLifetimeYears int, tlsDetectPref, tlsEnumGroups, tlsDeepProbe bool) error {
	if dataLifetimeYears < 0 {
		return fmt.Errorf("--data-lifetime-years must be a positive integer (got %d); set a value > 0 reflecting actual data retention (e.g. --data-lifetime-years 10), or omit the flag to use --sector preset or the 10-year default", dataLifetimeYears)
	}
	if cmd.Flags().Changed("data-lifetime-years") && dataLifetimeYears == 0 {
		return fmt.Errorf("--data-lifetime-years 0 is not valid: no data has zero sensitivity in practice; set a positive value (e.g. --data-lifetime-years 10), or omit the flag to use --sector preset or the 10-year default")
	}
	if tlsDetectPref && !tlsEnumGroups && !tlsDeepProbe {
		return fmt.Errorf("--detect-server-preference requires --enumerate-groups or --deep-probe to build the accepted-group list first")
	}
	return nil
}

// maxImpactMaxHops bounds --impact-max-hops on the high side. DataFlowPath
// lengths in practice are <100; the propagator caps edges by min(path,
// maxHops); anything beyond 1000 is almost certainly a typo and slows
// blast-radius scoring without changing the result.
const maxImpactMaxHops = 1000

// validateImpactMaxHops rejects negative --impact-max-hops (which the
// propagator would silently coerce to its default of 10 — surprising the
// user) and clamps absurdly large values to maxImpactMaxHops so typos
// don't waste memory in result.ForwardEdges allocation.
//
// 0 is allowed: it means "use the propagator's internal default" and is
// the same as not passing the flag.
func validateImpactMaxHops(hops int) error {
	if hops < 0 {
		return fmt.Errorf("--impact-max-hops must be >= 0 (got %d); 0 selects the default (%d), or pass a positive value to override", hops, 10)
	}
	if hops > maxImpactMaxHops {
		return fmt.Errorf("--impact-max-hops %d exceeds the maximum %d; impact graphs deeper than %d hops are almost always a typo", hops, maxImpactMaxHops, maxImpactMaxHops)
	}
	return nil
}

// validateNetworkInputs runs the shared CT-lookup / SSH / Zeek / Suricata
// input validation. Each input has its own validator (ValidateHostname,
// validateSSHTarget, validateZeekLogPath, validateSuricataEvePath); this
// helper is the canonical sequencing of those checks shared by scanCmd and
// diffCmd.
func validateNetworkInputs(ctLookupTargets, sshTargets []string, zeekSSLPath, zeekX509Path, suricataEvePath string) error {
	for _, h := range ctLookupTargets {
		if err := ctlookup.ValidateHostname(h); err != nil {
			return fmt.Errorf("invalid --ct-lookup-targets value %q: %w", h, err)
		}
	}
	for _, t := range sshTargets {
		if err := validateSSHTarget(t); err != nil {
			return fmt.Errorf("invalid --ssh-targets value %q: %w", t, err)
		}
	}
	if err := validateZeekLogPath(zeekSSLPath); err != nil {
		return fmt.Errorf("invalid --zeek-ssl-log: %w", err)
	}
	if err := validateZeekLogPath(zeekX509Path); err != nil {
		return fmt.Errorf("invalid --zeek-x509-log: %w", err)
	}
	if err := validateSuricataEvePath(suricataEvePath); err != nil {
		return fmt.Errorf("invalid --suricata-eve: %w", err)
	}
	return nil
}

// validateEngineNames returns an error when any name in `names` is not the
// Name() of an engine known to `orch`. Without this check, a typo like
// `--engine cipherscop` silently filters the orchestrator's engine set down
// to zero and surfaces as a misleading "no scanner engines found — run
// 'oqs-scanner engines install --all'" message (the installed engines are
// fine; the user just typo'd a name).
//
// Empty `names` is a no-op — orchestrator treats it as "all available
// engines".
//
// Comparison is case-sensitive to match orchestrator.filterEngines (which
// uses a direct map lookup of `e.Name()`); engine names are all lowercase
// canonical (`cipherscope`, `tls-probe`, `binary-scanner`, ...).
func validateEngineNames(known []string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	knownSet := make(map[string]bool, len(known))
	for _, n := range known {
		knownSet[n] = true
	}
	var unknown []string
	for _, n := range names {
		if !knownSet[n] {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	return fmt.Errorf("unknown --engine value(s): %s\n\nAvailable engines: %s",
		strings.Join(unknown, ", "),
		strings.Join(known, ", "))
}

// sourceEngineNames are the engines that actually read application source
// code. The always-on embedded engines (config-scanner, keyfile,
// binary-scanner) and the SCA engines do not: with none of the engines below
// available, a tree full of RSA calls scans "clean".
var sourceEngineNames = []string{"astgrep", "semgrep", "cipherscope", "cryptoscan"}

// sourceFileExts are the extensions the source engines have rules for.
var sourceFileExts = map[string]bool{
	".py": true, ".go": true, ".java": true, ".kt": true, ".scala": true,
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".tsx": true, ".mts": true, ".cts": true,
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true, ".hpp": true,
	".cs": true, ".rs": true, ".rb": true, ".php": true, ".swift": true,
	".m": true, ".mm": true,
}

// Scan-scope flags, shared by scan and diff (see addScopeFlags).
var (
	includeTests    bool
	includeVendored bool
)

// addScopeFlags registers --include-tests and --include-vendored on cmd.
func addScopeFlags(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&includeTests, "include-tests", false,
		"Count findings in test, fixture, example and generated files toward the readiness score, --fail-on, policy and --compliance (default: they are reported and marked, but neither scored nor gated)")
	cmd.Flags().BoolVar(&includeVendored, "include-vendored", false,
		"Also scan dependency and build-output directories that are skipped by default: "+strings.Join(engines.DefaultExcludePatterns(), ", "))
}

// applyScopeFlags copies the scan-scope flags into opts.
func applyScopeFlags(opts *engines.ScanOptions) {
	opts.IncludeTests = includeTests
	opts.IncludeVendored = includeVendored
}

// sourceProbeMaxEntries bounds the directory walk in firstSourceFile so the
// pre-scan check stays negligible on huge trees.
const sourceProbeMaxEntries = 50000

// hasSourceEngine reports whether any selected engine analyzes source code.
func hasSourceEngine(selected []engines.Engine) bool {
	for _, e := range selected {
		for _, n := range sourceEngineNames {
			if e.Name() == n {
				return true
			}
		}
	}
	return false
}

// firstSourceFile returns the path (relative to root) of the first source
// file found, or "" when there is none. When changedFiles is non-nil (diff
// mode) only those paths are considered. The walk skips hidden and dependency
// directories and gives up after sourceProbeMaxEntries entries.
func firstSourceFile(root string, changedFiles []string) string {
	if changedFiles != nil {
		for _, f := range changedFiles {
			if sourceFileExts[strings.ToLower(filepath.Ext(f))] {
				return f
			}
		}
		return ""
	}
	found := ""
	seen := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		seen++
		if seen > sourceProbeMaxEntries {
			return filepath.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || engines.IsDefaultExcludedDir(name)) {
				return filepath.SkipDir
			}
			return nil
		}
		if sourceFileExts[strings.ToLower(filepath.Ext(name))] {
			if rel, relErr := filepath.Rel(root, path); relErr == nil {
				found = rel
			} else {
				found = path
			}
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// errNoSourceEngine is returned under --require-source-engine when source
// files are present but no engine that reads source code is available. It
// maps to exit code 2: the scan cannot answer the question it was asked.
var errNoSourceEngine = errors.New("no source-code engine available (ast-grep, semgrep, cipherscope or cryptoscan) but source files are present; install one (see 'oqs-scanner engines doctor') or drop --require-source-engine")

// noSourceEngineSummary is the one-line verdict used when a scan found
// nothing but never looked at the source code.
const noSourceEngineSummary = "No findings, but source code was NOT analyzed (install ast-grep/semgrep)"

// warnIfNoSourceEngine reports whether the scan has a source-coverage gap:
// source files exist under root (or among changedFiles in diff mode) while
// none of the selected engines reads source code. When it does, a prominent
// warning naming an example file and the fix goes to w.
//
// The previous check treated every engine other than config-scanner and
// binary-scanner as a source engine, so the always-on keyfile engine (and the
// network engines) silenced it: a bare `go install` scanning Python full of
// RSA printed "No findings detected" and exited 0 without a word.
func warnIfNoSourceEngine(w io.Writer, selected []engines.Engine, root string, changedFiles []string) bool {
	if hasSourceEngine(selected) {
		return false
	}
	example := firstSourceFile(root, changedFiles)
	if example == "" {
		return false
	}
	fmt.Fprintf(w, "\nWARNING: SOURCE CODE WILL NOT BE ANALYZED.\n")
	fmt.Fprintf(w, "  Source files are present (e.g. %s) but no source-code engine is available;\n", example)
	fmt.Fprintf(w, "  only config files, key/certificate files and dependency manifests are inspected.\n")
	fmt.Fprintf(w, "  Crypto API calls (RSA/ECDSA key generation, hashing, TLS setup, ...) will be missed.\n")
	fmt.Fprintf(w, "  Fix: install ast-grep and/or semgrep, then re-run:\n")
	fmt.Fprintf(w, "    oqs-scanner engines install astgrep    # checksum-verified upstream ast-grep release\n")
	fmt.Fprintf(w, "    cargo install ast-grep --locked    # or: npm install -g @ast-grep/cli, brew install ast-grep\n")
	fmt.Fprintf(w, "    pip install semgrep                # or: pipx install semgrep, brew install semgrep\n")
	fmt.Fprintf(w, "  Check with: oqs-scanner engines doctor. Use --require-source-engine to fail instead of warn.\n\n")
	return true
}

// scanModeFor maps --quick onto the orchestrator's scan mode. Quick mode runs
// only Tier 1 engines and never builds the impact graph, whatever
// --impact-graph says.
func scanModeFor(quick, impactGraph bool) (engines.ScanMode, bool) {
	if quick {
		return engines.ModeQuick, false
	}
	return engines.ModeFull, impactGraph
}

// resolveTargetPath merges the optional positional [path] argument with the
// --path flag (default "."). Giving both is only accepted when they agree.
func resolveTargetPath(cmd *cobra.Command, flagValue string, args []string) (string, error) {
	if len(args) == 0 {
		if flagValue == "" {
			return ".", nil
		}
		return flagValue, nil
	}
	if cmd.Flags().Changed("path") && filepath.Clean(flagValue) != filepath.Clean(args[0]) {
		return "", fmt.Errorf("path given twice: positional %q and --path %q; use one", args[0], flagValue)
	}
	return args[0], nil
}

// writeNoSourceEngineSummary replaces the table writer's "No findings
// detected" verdict when nothing was found only because no engine read the
// source code. Goes to outputFile when set, stdout otherwise.
func writeNoSourceEngineSummary(outputFile string, target string, engineNames []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", noSourceEngineSummary)
	fmt.Fprintf(&b, "Target: %s\n", target)
	if len(engineNames) > 0 {
		fmt.Fprintf(&b, "Scanned with: %s\n", strings.Join(engineNames, ", "))
	}
	fmt.Fprintf(&b, "Tip: run 'oqs-scanner engines doctor' to see which engines are missing and how to install them.\n")
	if outputFile == "" {
		_, err := io.WriteString(os.Stdout, b.String())
		return err
	}
	if err := os.WriteFile(outputFile, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	return nil
}

// networkProbeFlagVars holds pointers to the variables bound by
// addNetworkProbeFlags. Both scanCmd and diffCmd declare these same
// locals; passing pointers via this struct keeps the helper a single
// source of truth for flag names + help text without forcing a wider
// refactor of how the RunE bodies access the values.
type networkProbeFlagVars struct {
	// TLS probe (Sprint 1+2+7+8+9)
	TLSTargets        *[]string
	TLSInsecure       *bool
	TLSStrict         *bool
	TLSDetectECH      *bool
	TLSDeepProbe      *bool
	TLSEnumGroups     *bool
	TLSEnumSigAlgs    *bool
	TLSDetectPref     *bool
	TLSMaxProbes      *int
	SkipTLS12Fallback *bool
	SkipDualCertProbe *bool
	Verbose           *bool
	// CT log lookup (Sprint 3)
	CTLookupTargets *[]string
	CTLookupFromECH *bool
	NoNetwork       *bool
	// SSH probe (Sprint 4)
	SSHTargets *[]string
	SSHStrict  *bool
	// Zeek log ingestion (Sprint 5)
	ZeekSSLPath  *string
	ZeekX509Path *string
	// Suricata log ingestion (Sprint 6)
	SuricataEvePath *string
}

// addNetworkProbeFlags registers all network-engine probe flags on cmd.
// Single source of truth for flag names, defaults, and help text — the
// scan and diff subcommands call this with their respective local-var
// pointers so a help-text fix lands in both places automatically.
//
// Adding a new network engine flag requires:
//  1. A field on networkProbeFlagVars
//  2. A registration here
//  3. Local declarations in scanCmd and diffCmd to back the pointer
func addNetworkProbeFlags(cmd *cobra.Command, v networkProbeFlagVars) {
	// TLS probe
	cmd.Flags().StringSliceVar(v.TLSTargets, "tls-targets", nil, "TLS endpoints to probe for quantum-vulnerable crypto (comma-separated host:port)")
	cmd.Flags().BoolVar(v.TLSInsecure, "tls-insecure", false, "Skip TLS certificate verification when probing (use for self-signed certs)")
	cmd.Flags().BoolVar(v.TLSStrict, "tls-strict", true, "Deny TLS probe connections to private/loopback IPs (use --tls-strict=false to allow)")
	cmd.Flags().BoolVar(v.TLSDetectECH, "detect-ech", false, "Opt-in: probe each TLS target for Encrypted Client Hello via a DNS HTTPS RR query. Off by default because the query leaks the scanned hostname to the resolver. Under --tls-strict, the query is skipped entirely when the system resolver is private (no bypass to public 1.1.1.1/8.8.8.8).")
	cmd.Flags().BoolVar(v.TLSDeepProbe, "deep-probe", false, "After TLS handshake, probe PQC group codepoints via raw ClientHellos (requires --tls-targets)")
	cmd.Flags().BoolVar(v.TLSEnumGroups, "enumerate-groups", false, "Probe all 13 TLS SupportedGroup codepoints individually to build a full acceptance list (requires --tls-targets; implies --deep-probe level of detail)")
	cmd.Flags().BoolVar(v.TLSEnumSigAlgs, "enumerate-sigalgs", false, "Probe each TLS SignatureScheme codepoint individually to detect server-supported sig algs (requires --tls-targets)")
	cmd.Flags().BoolVar(v.TLSDetectPref, "detect-server-preference", false, "Offer all accepted groups simultaneously to detect the server's preferred group (requires --tls-targets and --enumerate-groups or --deep-probe)")
	cmd.Flags().IntVar(v.TLSMaxProbes, "max-probes-per-target", 0, "Max TCP connections per TLS target across all probe passes (0 = default 30; set higher to allow exhaustive enumeration)")
	cmd.Flags().BoolVar(v.SkipTLS12Fallback, "skip-tls12-fallback", false, "Skip the TLS 1.2 fallback probe for PQC-capable targets (by default the probe runs to detect downgrade vulnerability)")
	cmd.Flags().BoolVar(v.SkipDualCertProbe, "skip-dual-cert-probe", false, "Skip the check for an ML-DSA certificate held alongside the classical one on TLS 1.3 targets (by default one extra connection per target)")
	cmd.Flags().BoolVar(v.Verbose, "verbose", false, "More detail on stderr: TLS enumeration passes and, for scan, per-engine timings with raw and kept finding counts, pipeline stage timings and the suppression count")

	// CT log lookup (Sprint 3)
	cmd.Flags().StringSliceVar(v.CTLookupTargets, "ct-lookup-targets", nil, "Hostnames to query CT logs for cert algorithm discovery (comma-separated)")
	cmd.Flags().BoolVar(v.CTLookupFromECH, "ct-lookup-from-ech", false, "Auto-query CT logs for ECH-enabled findings detected by the TLS probe")
	cmd.Flags().BoolVar(v.NoNetwork, "offline", false, "Disable all outbound network calls (TLS/SSH probes and CT lookup)")
	// --no-network is the old spelling of --offline: still accepted, hidden
	// from --help, and reported as deprecated when used.
	cmd.Flags().BoolVar(v.NoNetwork, "no-network", false, "Deprecated alias for --offline")
	_ = cmd.Flags().MarkDeprecated("no-network", "use --offline")

	// SSH probe (Sprint 4)
	cmd.Flags().StringSliceVar(v.SSHTargets, "ssh-targets", nil, "SSH endpoints to probe for quantum-vulnerable KEX methods (comma-separated host:port)")
	cmd.Flags().BoolVar(v.SSHStrict, "ssh-strict", false, "Deny SSH probe connections to private/loopback IPs (SSRF guard; analogous to --tls-strict)")

	// Zeek log ingestion (Sprint 5)
	cmd.Flags().StringVar(v.ZeekSSLPath, "zeek-ssl-log", "", "Path to Zeek ssl.log (TSV, JSON, or .gz) for passive TLS PQC inventory")
	cmd.Flags().StringVar(v.ZeekX509Path, "zeek-x509-log", "", "Path to Zeek x509.log (TSV, JSON, or .gz) for passive certificate PQC inventory")

	// Suricata log ingestion (Sprint 6)
	cmd.Flags().StringVar(v.SuricataEvePath, "suricata-eve", "", "Path to Suricata eve.json (plain or .gz) for passive TLS PQC inventory")
}

// addPolicyFileFlag registers --policy on cmd (scan, diff and check).
func addPolicyFileFlag(cmd *cobra.Command, policyFile *string) {
	cmd.Flags().StringVar(policyFile, "policy", "",
		"Policy file to enforce: a local YAML file with the keys of the config's policy section at the top level "+
			"(failOn, blockedAlgorithms, rules, ...). Replaces the policy of .oqs-scanner.yaml and still applies with --no-config")
}

// applyPolicyFile loads the --policy file, when one was given, and makes
// it the policy of cfg in place of whatever the repository or global
// config set. Only local files are read; the policy is strictly decoded
// and validated before the scan starts.
func applyPolicyFile(cfg *config.Config, policyFile string) error {
	if policyFile == "" {
		return nil
	}
	if strings.Contains(policyFile, "://") {
		return fmt.Errorf("--policy: %q is not a local file; download the policy first (URLs are not fetched)", policyFile)
	}
	pc, err := config.LoadPolicyFile(policyFile)
	if err != nil {
		return fmt.Errorf("--policy: %w", err)
	}
	cfg.Policy = pc
	return nil
}

// policySkipFiles lists the --policy file as an absolute path for
// ScanOptions.SkipFiles: a policy inside the scanned tree names the
// algorithms it forbids and must not be reported for it.
func policySkipFiles(policyFile string) []string {
	if policyFile == "" {
		return nil
	}
	abs, err := filepath.Abs(policyFile)
	if err != nil {
		return nil
	}
	return []string{abs}
}
