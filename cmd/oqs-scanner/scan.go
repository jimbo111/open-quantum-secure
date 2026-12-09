// scan.go implements the `scan` subcommand and its network-input validators.

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/api"
	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/ctlookup"
	"github.com/jimbo111/open-quantum-secure/pkg/gitutil"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func scanCmd() *cobra.Command {
	var (
		targetPath        string
		format            string
		timeout           int
		maxFileMB         int
		engineNames       []string
		failOn            string
		minAgility        int
		outputFile        string
		excludePatterns   []string
		noConfig          bool
		policyFile        string
		quick             bool
		requireSourceEng  bool
		uploadFlag        bool
		apiKeyFlag        string
		impactGraph       bool
		impactMaxHops     int
		scanType          string
		binaryPaths       []string
		incremental       bool
		cachePath         string
		noCache           bool
		remoteCache       bool
		remoteCacheBranch string
		complianceFlags   []string
		ciMode            string
		webhookURL        string
		dataLifetimeYears int
		signCBOM          bool
		tlsTargets        []string
		tlsInsecure       bool
		tlsStrict         bool
		tlsDetectECH      bool
		tlsDeepProbe      bool
		tlsEnumGroups     bool
		tlsEnumSigAlgs    bool
		tlsDetectPref     bool
		tlsMaxProbes      int
		verbose           bool
		sector            string
		ctLookupTargets   []string
		ctLookupFromECH   bool
		noNetwork         bool
		sshTargets        []string
		sshStrict         bool
		skipTLS12Fallback bool
		skipDualCertProbe bool
		zeekSSLPath       string
		zeekX509Path      string
		suricataEvePath   string
		ci                ciFlagVars
	)

	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan a directory for cryptographic usage",
		Long: `Scan a directory for cryptographic usage and assess quantum readiness.

The directory defaults to the current one; give it as an argument or --path.

Examples:
  oqs-scanner scan                        # scan the current directory
  oqs-scanner scan ./services/api         # scan a specific directory
  oqs-scanner scan --quick                # fast pass: pattern/AST engines only
  oqs-scanner scan --require-source-engine --fail-on high   # CI gate
  oqs-scanner scan --path . --data-lifetime-years 30        # healthcare data
  oqs-scanner scan --format sarif --output oqs.sarif --output-format json=oqs.json
                                          # one scan, several reports
  oqs-scanner scan --baseline main.json --fail-on high      # fail on new findings only
  oqs-scanner scan --no-config --policy org-policy.yaml     # enforce a central policy file

--quick runs only the Tier 1 pattern/AST engines (ast-grep, cipherscope,
cryptoscan, config and key-file scanners) and skips taint analysis, SBOM
engines, binary scanning and the impact graph. Use it for a first look or a
pre-commit hook; run a full scan before relying on the result.

Source code is only analyzed when a source engine (ast-grep, semgrep,
cipherscope or cryptoscan) is installed. Without one the scan warns loudly;
--require-source-engine turns that warning into exit code 2.`,
		Args:    cobra.MaximumNArgs(1),
		PreRunE: preflightScanFlags,
		RunE: func(cmd *cobra.Command, args []string) error {
			progress := progressWriter(cmd)
			var pathErr error
			targetPath, pathErr = resolveTargetPath(cmd, targetPath, args)
			if pathErr != nil {
				return pathErr
			}
			if err := validateLifetimeAndProbeFlags(cmd, dataLifetimeYears, tlsDetectPref, tlsEnumGroups, tlsDeepProbe); err != nil {
				return err
			}
			if err := validateImpactMaxHops(impactMaxHops); err != nil {
				return err
			}
			if quick && cmd.Flags().Changed("scan-type") && scanType != "source" {
				return fmt.Errorf("--quick runs only the Tier 1 source/config engines and cannot be combined with --scan-type %s", scanType)
			}

			absPath, err := filepath.Abs(targetPath)
			if err != nil {
				return fmt.Errorf("resolve path: %w", err)
			}
			// Fail fast on a missing/inaccessible --path (exit 2) instead of
			// launching engines against nothing and exiting 0 with a green build.
			if err := validateScanPath(absPath); err != nil {
				return err
			}

			// Load config file — missing file is not an error.
			// --no-config skips config loading (use in CI to prevent untrusted repos
			// from disabling policy enforcement via a checked-in .oqs-scanner.yaml).
			var cfg config.Config
			if !noConfig {
				var err error
				cfg, err = config.Load(absPath)
				if err != nil {
					return fmt.Errorf("load config: %w", err)
				}
			}

			// --policy replaces the repository's policy with a centrally
			// supplied one, and applies with --no-config too.
			if err := applyPolicyFile(&cfg, policyFile); err != nil {
				return err
			}

			// Apply config file as defaults; CLI flags override when explicitly set.
			applyCommonConfigFallbacks(cmd, cfg, &format, &timeout, &maxFileMB, &engineNames, &excludePatterns, &failOn)
			if cmd.Flags().Changed("min-agility") {
				if minAgility < 0 || minAgility > 100 {
					return fmt.Errorf("--min-agility must be in [0, 100] (got %d)", minAgility)
				}
				cfg.Policy.MinAgility = minAgility
			}
			if err := validateFailOn(failOn); err != nil {
				return err
			}
			if err := validateTimeout(timeout); err != nil {
				return err
			}
			warnDisplayFlagsIgnored(cmd, os.Stderr, format)
			complianceFlags = expandComplianceAll(complianceFlags)
			if err := validateComplianceFlags(complianceFlags); err != nil {
				return err
			}
			if err := validateCIMode(ciMode); err != nil {
				return err
			}
			if _, ok := output.LookupWriter(format); !ok {
				return fmt.Errorf("unknown format: %s (supported: %v)", format, output.SupportedFormats())
			}
			extraOutputs, err := parseExtraOutputs(ci.extraOutputs)
			if err != nil {
				return err
			}
			if err := checkOutputCollision(outputFile, extraOutputs); err != nil {
				return err
			}
			scanBaseline, err := loadBaseline(ci.baselinePath)
			if err != nil {
				return err
			}

			// Apply config fallback for scan-type
			if !cmd.Flags().Changed("scan-type") && cfg.Scan.ScanType != "" {
				scanType = cfg.Scan.ScanType
			}

			// Validate --scan-type value
			if scanType != "" {
				valid := map[string]bool{"source": true, "binary": true, "all": true}
				if !valid[scanType] {
					return fmt.Errorf("--scan-type must be one of: source, binary, all")
				}
			}

			// Apply config fallback for remote cache.
			if !cmd.Flags().Changed("remote-cache") && cfg.Cache.Remote {
				remoteCache = true
			}
			if !cmd.Flags().Changed("remote-cache-branch") && cfg.Cache.RemoteBranch != "" {
				remoteCacheBranch = cfg.Cache.RemoteBranch
			}

			// Cache platform availability and project info once for the entire command.
			platformAvailable := isPlatformAvailable(cfg)
			projInfo, _ := gitutil.InferProject(cmdContext(cmd), absPath)

			// --remote-cache requires --incremental. Auto-enable with a warning.
			if remoteCache && !incremental {
				fmt.Fprintf(os.Stderr, "WARNING: --remote-cache requires incremental mode — enabling --incremental automatically.\n")
				incremental = true
			}

			// Apply config fallbacks for TLS probe (global config only).
			if !cmd.Flags().Changed("tls-targets") && len(cfg.TLS.Targets) > 0 {
				tlsTargets = cfg.TLS.Targets
			}
			if !cmd.Flags().Changed("tls-insecure") && cfg.TLS.Insecure {
				tlsInsecure = true
			}
			// Tristate resolution: precedence is CLI > config > hardcoded
			// default (true). cfg.TLS.Strict is *bool — nil means "config
			// didn't mention it" (keep default); non-nil means user
			// explicitly chose true OR false in YAML. Previously this used
			// the OR-up `&& cfg.TLS.Strict` pattern which could only flip
			// false→true, so `tls.strict: false` in YAML was ignored.
			if !cmd.Flags().Changed("tls-strict") && cfg.TLS.Strict != nil {
				tlsStrict = *cfg.TLS.Strict
			}

			// --deep-probe requires at least one TLS target; fail early so the
			// user gets a clear message instead of a no-op scan.
			if tlsDeepProbe && len(tlsTargets) == 0 {
				return fmt.Errorf("--deep-probe requires --tls-targets (no TLS targets provided)")
			}

			// Resolve HNDL shelf-life for Mosca inequality.
			// --data-lifetime-years is the single source of truth for both QRS penalty
			// multiplier and HNDL shelf life. --sector provides a preset when
			// --data-lifetime-years is not explicitly set by the caller.
			// Precedence: --data-lifetime-years (explicit) > --sector > default (10 years).
			hndlShelfLife := dataLifetimeYears
			if hndlShelfLife <= 0 && sector != "" {
				hndlShelfLife = quantum.WarnOnUnknownSector(sector, os.Stderr)
			}
			if hndlShelfLife <= 0 {
				hndlShelfLife = quantum.DefaultSectorShelfLifeYears
			}
			if cmd.Flags().Changed("data-lifetime-years") || sector != "" {
				surplus := quantum.ComputeHNDLSurplus(hndlShelfLife, 0, 0)
				level := quantum.HNDLLevelFromSurplus(surplus)
				fmt.Fprintf(progress, "HNDL sensitivity: %d years (Mosca surplus: %+d, level: %s)\n",
					hndlShelfLife, surplus, level)
			}

			if err := validateNetworkInputs(ctLookupTargets, sshTargets, zeekSSLPath, zeekX509Path, suricataEvePath); err != nil {
				return err
			}

			orch, err := buildOrchestratorWithProgress(absPath, progress)
			if err != nil {
				return err
			}

			// Reject typos in --engine BEFORE the orchestrator filter
			// silently reduces the engine set to 0 (which would then
			// surface as the misleading "no scanner engines found" error).
			knownEngineNames := allEngineNames(orch)
			if err := validateEngineNames(knownEngineNames, engineNames); err != nil {
				return err
			}

			ctx := cmdContext(cmd)
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
				defer cancel()
			}

			tlsTimeout := cfg.TLS.Timeout
			if tlsTimeout == 0 {
				tlsTimeout = 10
			}

			// --quick: Tier 1 engines only, no impact graph. The orchestrator
			// has always supported ModeQuick; it just was not reachable.
			var scanMode engines.ScanMode
			scanMode, impactGraph = scanModeFor(quick, impactGraph)

			opts := engines.ScanOptions{
				TargetPath:             absPath,
				Mode:                   scanMode,
				Timeout:                timeout,
				MaxFileMB:              maxFileMB,
				EngineNames:            engineNames,
				ExcludePatterns:        excludePatterns,
				ImpactGraph:            impactGraph,
				MaxImpactHops:          impactMaxHops,
				ScanType:               scanType,
				BinaryPaths:            binaryPaths,
				Incremental:            incremental,
				CachePath:              cachePath,
				NoCache:                noCache,
				TLSTargets:             tlsTargets,
				TLSInsecure:            tlsInsecure,
				TLSDenyPrivate:         tlsStrict,
				TLSDetectECH:           tlsDetectECH,
				TLSTimeout:             tlsTimeout,
				TLSCACert:              cfg.TLS.CACert,
				DeepProbe:              tlsDeepProbe,
				EnumerateGroups:        tlsEnumGroups,
				EnumerateSigAlgs:       tlsEnumSigAlgs,
				DetectServerPreference: tlsDetectPref,
				MaxProbesPerTarget:     tlsMaxProbes,
				SkipTLS12Fallback:      skipTLS12Fallback,
				SkipDualCertProbe:      skipDualCertProbe,
				Verbose:                verbose,
				NoNetwork:              noNetwork,
				CTLookupTargets:        ctLookupTargets,
				CTLookupFromECH:        ctLookupFromECH,
				SSHTargets:             sshTargets,
				SSHDenyPrivate:         sshStrict,
				ZeekSSLPath:            zeekSSLPath,
				ZeekX509Path:           zeekX509Path,
				SuricataEvePath:        suricataEvePath,
				SkipFiles:              append(reportSkipFiles(outputFile, extraOutputs, ci.baselinePath), policySkipFiles(policyFile)...),
			}
			// --no-config means "do not trust repo-supplied scanner settings";
			// that covers a checked-in .oqs-ignore as much as .oqs-scanner.yaml.
			applyNoConfigSuppressionPolicy(&opts, noConfig)

			if incremental && noCache {
				fmt.Fprintf(os.Stderr, "WARNING: --no-cache overrides --incremental, performing full scan.\n")
			} else if incremental {
				fmt.Fprintf(progress, "Incremental mode enabled — unchanged files reuse cached findings.\n")
			}

			applyScopeFlags(&opts)

			// Show which engines will actually be used (mirrors Scan's filtering)
			selected := orch.EffectiveEngines(opts)
			if len(selected) == 0 {
				return fmt.Errorf("no scanner engines found — run 'oqs-scanner engines install --all' or ensure binaries are in PATH")
			}
			// An explicit --engine list or a binary-only scan is a deliberate
			// choice not to read source; everything else must say so loudly.
			sourceNotAnalyzed := false
			if len(engineNames) == 0 && scanType != "binary" {
				sourceNotAnalyzed = warnIfNoSourceEngine(os.Stderr, selected, absPath, nil)
			}
			if sourceNotAnalyzed && requireSourceEng {
				return errNoSourceEngine
			}

			modeLabel := ""
			if quick {
				modeLabel = " (quick mode: Tier 1 engines only, no impact graph)"
			}
			fmt.Fprintf(progress, "Scanning %s with %d engine(s)%s...\n", absPath, len(selected), modeLabel)
			for _, e := range selected {
				fmt.Fprintf(progress, "  • %s (tier %s, %s)\n", e.Name(), tierLabel(e.Tier()), strings.Join(e.SupportedLanguages(), ", "))
			}
			printUnavailableEnginesNote(progress, orch.Engines())

			// Remote cache pre-scan: download cache if authenticated and enabled.
			var (
				evHash           string
				rcProject        string
				rcBranch         string
				rcLocalCachePath string
				rcClient         *api.Client
			)
			if remoteCache && !noCache {
				if !platformAvailable {
					fmt.Fprintf(os.Stderr, "WARNING: --remote-cache requires a configured platform endpoint. Skipping remote cache.\n")
				} else if isAuthenticated(ctx, cfg, apiKeyFlag) {
					evHash = engineVersionsHash(selected)
					rcProject = resolveProjectFromInfo(cfg.Upload.Project, projInfo, absPath)
					rcBranch = resolveRemoteBranchFromInfo(remoteCacheBranch, cfg.Cache.RemoteBranch, projInfo)
					rcLocalCachePath = resolveCachePath(cachePath, absPath)
					var clientErr error
					rcClient, clientErr = newAPIClient(cfg, apiKeyFlag)
					if clientErr != nil {
						fmt.Fprintf(os.Stderr, "WARNING: remote cache disabled: %v\n", clientErr)
					} else {
						performRemoteCacheDownload(ctx, rcClient, rcProject, rcBranch, evHash, rcLocalCachePath)
					}
				}
			}

			scanStart := time.Now()
			results, impactResult, scanMetrics, err := orch.ScanWithMetrics(ctx, opts)
			scanDuration := time.Since(scanStart)
			if err != nil {
				return scanFailure(err, timeout)
			}
			var usedEngineNames []string
			for _, e := range selected {
				usedEngineNames = append(usedEngineNames, e.Name())
			}

			fmt.Fprintf(progress, "Scan completed in %s — %d findings\n", scanDuration.Round(time.Millisecond), len(results))
			if verbose {
				printVerboseMetrics(os.Stderr, scanMetrics, results)
			}
			if sourceNotAnalyzed {
				fmt.Fprintf(os.Stderr, "NOTE: source code was NOT analyzed — no source engine available (install ast-grep/semgrep; see 'oqs-scanner engines doctor').\n")
			}

			// Data lifetime: log and compute multiplier before building the result.
			lifetimeMult := quantum.DataLifetimeMultiplier(dataLifetimeYears)
			if dataLifetimeYears > 0 {
				fmt.Fprintf(progress, "Data lifetime: %d years (QRS multiplier: %.2f)\n", dataLifetimeYears, lifetimeMult)
			}

			scanResult := output.BuildResult(version, absPath, usedEngineNames, results,
				append(identityOptions(cmd, absPath, scanBaseline, failOn),
					output.WithDuration(scanDuration),
					output.WithImpactResult(impactResult),
					output.WithLifetimeMultiplier(lifetimeMult),
				)...,
			)

			markPartialQRS(&scanResult, sourceNotAnalyzed)
			configureTableWriter(cmd, absPath, len(complianceFlags) > 0, scanMetrics)

			// Evaluate policy and compliance before writing, so the reports
			// record the verdicts that gate this run. With --baseline only
			// the new findings are evaluated. Printing and the exit code
			// follow once the reports are written.
			gated, gatedResult := gatedView(results, scanResult)
			gates := computeGates(ciMode, cfg, failOn, complianceFlags, results, gated, gatedResult)
			gates.attach(&scanResult)

			if sourceNotAnalyzed && len(results) == 0 && format == "table" {
				// "No findings detected" would be a false all-clear here.
				if err := writeNoSourceEngineSummary(outputFile, absPath, usedEngineNames); err != nil {
					return err
				}
			} else if err := writeOutput(cmd, format, outputFile, scanResult, signCBOM); err != nil {
				return err
			}
			if err := writeExtraOutputs(cmd, extraOutputs, scanResult, signCBOM); err != nil {
				return err
			}
			printBaselineSummary(os.Stderr, scanResult)
			emitGitHubAnnotations(os.Stderr, scanResult, ciMode, format, outputFile)

			// Remote cache post-scan: upload updated cache (non-fatal).
			if remoteCache && !noCache && rcClient != nil {
				performRemoteCacheUpload(ctx, rcClient, rcProject, rcBranch, evHash, rcLocalCachePath)
			}

			// Auto-save scan record to local history (lightweight, non-fatal).
			scanStore := newScanStore(cfg, apiKeyFlag)
			projectName := resolveProjectFromInfo(cfg.Upload.Project, projInfo, absPath)
			record := buildScanRecordFromInfo(scanResult, projInfo, scanDuration, dataLifetimeYears)
			record.ScanMode = historyScanMode(quick, incremental && !noCache)
			if saveErr := scanStore.SaveScan(ctx, projectName, record); saveErr != nil {
				fmt.Fprintf(os.Stderr, "WARNING: failed to save scan history: %s\n", saveErr)
			}

			// Compute compliance violations count for webhook (before ci-mode switch).
			complianceViolationCount := 0
			for _, fwID := range complianceFlags {
				if fw, ok := compliance.Get(fwID); ok {
					complianceViolationCount += len(compliance.EvaluateScoped(fw, results, complianceInputs(results)))
				}
			}

			// Webhook: POST scan results with compliance data (non-fatal).
			if webhookURL != "" {
				wPayload := buildWebhookPayload(
					scanResult,
					projectName,
					resolveRemoteBranchFromInfo("", cfg.Cache.RemoteBranch, projInfo),
					historyScanMode(quick, incremental && !noCache),
					complianceViolationCount,
					strings.Join(complianceFlags, ","),
				)
				sendWebhook(webhookURL, wPayload)
			}

			// Upload CBOM to platform if requested.
			shouldUpload := uploadFlag || cfg.Upload.AutoUpload
			if shouldUpload {
				if platformAvailable {
					if uploadErr := performUploadWithInfo(ctx, cfg, apiKeyFlag, absPath, projInfo, scanResult); uploadErr != nil {
						fmt.Fprintf(os.Stderr, "Upload failed: %s\n", uploadErr)
						// Non-fatal — scan succeeded, upload is optional.
					}
				} else {
					if saveErr := saveLocalCBOMFromResult(scanResult, projectName); saveErr != nil {
						fmt.Fprintf(os.Stderr, "Local CBOM save failed: %s\n", saveErr)
					}
				}
			}

			// Print the verdicts computed above and gate on them. Compliance
			// violations are always printed, even if the policy also fails
			// (both produce exit code 1).
			return gates.report(os.Stderr)
		},
	}

	cmd.Flags().StringVar(&targetPath, "path", ".", "Directory to scan; may also be given as the [path] argument")
	cmd.Flags().BoolVar(&quick, "quick", false, "Quick mode: run only Tier 1 pattern/AST engines and skip taint, SBOM, binary engines and the impact graph")
	cmd.Flags().BoolVar(&requireSourceEng, "require-source-engine", false, "Exit 2 when source files are present but no source-code engine (ast-grep, semgrep, cipherscope, cryptoscan) is available")
	cmd.Flags().StringVar(&format, "format", "table", "Output format: "+output.FormatHelp())
	addCIFlags(cmd, &ci)
	addScopeFlags(cmd)
	addDisplayFlags(cmd)
	cmd.Flags().IntVar(&timeout, "timeout", 300, "Scan timeout in seconds (0 = no timeout)")
	cmd.Flags().IntVar(&maxFileMB, "max-file-mb", 50, "Skip files larger than this (MB)")
	cmd.Flags().StringSliceVar(&engineNames, "engine", nil, "Engines to use (default: all available; semgrep only when named). Example: --engine cipherscope,cryptoscan")
	cmd.Flags().IntVar(&minAgility, "min-agility", 0, "Exit with code 1 if the crypto-agility score (0-100, see the agility section of the report) is below this value; 0 disables the check")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with code 1 if any finding is at or above this severity (critical, high, medium, low)")
	cmd.Flags().StringVar(&outputFile, "output", "", "Write output to file instead of stdout (see --output-format for additional reports from the same scan)")
	cmd.Flags().StringSliceVar(&excludePatterns, "exclude", nil, "Glob patterns to exclude from scan (comma-separated)")
	cmd.Flags().BoolVar(&noConfig, "no-config", false, "Skip loading .oqs-scanner.yaml config (use in CI to prevent policy bypass)")
	addPolicyFileFlag(cmd, &policyFile)
	cmd.Flags().BoolVar(&uploadFlag, "upload", false, "Upload CBOM to OQS platform after scan")
	cmd.Flags().StringVar(&apiKeyFlag, "api-key", "", "API key for authentication (overrides stored credentials)")
	cmd.Flags().BoolVar(&impactGraph, "impact-graph", true, "Enable forward impact analysis (Crypto Impact Graph)")
	cmd.Flags().IntVar(&impactMaxHops, "impact-max-hops", 10, "Maximum forward hops for impact analysis")
	cmd.Flags().StringVar(&scanType, "scan-type", "source", "Scan type: source (default), binary, or all")
	cmd.Flags().StringSliceVar(&binaryPaths, "binary-path", nil, "Binary artifact paths to scan (repeatable)")
	cmd.Flags().BoolVar(&incremental, "incremental", false, "Enable incremental mode: only re-scan changed files using a local cache")
	cmd.Flags().StringVar(&cachePath, "cache-path", "", cachePathFlagHelp)
	cmd.Flags().BoolVar(&noCache, "no-cache", false, "Force full scan, ignore and do not update the incremental cache")
	cmd.Flags().BoolVar(&remoteCache, "remote-cache", false, "Enable remote cache: download before scan and upload after (requires authentication)")
	cmd.Flags().StringVar(&remoteCacheBranch, "remote-cache-branch", "", "Branch for remote cache key (default: auto-detect from git)")
	cmd.Flags().StringSliceVar(&complianceFlags, "compliance", nil, "Compliance framework(s) to enforce (comma-separated or repeated flag; e.g. cnsa-2.0,bsi-tr-02102). Supported: "+strings.Join(compliance.SupportedIDs(), ", ")+".")
	cmd.Flags().StringVar(&ciMode, "ci-mode", "blocking", "CI behavior: blocking (exit 1 on violations), advisory (warn only, exit 0), silent (no policy/compliance output, exit 0)")
	cmd.Flags().StringVar(&webhookURL, "webhook-url", "", "POST scan results to this HTTPS URL on completion (JSON payload)")
	cmd.Flags().BoolVar(&signCBOM, "sign-cbom", false, "Wrap the CBOM in an envelope signed with an ephemeral Ed25519 key: integrity checksum only (no provenance); only applies when --format cbom")
	cmd.Flags().IntVar(&dataLifetimeYears, "data-lifetime-years", 0,
		`Expected data retention period in years. Used for both QRS penalty adjustment and
the Mosca HNDL inequality calculation (surplus = shelf_life + migration_lag - time_to_CRQC).
Industry guidelines: medical=30, state=50, infra=20, finance=7, code=5, generic=10.
0 = disabled (default; HNDL uses --sector preset or 10y fallback for Mosca).
Values >10 amplify QRS penalties, <5 reduce them. Must be > 0 if explicitly set.
Overrides --sector when both are provided.`)

	// Network engine probe flags (TLS + CT + SSH + Zeek + Suricata).
	// See cmd/oqs-scanner/scanflags.go for the canonical definitions.
	addNetworkProbeFlags(cmd, networkProbeFlagVars{
		TLSTargets:        &tlsTargets,
		TLSInsecure:       &tlsInsecure,
		TLSStrict:         &tlsStrict,
		TLSDetectECH:      &tlsDetectECH,
		TLSDeepProbe:      &tlsDeepProbe,
		TLSEnumGroups:     &tlsEnumGroups,
		TLSEnumSigAlgs:    &tlsEnumSigAlgs,
		TLSDetectPref:     &tlsDetectPref,
		TLSMaxProbes:      &tlsMaxProbes,
		SkipTLS12Fallback: &skipTLS12Fallback,
		SkipDualCertProbe: &skipDualCertProbe,
		Verbose:           &verbose,
		CTLookupTargets:   &ctLookupTargets,
		CTLookupFromECH:   &ctLookupFromECH,
		NoNetwork:         &noNetwork,
		SSHTargets:        &sshTargets,
		SSHStrict:         &sshStrict,
		ZeekSSLPath:       &zeekSSLPath,
		ZeekX509Path:      &zeekX509Path,
		SuricataEvePath:   &suricataEvePath,
	})

	// HNDL Mosca sector preset flag
	cmd.Flags().StringVar(&sector, "sector", "",
		`Industry sector preset for Mosca HNDL shelf-life (case-insensitive).
Presets: medical=30y, finance=7y, state=50y, gov=25y, infra=20y, telecom=10y, code=5y, generic=10y.
--data-lifetime-years takes precedence when both are set.`)

	return cmd
}

// validateZeekLogPath rejects --zeek-ssl-log / --zeek-x509-log values that
// contain null bytes (which the OS would reject anyway, but caught here for
// a clear user-facing error before any file open attempt).
func validateZeekLogPath(path string) error {
	if path == "" {
		return nil
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("path contains null byte")
	}
	return nil
}

// validateSSHTarget validates a single --ssh-targets entry. It must be in
// "host:port" form with a valid port number (1–65535) and either a valid
// hostname (RFC 1123 DNS labels) or an IP literal.
func validateSSHTarget(target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("must be in host:port format: %w", err)
	}
	if host == "" {
		return fmt.Errorf("empty host")
	}
	portNum, convErr := strconv.Atoi(portStr)
	if convErr != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid port %q (must be 1-65535)", portStr)
	}
	// IP literals are valid SSH targets; skip hostname validation for them.
	if net.ParseIP(host) != nil {
		return nil
	}
	return ctlookup.ValidateHostname(host)
}

// validateSuricataEvePath rejects --suricata-eve values that contain null bytes
// (which the OS would reject anyway, but caught here for a clear user-facing error
// before any file open attempt).
func validateSuricataEvePath(path string) error {
	if path == "" {
		return nil
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("path contains null byte")
	}
	return nil
}
