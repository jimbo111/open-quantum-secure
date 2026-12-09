// diff.go implements the `diff` (PR mode) subcommand.

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/api"
	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/gitutil"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func diffCmd() *cobra.Command {
	var (
		targetPath        string
		diffBase          string
		format            string
		timeout           int
		maxFileMB         int
		engineNames       []string
		failOn            string
		outputFile        string
		excludePatterns   []string
		noConfig          bool
		policyFile        string
		requireSourceEng  bool
		incremental       bool
		cachePath         string
		complianceFlags   []string
		noCache           bool
		remoteCache       bool
		remoteCacheBranch string
		apiKeyFlag        string
		ciMode            string
		webhookURL        string
		dataLifetimeYears int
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
		staged            bool
		changedLinesOnly  bool
		changedFilesFrom  string
		quick             bool
	)

	cmd := &cobra.Command{
		Use:   "diff [path]",
		Short: "Scan only changed files between a git ref and HEAD (PR mode)",
		Long: `Scan only files changed between a base git ref and HEAD.
This is designed for CI/CD pull request checks where only
modified files need to be scanned. Only Tier 1 (fast AST)
engines are used for speed.

The set of files comes from one of:
  --base <ref>            files changed between <ref> and HEAD
  --staged                files staged for commit (pre-commit hooks)
  --changed-files <file>  a newline-delimited list of paths, relative to the
                          scanned directory (no git needed)

--changed-lines-only further restricts the result to findings on lines the
change added or modified (not available with --changed-files). --baseline
restricts gating to findings that are not in an earlier report.

Examples:
  oqs-scanner diff --path . --base main --format sarif
  oqs-scanner diff --base origin/main --changed-lines-only --fail-on high
  oqs-scanner diff --staged --fail-on high          # pre-commit`,
		Args:    cobra.MaximumNArgs(1),
		PreRunE: preflightScanFlags,
		RunE: func(cmd *cobra.Command, args []string) error {
			progress := progressWriter(cmd)
			configureTableWriter(cmd, "", cmd.Flags().Changed("compliance"), nil)
			var pathErr error
			targetPath, pathErr = resolveTargetPath(cmd, targetPath, args)
			if pathErr != nil {
				return pathErr
			}
			if err := validateLifetimeAndProbeFlags(cmd, dataLifetimeYears, tlsDetectPref, tlsEnumGroups, tlsDeepProbe); err != nil {
				return err
			}
			_ = quick // diff mode always runs the quick (Tier 1) engine set
			sources := 0
			for _, set := range []bool{diffBase != "", staged, changedFilesFrom != ""} {
				if set {
					sources++
				}
			}
			if sources == 0 {
				return fmt.Errorf("--base is required (e.g. main, origin/main, a commit SHA); or use --staged or --changed-files")
			}
			if sources > 1 {
				return fmt.Errorf("--base, --staged and --changed-files are mutually exclusive; use one")
			}
			if changedLinesOnly && changedFilesFrom != "" {
				return fmt.Errorf("--changed-lines-only needs git line information and cannot be combined with --changed-files")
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

			// Load config before creating context so config timeout takes effect.
			// --no-config skips config loading (prevents untrusted repo policy bypass).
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
			applyCommonConfigFallbacks(cmd, cfg, &format, &timeout, &maxFileMB, &engineNames, &excludePatterns, &failOn)
			if err := validateFailOn(failOn); err != nil {
				return err
			}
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

			ctx := cmdContext(cmd)
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
				defer cancel()
			}

			// Get the changed files: from a manifest, the index, or a git ref.
			var (
				changedFiles []string
				changedLines gitutil.ChangedLineSet
				changeDesc   string
			)
			if changedFilesFrom != "" {
				changeDesc = "listed in " + changedFilesFrom
				changedFiles, err = gitutil.ChangedFilesFromManifest(changedFilesFrom)
				if err != nil {
					return fmt.Errorf("get changed files: %w", err)
				}
				changedFiles = existingRelativeFiles(absPath, changedFiles)
			} else {
				if !gitutil.IsGitRepo(ctx, absPath) {
					return fmt.Errorf("%s is not a git repository — diff mode requires git (or --changed-files)", absPath)
				}
				if staged {
					changeDesc = "staged for commit"
					changedFiles, err = gitutil.StagedFiles(ctx, absPath)
				} else {
					changeDesc = fmt.Sprintf("changed between %s and HEAD", diffBase)
					changedFiles, err = gitutil.ChangedFiles(ctx, absPath, diffBase)
				}
				if err != nil {
					if !staged && gitutil.IsShallow(ctx, absPath) {
						return fmt.Errorf("get changed files: %w\nThis is a shallow clone and %q is not available in it: fetch it (git fetch origin <branch>) or check out with full history (actions/checkout: fetch-depth: 0)", err, diffBase)
					}
					return fmt.Errorf("get changed files: %w", err)
				}
				if changedLinesOnly && len(changedFiles) > 0 {
					if staged {
						changedLines, err = gitutil.StagedLines(ctx, absPath)
					} else {
						changedLines, err = gitutil.ChangedLines(ctx, absPath, diffBase)
					}
					if err != nil {
						return fmt.Errorf("get changed lines: %w", err)
					}
				}
			}

			if len(changedFiles) == 0 {
				fmt.Fprintf(os.Stderr, "No files %s — nothing to scan.\n", changeDesc)
				// Still produce empty output
				scanResult := output.BuildResult(version, absPath, nil, nil, identityOptions(cmd, absPath, scanBaseline, failOn)...)
				if err := writeOutput(cmd, format, outputFile, scanResult, false); err != nil {
					return err
				}
				return writeExtraOutputs(cmd, extraOutputs, scanResult, false)
			}

			fmt.Fprintf(progress, "Diff mode: %d files %s\n", len(changedFiles), changeDesc)
			for _, f := range changedFiles {
				fmt.Fprintf(progress, "  • %s\n", f)
			}

			// Apply config fallback for remote cache.
			if !cmd.Flags().Changed("remote-cache") && cfg.Cache.Remote {
				remoteCache = true
			}
			if !cmd.Flags().Changed("remote-cache-branch") && cfg.Cache.RemoteBranch != "" {
				remoteCacheBranch = cfg.Cache.RemoteBranch
			}

			// --remote-cache requires --incremental. Auto-enable with a warning.
			if remoteCache && !incremental {
				fmt.Fprintf(os.Stderr, "WARNING: --remote-cache requires incremental mode — enabling --incremental automatically.\n")
				incremental = true
			}

			// Cache platform availability and project info once (before context creation
			// so git calls are not subject to scan timeout).
			platformAvailable := isPlatformAvailable(cfg)
			projInfo, _ := gitutil.InferProject(cmdContext(cmd), absPath)

			orch, err := buildOrchestratorWithProgress(absPath, progress)
			if err != nil {
				return err
			}

			// Reject typos in --engine BEFORE the orchestrator filter
			// silently reduces the engine set to 0. See scanCmd for context.
			knownEngineNames := allEngineNames(orch)
			if err := validateEngineNames(knownEngineNames, engineNames); err != nil {
				return err
			}

			if incremental && noCache {
				fmt.Fprintln(os.Stderr, "WARNING: --incremental with --no-cache: performing normal diff scan (--no-cache overrides)")
			}

			// Apply config fallbacks for TLS probe in diff mode.
			if !cmd.Flags().Changed("tls-targets") && len(cfg.TLS.Targets) > 0 {
				tlsTargets = cfg.TLS.Targets
			}
			if !cmd.Flags().Changed("tls-insecure") && cfg.TLS.Insecure {
				tlsInsecure = true
			}
			// Tristate resolution — see scanCmd for full rationale.
			if !cmd.Flags().Changed("tls-strict") && cfg.TLS.Strict != nil {
				tlsStrict = *cfg.TLS.Strict
			}

			// --deep-probe requires at least one TLS target; fail early.
			if tlsDeepProbe && len(tlsTargets) == 0 {
				return fmt.Errorf("--deep-probe requires --tls-targets (no TLS targets provided)")
			}

			if err := validateNetworkInputs(ctLookupTargets, sshTargets, zeekSSLPath, zeekX509Path, suricataEvePath); err != nil {
				return err
			}

			opts := engines.ScanOptions{
				TargetPath:             absPath,
				Timeout:                timeout,
				MaxFileMB:              maxFileMB,
				EngineNames:            engineNames,
				Mode:                   engines.ModeDiff,
				ChangedFiles:           changedFiles,
				ExcludePatterns:        excludePatterns,
				Incremental:            incremental,
				CachePath:              cachePath,
				NoCache:                noCache,
				TLSTargets:             tlsTargets,
				TLSInsecure:            tlsInsecure,
				TLSDenyPrivate:         tlsStrict,
				TLSDetectECH:           tlsDetectECH,
				TLSTimeout:             cfg.TLS.Timeout,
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

			applyScopeFlags(&opts)

			selected := orch.EffectiveEngines(opts)
			if len(selected) == 0 {
				return fmt.Errorf("no scanner engines found — run 'oqs-scanner engines install --all' or ensure binaries are in PATH")
			}

			if len(engineNames) == 0 {
				if warnIfNoSourceEngine(os.Stderr, selected, absPath, changedFiles) && requireSourceEng {
					return errNoSourceEngine
				}
			}

			fmt.Fprintf(progress, "Running %d Tier 1 engine(s) on changed files...\n", len(selected))
			printUnavailableEnginesNote(progress, orch.Engines())

			// Remote cache pre-scan: download cache if authenticated and enabled.
			var (
				evHash           string
				rcProject        string
				rcBranch         string
				rcLocalCachePath string
				rcClient         *api.Client
			)
			if remoteCache && !noCache && platformAvailable && isAuthenticated(ctx, cfg, apiKeyFlag) {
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

			scanStart := time.Now()
			results, err := orch.Scan(ctx, opts)
			scanDuration := time.Since(scanStart)
			if err != nil {
				return scanFailure(err, timeout)
			}

			var usedEngineNames []string
			for _, e := range selected {
				usedEngineNames = append(usedEngineNames, e.Name())
			}

			fmt.Fprintf(progress, "Diff scan completed in %s — %d findings in changed files\n",
				scanDuration.Round(time.Millisecond), len(results))
			if changedLinesOnly {
				inFiles := len(results)
				results = filterChangedLines(results, absPath, changedLines)
				fmt.Fprintf(progress, "Changed lines only: %d of %d finding(s) are on added or modified lines\n", len(results), inFiles)
			}

			// Data lifetime: log and compute multiplier before building the result.
			diffLifetimeMult := quantum.DataLifetimeMultiplier(dataLifetimeYears)
			if dataLifetimeYears > 0 {
				fmt.Fprintf(progress, "Data lifetime: %d years (QRS multiplier: %.2f)\n", dataLifetimeYears, diffLifetimeMult)
			}

			scanResult := output.BuildResult(version, absPath, usedEngineNames, results,
				append(identityOptions(cmd, absPath, scanBaseline, failOn),
					output.WithDuration(scanDuration),
					output.WithLifetimeMultiplier(diffLifetimeMult),
				)...,
			)

			// Evaluate policy and compliance before writing, so the reports
			// record the verdicts that gate this run. With --baseline only
			// the new findings are evaluated. Printing and the exit code
			// follow once the reports are written.
			gated, gatedResult := gatedView(results, scanResult)
			gates := computeGates(ciMode, cfg, failOn, complianceFlags, results, gated, gatedResult)
			gates.attach(&scanResult)

			if err := writeOutput(cmd, format, outputFile, scanResult, false); err != nil {
				return err
			}
			if err := writeExtraOutputs(cmd, extraOutputs, scanResult, false); err != nil {
				return err
			}
			printBaselineSummary(os.Stderr, scanResult)
			emitGitHubAnnotations(os.Stderr, scanResult, ciMode, format, outputFile)

			// Remote cache post-scan: upload updated cache (non-fatal).
			if remoteCache && !noCache && rcClient != nil {
				performRemoteCacheUpload(ctx, rcClient, rcProject, rcBranch, evHash, rcLocalCachePath)
			}

			// Compute compliance violations count for webhook.
			diffComplianceViolations := 0
			for _, fwID := range complianceFlags {
				if fw, ok := compliance.Get(fwID); ok {
					diffComplianceViolations += len(compliance.EvaluateScoped(fw, results, complianceInputs(results)))
				}
			}

			// Webhook: POST scan results with compliance data (non-fatal).
			if webhookURL != "" {
				wPayload := buildWebhookPayload(
					scanResult,
					resolveProjectFromInfo(cfg.Upload.Project, projInfo, absPath),
					resolveRemoteBranchFromInfo("", cfg.Cache.RemoteBranch, projInfo),
					"diff",
					diffComplianceViolations,
					strings.Join(complianceFlags, ","),
				)
				sendWebhook(webhookURL, wPayload)
			}

			// Print the verdicts computed above and gate on them. Compliance
			// violations are always printed, even if the policy also fails
			// (both produce exit code 1).
			return gates.report(os.Stderr)
		},
	}

	cmd.Flags().StringVar(&targetPath, "path", ".", "Directory to scan (must be a git repository); may also be given as the [path] argument")
	cmd.Flags().BoolVar(&requireSourceEng, "require-source-engine", false, "Exit 2 when changed source files are present but no source-code engine (ast-grep, semgrep, cipherscope, cryptoscan) is available")
	cmd.Flags().StringVar(&diffBase, "base", "", "Git ref to diff against (e.g. main, origin/main, a commit SHA)")
	cmd.Flags().BoolVar(&staged, "staged", false, "Scan the files staged for commit (git diff --cached) instead of a ref range; for pre-commit hooks. The working-tree content of those files is scanned")
	cmd.Flags().StringVar(&changedFilesFrom, "changed-files", "", "Read the files to scan from this newline-delimited list (paths relative to the scanned directory) instead of asking git")
	cmd.Flags().BoolVar(&changedLinesOnly, "changed-lines-only", false, "Report only findings on lines added or modified by the change (git diff -U0 hunks); findings elsewhere in a changed file are left out")
	cmd.Flags().BoolVar(&quick, "quick", false, "Accepted for symmetry with scan: diff always runs only the Tier 1 pattern/AST engines")
	cmd.Flags().StringVar(&format, "format", "table", "Output format: "+output.FormatHelp())
	addCIFlags(cmd, &ci)
	addDisplayFlags(cmd)
	addScopeFlags(cmd)
	cmd.Flags().IntVar(&timeout, "timeout", 120, "Scan timeout in seconds")
	cmd.Flags().IntVar(&maxFileMB, "max-file-mb", 50, "Skip files larger than this (MB)")
	cmd.Flags().StringSliceVar(&engineNames, "engine", nil, "Engines to use (default: all available Tier 1)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit code 1 if findings at this severity or above")
	cmd.Flags().StringVar(&outputFile, "output", "", "Write output to file instead of stdout (see --output-format for additional reports from the same scan)")
	cmd.Flags().StringSliceVar(&excludePatterns, "exclude", nil, "Glob patterns to exclude")
	cmd.Flags().BoolVar(&noConfig, "no-config", false, "Skip loading .oqs-scanner.yaml config (use in CI to prevent policy bypass)")
	addPolicyFileFlag(cmd, &policyFile)
	cmd.Flags().BoolVar(&incremental, "incremental", false, "Enable incremental mode: cache scan results and skip unchanged files on repeat runs")
	cmd.Flags().StringVar(&cachePath, "cache-path", "", cachePathFlagHelp)
	cmd.Flags().BoolVar(&noCache, "no-cache", false, "Force full diff scan, ignore and do not update the incremental cache")
	cmd.Flags().BoolVar(&remoteCache, "remote-cache", false, "Enable remote cache: download before scan and upload after (requires authentication)")
	cmd.Flags().StringVar(&remoteCacheBranch, "remote-cache-branch", "", "Branch for remote cache key (default: auto-detect from git)")
	cmd.Flags().StringVar(&apiKeyFlag, "api-key", "", "API key for authentication (overrides stored credentials)")
	cmd.Flags().StringSliceVar(&complianceFlags, "compliance", nil, "Compliance framework(s) to enforce (comma-separated or repeated flag; e.g. cnsa-2.0,bsi-tr-02102). Supported: "+strings.Join(compliance.SupportedIDs(), ", ")+".")
	cmd.Flags().StringVar(&ciMode, "ci-mode", "blocking", "CI behavior: blocking (exit 1 on violations), advisory (warn only, exit 0), silent (no policy/compliance output, exit 0)")
	cmd.Flags().StringVar(&webhookURL, "webhook-url", "", "POST scan results to this HTTPS URL on completion (JSON payload)")
	cmd.Flags().IntVar(&dataLifetimeYears, "data-lifetime-years", 0,
		`Expected data retention period in years. Adjusts HNDL urgency in QRS scoring.
Industry guidelines: healthcare/medical=30, government/classified=25,
financial/banking=7, legal/contracts=10, web sessions/ephemeral=1.
0 = disabled (default). Values >10 amplify penalties, <5 reduce them.`)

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

	return cmd
}

// existingRelativeFiles normalises a changed-files manifest: paths are made
// relative to root (absolute entries under root are accepted), entries
// outside root or no longer on disk are dropped.
func existingRelativeFiles(root string, files []string) []string {
	var out []string
	for _, f := range files {
		p := f
		if !filepath.IsAbs(p) {
			p = filepath.Join(root, p)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			continue
		}
		out = append(out, filepath.ToSlash(rel))
	}
	return out
}
