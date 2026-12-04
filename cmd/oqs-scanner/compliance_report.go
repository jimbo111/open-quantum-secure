// compliance_report.go implements the `compliance-report` subcommand.

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func complianceReportCmd() *cobra.Command {
	var (
		targetPath      string
		outputFile      string
		projectOvr      string
		reportStandards []string
		engineNames     []string
		excludePatterns []string
		timeout         int
		maxFileMB       int
		noConfig        bool
	)
	cmd := &cobra.Command{
		Use:   "compliance-report",
		Short: "Generate a compliance report in markdown for one or more frameworks",
		Long: `Scan a directory for cryptographic usage and generate a formal compliance
report in markdown format for the selected framework(s) (default: cnsa-2.0). When multiple
frameworks are specified the reports are concatenated with --- separators. Each report
includes an executive summary, per-algorithm compliance status, violation details,
approved algorithm reference, and key deadlines. Output can be written to a file or stdout.

Supported frameworks: ` + strings.Join(compliance.SupportedIDs(), ", "),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Expand "all" sentinel before validation so downstream evaluation sees
			// concrete framework IDs.
			reportStandards = expandComplianceAll(reportStandards)
			if len(reportStandards) == 0 {
				reportStandards = []string{string(compliance.StandardCNSA20)}
			}

			// Validate all framework IDs before scanning so the user gets a complete
			// error message listing every unknown ID rather than a first-match failure.
			if err := validateComplianceFlags(reportStandards); err != nil {
				return err
			}

			absPath, err := filepath.Abs(targetPath)
			if err != nil {
				return fmt.Errorf("resolve path: %w", err)
			}

			// Load project config (unless --no-config) and apply fallbacks for flags
			// that the user did not set explicitly. Mirrors the scan command so
			// .oqs-scanner.yaml applies to compliance-report too.
			cfg := config.Config{}
			if !noConfig {
				loaded, err := config.Load(absPath)
				if err == nil {
					cfg = loaded
				}
			}
			unused := ""
			applyCommonConfigFallbacks(cmd, cfg, &unused, &timeout, &maxFileMB, &engineNames, &excludePatterns, &unused)

			// Use the command's context so Ctrl-C / parent cancellation stops
			// the scan; fall back to Background when none was set.
			ctx := cmdContext(cmd)

			// Determine project name: flag > git > directory basename.
			project := projectOvr
			if project == "" {
				project = resolveProject(ctx, "", absPath)
			}

			orch, err := buildOrchestrator(absPath)
			if err != nil {
				return err
			}

			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
				defer cancel()
			}

			opts := engines.ScanOptions{
				TargetPath:      absPath,
				Mode:            engines.ModeFull,
				EngineNames:     engineNames,
				ExcludePatterns: excludePatterns,
				MaxFileMB:       maxFileMB,
				Timeout:         timeout,
				IncludeTests:    includeTests,
			}
			// --no-config means "do not trust repo-supplied scanner settings";
			// that covers a checked-in .oqs-ignore as much as .oqs-scanner.yaml.
			applyNoConfigSuppressionPolicy(&opts, noConfig)

			selected := orch.EffectiveEngines(opts)
			if len(selected) == 0 {
				return fmt.Errorf("no scanner engines found — run 'oqs-scanner engines install --all' or ensure binaries are in PATH")
			}
			if len(engineNames) == 0 {
				// A compliance report built without reading the source code
				// must not look like a clean bill of health.
				warnIfNoSourceEngine(os.Stderr, selected, absPath, nil)
			}
			fmt.Fprintf(os.Stderr, "Scanning %s with %d engine(s) for compliance report (%s)...\n",
				absPath, len(selected), strings.Join(reportStandards, ", "))

			scanStart := time.Now()
			ff, _, err := orch.ScanWithImpact(ctx, opts)
			scanDuration := time.Since(scanStart)
			if err != nil {
				return fmt.Errorf("scan failed: %w", err)
			}
			fmt.Fprintf(os.Stderr, "Scan completed in %s — %d findings\n", scanDuration.Round(time.Millisecond), len(ff))
			// The report covers production code, like the scan gates.
			inventory := ff
			prod := findings.ProductionOnly(ff)
			ff = complianceInputs(ff)
			if skipped := len(inventory) - len(prod); skipped > 0 {
				fmt.Fprintf(os.Stderr, "%d finding(s) in test, fixture, example or generated files are not evaluated (use --include-tests to evaluate them)\n", skipped)
			}
			if skipped := len(prod) - len(ff); skipped > 0 {
				fmt.Fprintf(os.Stderr, "%d declared non-security use(s) (usedforsecurity=False) are not evaluated\n", skipped)
			}

			var w io.Writer = os.Stdout
			var outFile *os.File
			if outputFile != "" {
				f, err := os.Create(outputFile)
				if err != nil {
					return fmt.Errorf("create output file: %w", err)
				}
				outFile = f
				w = f
			}

			scanDate := time.Now()
			var totalErrors, totalWarnings int
			anyFail := false
			strict := complianceStrictEnabled()
			for i, fwID := range reportStandards {
				fw, _ := compliance.Get(fwID) // already validated above
				violations := compliance.EvaluateScoped(fw, inventory, ff)
				data := compliance.BuildReportData(fw, ff, violations, project, version, scanDate).WithStrict(strict)
				if i > 0 {
					if _, err := fmt.Fprint(w, "\n---\n\n"); err != nil {
						if outFile != nil {
							outFile.Close()
						}
						return fmt.Errorf("write separator: %w", err)
					}
				}
				if err := compliance.GenerateMarkdown(w, data); err != nil {
					if outFile != nil {
						outFile.Close()
					}
					return fmt.Errorf("generate report for %s: %w", fwID, err)
				}
				totalErrors += data.Errors
				totalWarnings += data.Warnings
				if !data.Compliant {
					anyFail = true
				}
			}

			if outFile != nil {
				if err := outFile.Sync(); err != nil {
					outFile.Close()
					return fmt.Errorf("sync output: %w", err)
				}
				if err := outFile.Close(); err != nil {
					return fmt.Errorf("close output: %w", err)
				}
			}

			if outputFile != "" {
				status := "PASS"
				switch {
				case anyFail:
					status = fmt.Sprintf("FAIL (%d total violation(s), %d warning(s))", totalErrors, totalWarnings)
				case totalWarnings > 0:
					status = fmt.Sprintf("PASS (%d warning(s))", totalWarnings)
				}
				fmt.Fprintf(os.Stderr, "Compliance report written to %s — %s\n", outputFile, status)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&targetPath, "path", ".", "Directory to scan")
	cmd.Flags().StringVar(&outputFile, "output", "", "Output file path (default: stdout)")
	cmd.Flags().StringVar(&projectOvr, "project", "", "Project name for report header (default: inferred from git)")
	cmd.Flags().StringSliceVar(&reportStandards, "compliance", []string{string(compliance.StandardCNSA20)},
		"Compliance framework(s) to report on, comma-separated or repeated (supported: "+strings.Join(compliance.SupportedIDs(), ", ")+", or \"all\")")
	cmd.Flags().StringSliceVar(&engineNames, "engine", nil, "Engines to use (default: all available; semgrep only when named). Example: --engine cipherscope,cryptoscan")
	cmd.Flags().StringSliceVar(&excludePatterns, "exclude", nil, "Glob patterns to exclude from scan (comma-separated)")
	cmd.Flags().IntVar(&timeout, "timeout", 300, "Scan timeout in seconds (0 = no timeout)")
	cmd.Flags().BoolVar(&includeTests, "include-tests", false,
		"Also evaluate findings in test, fixture, example and generated files (default: the report covers production code only)")
	cmd.Flags().IntVar(&maxFileMB, "max-file-mb", 50, "Skip files larger than this (MB)")
	cmd.Flags().BoolVar(&noConfig, "no-config", false, "Skip loading .oqs-scanner.yaml config (use in CI to prevent policy bypass)")
	addComplianceStrictFlag(cmd)
	return cmd
}
