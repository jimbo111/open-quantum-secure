// ci_outputs.go holds the CI-integration pieces shared by `scan` and `diff`:
// several report formats from one run (--output-format), new-findings-only
// gating (--baseline) and GitHub Actions annotations.

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/baseline"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/gitutil"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// ciFlagVars are the flag values registered by addCIFlags.
type ciFlagVars struct {
	extraOutputs []string
	baselinePath string
}

// addCIFlags registers --output-format and --baseline on cmd.
func addCIFlags(cmd *cobra.Command, v *ciFlagVars) {
	cmd.Flags().StringArrayVar(&v.extraOutputs, "output-format", nil,
		"Write an additional report from the same scan, as format=path (repeatable), e.g. --output-format sarif=oqs.sarif --output-format json=oqs.json. Formats: "+output.FormatHelp())
	cmd.Flags().StringVar(&v.baselinePath, "baseline", "",
		"Earlier oqs-scanner report (--format json or sarif) to compare against: findings already in it are marked unchanged and are not evaluated by --fail-on, policy or --compliance; only new findings can fail the run")
}

// extraOutput is one parsed --output-format value.
type extraOutput struct {
	format string
	path   string
}

// parseExtraOutputs validates --output-format values ("format=path").
func parseExtraOutputs(specs []string) ([]extraOutput, error) {
	var out []extraOutput
	seen := map[string]string{}
	for _, spec := range specs {
		format, path, ok := strings.Cut(spec, "=")
		format = strings.TrimSpace(format)
		if !ok || format == "" || path == "" {
			return nil, fmt.Errorf("--output-format %q: expected format=path (e.g. sarif=results.sarif)", spec)
		}
		if _, known := output.LookupWriter(format); !known {
			return nil, fmt.Errorf("--output-format %q: unknown format %q (supported: %s)", spec, format, strings.Join(output.SupportedFormats(), ", "))
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("--output-format %q: %w", spec, err)
		}
		if prev, dup := seen[abs]; dup {
			return nil, fmt.Errorf("--output-format: %s and %s both write to %s", prev, format, path)
		}
		seen[abs] = format
		out = append(out, extraOutput{format: format, path: path})
	}
	return out, nil
}

// checkOutputCollision rejects an --output-format path equal to --output.
func checkOutputCollision(outputFile string, extras []extraOutput) error {
	if outputFile == "" {
		return nil
	}
	main, err := filepath.Abs(outputFile)
	if err != nil {
		return nil
	}
	for _, e := range extras {
		if abs, err := filepath.Abs(e.path); err == nil && abs == main {
			return fmt.Errorf("--output-format %s=%s writes to the same file as --output", e.format, e.path)
		}
	}
	return nil
}

// reportSkipFiles lists the files this run reads or writes as reports, as
// absolute paths, so the scan never reports on them (ScanOptions.SkipFiles).
func reportSkipFiles(outputFile string, extras []extraOutput, baselinePath string) []string {
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			out = append(out, abs)
		}
	}
	add(outputFile)
	for _, e := range extras {
		add(e.path)
	}
	add(baselinePath)
	return out
}

// writeExtraOutputs writes every --output-format report from scanResult.
func writeExtraOutputs(cmd *cobra.Command, extras []extraOutput, scanResult output.ScanResult, signCBOM bool) error {
	for _, e := range extras {
		if err := writeOutput(cmd, e.format, e.path, scanResult, signCBOM); err != nil {
			return fmt.Errorf("--output-format %s=%s: %w", e.format, e.path, err)
		}
	}
	return nil
}

// loadBaseline reads --baseline. An empty path means no baseline (nil).
func loadBaseline(path string) (*output.Baseline, error) {
	if path == "" {
		return nil, nil
	}
	set, err := baseline.Load(path)
	if err != nil {
		return nil, fmt.Errorf("--baseline: %w", err)
	}
	return &output.Baseline{Source: path, Fingerprints: set.Fingerprints}, nil
}

// identityOptions are the BuildResult options that give every report the
// same rule IDs, fingerprints, repository-relative paths and gating.
func identityOptions(cmd *cobra.Command, absPath string, bl *output.Baseline, failOn string) []output.BuildOption {
	return []output.BuildOption{
		output.WithRepoRoot(gitutil.RepoRoot(cmdContext(cmd), absPath)),
		output.WithBaseline(bl),
		output.WithFailOn(failOn),
	}
}

// printBaselineSummary reports the new/existing split on w.
func printBaselineSummary(w io.Writer, scanResult output.ScanResult) {
	if scanResult.Baseline == nil {
		return
	}
	n, u := scanResult.BaselineCounts()
	fmt.Fprintf(w, "Baseline %s: %d new, %d existing finding(s). Only new findings are evaluated by --fail-on, policy and --compliance.\n",
		scanResult.Baseline.Source, n, u)
}

// gatedView returns what policy and compliance evaluation should see. With
// a baseline that is the new findings only, and the per-risk counts the
// policy reads (maxQuantumVulnerable, requirePQC) recomputed over them. The
// readiness and agility scores describe the whole tree and are unchanged.
func gatedView(results []findings.UnifiedFinding, scanResult output.ScanResult) ([]findings.UnifiedFinding, output.ScanResult) {
	if scanResult.Baseline == nil {
		return results, scanResult
	}
	gated := scanResult.NewFindings()
	view := scanResult
	view.Summary.QuantumVulnerable, view.Summary.QuantumSafe, view.Summary.QuantumResistant = 0, 0, 0
	for _, f := range gated {
		switch f.QuantumRisk {
		case findings.QRVulnerable:
			view.Summary.QuantumVulnerable++
		case findings.QRSafe:
			view.Summary.QuantumSafe++
		case findings.QRResistant:
			view.Summary.QuantumResistant++
		}
	}
	return gated, view
}

// emitGitHubAnnotations writes ::error (blocking) or ::warning (advisory)
// workflow commands for the findings that fail --fail-on when running
// inside GitHub Actions. They go to stderr — the runner reads workflow
// commands from both streams, and stdout may be carrying the report.
// Nothing is written without a --fail-on threshold, in silent mode, or when
// the report itself is annotations on stdout (--format github).
func emitGitHubAnnotations(w io.Writer, scanResult output.ScanResult, ciMode, format, outputFile string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || scanResult.FailOn == "" || ciMode == "silent" {
		return
	}
	if format == "github" && outputFile == "" {
		return
	}
	level := "error"
	if ciMode == "advisory" {
		level = "warning"
	}
	_ = output.WriteGitHubAnnotationsWithOptions(w, scanResult, output.GitHubAnnotationOptions{
		FailingOnly:  true,
		Limit:        output.GitHubAnnotationLimit,
		FailingLevel: level,
	})
}

// filterChangedLines keeps the findings on lines that the diff added or
// modified. Paths in changed are relative to absPath. Network findings are
// not tied to a file and are kept.
func filterChangedLines(results []findings.UnifiedFinding, absPath string, changed gitutil.ChangedLineSet) []findings.UnifiedFinding {
	kept := make([]findings.UnifiedFinding, 0, len(results))
	for _, f := range results {
		file := f.Location.File
		if strings.HasPrefix(file, "(") {
			kept = append(kept, f)
			continue
		}
		if rel, err := filepath.Rel(absPath, file); err == nil {
			file = rel
		}
		if changed.Contains(file, f.Location.Line) {
			kept = append(kept, f)
		}
	}
	return kept
}
