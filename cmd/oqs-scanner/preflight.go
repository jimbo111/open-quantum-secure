// preflight.go holds the scan/diff flag checks that run before any engine
// starts, and the display flags (--all, --min-severity, --explain, --quiet).

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/orchestrator"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// addDisplayFlags registers the flags that change what is printed, not what
// is scanned or gated.
func addDisplayFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("all", false, "Table output: also list quantum-safe, quantum-resistant and info findings (hidden behind a count by default)")
	cmd.Flags().String("min-severity", "", "Table output: hide findings below this severity (critical, high, medium, low, info). Display only: reports in other formats, the summary, --fail-on and --compliance still see every finding")
	cmd.Flags().Bool("explain", false, "Table output: print the recommended fix, target algorithm and a migration example under each finding")
	cmd.Flags().BoolP("quiet", "q", false, "Print only results, warnings and errors: no progress or per-engine lines on stderr")
}

// flagString returns the value of a string flag, or "" when cmd has no such
// flag (the checks are shared by commands with different flag sets).
func flagString(cmd *cobra.Command, name string) string {
	if f := cmd.Flags().Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}

func flagBool(cmd *cobra.Command, name string) bool {
	if cmd == nil || cmd.Flags().Lookup(name) == nil {
		return false
	}
	v, _ := cmd.Flags().GetBool(name)
	return v
}

// preflightScanFlags validates flag values that need neither the config file
// nor the scan target. It runs as PreRunE, so a typo costs nothing: every
// error here is exit code 2 before any engine starts.
func preflightScanFlags(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("format") {
		if err := validateFormat(flagString(cmd, "format")); err != nil {
			return err
		}
	}
	if err := validateOutputPath(flagString(cmd, "output")); err != nil {
		return err
	}
	if cmd.Flags().Lookup("timeout") != nil {
		t, _ := cmd.Flags().GetInt("timeout")
		if err := validateTimeout(t); err != nil {
			return err
		}
	}
	if err := validateSector(flagString(cmd, "sector")); err != nil {
		return err
	}
	if err := validateFailOn(flagString(cmd, "fail-on")); err != nil {
		return err
	}
	if cmd.Flags().Lookup("ci-mode") != nil {
		if err := validateCIMode(flagString(cmd, "ci-mode")); err != nil {
			return err
		}
	}
	if s := flagString(cmd, "min-severity"); s != "" && !output.ValidSeverity(s) {
		return fmt.Errorf("--min-severity must be one of: critical, high, medium, low, info (got %q)", s)
	}
	if flagBool(cmd, "quiet") && flagBool(cmd, "verbose") {
		return errors.New("--quiet and --verbose cannot be combined")
	}
	return nil
}

// validateFormat rejects a --format (or output.format) value that has no
// registered writer. The accepted list comes from the writer registry.
func validateFormat(format string) error {
	if _, ok := output.LookupWriter(format); ok {
		return nil
	}
	return fmt.Errorf("--format must be one of: %s (got %q)", strings.Join(output.SupportedFormats(), ", "), format)
}

// validateTimeout rejects a negative --timeout / scan.timeout.
func validateTimeout(seconds int) error {
	if seconds < 0 {
		return fmt.Errorf("--timeout must be >= 0 seconds (got %d); 0 disables the timeout", seconds)
	}
	return nil
}

// validateSector rejects a --sector value that is not a known preset.
func validateSector(sector string) error {
	if sector == "" {
		return nil
	}
	if _, ok := quantum.SectorShelfLife[strings.ToLower(sector)]; ok {
		return nil
	}
	valid := make([]string, 0, len(quantum.SectorShelfLife))
	for s := range quantum.SectorShelfLife {
		valid = append(valid, s)
	}
	sort.Strings(valid)
	return fmt.Errorf("--sector must be one of: %s (got %q)", strings.Join(valid, ", "), sector)
}

// validateOutputPath checks that a report can be written to path: its
// directory exists and is writable, and path is not itself a directory.
func validateOutputPath(path string) error {
	if path == "" {
		return nil
	}
	if fi, err := os.Stat(path); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("--output %s is a directory; give a file path", path)
		}
		if !fi.Mode().IsRegular() {
			return nil // a device or pipe such as /dev/stdout
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("--output %s is not writable: %s", path, errReason(err))
		}
		return f.Close()
	}
	dir := filepath.Dir(path)
	fi, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("--output %s: directory %s does not exist", path, dir)
		}
		return fmt.Errorf("--output %s: directory %s is not accessible: %s", path, dir, errReason(err))
	}
	if !fi.IsDir() {
		return fmt.Errorf("--output %s: %s is not a directory", path, dir)
	}
	probe, err := os.CreateTemp(dir, ".oqs-write-check-*")
	if err != nil {
		return fmt.Errorf("--output %s: directory %s is not writable: %s", path, dir, errReason(err))
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// errReason returns the underlying cause of a filesystem error ("permission
// denied") without the operation and path that os errors prepend.
func errReason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// progressWriter is where progress and informational lines go: stderr, or
// nowhere under --quiet. Warnings and errors do not use it.
func progressWriter(cmd *cobra.Command) io.Writer {
	if flagBool(cmd, "quiet") {
		return io.Discard
	}
	return os.Stderr
}

// tierLabel is the one way an engine tier is shown to the user, e.g.
// "1/pattern". Tier 3 engines are all SCA/SBOM tools.
func tierLabel(t engines.Tier) string {
	name := t.String()
	if t == engines.Tier3SCA {
		name = "sca"
	}
	return fmt.Sprintf("%d/%s", int(t), name)
}

// scanFailure wraps an orchestrator error for the user. A run that hit the
// --timeout deadline says so and names the flag.
func scanFailure(err error, timeoutSeconds int) error {
	if timeoutSeconds > 0 && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("scan timed out after %ds; raise --timeout (0 disables it) or narrow the scan with --engine / --exclude", timeoutSeconds)
	}
	return fmt.Errorf("scan failed: %w", err)
}

// printVerboseMetrics writes the --verbose report: per engine, how long it
// took and how many of its raw findings are in the final result, then the
// pipeline stage timings.
func printVerboseMetrics(w io.Writer, m *orchestrator.ScanMetrics, results []findings.UnifiedFinding) {
	if m == nil {
		return
	}
	kept := map[string]int{}
	for i := range results {
		kept[results[i].SourceEngine]++
	}
	fmt.Fprintln(w, "Engine timings (raw = reported by the engine, kept = in the final result after exclude/dedupe/suppression):")
	raw := 0
	for _, em := range m.Engines {
		status := ""
		switch {
		case em.TimedOut:
			status = "  TIMED OUT"
		case em.Error != "":
			status = "  FAILED: " + em.Error
		}
		raw += em.Findings
		fmt.Fprintf(w, "  %-16s %8s  %5d raw  %5d kept%s\n", em.Name, em.Duration.Round(time.Millisecond), em.Findings, kept[em.Name], status)
	}
	fmt.Fprintf(w, "  %-16s %8s  %5d raw  %5d kept\n", "total", m.TotalDuration.Round(time.Millisecond), raw, len(results))
	stages := []string{
		"normalize " + m.NormalizeDur.Round(time.Millisecond).String(),
		"dedupe " + m.DedupeDur.Round(time.Millisecond).String(),
		"classify " + m.ClassifyDur.Round(time.Millisecond).String(),
	}
	if m.EnrichDur > 0 {
		stages = append(stages, "enrich "+m.EnrichDur.Round(time.Millisecond).String())
	}
	if m.ImpactDur > 0 {
		stages = append(stages, "impact "+m.ImpactDur.Round(time.Millisecond).String())
	}
	fmt.Fprintf(w, "Pipeline: %s\n", strings.Join(stages, ", "))
	fmt.Fprintf(w, "Suppressed: %d (.oqs-ignore: %d, inline oqs:ignore: %d)\n", m.SuppressedCount, m.SuppressedByIgnoreFile, m.SuppressedInline)
}

// configureTableWriter installs the table writer with this run's display
// flags. --min-severity, --all and --explain change the table only.
func configureTableWriter(cmd *cobra.Command, absTarget string, complianceGiven bool, m *orchestrator.ScanMetrics) {
	opts := output.TableOptions{
		ShowAll:         flagBool(cmd, "all"),
		MinSeverity:     flagString(cmd, "min-severity"),
		Explain:         flagBool(cmd, "explain"),
		ComplianceGiven: complianceGiven,
		PathBase:        absTarget,
	}
	if m != nil {
		opts.Suppressed = m.SuppressedCount
	}
	output.RegisterWriter("table", output.NewTableWriter(opts))
}

// warnDisplayFlagsIgnored says so when a table-only flag is given with
// another output format, instead of silently doing nothing.
func warnDisplayFlagsIgnored(cmd *cobra.Command, w io.Writer, format string) {
	if format == "table" {
		return
	}
	for _, name := range []string{"all", "min-severity", "explain"} {
		if cmd.Flags().Changed(name) {
			fmt.Fprintf(w, "WARNING: --%s only affects table output; the %s report contains every finding.\n", name, format)
		}
	}
}

// cachePathFlagHelp describes --cache-path. The default it names is
// cache.DefaultPath: a per-user file outside the scanned tree.
const cachePathFlagHelp = "Override the incremental cache file path (default: <config dir>/cache/scans/<dir-name>-<hash>.json, i.e. under ~/.oqs, never inside the scanned tree)"

// qrsPartialNoSourceEngine is the reason attached to a readiness score that
// was computed without reading any source code.
const qrsPartialNoSourceEngine = "no source-code engine ran"

// markPartialQRS flags the readiness score as partial, without a letter
// grade, when source files were present but no engine read them: the score
// then reflects only config, key files and dependencies and reads better
// than the code deserves.
func markPartialQRS(sr *output.ScanResult, sourceNotAnalyzed bool) {
	if sourceNotAnalyzed && sr.QRS != nil {
		sr.QRS.MarkPartial(qrsPartialNoSourceEngine)
	}
}

// historyScanMode names the kind of scan for the history record and webhook:
// "quick", "incremental" or "full".
func historyScanMode(quick, incremental bool) string {
	switch {
	case quick:
		return "quick"
	case incremental:
		return "incremental"
	}
	return "full"
}
