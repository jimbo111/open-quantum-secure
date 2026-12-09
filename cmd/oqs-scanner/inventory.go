// inventory.go implements the `inventory` subcommands, which work on saved
// reports.

package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strconv"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/baseline"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

func inventoryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inventory",
		Short: "Work with saved cryptographic inventories (scan reports)",
	}
	cmd.AddCommand(inventoryDiffCmd())
	return cmd
}

// inventoryDiffSide describes one of the two compared reports.
type inventoryDiffSide struct {
	Path     string `json:"path"`
	Format   string `json:"format"`
	Findings int    `json:"findings"`
}

// inventoryDiffSummary holds the counts of an inventory comparison.
type inventoryDiffSummary struct {
	Added     int `json:"added"`
	Resolved  int `json:"resolved"`
	Unchanged int `json:"unchanged"`
}

// inventoryDiff is the JSON output of `inventory diff`.
type inventoryDiff struct {
	Old      inventoryDiffSide    `json:"old"`
	New      inventoryDiffSide    `json:"new"`
	Summary  inventoryDiffSummary `json:"summary"`
	Added    []baseline.Entry     `json:"added"`
	Resolved []baseline.Entry     `json:"resolved"`
}

func inventoryDiffCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "diff <old-report> <new-report>",
		Short: "Show the findings added and resolved between two saved reports",
		Long: `Compare two saved reports of the same target (scan --format json or sarif)
and list the findings that were added and the ones that were resolved.

Findings are matched by their fingerprint, which stays the same when a
finding moves within its file. JSON reports give the most detail; a SARIF
log names the rule and location only.

Examples:
  oqs-scanner inventory diff last-week.json today.json
  oqs-scanner inventory diff before.json after.json --format csv > changes.csv

The exit code is 0 whether or not anything changed; use scan --baseline to
fail a build on new findings.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch format {
			case "table", "json", "csv":
			default:
				return fmt.Errorf("--format must be table, json or csv (got %q)", format)
			}
			older, err := baseline.Read(args[0])
			if err != nil {
				return fmt.Errorf("inventory diff: %w", err)
			}
			newer, err := baseline.Read(args[1])
			if err != nil {
				return fmt.Errorf("inventory diff: %w", err)
			}
			d := baseline.Compare(older, newer)
			sortInventoryEntries(d.Added)
			sortInventoryEntries(d.Resolved)
			res := inventoryDiff{
				Old:      inventoryDiffSide{Path: args[0], Format: older.Format, Findings: len(older.Entries)},
				New:      inventoryDiffSide{Path: args[1], Format: newer.Format, Findings: len(newer.Entries)},
				Summary:  inventoryDiffSummary{Added: len(d.Added), Resolved: len(d.Resolved), Unchanged: d.Unchanged},
				Added:    append([]baseline.Entry{}, d.Added...),
				Resolved: append([]baseline.Entry{}, d.Resolved...),
			}
			w := cmd.OutOrStdout()
			switch format {
			case "json":
				return writeIndentedJSON(w, res)
			case "csv":
				return writeInventoryDiffCSV(w, res)
			}
			return writeInventoryDiffTable(w, res)
		},
	}
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table, json or csv")
	return cmd
}

// sortInventoryEntries orders entries by severity (most severe first),
// then file, line and name, so the output does not depend on the order
// the engines reported in.
func sortInventoryEntries(ee []baseline.Entry) {
	sort.SliceStable(ee, func(i, j int) bool {
		a, b := ee[i], ee[j]
		if ra, rb := output.SeverityRank(findings.Severity(a.Severity)), output.SeverityRank(findings.Severity(b.Severity)); ra != rb {
			return ra > rb
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Name() < b.Name()
	})
}

// inventoryEntryName is the entry's name with its curve, when it has one
// the name does not already say: "ECDSA (P-256)".
func inventoryEntryName(e baseline.Entry) string {
	name := e.Name()
	if e.Curve != "" && e.Algorithm != "" {
		name += " (" + e.Curve + ")"
	}
	return name
}

// shortFingerprint abbreviates a fingerprint for the table.
func shortFingerprint(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// writeInventoryDiffTable writes the comparison as plain aligned rows.
func writeInventoryDiffTable(w io.Writer, res inventoryDiff) error {
	fmt.Fprintf(w, "Inventory diff: %s (%d findings) -> %s (%d findings)\n",
		res.Old.Path, res.Old.Findings, res.New.Path, res.New.Findings)
	fmt.Fprintf(w, "Added: %d   Resolved: %d   Unchanged: %d\n",
		res.Summary.Added, res.Summary.Resolved, res.Summary.Unchanged)
	if len(res.Added)+len(res.Resolved) == 0 {
		return nil
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CHANGE\tSEVERITY\tFINDING\tLOCATION\tQUANTUM RISK\tENGINE\tFINGERPRINT")
	row := func(change string, e baseline.Entry) {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", change,
			dashIfEmpty(e.Severity), dashIfEmpty(inventoryEntryName(e)), dashIfEmpty(e.Location()),
			dashIfEmpty(e.QuantumRisk), dashIfEmpty(e.SourceEngine), shortFingerprint(e.Fingerprint))
	}
	for _, e := range res.Added {
		row("added", e)
	}
	for _, e := range res.Resolved {
		row("resolved", e)
	}
	return tw.Flush()
}

// csvCell guards a text cell against being read as a spreadsheet formula
// (a file name may start with '=').
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// writeInventoryDiffCSV writes one row per added or resolved finding.
func writeInventoryDiffCSV(w io.Writer, res inventoryDiff) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"change", "severity", "quantumRisk", "algorithm", "keySize", "curve", "library", "ruleId", "file", "line", "sourceEngine", "fingerprint"}); err != nil {
		return err
	}
	row := func(change string, e baseline.Entry) error {
		keySize, line := "", ""
		if e.KeySize > 0 {
			keySize = strconv.Itoa(e.KeySize)
		}
		if e.Line > 0 {
			line = strconv.Itoa(e.Line)
		}
		return cw.Write([]string{
			change, csvCell(e.Severity), csvCell(e.QuantumRisk), csvCell(e.Algorithm), keySize, csvCell(e.Curve),
			csvCell(e.Library), csvCell(e.RuleID), csvCell(e.File), line, csvCell(e.SourceEngine), e.Fingerprint,
		})
	}
	for _, e := range res.Added {
		if err := row("added", e); err != nil {
			return err
		}
	}
	for _, e := range res.Resolved {
		if err := row("resolved", e); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
