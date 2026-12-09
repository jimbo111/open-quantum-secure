// check.go implements the `check` subcommand: policy and compliance
// evaluation of a saved JSON report, without scanning.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// maxSavedReportBytes bounds the report read into memory.
const maxSavedReportBytes = 512 << 20

// savedFinding is a finding as the JSON report carries it.
type savedFinding struct {
	Fingerprint   string `json:"fingerprint"`
	BaselineState string `json:"baselineState"`
	findings.UnifiedFinding
}

// savedReport is the part of a JSON report (scan --format json) the gates
// are evaluated on.
type savedReport struct {
	SchemaVersion string                 `json:"schemaVersion"`
	Tool          string                 `json:"tool"`
	Version       string                 `json:"version"`
	Target        string                 `json:"target"`
	Summary       output.Summary         `json:"summary"`
	IncludeTests  bool                   `json:"includeTests"`
	Baseline      *json.RawMessage       `json:"baseline"`
	QRS           *quantum.QRS           `json:"quantumReadinessScore"`
	Agility       *quantum.AgilityReport `json:"agility"`
	Findings      *[]savedFinding        `json:"findings"`
	Runs          *json.RawMessage       `json:"runs"`
}

// loadSavedReport reads a JSON report written by scan or diff.
func loadSavedReport(path string) (*savedReport, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	if fi.Size() > maxSavedReportBytes {
		return nil, fmt.Errorf("%s is larger than %d MB", path, maxSavedReportBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rep, err := parseSavedReport(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rep, nil
}

// parseSavedReport decodes report bytes and rejects what is not a JSON
// report of the layout this version writes.
func parseSavedReport(data []byte) (*savedReport, error) {
	var rep savedReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("not a JSON report: %w", err)
	}
	switch {
	case rep.Runs != nil:
		return nil, errors.New("this is a SARIF log; check needs the JSON report (scan --format json)")
	case rep.SchemaVersion == "" || rep.Findings == nil:
		return nil, errors.New(`not an oqs-scanner JSON report (expected "schemaVersion" and "findings"); write one with scan --format json`)
	case rep.Tool != output.ToolName:
		return nil, fmt.Errorf("the report was written by %q, not %s", rep.Tool, output.ToolName)
	case rep.SchemaVersion != output.SchemaVersion:
		return nil, fmt.Errorf("unsupported schemaVersion %q (this version of oqs-scanner reads schemaVersion %q); regenerate the report with scan --format json",
			rep.SchemaVersion, output.SchemaVersion)
	}
	return &rep, nil
}

// gateInputs rebuilds what scan evaluated its gates on:
//
//   - inventory: every finding of the report;
//   - gated and gatedResult: the findings and result the gates apply to.
//     For a report written with --baseline these are the findings marked
//     new, as in the scan (see gatedView);
//   - ix: the path and fingerprint the report gives each finding.
//
// Finding paths stay relative to the scan target, as the report has them.
func (rep *savedReport) gateInputs() (inventory, gated []findings.UnifiedFinding, gatedResult output.ScanResult, ix *findingIndex) {
	saved := *rep.Findings
	inventory = make([]findings.UnifiedFinding, len(saved))
	refs := make(map[findingKey]findingRef, len(saved))
	for i := range saved {
		f := saved[i].UnifiedFinding
		// The scan counted test and generated files when it ran with
		// --include-tests; the flag is not serialized per finding.
		f.CountNonProduction = rep.IncludeTests
		inventory[i] = f
		path := f.Location.File
		if f.Location.InnerPath != "" {
			path += "!" + f.Location.InnerPath
		}
		refs[keyOf(&f)] = findingRef{path: path, fingerprint: saved[i].Fingerprint}
	}
	ix = &findingIndex{refs: refs}

	gatedResult = output.ScanResult{
		Version:  rep.Version,
		Summary:  rep.Summary,
		QRS:      rep.QRS,
		Agility:  rep.Agility,
		Findings: inventory,
	}
	gated = inventory
	if rep.Baseline != nil {
		gated = nil
		s := &gatedResult.Summary
		s.QuantumVulnerable, s.QuantumSafe, s.QuantumResistant = 0, 0, 0
		for i := range saved {
			if saved[i].BaselineState != output.BaselineNew {
				continue
			}
			gated = append(gated, inventory[i])
			switch inventory[i].QuantumRisk {
			case findings.QRVulnerable:
				s.QuantumVulnerable++
			case findings.QRSafe:
				s.QuantumSafe++
			case findings.QRResistant:
				s.QuantumResistant++
			}
		}
	}
	return inventory, gated, gatedResult, ix
}

// checkResult is the JSON output of the check command.
type checkResult struct {
	Report     string                     `json:"report"`
	Target     string                     `json:"target,omitempty"`
	Findings   int                        `json:"findings"`
	Pass       bool                       `json:"pass"`
	Policy     *output.PolicyVerdict      `json:"policy,omitempty"`
	Compliance []output.ComplianceVerdict `json:"compliance,omitempty"`
}

func checkCmd() *cobra.Command {
	var (
		reportPath      string
		policyFile      string
		complianceFlags []string
		failOn          string
		format          string
	)
	cmd := &cobra.Command{
		Use:   "check --report <report.json>",
		Short: "Evaluate a policy or compliance frameworks against a saved JSON report, without scanning",
		Long: `Evaluate a policy file, a severity threshold or compliance frameworks
against the findings of a saved JSON report (scan --format json). Nothing is
scanned and no engine runs, so a new rule can be applied to an existing
inventory in seconds.

Examples:
  oqs-scanner check --report inventory.json --policy advisory.yaml
  oqs-scanner check --report inventory.json --compliance us-eo-14412,nsa-pqc-immediate-actions
  oqs-scanner check --report inventory.json --fail-on critical --format json

The gates are the ones scan applies: findings in test, fixture, example and
generated files are not gated unless the report was written with
--include-tests, and for a report written with --baseline only the findings
it marks as new are evaluated. The .oqs-scanner.yaml of the scanned
repository is not read; give the policy with --policy.

Exit code 1 when the policy or a framework fails, 0 otherwise.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if reportPath == "" {
				return errors.New("--report is required: the JSON report to check (write one with scan --format json --output report.json)")
			}
			if format != "table" && format != "json" {
				return fmt.Errorf("--format must be table or json (got %q)", format)
			}
			var cfg config.Config
			if err := applyPolicyFile(&cfg, policyFile); err != nil {
				return err
			}
			if !cmd.Flags().Changed("fail-on") && cfg.Policy.FailOn != "" {
				failOn = cfg.Policy.FailOn
			}
			if err := normalizeFailOnInPlace(&failOn); err != nil {
				return err
			}
			complianceFlags = expandComplianceAll(complianceFlags)
			if err := validateComplianceFlags(complianceFlags); err != nil {
				return err
			}
			if policyFile == "" && failOn == "" && len(complianceFlags) == 0 {
				return errors.New("nothing to check: give --policy, --fail-on or --compliance")
			}

			rep, err := loadSavedReport(reportPath)
			if err != nil {
				return fmt.Errorf("--report: %w", err)
			}
			inventory, gated, gatedResult, ix := rep.gateInputs()
			policyOut := computePolicy(cfg, failOn, gated, gatedResult, ix, false)
			complianceOut := computeCompliance(complianceFlags, inventory, gated, ix, complianceStrictEnabled())

			// The table format prints the verdicts on stdout: they are
			// this command's result. With --format json stdout carries the
			// JSON document and the same lines go to stderr.
			stdout := cmd.OutOrStdout()
			text := stdout
			if format == "json" {
				text = cmd.ErrOrStderr()
			} else {
				fmt.Fprintf(text, "Report: %s: %s (%s %s, target %s)\n",
					reportPath, countNoun(len(inventory), "finding"), rep.Tool, rep.Version, rep.Target)
				if rep.Baseline != nil {
					fmt.Fprintf(text, "The report was written with a baseline: %s new since it, and only those are evaluated.\n",
						countNoun(len(gated), "finding"))
				}
				if v := policyOut.verdict; v != nil && v.Pass {
					fmt.Fprintln(text, "Policy: PASS")
				} else if v != nil {
					fmt.Fprintf(text, "Policy: FAIL (%s)\n", countNoun(len(v.Violations), "violation"))
				}
			}
			policyErr := policyOut.report(text, false)
			complianceErr := reportCompliance(text, complianceOut, false, "")
			gateErr := policyErr
			if gateErr == nil {
				gateErr = complianceErr
			}
			if gateErr != nil && !errors.Is(gateErr, errFailOn) {
				return gateErr
			}

			if format == "json" {
				res := checkResult{
					Report:     reportPath,
					Target:     rep.Target,
					Findings:   len(inventory),
					Pass:       gateErr == nil,
					Policy:     policyOut.verdict,
					Compliance: complianceVerdicts(complianceOut),
				}
				if err := writeIndentedJSON(stdout, res); err != nil {
					return err
				}
			}
			return gateErr
		},
	}
	cmd.Flags().StringVar(&reportPath, "report", "", "JSON report to check (written by scan --format json)")
	addPolicyFileFlag(cmd, &policyFile)
	cmd.Flags().StringSliceVar(&complianceFlags, "compliance", nil, "Compliance framework(s) to evaluate (comma-separated or repeated flag). Supported: "+strings.Join(compliance.SupportedIDs(), ", ")+", or \"all\".")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with code 1 if any finding is at or above this severity (critical, high, medium, low); overrides failOn of the policy file")
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table or json")
	addComplianceStrictFlag(cmd)
	return cmd
}

// countNoun is "1 finding" / "3 findings".
func countNoun(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// writeIndentedJSON writes v as indented JSON followed by a newline.
func writeIndentedJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
