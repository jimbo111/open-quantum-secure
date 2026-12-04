package output

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// JUnit XML, as consumed by GitLab (artifacts:reports:junit), Jenkins,
// Azure Pipelines and most CI test-report widgets.

type junitTestsuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestsuite `xml:"testsuite"`
}

type junitTestsuite struct {
	Name       string          `xml:"name,attr"`
	Tests      int             `xml:"tests,attr"`
	Failures   int             `xml:"failures,attr"`
	Errors     int             `xml:"errors,attr"`
	Skipped    int             `xml:"skipped,attr"`
	Time       string          `xml:"time,attr"`
	Timestamp  string          `xml:"timestamp,attr"`
	Properties []junitProperty `xml:"properties>property,omitempty"`
	Cases      []junitTestcase `xml:"testcase"`
}

type junitProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitTestcase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	File      string        `xml:"file,attr,omitempty"`
	Line      int           `xml:"line,attr,omitempty"`
	Time      string        `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

// WriteJUnit writes one JUnit test case per finding. A finding is a failed
// test when it is at or above the --fail-on severity ("high" when no
// threshold was given) and not already in the --baseline; every other
// finding is a passing test, so the report still lists the full inventory.
func WriteJUnit(w io.Writer, result ScanResult) error {
	entries := result.Entries()
	start, end := result.scanTimes()
	seconds := fmt.Sprintf("%.3f", end.Sub(start).Seconds())

	suite := junitTestsuite{
		Name:      ToolName,
		Tests:     len(entries),
		Time:      seconds,
		Timestamp: start.Format("2006-01-02T15:04:05"),
		Properties: []junitProperty{
			{Name: "oqs.version", Value: result.Version},
			{Name: "oqs.failureThreshold", Value: failureThreshold(result)},
		},
		Cases: make([]junitTestcase, 0, len(entries)),
	}
	if result.QRS != nil {
		suite.Properties = append(suite.Properties,
			junitProperty{Name: "oqs.quantumReadinessScore", Value: fmt.Sprint(result.QRS.Score)})
	}
	if result.Baseline != nil {
		n, u := result.BaselineCounts()
		suite.Properties = append(suite.Properties,
			junitProperty{Name: "oqs.baseline.new", Value: fmt.Sprint(n)},
			junitProperty{Name: "oqs.baseline.unchanged", Value: fmt.Sprint(u)})
	}
	for _, e := range entries {
		f := e.Finding
		tc := junitTestcase{
			Name:      xmlSafe(fmt.Sprintf("%s: %s at %s", e.RuleID, findingSubject(f), locationLabel(e))),
			Classname: xmlSafe(e.RuleID),
			Time:      "0",
			SystemOut: "fingerprint=" + e.Fingerprint,
		}
		if !e.Network {
			tc.File = xmlSafe(e.RepoPath)
			tc.Line = f.Location.Line
		}
		if e.Failing {
			suite.Failures++
			text := buildMessage(f)
			if rem := remediationText(f); rem != "" {
				text += "\n" + rem
			}
			text += "\nLocation: " + locationLabel(e) + "\nFingerprint: " + e.Fingerprint
			tc.Failure = &junitFailure{
				Message: xmlSafe(fmt.Sprintf("%s severity: %s", severityLabel(f.Severity), shortFindingText(f))),
				Type:    xmlSafe(string(f.Severity)),
				Text:    xmlSafe(text),
			}
		}
		suite.Cases = append(suite.Cases, tc)
	}
	doc := junitTestsuites{
		Name:     ToolName,
		Tests:    suite.Tests,
		Failures: suite.Failures,
		Time:     seconds,
		Suites:   []junitTestsuite{suite},
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// failureThreshold is the severity at which report formats present a
// finding as a failure.
func failureThreshold(result ScanResult) string {
	if result.FailOn != "" {
		return result.FailOn
	}
	return DefaultFailureSeverity
}

// findingSubject names what was found: the algorithm, library or raw rule.
func findingSubject(f findings.UnifiedFinding) string {
	switch {
	case f.Dependency != nil && f.Dependency.Library != "":
		if f.Dependency.Version != "" {
			return f.Dependency.Library + "@" + f.Dependency.Version
		}
		return f.Dependency.Library
	case f.Algorithm != nil && f.Algorithm.Name != "":
		return f.Algorithm.Name
	case f.RawIdentifier != "":
		return f.RawIdentifier
	}
	return "cryptographic usage"
}

// locationLabel is "path:line" (repository-relative) or the endpoint.
func locationLabel(e Entry) string {
	if e.Network || e.Finding.Location.Line <= 0 {
		return e.RepoPath
	}
	return fmt.Sprintf("%s:%d", e.RepoPath, e.Finding.Location.Line)
}

// shortFindingText is a one-line description with the migration target.
func shortFindingText(f findings.UnifiedFinding) string {
	text := findingSubject(f)
	if f.QuantumRisk != "" && f.QuantumRisk != findings.QRUnknown {
		text += " (" + string(f.QuantumRisk) + ")"
	}
	if f.TargetAlgorithm != "" {
		text += " — migrate to " + f.TargetAlgorithm
	}
	return text
}

func severityLabel(s findings.Severity) string {
	if s == "" {
		return "Unknown"
	}
	return strings.ToUpper(string(s[:1])) + string(s[1:])
}

// xmlSafe drops characters XML 1.0 cannot represent (control characters
// other than tab, newline and carriage return), which encoding/xml would
// otherwise replace with U+FFFD.
func xmlSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return r
		}
		if r < 0x20 || r == 0xFFFE || r == 0xFFFF {
			return -1
		}
		return r
	}, s)
}
