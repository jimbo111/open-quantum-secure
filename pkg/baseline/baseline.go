// Package baseline reads the finding fingerprints out of an earlier
// oqs-scanner report so a later scan can tell new findings from existing
// ones (--baseline).
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// FingerprintKey is the SARIF partialFingerprints key the scanner writes.
// It must match output.FingerprintKey (asserted by a test in cmd).
const FingerprintKey = fingerprintKeyPrefix + FingerprintVersion

// FingerprintVersion is the fingerprint format this scanner computes and
// the only one a baseline can be matched on. It must match
// output.FingerprintVersion.
const FingerprintVersion = "2"

const fingerprintKeyPrefix = "oqsFingerprint/v"

// OmittedFingerprintsProperty is the SARIF run property listing the
// fingerprints of findings the scanner left out of the results
// (quantum-safe, informational, over the result cap). It must match
// output.OmittedFingerprintsProperty.
const OmittedFingerprintsProperty = "oqs:omittedFingerprints"

// maxBaselineBytes bounds the baseline file read into memory.
const maxBaselineBytes = 512 << 20

// Set is the fingerprints found in a baseline report.
type Set struct {
	// Format is "json" or "sarif".
	Format       string
	Fingerprints map[string]bool

	// Entries describes each fingerprinted finding once, in report order,
	// with as much detail as the report format carries (see Entry). Every
	// key of Fingerprints has an entry.
	Entries []Entry
}

// Entry is what a report says about one fingerprinted finding: enough to
// name it in an inventory comparison. A JSON report fills every field it
// has a value for; a SARIF log only RuleID, Severity (the result level),
// File and Line, and nothing but the fingerprint for findings it left out
// of its results.
type Entry struct {
	Fingerprint  string `json:"fingerprint"`
	RuleID       string `json:"ruleId,omitempty"`
	Severity     string `json:"severity,omitempty"`
	QuantumRisk  string `json:"quantumRisk,omitempty"`
	Algorithm    string `json:"algorithm,omitempty"`
	KeySize      int    `json:"keySize,omitempty"`
	Curve        string `json:"curve,omitempty"`
	Library      string `json:"library,omitempty"`
	File         string `json:"file,omitempty"`
	Line         int    `json:"line,omitempty"`
	SourceEngine string `json:"sourceEngine,omitempty"`
}

// Name is what the entry found: the algorithm, else the library, else the
// rule ID.
func (e Entry) Name() string {
	switch {
	case e.Algorithm != "":
		return e.Algorithm
	case e.Library != "":
		return e.Library
	}
	return e.RuleID
}

// Location is "file:line", "file" when the line is unknown, or "".
func (e Entry) Location() string {
	if e.File == "" || e.Line <= 0 {
		return e.File
	}
	return fmt.Sprintf("%s:%d", e.File, e.Line)
}

// add records e unless its fingerprint is already in the set.
func (s *Set) add(e Entry) {
	if s.Fingerprints[e.Fingerprint] {
		return
	}
	s.Fingerprints[e.Fingerprint] = true
	s.Entries = append(s.Entries, e)
}

// Diff is the difference between two reports of the same target.
type Diff struct {
	// Added are the findings only the newer report has, Resolved the ones
	// only the older report has; both in report order.
	Added    []Entry
	Resolved []Entry
	// Unchanged counts the findings present in both.
	Unchanged int
}

// Compare returns what changed from older to newer. Findings are matched
// by fingerprint, which stays the same when a finding moves within its
// file or the scan runs with a different set of engines.
func Compare(older, newer *Set) Diff {
	var d Diff
	for _, e := range newer.Entries {
		if older.Fingerprints[e.Fingerprint] {
			d.Unchanged++
		} else {
			d.Added = append(d.Added, e)
		}
	}
	for _, e := range older.Entries {
		if !newer.Fingerprints[e.Fingerprint] {
			d.Resolved = append(d.Resolved, e)
		}
	}
	return d
}

// ErrNoFingerprints is returned for a report that has findings but no
// fingerprints: it was written by a release that predates them (or by
// another tool) and cannot serve as a baseline.
var ErrNoFingerprints = errors.New("baseline report has findings but no fingerprints; regenerate it with this version of oqs-scanner (scan --format json or sarif)")

// ErrOldFingerprints is returned for a report whose fingerprints were
// computed in an earlier format. They can never match a current scan, so
// using the report would present every existing finding as new.
var ErrOldFingerprints = errors.New("baseline report carries fingerprints in an older format than this version of oqs-scanner computes (v" + FingerprintVersion + "); regenerate it (scan --format json or sarif)")

type jsonReport struct {
	FingerprintVersion string `json:"fingerprintVersion"`
	Findings           *[]struct {
		Fingerprint string `json:"fingerprint"`
		RuleID      string `json:"ruleId"`
		Severity    string `json:"severity"`
		QuantumRisk string `json:"quantumRisk"`
		Source      string `json:"sourceEngine"`
		Location    struct {
			File string `json:"file"`
			Line int    `json:"line"`
		} `json:"location"`
		Algorithm *struct {
			Name    string `json:"name"`
			KeySize int    `json:"keySize"`
			Curve   string `json:"curve"`
		} `json:"algorithm"`
		Dependency *struct {
			Library string `json:"library"`
		} `json:"dependency"`
	} `json:"findings"`
	Runs *[]struct {
		Results []struct {
			RuleID              string            `json:"ruleId"`
			Level               string            `json:"level"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Locations           []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
		Properties struct {
			Omitted []string `json:"oqs:omittedFingerprints"`
		} `json:"properties"`
	} `json:"runs"`
}

// Load reads a baseline from an oqs-scanner JSON or SARIF report.
func Load(path string) (*Set, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	set, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	return set, nil
}

// Read reads the fingerprinted findings of an oqs-scanner JSON or SARIF
// report that is not being used as a baseline (an inventory comparison).
// It differs from Load only in how errors are worded.
func Read(path string) (*Set, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	set, err := Parse(data)
	if err != nil {
		switch {
		case errors.Is(err, ErrNoFingerprints):
			err = errors.New("the report has findings but no fingerprints; regenerate it with this version of oqs-scanner (scan --format json or sarif)")
		case errors.Is(err, ErrOldFingerprints):
			err = errors.New("the report carries fingerprints in an older format than this version of oqs-scanner computes (v" + FingerprintVersion + "); regenerate it (scan --format json or sarif)")
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return set, nil
}

// readFile reads a report of at most maxBaselineBytes.
func readFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	if fi.Size() > maxBaselineBytes {
		return nil, fmt.Errorf("%s is larger than %d MB", path, maxBaselineBytes>>20)
	}
	return os.ReadFile(path)
}

// Parse reads a baseline from report bytes.
func Parse(data []byte) (*Set, error) {
	var doc jsonReport
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("not a JSON or SARIF report: %w", err)
	}
	set := &Set{Fingerprints: map[string]bool{}}
	total, old := 0, 0
	switch {
	case doc.Runs != nil:
		set.Format = "sarif"
		for _, run := range *doc.Runs {
			for _, res := range run.Results {
				total++
				if fp := res.PartialFingerprints[FingerprintKey]; fp != "" {
					e := Entry{Fingerprint: fp, RuleID: res.RuleID, Severity: res.Level}
					if len(res.Locations) > 0 {
						loc := res.Locations[0].PhysicalLocation
						e.File, e.Line = loc.ArtifactLocation.URI, loc.Region.StartLine
					}
					set.add(e)
					continue
				}
				for k := range res.PartialFingerprints {
					if strings.HasPrefix(k, fingerprintKeyPrefix) {
						old++
						break
					}
				}
			}
			for _, fp := range run.Properties.Omitted {
				total++
				if fp != "" {
					set.add(Entry{Fingerprint: fp})
				}
			}
		}
	case doc.Findings != nil:
		set.Format = "json"
		for _, f := range *doc.Findings {
			total++
			if f.Fingerprint == "" {
				continue
			}
			if doc.FingerprintVersion != FingerprintVersion {
				old++
				continue
			}
			e := Entry{
				Fingerprint:  f.Fingerprint,
				RuleID:       f.RuleID,
				Severity:     f.Severity,
				QuantumRisk:  f.QuantumRisk,
				File:         f.Location.File,
				Line:         f.Location.Line,
				SourceEngine: f.Source,
			}
			if f.Algorithm != nil {
				e.Algorithm, e.KeySize, e.Curve = f.Algorithm.Name, f.Algorithm.KeySize, f.Algorithm.Curve
			}
			if f.Dependency != nil {
				e.Library = f.Dependency.Library
			}
			set.add(e)
		}
	default:
		return nil, errors.New(`not an oqs-scanner report: expected a JSON report ("findings") or a SARIF log ("runs")`)
	}
	if old > 0 {
		return nil, ErrOldFingerprints
	}
	if total > 0 && len(set.Fingerprints) == 0 {
		return nil, ErrNoFingerprints
	}
	return set, nil
}
