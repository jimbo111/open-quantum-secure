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
	} `json:"findings"`
	Runs *[]struct {
		Results []struct {
			PartialFingerprints map[string]string `json:"partialFingerprints"`
		} `json:"results"`
		Properties struct {
			Omitted []string `json:"oqs:omittedFingerprints"`
		} `json:"properties"`
	} `json:"runs"`
}

// Load reads a baseline from an oqs-scanner JSON or SARIF report.
func Load(path string) (*Set, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("read baseline: %s is a directory", path)
	}
	if fi.Size() > maxBaselineBytes {
		return nil, fmt.Errorf("read baseline: %s is larger than %d MB", path, maxBaselineBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	set, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	return set, nil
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
					set.Fingerprints[fp] = true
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
					set.Fingerprints[fp] = true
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
			set.Fingerprints[f.Fingerprint] = true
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
