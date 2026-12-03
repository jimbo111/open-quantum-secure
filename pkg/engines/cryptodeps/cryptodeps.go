package cryptodeps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// rawOutput mirrors the JSON document `cryptodeps analyze --format json`
// writes (cryptodeps 1.x): one entry per manifest found under the target.
type rawOutput struct {
	Projects []rawProject `json:"projects"`
}

// rawProject is one manifest (go.mod, package.json, requirements.txt,
// pyproject.toml, pom.xml) and the dependencies it declares.
type rawProject struct {
	Manifest     string     `json:"manifest"` // absolute path
	Ecosystem    string     `json:"ecosystem"`
	Dependencies []rawEntry `json:"dependencies"`
}

// rawEntry pairs a declared dependency with what the crypto database knows
// about it. Analysis is nil for a dependency the database does not cover.
type rawEntry struct {
	Dependency rawDependency `json:"dependency"`
	Analysis   *rawAnalysis  `json:"analysis"`
}

type rawDependency struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"` // go, npm, pypi, maven
	Line      int    `json:"line"`      // 1-based line in the manifest, 0 if unknown
}

type rawAnalysis struct {
	Crypto []rawCryptoUsage `json:"crypto"`
}

// rawCryptoUsage is one algorithm a dependency provides.
type rawCryptoUsage struct {
	Algorithm    string `json:"algorithm"`
	Type         string `json:"type"`         // encryption, signature, hash, key-exchange
	Confidence   string `json:"confidence"`   // verified, high, medium, low
	Basis        string `json:"basis"`        // verified, inferred, source
	Reachability string `json:"reachability"` // CONFIRMED, REACHABLE, AVAILABLE, UNKNOWN; absent when not analyzed (non-Go)
}

// Engine is the cryptodeps engine wrapper.
type Engine struct {
	binaryPath string
}

// New creates a cryptodeps engine, searching for the binary in known locations.
func New(engineDirs ...string) *Engine {
	e := &Engine{}
	e.binaryPath = e.findBinary(engineDirs)
	return e
}

func (e *Engine) Name() string       { return "cryptodeps" }
func (e *Engine) Tier() engines.Tier { return engines.Tier3SCA }
func (e *Engine) Available() bool    { return e.binaryPath != "" }
func (e *Engine) Version() string    { return engines.ProbeVersion(e.binaryPath) }

// SupportedLanguages lists the ecosystems whose manifests cryptodeps 1.x
// parses: go.mod, package.json, requirements.txt / pyproject.toml, pom.xml.
func (e *Engine) SupportedLanguages() []string {
	return []string{"go", "java", "python", "javascript", "typescript"}
}

// noManifestMarker is what cryptodeps prints (exit 2) when the target holds
// no manifest it can read. That is "nothing to analyze", not a failure.
const noManifestMarker = "no supported manifest files found"

// scanArgs builds the cryptodeps 1.x command line.
//
//   - --fail-on none: the default (vulnerable) exits 1 whenever a
//     quantum-vulnerable algorithm is found; findings are not an error here.
//   - --offline: without it cryptodeps contacts GitHub before every scan to
//     refresh its database, and treats a target that is not a local path as a
//     repository to fetch. A scan stays local and repeatable; the database is
//     the one `cryptodeps update` last downloaded, or the built-in one.
//   - "--" keeps a target that begins with "-" from being read as a flag.
func scanArgs(target string) []string {
	return []string{"analyze", "--format", "json", "--fail-on", "none", "--offline", "--", target}
}

// Scan runs the cryptodeps binary and normalizes its JSON output into UnifiedFindings.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if !e.Available() {
		return nil, fmt.Errorf("cryptodeps binary not found")
	}

	data, stderrMsg, runErr := engines.RunSubprocess(ctx, e.binaryPath, scanArgs(opts.TargetPath)...)

	// Propagate context cancellation before attempting to parse partial output.
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if len(bytes.TrimSpace(data)) == 0 {
		if runErr != nil {
			if strings.Contains(stderrMsg, noManifestMarker) {
				return nil, nil
			}
			if stderrMsg != "" {
				return nil, fmt.Errorf("cryptodeps exited: %w: %s", runErr, stderrMsg)
			}
			return nil, fmt.Errorf("cryptodeps exited: %w", runErr)
		}
		return nil, nil
	}

	var raw rawOutput
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("cryptodeps JSON parse: %w", err)
	}

	result := normalize(raw, opts.TargetPath)

	// With --fail-on none a non-zero exit is an analysis error (exit 2, e.g. a
	// manifest that could not be read). Keep what was parsed and report it.
	if runErr != nil {
		if stderrMsg != "" {
			return result, fmt.Errorf("cryptodeps exited: %w: %s", runErr, stderrMsg)
		}
		return result, fmt.Errorf("cryptodeps exited: %w", runErr)
	}

	return result, nil
}

// normalize converts cryptodeps output into UnifiedFindings. A dependency
// that provides cryptography yields one dependency finding plus one algorithm
// finding per algorithm, all located at the manifest line that declares it.
// Dependencies with no known cryptography are not reported.
func normalize(raw rawOutput, targetPath string) []findings.UnifiedFinding {
	var result []findings.UnifiedFinding

	for _, proj := range raw.Projects {
		file := proj.Manifest
		if file == "" {
			file = targetPath
		}
		for _, entry := range proj.Dependencies {
			dep := entry.Dependency
			if dep.Name == "" || entry.Analysis == nil || len(entry.Analysis.Crypto) == 0 {
				continue
			}
			eco := dep.Ecosystem
			if eco == "" {
				eco = proj.Ecosystem
			}
			library := &findings.Dependency{Library: dep.Name, Version: dep.Version}
			loc := findings.Location{File: file, Line: dep.Line}

			result = append(result, findings.UnifiedFinding{
				Location:      loc,
				Confidence:    findings.ConfidenceMedium,
				SourceEngine:  "cryptodeps",
				Reachable:     findings.ReachableUnknown,
				RawIdentifier: packageID(eco, dep.Name, dep.Version),
				Dependency:    library,
			})

			for _, usage := range entry.Analysis.Crypto {
				if usage.Algorithm == "" {
					continue // skip malformed entries
				}
				lib := *library
				result = append(result, findings.UnifiedFinding{
					Location:      loc,
					Confidence:    confidenceFrom(usage),
					SourceEngine:  "cryptodeps",
					Reachable:     reachabilityFrom(usage.Reachability),
					RawIdentifier: usage.Algorithm,
					Algorithm: &findings.Algorithm{
						Name:      usage.Algorithm,
						Primitive: primitiveFrom(usage.Type, usage.Algorithm),
					},
					Dependency: &lib,
				})
			}
		}
	}

	return result
}

// packageID renders the dependency as a Package URL so that the dependency
// finding dedupes against the same package reported by syft or cdxgen (see
// findings.DedupeKey). Unknown ecosystems fall back to "name@version".
func packageID(ecosystem, name, version string) string {
	var typ string
	switch strings.ToLower(ecosystem) {
	case "go":
		typ = "golang"
	case "npm":
		typ = "npm"
		name = strings.Replace(name, "@", "%40", 1)
	case "pypi":
		typ = "pypi"
	case "maven":
		typ = "maven"
		name = strings.Replace(name, ":", "/", 1) // groupId:artifactId
	}
	id := name
	if typ != "" {
		id = "pkg:" + typ + "/" + name
	}
	if version != "" {
		id += "@" + version
	}
	return id
}

// primitiveFrom maps the cryptodeps usage type onto our primitive names.
//
// cryptodeps files every JWT algorithm under "signature", including the
// HMAC-based HS256/HS384/HS512, and both ciphers and RSA under "encryption".
// Passing those through would classify a symmetric MAC as a quantum-broken
// signature, so the algorithm name decides where the type is too coarse.
func primitiveFrom(usageType, algorithm string) string {
	upper := strings.ToUpper(algorithm)
	switch strings.ToLower(usageType) {
	case "signature":
		if strings.HasPrefix(upper, "HS") || strings.HasPrefix(upper, "HMAC") {
			return "mac"
		}
		return "signature"
	case "encryption":
		for _, p := range []string{"RSA", "ELGAMAL", "ECIES"} {
			if strings.HasPrefix(upper, p) {
				return "asymmetric"
			}
		}
		return "symmetric"
	case "hash":
		return "hash"
	case "key-exchange":
		return "key-exchange"
	default:
		return ""
	}
}

// confidenceFrom grades a usage. Most database records are "inferred" from a
// package's name and description without reading it; those rank low. Curated
// records and source analysis say what the package provides, not that the
// scanned project calls it, so they stay at medium.
func confidenceFrom(u rawCryptoUsage) findings.Confidence {
	if strings.EqualFold(u.Basis, "inferred") || strings.EqualFold(u.Confidence, "low") {
		return findings.ConfidenceLow
	}
	return findings.ConfidenceMedium
}

// reachabilityFrom maps the cryptodeps call-graph verdict (Go projects only)
// to a Reachability constant. CONFIRMED and REACHABLE both mean a path from
// the project's code exists; AVAILABLE means the analysis ran and found none.
func reachabilityFrom(r string) findings.Reachability {
	switch strings.ToUpper(r) {
	case "CONFIRMED", "REACHABLE":
		return findings.ReachableYes
	case "AVAILABLE":
		return findings.ReachableNo
	default:
		return findings.ReachableUnknown
	}
}

// findBinary locates the cryptodeps binary.
func (e *Engine) findBinary(extraDirs []string) string {
	return engines.FindBinary(extraDirs, "cryptodeps")
}

func isExecutable(path string) bool {
	return engines.IsExecutable(path)
}
