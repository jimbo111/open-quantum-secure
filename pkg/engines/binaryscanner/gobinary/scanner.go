package gobinary

import (
	"context"
	"debug/buildinfo"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const sourceEngine = "binary-scanner"

// artifactType is the ArtifactType of every finding from this scanner.
const artifactType = "go-binary"

// IsGoBinary reports whether the file at path is a compiled Go binary that
// contains embedded build information. A non-Go file or any file that cannot
// be read returns false without an error.
func IsGoBinary(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	_, err = buildinfo.Read(f)
	return err == nil
}

// Scan inspects the Go binary at path (ELF, PE or Mach-O) and returns its
// cryptographic findings from two sources:
//
//  1. Module dependencies recorded in the build information, matched
//     against the knowledge base by longest module-path prefix. Build
//     information lists third-party modules only, never the standard
//     library.
//  2. The function table (pclntab), which names every function linked into
//     the binary, standard library included, and survives -ldflags=-s. A
//     function from crypto/rsa, crypto/ecdsa, crypto/mlkem, ... is evidence
//     that the binary contains that algorithm.
//
// A file without Go build information is not a Go binary: (nil, nil) is
// returned so callers can continue with other scanners.
//
// The context is respected for cancellation; the underlying reads are
// synchronous, so cancellation is checked between the stages.
func Scan(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("gobinary scan: %w", err)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("gobinary open %q: %w", path, err)
	}
	defer f.Close()

	info, err := buildinfo.Read(f)
	if err != nil {
		// No build info — not a Go binary. Non-fatal.
		return nil, nil //nolint:nilerr
	}

	// Check for cancellation after the (potentially slow) read.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("gobinary scan: %w", err)
	}

	c := &collector{path: path, seenAlg: make(map[string]bool), seenDep: make(map[string]bool)}

	for _, dep := range info.Deps {
		if dep == nil {
			continue
		}
		// Honour replace directives: use the replacement module path for KB lookup
		// so that forks and vendored copies are correctly identified.
		lookupPath := dep.Path
		version := dep.Version
		if dep.Replace != nil {
			lookupPath = dep.Replace.Path
			version = dep.Replace.Version
		}
		if entry := LookupPrefix(lookupPath); entry != nil {
			c.addModule(entry, dep.Path, version)
		}
	}

	names := functionNames(f)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("gobinary scan: %w", err)
	}
	c.addFunctions(names, info.GoVersion)
	c.addToolchain(info.GoVersion)

	return c.result, nil
}

// collector accumulates findings for one binary, one per algorithm and one
// per module dependency.
type collector struct {
	path    string
	seenAlg map[string]bool
	seenDep map[string]bool
	result  []findings.UnifiedFinding
}

func (c *collector) finding(raw string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location: findings.Location{
			File:         c.path,
			ArtifactType: artifactType,
		},
		Confidence:    findings.ConfidenceMedium,
		SourceEngine:  sourceEngine,
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: raw,
	}
}

// addToolchain records the Go standard library the binary was built with as
// a dependency, when the binary links any cryptography: the toolchain
// version decides which algorithms crypto/* can offer at all (ML-KEM and the
// X25519MLKEM768 TLS default arrive with Go 1.24), so it is the "library
// version" a PQC-readiness check needs for a Go binary.
func (c *collector) addToolchain(goVersion string) {
	if len(c.result) == 0 {
		return
	}
	m := goToolchainRE.FindStringSubmatch(goVersion)
	if m == nil {
		return
	}
	version := m[1]
	uf := c.finding("pkg:golang/stdlib@" + version)
	uf.Dependency = &findings.Dependency{Library: "stdlib", Version: version}
	uf.AlgorithmSource = findings.AlgSourceLibraryDefault
	c.result = append(c.result, uf)
}

// goToolchainRE extracts the release number from a toolchain version such
// as "go1.25.0", "go1.24rc1" or "devel go1.26-abcdef".
var goToolchainRE = regexp.MustCompile(`go(1\.\d+(?:\.\d+)?)`)

// addModule records a third-party module dependency. A multi-purpose module
// is reported as a dependency only; a single-purpose module additionally
// yields one finding per algorithm it implements.
func (c *collector) addModule(entry *KBEntry, modPath, version string) {
	dep := &findings.Dependency{Library: modPath, Version: version}
	if entry.Primitive == PrimitiveMixed || len(entry.Algorithms) == 0 || len(entry.Variants) > 0 {
		key := modPath + "@" + version
		if c.seenDep[key] {
			return
		}
		c.seenDep[key] = true
		uf := c.finding(modPath)
		uf.Dependency = dep
		c.result = append(c.result, uf)
		return
	}
	for _, alg := range entry.Algorithms {
		if c.seenAlg[alg] {
			continue
		}
		c.seenAlg[alg] = true
		uf := c.finding(modPath)
		uf.Algorithm = &findings.Algorithm{Name: alg, Primitive: entry.Primitive}
		uf.Dependency = dep
		c.result = append(c.result, uf)
	}
}

// addAlgorithm records an algorithm proven by a linked function.
func (c *collector) addAlgorithm(name, primitive, raw string) {
	if c.seenAlg[name] {
		return
	}
	c.seenAlg[name] = true
	uf := c.finding(raw)
	uf.Algorithm = &findings.Algorithm{Name: name, Primitive: primitive}
	c.result = append(c.result, uf)
}

// addFunctions matches linked function names against the knowledge-base
// entries that opt into symbol matching.
func (c *collector) addFunctions(names []string, goVersion string) {
	// One knowledge-base lookup per distinct package, not per function.
	entryFor := make(map[string]*KBEntry)
	tlsFunc := ""

	for _, name := range names {
		pkg := packagePath(name)
		if pkg == "" {
			continue
		}
		entry, cached := entryFor[pkg]
		if !cached {
			entry = LookupPrefix(canonicalPackage(pkg))
			if entry != nil && !entry.Symbols {
				entry = nil
			}
			entryFor[pkg] = entry
		}
		if entry == nil {
			continue
		}
		if entry.Module == "crypto/tls" && tlsFunc == "" {
			tlsFunc = name
		}
		if len(entry.Variants) == 0 {
			for _, alg := range entry.Algorithms {
				c.addAlgorithm(alg, entry.Primitive, name)
			}
			continue
		}
		// Parameter-set variants: the function name decides
		// (GenerateKey768, (*DecapsulationKey1024).Bytes), then the package
		// path (.../mlkem/mlkem768). Shared helpers match neither.
		fn := name[len(pkg):]
		matched := false
		for _, v := range entry.Variants {
			if containsNumber(fn, v) {
				c.addAlgorithm(entry.Algorithms[0]+"-"+v, entry.Primitive, name)
				matched = true
			}
		}
		if matched {
			continue
		}
		for _, v := range entry.Variants {
			if containsNumber(pkg, v) {
				c.addAlgorithm(entry.Algorithms[0]+"-"+v, entry.Primitive, name)
			}
		}
	}

	// crypto/tls offers the X25519MLKEM768 hybrid key exchange by default
	// from Go 1.24 (when Config.CurvePreferences is unset; GODEBUG
	// tlsmlkem=0 turns it off). The ML-KEM implementation must be linked
	// too, which it always is when crypto/tls is.
	if tlsFunc != "" && c.seenAlg["ML-KEM-768"] && goMinorVersion(goVersion) >= 24 {
		if !c.seenAlg["X25519MLKEM768"] {
			c.addAlgorithm("X25519MLKEM768", "kem", "crypto/tls default key exchange ("+goVersion+")")
			// Not chosen by the program: the toolchain's default.
			c.result[len(c.result)-1].AlgorithmSource = findings.AlgSourceLibraryDefault
		}
	}
}

// containsNumber reports whether s contains num as a whole number, i.e. not
// as part of a longer digit run ("1024" does not contain "102" or "24").
func containsNumber(s, num string) bool {
	for off := 0; ; {
		i := strings.Index(s[off:], num)
		if i < 0 {
			return false
		}
		start := off + i
		end := start + len(num)
		before := start > 0 && isDigit(s[start-1])
		after := end < len(s) && isDigit(s[end])
		if !before && !after {
			return true
		}
		off = start + 1
	}
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// goVersionRE extracts the minor version from a toolchain version such as
// "go1.25.0", "go1.24rc1" or "devel go1.26-abcdef".
var goVersionRE = regexp.MustCompile(`go1\.(\d+)`)

// goMinorVersion returns N for a Go 1.N toolchain version string, or 0 when
// the version cannot be determined.
func goMinorVersion(v string) int {
	m := goVersionRE.FindStringSubmatch(v)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}
