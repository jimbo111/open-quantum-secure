package java

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	// maxEntryBytes is the maximum bytes read from a single archive entry (100 MB).
	maxEntryBytes = 100 * 1024 * 1024
	// ctxCheckInterval is the entry count interval between context cancellation checks.
	ctxCheckInterval = 100
	// defaultMaxDepth is the default maximum nesting depth for recursive archives.
	defaultMaxDepth = 3

	sourceEngine = "binary-scanner"
)

// maxTotalEntries is the number of archive entries one ScanArchive call may
// visit, summed over the top-level archive and every nested archive. It
// bounds the work a crafted archive can cause. Real archives are far below
// it (a large Spring Boot fat JAR or kotlin-compiler has tens of thousands
// of entries); when it is reached the scan stops and a warning is printed,
// never silently. A variable so tests can lower it.
var maxTotalEntries = 200_000

// warnf reports a condition that makes the result incomplete. A variable so
// tests can capture it.
var warnf = func(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "WARNING: binary-scanner: "+format+"\n", args...)
}

// ScanArchive opens a JAR/WAR/EAR at path, walks its entries, and returns
// UnifiedFinding results. Nested JAR/WAR/EAR archives are recursively scanned
// up to maxDepth levels.
//
// Findings are aggregated per archive (the top-level one and each nested
// one separately): one finding per distinct algorithm and one per distinct
// crypto API or library, each carrying the first class it was seen in as a
// sample InnerPath. A crypto provider library (BouncyCastle, Tink,
// Conscrypt) is reported once as a dependency, with its version when the
// JAR's metadata gives one; its internals are not reported as usage.
func ScanArchive(ctx context.Context, path string, maxDepth int) ([]findings.UnifiedFinding, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("open archive %q: %w", path, err)
	}
	defer zr.Close()

	s := &archiveScanner{
		ctx:          ctx,
		rootPath:     path,
		artifactType: archiveType(path),
		maxDepth:     maxDepth,
		remaining:    maxTotalEntries,
	}
	err = s.walk(&zr.Reader, "", filepath.Base(path), 0)
	if s.truncated {
		warnf("%s: stopped after %d archive entries; results are incomplete", path, maxTotalEntries)
	}
	return s.result, err
}

// archiveScanner holds the state of one ScanArchive call across recursion.
type archiveScanner struct {
	ctx          context.Context
	rootPath     string // on-disk path of the outermost archive (Location.File)
	artifactType string
	maxDepth     int
	remaining    int  // entry budget left, shared by all nesting levels
	truncated    bool // the budget ran out
	result       []findings.UnifiedFinding
}

// walk iterates over the entries of one archive, handling class files and
// nested archives.
//
// innerPrefix is the chain of nested archive names leading to this archive
// ("" for the top level, else e.g. "lib/service.war" or
// "lib/service.war!WEB-INF/lib/x.jar"); it prefixes the InnerPath of every
// finding. jarName is the archive's own file name.
func (s *archiveScanner) walk(zr *zip.Reader, innerPrefix, jarName string, depth int) error {
	chain := func(name string) string {
		if innerPrefix == "" {
			return name
		}
		return innerPrefix + "!" + name
	}

	// A crypto provider's own JAR is reported as that library, not walked.
	if lib := detectProviderJar(zr, jarName); lib != nil {
		s.result = append(s.result, s.dependencyFinding(lib.name, lib.version, innerPrefix))
		return nil
	}

	agg := newJarAggregate()
	defer func() { s.result = append(s.result, agg.findings(s)...) }()

	for i, f := range zr.File {
		// Periodic context check.
		if i%ctxCheckInterval == 0 {
			if err := s.ctx.Err(); err != nil {
				return err
			}
		}
		// Global entry budget.
		if s.remaining <= 0 {
			s.truncated = true
			return nil
		}
		s.remaining--

		name := f.Name
		if name == "" || strings.HasSuffix(name, "/") {
			continue // skip directories
		}
		// Guard against zip slip: reject entries with path traversal.
		if strings.Contains(name, "..") || filepath.IsAbs(name) {
			continue
		}

		// Size guard (uncompressed).
		if f.UncompressedSize64 > maxEntryBytes {
			continue
		}

		isClass := strings.HasSuffix(name, ".class")
		isArchive := isArchiveEntry(name)

		if !isClass && !isArchive {
			continue
		}

		// Classes of a crypto provider bundled into this archive (a shaded
		// or uber JAR) are the library itself: record it once and skip
		// their internals, which reference every algorithm they implement.
		if isClass {
			if lib := providerOfClass(name); lib != "" {
				agg.addAPI(lib, chain(name))
				continue
			}
		}

		// Read entry content.
		data, err := readZipEntry(f)
		if err != nil {
			// Non-fatal: skip corrupted entries.
			continue
		}

		if isClass {
			ev, err := ParseClassFile(bytes.NewReader(data))
			if err != nil {
				// Non-fatal: malformed class file — skip.
				continue
			}
			// Full chained inner path:
			//   top-level:  "com/App.class"
			//   one level:  "WEB-INF/lib/crypto.jar!com/App.class"
			//   two levels: "lib/svc.war!WEB-INF/lib/crypto.jar!com/App.class"
			agg.addEvidence(ev, chain(name))
		}

		if isArchive && depth < s.maxDepth {
			// Recurse into the nested archive in memory.
			nested, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				// Non-fatal: skip nested archives we cannot parse.
				continue
			}
			if err := s.walk(nested, chain(name), path.Base(name), depth+1); err != nil {
				return err
			}
		}
	}

	return nil
}

// finding returns a finding skeleton located at innerPath of the archive.
func (s *archiveScanner) finding(innerPath, raw string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location: findings.Location{
			File:         s.rootPath,
			InnerPath:    innerPath,
			ArtifactType: s.artifactType,
		},
		Confidence:    findings.ConfidenceMedium,
		SourceEngine:  sourceEngine,
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: raw,
	}
}

func (s *archiveScanner) dependencyFinding(library, version, innerPath string) findings.UnifiedFinding {
	uf := s.finding(innerPath, library)
	uf.Dependency = &findings.Dependency{Library: library, Version: version}
	return uf
}

// jarAggregate collects the distinct algorithms and crypto APIs seen in one
// archive, in first-seen order, each with a sample location.
type jarAggregate struct {
	algs     map[algKey]*algSample
	algOrder []algKey
	apis     map[string]string // API or library → sample InnerPath
	apiOrder []string
}

type algKey struct {
	name, mode, primitive string
	keySize               int
}

type algSample struct {
	innerPath string
	raw       string
}

func newJarAggregate() *jarAggregate {
	return &jarAggregate{algs: make(map[algKey]*algSample), apis: make(map[string]string)}
}

func (a *jarAggregate) addAlgorithm(ca *ClassifiedAlgorithm, raw, innerPath string) {
	k := algKey{ca.Name, ca.Mode, ca.Primitive, ca.KeySize}
	if _, ok := a.algs[k]; ok {
		return
	}
	a.algs[k] = &algSample{innerPath: innerPath, raw: raw}
	a.algOrder = append(a.algOrder, k)
}

func (a *jarAggregate) addAPI(api, innerPath string) {
	if _, ok := a.apis[api]; ok {
		return
	}
	a.apis[api] = innerPath
	a.apiOrder = append(a.apiOrder, api)
}

// addEvidence folds the evidence from one class file into the aggregate.
func (a *jarAggregate) addEvidence(ev *CryptoEvidence, innerPath string) {
	if ev == nil {
		return
	}
	for _, ref := range ev.AlgorithmStrings {
		if ca := classifyAlgorithmString(ref.Value); ca != nil {
			a.addAlgorithm(ca, ref.Value, innerPath)
		}
	}
	for _, api := range ev.APIsDetected {
		// An algorithm-specific implementation class (BouncyCastle's
		// mlkem package, RSAKeyPairGenerator, ...) is evidence of the
		// algorithm as well as of the library.
		if ca := classifyAPIClass(api); ca != nil {
			a.addAlgorithm(ca, api, innerPath)
		}
		a.addAPI(apiDependencyName(api), innerPath)
	}
}

// findings converts the aggregate into UnifiedFindings: algorithms first,
// then API/library dependencies.
func (a *jarAggregate) findings(s *archiveScanner) []findings.UnifiedFinding {
	out := make([]findings.UnifiedFinding, 0, len(a.algOrder)+len(a.apiOrder))
	for _, k := range a.algOrder {
		sample := a.algs[k]
		uf := s.finding(sample.innerPath, sample.raw)
		uf.Algorithm = &findings.Algorithm{
			Name:      k.name,
			Primitive: k.primitive,
			Mode:      k.mode,
			KeySize:   k.keySize,
		}
		out = append(out, uf)
	}
	for _, api := range a.apiOrder {
		uf := s.finding(a.apis[api], api)
		uf.Dependency = &findings.Dependency{Library: api}
		out = append(out, uf)
	}
	return out
}

// readZipEntry reads the full uncompressed content of a zip entry, enforcing
// the per-entry size limit.
func readZipEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("open zip entry %q: %w", f.Name, err)
	}
	defer rc.Close()

	lr := io.LimitReader(rc, maxEntryBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("read zip entry %q: %w", f.Name, err)
	}
	if int64(len(data)) > maxEntryBytes {
		return nil, fmt.Errorf("zip entry %q exceeds size limit", f.Name)
	}
	return data, nil
}

// isArchiveEntry reports whether name is a nested archive file.
func isArchiveEntry(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jar") ||
		strings.HasSuffix(lower, ".war") ||
		strings.HasSuffix(lower, ".ear") ||
		strings.HasSuffix(lower, ".aar")
}

// archiveType returns the ArtifactType string based on the archive file extension.
func archiveType(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".war"):
		return "war"
	case strings.HasSuffix(lower, ".ear"):
		return "ear"
	case strings.HasSuffix(lower, ".aar"):
		return "aar"
	default:
		return "jar"
	}
}

// ScanClassFile scans a standalone .class file at path (one that is not
// inside an archive) and returns its findings.
func ScanClassFile(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open class file %q: %w", path, err)
	}
	defer f.Close()

	ev, err := ParseClassFile(bufio.NewReader(io.LimitReader(f, maxEntryBytes)))
	if err != nil {
		return nil, fmt.Errorf("parse class file %q: %w", path, err)
	}
	s := &archiveScanner{ctx: ctx, rootPath: path, artifactType: "class"}
	agg := newJarAggregate()
	agg.addEvidence(ev, "")
	return agg.findings(s), nil
}

// writeToTempFile writes data to a temporary file and returns the path.
// Callers are responsible for removing the file when done.
func writeToTempFile(data []byte, pattern string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(data); err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("write temp file: %w", err)
	}
	return f.Name(), nil
}
