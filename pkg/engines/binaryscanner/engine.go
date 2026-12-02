// Package binaryscanner implements a Tier 4 binary artifact scanner for the
// OQS PQC scanner. It inspects compiled artifacts — JARs, WAR/EAR archives,
// class files, Python wheels, .NET assemblies and NuGet packages, Go and
// native binaries — for cryptographic API usage without requiring source
// code access.
package binaryscanner

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/binaryscanner/dotnet"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/binaryscanner/gobinary"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/binaryscanner/java"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/binaryscanner/native"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/binaryscanner/python"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	defaultMaxArchiveDepth = 3
	defaultMaxBinarySize   = 500 * 1024 * 1024 // 500 MB
)

// Engine is the binary-scanner engine. It is pure Go and always Available.
type Engine struct {
	maxArchiveDepth int
	maxBinarySize   int64
}

// New returns an Engine with production defaults.
func New() *Engine {
	return &Engine{
		maxArchiveDepth: defaultMaxArchiveDepth,
		maxBinarySize:   defaultMaxBinarySize,
	}
}

// Name returns the engine identifier.
func (e *Engine) Name() string { return "binary-scanner" }

// Tier returns Tier4Binary.
func (e *Engine) Tier() engines.Tier { return engines.Tier4Binary }

// Available always returns true because the binary scanner is pure Go.
func (e *Engine) Available() bool { return true }

// Version returns "embedded" because this engine is pure Go and has no external binary.
func (e *Engine) Version() string { return "embedded" }

// SupportedLanguages returns the compiled artifact types this engine handles.
func (e *Engine) SupportedLanguages() []string {
	return []string{"java", "go", "c", "cpp", "python", "csharp"}
}

// warnf reports a path that could not be scanned. A variable so tests can
// capture it.
var warnf = func(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "WARNING: binary-scanner: "+format+"\n", args...)
}

// skippedDirs are directory names never descended into during a walk:
// version-control metadata and dependency trees, which hold other projects'
// artifacts rather than the target's.
var skippedDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

// walkConfig is the per-scan configuration of a directory walk.
type walkConfig struct {
	maxSize  int64    // files larger than this are skipped
	base     string   // directory exclude patterns are relative to
	excludes []string // glob patterns, in the orchestrator's syntax
}

// walkConfig derives the walk settings from the scan options. MaxFileMB,
// when set, lowers the engine's size limit; it never raises it.
func (e *Engine) walkConfig(opts engines.ScanOptions) walkConfig {
	cfg := walkConfig{maxSize: e.maxBinarySize, base: opts.TargetPath, excludes: opts.ExcludePatterns}
	if opts.MaxFileMB > 0 {
		if limit := int64(opts.MaxFileMB) * 1024 * 1024; limit < cfg.maxSize {
			cfg.maxSize = limit
		}
	}
	return cfg
}

// Scan runs the binary scanner. When opts.BinaryPaths is non-empty those paths
// are scanned directly (a directory is walked); otherwise the engine walks
// opts.TargetPath to discover binary artifacts automatically.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	cfg := e.walkConfig(opts)
	if len(opts.BinaryPaths) > 0 {
		return e.scanExplicitPaths(ctx, opts.BinaryPaths, cfg)
	}
	return e.walk(ctx, opts.TargetPath, cfg)
}

// scanExplicitPaths scans each path provided by the caller. A directory is
// walked like the target path. The caller named these paths, so one that
// cannot be read or parsed is reported instead of being skipped silently;
// the remaining paths are still scanned.
func (e *Engine) scanExplicitPaths(ctx context.Context, paths []string, cfg walkConfig) ([]findings.UnifiedFinding, error) {
	var result []findings.UnifiedFinding
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		info, err := os.Stat(p)
		if err != nil {
			warnf("%s: %v", p, err)
			continue
		}
		if info.IsDir() {
			// Exclude patterns apply relative to the directory given.
			dirCfg := cfg
			dirCfg.base = p
			fds, err := e.walk(ctx, p, dirCfg)
			result = append(result, fds...)
			if err != nil {
				if ctx.Err() != nil {
					return result, err
				}
				warnf("%s: %v", p, err)
			}
			continue
		}
		fds, err := e.scanArtifact(ctx, p)
		if err != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			warnf("%s: %v", p, err)
			continue
		}
		result = append(result, fds...)
	}
	return result, nil
}

// walkAndScan walks root recursively and scans any binary artifacts found,
// with the engine's default limits and no exclude patterns.
func (e *Engine) walkAndScan(ctx context.Context, root string) ([]findings.UnifiedFinding, error) {
	return e.walk(ctx, root, walkConfig{maxSize: e.maxBinarySize, base: root})
}

// walk walks root recursively and scans any binary artifacts found.
func (e *Engine) walk(ctx context.Context, root string, cfg walkConfig) ([]findings.UnifiedFinding, error) {
	var result []findings.UnifiedFinding

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			if path != root && skippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		// Check context between files.
		if err := ctx.Err(); err != nil {
			return err
		}

		// Size guard — skip non-regular files (symlinks, devices, FIFOs).
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > cfg.maxSize {
			return nil
		}
		if isExcluded(path, cfg.base, cfg.excludes) {
			return nil
		}

		if !e.isBinaryArtifact(path) {
			return nil
		}

		fds, err := e.scanArtifact(ctx, path)
		if err != nil {
			return nil // non-fatal
		}
		result = append(result, fds...)
		return nil
	})
	if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		return result, fmt.Errorf("walk %q: %w", root, err)
	}
	if err != nil {
		return result, err
	}
	return result, nil
}

// isExcluded reports whether path matches one of the exclude patterns. The
// semantics are those of the orchestrator's finding filter, so a file
// excluded there is not opened here either:
//
//   - "dir/*" and "dir/**" exclude everything under dir/ at any depth
//   - a pattern is matched against the path relative to base, against the
//     file name, and against every trailing part of the path
//
// Matching is case-insensitive and uses forward slashes.
func isExcluded(path, base string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	if rel, err := filepath.Rel(base, path); err == nil {
		path = rel
	}
	path = strings.ToLower(filepath.ToSlash(path))
	parts := strings.Split(path, "/")

	for _, pattern := range patterns {
		pattern = strings.ToLower(filepath.ToSlash(pattern))

		if strings.HasSuffix(pattern, "/**") || strings.HasSuffix(pattern, "/*") {
			prefix := pattern[:strings.LastIndex(pattern, "/")] + "/"
			for i := range parts {
				if strings.HasPrefix(strings.Join(parts[i:], "/"), prefix) {
					return true
				}
			}
			continue
		}
		for i := range parts {
			if ok, err := filepath.Match(pattern, strings.Join(parts[i:], "/")); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// scanArtifact detects the type of a single binary artifact and dispatches to
// the appropriate sub-scanner. Returns nil, nil for unrecognised types.
func (e *Engine) scanArtifact(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	// Size guard.
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if info.Size() > e.maxBinarySize {
		return nil, nil
	}

	lower := strings.ToLower(path)

	// Extension-based routing.
	switch {
	case isJavaArchive(lower):
		return java.ScanArchive(ctx, path, e.maxArchiveDepth)
	case isPythonPackage(lower):
		return python.ScanWheel(ctx, path)
	case strings.HasSuffix(lower, ".nupkg"):
		return e.scanNuGetPackage(ctx, path)
	case strings.HasSuffix(lower, ".class"):
		// A class file outside any archive (target/classes, build/classes).
		return java.ScanClassFile(ctx, path)
	case strings.HasSuffix(lower, ".dll"):
		// .dll may be a .NET assembly or a native Windows DLL.
		// Try .NET scanner first; fall back to native if not a .NET assembly.
		if dotnet.IsDotNetAssembly(path) {
			return dotnet.Scan(ctx, path)
		}
		return scanNativeBinary(ctx, path)
	case strings.HasSuffix(lower, ".exe"):
		// .exe may be a .NET assembly or a native Windows binary.
		if dotnet.IsDotNetAssembly(path) {
			return dotnet.Scan(ctx, path)
		}
		return scanNativeBinary(ctx, path)
	case strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".dylib"):
		return scanNativeBinary(ctx, path)
	}

	// Magic-byte routing for extensionless files.
	// Read 8 bytes so fat Mach-O (CAFEBABE + arch count) can be distinguished
	// from Java class files (CAFEBABE + version number).
	magic, err := readMagicBytes(path, 8)
	if err != nil {
		return nil, nil // can't read magic — skip silently
	}

	switch {
	case isELFMagic(magic):
		return scanNativeBinary(ctx, path)
	case isPEMagic(magic):
		// Check for .NET CLI header before falling back to native PE scanner.
		if dotnet.IsDotNetAssembly(path) {
			return dotnet.Scan(ctx, path)
		}
		return scanNativeBinary(ctx, path)
	case native.IsMachOMagic(magic), native.IsFatMachOMagic(magic):
		return scanNativeBinary(ctx, path)
	}

	return nil, nil
}

// scanNativeBinary scans an ELF, PE (without a CLI header), Mach-O or fat
// Mach-O binary. Whatever the file name or format, a binary carrying Go
// build information is additionally scanned as a Go binary, and the two
// result sets are merged: the Go scan sees the packages linked in (standard
// library included), the native scan sees crypto constants, strings and,
// for cgo binaries, the C libraries linked. Neither replaces the other.
func scanNativeBinary(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	// A gobinary error only means "not usable as a Go binary"; the native
	// scan still applies.
	goFindings, _ := gobinary.Scan(ctx, path)
	if err := ctx.Err(); err != nil {
		return goFindings, err
	}

	nativeFindings, err := native.Scan(ctx, path)
	if err != nil {
		if len(goFindings) > 0 && ctx.Err() == nil {
			return goFindings, nil
		}
		return goFindings, err
	}
	return append(goFindings, nativeFindings...), nil
}

// maxNuGetAssemblies bounds the assemblies scanned in one NuGet package.
const maxNuGetAssemblies = 2000

// scanNuGetPackage scans the assemblies inside a .nupkg, which is a zip
// archive holding one build of the library per target framework
// (lib/net8.0/Foo.dll, runtimes/win-x64/native/foo.dll). Each .dll is
// extracted to a temporary file and scanned as a .NET assembly or native
// binary; its findings are located at the package with the entry as
// InnerPath.
func (e *Engine) scanNuGetPackage(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("open package %q: %w", path, err)
	}
	defer zr.Close()

	var result []findings.UnifiedFinding
	scanned := 0
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if !strings.HasSuffix(strings.ToLower(f.Name), ".dll") ||
			f.UncompressedSize64 == 0 || f.UncompressedSize64 > uint64(e.maxBinarySize) {
			continue
		}
		if scanned >= maxNuGetAssemblies {
			warnf("%s: stopped after %d assemblies; results are incomplete", path, maxNuGetAssemblies)
			break
		}
		scanned++

		fds, err := e.scanZippedAssembly(ctx, f)
		if err != nil {
			continue // one unreadable assembly does not hide the others
		}
		for i := range fds {
			fds[i].Location.File = path
			fds[i].Location.InnerPath = f.Name
		}
		result = append(result, fds...)
	}
	return result, nil
}

// scanZippedAssembly extracts one .dll zip entry to a temporary file and
// scans it.
func (e *Engine) scanZippedAssembly(ctx context.Context, f *zip.File) ([]findings.UnifiedFinding, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "oqs-nupkg-*.dll")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())

	// The declared size is not trusted: copy at most the size limit.
	n, err := io.Copy(tmp, io.LimitReader(rc, e.maxBinarySize+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if n > e.maxBinarySize {
		return nil, fmt.Errorf("entry %q exceeds the size limit", f.Name)
	}
	return e.scanArtifact(ctx, tmp.Name())
}

// isBinaryArtifact returns true if path looks like a binary artifact worth scanning.
func (e *Engine) isBinaryArtifact(path string) bool {
	lower := strings.ToLower(path)
	if isJavaArchive(lower) || isPythonPackage(lower) ||
		strings.HasSuffix(lower, ".nupkg") || strings.HasSuffix(lower, ".class") {
		return true
	}
	// Native shared libraries, .NET assemblies, and Windows executables.
	if strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".dylib") ||
		strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, ".exe") {
		return true
	}
	// Check magic bytes for extensionless binaries.
	// Read 8 bytes so fat Mach-O can be distinguished from Java class files.
	magic, err := readMagicBytes(path, 8)
	if err != nil {
		return false
	}
	return isELFMagic(magic) || isPEMagic(magic) || native.IsMachOMagic(magic) || native.IsFatMachOMagic(magic)
}

// --- helper predicates ---

func isJavaArchive(lower string) bool {
	return strings.HasSuffix(lower, ".jar") ||
		strings.HasSuffix(lower, ".war") ||
		strings.HasSuffix(lower, ".ear") ||
		strings.HasSuffix(lower, ".aar")
}

func isPythonPackage(lower string) bool {
	return strings.HasSuffix(lower, ".whl") ||
		strings.HasSuffix(lower, ".egg")
}

func isELFMagic(magic []byte) bool {
	return len(magic) >= 4 &&
		magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F'
}

func isPEMagic(magic []byte) bool {
	return len(magic) >= 2 && magic[0] == 'M' && magic[1] == 'Z'
}

// readMagicBytes reads up to n bytes from the start of the file.
func readMagicBytes(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, n)
	read, err := io.ReadFull(f, buf)
	if err != nil && read == 0 {
		return nil, err
	}
	return buf[:read], nil
}
