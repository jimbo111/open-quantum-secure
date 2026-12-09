// Package configscanner implements a Tier 1 config-file scanner that detects
// cryptographic parameters in YAML, JSON, .properties, .env, TOML, XML, INI, and HCL files.
// It is pure Go, always available, and requires no external binaries.
package configscanner

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const maxConfigFileSize = 10 * 1024 * 1024 // 10 MB

// Engine is the config-scanner engine. Pure Go, always available.
type Engine struct{}

// New returns a new Engine.
func New() *Engine { return &Engine{} }

// Name returns the engine identifier.
func (e *Engine) Name() string { return "config-scanner" }

// Tier returns Tier1Pattern.
func (e *Engine) Tier() engines.Tier { return engines.Tier1Pattern }

// Available always returns true because this engine is pure Go.
func (e *Engine) Available() bool { return true }

// Version returns "embedded" because this engine is pure Go and has no external binary.
func (e *Engine) Version() string { return "embedded" }

// SupportedLanguages returns the config file types this engine handles.
func (e *Engine) SupportedLanguages() []string {
	return []string{"yaml", "json", "properties", "env", "toml", "xml", "ini", "hcl"}
}

// Scan walks opts.TargetPath and scans every config file found. With
// opts.ChangedFiles set, only those files are considered; they go through
// the same checks as files met during the walk.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	var result []findings.UnifiedFinding
	exclude := engines.NewExcludeMatcher(opts.TargetPath, opts.ExcludePatterns)

	// scanOne applies the per-file checks and scans the file.
	scanOne := func(path string, info os.FileInfo) {
		// Size guard — skip oversized files and non-regular files (FIFOs, devices).
		if !info.Mode().IsRegular() || info.Size() > maxConfigFileSize {
			return
		}
		if exclude.Match(path) {
			return
		}
		if !isConfigFile(path) && !(needsContentSniff(path) && sniffFile(path)) {
			return
		}
		fds, parseErr := e.scanConfigFile(path)
		if parseErr != nil {
			return
		}
		result = append(result, fds...)
	}

	if files, restricted := engines.ChangedTargets(opts); restricted {
		for _, path := range files {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			if engines.UnderNamedDir(opts.TargetPath, path, skipDirs) {
				continue
			}
			if info, err := os.Lstat(path); err == nil {
				scanOne(path, info)
			}
		}
		return result, nil
	}

	err := filepath.WalkDir(opts.TargetPath, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			// Permission errors, stale symlinks, etc. — skip gracefully.
			return nil
		}

		// Propagate cancellation / deadline early.
		if err := ctx.Err(); err != nil {
			return err
		}

		if d.IsDir() {
			if path != opts.TargetPath && (skipDirs[filepath.Base(path)] || exclude.MatchDir(path)) {
				return filepath.SkipDir
			}
			return nil
		}

		if info, err := d.Info(); err == nil {
			scanOne(path, info)
		}
		return nil
	})

	if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		return result, fmt.Errorf("walk %q: %w", opts.TargetPath, err)
	}
	if err != nil {
		return result, err
	}
	return result, nil
}

// skipDirs are directories never descended into: VCS metadata and
// dependency / module caches. .tf files are scanned wherever they live, so
// the Terraform and Terragrunt module caches (third-party modules, like
// vendor/) must be excluded explicitly.
var skipDirs = map[string]bool{
	".git": true, "vendor": true, "node_modules": true,
	".terraform": true, ".terragrunt-cache": true,
}

// sniffFile reads the first sniffLen bytes of path and reports whether they
// look like a deployment or TLS config (see looksLikeCryptoConfig).
func sniffFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, sniffLen)
	n, _ := io.ReadFull(f, buf)
	return looksLikeCryptoConfig(buf[:n])
}

// scanConfigFile reads a single config file, parses it into key-value pairs,
// and matches those pairs against the crypto vocabulary.
func (e *Engine) scanConfigFile(path string) ([]findings.UnifiedFinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	lower := strings.ToLower(path)
	ext := filepath.Ext(lower)
	base := strings.ToLower(filepath.Base(path))

	var kvPairs []KeyValue

	switch {
	// Well-known server configs are routed by basename before the extension
	// dispatch: sshd_config/ssh_config have no extension at all, and .conf
	// is not a recognised extension (only well-known .conf basenames are
	// ingested — see detect.go).
	case directiveConfigs[base] || isDirectivePath(path):
		kvPairs, err = parseDirectives(data)
	case isHAProxyConfig(path):
		kvPairs, err = parseHAProxy(data)
	case base == "java.security":
		kvPairs, err = parseProperties(data)
	case iniStyleConfConfigs[base]:
		kvPairs, err = parseINI(data)
	case ext == ".yaml" || ext == ".yml":
		kvPairs, err = parseYAML(data)
	case ext == ".json":
		kvPairs, err = parseJSON(data)
	case ext == ".properties":
		kvPairs, err = parseProperties(data)
	case ext == ".toml":
		kvPairs, err = parseTOML(data)
	case ext == ".xml" || ext == ".config":
		kvPairs, err = parseXML(data)
	case ext == ".ini" || ext == ".cfg" || ext == ".cnf":
		kvPairs, err = parseINI(data)
	case ext == ".tf" || ext == ".hcl" || ext == ".tfvars":
		kvPairs, err = parseHCL(data)
	case base == ".env" || strings.HasPrefix(base, ".env."):
		kvPairs, err = parseEnv(data)
	default:
		return nil, nil
	}

	if err != nil && len(kvPairs) == 0 {
		return nil, err
	}
	// On partial parse errors (e.g., multi-doc YAML with one bad doc),
	// continue with whatever key-value pairs were successfully extracted.

	// A semgrep or ast-grep rule file describes what to look for; the
	// algorithm names in its metadata are not configuration.
	if (ext == ".yaml" || ext == ".yml" || ext == ".json") && isScannerRuleFile(kvPairs) {
		return nil, nil
	}

	return append(matchCryptoParams(path, kvPairs), agilityNotes(path, kvPairs)...), nil
}
