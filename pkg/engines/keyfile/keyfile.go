// Package keyfile implements a Tier 1 engine that statically inventories
// cryptographic key and certificate material checked into repositories:
// PEM and DER certificates, certificate requests, PKCS#7 bundles,
// private/public keys (including PQC keys identified by OID), keystores,
// PEM embedded in YAML/JSON (Kubernetes Secrets), and OpenSSH key files
// (authorized_keys, known_hosts, id_* and *.pub).
//
// It is pure Go, always available, and requires no external binaries.
// go.mod does not include golang.org/x/crypto, so SSH material is parsed
// with a minimal built-in SSH wire-format reader (see ssh.go) instead of
// golang.org/x/crypto/ssh.
package keyfile

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// maxKeyFileSize bounds per-file reads. Key/cert material is tiny; anything
// larger than a few MB is not a key file worth parsing.
const maxKeyFileSize = 4 * 1024 * 1024 // 4 MB

// keyExtensions lists file extensions that may contain key/cert material.
var keyExtensions = map[string]bool{
	".pem": true,
	".crt": true,
	".cer": true,
	".der": true,
	".pub": true,
	".key": true,
	".p8":  true,
	// Certificate requests, PKCS#7 bundles and PKCS#8 keys.
	".csr":   true,
	".req":   true,
	".p7b":   true,
	".p7c":   true,
	".pkcs8": true,
	".pk8":   true,
}

// keystoreExtensions are password-protected key containers. Their contents
// are not parsed (PKCS#12 MAC/KDF and JKS/BKS are opaque without the
// password), but a keystore in a repository is private key material at rest
// and is inventoried as such.
var keystoreExtensions = map[string]bool{
	".p12":      true,
	".pfx":      true,
	".jks":      true,
	".jceks":    true,
	".keystore": true,
	".bks":      true,
}

// embeddedExtensions are document formats that routinely embed PEM: k8s
// Secrets, Helm values, cloud service-account files. Only files up to
// maxEmbeddedFileSize that actually contain PEM are inspected.
var embeddedExtensions = map[string]bool{
	".yaml": true,
	".yml":  true,
	".json": true,
}

const maxEmbeddedFileSize = 1024 * 1024 // 1 MB

// skipDirs are directories never descended into: VCS metadata, dependency
// trees and tool caches. Other dot-directories ARE scanned — .ssh/, .certs/
// and .secrets/ are exactly where committed keys live.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".terraform": true,
	"vendor": true, "node_modules": true,
	// Tool caches and virtualenvs: third-party CA bundles, not project keys.
	".venv": true, ".tox": true, ".nox": true, ".cache": true,
	".gradle": true, ".m2": true, ".npm": true, ".yarn": true,
	".pnpm-store": true, ".cargo": true, ".rustup": true, ".bundle": true,
	".mypy_cache": true, ".pytest_cache": true, ".idea": true, ".vscode": true,
	".next": true, ".nuxt": true,
}

// wellKnownKeyBasenames lists extension-less filenames that hold SSH key
// material. The .pub variants (id_rsa.pub, ...) are caught by keyExtensions.
var wellKnownKeyBasenames = map[string]bool{
	"authorized_keys":  true,
	"authorized_keys2": true,
	"known_hosts":      true,
	"known_hosts2":     true,
	"id_rsa":           true,
	"id_ecdsa":         true,
	"id_ed25519":       true,
	"id_dsa":           true,
}

// Engine is the key-file inventory engine. Pure Go, always available.
type Engine struct{}

// New returns a new Engine.
func New() *Engine { return &Engine{} }

// Name returns the engine identifier.
func (e *Engine) Name() string { return "keyfile" }

// Tier returns Tier1Pattern.
func (e *Engine) Tier() engines.Tier { return engines.Tier1Pattern }

// Available always returns true because this engine is pure Go.
func (e *Engine) Available() bool { return true }

// Version returns "embedded" because this engine has no external binary.
func (e *Engine) Version() string { return "embedded" }

// SupportedLanguages returns "(artifacts)" — key files are matched by
// basename/extension inside the engine's own walker, not by source language.
func (e *Engine) SupportedLanguages() []string { return []string{"(artifacts)"} }

// Scan walks opts.TargetPath and inventories every key/cert file found.
// Malformed files never fail the scan — they are skipped silently. With
// opts.ChangedFiles set, only those files are considered; they go through
// the same checks as files met during the walk.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	var result []findings.UnifiedFinding
	exclude := engines.NewExcludeMatcher(opts.TargetPath, opts.ExcludePatterns)

	// scanOne applies the per-file checks and inventories the file.
	scanOne := func(path string, info os.FileInfo) {
		// Size guard — skip oversized files and non-regular files (FIFOs, devices).
		if !info.Mode().IsRegular() || info.Size() > maxKeyFileSize {
			return
		}
		if !isKeyFile(path) || exclude.Match(path) {
			return
		}
		if embeddedExtensions[strings.ToLower(filepath.Ext(path))] && info.Size() > maxEmbeddedFileSize {
			return
		}
		result = append(result, scanKeyFile(path)...)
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
			// The scan root itself is always entered.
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

// isKeyFile returns true if path should be inspected for key material.
func isKeyFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if wellKnownKeyBasenames[base] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	return keyExtensions[ext] || keystoreExtensions[ext] || embeddedExtensions[ext]
}

// keystoreRawID marks a password-protected key container.
const keystoreRawID = "keystore committed to repository"

// scanKeyFile reads one file and dispatches by content shape. Any parse
// failure yields zero findings, never an error.
func scanKeyFile(path string) []findings.UnifiedFinding {
	ext := strings.ToLower(filepath.Ext(path))
	if keystoreExtensions[ext] {
		f := newFinding(path, 1, nil, keystoreRawID+" ("+strings.TrimPrefix(ext, ".")+")", findings.ConfidenceMedium)
		return []findings.UnifiedFinding{f}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	if embeddedExtensions[ext] {
		if !hasEmbeddedKeyMaterial(data) {
			return nil
		}
		return scanEmbedded(path, data)
	}

	if bytes.Contains(data, []byte("-----BEGIN ")) {
		return scanPEM(path, data)
	}

	switch ext {
	case ".der", ".cer", ".crt":
		if ff := scanDERCertificate(path, data); ff != nil || ext != ".der" {
			return ff
		}
		// A .der file may equally hold a bare private key.
		return scanDERPrivateKey(path, data)
	case ".csr", ".req":
		return scanDERCertificateRequest(path, data)
	case ".p7b", ".p7c":
		return pkcs7CertificateFindings(path, 1, data)
	case ".p8", ".pk8", ".pkcs8":
		return scanDERPrivateKey(path, data)
	case ".key":
		if ff := scanDERPrivateKey(path, data); ff != nil {
			return ff
		}
	}

	// SSH single-line public key formats: authorized_keys, known_hosts, *.pub.
	return scanSSHKeyLines(path, data)
}

// newFinding builds a UnifiedFinding with the engine's fixed metadata.
func newFinding(path string, line int, alg *findings.Algorithm, rawID string, conf findings.Confidence) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:      findings.Location{File: path, Line: line},
		Algorithm:     alg,
		Confidence:    conf,
		SourceEngine:  "keyfile",
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: rawID,
	}
}
