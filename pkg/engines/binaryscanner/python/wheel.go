// Package python scans Python wheel (.whl) and egg (.egg) archives for
// cryptographic library usage. It detects crypto dependencies by parsing
// METADATA files and scanning Python source files for import statements.
package python

import (
	"archive/zip"
	"bufio"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const sourceEngine = "binary-scanner"

// knownPythonCryptoModules maps the canonical lower-case package name (as it
// appears in Requires-Dist) to a display name. Entries cover both
// install-time names (e.g., pycryptodome) and import names (e.g., Crypto).
var knownPythonCryptoModules = map[string]string{
	"cryptography":      "cryptography",
	"pycryptodome":      "pycryptodome",
	"pycryptodomex":     "pycryptodomex",
	"pyopenssl":         "pyOpenSSL",
	"paramiko":          "paramiko",
	"bcrypt":            "bcrypt",
	"argon2-cffi":       "argon2-cffi",
	"pynacl":            "PyNaCl",
	"libnacl":           "libnacl",
	"hashlib":           "hashlib",
	"hmac":              "hmac",
	"ssl":               "ssl",
	"pyca":              "pyca",
	"crypto":            "Crypto",
	"python-jose":       "python-jose",
	"liboqs-python":     "liboqs-python",
	"oqs":               "liboqs-python",
	"pyjwt":             "PyJWT",
	"itsdangerous":      "itsdangerous",
	"pyca/cryptography": "pyca/cryptography",
}

// importRE matches "import a.b, c" at any indentation (imports inside a
// function or a try block are indented) and captures the module list.
var importRE = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)`)

// fromImportRE matches "from a.b import c, d" and captures the module and
// the imported names on the same line.
var fromImportRE = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\(?([^\n#)]*)`)

// oqsCallRE matches liboqs-python constructors, whose algorithm is the
// first argument: oqs.KeyEncapsulation("ML-KEM-768"), oqs.Signature("ML-DSA-65").
var oqsCallRE = regexp.MustCompile(`\b(KeyEncapsulation|Signature)\(\s*["']([\w+.-]{2,64})["']`)

// importDistributions maps a top-level import name to the distribution that
// provides it, for the packages whose import name differs from the name in
// Requires-Dist. Import names are case-sensitive.
var importDistributions = map[string]string{
	"jwt":        "PyJWT",
	"jose":       "python-jose",
	"argon2":     "argon2-cffi",
	"nacl":       "PyNaCl",
	"OpenSSL":    "pyOpenSSL",
	"Cryptodome": "pycryptodomex",
	"oqs":        "liboqs-python",
}

// moduleAlgorithm is the algorithm a Python module implements.
type moduleAlgorithm struct {
	name      string
	primitive string
}

// moduleAlgorithms maps a module path to the public-key algorithm it
// implements. Importing the module is evidence the algorithm is used.
var moduleAlgorithms = map[string]moduleAlgorithm{
	"cryptography.hazmat.primitives.asymmetric.rsa":     {"RSA", "pke"},
	"cryptography.hazmat.primitives.asymmetric.ec":      {"EC", "signature"},
	"cryptography.hazmat.primitives.asymmetric.dsa":     {"DSA", "signature"},
	"cryptography.hazmat.primitives.asymmetric.dh":      {"DH", "key-exchange"},
	"cryptography.hazmat.primitives.asymmetric.x25519":  {"X25519", "key-exchange"},
	"cryptography.hazmat.primitives.asymmetric.x448":    {"X448", "key-exchange"},
	"cryptography.hazmat.primitives.asymmetric.ed25519": {"Ed25519", "signature"},
	"cryptography.hazmat.primitives.asymmetric.ed448":   {"Ed448", "signature"},
	"cryptography.hazmat.primitives.asymmetric.mlkem":   {"ML-KEM", "kem"},
	"cryptography.hazmat.primitives.asymmetric.mldsa":   {"ML-DSA", "signature"},
	"Crypto.PublicKey.RSA":                              {"RSA", "pke"},
	"Crypto.PublicKey.ECC":                              {"EC", "signature"},
	"Crypto.PublicKey.DSA":                              {"DSA", "signature"},
	"Crypto.PublicKey.ElGamal":                          {"ElGamal", "pke"},
	"Cryptodome.PublicKey.RSA":                          {"RSA", "pke"},
	"Cryptodome.PublicKey.ECC":                          {"EC", "signature"},
	"Cryptodome.PublicKey.DSA":                          {"DSA", "signature"},
	"Cryptodome.PublicKey.ElGamal":                      {"ElGamal", "pke"},
}

// importedModules returns the module paths a Python source file imports.
// "from a.b import c, d" yields a.b, a.b.c and a.b.d, since c and d may be
// submodules.
func importedModules(src []byte) []string {
	var mods []string
	for _, m := range importRE.FindAllSubmatch(src, -1) {
		for _, mod := range strings.Split(string(m[1]), ",") {
			mods = append(mods, strings.TrimSpace(mod))
		}
	}
	for _, m := range fromImportRE.FindAllSubmatch(src, -1) {
		base := string(m[1])
		mods = append(mods, base)
		for _, name := range strings.Split(string(m[2]), ",") {
			// "rsa as _rsa" → "rsa"
			if fields := strings.Fields(name); len(fields) > 0 && fields[0] != "*" {
				mods = append(mods, base+"."+fields[0])
			}
		}
	}
	return mods
}

// importLibrary returns the distribution name for an imported module path,
// or "" when it is not a known crypto library.
func importLibrary(module string) string {
	top, _, _ := strings.Cut(module, ".")
	if dist, ok := importDistributions[top]; ok {
		return dist
	}
	return canonicalizePythonPackage(top)
}

// lookupModuleAlgorithm returns the algorithm of the module or of the
// nearest enclosing module ("...asymmetric.rsa.RSAPrivateKey" → RSA).
func lookupModuleAlgorithm(module string) (moduleAlgorithm, string, bool) {
	for m := module; m != ""; {
		if alg, ok := moduleAlgorithms[m]; ok {
			return alg, m, true
		}
		i := strings.LastIndexByte(m, '.')
		if i < 0 {
			break
		}
		m = m[:i]
	}
	return moduleAlgorithm{}, "", false
}

// ScanWheel opens the wheel or egg archive at path and produces a
// UnifiedFinding for every cryptographic dependency detected, either via
// Requires-Dist metadata or Python import statements in bundled .py files.
//
// A wheel with no METADATA and no relevant imports returns (nil, nil).
// The context is checked before opening the archive to honour cancellation.
func ScanWheel(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wheel scan: %w", err)
	}

	r, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("wheel open %q: %w", path, err)
	}
	defer r.Close()

	var result []findings.UnifiedFinding

	// Phase 1 — parse METADATA for Requires-Dist dependencies.
	metaFindings, metaPath := scanMetadata(ctx, &r.Reader, path)
	result = append(result, metaFindings...)

	// Phase 2 — scan .py files for import statements.
	importFindings := scanImports(ctx, &r.Reader, path, metaPath)
	result = append(result, importFindings...)

	return result, nil
}

// scanMetadata iterates the zip entries looking for a *.dist-info/METADATA file
// and extracts Requires-Dist lines that match known crypto packages. It returns
// the slice of findings and the archive-internal path of the METADATA file
// (empty string if none was found).
func scanMetadata(ctx context.Context, r *zip.Reader, archivePath string) ([]findings.UnifiedFinding, string) {
	for _, f := range r.File {
		if ctx.Err() != nil {
			return nil, ""
		}

		// Guard against zip slip: reject entries with path traversal or absolute paths.
		if strings.Contains(f.Name, "..") || filepath.IsAbs(f.Name) {
			continue
		}
		if !isMetadataFile(f.Name) {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			continue
		}

		var result []findings.UnifiedFinding
		seen := make(map[string]bool)

		scanner := bufio.NewScanner(rc)
		// METADATA lines are usually short, but pip/poetry emit very long
		// Requires-Dist entries when marker expressions and extras are
		// combined. Bump the max token to 1 MiB so a single long line does
		// not silently truncate subsequent lines via bufio.ErrTooLong.
		const maxMetadataLine = 1 << 20
		scanner.Buffer(make([]byte, 64*1024), maxMetadataLine)
		for scanner.Scan() {
			line := scanner.Text()
			lib, ok := parseRequiresDist(line)
			if !ok || seen[lib] {
				continue
			}
			seen[lib] = true

			result = append(result, findings.UnifiedFinding{
				Location: findings.Location{
					File:         archivePath,
					InnerPath:    f.Name,
					ArtifactType: "wheel",
				},
				Dependency: &findings.Dependency{
					Library: lib,
				},
				Confidence:   findings.ConfidenceLow,
				SourceEngine: sourceEngine,
				Reachable:    findings.ReachableUnknown,
			})
		}
		// A bufio.ErrTooLong here means even the 1 MiB cap was exceeded;
		// surface best-effort findings rather than dropping all of them.
		// We don't have an error return channel here, so attach a log note
		// on the next iteration — emitting the partial result is preferred
		// over silent loss.
		if err := scanner.Err(); err != nil {
			// Caller expects (findings, path); preserve what we parsed.
			// A future revision should add a warning channel.
			_ = err
		}

		rc.Close()
		return result, f.Name
	}

	return nil, ""
}

// scanImports scans every .py file in the archive for import statements that
// reference a known crypto module, and reports the library plus, where the
// imported module implements one public-key algorithm, that algorithm. metaPath is excluded to avoid double-counting
// (it is a plain text file, not Python source). Findings from this phase use
// the .py file's archive path as InnerPath.
func scanImports(ctx context.Context, r *zip.Reader, archivePath string, metaPath string) []findings.UnifiedFinding {
	seen := make(map[string]bool) // deduplicate library within a single archive entry
	var result []findings.UnifiedFinding

	for _, f := range r.File {
		if ctx.Err() != nil {
			return result
		}
		// Guard against zip slip: reject entries with path traversal or absolute paths.
		if strings.Contains(f.Name, "..") || filepath.IsAbs(f.Name) {
			continue
		}
		if !strings.HasSuffix(f.Name, ".py") {
			continue
		}
		if f.Name == metaPath {
			continue
		}

		// Size guard: skip .py entries larger than 10 MB (same class as JAR entry limits).
		const maxPyEntryBytes int64 = 10 * 1024 * 1024
		if f.UncompressedSize64 > uint64(maxPyEntryBytes) {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			continue
		}

		data, err := io.ReadAll(io.LimitReader(rc, maxPyEntryBytes+1))
		rc.Close()
		if err != nil || int64(len(data)) > maxPyEntryBytes {
			continue
		}

		finding := func(raw string) findings.UnifiedFinding {
			return findings.UnifiedFinding{
				Location: findings.Location{
					File:         archivePath,
					InnerPath:    f.Name,
					ArtifactType: "wheel",
				},
				Confidence:    findings.ConfidenceLow,
				SourceEngine:  sourceEngine,
				Reachable:     findings.ReachableUnknown,
				RawIdentifier: raw,
			}
		}
		addAlgorithm := func(name, primitive, raw string) {
			key := f.Name + ":alg:" + name
			if seen[key] {
				return
			}
			seen[key] = true
			uf := finding(raw)
			uf.Algorithm = &findings.Algorithm{Name: name, Primitive: primitive}
			result = append(result, uf)
		}

		usesOQS := false
		for _, module := range importedModules(data) {
			if alg, raw, ok := lookupModuleAlgorithm(module); ok {
				addAlgorithm(alg.name, alg.primitive, raw)
			}
			// A module that is not a known crypto library yields no
			// finding; an empty library name is never reported.
			lib := importLibrary(module)
			if lib == "" {
				continue
			}
			if lib == "liboqs-python" {
				usesOQS = true
			}
			key := f.Name + ":" + lib
			if seen[key] {
				continue
			}
			seen[key] = true
			uf := finding(module)
			uf.Dependency = &findings.Dependency{Library: lib}
			result = append(result, uf)
		}

		// liboqs-python selects the algorithm by name at the call site.
		if usesOQS {
			for _, m := range oqsCallRE.FindAllSubmatch(data, -1) {
				primitive := "kem"
				if string(m[1]) == "Signature" {
					primitive = "signature"
				}
				addAlgorithm(string(m[2]), primitive, string(m[0]))
			}
		}
	}

	return result
}

// isMetadataFile returns true when the archive entry is a dist-info METADATA file.
// Wheel spec: "<dist>-<ver>.dist-info/METADATA". Egg archives use "EGG-INFO/PKG-INFO".
func isMetadataFile(name string) bool {
	if strings.HasSuffix(name, ".dist-info/METADATA") {
		return true
	}
	// Support egg-info directories.
	if strings.HasSuffix(name, ".egg-info/PKG-INFO") || strings.HasSuffix(name, "EGG-INFO/PKG-INFO") {
		return true
	}
	return false
}

// parseRequiresDist parses a single METADATA line and returns the canonical
// library name if the line is a Requires-Dist: entry matching a known crypto
// package.
//
// Accepted formats (PEP 566 / PEP 508):
//
//	Requires-Dist: cryptography
//	Requires-Dist: cryptography>=3.0
//	Requires-Dist: cryptography (>=3.0,<4.0)
//	Requires-Dist: cryptography[ssh]>=3.0
func parseRequiresDist(line string) (string, bool) {
	const prefix = "Requires-Dist:"
	if !strings.HasPrefix(line, prefix) {
		return "", false
	}

	// Extract the package name: everything before the first space, bracket, or
	// version specifier character.
	raw := strings.TrimSpace(line[len(prefix):])
	name := extractPackageName(raw)
	if name == "" {
		return "", false
	}

	lib := canonicalizePythonPackage(name)
	return lib, lib != ""
}

// extractPackageName returns the bare package name from a PEP 508 dependency
// specifier (before any extras, version constraints, or environment markers).
func extractPackageName(spec string) string {
	// Trim at the first version-specifier or bracket character.
	end := strings.IndexAny(spec, " \t([<>=!~;")
	if end == -1 {
		return spec
	}
	return spec[:end]
}

// canonicalizePythonPackage normalises a package name to the lower-case key
// used in knownPythonCryptoModules and returns the display name, or "" if the
// package is not a known crypto module.
func canonicalizePythonPackage(name string) string {
	// PEP 503: normalise dashes, underscores, and dots to a canonical form.
	key := strings.ToLower(name)
	// Replace underscores and dots with dashes for canonical comparison.
	key = strings.ReplaceAll(key, "_", "-")
	key = strings.ReplaceAll(key, ".", "-")

	if display, ok := knownPythonCryptoModules[key]; ok {
		return display
	}
	return ""
}
