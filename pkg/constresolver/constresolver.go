package constresolver

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// ConstMap maps qualified constant names (e.g., "ClassName.FIELD", "pkg.name") to integer values.
type ConstMap map[string]int

// FileConstants maps a cleaned file path to the integer constants declared
// in that single file. Unlike the flat ConstMap returned by Collect (which
// merges every file in the tree into one qualified-name space, discarding
// which file each constant came from), FileConstants keeps per-file
// provenance so EnrichFindingsByFile can match a finding against only the
// constants declared in its own file -- see enricher.go.
type FileConstants map[string]ConstMap

// LanguageParser extracts constant definitions from source files.
type LanguageParser interface {
	// Extensions returns file extensions this parser handles (e.g., ".java", ".go").
	Extensions() []string
	// ParseFile extracts constants from a single file. Returns partial map on error.
	ParseFile(path string, content []byte) (ConstMap, error)
}

// Collector walks a directory tree and extracts constants using registered parsers.
type Collector struct {
	parsers []LanguageParser

	// Exclude, when set, is consulted for every entry of a tree walk with
	// its path and whether it is a directory. Returning true skips the file,
	// or the whole directory. It lets the caller apply its own exclude
	// patterns so excluded trees are never read.
	Exclude func(path string, isDir bool) bool
}

// maxFileSize is the maximum file size to parse (1MB). Constants should not be in huge files.
const maxFileSize = 1 << 20 // 1MB

// excludedDirs are directory names that should be skipped during walk.
// Besides dependency trees this covers virtualenvs and build output:
// thousands of third-party or generated files whose constants say nothing
// about the project's own key sizes.
var excludedDirs = map[string]bool{
	"vendor":       true,
	"node_modules": true,
	".git":         true,
	".venv":        true,
	"build":        true,
	"target":       true,
	"dist":         true,
}

// New creates a Collector with all built-in language parsers.
func New() *Collector {
	return &Collector{
		parsers: []LanguageParser{
			&JavaParser{},
			&GoParser{},
			&PythonParser{},
			&TypeScriptParser{},
			&CppParser{},
		},
	}
}

// Collect walks targetPath, extracts constants from supported files, and returns
// the merged ConstMap. Non-fatal errors are logged to stderr. Returns empty map (not nil)
// on complete failure.
func (c *Collector) Collect(ctx context.Context, targetPath string) ConstMap {
	result := make(ConstMap)
	c.walk(ctx, targetPath, func(_ string, cm ConstMap) {
		for k, v := range cm {
			result[k] = v
		}
	})
	return result
}

// CollectByFile walks targetPath like Collect, but groups constants by the
// file they were declared in instead of merging everything into one flat
// qualified-name space. Used by EnrichFindingsByFile for same-file proximity
// matching, which needs to know which constants live in a given finding's
// file without relying on RawIdentifier (which engines never populate with
// source text -- see enricher.go).
func (c *Collector) CollectByFile(ctx context.Context, targetPath string) FileConstants {
	result := make(FileConstants)
	c.walk(ctx, targetPath, func(path string, cm ConstMap) {
		clean := filepath.Clean(path)
		fileCM, ok := result[clean]
		if !ok {
			fileCM = make(ConstMap, len(cm))
			result[clean] = fileCM
		}
		for k, v := range cm {
			fileCM[k] = v
		}
	})
	return result
}

// CollectFiles extracts constants from exactly the given files, grouped by
// cleaned path like CollectByFile, without walking anything. Files with no
// registered parser, unreadable files and files over the size limit are
// skipped. Parsing is spread over a bounded worker pool.
//
// This is what a scan needs: constants only matter for the handful of files
// that hold a finding with a missing key size, and walking and parsing the
// whole tree to find them dominated scan time on large repositories.
func (c *Collector) CollectFiles(ctx context.Context, paths []string) FileConstants {
	result := make(FileConstants)
	if len(paths) == 0 {
		return result
	}
	extToParser := c.parserIndex()

	workers := runtime.NumCPU()
	if workers > len(paths) {
		workers = len(paths)
	}
	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				cm, ok := c.parsePath(path, extToParser)
				if !ok {
					continue
				}
				clean := filepath.Clean(path)
				mu.Lock()
				fileCM, exists := result[clean]
				if !exists {
					fileCM = make(ConstMap, len(cm))
					result[clean] = fileCM
				}
				for k, v := range cm {
					fileCM[k] = v
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, p := range paths {
		select {
		case jobs <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return result
}

// parserIndex maps each registered file extension to its parser.
func (c *Collector) parserIndex() map[string]LanguageParser {
	extToParser := make(map[string]LanguageParser)
	for _, p := range c.parsers {
		for _, ext := range p.Extensions() {
			extToParser[ext] = p
		}
	}
	return extToParser
}

// parsePath reads and parses one file. ok is false when the file has no
// parser, is not a regular file, is too large or cannot be read. A parse
// error is logged and the partial result returned.
func (c *Collector) parsePath(path string, extToParser map[string]LanguageParser) (cm ConstMap, ok bool) {
	parser, found := extToParser[filepath.Ext(path)]
	if !found {
		return nil, false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil, false
	}
	content, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "constresolver: read %s: %v\n", path, err)
		return nil, false
	}
	cm, err = parser.ParseFile(path, content)
	if err != nil {
		fmt.Fprintf(os.Stderr, "constresolver: parse %s: %v\n", path, err)
		// Continue with partial results if any.
	}
	return cm, true
}

// walk performs the directory traversal shared by Collect and CollectByFile,
// invoking visit(path, cm) once per successfully-read file that has a
// registered parser, regardless of whether parsing found any constants
// (empty maps are passed through; callers decide whether to keep them).
func (c *Collector) walk(ctx context.Context, targetPath string, visit func(path string, cm ConstMap)) {
	extToParser := c.parserIndex()

	err := filepath.WalkDir(targetPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries, non-fatal
		}

		// Check for context cancellation between files.
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Skip excluded directories.
		if d.IsDir() {
			if path != targetPath && (excludedDirs[d.Name()] || (c.Exclude != nil && c.Exclude(path, true))) {
				return filepath.SkipDir
			}
			return nil
		}
		if c.Exclude != nil && c.Exclude(path, false) {
			return nil
		}

		ext := filepath.Ext(path)
		parser, ok := extToParser[ext]
		if !ok {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > maxFileSize {
			return nil
		}

		content, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "constresolver: read %s: %v\n", path, err)
			return nil
		}

		cm, err := parser.ParseFile(path, content)
		if err != nil {
			fmt.Fprintf(os.Stderr, "constresolver: parse %s: %v\n", path, err)
			// Continue with partial results if any.
		}

		visit(path, cm)
		return nil
	})

	if err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "constresolver: walk %s: %v\n", targetPath, err)
	}
}
