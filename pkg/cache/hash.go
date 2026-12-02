package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"
)

// ErrFileTooLarge is returned by HashFileWithLimit when the file exceeds the
// given size limit. Callers should treat such files as "always changed"
// (never cached) rather than reading them in full.
var ErrFileTooLarge = errors.New("file exceeds hash size limit")

// HashFile returns the SHA-256 hex digest of the file at path.
func HashFile(path string) (string, error) {
	return HashFileWithLimit(path, 0)
}

// HashFileWithLimit returns the SHA-256 hex digest of the file at path.
// When maxBytes > 0 and the file is larger than maxBytes, it returns
// ErrFileTooLarge WITHOUT reading the file contents — this bounds the I/O
// cost of pre-scan hashing on repos containing large artifacts.
func HashFileWithLimit(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open file for hashing: %w", err)
	}
	defer f.Close()

	if maxBytes > 0 {
		info, err := f.Stat()
		if err != nil {
			return "", fmt.Errorf("stat file for hashing: %w", err)
		}
		if info.Size() > maxBytes {
			return "", fmt.Errorf("%s (%d bytes > %d): %w", path, info.Size(), maxBytes, ErrFileTooLarge)
		}
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashFiles computes SHA-256 hashes for all given paths in parallel with no
// size limit. See HashFilesWithLimit.
func HashFiles(paths []string) (map[string]string, error) {
	hashes, _, err := HashFilesWithLimit(paths, 0)
	return hashes, err
}

// HashFilesWithLimit computes SHA-256 hashes for all given paths in parallel.
// Returns a map from path to hex hash plus the sorted list of paths skipped
// because they exceed maxBytes (0 = no limit). Skipped-for-size files are NOT
// errors — callers should treat them as always-changed and never cache them.
// Other per-file errors are collected and returned as a combined error;
// successfully hashed files are still included in the map.
func HashFilesWithLimit(paths []string, maxBytes int64) (map[string]string, []string, error) {
	hashes, _, skipped, err := HashFilesCached(paths, maxBytes, nil)
	return hashes, skipped, err
}

// FileStat is what was known about a file when it was last hashed. It lets a
// later run reuse the hash without reading the file, the way git's index and
// make do: an unchanged size and modification time mean unchanged content.
type FileStat struct {
	Size      int64  `json:"size"`
	ModTimeNS int64  `json:"modTimeNs"`
	Hash      string `json:"hash"`
	// HashedAtNS is when the hash was computed. A file modified within
	// racyWindow of being hashed may be modified again without its
	// timestamp moving (coarse filesystem clocks), so such an entry is never
	// trusted for reuse.
	HashedAtNS int64 `json:"hashedAtNs"`
}

// racyWindow is how long after its last modification a file must have been
// hashed for the recorded stat to be trusted. Two seconds covers FAT's
// timestamp granularity, the coarsest in common use.
const racyWindow = 2 * time.Second

// reusable reports whether st still describes a file with the given size and
// modification time.
func (st FileStat) reusable(size int64, modTimeNS int64) bool {
	return st.Hash != "" &&
		st.Size == size &&
		st.ModTimeNS == modTimeNS &&
		st.HashedAtNS-st.ModTimeNS > int64(racyWindow)
}

// HashFilesCached is HashFilesWithLimit with a size+mtime fast path. For a
// path whose entry in prev still matches the file's current size and
// modification time, the recorded hash is reused and the file is not read.
// The returned stats describe every hashed path (reused or not) and are what
// the caller should persist for the next run. prev may be nil.
//
// Work is done by a fixed pool of NumCPU*4 workers — the pool, not the
// number of paths, bounds the goroutines and open files.
func HashFilesCached(paths []string, maxBytes int64, prev map[string]FileStat) (map[string]string, map[string]FileStat, []string, error) {
	type result struct {
		path    string
		stat    FileStat
		skipped bool
		err     error
	}

	workers := runtime.NumCPU() * 4
	if workers > len(paths) {
		workers = len(paths)
	}
	jobs := make(chan string)
	results := make(chan result, workers)

	hashOne := func(p string) (res result) {
		res.path = p
		defer func() {
			if r := recover(); r != nil {
				res = result{path: p, err: fmt.Errorf("panic hashing %s: %v", p, r)}
			}
		}()
		info, err := os.Stat(p)
		if err != nil {
			res.err = fmt.Errorf("open file for hashing: %w", err)
			return res
		}
		size, mtime := info.Size(), info.ModTime().UnixNano()
		if maxBytes > 0 && size > maxBytes {
			res.skipped = true
			return res
		}
		if st, ok := prev[p]; ok && info.Mode().IsRegular() && st.reusable(size, mtime) {
			res.stat = st
			return res
		}
		h, err := HashFileWithLimit(p, maxBytes)
		if errors.Is(err, ErrFileTooLarge) {
			res.skipped = true // grew between the stat and the read
			return res
		}
		if err != nil {
			res.err = err
			return res
		}
		// Size and mtime are from before the read: if the file changed while
		// it was being hashed, its mtime has moved on and the next run
		// rehashes it.
		res.stat = FileStat{Size: size, ModTimeNS: mtime, Hash: h, HashedAtNS: time.Now().UnixNano()}
		return res
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				results <- hashOne(p)
			}
		}()
	}
	go func() {
		for _, p := range paths {
			jobs <- p
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	hashes := make(map[string]string, len(paths))
	stats := make(map[string]FileStat, len(paths))
	var skipped []string
	var errs []error
	for r := range results {
		switch {
		case r.skipped:
			skipped = append(skipped, r.path)
		case r.err != nil:
			errs = append(errs, r.err)
		default:
			hashes[r.path] = r.stat.Hash
			stats[r.path] = r.stat
		}
	}
	sort.Strings(skipped)

	if len(errs) > 0 {
		return hashes, stats, skipped, fmt.Errorf("hash errors: %v", errs)
	}
	return hashes, stats, skipped, nil
}
