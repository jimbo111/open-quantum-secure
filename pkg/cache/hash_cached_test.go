package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func writeAged(t *testing.T, path, content string, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

// An unchanged size and mtime let the recorded hash be reused without
// reading the file; any change to either forces a rehash.
func TestHashFilesCached_ReusesHashWhenStatUnchanged(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.go")
	writeAged(t, p, "package a", time.Hour)

	hashes, stats, _, err := HashFilesCached([]string{p}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := HashFile(p)
	if hashes[p] != want || stats[p].Hash != want || stats[p].Size != int64(len("package a")) {
		t.Fatalf("first pass: hashes=%v stats=%+v, want hash %s", hashes, stats[p], want)
	}

	// Poison the recorded hash: if it comes back, the file was not read.
	prev := map[string]FileStat{p: stats[p]}
	st := prev[p]
	st.Hash = "reused"
	prev[p] = st
	hashes, stats2, _, _ := HashFilesCached([]string{p}, 0, prev)
	if hashes[p] != "reused" || stats2[p].Hash != "reused" {
		t.Errorf("unchanged stat: hash = %q, want the recorded one to be reused", hashes[p])
	}

	// Same size, new mtime → rehash.
	writeAged(t, p, "package b", 30*time.Minute)
	hashes, _, _, _ = HashFilesCached([]string{p}, 0, prev)
	if want, _ := HashFile(p); hashes[p] != want {
		t.Errorf("mtime changed: hash = %q, want fresh %q", hashes[p], want)
	}

	// Same mtime, new size → rehash.
	mt := time.Unix(0, prev[p].ModTimeNS)
	if err := os.WriteFile(p, []byte("package longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	hashes, _, _, _ = HashFilesCached([]string{p}, 0, prev)
	if want, _ := HashFile(p); hashes[p] != want {
		t.Errorf("size changed: hash = %q, want fresh %q", hashes[p], want)
	}
}

// A file hashed within the racy window of its own modification can change
// again without its timestamp moving, so its stat is never trusted.
func TestHashFilesCached_RecentlyModifiedFileIsRehashed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.go")
	if err := os.WriteFile(p, []byte("package a"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, stats, _, err := HashFilesCached([]string{p}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	prev := map[string]FileStat{p: stats[p]}
	st := prev[p]
	st.Hash = "stale"
	prev[p] = st

	hashes, _, _, _ := HashFilesCached([]string{p}, 0, prev)
	if want, _ := HashFile(p); hashes[p] != want {
		t.Errorf("hash = %q, want a fresh hash %q for a just-written file", hashes[p], want)
	}
}

func TestHashFilesCached_OversizedAndMissing(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small")
	big := filepath.Join(dir, "big")
	writeAged(t, small, "x", time.Hour)
	writeAged(t, big, "0123456789", time.Hour)
	missing := filepath.Join(dir, "missing")

	hashes, stats, skipped, err := HashFilesCached([]string{small, big, missing}, 5, nil)
	if err == nil {
		t.Error("want an error for the missing file")
	}
	if len(hashes) != 1 || len(stats) != 1 || hashes[small] == "" {
		t.Errorf("hashes=%v stats=%v, want only the small file", hashes, stats)
	}
	if len(skipped) != 1 || skipped[0] != big {
		t.Errorf("skipped = %v, want [%s]", skipped, big)
	}
}

// Hashing many files must not start one goroutine per file.
func TestHashFilesCached_BoundedGoroutines(t *testing.T) {
	dir := t.TempDir()
	const n = 3000
	paths := make([]string, n)
	for i := range paths {
		paths[i] = filepath.Join(dir, fmt.Sprintf("f%04d", i))
		if err := os.WriteFile(paths[i], []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before := runtime.NumGoroutine()
	peak := make(chan int, 1)
	stop := make(chan struct{})
	go func() {
		max := 0
		for {
			select {
			case <-stop:
				peak <- max
				return
			default:
				if g := runtime.NumGoroutine(); g > max {
					max = g
				}
				runtime.Gosched()
			}
		}
	}()
	hashes, _, _, err := HashFilesCached(paths, 0, nil)
	close(stop)
	if err != nil || len(hashes) != n {
		t.Fatalf("hashed %d of %d files, err=%v", len(hashes), n, err)
	}
	limit := before + runtime.NumCPU()*4 + 16
	if p := <-peak; p > limit {
		t.Errorf("peak goroutines = %d, want <= %d (pool of NumCPU*4)", p, limit)
	}
}
