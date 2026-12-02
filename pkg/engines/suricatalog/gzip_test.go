package suricatalog

import (
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/internal/logread"
)

func TestReadGzipEveJSON(t *testing.T) {
	// Create a temp .gz version of the golden fixture.
	src, err := os.ReadFile("testdata/eve_mixed.json")
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}

	tmp := filepath.Join(t.TempDir(), "eve.json.gz")
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatalf("create temp gz: %v", err)
	}
	gz := gzip.NewWriter(f)
	if _, err := gz.Write(src); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	gz.Close()
	f.Close()

	recs, err := readEveJSON(context.Background(), tmp)
	if err != nil {
		t.Fatalf("readEveJSON gzip: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records from gzip, want 3", len(recs))
	}
}

func TestSizeCap(t *testing.T) {
	// The decompression cap applies to gzip input only and is reported as
	// logread.ErrSizeCap so callers can keep what was parsed before it.
	t.Setenv(logread.MaxDecompressedEnv, "1")
	tmp := filepath.Join(t.TempDir(), "huge.json.gz")
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	gz := gzip.NewWriter(f)
	chunk := make([]byte, 65536)
	for written := 0; written <= 2*1024*1024; written += len(chunk) {
		gz.Write(chunk) //nolint:errcheck
	}
	gz.Close()
	f.Close()

	_, err = readEveJSON(context.Background(), tmp)
	if !errors.Is(err, logread.ErrSizeCap) {
		t.Fatalf("expected ErrSizeCap for gzip over the cap, got %v", err)
	}
}
