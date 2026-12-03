// Package suricatalog implements a passive Suricata eve.json ingestion engine (Sprint 6).
// It reads eve.json (plain or .gz) produced by Suricata IDS and extracts PQC
// inventory signals from event_type="tls" records without any live network probing.
package suricatalog

import (
	"compress/gzip"
	"fmt"
	"io"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/internal/logread"
)

// openMaybeGzip prepares an opened eve.json for reading.
//
// Plain files are returned as is, with no size limit: the parser streams and
// keeps only deduplicated TLS records (bounded by maxSuricataRecords), so a
// multi-GB eve.json costs time, not memory. Production eve.json passes
// 100 MB quickly, and a byte cap here made such files unreadable.
//
// For .gz paths the decompressed output is capped (logread.MaxDecompressedBytes,
// overridable with OQS_LOG_MAX_DECOMPRESSED_MB) to bound decompression bombs.
// The returned ReadCloser closes r when closed — callers must not close r separately.
func openMaybeGzip(r io.ReadCloser, path string) (io.ReadCloser, error) {
	if !strings.HasSuffix(strings.ToLower(path), ".gz") {
		return r, nil
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("suricata-log: gzip open %s: %w", path, err)
	}
	limit := logread.MaxDecompressedBytes()
	return &limitedReadCloser{
		Reader: io.LimitReader(gz, limit+1),
		inner:  gz,
		outer:  r,
		limit:  limit,
		path:   path,
	}, nil
}

// limitedReadCloser fails with an error wrapping logread.ErrSizeCap once more
// than limit bytes have been read. Bytes up to the limit are delivered first,
// so everything parsed before the cap remains usable.
type limitedReadCloser struct {
	io.Reader
	inner io.Closer // gzip.Reader (nil for plain files)
	outer io.Closer // underlying os.File
	limit int64
	read  int64
	path  string
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	n, err := l.Reader.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		return n, fmt.Errorf("suricata-log: %s exceeds %d MB decompressed (raise with %s): %w",
			l.path, l.limit/(1024*1024), logread.MaxDecompressedEnv, logread.ErrSizeCap)
	}
	return n, err
}

func (l *limitedReadCloser) Close() error {
	var err1 error
	if l.inner != nil {
		err1 = l.inner.Close()
	}
	err2 := l.outer.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
