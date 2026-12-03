// Package logread holds the file-reading primitives shared by the passive
// network-log engines (zeek-log, suricata-log): a line reader that survives
// oversized lines, and a size-capped gzip opener.
//
// Both engines stream their input and keep only deduplicated records in
// memory, so the size of a plain log file is not a resource concern and is
// not limited here. Only gzip input is capped, because a few kilobytes of
// gzip can expand to an unbounded amount of work.
package logread

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// DefaultMaxLine is the longest line (in bytes) handed to a parser. Longer
// lines — eve.json alert events with embedded payloads, for instance — are
// skipped and counted rather than ending the parse.
const DefaultMaxLine = 4 * 1024 * 1024

// DefaultMaxDecompressedBytes is the cap on bytes produced from one gzip
// file. Compressed sensor logs routinely expand to several gigabytes; 16 GiB
// leaves room for those while still bounding a decompression bomb.
const DefaultMaxDecompressedBytes int64 = 16 << 30

// MaxDecompressedEnv names the environment variable (a size in MiB) that
// overrides DefaultMaxDecompressedBytes.
const MaxDecompressedEnv = "OQS_LOG_MAX_DECOMPRESSED_MB"

// ErrSizeCap is returned (wrapped) by a capped reader once the decompressed
// size limit is exceeded. Records parsed before that point are still valid;
// callers should keep them and report the inventory as partial.
var ErrSizeCap = errors.New("decompressed size limit exceeded")

// MaxDecompressedBytes returns the gzip output cap, honouring
// OQS_LOG_MAX_DECOMPRESSED_MB when it holds a positive integer.
func MaxDecompressedBytes() int64 {
	if v := strings.TrimSpace(os.Getenv(MaxDecompressedEnv)); v != "" {
		if mb, err := strconv.ParseInt(v, 10, 64); err == nil && mb > 0 && mb < 1<<40 {
			return mb << 20
		}
	}
	return DefaultMaxDecompressedBytes
}

// OpenMaybeGzip wraps an opened log file. Paths ending in ".gz" are
// decompressed through a reader capped at limit bytes of output; any other
// file is returned as is, with no size limit. Closing the result closes f.
// label prefixes error messages (the engine name).
func OpenMaybeGzip(f io.ReadCloser, path, label string, limit int64) (io.ReadCloser, error) {
	if !strings.HasSuffix(strings.ToLower(path), ".gz") {
		return f, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s: gzip open %s: %w", label, path, err)
	}
	return &CappedReadCloser{R: gz, Inner: gz, Outer: f, Limit: limit, Path: path, Label: label}, nil
}

// CappedReadCloser reads from R and fails with ErrSizeCap once more than
// Limit bytes have been produced.
type CappedReadCloser struct {
	R     io.Reader
	Inner io.Closer // the gzip.Reader; may be nil
	Outer io.Closer // the underlying file; may be nil
	Limit int64
	Path  string
	Label string
	read  int64
}

func (c *CappedReadCloser) Read(p []byte) (int, error) {
	if c.read > c.Limit {
		return 0, c.capErr()
	}
	n, err := c.R.Read(p)
	c.read += int64(n)
	if c.read > c.Limit {
		// Hand back only the bytes within the limit, then fail.
		over := c.read - c.Limit
		n -= int(over)
		if n < 0 {
			n = 0
		}
		return n, c.capErr()
	}
	return n, err
}

func (c *CappedReadCloser) capErr() error {
	return fmt.Errorf("%s: %s exceeds %d MB decompressed (raise with %s): %w",
		c.Label, c.Path, c.Limit/(1024*1024), MaxDecompressedEnv, ErrSizeCap)
}

// Close closes the gzip reader and the underlying file.
func (c *CappedReadCloser) Close() error {
	var err1, err2 error
	if c.Inner != nil {
		err1 = c.Inner.Close()
	}
	if c.Outer != nil {
		err2 = c.Outer.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

// LineReader yields the lines of a stream one at a time. Unlike bufio.Scanner
// it does not stop at a line longer than its limit: the line is discarded up
// to the next newline, counted in Skipped, and reading continues.
type LineReader struct {
	br      *bufio.Reader
	max     int
	buf     []byte
	Skipped int // lines dropped because they exceeded the limit
}

// NewLineReader returns a LineReader over r. maxLine <= 0 selects
// DefaultMaxLine.
func NewLineReader(r io.Reader, maxLine int) *LineReader {
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	return &LineReader{br: bufio.NewReaderSize(r, 64*1024), max: maxLine}
}

// Next returns the next line without its line terminator. The slice is only
// valid until the following call. It returns io.EOF at end of input, or the
// underlying read error; in both cases every complete line before that point
// has already been returned. A final line without a terminator is returned
// when the stream ends cleanly, and dropped when it ends with a read error
// (it is then a truncated record).
func (l *LineReader) Next() ([]byte, error) {
	for {
		frag, err := l.br.ReadSlice('\n')
		if err == nil && len(frag) <= l.max {
			return trimEOL(frag), nil // common case: no copy
		}

		l.buf = l.buf[:0]
		over := false
		for {
			if !over {
				if len(l.buf)+len(frag) > l.max {
					over = true
					l.buf = l.buf[:0]
				} else {
					l.buf = append(l.buf, frag...)
				}
			}
			if err != bufio.ErrBufferFull {
				break
			}
			frag, err = l.br.ReadSlice('\n')
		}

		if over {
			l.Skipped++
			if err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			if err == io.EOF && len(l.buf) > 0 {
				return trimEOL(l.buf), nil // next call reports io.EOF
			}
			return nil, err
		}
		return trimEOL(l.buf), nil
	}
}

func trimEOL(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if n := len(b); n > 0 && b[n-1] == '\r' {
		b = b[:n-1]
	}
	return b
}
