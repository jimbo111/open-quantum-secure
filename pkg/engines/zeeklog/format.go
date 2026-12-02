package zeeklog

import (
	"bytes"
	"fmt"
	"io"
)

type logFormat int

const (
	formatTSV  logFormat = iota // Zeek native TSV (#separator \t header)
	formatJSON                  // NDJSON (one object per line)
	formatUnknown
)

// detectFormat reads the first 128 bytes from r (without consuming them) and
// returns the detected format. The reader is rewound via a bytes.Reader so
// callers see the full stream after return.
//
// Detection rules:
//   - starts with '#' → TSV (Zeek native log header)
//   - starts with '{' → JSON / NDJSON
//   - fallback → unknown (callers try JSON first, then TSV)
func detectFormat(peek []byte) logFormat {
	for _, b := range peek {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		if b == '#' {
			return formatTSV
		}
		if b == '{' {
			return formatJSON
		}
		break
	}
	return formatUnknown
}

// sniffFormat reads up to sniffBytes from r without consuming the stream.
// Returns (peeked bytes, detected format). The caller must prepend peeked
// to r before further reads (use io.MultiReader).
const sniffBytes = 128

func sniffFormat(r io.Reader) ([]byte, logFormat, error) {
	buf := make([]byte, sniffBytes)
	n, err := io.ReadAtLeast(r, buf, 1)
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, formatUnknown, err
	}
	peeked := buf[:n]
	return peeked, detectFormat(peeked), nil
}

// multiReader concatenates peeked bytes with the rest of the stream.
func multiReader(peeked []byte, r io.Reader) io.Reader {
	return io.MultiReader(bytes.NewReader(peeked), r)
}

// maxUnknownFormatBytes bounds how much of a log whose format could not be
// sniffed is buffered so that both parsers can try it from the start. Plain
// logs are not size-capped when opened (they are streamed), so without this
// bound a large file that is neither TSV nor JSON would be read whole into
// memory. A variable so tests can lower it.
var maxUnknownFormatBytes int64 = 64 << 20

// readUnknownFormat buffers a log of unrecognised format (peeked followed by
// the rest of r), refusing one larger than maxUnknownFormatBytes.
func readUnknownFormat(peeked []byte, r io.Reader, what string) ([]byte, error) {
	all, err := io.ReadAll(io.LimitReader(multiReader(peeked, r), maxUnknownFormatBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(all)) > maxUnknownFormatBytes {
		return nil, fmt.Errorf("zeek-log %s: format not recognised (no \"#\" TSV header or \"{\" JSON object at the start) "+
			"and the file is larger than %d MB, so it is not buffered for a trial parse", what, maxUnknownFormatBytes>>20)
	}
	return all, nil
}
