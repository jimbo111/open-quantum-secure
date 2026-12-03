package zeeklog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/internal/logread"
)

// warnf prints an operator-facing warning. It is a variable so tests can
// capture warnings instead of scraping stderr.
var warnf = func(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "WARNING: zeek-log: "+format+"\n", a...)
}

// zeekTSVHeader holds parsed Zeek TSV directive values.
type zeekTSVHeader struct {
	separator  string
	unsetField string
	emptyField string
}

func defaultTSVHeader() zeekTSVHeader {
	return zeekTSVHeader{separator: "\t", unsetField: "-", emptyField: "(empty)"}
}

// tsvDirective consumes a Zeek TSV "#..." header line, updating hdr and
// colIdx. It reports whether the line was a directive (and so is not data).
func tsvDirective(line string, hdr *zeekTSVHeader, colIdx *map[string]int) bool {
	if !strings.HasPrefix(line, "#") {
		return false
	}
	switch {
	case strings.HasPrefix(line, "#separator"):
		// #separator \x09 — column separator (almost always tab).
		// "#set_separator" (the within-set separator) does not share this
		// prefix and is ignored below: it does not affect column splitting.
		if parts := strings.Fields(line); len(parts) == 2 {
			if sep := parts[1]; sep == `\x09` || sep == `\t` {
				hdr.separator = "\t"
			} else if len(sep) == 1 {
				hdr.separator = sep
			}
		}
	case strings.HasPrefix(line, "#unset_field"):
		if parts := strings.Fields(line); len(parts) == 2 {
			hdr.unsetField = parts[1]
		}
	case strings.HasPrefix(line, "#empty_field"):
		if parts := strings.Fields(line); len(parts) == 2 {
			hdr.emptyField = parts[1]
		}
	case strings.HasPrefix(line, "#fields"):
		if rawFields := strings.SplitN(line, "\t", 2); len(rawFields) == 2 {
			cols := strings.Split(rawFields[1], "\t")
			m := make(map[string]int, len(cols))
			for i, c := range cols {
				m[c] = i
			}
			*colIdx = m
		}
	}
	return true
}

// forEachLine feeds every line of r to fn until fn returns false, the stream
// ends, or ctx is cancelled. Lines longer than logread.DefaultMaxLine are
// skipped — not fatal — and reported once, with the count, when the pass ends.
//
// A read error (including the gzip size cap) is returned after all complete
// lines before it have been delivered, so the caller's partial result stays
// usable.
func forEachLine(ctx context.Context, r io.Reader, what string, fn func(line []byte) bool) error {
	lr := logread.NewLineReader(r, 0)
	defer func() {
		if lr.Skipped > 0 {
			warnf("%s: skipped %d line(s) longer than %d MB", what, lr.Skipped, logread.DefaultMaxLine>>20)
		}
	}()
	for n := 0; ; n++ {
		if n&0x3ff == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := lr.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if !fn(line) {
			return nil
		}
	}
}
