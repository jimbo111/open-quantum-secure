package zeeklog

import (
	"context"
	"io"
	"strings"
	"testing"
)

// countingFiller yields n bytes of "x\n" filler and counts what was read.
type countingFiller struct {
	n, read int64
}

func (c *countingFiller) Read(p []byte) (int, error) {
	if c.read >= c.n {
		return 0, io.EOF
	}
	if rem := c.n - c.read; int64(len(p)) > rem {
		p = p[:rem]
	}
	for i := range p {
		if i%2 == 0 {
			p[i] = 'x'
		} else {
			p[i] = '\n'
		}
	}
	c.read += int64(len(p))
	return len(p), nil
}

// A log whose format cannot be sniffed is buffered whole so both parsers can
// try it. Plain logs are no longer size-capped when opened, so that buffer
// must be bounded on its own: a multi-GB file that is neither TSV nor JSON
// must not be read into memory.
func TestUnknownFormat_BufferIsBounded(t *testing.T) {
	old := maxUnknownFormatBytes
	maxUnknownFormatBytes = 1 << 20
	defer func() { maxUnknownFormatBytes = old }()

	for name, parse := range map[string]func(context.Context, io.Reader) error{
		"ssl.log":  func(ctx context.Context, r io.Reader) error { _, err := parseSSLLog(ctx, r); return err },
		"x509.log": func(ctx context.Context, r io.Reader) error { _, err := parseX509Log(ctx, r); return err },
	} {
		src := &countingFiller{n: 8 << 20}
		err := parse(context.Background(), src)
		if err == nil {
			t.Errorf("%s: oversized unrecognised input returned no error", name)
		}
		if src.read > 2<<20 {
			t.Errorf("%s: read %d bytes of an unrecognised log; want at most about the %d-byte limit", name, src.read, maxUnknownFormatBytes)
		}
	}
}

// Small unrecognised input still gets the JSON-then-TSV fallback.
func TestUnknownFormat_SmallInputStillParsed(t *testing.T) {
	// More leading whitespace than the sniffer looks at: format unknown.
	in := strings.Repeat(" ", 2*sniffBytes) + `{"id.resp_h":"10.0.0.1","id.resp_p":443,"cipher":"TLS_AES_128_GCM_SHA256","curve":"x25519"}` + "\n"
	recs, err := parseSSLLog(context.Background(), stringsReader(in))
	if err != nil {
		t.Fatalf("parseSSLLog: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
}

func stringsReader(s string) io.Reader { return &onceReader{s: s} }

type onceReader struct{ s string }

func (o *onceReader) Read(p []byte) (int, error) {
	if o.s == "" {
		return 0, io.EOF
	}
	n := copy(p, o.s)
	o.s = o.s[n:]
	return n, nil
}
