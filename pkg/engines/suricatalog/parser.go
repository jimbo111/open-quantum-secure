package suricatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/internal/logread"
)

// maxSuricataRecords caps the dedup map to prevent unbounded memory on
// adversarially large or pathological log files.
const maxSuricataRecords = 500_000

// eveEvent is the top-level eve.json record shape.
type eveEvent struct {
	EventType string  `json:"event_type"`
	SrcIP     string  `json:"src_ip"`
	SrcPort   int     `json:"src_port"`
	DestIP    string  `json:"dest_ip"`
	DestPort  int     `json:"dest_port"`
	TLS       *eveTLS `json:"tls,omitempty"`
}

// eveTLS holds the tls sub-object from a Suricata TLS event.
type eveTLS struct {
	Version        string  `json:"version"`
	CipherSuite    string  `json:"cipher_suite"`
	CipherSecurity string  `json:"cipher_security"`
	SNI            string  `json:"sni"`
	Subject        string  `json:"subject"`
	Issuerdn       string  `json:"issuerdn"`
	Serial         string  `json:"serial"`
	Fingerprint    string  `json:"fingerprint"`
	Notbefore      string  `json:"notbefore"`
	Notafter       string  `json:"notafter"`
	JA3            *eveJA3 `json:"ja3,omitempty"`
	JA3S           *eveJA3 `json:"ja3s,omitempty"`
	// Custom Suricata config fields (requires oqs-tls.yaml + Suricata build support):
	SigAlgs string `json:"sigalgs,omitempty"` // comma-separated signature algorithms
	Groups  string `json:"groups,omitempty"`  // comma-separated supported groups
}

// eveJA3 is the shared structure for JA3 and JA3S sub-objects.
type eveJA3 struct {
	Hash   string `json:"hash"`
	String string `json:"string"`
}

// TLSRecord is the normalized, deduplicated representation of a Suricata TLS event.
type TLSRecord struct {
	DestIP      string
	DestPort    string
	CipherSuite string
	Version     string
	SNI         string
	// Subject and Issuerdn removed — Sprint 6 audit M2: fields were captured but
	// never emitted into UnifiedFinding. Use Zeek x509.log for cert chain inventory.
	// JA3Hash / JA3SHash are parsed and validated but carry no PQC signal:
	// JA3S hashes the server's version, cipher and extension types — not the
	// selected group — so it cannot tell a PQC handshake from a classical one.
	JA3Hash  string
	JA3SHash string
	SigAlgs  string // ClientHello signature_algorithms (custom logging)
	Groups   string // ClientHello supported_groups / key_share groups (custom logging)
}

// dedupeKey returns a string used to suppress repeated findings for the same
// (server, cipher, version, sni) tuple. A busy capture may contain thousands
// of handshakes to the same server — emit one finding per unique combination.
func (r TLSRecord) dedupeKey() string {
	return r.DestIP + ":" + r.DestPort + "|" + r.CipherSuite + "|" + r.Version + "|" + r.SNI
}

// warnf prints an operator-facing warning. It is a variable so tests can
// capture warnings instead of scraping stderr.
var warnf = func(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "WARNING: suricata-log: "+format+"\n", a...)
}

// Byte patterns for the event_type pre-filter. Suricata writes compact JSON
// ("event_type":"tls"); re-serialised logs often have a space after the colon.
var (
	eventTypeKey     = []byte(`"event_type"`)
	eventTypeTLS     = []byte(`"event_type":"tls"`)
	eventTypeTLSSpc  = []byte(`"event_type": "tls"`)
	eventTypeTLSOnly = []byte(`"tls"`)
)

// isTLSEventLine reports whether a raw eve.json line can be a TLS event,
// without decoding it. In a production eve.json TLS events are a few percent
// of the lines (flow, dns, http and alert make up the rest), so rejecting
// the others before json.Unmarshal removes most of the parsing cost.
//
// It may return true for a line that is not a TLS event (the decoded
// event_type is still checked); it must never return false for one that is.
func isTLSEventLine(line []byte) bool {
	if bytes.Contains(line, eventTypeTLS) || bytes.Contains(line, eventTypeTLSSpc) {
		return true
	}
	// Unusual spacing: accept when the value following the key is "tls".
	i := bytes.Index(line, eventTypeKey)
	if i < 0 {
		return false
	}
	rest := bytes.TrimLeft(line[i+len(eventTypeKey):], " \t")
	if len(rest) == 0 || rest[0] != ':' {
		return false
	}
	return bytes.HasPrefix(bytes.TrimLeft(rest[1:], " \t"), eventTypeTLSOnly)
}

// parseEveJSON reads Suricata eve.json NDJSON from r, dispatches on
// event_type="tls", and returns unique TLS records deduplicated by
// (dest_ip, dest_port, cipher_suite, version, sni).
// The optional pathHint is used only in operator-facing warnings.
//
// Lines longer than logread.DefaultMaxLine (alert events with embedded
// payloads) are skipped and counted, not treated as the end of the file. On a
// read error the records parsed so far are returned together with the error.
func parseEveJSON(ctx context.Context, r io.Reader, pathHint ...string) ([]TLSRecord, error) {
	logPath := "(stream)"
	if len(pathHint) > 0 && pathHint[0] != "" {
		logPath = pathHint[0]
	}

	lr := logread.NewLineReader(r, 0)
	defer func() {
		if lr.Skipped > 0 {
			warnf("%s: skipped %d line(s) longer than %d MB", logPath, lr.Skipped, logread.DefaultMaxLine>>20)
		}
	}()

	seen := make(map[string]bool)
	var recs []TLSRecord

	for n := 0; ; n++ {
		if n&0x3ff == 0 && ctx.Err() != nil {
			return recs, ctx.Err()
		}

		line, err := lr.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return recs, nil
			}
			return recs, fmt.Errorf("suricata-log: read error: %w", err)
		}
		if len(line) == 0 || !isTLSEventLine(line) {
			continue
		}

		var ev eveEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			// Skip malformed lines without aborting — live rotation can
			// produce incomplete trailing lines.
			continue
		}

		if ev.EventType != "tls" || ev.TLS == nil {
			continue
		}

		rec := TLSRecord{
			DestIP:      ev.DestIP,
			DestPort:    strconv.Itoa(ev.DestPort),
			CipherSuite: ev.TLS.CipherSuite,
			Version:     ev.TLS.Version,
			SNI:         ev.TLS.SNI,
			SigAlgs:     ev.TLS.SigAlgs,
			Groups:      ev.TLS.Groups,
		}
		if ev.TLS.JA3 != nil {
			rec.JA3Hash = validateJA3Hash(ev.TLS.JA3.Hash)
		}
		if ev.TLS.JA3S != nil {
			rec.JA3SHash = validateJA3Hash(ev.TLS.JA3S.Hash)
		}

		k := rec.dedupeKey()
		if seen[k] {
			continue
		}
		if len(seen) >= maxSuricataRecords {
			warnf("dedup cap %d reached for %s; inventory is partial", maxSuricataRecords, logPath)
			return recs, nil
		}
		seen[k] = true
		recs = append(recs, rec)
	}
}
