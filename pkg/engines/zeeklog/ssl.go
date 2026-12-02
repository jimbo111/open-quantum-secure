package zeeklog

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SSLRecord holds the fields extracted from a single ssl.log row that are
// relevant to PQC inventory.
type SSLRecord struct {
	UID        string
	RespHost   string
	RespPort   string
	Version    string
	Cipher     string
	Curve      string // server-selected group from vanilla ssl.log "curve", canonicalised
	ServerName string
	// PQCKeyShare is the comma-separated hex codepoints of the groups the
	// CLIENT sent key shares for (companion script column pqc_key_share).
	// It describes the client, not the server: browsers offer X25519MLKEM768
	// to every site. Empty when the companion script is not loaded.
	PQCKeyShare string
	// ServerGroup is the hex codepoint of the group the SERVER selected in
	// its ServerHello / HelloRetryRequest key_share (companion script column
	// pqc_server_group). Empty when the column is absent.
	ServerGroup string
}

// dedupeKey identifies one inventory entry: a server (address and name) with
// one set of negotiated parameters. A busy trace contains thousands of
// handshakes to the same server; one record per distinct entry is kept.
//
// The server name is part of the key because virtual hosts behind one address
// are separate services. The client's key-share offer is not: it varies per
// client, and keying on it would multiply every server by the number of
// distinct browsers that visited it.
func (r SSLRecord) dedupeKey() string {
	return r.RespHost + ":" + r.RespPort + "|" + r.ServerName + "|" + r.Cipher + "|" + r.Curve + "|" + r.ServerGroup
}

// sslDeduper keeps the first record per dedupeKey and folds later duplicates'
// client offers into it, so a PQC-capable client is not lost just because a
// classical-only client reached the same server first.
type sslDeduper struct {
	idx  map[string]int
	recs []SSLRecord
}

func newSSLDeduper() *sslDeduper { return &sslDeduper{idx: map[string]int{}} }

// add records rec and reports whether the record cap has been reached.
func (d *sslDeduper) add(rec SSLRecord) (full bool) {
	dk := rec.dedupeKey()
	if i, ok := d.idx[dk]; ok {
		d.recs[i].PQCKeyShare = mergeCSV(d.recs[i].PQCKeyShare, rec.PQCKeyShare)
		return false
	}
	d.idx[dk] = len(d.recs)
	d.recs = append(d.recs, rec)
	if len(d.recs) >= maxZeekRecords {
		warnf("ssl.log: record cap %d reached; inventory is partial", maxZeekRecords)
		return true
	}
	return false
}

// mergeCSV returns the union of two comma-separated lists, order-preserving,
// capped so a hostile log cannot grow a record without bound.
func mergeCSV(a, b string) string {
	if b == "" || a == b {
		return a
	}
	if a == "" {
		return b
	}
	const maxMerged = 64
	seen := map[string]bool{}
	var out []string
	for _, list := range []string{a, b} {
		for _, v := range strings.Split(list, ",") {
			v = strings.TrimSpace(v)
			k := strings.ToLower(v)
			if v == "" || seen[k] || len(out) >= maxMerged {
				continue
			}
			seen[k] = true
			out = append(out, v)
		}
	}
	return strings.Join(out, ",")
}

// parseSSLLog reads ssl.log records from r (already gzip-decoded if needed).
// Handles both TSV and JSON formats. Returns unique records deduplicated by
// (host, port, server name, cipher, server group).
//
// On a read error the records parsed so far are returned together with the
// error; the caller decides whether a partial result is acceptable.
func parseSSLLog(ctx context.Context, r io.Reader) ([]SSLRecord, error) {
	peeked, fmt_, err := sniffFormat(r)
	if err != nil {
		return nil, fmt.Errorf("zeek-log ssl.log: sniff format: %w", err)
	}

	switch fmt_ {
	case formatTSV:
		return parseSSLTSV(ctx, io.MultiReader(bytes.NewReader(peeked), r))
	case formatJSON:
		return parseSSLJSON(ctx, io.MultiReader(bytes.NewReader(peeked), r))
	case formatUnknown:
		// Buffer all content so both parsers can attempt from the beginning.
		all, readErr := io.ReadAll(io.MultiReader(bytes.NewReader(peeked), r))
		if readErr != nil {
			return nil, readErr
		}
		recs, _ := parseSSLJSON(ctx, bytes.NewReader(all))
		if len(recs) > 0 {
			return recs, nil
		}
		return parseSSLTSV(ctx, bytes.NewReader(all))
	}
	return nil, fmt.Errorf("zeek-log ssl.log: unrecognized format")
}

// parseSSLTSV parses the Zeek native TSV format.
func parseSSLTSV(ctx context.Context, r io.Reader) ([]SSLRecord, error) {
	hdr := defaultTSVHeader()
	var colIdx map[string]int
	d := newSSLDeduper()

	err := forEachLine(ctx, r, "ssl.log", func(raw []byte) bool {
		if len(raw) == 0 {
			return true
		}
		line := string(raw)
		if tsvDirective(line, &hdr, &colIdx) || colIdx == nil {
			return true
		}
		rec, ok := extractSSLTSVRow(line, colIdx, hdr)
		if !ok {
			return true
		}
		return !d.add(rec)
	})
	return d.recs, err
}

func extractSSLTSVRow(line string, colIdx map[string]int, hdr zeekTSVHeader) (SSLRecord, bool) {
	cols := strings.Split(line, hdr.separator)
	get := func(name string) string {
		i, ok := colIdx[name]
		if !ok || i >= len(cols) {
			return ""
		}
		v := cols[i]
		if v == hdr.unsetField || v == hdr.emptyField {
			return ""
		}
		return v
	}
	// Skip non-established connections — they have no completed handshake.
	if est := get("established"); est == "F" || est == "false" {
		return SSLRecord{}, false
	}
	return SSLRecord{
		UID:         get("uid"),
		RespHost:    get("id.resp_h"),
		RespPort:    get("id.resp_p"),
		Version:     normalizeTLSVersion(get("version")),
		Cipher:      get("cipher"),
		Curve:       curveNameToGroup(get("curve")),
		ServerName:  get("server_name"),
		PQCKeyShare: get("pqc_key_share"),
		ServerGroup: get("pqc_server_group"),
	}, true
}

// jsonSSLRow is the deserialization target for NDJSON ssl.log lines.
type jsonSSLRow struct {
	UID         string `json:"uid"`
	IDRespH     string `json:"id.resp_h"`
	IDRespP     any    `json:"id.resp_p"` // Zeek JSON emits as number
	Version     string `json:"version"`
	Cipher      string `json:"cipher"`
	Curve       string `json:"curve"`
	ServerName  string `json:"server_name"`
	Established any    `json:"established"` // bool or string
	PQCKeyShare string `json:"pqc_key_share"`
	ServerGroup string `json:"pqc_server_group"`
}

// parseSSLJSON parses NDJSON ssl.log (one JSON object per line).
func parseSSLJSON(ctx context.Context, r io.Reader) ([]SSLRecord, error) {
	d := newSSLDeduper()

	err := forEachLine(ctx, r, "ssl.log", func(raw []byte) bool {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] != '{' {
			return true
		}
		var row jsonSSLRow
		if err := json.Unmarshal(line, &row); err != nil {
			return true // skip malformed lines
		}
		// Skip non-established
		switch v := row.Established.(type) {
		case bool:
			if !v {
				return true
			}
		case string:
			if v == "F" || v == "false" {
				return true
			}
		}
		return !d.add(SSLRecord{
			UID:         row.UID,
			RespHost:    row.IDRespH,
			RespPort:    sslPortString(row.IDRespP),
			Version:     normalizeTLSVersion(row.Version),
			Cipher:      row.Cipher,
			Curve:       curveNameToGroup(row.Curve),
			ServerName:  row.ServerName,
			PQCKeyShare: row.PQCKeyShare,
			ServerGroup: row.ServerGroup,
		})
	})
	return d.recs, err
}

// sslPortString converts the IDRespP any-typed field to a port string (B4).
// Zeek JSON emits ports as numbers; "<nil>" from fmt.Sprintf("%v", nil) is avoided.
func sslPortString(v any) string {
	switch p := v.(type) {
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(p, 'f', -1, 64)
	case int:
		return strconv.Itoa(p)
	case int64:
		return strconv.FormatInt(p, 10)
	case string:
		return p
	default:
		return ""
	}
}
