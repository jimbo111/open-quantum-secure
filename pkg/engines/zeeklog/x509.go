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

// X509Record holds fields extracted from a single x509.log row relevant to PQC.
type X509Record struct {
	ID      string // certificate fingerprint / fuid
	SigAlg  string // certificate.sig_alg (may be raw OID string from Zeek)
	KeyAlg  string // certificate.key_alg
	KeyType string // certificate.key_type (e.g. "rsa", "ec", "unknown")
	KeyLen  int    // certificate.key_length in bits (0 = unknown)
	Curve   string // certificate.curve for EC keys
	SANDNS  string // san.dns (comma-separated; first entry used as target)
}

// dedupeKey identifies one certificate. A certificate is an inventory item in
// its own right — it has to be found and reissued — so two certificates that
// merely share algorithms must stay separate. The fingerprint (or file id on
// Zeek 4) is the identity; the first SAN also keeps certificates apart when a
// log carries neither.
func (r X509Record) dedupeKey() string {
	return r.ID + "|" + firstSAN(r.SANDNS) + "|" + r.SigAlg + "|" + r.KeyAlg + "|" + r.KeyType + "|" + strconv.Itoa(r.KeyLen) + "|" + r.Curve
}

// firstSAN returns the first entry of a comma-separated san.dns value.
func firstSAN(san string) string {
	if i := strings.IndexByte(san, ','); i >= 0 {
		return san[:i]
	}
	return san
}

// addX509 appends rec unless already seen; it reports whether the record cap
// has been reached.
func addX509(seen map[string]bool, recs *[]X509Record, rec X509Record) (full bool) {
	dk := rec.dedupeKey()
	if seen[dk] {
		return false
	}
	seen[dk] = true
	*recs = append(*recs, rec)
	if len(*recs) >= maxZeekRecords {
		warnf("x509.log: record cap %d reached; inventory is partial", maxZeekRecords)
		return true
	}
	return false
}

// parseX509Log reads x509.log records. Handles TSV and JSON. Returns one
// record per distinct certificate (see X509Record.dedupeKey). On a read error
// the records parsed so far are returned together with the error.
func parseX509Log(ctx context.Context, r io.Reader) ([]X509Record, error) {
	peeked, fmt_, err := sniffFormat(r)
	if err != nil {
		return nil, fmt.Errorf("zeek-log x509.log: sniff format: %w", err)
	}

	switch fmt_ {
	case formatTSV:
		return parseX509TSV(ctx, io.MultiReader(bytes.NewReader(peeked), r))
	case formatJSON:
		return parseX509JSON(ctx, io.MultiReader(bytes.NewReader(peeked), r))
	case formatUnknown:
		all, readErr := io.ReadAll(io.MultiReader(bytes.NewReader(peeked), r))
		if readErr != nil {
			return nil, readErr
		}
		recs, _ := parseX509JSON(ctx, bytes.NewReader(all))
		if len(recs) > 0 {
			return recs, nil
		}
		return parseX509TSV(ctx, bytes.NewReader(all))
	}
	return nil, fmt.Errorf("zeek-log x509.log: unrecognized format")
}

func parseX509TSV(ctx context.Context, r io.Reader) ([]X509Record, error) {
	hdr := defaultTSVHeader()
	var colIdx map[string]int
	seen := map[string]bool{}
	var recs []X509Record

	err := forEachLine(ctx, r, "x509.log", func(raw []byte) bool {
		if len(raw) == 0 {
			return true
		}
		line := string(raw)
		if tsvDirective(line, &hdr, &colIdx) || colIdx == nil {
			return true
		}
		rec, ok := extractX509TSVRow(line, colIdx, hdr)
		if !ok {
			return true
		}
		return !addX509(seen, &recs, rec)
	})
	return recs, err
}

func extractX509TSVRow(line string, colIdx map[string]int, hdr zeekTSVHeader) (X509Record, bool) {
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
	kl := 0
	if s := get("certificate.key_length"); s != "" {
		kl, _ = strconv.Atoi(s)
	}
	// Zeek 5 renamed the x509.log identity column from "id" (a file id) to
	// "fingerprint" (the certificate hash). Accept either.
	id := get("fingerprint")
	if id == "" {
		id = get("id")
	}
	rec := X509Record{
		ID:      id,
		SigAlg:  get("certificate.sig_alg"),
		KeyAlg:  get("certificate.key_alg"),
		KeyType: get("certificate.key_type"),
		KeyLen:  kl,
		Curve:   get("certificate.curve"),
		SANDNS:  get("san.dns"),
	}
	if rec.SigAlg == "" && rec.KeyAlg == "" {
		return X509Record{}, false
	}
	return rec, true
}

// jsonX509Row is the JSON deserialization target for x509.log NDJSON lines.
// Zeek's JSON output is flat with dotted keys ("certificate.sig_alg", "san.dns"),
// NOT nested structs. Using dotted json tags correctly maps these fields (B1 fix).
type jsonX509Row struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"` // Zeek 5+
	SigAlg      string `json:"certificate.sig_alg"`
	KeyAlg      string `json:"certificate.key_alg"`
	KeyType     string `json:"certificate.key_type"`
	KeyLength   any    `json:"certificate.key_length"` // number or string
	Curve       string `json:"certificate.curve"`
	SANDNS      any    `json:"san.dns"` // string or []interface{} in Zeek JSON
}

func parseX509JSON(ctx context.Context, r io.Reader) ([]X509Record, error) {
	seen := map[string]bool{}
	var recs []X509Record

	err := forEachLine(ctx, r, "x509.log", func(raw []byte) bool {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] != '{' {
			return true
		}
		var row jsonX509Row
		if err := json.Unmarshal(line, &row); err != nil {
			return true
		}
		kl := 0
		switch v := row.KeyLength.(type) {
		case float64:
			kl = int(v)
		case string:
			kl, _ = strconv.Atoi(v)
		}
		curve := row.Curve
		if curve == "-" {
			curve = ""
		}
		id := row.Fingerprint
		if id == "" {
			id = row.ID
		}
		rec := X509Record{
			ID:      id,
			SigAlg:  row.SigAlg,
			KeyAlg:  row.KeyAlg,
			KeyType: row.KeyType,
			KeyLen:  kl,
			Curve:   curve,
			SANDNS:  x509SANString(row.SANDNS),
		}
		if rec.SigAlg == "" && rec.KeyAlg == "" {
			return true
		}
		return !addX509(seen, &recs, rec)
	})
	return recs, err
}

// x509SANString extracts the first DNS SAN from the san.dns field.
// Zeek JSON emits san.dns as either a string or a JSON array.
func x509SANString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case []any:
		if len(s) > 0 {
			if first, ok := s[0].(string); ok {
				return first
			}
		}
	}
	return ""
}
