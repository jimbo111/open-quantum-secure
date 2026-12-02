package suricatalog

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/internal/logread"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func tlsEvent(ip, sni, version, cipher string) string {
	return fmt.Sprintf(`{"timestamp":"2026-11-30T10:00:00.000000+0000","event_type":"tls","src_ip":"10.0.0.5","src_port":50000,"dest_ip":"%s","dest_port":443,"proto":"TCP","tls":{"sni":"%s","version":"%s","cipher_suite":"%s"}}`+"\n",
		ip, sni, version, cipher)
}

const flowEvent = `{"timestamp":"2026-11-30T10:00:00.000000+0000","event_type":"flow","src_ip":"10.0.0.5","src_port":50000,"dest_ip":"192.0.2.7","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":14,"pkts_toclient":12,"bytes_toserver":2811,"bytes_toclient":6120,"state":"closed","reason":"timeout"}}` + "\n"

func captureWarnings(t *testing.T) *[]string {
	t.Helper()
	var got []string
	orig := warnf
	warnf = func(format string, a ...any) { got = append(got, fmt.Sprintf(format, a...)) }
	t.Cleanup(func() { warnf = orig })
	return &got
}

// TestEngine_PlainEveJSONOver100MB: production eve.json passes 100 MB within
// minutes. The old byte cap turned that into an error that discarded every
// record already parsed.
func TestEngine_PlainEveJSONOver100MB(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a 120 MB file")
	}
	path := filepath.Join(t.TempDir(), "eve.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	w.WriteString(tlsEvent("192.0.2.1", "first.example", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")) //nolint:errcheck
	for written := 0; written < 120*1024*1024; written += len(flowEvent) {
		w.WriteString(flowEvent) //nolint:errcheck
	}
	w.WriteString(tlsEvent("192.0.2.2", "last.example", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")) //nolint:errcheck
	w.Flush()
	f.Close()

	ff, err := New().Scan(context.Background(), engines.ScanOptions{SuricataEvePath: path})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var first, last bool
	for _, f := range ff {
		first = first || strings.Contains(f.Location.File, "first.example")
		last = last || strings.Contains(f.Location.File, "last.example")
	}
	if !first || !last {
		t.Errorf("first=%v last=%v: events on both sides of the 100 MB mark must be reported (%d findings)", first, last, len(ff))
	}
}

// TestEngine_GzipCapKeepsPartialFindings: the decompression cap yields a
// partial inventory and a warning, not an empty result.
func TestEngine_GzipCapKeepsPartialFindings(t *testing.T) {
	warnings := captureWarnings(t)
	t.Setenv(logread.MaxDecompressedEnv, "1")

	path := filepath.Join(t.TempDir(), "eve.json.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(tlsEvent("192.0.2.1", "early.example", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"))) //nolint:errcheck
	for written := 0; written < 3*1024*1024; written += len(flowEvent) {
		zw.Write([]byte(flowEvent)) //nolint:errcheck
	}
	zw.Close()
	f.Close()

	ff, err := New().Scan(context.Background(), engines.ScanOptions{SuricataEvePath: path})
	if err != nil {
		t.Fatalf("Scan returned an error instead of partial findings: %v", err)
	}
	if len(ff) == 0 {
		t.Fatal("findings parsed before the cap were discarded")
	}
	if !strings.Contains(strings.Join(*warnings, "\n"), "partial") {
		t.Errorf("expected a partial-inventory warning, got %q", *warnings)
	}
}

// TestParse_OversizeLineDoesNotStopParsing: an alert event carrying a 5 MB
// payload must not hide the TLS events after it.
func TestParse_OversizeLineDoesNotStopParsing(t *testing.T) {
	warnings := captureWarnings(t)
	in := tlsEvent("192.0.2.1", "before.example", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") +
		`{"event_type":"alert","payload":"` + strings.Repeat("A", 5*1024*1024) + `"}` + "\n" +
		tlsEvent("192.0.2.2", "after.example", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	recs, err := parseEveJSON(context.Background(), strings.NewReader(in))
	if err != nil {
		t.Fatalf("parseEveJSON: %v", err)
	}
	if len(recs) != 2 || recs[1].SNI != "after.example" {
		t.Fatalf("got %d records, want the event after the 5 MB line too", len(recs))
	}
	if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "skipped 1 line") {
		t.Errorf("want one warning with the skipped-line count, got %q", *warnings)
	}
}

// TestParse_PrefilterAcceptsBothSpacings: the event_type pre-filter must not
// drop TLS events from emitters that put a space after the colon.
func TestParse_PrefilterAcceptsBothSpacings(t *testing.T) {
	in := `{"event_type":"tls","dest_ip":"192.0.2.1","dest_port":443,"tls":{"sni":"a.example","version":"TLS 1.2","cipher_suite":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}` + "\n" +
		`{"event_type": "tls", "dest_ip": "192.0.2.2", "dest_port": 443, "tls": {"sni": "b.example", "version": "TLS 1.2", "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}` + "\n" +
		`{"event_type" : "tls" , "dest_ip": "192.0.2.3", "dest_port": 443, "tls": {"sni": "c.example", "version": "TLS 1.2", "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}` + "\n" +
		// "tls" appears, but not as the event type.
		`{"event_type":"flow","app_proto":"tls","dest_ip":"192.0.2.4","dest_port":443}` + "\n"
	recs, err := parseEveJSON(context.Background(), strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Errorf("got %d TLS records, want 3", len(recs))
	}
}

// TestGroups_CodepointIsClientCapabilityNotCritical: "0x11ec" used to go to
// the name classifier verbatim and come back quantum-vulnerable/critical —
// for the one group in the list that is post-quantum.
func TestGroups_CodepointIsClientCapabilityNotCritical(t *testing.T) {
	ff := tlsRecordToFindings(TLSRecord{
		DestIP: "192.0.2.1", DestPort: "443", SNI: "example.com",
		Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
		Groups:  "0x11ec, x25519",
		SigAlgs: "ecdsa_secp256r1_sha256,rsa_pss_rsae_sha256,rsa_pkcs1_sha256",
	})
	var client []findings.UnifiedFinding
	for _, f := range ff {
		if f.Severity == findings.SevCritical {
			t.Errorf("critical finding %s (%s)", f.Location.File, f.Algorithm.Name)
		}
		if f.PQCPresent {
			t.Errorf("%s: PQCPresent set from a ClientHello list", f.Location.File)
		}
		if strings.Contains(f.Location.File, "eve.json/groups") || strings.Contains(f.Location.File, "eve.json/sigalgs") ||
			f.Algorithm.Name == "x25519" || f.Algorithm.Name == "0x11ec" || f.Algorithm.Name == "rsa_pkcs1_sha256" {
			t.Errorf("ClientHello list entry emitted as its own finding: %s", f.Algorithm.Name)
		}
		if strings.HasPrefix(f.RawIdentifier, "client-capability") {
			client = append(client, f)
		}
	}
	if len(client) != 1 {
		t.Fatalf("got %d client-capability findings, want exactly 1", len(client))
	}
	raw := client[0].RawIdentifier
	for _, want := range []string{"groups=X25519MLKEM768,X25519", "pqc-kex-offered=true", "sigalgs=ecdsa_secp256r1_sha256", "pqc-sig-offered=false"} {
		if !strings.Contains(raw, want) {
			t.Errorf("client-capability metadata %q lacks %q", raw, want)
		}
	}
}

// TestTLS13_KEXNotVisible: eve.json does not record the group a TLS 1.3
// server selected. Say so, instead of leaving a TLS 1.3 endpoint looking
// fully inventoried with only its AEAD.
func TestTLS13_KEXNotVisible(t *testing.T) {
	ff := tlsRecordToFindings(TLSRecord{
		DestIP: "192.0.2.1", DestPort: "443", SNI: "example.com",
		Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
	})
	var got *findings.UnifiedFinding
	for i := range ff {
		if ff[i].PartialInventory {
			got = &ff[i]
		}
	}
	if got == nil {
		t.Fatal("no partial-inventory finding for a TLS 1.3 event")
	}
	if got.PartialInventoryReason != "TLS13_KEX_NOT_LOGGED" || got.Severity != findings.SevInfo ||
		!strings.Contains(got.Recommendation, "TLS 1.3 KEX not visible in eve.json") {
		t.Errorf("unexpected finding: reason=%q sev=%q rec=%q", got.PartialInventoryReason, got.Severity, got.Recommendation)
	}

	// TLS 1.2 names its key exchange in the cipher suite: nothing is hidden.
	for _, f := range tlsRecordToFindings(TLSRecord{
		DestIP: "192.0.2.1", DestPort: "443", Version: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	}) {
		if f.PartialInventory {
			t.Errorf("TLS 1.2 event marked partial: %+v", f)
		}
	}
}

// TestJA3S_DoesNotProducePQCFinding: a JA3S hash cannot identify the selected
// group (it hashes version, cipher and extension types only), so it must
// never yield a PQC finding.
func TestJA3S_DoesNotProducePQCFinding(t *testing.T) {
	for _, f := range tlsRecordToFindings(TLSRecord{
		DestIP: "192.0.2.1", DestPort: "443", Version: "TLS 1.2",
		CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		JA3SHash:    "f4febc55ea12b31ae17cfb7e614afda8",
	}) {
		if f.PQCPresent || strings.Contains(f.RawIdentifier, "ja3s") {
			t.Errorf("JA3S produced a finding: %+v", f)
		}
	}
}
