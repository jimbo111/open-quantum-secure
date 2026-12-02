package zeeklog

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

const sslHeader = "#separator \\x09\n" +
	"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\testablished\tpqc_key_share\tpqc_server_group\n"

func sslRow(host, version, cipher, curve, sni, clientShares, serverGroup string) string {
	return fmt.Sprintf("1.0\tCuid\t10.0.0.1\t50000\t%s\t443\t%s\t%s\t%s\t%s\tT\t%s\t%s\n",
		host, version, cipher, curve, sni, clientShares, serverGroup)
}

// captureWarnings redirects the package's operator warnings for one test.
func captureWarnings(t *testing.T) *[]string {
	t.Helper()
	var got []string
	orig := warnf
	warnf = func(format string, a ...any) { got = append(got, fmt.Sprintf(format, a...)) }
	t.Cleanup(func() { warnf = orig })
	return &got
}

func parseSSLString(t *testing.T, s string) []SSLRecord {
	t.Helper()
	recs, err := parseSSLLog(context.Background(), strings.NewReader(s))
	if err != nil {
		t.Fatalf("parseSSLLog: %v", err)
	}
	return recs
}

func sslFindings(recs []SSLRecord) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding
	for _, r := range recs {
		out = append(out, sslRecordToFindings(r)...)
	}
	return out
}

// TestEngine_PlainSSLLogOver100MB: a plain ssl.log larger than the old 100 MB
// cap must be read to the end. The last row is the only one for its server.
func TestEngine_PlainSSLLogOver100MB(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a 120 MB file")
	}
	path := filepath.Join(t.TempDir(), "ssl.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	w.WriteString(sslHeader) //nolint:errcheck
	row := sslRow("192.0.2.10", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "a.example", "", "")
	for written := 0; written < 120*1024*1024; written += len(row) {
		w.WriteString(row) //nolint:errcheck
	}
	w.WriteString(sslRow("192.0.2.99", "TLSv13", "TLS_AES_256_GCM_SHA384", "secp384r1", "last.example", "", "")) //nolint:errcheck
	w.Flush()
	f.Close()

	ff, err := New().Scan(context.Background(), engines.ScanOptions{ZeekSSLPath: path})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var sawLast bool
	for _, f := range ff {
		if strings.Contains(f.Location.File, "last.example") {
			sawLast = true
		}
	}
	if !sawLast {
		t.Errorf("row after the 100 MB mark was not read (%d findings)", len(ff))
	}
}

// TestEngine_GzipCapKeepsPartialFindings: hitting the decompression cap must
// keep what was parsed and warn, not discard everything.
func TestEngine_GzipCapKeepsPartialFindings(t *testing.T) {
	warnings := captureWarnings(t)
	t.Setenv(logread.MaxDecompressedEnv, "1")

	path := filepath.Join(t.TempDir(), "ssl.log.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(sslHeader))                                                                                   //nolint:errcheck
	zw.Write([]byte(sslRow("192.0.2.10", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "early.example", "", ""))) //nolint:errcheck
	filler := []byte(sslRow("192.0.2.10", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "early.example", "", ""))
	for written := 0; written < 3*1024*1024; written += len(filler) {
		zw.Write(filler) //nolint:errcheck
	}
	zw.Close()
	f.Close()

	ff, err := New().Scan(context.Background(), engines.ScanOptions{ZeekSSLPath: path})
	if err != nil {
		t.Fatalf("Scan returned an error instead of partial findings: %v", err)
	}
	if len(ff) == 0 {
		t.Fatal("no findings kept from the part of the log read before the cap")
	}
	if len(*warnings) == 0 || !strings.Contains(strings.Join(*warnings, "\n"), "partial") {
		t.Errorf("expected a partial-inventory warning, got %q", *warnings)
	}
}

// TestSSL_OversizeLineDoesNotStopParsing covers both formats.
func TestSSL_OversizeLineDoesNotStopParsing(t *testing.T) {
	warnings := captureWarnings(t)
	huge := strings.Repeat("A", 5*1024*1024)

	tsv := sslHeader +
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "before.example", "", "") +
		huge + "\n" +
		sslRow("192.0.2.2", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "after.example", "", "")
	recs := parseSSLString(t, tsv)
	if len(recs) != 2 || recs[1].ServerName != "after.example" {
		t.Errorf("TSV: got %d records, want the row after the 5 MB line too", len(recs))
	}

	js := `{"uid":"C1","id.resp_h":"192.0.2.1","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"x25519","server_name":"before.example","established":true}` + "\n" +
		`{"junk":"` + huge + `"}` + "\n" +
		`{"uid":"C2","id.resp_h":"192.0.2.2","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"x25519","server_name":"after.example","established":true}` + "\n"
	recs = parseSSLString(t, js)
	if len(recs) != 2 || recs[1].ServerName != "after.example" {
		t.Errorf("JSON: got %d records, want the row after the 5 MB line too", len(recs))
	}
	if n := len(*warnings); n != 2 {
		t.Errorf("got %d warnings, want one per file: %q", n, *warnings)
	}
}

// TestSSL_ClientOfferIsNotServerPQC: browsers always offer X25519MLKEM768; a
// server that picked plain X25519 must not be reported as PQC.
func TestSSL_ClientOfferIsNotServerPQC(t *testing.T) {
	recs := parseSSLString(t, sslHeader+
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "classic.example", "11ec,1d", "1d"))
	ff := sslFindings(recs)
	var sawClient bool
	for _, f := range ff {
		if f.PQCPresent {
			t.Errorf("%s (%s): PQCPresent set from a client offer", f.Location.File, f.Algorithm.Name)
		}
		if f.NegotiatedGroup == 0x11ec {
			t.Errorf("%s: NegotiatedGroup=0x11ec although the server chose x25519", f.Location.File)
		}
		if strings.HasPrefix(f.RawIdentifier, "client-capability") {
			sawClient = true
			if !strings.Contains(f.RawIdentifier, "X25519MLKEM768") || !strings.Contains(f.RawIdentifier, "pqc-kex-offered=true") {
				t.Errorf("client-capability metadata incomplete: %q", f.RawIdentifier)
			}
			if f.Severity == findings.SevCritical || f.Severity == findings.SevHigh {
				t.Errorf("client-capability finding has severity %q", f.Severity)
			}
		}
	}
	if !sawClient {
		t.Error("client key shares were dropped instead of recorded as client capability")
	}
	var sawKex bool
	for _, f := range ff {
		if f.Algorithm != nil && f.Algorithm.Name == "X25519" && f.NegotiatedGroup == 0x001d {
			sawKex = true
		}
	}
	if !sawKex {
		t.Error("no server key-exchange finding for the negotiated X25519 group")
	}
}

// TestSSL_ServerGroupSetsPQC: the ServerHello-selected group is the truth.
func TestSSL_ServerGroupSetsPQC(t *testing.T) {
	recs := parseSSLString(t, sslHeader+
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "", "pqc.example", "11ec,1d", "11ec"))
	var ok bool
	for _, f := range sslFindings(recs) {
		if f.PQCPresent && f.NegotiatedGroup == 0x11ec && f.NegotiatedGroupName == "X25519MLKEM768" &&
			f.PQCMaturity == "final" && f.QuantumRisk == findings.QRSafe {
			ok = true
		}
	}
	if !ok {
		t.Error("server-selected 0x11ec did not produce a PQC key-exchange finding")
	}
}

// TestSSL_UnknownDecimalCurveResolves: Zeek builds that predate the group
// print it as "unknown-<decimal>".
func TestSSL_UnknownDecimalCurveResolves(t *testing.T) {
	for in, want := range map[string]string{
		"unknown-4588":       "X25519MLKEM768",
		"4588":               "X25519MLKEM768",
		"0x11ec":             "X25519MLKEM768",
		"0x11EC":             "X25519MLKEM768",
		"X25519MLKEM768":     "X25519MLKEM768",
		"secp384r1mlkem1024": "SecP384r1MLKEM1024",
		"unknown-25497":      "X25519Kyber768Draft00",
		"prime256v1":         "secp256r1",
		"unknown-65000":      "unknown-65000",
	} {
		if got := curveNameToGroup(in); got != want {
			t.Errorf("curveNameToGroup(%q) = %q, want %q", in, got, want)
		}
	}
	recs := parseSSLString(t, sslHeader+
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "unknown-4588", "pqc.example", "", ""))
	var ok bool
	for _, f := range sslFindings(recs) {
		if f.Severity == findings.SevCritical {
			t.Errorf("%s: critical finding for a PQC hybrid group", f.Algorithm.Name)
		}
		if f.Algorithm.Name == "X25519MLKEM768" && f.PQCPresent {
			ok = true
		}
	}
	if !ok {
		t.Error("curve unknown-4588 did not resolve to X25519MLKEM768 with PQCPresent")
	}
}

// TestReverseGroupMap_CoversRegistry: the name lookup is derived from
// pkg/quantum, so the draft Kyber group (missing from the old hand-written
// table) resolves.
func TestReverseGroupMap_CoversRegistry(t *testing.T) {
	if cp := tlsGroupCodepointByName("X25519Kyber768Draft00"); cp != 0x6399 {
		t.Errorf("X25519Kyber768Draft00 -> 0x%04x, want 0x6399", cp)
	}
	if cp := tlsGroupCodepointByName("x25519mlkem768"); cp != 0x11ec {
		t.Errorf("case-insensitive lookup failed: 0x%04x", cp)
	}
}

// TestSSL_DedupeKeepsDistinctServerNames: two virtual hosts on one IP with the
// same parameters are two inventory entries.
func TestSSL_DedupeKeepsDistinctServerNames(t *testing.T) {
	recs := parseSSLString(t, sslHeader+
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "a.example", "", "")+
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "b.example", "", "")+
		sslRow("192.0.2.1", "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "a.example", "", ""))
	if len(recs) != 2 {
		t.Errorf("got %d records, want 2 (one per server name)", len(recs))
	}
}

// TestX509_DistinctCertsWithSameAlgorithms: certificates are inventory items;
// two of them must not collapse because they share algorithms.
func TestX509_DistinctCertsWithSameAlgorithms(t *testing.T) {
	tsv := "#separator \\x09\n" +
		"#fields\tts\tfingerprint\tcertificate.sig_alg\tcertificate.key_alg\tcertificate.key_type\tcertificate.key_length\tsan.dns\n" +
		"1.0\taaaa\tsha256WithRSAEncryption\trsaEncryption\trsa\t2048\ta.example\n" +
		"1.0\tbbbb\tsha256WithRSAEncryption\trsaEncryption\trsa\t2048\tb.example\n" +
		"1.0\taaaa\tsha256WithRSAEncryption\trsaEncryption\trsa\t2048\ta.example\n"
	recs, err := parseX509Log(context.Background(), strings.NewReader(tsv))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	if recs[0].ID != "aaaa" {
		t.Errorf("Zeek 5 'fingerprint' column not read: ID=%q", recs[0].ID)
	}
	targets := map[string]bool{}
	for _, r := range recs {
		for _, f := range x509RecordToFindings(r) {
			targets[f.Location.File] = true
		}
	}
	if len(targets) != 4 {
		t.Errorf("got %d distinct finding locations, want 4 (sig + key per certificate): %v", len(targets), targets)
	}

	// Without a SAN the fingerprint keeps certificates apart.
	tsv = "#separator \\x09\n" +
		"#fields\tts\tfingerprint\tcertificate.sig_alg\tcertificate.key_alg\tcertificate.key_type\tcertificate.key_length\n" +
		"1.0\taaaa\tsha256WithRSAEncryption\trsaEncryption\trsa\t2048\n" +
		"1.0\tbbbb\tsha256WithRSAEncryption\trsaEncryption\trsa\t2048\n"
	recs, _ = parseX509Log(context.Background(), strings.NewReader(tsv))
	if len(recs) != 2 {
		t.Errorf("fingerprint-only: got %d records, want 2", len(recs))
	}
}
