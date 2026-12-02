// parse_algorithms_test.go — Exhaustive coverage of every certificate algorithm
// variant that parse.go and certRecordToFinding() must handle: all RSA key
// sizes (2048/3072/4096), all ECDSA curves (P-256/P-384/P-521), Ed25519, DSA
// variants, every RSA PSS variant, every SHA1/MD* legacy variant, the unknown-
// algorithm fallback, the ML-DSA (unknown public-key type) fallback, missing
// JSON fields, and edge-case timestamp strings.
package ctlookup

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// ── sigAlgoName exhaustive table ──────────────────────────────────────────────

func TestSigAlgoName_AllRSAVariants(t *testing.T) {
	rsaCases := []x509.SignatureAlgorithm{
		x509.SHA1WithRSA,
		x509.SHA256WithRSA,
		x509.SHA384WithRSA,
		x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS,
		x509.SHA384WithRSAPSS,
		x509.SHA512WithRSAPSS,
		x509.MD2WithRSA,
		x509.MD5WithRSA,
	}
	for _, alg := range rsaCases {
		if got := sigAlgoName(alg); got != "RSA" {
			t.Errorf("sigAlgoName(%v) = %q, want RSA", alg, got)
		}
	}
}

func TestSigAlgoName_AllECDSAVariants(t *testing.T) {
	ecdsaCases := []x509.SignatureAlgorithm{
		x509.ECDSAWithSHA1,
		x509.ECDSAWithSHA256,
		x509.ECDSAWithSHA384,
		x509.ECDSAWithSHA512,
	}
	for _, alg := range ecdsaCases {
		if got := sigAlgoName(alg); got != "ECDSA" {
			t.Errorf("sigAlgoName(%v) = %q, want ECDSA", alg, got)
		}
	}
}

func TestSigAlgoName_DSA(t *testing.T) {
	for _, alg := range []x509.SignatureAlgorithm{x509.DSAWithSHA1, x509.DSAWithSHA256} {
		if got := sigAlgoName(alg); got != "DSA" {
			t.Errorf("sigAlgoName(%v) = %q, want DSA", alg, got)
		}
	}
}

func TestSigAlgoName_UnknownAlgorithm(t *testing.T) {
	// An unrecognised SignatureAlgorithm must fall back to .String() — not panic
	// and not return an empty string.
	const unknownAlg x509.SignatureAlgorithm = 9999
	got := sigAlgoName(unknownAlg)
	if got == "" {
		t.Error("sigAlgoName(unknown) must not return empty string")
	}
}

// ── pubKeyDetails: RSA key-size variants ──────────────────────────────────────

func TestPubKeyDetails_RSA_2048(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate 2048: %v", err)
	}
	algo, bits, curve := pubKeyDetails(&key.PublicKey)
	if algo != "RSA" || bits != 2048 || curve != "" {
		t.Errorf("RSA 2048: got algo=%q bits=%d curve=%q", algo, bits, curve)
	}
}

func TestPubKeyDetails_RSA_3072(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("generate 3072: %v", err)
	}
	algo, bits, curve := pubKeyDetails(&key.PublicKey)
	if algo != "RSA" || bits != 3072 || curve != "" {
		t.Errorf("RSA 3072: got algo=%q bits=%d curve=%q", algo, bits, curve)
	}
}

func TestPubKeyDetails_RSA_4096(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("generate 4096: %v", err)
	}
	algo, bits, curve := pubKeyDetails(&key.PublicKey)
	if algo != "RSA" || bits != 4096 || curve != "" {
		t.Errorf("RSA 4096: got algo=%q bits=%d curve=%q", algo, bits, curve)
	}
}

// ── pubKeyDetails: ECDSA curve variants ───────────────────────────────────────

func TestPubKeyDetails_ECDSA_P384(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P384: %v", err)
	}
	algo, bits, curve := pubKeyDetails(&key.PublicKey)
	if algo != "ECDSA" || bits != 384 {
		t.Errorf("P384: got algo=%q bits=%d", algo, bits)
	}
	if curve == "" {
		t.Error("P384: curve must not be empty")
	}
}

func TestPubKeyDetails_ECDSA_P521(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P521: %v", err)
	}
	algo, bits, curve := pubKeyDetails(&key.PublicKey)
	if algo != "ECDSA" || bits != 521 {
		t.Errorf("P521: got algo=%q bits=%d", algo, bits)
	}
	if curve == "" {
		t.Error("P521: curve must not be empty")
	}
}

// ── pubKeyDetails: unknown key type (ML-DSA fallback) ────────────────────────

// mlDSAFakeKey simulates a post-quantum public key whose type Go does not yet
// natively model. pubKeyDetails must return ("unknown", 0, "") without panic.
type mlDSAFakeKey struct{}

func TestPubKeyDetails_UnknownKeyType(t *testing.T) {
	algo, bits, curve := pubKeyDetails(mlDSAFakeKey{})
	if algo != "unknown" || bits != 0 || curve != "" {
		t.Errorf("unknown key type: got algo=%q bits=%d curve=%q, want unknown/0/empty", algo, bits, curve)
	}
}

// ── x509ToRecord: full cert round-trip for each key type ─────────────────────

func makeSelfSigned(t *testing.T, pub, priv interface{}) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.algo"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestX509ToRecord_ECDSA_P384(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	cert := makeSelfSigned(t, &key.PublicKey, key)
	rec := x509ToRecord(cert)
	if rec.SigAlgorithm != "ECDSA" {
		t.Errorf("P384 SigAlgorithm = %q, want ECDSA", rec.SigAlgorithm)
	}
	if rec.PubKeySize != 384 {
		t.Errorf("P384 PubKeySize = %d, want 384", rec.PubKeySize)
	}
	if rec.PubKeyCurve == "" {
		t.Error("P384 PubKeyCurve must not be empty")
	}
}

func TestX509ToRecord_ECDSA_P521(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	cert := makeSelfSigned(t, &key.PublicKey, key)
	rec := x509ToRecord(cert)
	if rec.SigAlgorithm != "ECDSA" {
		t.Errorf("P521 SigAlgorithm = %q, want ECDSA", rec.SigAlgorithm)
	}
	if rec.PubKeySize != 521 {
		t.Errorf("P521 PubKeySize = %d, want 521", rec.PubKeySize)
	}
}

func TestX509ToRecord_RSA_3072(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 3072)
	cert := makeSelfSigned(t, &key.PublicKey, key)
	rec := x509ToRecord(cert)
	if rec.SigAlgorithm != "RSA" {
		t.Errorf("RSA3072 SigAlgorithm = %q, want RSA", rec.SigAlgorithm)
	}
	if rec.PubKeySize != 3072 {
		t.Errorf("RSA3072 PubKeySize = %d, want 3072", rec.PubKeySize)
	}
}

// ── certRecordToFindings: signature and subject key are separate findings ────

// findingOfKind returns the finding whose location carries "#<kind>:", failing
// the test when it is absent.
func findingOfKind(t *testing.T, ff []findings.UnifiedFinding, kind string) findings.UnifiedFinding {
	t.Helper()
	for _, f := range ff {
		if strings.Contains(f.Location.File, "#"+kind+":") {
			return f
		}
	}
	t.Fatalf("no %q finding among %d findings", kind, len(ff))
	return findings.UnifiedFinding{}
}

func TestCertRecordToFindings_SigAndKeyReportedSeparately(t *testing.T) {
	rec := certRecord{
		Serial:          "AABB",
		SigAlgorithm:    "ECDSA",
		PubKeyAlgorithm: "RSA",
		PubKeySize:      2048,
	}
	ff := certRecordToFindings("host.com", rec)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2 (signature + subject key)", len(ff))
	}
	if sig := findingOfKind(t, ff, "cert-sig"); sig.Algorithm.Name != "ECDSA" || sig.Algorithm.KeySize != 0 {
		t.Errorf("signature finding = %q/%d, want ECDSA with no key size", sig.Algorithm.Name, sig.Algorithm.KeySize)
	}
	if key := findingOfKind(t, ff, "cert"); key.Algorithm.Name != "RSA" || key.Algorithm.KeySize != 2048 {
		t.Errorf("key finding = %q/%d, want RSA/2048", key.Algorithm.Name, key.Algorithm.KeySize)
	}
}

func TestCertRecordToFindings_KeyOnlyWhenSigAlgorithmEmpty(t *testing.T) {
	rec := certRecord{
		Serial:          "CCDD",
		SigAlgorithm:    "", // empty
		PubKeyAlgorithm: "Ed25519",
		PubKeySize:      256,
	}
	ff := certRecordToFindings("host.com", rec)
	if len(ff) != 1 || ff[0].Algorithm.Name != "Ed25519" {
		t.Fatalf("got %+v, want a single Ed25519 key finding", ff)
	}
}

func TestCertRecordToFindings_BothEmpty_NoFinding(t *testing.T) {
	// With neither algorithm known there is nothing to inventory; a finding
	// with an empty or placeholder name would only be noise.
	for _, rec := range []certRecord{
		{Serial: "EE00"},
		{Serial: "EE01", SigAlgorithm: "0", PubKeyAlgorithm: "unknown"},
	} {
		if ff := certRecordToFindings("host.com", rec); len(ff) != 0 {
			t.Errorf("record %+v produced %d findings, want 0", rec, len(ff))
		}
	}
}

func TestCertRecordToFindings_AlgorithmPrimitive(t *testing.T) {
	rec := certRecord{Serial: "FF11", SigAlgorithm: "ECDSA", PubKeyAlgorithm: "ECDSA", PubKeySize: 256}
	for _, f := range certRecordToFindings("host.com", rec) {
		if f.Algorithm.Primitive != "signature" {
			t.Errorf("%s: Primitive = %q, want signature", f.Location.File, f.Algorithm.Primitive)
		}
	}
}

func TestCertRecordToFindings_PartialInventoryFalse(t *testing.T) {
	rec := certRecord{Serial: "1234", SigAlgorithm: "RSA", PubKeyAlgorithm: "RSA", PubKeySize: 2048}
	for _, f := range certRecordToFindings("resolved.com", rec) {
		if f.PartialInventory {
			t.Error("CT-derived finding must have PartialInventory=false (CT resolves what ECH hid)")
		}
	}
}

func TestCertRecordToFindings_LocationPrefix(t *testing.T) {
	rec := certRecord{Serial: "5678", SigAlgorithm: "RSA", PubKeyAlgorithm: "RSA"}
	ff := certRecordToFindings("host.example.com", rec)
	want := map[string]bool{
		"(ct-lookup)/host.example.com#cert-sig:5678": false,
		"(ct-lookup)/host.example.com#cert:5678":     false,
	}
	for _, f := range ff {
		if _, ok := want[f.Location.File]; !ok {
			t.Errorf("unexpected Location.File %q", f.Location.File)
		}
		want[f.Location.File] = true
		if f.Location.ArtifactType != "ct-log" {
			t.Errorf("ArtifactType = %q, want ct-log", f.Location.ArtifactType)
		}
	}
	for file, seen := range want {
		if !seen {
			t.Errorf("missing finding at %q", file)
		}
	}
}

func TestCertRecordToFindings_CurveOnKeyFindingOnly(t *testing.T) {
	rec := certRecord{
		Serial:          "9ABC",
		SigAlgorithm:    "RSA",
		PubKeyAlgorithm: "ECDSA",
		PubKeySize:      384,
		PubKeyCurve:     "P-384",
	}
	ff := certRecordToFindings("ec.host.com", rec)
	if key := findingOfKind(t, ff, "cert"); key.Algorithm.Curve != "P-384" || key.Algorithm.KeySize != 384 {
		t.Errorf("key finding curve/size = %q/%d, want P-384/384", key.Algorithm.Curve, key.Algorithm.KeySize)
	}
	if sig := findingOfKind(t, ff, "cert-sig"); sig.Algorithm.Curve != "" || sig.Algorithm.KeySize != 0 {
		t.Errorf("signature finding must not carry the subject key's curve/size, got %q/%d",
			sig.Algorithm.Curve, sig.Algorithm.KeySize)
	}
}

func TestCertRecordToFindings_KeySizePreserved(t *testing.T) {
	rec := certRecord{Serial: "DEF0", SigAlgorithm: "RSA", PubKeyAlgorithm: "RSA", PubKeySize: 4096}
	if key := findingOfKind(t, certRecordToFindings("rsa.host.com", rec), "cert"); key.Algorithm.KeySize != 4096 {
		t.Errorf("KeySize = %d, want 4096", key.Algorithm.KeySize)
	}
}

// ── JSON parsing: missing fields and edge-case timestamps ─────────────────────

func TestParseCrtShJSON_MissingOptionalFields(t *testing.T) {
	// Only required "id" present; all other fields absent (default zero values).
	data := []byte(`[{"id": 42}]`)
	entries, err := parseCrtShJSON(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	e := entries[0]
	if e.ID != 42 {
		t.Errorf("ID = %d, want 42", e.ID)
	}
	if e.SerialNumber != "" {
		t.Errorf("missing SerialNumber should be empty, got %q", e.SerialNumber)
	}
	if e.CommonName != "" {
		t.Errorf("missing CommonName should be empty, got %q", e.CommonName)
	}
}

func TestParseTime_EdgeCases(t *testing.T) {
	cases := []struct {
		input    string
		wantZero bool
	}{
		{"", true},                         // empty → zero time
		{"garbage", true},                  // unparseable → zero time
		{"9999-12-31T23:59:59", false},     // far future → parses OK
		{"1970-01-01T00:00:00", false},     // epoch → parses OK
		{"2024-01-15T12:00:00.999", false}, // milliseconds
		{"2024-01-15 12:00:00", false},     // space separator
		{"2024-01-15", false},              // date only
		{"2024-13-40T25:99:99", true},      // invalid date → zero
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got := parseTime(tc.input)
			isZero := got.IsZero()
			if isZero != tc.wantZero {
				t.Errorf("parseTime(%q).IsZero() = %v, want %v", tc.input, isZero, tc.wantZero)
			}
		})
	}
}

func TestEntryToRecord_MissingTimestamps(t *testing.T) {
	e := crtShEntry{SerialNumber: "AA", NotBefore: "", NotAfter: ""}
	rec := entryToRecord(e)
	if !rec.NotBefore.IsZero() {
		t.Errorf("empty NotBefore should produce zero time, got %v", rec.NotBefore)
	}
	if !rec.NotAfter.IsZero() {
		t.Errorf("empty NotAfter should produce zero time, got %v", rec.NotAfter)
	}
}

func TestEntryToRecord_FutureCert(t *testing.T) {
	e := crtShEntry{
		SerialNumber: "FUTURE",
		NotBefore:    "9999-12-31T00:00:00",
		NotAfter:     "9999-12-31T23:59:59",
	}
	rec := entryToRecord(e)
	if rec.NotBefore.Year() != 9999 {
		t.Errorf("future NotBefore.Year() = %d, want 9999", rec.NotBefore.Year())
	}
}

func TestParseCrtShJSON_NullArray(t *testing.T) {
	// "null" is valid JSON but not a []crtShEntry — behaviour is implementation-
	// defined (error or nil slice). The critical invariant is no panic.
	entries, err := parseCrtShJSON([]byte("null"))
	// Either empty or nil is acceptable; the function must not panic.
	_ = entries
	_ = err
}

func TestParseCrtShJSON_VeryLargeID(t *testing.T) {
	// crt.sh IDs can be large int64 values.
	maxInt64JSON := `[{"id": 9223372036854775807}]`
	entries, err := parseCrtShJSON([]byte(maxInt64JSON))
	if err != nil {
		t.Fatalf("max int64 ID: %v", err)
	}
	if len(entries) != 1 || entries[0].ID != 9223372036854775807 {
		t.Errorf("max int64 ID not preserved: got %v", entries)
	}
}

func TestParseCrtShJSON_NameValueWithNewlines(t *testing.T) {
	// crt.sh returns SAN lists newline-separated in name_value.
	data := []byte(`[{"id":1,"name_value":"example.com\nwww.example.com\napi.example.com"}]`)
	entries, err := parseCrtShJSON(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].NameValue != "example.com\nwww.example.com\napi.example.com" {
		t.Errorf("NameValue = %q", entries[0].NameValue)
	}
}

// ── certRecordToFindings: RawIdentifier format ────────────────────────────────

func TestCertRecordToFindings_RawIdentifierFormat(t *testing.T) {
	rec := certRecord{Serial: "ABCDEF01", SigAlgorithm: "RSA", PubKeyAlgorithm: "ECDSA", PubKeySize: 256}
	ff := certRecordToFindings("id-test.com", rec)
	if got, want := findingOfKind(t, ff, "cert-sig").RawIdentifier, "ct-cert-sig:id-test.com|RSA|ABCDEF01"; got != want {
		t.Errorf("signature RawIdentifier = %q, want %q", got, want)
	}
	if got, want := findingOfKind(t, ff, "cert").RawIdentifier, "ct-cert:id-test.com|ECDSA|ABCDEF01"; got != want {
		t.Errorf("key RawIdentifier = %q, want %q", got, want)
	}
}

func TestCertRecordToFindings_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	cert := makeSelfSigned(t, pub, priv)
	rec := x509ToRecord(cert)
	ff := certRecordToFindings("ed25519.host.com", rec)
	if len(ff) != 2 {
		t.Fatalf("got %d findings, want 2", len(ff))
	}
	for _, f := range ff {
		if f.Algorithm.Name != "Ed25519" {
			t.Errorf("Ed25519: Algorithm.Name = %q, want Ed25519", f.Algorithm.Name)
		}
		if f.Algorithm.Primitive != "signature" {
			t.Errorf("Ed25519: Primitive = %q, want signature", f.Algorithm.Primitive)
		}
	}
}

// ── JSON: ContentType mismatch / non-JSON response ────────────────────────────

func TestParseCrtShJSON_HTMLResponse(t *testing.T) {
	// Servers sometimes return HTML error pages (e.g., maintenance page).
	data := []byte(`<!DOCTYPE html><html><body>Error</body></html>`)
	_, err := parseCrtShJSON(data)
	if err == nil {
		t.Error("expected error for HTML body, got nil")
	}
}

func TestParseCrtShJSON_PlainTextError(t *testing.T) {
	data := []byte(`Too Many Requests`)
	_, err := parseCrtShJSON(data)
	if err == nil {
		t.Error("expected error for plain-text body, got nil")
	}
}

// ── entryToRecord: field mapping completeness ─────────────────────────────────

func TestEntryToRecord_AllFieldsMapped(t *testing.T) {
	entry := crtShEntry{
		IssuerCAID:     99,
		IssuerName:     "CN=Real CA",
		CommonName:     "www.example.com",
		NameValue:      "www.example.com",
		ID:             12345,
		EntryTimestamp: "2024-06-01T00:00:00",
		NotBefore:      "2024-06-01T00:00:00",
		NotAfter:       "2025-06-01T00:00:00",
		SerialNumber:   "DEADBEEF",
	}
	rec := entryToRecord(entry)

	if rec.Serial != "DEADBEEF" {
		t.Errorf("Serial = %q, want DEADBEEF", rec.Serial)
	}
	if rec.IssuerName != "CN=Real CA" {
		t.Errorf("IssuerName = %q, want CN=Real CA", rec.IssuerName)
	}
	if rec.CommonName != "www.example.com" {
		t.Errorf("CommonName = %q, want www.example.com", rec.CommonName)
	}
	if rec.NameValue != "www.example.com" {
		t.Errorf("NameValue = %q, want www.example.com", rec.NameValue)
	}
	if rec.CertID != 12345 {
		t.Errorf("CertID = %d, want 12345", rec.CertID)
	}
	if rec.SigAlgorithm != "" {
		t.Errorf("SigAlgorithm should be empty for partial record, got %q", rec.SigAlgorithm)
	}
}

// ── JSON round-trip for all field types ───────────────────────────────────────

func TestCrtShEntry_JSONRoundTrip_AllFields(t *testing.T) {
	original := crtShEntry{
		IssuerCAID:     183267,
		IssuerName:     "C=US, O=Let's Encrypt, CN=R10",
		CommonName:     "roundtrip.example.com",
		NameValue:      "roundtrip.example.com\nwww.roundtrip.example.com",
		ID:             9876543210,
		EntryTimestamp: "2024-03-15T08:30:00",
		NotBefore:      "2024-03-15T00:00:00",
		NotAfter:       "2024-06-15T00:00:00",
		SerialNumber:   "0123456789ABCDEF",
	}

	// parseCrtShJSON expects a JSON array; wrap the single entry.
	data, err := json.Marshal([]crtShEntry{original})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	entries, err := parseCrtShJSON(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	got := entries[0]
	if got != original {
		t.Errorf("round-trip mismatch:\n  got:  %+v\n  want: %+v", got, original)
	}
}
