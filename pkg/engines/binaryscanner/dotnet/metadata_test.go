package dotnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// stringHeap builds a #Strings heap and remembers the offset of each string.
type stringHeap struct {
	buf  bytes.Buffer
	offs map[string]uint32
}

func newStringHeap() *stringHeap {
	h := &stringHeap{offs: map[string]uint32{}}
	h.buf.WriteByte(0) // offset 0 is the empty string
	return h
}

func (h *stringHeap) add(s string) uint32 {
	if s == "" {
		return 0
	}
	if off, ok := h.offs[s]; ok {
		return off
	}
	off := uint32(h.buf.Len())
	h.buf.WriteString(s)
	h.buf.WriteByte(0)
	h.offs[s] = off
	return off
}

// buildMetadata builds a CLI metadata root with a #~ stream holding one
// Module row and the given TypeRef rows, a #Strings heap and a #US heap.
// extraStrings are added to the heap without a TypeRef row, the way method
// and field names are. wideStrings selects 4-byte #Strings indexes.
func buildMetadata(refs []typeRef, extraStrings []string, wideStrings bool) []byte {
	heap := newStringHeap()
	le := binary.LittleEndian

	var tables bytes.Buffer
	heapSizes := byte(0)
	if wideStrings {
		heapSizes = 1
	}
	writeStr := func(off uint32) {
		if wideStrings {
			_ = binary.Write(&tables, le, off)
		} else {
			_ = binary.Write(&tables, le, uint16(off))
		}
	}
	tables.Write([]byte{0, 0, 0, 0, 2, 0, heapSizes, 1}) // reserved, version 2.0, heap sizes, reserved
	_ = binary.Write(&tables, le, uint64(1<<tableModule|1<<tableTypeRef|1<<tableAssemblyRef))
	_ = binary.Write(&tables, le, uint64(0)) // sorted
	_ = binary.Write(&tables, le, uint32(1)) // Module rows
	_ = binary.Write(&tables, le, uint32(len(refs)))
	_ = binary.Write(&tables, le, uint32(0)) // AssemblyRef rows (declared empty)

	// Module row: generation, name, mvid, encId, encBaseId.
	_ = binary.Write(&tables, le, uint16(0))
	writeStr(heap.add("app.dll"))
	tables.Write(make([]byte, 6))
	for _, s := range extraStrings {
		heap.add(s)
	}
	for _, r := range refs {
		_ = binary.Write(&tables, le, uint16(0x0006)) // ResolutionScope: AssemblyRef 1
		writeStr(heap.add(r.name))
		writeStr(heap.add(r.namespace))
	}
	for heap.buf.Len()%4 != 0 {
		heap.buf.WriteByte(0)
	}

	type stream struct {
		name string
		data []byte
	}
	streams := []stream{
		{"#~", tables.Bytes()},
		{"#Strings", heap.buf.Bytes()},
		{"#US", []byte{0, 0, 0, 0}},
	}

	var root bytes.Buffer
	_ = binary.Write(&root, le, uint32(metadataSignature))
	_ = binary.Write(&root, le, uint16(1))
	_ = binary.Write(&root, le, uint16(1))
	_ = binary.Write(&root, le, uint32(0))
	version := "v4.0.30319\x00\x00"
	_ = binary.Write(&root, le, uint32(len(version)))
	root.WriteString(version)
	_ = binary.Write(&root, le, uint16(0))
	_ = binary.Write(&root, le, uint16(len(streams)))

	headerLen := root.Len()
	for _, s := range streams {
		headerLen += 8 + (len(s.name)+1+3)&^3
	}
	off := headerLen
	for _, s := range streams {
		_ = binary.Write(&root, le, uint32(off))
		_ = binary.Write(&root, le, uint32(len(s.data)))
		name := make([]byte, (len(s.name)+1+3)&^3)
		copy(name, s.name)
		root.Write(name)
		off += len(s.data)
	}
	for _, s := range streams {
		root.Write(s.data)
	}
	return root.Bytes()
}

// buildAssembly wraps metadata in a PE whose CLI header data directory
// points at a real CLI header, which in turn points at the metadata.
func buildAssembly(t *testing.T, md []byte) []byte {
	t.Helper()
	const (
		sectionRVA = 0x1000
		cliSize    = 72
		// File offset of data directory 14 in buildMinimalPE32's layout:
		// e_lfanew + signature + COFF header + PE32 fixed fields + 14 entries.
		cliDirOffset = 0x40 + 4 + 20 + 96 + 14*8
	)
	cli := make([]byte, cliSize)
	binary.LittleEndian.PutUint32(cli[0:], cliSize)
	binary.LittleEndian.PutUint16(cli[4:], 2)
	binary.LittleEndian.PutUint16(cli[6:], 5)
	binary.LittleEndian.PutUint32(cli[8:], sectionRVA+cliSize)
	binary.LittleEndian.PutUint32(cli[12:], uint32(len(md)))

	data := buildMinimalPE32(t, true, append(cli, md...))
	binary.LittleEndian.PutUint32(data[cliDirOffset:], sectionRVA)
	return data
}

func scanAssembly(t *testing.T, data []byte) map[string]findings.UnifiedFinding {
	t.Helper()
	fds, err := Scan(context.Background(), writeTempPE(t, data, ".dll"))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	out := map[string]findings.UnifiedFinding{}
	for _, f := range fds {
		if _, dup := out[f.RawIdentifier]; dup {
			t.Errorf("duplicate finding for %s", f.RawIdentifier)
		}
		out[f.RawIdentifier] = f
	}
	return out
}

// A compiled assembly stores a type reference as a namespace string and a
// simple-name string. The dotted name is nowhere in the file.
func TestScan_TypeRefTable(t *testing.T) {
	const ns = "System.Security.Cryptography"
	refs := []typeRef{
		{"System", "Object"},
		{"System", "Console"},
		{ns, "RSA"},
		{ns, "MLKem"},
		{ns, "MLKemAlgorithm"},
		{ns, "MLDsa"},
		{ns, "SlhDsa"},
		{ns, "CompositeMLDsa"},
		{ns, "SHA256"},
		{"Org.BouncyCastle.Crypto.Kems", "MLKemEncapsulator"},
		{"Org.BouncyCastle.Pqc.Crypto.Crystals.Kyber", "KyberKemGenerator"},
		{"MyApp.Models", "RSA"},         // same simple name, not a crypto namespace
		{"MyApp.Models", "MLKemWidget"}, // PQC prefix outside a crypto namespace
	}
	for _, wide := range []bool{false, true} {
		data := buildAssembly(t, buildMetadata(refs, nil, wide))
		if bytes.Contains(data, []byte(ns+".RSA")) {
			t.Fatal("fixture must not contain the dotted type name")
		}
		got := scanAssembly(t, data)

		want := map[string]string{
			ns + ".RSA":            "RSA",
			ns + ".MLKem":          "ML-KEM",
			ns + ".MLKemAlgorithm": "ML-KEM",
			ns + ".MLDsa":          "ML-DSA",
			ns + ".SlhDsa":         "SLH-DSA",
			ns + ".CompositeMLDsa": "Composite ML-DSA",
			ns + ".SHA256":         "SHA-256",
			"Org.BouncyCastle.Crypto.Kems.MLKemEncapsulator": "ML-KEM",
			"Org.BouncyCastle.Pqc.Crypto.Crystals.Kyber":     "ML-KEM",
		}
		for raw, alg := range want {
			f, ok := got[raw]
			if !ok {
				t.Errorf("wide=%v: missing finding for %s", wide, raw)
				continue
			}
			if f.Algorithm == nil || f.Algorithm.Name != alg {
				t.Errorf("wide=%v: %s algorithm = %+v, want %s", wide, raw, f.Algorithm, alg)
			}
			if f.Confidence != findings.ConfidenceMedium || f.Location.ArtifactType != artifactType {
				t.Errorf("wide=%v: %s: confidence %q, artifact type %q", wide, raw, f.Confidence, f.Location.ArtifactType)
			}
		}
		if len(got) != len(want) {
			t.Errorf("wide=%v: got %d findings, want %d: %v", wide, len(got), len(want), keys(got))
		}
	}
}

// A method or field named like a crypto type is a #Strings entry too. It
// must not be reported: only TypeRef rows count.
func TestScan_HeapStringsWithoutTypeRefAreNotReported(t *testing.T) {
	refs := []typeRef{{"System.Security.Cryptography", "SHA256"}}
	extra := []string{"RSA", "Aes", "MD5", "DES"}
	got := scanAssembly(t, buildAssembly(t, buildMetadata(refs, extra, false)))
	if len(got) != 1 || got["System.Security.Cryptography.SHA256"].Algorithm == nil {
		t.Errorf("want only SHA256, got %v", keys(got))
	}
}

// When the #~ stream is damaged the heap is used: a type needs both its
// namespace and its simple name there, and the finding is low confidence.
func TestScan_FallsBackToStringsHeap(t *testing.T) {
	refs := []typeRef{{"System.Security.Cryptography", "RSA"}, {"System", "Aes"}}
	md := buildMetadata(refs, nil, false)
	// Corrupt the TypeRef row count so the table no longer fits.
	i := bytes.Index(md, []byte{0, 0, 0, 0, 2, 0, 0, 1})
	if i < 0 {
		t.Fatal("tables stream not found in fixture")
	}
	binary.LittleEndian.PutUint32(md[i+24+4:], 0x000FFFFF)

	got := scanAssembly(t, buildAssembly(t, md))
	rsa, ok := got["System.Security.Cryptography.RSA"]
	if !ok || rsa.Confidence != findings.ConfidenceLow {
		t.Errorf("want low-confidence RSA from the heap, got %v", keys(got))
	}
	if _, ok := got["System.Security.Cryptography.Aes"]; !ok {
		// "Aes" and the namespace are both heap strings, so the fallback
		// accepts it; this documents why it is low confidence.
		t.Errorf("fallback should accept namespace + simple name, got %v", keys(got))
	}
	if _, ok := got["System.Security.Cryptography.MD5"]; ok {
		t.Error("MD5 is not in the heap")
	}
}

func TestParseMetadata_Malformed(t *testing.T) {
	good := buildMetadata([]typeRef{{"System.Security.Cryptography", "RSA"}}, nil, false)
	if md, err := parseMetadata(good); err != nil || !md.tablesOK || len(md.typeRefs) != 1 {
		t.Fatalf("good metadata: %+v, %v", md, err)
	}
	// Every truncation and every single-byte corruption must be handled
	// without a panic.
	for n := 0; n < len(good); n++ {
		_, _ = parseMetadata(good[:n])
	}
	for i := 0; i < len(good); i++ {
		for _, v := range []byte{0x00, 0x7f, 0xff} {
			bad := append([]byte(nil), good...)
			bad[i] = v
			_, _ = parseMetadata(bad)
		}
	}
	if _, err := parseMetadata(nil); err == nil {
		t.Error("want an error for empty metadata")
	}
}

func TestLookupType(t *testing.T) {
	tests := []struct {
		ns, name string
		want     string
	}{
		{"System.Security.Cryptography", "RSA", "RSA"},
		{"System.Security.Cryptography", "MLKem", "ML-KEM"},
		{"System.Security.Cryptography", "MLKemOpenSsl", "ML-KEM"},
		{"System.Security.Cryptography", "MLDsaCng", "ML-DSA"},
		{"System.Security.Cryptography", "SlhDsaAlgorithm", "SLH-DSA"},
		{"System.Security.Cryptography", "CompositeMLDsaAlgorithm", "Composite ML-DSA"},
		{"Org.BouncyCastle.Crypto.Signers", "MLDsaSigner", "ML-DSA"},
		{"Org.BouncyCastle.Crypto.Parameters", "SlhDsaParameters", "SLH-DSA"},
		{"Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium", "DilithiumSigner", "ML-DSA"},
		{"System.Security.Cryptography", "Oid", ""},
		{"System", "RSA", ""},
		{"", "RSA", ""},
		{"System.Security.Cryptography", "", ""},
		{"Contoso.Crypto", "MLKemThing", ""},
	}
	for _, tc := range tests {
		entry, _, ok := lookupType(tc.ns, tc.name)
		got := ""
		if ok {
			got = entry.algorithm
		}
		if got != tc.want {
			t.Errorf("lookupType(%q, %q) = %q, want %q", tc.ns, tc.name, got, tc.want)
		}
	}
}

func keys(m map[string]findings.UnifiedFinding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
