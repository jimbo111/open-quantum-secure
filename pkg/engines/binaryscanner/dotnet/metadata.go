package dotnet

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"math/bits"
)

// ECMA-335 metadata reading, limited to what the scanner needs: the TypeRef
// table (the types an assembly references from other assemblies) and the
// #Strings heap that holds their names.
//
// A type reference is not stored as "System.Security.Cryptography.RSA". The
// TypeRef row holds two #Strings indexes, one for the namespace
// ("System.Security.Cryptography") and one for the simple name ("RSA"), and
// the heap stores each distinct string once. The dotted name therefore never
// appears in a compiled assembly's metadata, and searching for it finds
// nothing.

const (
	metadataSignature = 0x424A5342 // "BSJB"

	// maxMetadataBytes bounds the metadata blob read into memory. The
	// metadata of the largest framework assemblies is a few megabytes.
	maxMetadataBytes = 64 * 1024 * 1024

	// maxTypeRefs bounds the TypeRef rows read from a crafted table.
	maxTypeRefs = 1 << 20

	// Metadata table numbers (ECMA-335 II.22).
	tableModule      = 0x00
	tableTypeRef     = 0x01
	tableModuleRef   = 0x1A
	tableAssemblyRef = 0x23
)

var errNoMetadata = errors.New("dotnet: no readable CLI metadata")

// typeRef is one row of the TypeRef table.
type typeRef struct {
	namespace string
	name      string
}

// metadata is the part of an assembly's CLI metadata the scanner reads.
type metadata struct {
	typeRefs []typeRef
	// strings is the raw #Strings heap; set whenever the heap was located,
	// even when the tables could not be parsed.
	strings []byte
	// tablesOK reports whether the TypeRef table was parsed.
	tablesOK bool
}

// readMetadata locates and parses the CLI metadata of a PE file.
func readMetadata(f *pe.File) (*metadata, error) {
	rva, _ := cliHeaderDirectory(f)
	if rva == 0 {
		return nil, errNoMetadata
	}
	// CLI header (ECMA-335 II.25.3.3): cb, runtime version, then the
	// metadata directory (RVA, size) at offset 8.
	hdr := readRVA(f, rva, 16)
	if len(hdr) < 16 {
		return nil, errNoMetadata
	}
	mdRVA := binary.LittleEndian.Uint32(hdr[8:])
	mdSize := binary.LittleEndian.Uint32(hdr[12:])
	if mdRVA == 0 || mdSize == 0 || mdSize > maxMetadataBytes {
		return nil, errNoMetadata
	}
	md := readRVA(f, mdRVA, mdSize)
	return parseMetadata(md)
}

// cliHeaderDirectory returns the RVA and size of the CLI header.
func cliHeaderDirectory(f *pe.File) (rva, size uint32) {
	var dirs []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dirs = oh.DataDirectory[:]
	case *pe.OptionalHeader64:
		dirs = oh.DataDirectory[:]
	}
	if imageDirEntryCOMDescriptor >= len(dirs) {
		return 0, 0
	}
	d := dirs[imageDirEntryCOMDescriptor]
	return d.VirtualAddress, d.Size
}

// readRVA reads up to n bytes at the given RVA from the section that maps
// it. It returns fewer bytes (possibly none) when the range is not backed by
// file data.
func readRVA(f *pe.File, rva, n uint32) []byte {
	for _, s := range f.Sections {
		if rva < s.VirtualAddress {
			continue
		}
		off := rva - s.VirtualAddress
		if off >= s.Size { // Size is the size of the raw data on disk
			continue
		}
		if avail := s.Size - off; n > avail {
			n = avail
		}
		buf := make([]byte, n)
		got, _ := s.ReadAt(buf, int64(off))
		return buf[:got]
	}
	return nil
}

// parseMetadata parses a metadata root (ECMA-335 II.24.2.1) and the streams
// the scanner needs.
func parseMetadata(md []byte) (*metadata, error) {
	if len(md) < 20 || binary.LittleEndian.Uint32(md) != metadataSignature {
		return nil, errNoMetadata
	}
	verLen := binary.LittleEndian.Uint32(md[12:])
	if verLen > 255 {
		return nil, errNoMetadata
	}
	pos := 16 + int(verLen)
	if pos+4 > len(md) {
		return nil, errNoMetadata
	}
	nStreams := int(binary.LittleEndian.Uint16(md[pos+2:]))
	pos += 4

	var tables []byte
	out := &metadata{}
	for i := 0; i < nStreams; i++ {
		if pos+8 > len(md) {
			break
		}
		off := uint64(binary.LittleEndian.Uint32(md[pos:]))
		size := uint64(binary.LittleEndian.Uint32(md[pos+4:]))
		pos += 8
		// Stream name: NUL-terminated ASCII, padded to a 4-byte boundary,
		// at most 32 bytes.
		end := bytes.IndexByte(md[pos:min(pos+32, len(md))], 0)
		if end < 0 {
			break
		}
		name := string(md[pos : pos+end])
		pos += (end + 1 + 3) &^ 3

		if off+size > uint64(len(md)) {
			continue
		}
		data := md[off : off+size]
		switch name {
		case "#~", "#-":
			tables = data
		case "#Strings":
			out.strings = data
		}
	}
	if out.strings == nil {
		return nil, errNoMetadata
	}
	if refs, ok := parseTypeRefs(tables, out.strings); ok {
		out.typeRefs = refs
		out.tablesOK = true
	}
	return out, nil
}

// parseTypeRefs reads the TypeRef table from a #~ stream (ECMA-335 II.24.2.6).
// ok is false when the stream is absent or malformed.
func parseTypeRefs(t, heap []byte) (refs []typeRef, ok bool) {
	if len(t) < 24 {
		return nil, false
	}
	heapSizes := t[6]
	valid := binary.LittleEndian.Uint64(t[8:])
	nTables := bits.OnesCount64(valid)
	if 24+4*nTables > len(t) {
		return nil, false
	}
	var rows [64]uint32
	pos := 24
	for i := 0; i < 64; i++ {
		if valid&(1<<uint(i)) != 0 {
			rows[i] = binary.LittleEndian.Uint32(t[pos:])
			pos += 4
		}
	}
	if heapSizes&0x40 != 0 { // extra 4-byte field in unoptimised (#-) streams
		pos += 4
	}

	strIdx, guidIdx := 2, 2
	if heapSizes&0x01 != 0 {
		strIdx = 4
	}
	if heapSizes&0x02 != 0 {
		guidIdx = 4
	}

	// The Module table (generation, name, mvid, encId, encBaseId) is the
	// only table before TypeRef.
	start := uint64(pos) + uint64(rows[tableModule])*uint64(2+strIdx+3*guidIdx)

	// ResolutionScope is a coded index over Module, ModuleRef, AssemblyRef
	// and TypeRef with a 2-bit tag: 2 bytes wide while every one of those
	// tables has fewer than 2^14 rows.
	scopeIdx := 2
	for _, tbl := range []int{tableModule, tableModuleRef, tableAssemblyRef, tableTypeRef} {
		if rows[tbl] >= 1<<14 {
			scopeIdx = 4
		}
	}
	rowSize := uint64(scopeIdx + 2*strIdx)
	n := uint64(rows[tableTypeRef])
	if n > maxTypeRefs || start+n*rowSize > uint64(len(t)) {
		return nil, false
	}

	readIdx := func(b []byte) uint32 {
		if strIdx == 4 {
			return binary.LittleEndian.Uint32(b)
		}
		return uint32(binary.LittleEndian.Uint16(b))
	}
	refs = make([]typeRef, 0, n)
	for i := uint64(0); i < n; i++ {
		row := t[start+i*rowSize:]
		name := heapString(heap, readIdx(row[scopeIdx:]))
		if name == "" {
			continue
		}
		refs = append(refs, typeRef{
			namespace: heapString(heap, readIdx(row[scopeIdx+strIdx:])),
			name:      name,
		})
	}
	return refs, true
}

// heapString returns the NUL-terminated string at off in the #Strings heap,
// or "" when off is out of range or the string is unterminated.
func heapString(heap []byte, off uint32) string {
	if uint64(off) >= uint64(len(heap)) {
		return ""
	}
	end := bytes.IndexByte(heap[off:], 0)
	if end < 0 {
		return ""
	}
	return string(heap[off : int(off)+end])
}

// heapStringSet returns the distinct strings of a #Strings heap.
func heapStringSet(heap []byte) map[string]struct{} {
	set := make(map[string]struct{})
	for _, s := range bytes.Split(heap, []byte{0}) {
		if len(s) > 0 {
			set[string(s)] = struct{}{}
		}
	}
	return set
}
