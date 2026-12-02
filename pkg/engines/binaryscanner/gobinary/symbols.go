package gobinary

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"strings"
)

// maxPclntabSection bounds how much of one section is read while looking for
// the function table.
const maxPclntabSection = 512 * 1024 * 1024

// binSection is one section of an executable, read lazily.
type binSection struct {
	name string
	size uint64
	data func() ([]byte, error)
}

// image is the format-independent view of an executable that the symbol
// pass needs: its sections and, as a fallback, its symbol-table names.
type image struct {
	sections []binSection
	symbols  func() []string
}

// openImage parses r as ELF, PE or Mach-O (including the first slice of a
// fat Mach-O). It returns nil for any other format.
func openImage(r io.ReaderAt) *image {
	if f, err := elf.NewFile(r); err == nil {
		img := &image{}
		for _, s := range f.Sections {
			if s.Type == elf.SHT_NOBITS {
				continue
			}
			s := s
			img.sections = append(img.sections, binSection{s.Name, s.Size, s.Data})
		}
		img.symbols = func() []string {
			syms, err := f.Symbols()
			if err != nil {
				return nil
			}
			names := make([]string, 0, len(syms))
			for _, s := range syms {
				names = append(names, s.Name)
			}
			return names
		}
		return img
	}
	if f, err := pe.NewFile(r); err == nil {
		img := &image{}
		for _, s := range f.Sections {
			s := s
			img.sections = append(img.sections, binSection{s.Name, uint64(s.Size), s.Data})
		}
		img.symbols = func() []string {
			names := make([]string, 0, len(f.Symbols))
			for _, s := range f.Symbols {
				names = append(names, s.Name)
			}
			return names
		}
		return img
	}
	mf, err := macho.NewFile(r)
	if err != nil {
		ff, ferr := macho.NewFatFile(r)
		if ferr != nil || len(ff.Arches) == 0 || ff.Arches[0].File == nil {
			return nil
		}
		mf = ff.Arches[0].File
	}
	img := &image{}
	for _, s := range mf.Sections {
		if s.Offset == 0 {
			continue // zero-fill
		}
		s := s
		img.sections = append(img.sections, binSection{s.Name, s.Size, s.Data})
	}
	img.symbols = func() []string {
		if mf.Symtab == nil {
			return nil
		}
		names := make([]string, 0, len(mf.Symtab.Syms))
		for _, s := range mf.Symtab.Syms {
			// Mach-O prefixes C-visible symbols with an underscore.
			names = append(names, strings.TrimPrefix(s.Name, "_"))
		}
		return names
	}
	return img
}

// pclntabMagics are the little-endian encodings of the pclntab header magic
// for each layout the runtime has used (Go 1.2, 1.16, 1.18, 1.20+). The
// table for a big-endian target stores the same value byte-swapped.
var pclntabMagics = [][]byte{
	{0xf1, 0xff, 0xff, 0xff}, // Go 1.20+
	{0xf0, 0xff, 0xff, 0xff}, // Go 1.18
	{0xfa, 0xff, 0xff, 0xff}, // Go 1.16
	{0xfb, 0xff, 0xff, 0xff}, // Go 1.2
}

// validPclntabHeader reports whether b starts with a plausible pclntab
// header: magic, two zero bytes, the instruction size quantum (1, 2 or 4)
// and the pointer size (4 or 8).
func validPclntabHeader(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	return b[4] == 0 && b[5] == 0 &&
		(b[6] == 1 || b[6] == 2 || b[6] == 4) &&
		(b[7] == 4 || b[7] == 8)
}

// findPclntab returns the offsets in data of every plausible pclntab header.
func findPclntab(data []byte) []int {
	var out []int
	for _, le := range pclntabMagics {
		be := []byte{le[3], le[2], le[1], le[0]}
		for _, magic := range [][]byte{le, be} {
			for off := 0; ; {
				i := bytes.Index(data[off:], magic)
				if i < 0 {
					break
				}
				off += i
				if validPclntabHeader(data[off:]) {
					out = append(out, off)
				}
				off += len(magic)
			}
		}
	}
	return out
}

// maxLegacyFuncs caps the function count accepted from a pre-Go 1.16 table
// before it is handed to debug/gosym, which allocates per function from
// that untrusted header field.
const maxLegacyFuncs = 1 << 20

// parsePclntab decodes the function table in tab and returns the function
// names, or nil when tab is not a valid table.
//
// Since Go 1.16 the table stores all function names (including those of
// inlined functions) as one blob of NUL-terminated strings whose bounds are
// in the header, so the names are read directly. Only the Go 1.2-1.15
// layout, which interleaves names with per-function data, goes through
// debug/gosym. gosym sizes its allocations from the header's function count
// without checking it against the table, so that count is validated first:
// a hostile header must not be able to exhaust memory.
func parsePclntab(tab []byte) (names []string) {
	if !validPclntabHeader(tab) {
		return nil
	}
	var order binary.ByteOrder = binary.LittleEndian
	magic := tab[0]
	if tab[0] == 0xff {
		order = binary.BigEndian
		magic = tab[3]
	}
	ptrSize := int(tab[7])
	word := func(i int) (uint64, bool) {
		off := 8 + i*ptrSize
		if off+ptrSize > len(tab) {
			return 0, false
		}
		if ptrSize == 4 {
			return uint64(order.Uint32(tab[off:])), true
		}
		return order.Uint64(tab[off:]), true
	}

	// Header words after the 8-byte prefix:
	//   Go 1.16:  nfunctab nfiletab funcnameOffset cuOffset ...
	//   Go 1.18+: nfunctab nfiletab textStart funcnameOffset cuOffset ...
	nameIdx := -1
	switch magic {
	case 0xf1, 0xf0:
		nameIdx = 3
	case 0xfa:
		nameIdx = 2
	case 0xfb:
		return parseLegacyPclntab(tab, word)
	default:
		return nil
	}
	start, ok1 := word(nameIdx)
	end, ok2 := word(nameIdx + 1)
	if !ok1 || !ok2 || start >= end || end > uint64(len(tab)) {
		return nil
	}
	blob := tab[start:end]
	for len(blob) > 0 {
		i := bytes.IndexByte(blob, 0)
		if i < 0 {
			i = len(blob)
		}
		if i > 0 {
			names = append(names, string(blob[:i]))
		}
		if i == len(blob) {
			break
		}
		blob = blob[i+1:]
	}
	return names
}

// parseLegacyPclntab decodes a Go 1.2-1.15 function table with debug/gosym.
func parseLegacyPclntab(tab []byte, word func(int) (uint64, bool)) (names []string) {
	// Each function needs a functab entry of two pointers.
	nfunc, ok := word(0)
	if !ok || nfunc == 0 || nfunc > maxLegacyFuncs || nfunc > uint64(len(tab))/8 {
		return nil
	}
	// gosym recovers from malformed tables internally; this guards against
	// any panic that escapes.
	defer func() {
		if recover() != nil {
			names = nil
		}
	}()
	// Function names do not depend on the text start address, so 0 is fine.
	table, err := gosym.NewTable(nil, gosym.NewLineTable(tab, 0))
	if err != nil || len(table.Funcs) == 0 {
		return nil
	}
	names = make([]string, 0, len(table.Funcs))
	for i := range table.Funcs {
		names = append(names, table.Funcs[i].Name)
	}
	return names
}

// functionNames returns the names of the functions linked into the Go
// binary r. The function table (pclntab) is tried first because it survives
// stripping (-ldflags=-s): the runtime needs it for stack traces. ELF and
// Mach-O keep it in a section of its own; PE and some PIE layouts embed it
// in a data section, where it is located by its header magic. The symbol
// table is the fallback.
func functionNames(r io.ReaderAt) []string {
	img := openImage(r)
	if img == nil {
		return nil
	}

	read := func(s binSection) []byte {
		if s.size == 0 || s.size > maxPclntabSection {
			return nil
		}
		data, err := s.data()
		if err != nil {
			return nil
		}
		return data
	}

	// Dedicated section: .gopclntab (ELF), __gopclntab (Mach-O).
	for _, s := range img.sections {
		if !strings.Contains(s.name, "gopclntab") {
			continue
		}
		if names := parsePclntab(read(s)); len(names) > 0 {
			return names
		}
	}

	// Embedded in a data section: locate by header magic.
	for _, s := range img.sections {
		if strings.Contains(s.name, "gopclntab") || strings.HasPrefix(s.name, ".debug") ||
			strings.HasPrefix(s.name, ".zdebug") || strings.HasPrefix(s.name, "/") {
			continue
		}
		data := read(s)
		for _, off := range findPclntab(data) {
			if names := parsePclntab(data[off:]); len(names) > 0 {
				return names
			}
		}
	}

	return img.symbols()
}

// packagePath returns the import path of the package that defines the
// function or method name, as written in the function table:
//
//	crypto/rsa.GenerateKey                              → crypto/rsa
//	crypto/rsa.(*PrivateKey).Sign                       → crypto/rsa
//	github.com/cloudflare/circl/kem/mlkem/mlkem768.(*PublicKey).EncapsulateTo
//	                                                    → github.com/cloudflare/circl/kem/mlkem/mlkem768
//	vendor/golang.org/x/crypto/chacha20.(*Cipher).XORKeyStream
//	                                                    → golang.org/x/crypto/chacha20
//
// Compiler-generated names ("type:.eq.T", "go:buildid") yield "".
func packagePath(name string) string {
	if strings.HasPrefix(name, "type:") || strings.HasPrefix(name, "go:") || strings.HasPrefix(name, "type.") {
		return ""
	}
	// Drop receiver and type-argument text, which may itself contain
	// slashes and dots: "pkg.(*T).M", "pkg.F[go.shape.struct { a/b.T }]".
	if i := strings.IndexAny(name, "(["); i >= 0 {
		name = name[:i]
	}
	slash := strings.LastIndexByte(name, '/')
	dot := strings.IndexByte(name[slash+1:], '.')
	if dot < 0 {
		return ""
	}
	return strings.TrimPrefix(name[:slash+1+dot], "vendor/")
}

// fips140Prefix is where the standard library keeps the implementations of
// its FIPS 140-3 module since Go 1.24: crypto/internal/fips140/rsa backs
// crypto/rsa, crypto/internal/fips140/mlkem backs crypto/mlkem, and so on.
const fips140Prefix = "crypto/internal/fips140/"

// canonicalPackage maps an implementation package to the public package it
// backs, so both resolve to the same knowledge-base entry.
func canonicalPackage(pkg string) string {
	if rest, ok := strings.CutPrefix(pkg, fips140Prefix); ok {
		return "crypto/" + rest
	}
	return pkg
}
