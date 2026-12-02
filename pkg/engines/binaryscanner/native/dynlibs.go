package native

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"strings"
)

// DynLibMatch describes a crypto-related dynamic library dependency found in
// a binary.
type DynLibMatch struct {
	// Library is the raw library name as found in the binary (e.g. "libssl.so.3").
	Library string
	// Algorithm is set only for protocol libraries, where linking the library
	// is itself evidence of the protocol (libssl means TLS). General-purpose
	// crypto libraries (libcrypto, libnss3, bcrypt.dll, ...) implement dozens
	// of algorithms, so linking one says nothing about which are used and
	// Algorithm is empty: the match is reported as a library dependency.
	Algorithm string
	// Primitive is the primitive class for Algorithm ("protocol"), or empty.
	Primitive string
}

// cryptoLib describes a known cryptographic shared library.
type cryptoLib struct {
	// prefix is the canonical substring to match against the lowercased library name.
	prefix    string
	algorithm string
	primitive string
}

// knownCryptoLibs is the catalogue of recognisable crypto libraries.
// Matching is done by checking whether the lowercased library name contains
// the prefix field as a substring, allowing version suffixes like ".so.3" or
// ".1.1". The first matching entry wins.
//
// Deliberately absent:
//   - advapi32.dll: imported by almost every Windows executable for registry
//     and service APIs. Its CryptoAPI use is detected from the Crypt* imports
//     in symbolDB instead.
//   - libnspr4: Mozilla's portable runtime (threads, I/O), not crypto.
var knownCryptoLibs = []cryptoLib{
	// Linux / Unix shared objects. "libssl" also covers NSS's libssl3.
	{prefix: "libssl", algorithm: "TLS", primitive: "protocol"},
	{prefix: "libgnutls", algorithm: "TLS", primitive: "protocol"},
	{prefix: "libmbedtls", algorithm: "TLS", primitive: "protocol"},
	{prefix: "libwolfssl", algorithm: "TLS", primitive: "protocol"},
	{prefix: "libcrypto"},
	{prefix: "libgcrypt"},
	{prefix: "libmbedcrypto"},
	{prefix: "libboringssl"},
	{prefix: "libnss3"},
	{prefix: "libk5crypto"},
	{prefix: "libsodium"},
	{prefix: "libnettle"},
	{prefix: "libhogweed"},
	{prefix: "libbotan"},
	{prefix: "liboqs"},
	// Windows DLLs / kernel modules
	{prefix: "bcrypt.dll"},
	{prefix: "ncrypt.dll"},
	{prefix: "cng.sys"},
	// macOS frameworks
	{prefix: "security.framework"},
	{prefix: "commoncrypto"},
	// Anything else carrying the OpenSSL name.
	{prefix: "openssl"},
}

// matchLibrary checks whether libName (already lowercased) is a known crypto
// library. Returns the matched cryptoLib and true on a hit.
func matchLibrary(libNameLower string) (cryptoLib, bool) {
	for _, cl := range knownCryptoLibs {
		if strings.Contains(libNameLower, cl.prefix) {
			return cl, true
		}
	}
	return cryptoLib{}, false
}

// ScanDynamicLibraries detects the binary format at path, then reads its
// dynamic library dependency list and matches against knownCryptoLibs.
func ScanDynamicLibraries(path string) ([]DynLibMatch, error) {
	format := DetectFormat(path)
	switch format {
	case formatELF:
		f, err := elf.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return scanELFFileDynLibs(f), nil
	case formatPE:
		f, err := pe.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return scanPEFileDynLibs(f), nil
	case formatMachO:
		f, err := macho.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return scanMachOFileDynLibs(f), nil
	default:
		return nil, nil
	}
}

// scanELFFileDynLibs extracts DT_NEEDED entries from the ELF dynamic section.
func scanELFFileDynLibs(f *elf.File) []DynLibMatch {
	libs, err := f.ImportedLibraries()
	if err != nil {
		return nil
	}
	return matchLibraryList(libs)
}

// scanPEFileDynLibs extracts the imported DLL names from a PE binary.
func scanPEFileDynLibs(f *pe.File) []DynLibMatch {
	libs, err := f.ImportedLibraries()
	if err != nil {
		return nil
	}
	return matchLibraryList(libs)
}

// scanMachOFileDynLibs extracts LC_LOAD_DYLIB crypto libraries from an
// already-opened *macho.File. Shared by single-arch scanning and ScanFatMachO
// (fat binary architecture slices).
func scanMachOFileDynLibs(f *macho.File) []DynLibMatch {
	return matchLibraryList(collectMachODylibs(f))
}

// collectMachODylibs returns the raw dylib names from LC_LOAD_DYLIB load
// commands in f.
func collectMachODylibs(f *macho.File) []string {
	var libs []string
	for _, load := range f.Loads {
		if dylib, ok := load.(*macho.Dylib); ok {
			libs = append(libs, dylib.Name)
		}
	}
	return libs
}

// matchLibraryList converts a slice of raw library names into DynLibMatch
// entries for those recognised as cryptographic.
func matchLibraryList(libs []string) []DynLibMatch {
	var matches []DynLibMatch
	for _, lib := range libs {
		lower := strings.ToLower(lib)
		if cl, ok := matchLibrary(lower); ok {
			matches = append(matches, DynLibMatch{
				Library:   lib,
				Algorithm: cl.algorithm,
				Primitive: cl.primitive,
			})
		}
	}
	return matches
}
