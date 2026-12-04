package native

import (
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// scanChunkSize is the amount of section data examined per read. Data is
// streamed in chunks so memory use is constant regardless of binary size.
const scanChunkSize = 4 * 1024 * 1024

// DetectFormat reads the magic bytes at path and returns the binary format
// ("elf", "pe", "macho", "macho-fat") or an empty string for unrecognised
// formats.
func DetectFormat(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return detectFormat(f)
}

// detectFormat classifies an open file by its leading magic bytes.
func detectFormat(r io.ReaderAt) string {
	// Read 8 bytes so we can distinguish fat Mach-O from Java class files
	// (both share the 0xCAFEBABE magic at bytes 0-3).
	magic := make([]byte, 8)
	n, _ := r.ReadAt(magic, 0)
	if n < 2 {
		return ""
	}
	magic = magic[:n]

	switch {
	case n >= 4 && magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F':
		return formatELF
	case magic[0] == 'M' && magic[1] == 'Z':
		return formatPE
	case n >= 4 && IsMachOMagic(magic):
		return formatMachO
	case n >= 8 && IsFatMachOMagic(magic):
		return formatMachOFat
	}
	return ""
}

// signalSummary aggregates distinct signal types collected across all scanners.
type signalSummary struct {
	hasConstant  bool
	hasStaticSym bool
	hasDynSym    bool
	hasDynLib    bool
	hasString    bool
}

// signalCount returns how many independent signal categories are active.
func (s signalSummary) signalCount() int {
	n := 0
	for _, b := range []bool{s.hasConstant, s.hasStaticSym, s.hasDynSym, s.hasDynLib, s.hasString} {
		if b {
			n++
		}
	}
	return n
}

// promoteConfidence determines the confidence level for a finding based on
// the number and type of independent signals that support it.
//
//   - Any dynamic symbol (.dynsym / PE import) → ConfidenceMedium (runtime linkage proven)
//   - 3+ independent signal categories → ConfidenceMedium
//   - Otherwise → ConfidenceLow
func promoteConfidence(sig signalSummary) findings.Confidence {
	if sig.hasDynSym {
		return findings.ConfidenceMedium
	}
	if sig.signalCount() >= 3 {
		return findings.ConfidenceMedium
	}
	return findings.ConfidenceLow
}

// dataSection is one region of a binary worth scanning for constants and
// strings: initialised code or data that is mapped at run time.
type dataSection struct {
	open func() io.Reader
}

// evidence collects every raw signal found in one binary.
type evidence struct {
	consts  *constantScanner
	strs    *stringScanner
	syms    []SymbolMatch
	libs    []DynLibMatch
	budget  int64 // remaining bytes of section data that may be scanned
	overlap int
	buf     []byte
}

func newEvidence() *evidence {
	overlap := maxConstantLen()
	if overlap < maxStringEvidenceLen {
		overlap = maxStringEvidenceLen
	}
	return &evidence{
		consts:  newConstantScanner(),
		strs:    newStringScanner(),
		budget:  maxNativeBinarySize,
		overlap: overlap,
	}
}

// scanReader streams r through the constant and string scanners in
// fixed-size chunks. Consecutive chunks overlap so a pattern that straddles
// a chunk boundary is still seen whole.
func (ev *evidence) scanReader(ctx context.Context, r io.Reader) error {
	if ev.buf == nil {
		ev.buf = make([]byte, ev.overlap+scanChunkSize)
	}
	carry := 0 // bytes at the start of buf carried over from the previous chunk
	pos := 0   // offset within r of buf[0]
	for ev.budget > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		want := len(ev.buf) - carry
		if int64(want) > ev.budget {
			want = int(ev.budget)
		}
		n, err := io.ReadFull(r, ev.buf[carry:carry+want])
		ev.budget -= int64(n)
		if n > 0 {
			chunk := ev.buf[:carry+n]
			ev.consts.scan(chunk, pos)
			ev.strs.scan(chunk)
			keep := ev.overlap
			if keep > len(chunk) {
				keep = len(chunk)
			}
			pos += len(chunk) - keep
			copy(ev.buf, chunk[len(chunk)-keep:])
			carry = keep
		}
		if err != nil {
			// io.EOF / io.ErrUnexpectedEOF mark the end of the section; any
			// other read error just ends this section's scan (non-fatal).
			return nil
		}
	}
	return nil
}

// scanSections scans each section, or the whole file when the format parser
// produced no usable sections (unknown format, truncated or sectionless
// binary).
func (ev *evidence) scanSections(ctx context.Context, sections []dataSection, whole io.ReaderAt, size int64) error {
	if len(sections) == 0 {
		return ev.scanReader(ctx, io.NewSectionReader(whole, 0, size))
	}
	for _, s := range sections {
		if err := ev.scanReader(ctx, s.open()); err != nil {
			return err
		}
	}
	return nil
}

// elfDataSections returns the allocated, file-backed sections of an ELF
// binary (.text, .rodata, .data, .data.rel.ro, .gopclntab, ...). Debug
// info, symbol/string tables and .bss are skipped.
func elfDataSections(f *elf.File) []dataSection {
	var out []dataSection
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_ALLOC == 0 || s.Size == 0 {
			continue
		}
		s := s
		out = append(out, dataSection{open: func() io.Reader { return s.Open() }})
	}
	return out
}

// peDataSections returns the sections of a PE binary that carry code or
// initialised data. Resources, relocations and exception tables are skipped.
func peDataSections(f *pe.File) []dataSection {
	var out []dataSection
	for _, s := range f.Sections {
		if s.Size == 0 {
			continue
		}
		switch s.Name {
		case ".rsrc", ".reloc", ".pdata":
			continue
		}
		// Long section names ("/4", "/19", ...) are COFF debug sections.
		if strings.HasPrefix(s.Name, "/") || strings.HasPrefix(s.Name, ".debug") {
			continue
		}
		s := s
		out = append(out, dataSection{open: func() io.Reader { return s.Open() }})
	}
	return out
}

// machoSectionTypeMask extracts the section type from macho.Section.Flags;
// machoZeroFill is S_ZEROFILL (no file contents).
const (
	machoSectionTypeMask = 0xff
	machoZeroFill        = 0x1
)

// machoDataSections returns the file-backed code and data sections of a
// Mach-O image. __DWARF and zero-fill sections are skipped.
func machoDataSections(f *macho.File) []dataSection {
	var out []dataSection
	for _, s := range f.Sections {
		if s.Size == 0 || s.Offset == 0 || s.Seg == "__DWARF" {
			continue
		}
		if s.Flags&machoSectionTypeMask == machoZeroFill {
			continue
		}
		s := s
		out = append(out, dataSection{open: func() io.Reader { return s.Open() }})
	}
	return out
}

// openChecked opens path and enforces the size limit. Scan and ScanFatMachO
// are exported and may be called directly, so each guards independently of
// the engine-level walk.
func openChecked(path string) (*os.File, int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("binary-scanner: stat %q: %w", path, err)
	}
	if fi.Size() > maxNativeBinarySize {
		return nil, 0, fmt.Errorf("binary-scanner: %q exceeds %d byte limit", path, maxNativeBinarySize)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("binary-scanner: open %q: %w", path, err)
	}
	return f, fi.Size(), nil
}

// Scan analyses the binary at path and returns all cryptographic findings.
// The file is opened once. Its symbol tables and library dependencies are
// read through the format parser, and the code and data sections are
// streamed in chunks through:
//  1. byte-constant scanning (S-boxes, IVs, curve primes, ...)
//  2. string-evidence scanning (PQC algorithm names, OpenSSL version)
//
// Files in an unrecognised or unparseable format are streamed whole.
// Confidence is promoted per promoteConfidence rules.
func Scan(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, size, err := openChecked(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	format := detectFormat(f)
	if format == formatMachOFat {
		return scanFat(ctx, f, path, size)
	}

	ev := newEvidence()
	var sections []dataSection

	switch format {
	case formatELF:
		if ef, perr := elf.NewFile(f); perr == nil {
			ev.syms = scanELFFile(ef)
			ev.libs = scanELFFileDynLibs(ef)
			sections = elfDataSections(ef)
		}
	case formatPE:
		if pf, perr := pe.NewFile(f); perr == nil {
			ev.syms = scanPEFile(pf)
			ev.libs = scanPEFileDynLibs(pf)
			sections = peDataSections(pf)
		}
	case formatMachO:
		if mf, perr := macho.NewFile(f); perr == nil {
			ev.syms = scanMachOFile(mf)
			ev.libs = scanMachOFileDynLibs(mf)
			sections = machoDataSections(mf)
		}
	}

	if err := ev.scanSections(ctx, sections, f, size); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return ev.findings(path, format), nil
}

// ScanFatMachO analyses a Mach-O fat (universal) binary at path and returns
// all cryptographic findings. Symbols, library dependencies, constants and
// strings are collected from every architecture slice.
//
// Findings from multiple architecture slices are deduplicated: the same
// (algorithm, primitive, rawIdentifier) tuple produces a single finding.
// ArtifactType is set to "macho-fat" to distinguish from regular "macho".
func ScanFatMachO(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, size, err := openChecked(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return scanFat(ctx, f, path, size)
}

// scanFat implements ScanFatMachO on an already-opened file.
func scanFat(ctx context.Context, f *os.File, path string, size int64) ([]findings.UnifiedFinding, error) {
	ff, err := macho.NewFatFile(f)
	if err != nil {
		return nil, fmt.Errorf("binary-scanner: open fat Mach-O %q: %w", path, err)
	}

	ev := newEvidence()
	var sections []dataSection
	for _, arch := range ff.Arches {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if arch.File == nil {
			continue
		}
		ev.syms = append(ev.syms, scanMachOFile(arch.File)...)
		ev.libs = append(ev.libs, scanMachOFileDynLibs(arch.File)...)
		sections = append(sections, machoDataSections(arch.File)...)
	}

	if err := ev.scanSections(ctx, sections, f, size); err != nil {
		return nil, err
	}

	// Deduplicate findings that were duplicated across architecture slices.
	return deduplicateFindings(ev.findings(path, formatMachOFat)), nil
}

// findings converts the collected evidence into UnifiedFindings.
func (ev *evidence) findings(path, format string) []findings.UnifiedFinding {
	consts := ev.consts.result()
	strs := ev.strs.matches

	sig := buildSignalSummary(consts, ev.syms, ev.libs)
	sig.hasString = len(strs) > 0

	var result []findings.UnifiedFinding
	result = append(result, constantsToFindings(consts, path, format, sig)...)
	result = append(result, symbolsToFindings(ev.syms, path, format, sig)...)
	result = append(result, libsToFindings(ev.libs, path, format, sig)...)
	result = append(result, stringsToFindings(strs, path, format, sig)...)
	return result
}

// deduplicateFindings removes duplicate UnifiedFinding entries that arise when
// the same symbol or library appears in multiple architecture slices of a fat
// binary. Two findings are considered duplicates when they share the same
// algorithm name, primitive, and raw identifier.
func deduplicateFindings(in []findings.UnifiedFinding) []findings.UnifiedFinding {
	if len(in) == 0 {
		return nil
	}

	type dedupKey struct {
		algorithm     string
		primitive     string
		rawIdentifier string
	}

	seen := make(map[dedupKey]struct{}, len(in))
	out := make([]findings.UnifiedFinding, 0, len(in))

	for _, f := range in {
		algName := ""
		primitive := ""
		if f.Algorithm != nil {
			algName = f.Algorithm.Name
			primitive = f.Algorithm.Primitive
		}
		k := dedupKey{
			algorithm:     algName,
			primitive:     primitive,
			rawIdentifier: f.RawIdentifier,
		}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, f)
	}

	return out
}

// buildSignalSummary inspects the collected matches and marks which signal
// categories are active.
func buildSignalSummary(consts []ConstantMatch, syms []SymbolMatch, libs []DynLibMatch) signalSummary {
	var sig signalSummary
	if len(consts) > 0 {
		sig.hasConstant = true
	}
	for _, s := range syms {
		if s.IsDynamic {
			sig.hasDynSym = true
		} else {
			sig.hasStaticSym = true
		}
	}
	if len(libs) > 0 {
		sig.hasDynLib = true
	}
	return sig
}

// newFinding returns a finding skeleton for the binary at path.
func newFinding(path, format, rawIdentifier string, conf findings.Confidence) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location: findings.Location{
			File:         path,
			ArtifactType: format,
		},
		Confidence:    conf,
		SourceEngine:  sourceEngine,
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: rawIdentifier,
	}
}

// constantsToFindings converts ConstantMatch entries to UnifiedFinding.
func constantsToFindings(matches []ConstantMatch, path, format string, sig signalSummary) []findings.UnifiedFinding {
	out := make([]findings.UnifiedFinding, 0, len(matches))
	for _, m := range matches {
		uf := newFinding(path, format, m.PatternName, promoteConfidence(sig))
		uf.Algorithm = &findings.Algorithm{Name: m.Algorithm, Primitive: m.Primitive}
		out = append(out, uf)
	}
	return out
}

// symbolsToFindings converts SymbolMatch entries to UnifiedFinding.
//
// Algorithm-specific symbols yield one finding per distinct (algorithm,
// primitive): a library exporting RSA_new, RSA_sign and RSA_generate_key_ex
// uses one algorithm, not three. Generic API symbols yield one dependency
// finding per library and never an algorithm. In both cases the first
// matching symbol is kept as RawIdentifier, and the finding counts as
// dynamically linked when any contributing symbol is.
func symbolsToFindings(matches []SymbolMatch, path, format string, sig signalSummary) []findings.UnifiedFinding {
	type group struct {
		first   SymbolMatch
		dynamic bool
	}
	type key struct {
		generic   bool
		library   string // generic groups only
		algorithm string
		primitive string
	}
	groups := make(map[key]*group)
	var order []key

	for _, m := range matches {
		k := key{algorithm: m.Algorithm, primitive: m.Primitive}
		if m.Generic {
			k = key{generic: true, library: m.Library}
		}
		g, ok := groups[k]
		if !ok {
			g = &group{first: m}
			groups[k] = g
			order = append(order, k)
		}
		if m.IsDynamic {
			g.dynamic = true
		}
	}

	out := make([]findings.UnifiedFinding, 0, len(order))
	for _, k := range order {
		g := groups[k]
		// Per-group confidence: a dynamic import always proves runtime linkage.
		symSig := sig
		symSig.hasDynSym = g.dynamic
		uf := newFinding(path, format, g.first.Name, promoteConfidence(symSig))
		if k.generic {
			name, ok := genericLibraryNames[k.library]
			if !ok {
				name = k.library
			}
			uf.Dependency = &findings.Dependency{Library: name}
		} else {
			uf.Algorithm = &findings.Algorithm{Name: k.algorithm, Primitive: k.primitive}
		}
		out = append(out, uf)
	}
	return out
}

// libsToFindings converts DynLibMatch entries to UnifiedFinding. Every match
// is a library dependency; protocol libraries additionally carry the
// protocol as the algorithm.
func libsToFindings(matches []DynLibMatch, path, format string, sig signalSummary) []findings.UnifiedFinding {
	out := make([]findings.UnifiedFinding, 0, len(matches))
	for _, m := range matches {
		uf := newFinding(path, format, m.Library, promoteConfidence(sig))
		uf.Dependency = &findings.Dependency{Library: m.Library}
		if m.Algorithm != "" {
			uf.Algorithm = &findings.Algorithm{Name: m.Algorithm, Primitive: m.Primitive}
		}
		out = append(out, uf)
	}
	return out
}

// stringsToFindings converts StringMatch entries to UnifiedFinding: an
// algorithm finding for each PQC algorithm name, and a versioned dependency
// finding for a library version banner.
func stringsToFindings(matches []StringMatch, path, format string, sig signalSummary) []findings.UnifiedFinding {
	out := make([]findings.UnifiedFinding, 0, len(matches))
	for _, m := range matches {
		uf := newFinding(path, format, m.Evidence, promoteConfidence(sig))
		if m.Algorithm != "" {
			uf.Algorithm = &findings.Algorithm{Name: m.Algorithm, Primitive: m.Primitive}
			if strings.HasPrefix(m.Evidence, "OpenSSL ") {
				// Implied by the library version banner, not named by the
				// program itself.
				uf.AlgorithmSource = findings.AlgSourceLibraryDefault
			}
		} else {
			uf.Dependency = &findings.Dependency{Library: m.Library, Version: m.Version}
			uf.AlgorithmSource = findings.AlgSourceLibraryDefault
		}
		out = append(out, uf)
	}
	return out
}
