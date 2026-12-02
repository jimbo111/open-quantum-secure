package dotnet

import (
	"bytes"
	"context"
	"debug/pe"
	"fmt"
	"sort"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const sourceEngine = "binary-scanner"

// artifactType is the ArtifactType tag applied to all findings from this scanner.
const artifactType = "dotnet-assembly"

// IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR is the index of the .NET CLI header
// entry in the PE optional header data directory table. A non-zero virtual
// address at this index means the PE file embeds a .NET CLI header.
const imageDirEntryCOMDescriptor = 14

// IsDotNetAssembly reports whether the PE file at path contains a .NET CLI
// header (IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, index 14). Non-PE files and
// files that cannot be read return false.
func IsDotNetAssembly(path string) bool {
	f, err := pe.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	return hasCLIHeader(f)
}

// hasCLIHeader checks whether the PE optional header's data directory at index
// imageDirEntryCOMDescriptor has a non-zero virtual address, which indicates
// a .NET CLI header is present.
func hasCLIHeader(f *pe.File) bool {
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if int(imageDirEntryCOMDescriptor) >= len(oh.DataDirectory) {
			return false
		}
		return oh.DataDirectory[imageDirEntryCOMDescriptor].VirtualAddress != 0
	case *pe.OptionalHeader64:
		if int(imageDirEntryCOMDescriptor) >= len(oh.DataDirectory) {
			return false
		}
		return oh.DataDirectory[imageDirEntryCOMDescriptor].VirtualAddress != 0
	}
	return false
}

// Scan reads the .NET assembly at path and returns findings for the
// cryptographic types it references.
//
// The primary evidence is the metadata TypeRef table: every type the
// assembly uses from another assembly has a row there, holding the
// namespace and the simple name as two separate #Strings heap entries (see
// metadata.go). When the table cannot be parsed but the heap can be found,
// a type counts as referenced if both its namespace and its simple name are
// heap strings; that is weaker evidence and is reported with low confidence.
//
// In addition the raw section bytes are searched for fully-qualified dotted
// names. Those do not occur in the metadata tables, but they do occur where
// a type is named in text: custom attribute arguments and assembly-qualified
// names passed to reflection or configuration.
//
// Confidence is ConfidenceMedium for TypeRef rows and dotted names.
//
// Returns (nil, nil) when no crypto references are found.
// Returns (nil, ctx.Err()) when the context is cancelled.
func Scan(ctx context.Context, path string) ([]findings.UnifiedFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := pe.Open(path)
	if err != nil {
		return nil, fmt.Errorf("dotnet-scanner: open %q: %w", path, err)
	}
	defer f.Close()

	if !hasCLIHeader(f) {
		// Not a .NET assembly — caller should use native scanner instead.
		return nil, nil
	}

	// Check for cancellation after the (potentially slow) PE open.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// A file with a CLI header but unreadable metadata is still searched
	// for dotted names below.
	var result []findings.UnifiedFinding
	if md, err := readMetadata(f); err == nil {
		result = metadataFindings(md, path)
	}

	// Collect raw bytes from all sections. We do not limit to .text because
	// the .rsrc section and others can also carry embedded string data.
	// Cap total accumulation at 200 MB to prevent OOM from crafted PEs.
	const maxSectionData = 200 * 1024 * 1024

	var sectionData []byte
	for _, s := range f.Sections {
		data, err := s.Data()
		if err != nil {
			// Non-fatal: skip unreadable sections and continue.
			continue
		}
		if len(sectionData)+len(data) > maxSectionData {
			break
		}
		sectionData = append(sectionData, data...)
	}

	// Check for cancellation after section reads.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return mergeFindings(result, searchCryptoTypes(sectionData, path)), nil
}

// metadataFindings returns one finding per distinct crypto type referenced
// in the assembly's metadata, sorted by type name.
func metadataFindings(md *metadata, path string) []findings.UnifiedFinding {
	matched := make(map[string]cryptoTypeEntry)
	confidence := findings.ConfidenceMedium
	if md.tablesOK {
		for _, ref := range md.typeRefs {
			if entry, raw, ok := lookupType(ref.namespace, ref.name); ok {
				matched[raw] = entry
			}
		}
	} else {
		// No TypeRef table: fall back to the heap strings. Requiring the
		// namespace as well as the exact simple name keeps a method or
		// field that happens to be called "Aes" from matching.
		confidence = findings.ConfidenceLow
		set := heapStringSet(md.strings)
		for full, entry := range cryptoTypes {
			if _, ok := set[full]; ok { // a namespace-level entry
				matched[full] = entry
				continue
			}
			i := strings.LastIndexByte(full, '.')
			if i < 0 {
				continue
			}
			_, nsOK := set[full[:i]]
			_, nameOK := set[full[i+1:]]
			if nsOK && nameOK {
				matched[full] = entry
			}
		}
	}

	names := make([]string, 0, len(matched))
	for name := range matched {
		names = append(names, name)
	}
	sort.Strings(names)

	var result []findings.UnifiedFinding
	for _, name := range names {
		uf := typeFinding(path, name, matched[name])
		uf.Confidence = confidence
		result = append(result, uf)
	}
	return result
}

// mergeFindings appends to a the findings of b whose type name is not
// already in a.
func mergeFindings(a, b []findings.UnifiedFinding) []findings.UnifiedFinding {
	seen := make(map[string]struct{}, len(a))
	for _, f := range a {
		seen[f.RawIdentifier] = struct{}{}
	}
	for _, f := range b {
		if _, dup := seen[f.RawIdentifier]; !dup {
			a = append(a, f)
		}
	}
	return a
}

// typeFinding builds the finding for one crypto type name.
func typeFinding(path, typeName string, entry cryptoTypeEntry) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location: findings.Location{
			File:         path,
			ArtifactType: artifactType,
		},
		Algorithm: &findings.Algorithm{
			Name:      entry.algorithm,
			Primitive: entry.primitive,
		},
		Confidence:    findings.ConfidenceMedium,
		SourceEngine:  sourceEngine,
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: typeName,
	}
}

// searchCryptoTypes scans data for the dotted name of every entry in
// cryptoTypes and returns one finding per matched type. Identical type names that appear multiple times in
// the section data produce exactly one finding (deduplication by type name).
func searchCryptoTypes(data []byte, path string) []findings.UnifiedFinding {
	// Collect matched type names in insertion order via a separate seen set
	// to keep output deterministic regardless of map iteration order.
	seen := make(map[string]struct{}, len(cryptoTypes))

	// Iterate in sorted order so findings are deterministic.
	keys := make([]string, 0, len(cryptoTypes))
	for k := range cryptoTypes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var result []findings.UnifiedFinding
	for _, typeName := range keys {
		entry := cryptoTypes[typeName]
		if entry.algorithm == "" {
			continue
		}
		if _, already := seen[typeName]; already {
			continue
		}
		if !bytes.Contains(data, []byte(typeName)) {
			continue
		}
		seen[typeName] = struct{}{}

		result = append(result, typeFinding(path, typeName, entry))
	}

	if len(result) == 0 {
		return nil
	}
	return result
}
