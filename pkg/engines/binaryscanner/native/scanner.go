package native

const sourceEngine = "binary-scanner"

// maxNativeBinarySize is the per-file read limit for the native scanner.
// The engine-level walk enforces the same limit, but Scan and ScanFatMachO
// are exported and may be called directly, so each enforces its own guard.
const maxNativeBinarySize = 500 * 1024 * 1024 // 500 MB

// formatELF etc. are the canonical format names returned by DetectFormat.
const (
	formatELF      = "elf"
	formatPE       = "pe"
	formatMachO    = "macho"
	formatMachOFat = "macho-fat"
)

// isFatMachOMagic returns true when b begins with a Mach-O fat binary magic
// (32-bit FAT_MAGIC 0xCAFEBABE or 64-bit FAT_MAGIC_64 0xCAFEBABF, in either
// byte order) AND the following four bytes, read in the matching byte order
// as a uint32, represent an architecture count that is plausible for a fat
// binary (≤ 30).
//
// Apple's mach-o/fat.h defines:
//
//	FAT_MAGIC    = 0xCAFEBABE  // 32-bit fat header
//	FAT_MAGIC_64 = 0xCAFEBABF  // 64-bit fat header (Universal2 arm64+x86_64)
//
// Both layouts share the same first 8 bytes: 4-byte magic followed by
// 4-byte big-endian nfat_arch (little-endian variants swap each field).
//
// The 0xCAFEBABE value is shared with Java class files. The disambiguation
// heuristic is reliable because:
//   - Java class files store the major version number (45–65 for Java 1–21) in
//     bytes 6–7 of the file header.  The combined 4-byte field at bytes 4–7
//     always produces values ≥ 40 when interpreted as a big-endian uint32.
//   - Fat binaries store the architecture count at bytes 4–7, which is always
//     small (typically 2–4, maximum ~10 for universal builds).
//
// A threshold of 30 safely separates the two: any value > 30 is treated as a
// Java class file (or other non-fat-binary format). FAT_MAGIC_64 has no Java
// collision (0xCAFEBABF is not a class-file magic) but the same arch-count
// bound is applied for symmetry.
func IsFatMachOMagic(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	// Big-endian FAT_MAGIC (32-bit) or FAT_MAGIC_64 (64-bit):
	//   0xCA 0xFE 0xBA 0xBE   or   0xCA 0xFE 0xBA 0xBF
	if b[0] == 0xCA && b[1] == 0xFE && b[2] == 0xBA && (b[3] == 0xBE || b[3] == 0xBF) {
		archCount := uint32(b[4])<<24 | uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
		return archCount > 0 && archCount <= 30
	}
	// Little-endian FAT_CIGAM (32-bit) or FAT_CIGAM_64 (64-bit):
	//   0xBE 0xBA 0xFE 0xCA   or   0xBF 0xBA 0xFE 0xCA
	// The arch count is also little-endian in this variant.
	if (b[0] == 0xBE || b[0] == 0xBF) && b[1] == 0xBA && b[2] == 0xFE && b[3] == 0xCA {
		archCount := uint32(b[4]) | uint32(b[5])<<8 | uint32(b[6])<<16 | uint32(b[7])<<24
		return archCount > 0 && archCount <= 30
	}
	return false
}

// isMachOMagic returns true for any of the four Mach-O magic values:
//
//	0xFEEDFACF (64-bit LE), 0xFEEDFACE (32-bit LE)
//	0xCFFAEDFE (64-bit BE), 0xCEFAEDFE (32-bit BE)
func IsMachOMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	// Little-endian Mach-O: first byte 0xCE or 0xCF, second 0xFA, third 0xED, fourth 0xFE
	if b[0] == 0xCF && b[1] == 0xFA && b[2] == 0xED && b[3] == 0xFE {
		return true
	}
	if b[0] == 0xCE && b[1] == 0xFA && b[2] == 0xED && b[3] == 0xFE {
		return true
	}
	// Big-endian Mach-O: 0xFE 0xED 0xFA 0xCF or 0xFE 0xED 0xFA 0xCE
	if b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFA && b[3] == 0xCF {
		return true
	}
	if b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFA && b[3] == 0xCE {
		return true
	}
	return false
}
