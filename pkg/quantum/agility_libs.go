package quantum

import (
	"strconv"
	"strings"
)

// Library PQC readiness.
//
// A crypto library that cannot do ML-KEM / ML-DSA at its installed version is
// a hard prerequisite for any migration: no code or configuration change can
// select an algorithm the library does not ship. The table below records, per
// library, the first release that provides the standardized algorithms
// (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) or the hybrid TLS/SSH
// key exchange built on them, so a dependency inventory can be turned into
// "ready / upgrade to >= X / unknown".
//
// Readiness is deliberately three-valued. "unknown" covers a known library
// whose version the scan could not determine and a library whose PQC
// timeline is not pinned to one release here; a library that is not in the
// table gets no verdict at all (LibraryPQCReadiness returns ok=false).

// PQC readiness verdicts.
const (
	PQCReadyYes     = "yes"
	PQCReadyNo      = "no"
	PQCReadyUnknown = "unknown"
)

// LibraryReadiness is the PQC-readiness verdict for one library version.
type LibraryReadiness struct {
	// Name is the display name of the matched table entry ("OpenSSL").
	Name string
	// Status is PQCReadyYes, PQCReadyNo or PQCReadyUnknown.
	Status string
	// MinVersion is the first release with PQC support ("" when the table
	// does not pin one).
	MinVersion string
	// Note says what MinVersion provides, or what to do when not ready.
	Note string
}

// pqcLibrary is one row of the readiness table.
type pqcLibrary struct {
	name string
	// match reports whether a dependency is this library. name is the
	// lower-cased library name without ecosystem namespace; full is the
	// lower-cased library string as reported; purlType is the PURL type
	// ("maven", "golang", "deb", ...) or "".
	match func(name, full, purlType string) bool
	// minVersion is the first PQC-capable release; "" = not pinned.
	minVersion string
	// provides describes what minVersion makes available.
	provides string
	// later lists capabilities that arrive in a later release than
	// minVersion; shown when the installed version is ready but older.
	later []laterCapability
	// uncertain marks rows whose minimum version is the best available
	// reading of upstream release notes rather than a normative statement.
	uncertain bool
	// neverReady marks a discontinued artifact line that will not get PQC
	// at any version; unknownNote is the advice shown instead.
	neverReady  bool
	unknownNote string
}

type laterCapability struct {
	version  string
	provides string
}

func nameIn(names ...string) func(string, string, string) bool {
	return func(name, _, _ string) bool {
		for _, n := range names {
			if name == n {
				return true
			}
		}
		return false
	}
}

// pqcLibraries is the readiness table. Sources are cited per row; versions
// are the first GA release, not betas.
var pqcLibraries = []pqcLibrary{
	{
		// OpenSSL 3.5.0 (LTS, 2025-04-08) release notes / CHANGES.md: ML-KEM,
		// ML-DSA and SLH-DSA in the default provider; the default TLS
		// supported-groups list prefers hybrid PQC KEM groups and the
		// default key shares are X25519MLKEM768 and X25519.
		name: "OpenSSL",
		match: func(name, _, purlType string) bool {
			// A language package called "openssl" (crates.io, npm, PyPI,
			// RubyGems) is a binding, not the library.
			switch purlType {
			case "cargo", "npm", "pypi", "gem", "maven", "golang", "nuget", "composer", "hex", "pub":
				return false
			}
			switch name {
			case "openssl", "libssl", "libcrypto", "libssl3", "libssl3t64", "libssl-dev", "openssl-libs", "libopenssl", "openssl-sys-vendored":
				return true
			}
			return strings.HasPrefix(name, "libssl.so") || strings.HasPrefix(name, "libcrypto.so")
		},
		minVersion: "3.5.0",
		provides:   "ML-KEM, ML-DSA and SLH-DSA in the default provider; X25519MLKEM768 offered as a default TLS 1.3 key share",
	},
	{
		// Go 1.24 release notes (2025-02): crypto/mlkem added; crypto/tls
		// enables X25519MLKEM768 by default when Config.CurvePreferences is
		// nil (GODEBUG tlsmlkem=0 reverts). Go 1.26 release notes: crypto/tls
		// adds SecP256r1MLKEM768 and SecP384r1MLKEM1024.
		name: "Go standard library",
		match: func(name, full, purlType string) bool {
			if purlType == "golang" && name == "stdlib" {
				return true
			}
			return full == "stdlib" || full == "go" || full == "golang" || full == "go-toolchain"
		},
		minVersion: "1.24",
		provides:   "crypto/mlkem (ML-KEM-768/1024) and X25519MLKEM768 as a default crypto/tls key exchange",
		later: []laterCapability{
			{"1.26", "SecP256r1MLKEM768 and SecP384r1MLKEM1024 TLS groups"},
		},
	},
	{
		// JEP 496 (ML-KEM) and JEP 497 (ML-DSA), both delivered in JDK 24
		// (2025-03). JEP 527 (post-quantum hybrid key exchange for TLS 1.3)
		// is targeted to JDK 27.
		name: "JDK",
		match: func(name, _, _ string) bool {
			switch name {
			case "jdk", "openjdk", "java-runtime", "jre", "temurin":
				return true
			}
			return strings.HasPrefix(name, "openjdk-")
		},
		minVersion: "24",
		provides:   "ML-KEM (JEP 496) and ML-DSA (JEP 497) in the default providers",
		later: []laterCapability{
			{"27", "hybrid ML-KEM key exchange in JSSE TLS 1.3 (JEP 527)"},
		},
	},
	{
		// Bouncy Castle Java 1.79 release notes (2024-10): ML-KEM, ML-DSA and
		// SLH-DSA updated to the final FIPS 203/204/205 and registered under
		// their standard names. Earlier releases carry only the round-3
		// Kyber/Dilithium drafts, which do not interoperate.
		name: "Bouncy Castle (bcprov)",
		match: func(name, _, _ string) bool {
			return strings.HasPrefix(name, "bcprov-jdk18on") || strings.HasPrefix(name, "bcprov-lts") ||
				strings.HasPrefix(name, "bcprov-ext-jdk18on") || strings.HasPrefix(name, "bcpkix-jdk18on") ||
				strings.HasPrefix(name, "bcutil-jdk18on")
		},
		minVersion: "1.79",
		provides:   "ML-KEM, ML-DSA and SLH-DSA (final FIPS 203/204/205)",
	},
	{
		// The jdk15on artifacts were discontinued after 1.70 (2021); PQC
		// work continues only in the jdk18on line.
		name: "Bouncy Castle (jdk15on line)",
		match: func(name, _, _ string) bool {
			return strings.HasPrefix(name, "bcprov-jdk15") || strings.HasPrefix(name, "bcpkix-jdk15") ||
				strings.HasPrefix(name, "bctls-jdk15") || strings.HasPrefix(name, "bcprov-ext-jdk15") ||
				strings.HasPrefix(name, "bcprov-jdk14") || strings.HasPrefix(name, "bcprov-jdk16")
		},
		neverReady:  true,
		minVersion:  "1.79",
		unknownNote: "this artifact line ended at 1.70 without standardized PQC; move to the -jdk18on artifact at >= 1.79 for ML-KEM/ML-DSA/SLH-DSA",
	},
	{
		// Bouncy Castle Java 1.81 release notes (2025-06): BCJSSE supports
		// the hybrid TLS 1.3 groups X25519MLKEM768 / SecP256r1MLKEM768.
		name: "Bouncy Castle JSSE (bctls)",
		match: func(name, _, _ string) bool {
			return strings.HasPrefix(name, "bctls-jdk18on") || strings.HasPrefix(name, "bctls-lts")
		},
		minVersion: "1.81",
		provides:   "hybrid ML-KEM key exchange (X25519MLKEM768) in BCJSSE TLS 1.3",
	},
	{
		// OpenSSH 10.0 release notes (2025-04-09): mlkem768x25519-sha256 is
		// the default key agreement. 9.9 added it as an option; 9.0 made the
		// sntrup761x25519-sha512 hybrid the default.
		name: "OpenSSH",
		match: func(name, _, _ string) bool {
			switch name {
			case "openssh", "openssh-server", "openssh-client", "openssh-clients", "openssh-portable", "sshd":
				return true
			}
			return false
		},
		minVersion: "10.0",
		provides:   "mlkem768x25519-sha256 as the default key exchange (9.9 offers it when configured; 9.0-9.8 default to the sntrup761x25519 hybrid)",
	},
	{
		// liboqs 0.12.0 release notes (2024-12): ML-DSA updated to the final
		// FIPS 204 (ML-KEM final FIPS 203 since 0.11.0).
		name:       "liboqs",
		match:      nameIn("liboqs", "liboqs-dev", "liboqs0", "oqs"),
		minVersion: "0.12.0",
		provides:   "ML-KEM (FIPS 203) and ML-DSA (FIPS 204) in their final form",
	},
	{
		// rustls 0.23.27 changelog: the prefer-post-quantum behaviour
		// (X25519MLKEM768 first) with the aws-lc-rs provider. Read from the
		// upstream changelog; the exact patch release is less certain than
		// the other rows, and it applies only with the aws-lc-rs provider.
		name:       "rustls",
		match:      nameIn("rustls"),
		minVersion: "0.23.27",
		provides:   "X25519MLKEM768 preferred by default with the aws-lc-rs provider",
		uncertain:  true,
	},
	{
		// .NET 10 (2025-11): System.Security.Cryptography gains MLKem, MLDsa
		// and SlhDsa (platform support depends on the OS crypto library:
		// OpenSSL >= 3.5 on Linux, a PQC-capable CNG on Windows).
		name: ".NET runtime",
		match: func(name, _, _ string) bool {
			switch name {
			case "dotnet", "dotnet-runtime", "microsoft.netcore.app", "microsoft.netcore.app.ref",
				"microsoft.netcore.app.runtime", "system.security.cryptography", ".net":
				return true
			}
			return strings.HasPrefix(name, "microsoft.netcore.app.runtime.")
		},
		minVersion: "10.0",
		provides:   "System.Security.Cryptography MLKem / MLDsa / SlhDsa (needs a PQC-capable OS crypto library)",
	},
	{
		// AWS-LC ships ML-KEM (FIPS 203) and aws-lc-rs exposes it, but the
		// first release differs between aws-lc, aws-lc-sys and aws-lc-rs and
		// is not pinned here: report unknown rather than guess a version.
		name:        "AWS-LC",
		match:       nameIn("aws-lc", "aws-lc-rs", "aws-lc-sys", "aws-lc-fips-sys", "libaws-lc"),
		unknownNote: "recent AWS-LC / aws-lc-rs releases provide ML-KEM; check the installed version against the aws-lc-rs changelog",
	},
}

// LibraryPQCReadiness looks a dependency up in the readiness table. library
// is the name as an engine reported it ("OpenSSL", "org.bouncycastle:
// bcprov-jdk18on", "golang.org/x/crypto"), version its version ("" when
// unknown) and purl an optional Package URL, used for the ecosystem and as a
// fallback for name and version. ok is false when the library is not in the
// table.
func LibraryPQCReadiness(library, version, purl string) (LibraryReadiness, bool) {
	purlType, purlName, purlVersion := splitPURL(purl)
	if version == "" {
		version = purlVersion
	}
	full := strings.ToLower(strings.TrimSpace(library))
	name := full
	if i := strings.LastIndex(name, ":"); i >= 0 {
		name = name[i+1:]
	}
	candidates := []string{name}
	if purlName != "" && purlName != name {
		candidates = append(candidates, purlName)
	}
	for i := range pqcLibraries {
		lib := &pqcLibraries[i]
		matched := false
		for _, c := range candidates {
			if c != "" && lib.match(c, full, purlType) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		return lib.verdict(version), true
	}
	return LibraryReadiness{}, false
}

func (lib *pqcLibrary) verdict(version string) LibraryReadiness {
	r := LibraryReadiness{Name: lib.name, MinVersion: lib.minVersion}
	switch {
	case lib.neverReady:
		r.Status = PQCReadyNo
		r.Note = lib.unknownNote
	case lib.minVersion == "":
		r.Status = PQCReadyUnknown
		r.Note = lib.unknownNote
	case version == "":
		r.Status = PQCReadyUnknown
		r.Note = "version not determined; " + lib.name + " >= " + lib.minVersion + " provides " + lib.provides
	default:
		cmp, ok := CompareVersions(version, lib.minVersion)
		switch {
		case !ok:
			r.Status = PQCReadyUnknown
			r.Note = "version " + strconv.Quote(version) + " not understood; " + lib.name + " >= " + lib.minVersion + " provides " + lib.provides
		case cmp >= 0:
			r.Status = PQCReadyYes
			r.Note = lib.provides
			for _, l := range lib.later {
				if c, ok := CompareVersions(version, l.version); ok && c < 0 {
					r.Note += "; " + l.provides + " need >= " + l.version
				}
			}
		default:
			r.Status = PQCReadyNo
			r.Note = "upgrade " + lib.name + " " + version + " to >= " + lib.minVersion + ": " + lib.provides
		}
	}
	if lib.uncertain && r.Note != "" {
		r.Note += " (minimum version read from the upstream changelog; verify before relying on it)"
	}
	return r
}

// splitPURL extracts the type, lower-cased name (last path segment) and
// version of a Package URL. All results are "" when raw is not a PURL.
func splitPURL(raw string) (typ, name, version string) {
	if !strings.HasPrefix(raw, "pkg:") {
		return "", "", ""
	}
	rest := raw[len("pkg:"):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok {
		return "", "", ""
	}
	if at := strings.LastIndex(path, "@"); at > 0 {
		path, version = path[:at], path[at+1:]
	}
	if i := strings.LastIndex(path, "/"); i >= 0 {
		path = path[i+1:]
	}
	version = strings.ReplaceAll(version, "%2B", "+")
	version = strings.ReplaceAll(version, "%2b", "+")
	version = strings.ReplaceAll(version, "%3A", ":")
	version = strings.ReplaceAll(version, "%3a", ":")
	return strings.ToLower(typ), strings.ToLower(path), version
}

// PURLVersion returns the version component of a Package URL, or "".
func PURLVersion(purl string) string {
	_, _, v := splitPURL(purl)
	return v
}

// CompareVersions compares the leading dotted-numeric part of two version
// strings: -1, 0 or 1 as a is older than, equal to or newer than b. Common
// decorations are ignored: a "v" or "go" prefix ("v1.2.3", "go1.24.1"), a
// distro epoch ("1:9.6p1"), and any suffix after the numeric part
// ("3.0.13-0ubuntu3", "9.6p1", "17.0.9+9", "1.24rc1"). Missing components
// count as zero, so "1.24" equals "1.24.0". ok is false when either string
// has no leading number.
func CompareVersions(a, b string) (cmp int, ok bool) {
	pa, okA := versionParts(a)
	pb, okB := versionParts(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func versionParts(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	// Distro epoch: "1:9.6p1-3ubuntu13".
	if i := strings.IndexByte(v, ':'); i > 0 && i <= 3 && allDigits(v[:i]) {
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "go1."); i >= 0 { // "go1.24.1", "devel go1.26-abc"
		v = v[i+2:]
	}
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	var parts []int
	for len(v) > 0 {
		i := 0
		for i < len(v) && v[i] >= '0' && v[i] <= '9' {
			i++
		}
		if i == 0 || i > 9 {
			break
		}
		n, _ := strconv.Atoi(v[:i])
		parts = append(parts, n)
		v = v[i:]
		if len(v) < 2 || v[0] != '.' {
			break
		}
		v = v[1:]
	}
	return parts, len(parts) > 0
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
