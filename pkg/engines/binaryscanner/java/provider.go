package java

import (
	"archive/zip"
	"bufio"
	"io"
	"regexp"
	"strings"
)

// providerPackage is a crypto provider library identified by the package
// its classes live in.
type providerPackage struct {
	prefix string // JVM internal package prefix, with trailing slash
	name   string // dependency name reported for it
}

// providerPackages are the crypto libraries reported as one dependency
// rather than class by class. The dependency name is the package root in
// the same slash-separated form used for JCA classes.
var providerPackages = []providerPackage{
	{"org/bouncycastle/", "org/bouncycastle"},
	{"com/google/crypto/tink/", "com/google/crypto/tink"},
	{"org/conscrypt/", "org/conscrypt"},
	{"software/amazon/cryptography/", "software/amazon/cryptography"},
}

// classRootPrefixes are the directories under which archives keep classes
// that are not at the archive root.
var classRootPrefixes = []string{"BOOT-INF/classes/", "WEB-INF/classes/"}

// providerOfClass returns the dependency name of the crypto provider that
// the class file at the given archive entry path belongs to, or "".
func providerOfClass(entryName string) string {
	for _, root := range classRootPrefixes {
		if rest, ok := strings.CutPrefix(entryName, root); ok {
			entryName = rest
			break
		}
	}
	// Multi-release JARs: META-INF/versions/<N>/org/bouncycastle/...
	if rest, ok := strings.CutPrefix(entryName, "META-INF/versions/"); ok {
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			entryName = rest[i+1:]
		}
	}
	for _, p := range providerPackages {
		if strings.HasPrefix(entryName, p.prefix) {
			return p.name
		}
	}
	return ""
}

// apiDependencyName returns the dependency name for a referenced crypto API
// class: the library for provider packages, so that hundreds of referenced
// BouncyCastle classes collapse into one dependency, and the class itself
// for JCA/JSSE classes (javax/crypto/Cipher, java/security/Signature).
func apiDependencyName(className string) string {
	for _, p := range providerPackages {
		if strings.HasPrefix(className, p.prefix) {
			return p.name
		}
	}
	return className
}

// providerJar identifies a JAR that is itself a crypto provider library.
type providerJar struct {
	name    string
	version string
}

// providerGroups are the Maven group ids / module-name prefixes of the
// crypto provider libraries recognised from JAR metadata.
var providerGroups = []string{"org.bouncycastle", "com.google.crypto.tink", "org.conscrypt"}

// bouncyCastleBundles are the OSGi Bundle-SymbolicName values of the
// BouncyCastle JARs, whose manifests carry no Maven coordinates.
var bouncyCastleBundles = map[string]bool{
	"bcprov": true, "bcpkix": true, "bcutil": true, "bctls": true,
	"bcpg": true, "bcmail": true, "bcjmail": true, "bc-fips": true, "bcpkix-fips": true,
}

// providerFileRE matches the file names of crypto provider JARs as published
// to Maven Central, e.g. bcprov-jdk18on-1.78.1.jar, tink-1.15.0.jar,
// conscrypt-openjdk-uber-2.5.2.jar. Group 1 is the artifact, group 2 the version.
var providerFileRE = regexp.MustCompile(
	`^((?:bc(?:prov|pkix|util|tls|pg|mail|jmail)|bc-fips|bcpkix-fips|tink|conscrypt-openjdk)(?:-[a-z][a-z0-9]*)*)-(\d+(?:\.\d+)*[\w.-]*)\.jar$`)

// maxMetadataBytes bounds how much of a metadata entry is read.
const maxMetadataBytes = 256 * 1024

// detectProviderJar decides whether the archive is the JAR of a crypto
// provider library, using in order:
//
//  1. META-INF/maven/<group>/<artifact>/pom.properties, when the archive
//     holds exactly one (a shaded JAR carries those of all its
//     dependencies and is an application, not a provider)
//  2. META-INF/MANIFEST.MF (Bundle-SymbolicName, Automatic-Module-Name,
//     Implementation-Vendor-Id; version from Bundle-Version or
//     Implementation-Version) — BouncyCastle ships no pom.properties
//  3. the JAR file name
//
// It returns nil for any other archive.
func detectProviderJar(zr *zip.Reader, jarName string) *providerJar {
	var pom, manifest *zip.File
	poms := 0
	for _, f := range zr.File {
		switch {
		case f.Name == "META-INF/MANIFEST.MF":
			manifest = f
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			pom = f
			poms++
		}
	}

	if poms == 1 {
		props := readProperties(pom, "=")
		for _, g := range providerGroups {
			if props["groupId"] == g && props["artifactId"] != "" {
				return &providerJar{name: props["artifactId"], version: props["version"]}
			}
		}
	}

	if manifest != nil && poms <= 1 {
		attrs := readProperties(manifest, ":")
		bundle := attrs["Bundle-SymbolicName"]
		// Bundle-SymbolicName may carry directives: "bcprov;singleton:=true".
		if i := strings.IndexByte(bundle, ';'); i >= 0 {
			bundle = strings.TrimSpace(bundle[:i])
		}
		module := attrs["Automatic-Module-Name"]
		vendor := attrs["Implementation-Vendor-Id"]
		isProvider := bouncyCastleBundles[bundle]
		for _, g := range providerGroups {
			if hasDottedPrefix(bundle, g) || hasDottedPrefix(module, g) || hasDottedPrefix(vendor, g) {
				isProvider = true
			}
		}
		if isProvider {
			name := bundle
			if name == "" {
				name = module
			}
			if name == "" {
				name = strings.TrimSuffix(jarName, ".jar")
			}
			version := attrs["Bundle-Version"]
			if version == "" {
				version = attrs["Implementation-Version"]
			}
			return &providerJar{name: name, version: version}
		}
	}

	if m := providerFileRE.FindStringSubmatch(strings.ToLower(jarName)); m != nil && poms <= 1 {
		return &providerJar{name: m[1], version: m[2]}
	}
	return nil
}

// hasDottedPrefix reports whether s is prefix or starts with prefix + ".".
func hasDottedPrefix(s, prefix string) bool {
	return s == prefix || strings.HasPrefix(s, prefix+".")
}

// readProperties reads "key<sep>value" lines from a small text entry
// (pom.properties, MANIFEST.MF main section). Unreadable entries yield an
// empty map.
func readProperties(f *zip.File, sep string) map[string]string {
	out := make(map[string]string)
	rc, err := f.Open()
	if err != nil {
		return out
	}
	defer rc.Close()

	sc := bufio.NewScanner(io.LimitReader(rc, maxMetadataBytes))
	for sc.Scan() {
		line := sc.Text()
		if line == "" && sep == ":" && len(out) > 0 {
			break // end of the manifest's main section
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, sep)
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if _, dup := out[k]; !dup {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}
