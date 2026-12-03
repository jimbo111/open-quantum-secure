package java

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// zipEntry is one archive entry; a slice keeps the entries in order.
type zipEntry struct {
	name string
	data []byte
}

func buildOrderedZip(t testing.TB, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		fw, err := w.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeNamedZip(t testing.TB, name string, entries []zipEntry) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buildOrderedZip(t, entries), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// buildClassRefs builds a class whose constant pool references the given
// classes and holds the given string literals.
func buildClassRefs(classRefs []string, literals []string) []byte {
	b := &classFileBuilder{}
	b.writeMagicAndVersion(61)
	b.writeU16(uint16(1 + 2*len(classRefs) + 2*len(literals)))
	slot := uint16(1)
	for _, c := range classRefs {
		b.writeUtf8(c)
		b.writeClass(slot)
		slot += 2
	}
	for _, l := range literals {
		b.writeUtf8(l)
		b.writeString(slot)
		slot += 2
	}
	return b.buf.Bytes()
}

// captureWarnings redirects warnf for the duration of the test.
func captureWarnings(t *testing.T) *[]string {
	t.Helper()
	var got []string
	old := warnf
	warnf = func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }
	t.Cleanup(func() { warnf = old })
	return &got
}

// lowerEntryBudget sets maxTotalEntries for the duration of the test and
// silences the truncation warning.
func lowerEntryBudget(t *testing.T, n int) {
	t.Helper()
	old := maxTotalEntries
	maxTotalEntries = n
	t.Cleanup(func() { maxTotalEntries = old })
	captureWarnings(t)
}

func scan(t *testing.T, path string) []findings.UnifiedFinding {
	t.Helper()
	fds, err := ScanArchive(context.Background(), path, defaultMaxDepth)
	if err != nil {
		t.Fatalf("ScanArchive: %v", err)
	}
	return fds
}

func TestClassifyAlgorithmString_PQCAndClassicalAsymmetric(t *testing.T) {
	tests := []struct {
		input     string
		name      string
		primitive string
	}{
		// JDK 24 (JEP 496/497) and BouncyCastle 1.79+ names.
		{"ML-KEM", "ML-KEM", "kem"},
		{"ML-KEM-512", "ML-KEM-512", "kem"},
		{"ML-KEM-768", "ML-KEM-768", "kem"},
		{"ML-KEM-1024", "ML-KEM-1024", "kem"},
		{"MLKEM768", "ML-KEM-768", "kem"},
		{"ML-DSA", "ML-DSA", "signature"},
		{"ML-DSA-44", "ML-DSA-44", "signature"},
		{"ML-DSA-65", "ML-DSA-65", "signature"},
		{"ML-DSA-87", "ML-DSA-87", "signature"},
		{"HASH-ML-DSA", "ML-DSA", "signature"},
		{"ML-DSA-65-WITH-SHA512", "ML-DSA-65", "signature"},
		{"SLH-DSA", "SLH-DSA", "signature"},
		{"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", "signature"},
		// Pre-standard names.
		{"Kyber", "Kyber", "kem"},
		{"KYBER768", "Kyber-768", "kem"},
		{"Kyber1024", "Kyber-1024", "kem"},
		{"Dilithium", "Dilithium", "signature"},
		{"DILITHIUM3", "Dilithium3", "signature"},
		{"SPHINCSPlus", "SPHINCS+", "signature"},
		{"SPHINCS+", "SPHINCS+", "signature"},
		{"Falcon", "Falcon", "signature"},
		{"FALCON-512", "Falcon-512", "signature"},
		{"FN-DSA", "FN-DSA", "signature"},
		{"LMS", "LMS", "signature"},
		{"HSS", "HSS", "signature"},
		{"XMSS", "XMSS", "signature"},
		{"XMSSMT", "XMSSMT", "signature"},
		// Hybrid TLS groups.
		{"X25519MLKEM768", "X25519MLKEM768", "kem"},
		{"SecP256r1MLKEM768", "SecP256r1MLKEM768", "kem"},
		// Classical public-key names the classifier used to drop.
		{"RSASSA-PSS", "RSASSA-PSS", "signature"},
		{"SHA256withRSA/PSS", "RSASSA-PSS", "signature"},
		{"SHA256withRSAandMGF1", "RSASSA-PSS", "signature"},
		{"RSA-OAEP", "RSA-OAEP", "pke"},
		{"DiffieHellman", "DH", "key-exchange"},
		{"ECIES", "ECIES", "pke"},
		{"secp256r1", "secp256r1", "key-exchange"},
		{"secp384r1", "secp384r1", "key-exchange"},
		{"secp521r1", "secp521r1", "key-exchange"},
		{"prime256v1", "prime256v1", "key-exchange"},
		// Still classified as before.
		{"SHA256withRSA", "SHA256withRSA", "signature"},
		{"SHA256withECDSA", "SHA256withECDSA", "signature"},
		{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", "pke"},
	}
	for _, tc := range tests {
		got := classifyAlgorithmString(tc.input)
		if got == nil {
			t.Errorf("classifyAlgorithmString(%q) = nil, want %s/%s", tc.input, tc.name, tc.primitive)
			continue
		}
		if got.Name != tc.name || got.Primitive != tc.primitive {
			t.Errorf("classifyAlgorithmString(%q) = %s/%s, want %s/%s", tc.input, got.Name, got.Primitive, tc.name, tc.primitive)
		}
	}
	if got := classifyAlgorithmString("secp384r1"); got == nil || got.KeySize != 384 {
		t.Errorf("secp384r1 KeySize = %+v, want 384", got)
	}

	// Ordinary words and product names must not be classified.
	for _, s := range []string{"falcon", "kyber", "Kybernetes", "Falconry", "lms", "hss", "Dilithiumite", "MLKEMX", "XMSSfoo"} {
		if got := classifyAlgorithmString(s); got != nil {
			t.Errorf("classifyAlgorithmString(%q) = %+v, want nil", s, got)
		}
	}
}

func TestClassifyAPIClass(t *testing.T) {
	tests := map[string]string{
		"org/bouncycastle/pqc/crypto/mlkem/MLKEMKeyPairGenerator":      "ML-KEM",
		"org/bouncycastle/pqc/crypto/mldsa/MLDSASigner":                "ML-DSA",
		"org/bouncycastle/pqc/crypto/slhdsa/SLHDSASigner":              "SLH-DSA",
		"org/bouncycastle/pqc/crypto/crystals/kyber/KyberKEMGenerator": "Kyber",
		"org/bouncycastle/jcajce/spec/MLKEMParameterSpec":              "ML-KEM",
		"org/bouncycastle/pqc/jcajce/spec/DilithiumParameterSpec":      "Dilithium",
		"org/bouncycastle/crypto/generators/RSAKeyPairGenerator":       "RSA",
		"org/bouncycastle/jce/provider/BouncyCastleProvider":           "",
		"org/bouncycastle/crypto/digests/SHA256Digest":                 "",
		"javax/crypto/Cipher":                                              "",
		"com/example/pqc/crypto/mlkem/Thing":                               "",
		"org/bouncycastle/pqc/jcajce/provider/BouncyCastlePQCProvider":     "",
		"org/bouncycastle/pqc/crypto/sphincsplus/SPHINCSPlusSigner":        "SPHINCS+",
		"org/bouncycastle/crypto/generators/RSAKeyPairGenerator$Something": "RSA",
	}
	for class, want := range tests {
		got := ""
		if ca := classifyAPIClass(class); ca != nil {
			got = ca.Name
		}
		if got != want {
			t.Errorf("classifyAPIClass(%q) = %q, want %q", class, got, want)
		}
	}
}

// Fifty classes that each reference several BouncyCastle classes and use
// the same transform produce a handful of findings, not hundreds.
func TestScanArchive_AggregatesPerJar(t *testing.T) {
	var entries []zipEntry
	for i := 0; i < 50; i++ {
		entries = append(entries, zipEntry{
			name: fmt.Sprintf("com/app/Service%d.class", i),
			data: buildClassRefs(
				[]string{
					"org/bouncycastle/jce/provider/BouncyCastleProvider",
					fmt.Sprintf("org/bouncycastle/crypto/digests/Digest%d", i),
					"javax/crypto/Cipher",
				},
				[]string{"AES/GCM/NoPadding"},
			),
		})
	}
	fds := scan(t, writeNamedZip(t, "app.jar", entries))
	if len(fds) > 5 {
		t.Fatalf("got %d findings, want at most 5: %v", len(fds), describe(fds))
	}
	deps := map[string]bool{}
	algs := 0
	for _, f := range fds {
		if f.Dependency != nil {
			deps[f.Dependency.Library] = true
		}
		if f.Algorithm != nil {
			algs++
			if f.Algorithm.Name != "AES" || f.Algorithm.Mode != "GCM" {
				t.Errorf("unexpected algorithm %+v", f.Algorithm)
			}
			if f.Location.InnerPath != "com/app/Service0.class" {
				t.Errorf("sample InnerPath = %q, want the first class", f.Location.InnerPath)
			}
		}
	}
	if algs != 1 || !deps["org/bouncycastle"] || !deps["javax/crypto/Cipher"] || len(deps) != 2 {
		t.Errorf("got %v, want one AES finding and dependencies org/bouncycastle + javax/crypto/Cipher", describe(fds))
	}
}

// A reference to a BouncyCastle PQC implementation class carries the
// algorithm, not just the library.
func TestScanArchive_BouncyCastlePQCClassReference(t *testing.T) {
	fds := scan(t, writeNamedZip(t, "app.jar", []zipEntry{
		{"com/app/Kem.class", buildClassRefs([]string{
			"org/bouncycastle/pqc/crypto/mlkem/MLKEMKeyPairGenerator",
			"org/bouncycastle/pqc/jcajce/spec/MLDSAParameterSpec",
		}, []string{"ML-KEM-768"})},
	}))
	got := map[string]string{}
	for _, f := range fds {
		if f.Algorithm != nil {
			got[f.Algorithm.Name] = f.Algorithm.Primitive
		}
	}
	want := map[string]string{"ML-KEM": "kem", "ML-DSA": "signature", "ML-KEM-768": "kem"}
	for name, prim := range want {
		if got[name] != prim {
			t.Errorf("%s: primitive %q, want %q (all: %v)", name, got[name], prim, got)
		}
	}
}

// The JAR of a crypto provider is one library with a version; its thousands
// of internal classes are not reported as usage.
func TestScanArchive_ProviderJar(t *testing.T) {
	internals := func() []zipEntry {
		var out []zipEntry
		for i := 0; i < 200; i++ {
			out = append(out, zipEntry{
				fmt.Sprintf("org/bouncycastle/crypto/engines/Engine%d.class", i),
				buildClassRefs([]string{"org/bouncycastle/crypto/BlockCipher"}, []string{"SEED", "RSA", "DES", "MD5"}),
			})
		}
		return out
	}

	t.Run("BouncyCastle manifest", func(t *testing.T) {
		manifest := "Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.78.1\r\n" +
			"Automatic-Module-Name: org.bouncycastle.provider\r\n\r\nName: org/bouncycastle/\r\nBundle-Version: 9.9\r\n"
		entries := append([]zipEntry{{"META-INF/MANIFEST.MF", []byte(manifest)}}, internals()...)
		fds := scan(t, writeNamedZip(t, "provider.jar", entries))
		assertSingleLibrary(t, fds, "bcprov", "1.78.1")
	})

	t.Run("Tink pom.properties", func(t *testing.T) {
		pom := "#Generated\nartifactId=tink\ngroupId=com.google.crypto.tink\nversion=1.15.0\n"
		entries := []zipEntry{
			{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\r\n")},
			{"META-INF/maven/com.google.crypto.tink/tink/pom.properties", []byte(pom)},
			{"com/google/crypto/tink/aead/AesGcmKeyManager.class", buildClassRefs(nil, []string{"AES/GCM/NoPadding"})},
		}
		fds := scan(t, writeNamedZip(t, "lib.jar", entries))
		assertSingleLibrary(t, fds, "tink", "1.15.0")
	})

	t.Run("file name only", func(t *testing.T) {
		fds := scan(t, writeNamedZip(t, "bcpkix-jdk18on-1.78.1.jar", internals()))
		assertSingleLibrary(t, fds, "bcpkix-jdk18on", "1.78.1")
	})

	t.Run("nested in a WAR", func(t *testing.T) {
		inner := buildOrderedZip(t, internals())
		fds := scan(t, writeNamedZip(t, "app.war", []zipEntry{
			{"WEB-INF/lib/bcprov-jdk18on-1.78.1.jar", inner},
			{"WEB-INF/classes/com/app/Main.class", buildClassRefs([]string{"javax/crypto/Cipher"}, []string{"RSA/ECB/PKCS1Padding"})},
		}))
		var lib *findings.UnifiedFinding
		for i, f := range fds {
			if f.Dependency != nil && f.Dependency.Library == "bcprov-jdk18on" {
				lib = &fds[i]
			}
		}
		if lib == nil || lib.Dependency.Version != "1.78.1" || lib.Location.InnerPath != "WEB-INF/lib/bcprov-jdk18on-1.78.1.jar" {
			t.Errorf("provider finding = %+v (all: %v)", lib, describe(fds))
		}
		if len(fds) != 3 {
			t.Errorf("got %d findings, want 3 (library, RSA, javax/crypto/Cipher): %v", len(fds), describe(fds))
		}
	})

	t.Run("shaded application is not a provider", func(t *testing.T) {
		pomTink := "artifactId=tink\ngroupId=com.google.crypto.tink\nversion=1.15.0\n"
		pomApp := "artifactId=app\ngroupId=com.example\nversion=1.0\n"
		entries := []zipEntry{
			{"META-INF/maven/com.google.crypto.tink/tink/pom.properties", []byte(pomTink)},
			{"META-INF/maven/com.example/app/pom.properties", []byte(pomApp)},
			{"com/example/Main.class", buildClassRefs([]string{"java/security/Signature"}, []string{"SHA256withECDSA"})},
			{"com/google/crypto/tink/aead/A.class", buildClassRefs(nil, []string{"AES/GCM/NoPadding", "DES"})},
			{"com/google/crypto/tink/aead/B.class", buildClassRefs(nil, []string{"RSA"})},
		}
		fds := scan(t, writeNamedZip(t, "app-all.jar", entries))
		got := map[string]bool{}
		for _, f := range fds {
			if f.Algorithm != nil {
				got["alg:"+f.Algorithm.Name] = true
			}
			if f.Dependency != nil {
				got["dep:"+f.Dependency.Library] = true
			}
		}
		// The application's own usage and the bundled library are reported;
		// the library's internal strings are not.
		for _, want := range []string{"alg:SHA256withECDSA", "dep:java/security/Signature", "dep:com/google/crypto/tink"} {
			if !got[want] {
				t.Errorf("missing %s in %v", want, got)
			}
		}
		for _, bad := range []string{"alg:AES", "alg:DES", "alg:RSA"} {
			if got[bad] {
				t.Errorf("library internals reported as usage: %s", bad)
			}
		}
	})
}

func assertSingleLibrary(t *testing.T, fds []findings.UnifiedFinding, name, version string) {
	t.Helper()
	if len(fds) != 1 {
		t.Fatalf("got %d findings, want exactly one library finding: %v", len(fds), describe(fds))
	}
	f := fds[0]
	if f.Algorithm != nil || f.Dependency == nil || f.Dependency.Library != name || f.Dependency.Version != version {
		t.Errorf("finding = %v, want dependency %s %s", describe(fds), name, version)
	}
}

// An archive with 15,000 entries is scanned to the end: the old per-archive
// limit of 10,000 silently dropped everything after it.
func TestScanArchive_LargeArchiveFullyScanned(t *testing.T) {
	warnings := captureWarnings(t)
	plain := buildClassRefs(nil, []string{"hello"})
	entries := make([]zipEntry, 0, 15_000)
	for i := 0; i < 14_999; i++ {
		entries = append(entries, zipEntry{fmt.Sprintf("com/big/C%05d.class", i), plain})
	}
	entries = append(entries, zipEntry{"com/big/Last.class", buildClassRefs(nil, []string{"ML-DSA-65"})})

	fds := scan(t, writeNamedZip(t, "big.jar", entries))
	if len(fds) != 1 || fds[0].Algorithm == nil || fds[0].Algorithm.Name != "ML-DSA-65" ||
		fds[0].Location.InnerPath != "com/big/Last.class" {
		t.Errorf("want the ML-DSA-65 finding from the last entry, got %v", describe(fds))
	}
	if len(*warnings) != 0 {
		t.Errorf("unexpected warnings: %v", *warnings)
	}
}

// The entry budget is global across nesting levels, and hitting it is
// reported rather than silent.
func TestScanArchive_EntryBudgetIsGlobalAndWarns(t *testing.T) {
	old := maxTotalEntries
	maxTotalEntries = 100
	t.Cleanup(func() { maxTotalEntries = old })
	warnings := captureWarnings(t)

	classData := buildClassRefs(nil, []string{"SHA-256"})
	nested := func(n int) []byte {
		var es []zipEntry
		for i := 0; i < n; i++ {
			es = append(es, zipEntry{fmt.Sprintf("p/C%d.class", i), classData})
		}
		return buildOrderedZip(t, es)
	}
	// Three nested archives of 60 entries each: no single one exceeds the
	// budget of 100, but together they do.
	path := writeNamedZip(t, "outer.jar", []zipEntry{
		{"lib/a.jar", nested(60)},
		{"lib/b.jar", nested(60)},
		{"lib/c.jar", nested(60)},
		{"com/app/Tail.class", buildClassRefs(nil, []string{"RSA"})},
	})
	fds := scan(t, path)
	for _, f := range fds {
		if f.Algorithm != nil && f.Algorithm.Name == "RSA" {
			t.Errorf("entry beyond the global budget was scanned")
		}
		if strings.HasPrefix(f.Location.InnerPath, "lib/c.jar") {
			t.Errorf("third nested archive scanned beyond the budget: %s", f.Location.InnerPath)
		}
	}
	if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "incomplete") || !strings.Contains((*warnings)[0], path) {
		t.Errorf("want one 'incomplete' warning naming the archive, got %v", *warnings)
	}
}

func TestScanClassFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "Main.class")
	data := buildClassRefs([]string{"javax/crypto/KeyAgreement"}, []string{"DiffieHellman"})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fds, err := ScanClassFile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(fds) != 2 {
		t.Fatalf("got %v, want DH and javax/crypto/KeyAgreement", describe(fds))
	}
	for _, f := range fds {
		if f.Location.File != p || f.Location.ArtifactType != "class" || f.Location.InnerPath != "" {
			t.Errorf("Location = %+v", f.Location)
		}
	}
	if _, err := ScanClassFile(context.Background(), filepath.Join(t.TempDir(), "missing.class")); err == nil {
		t.Error("want an error for a missing file")
	}
}

func describe(fds []findings.UnifiedFinding) []string {
	var out []string
	for _, f := range fds {
		s := ""
		if f.Algorithm != nil {
			s += "alg " + f.Algorithm.Name
		}
		if f.Dependency != nil {
			s += "dep " + f.Dependency.Library + " " + f.Dependency.Version
		}
		out = append(out, s+" @"+f.Location.InnerPath)
	}
	return out
}
