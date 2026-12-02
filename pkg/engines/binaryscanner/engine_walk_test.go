package binaryscanner

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func writeFileAt(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func captureEngineWarnings(t *testing.T) *[]string {
	t.Helper()
	var got []string
	old := warnf
	warnf = func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }
	t.Cleanup(func() { warnf = old })
	return &got
}

// scannedFiles returns the base names of the files that produced findings.
func scannedFiles(fds []findings.UnifiedFinding) []string {
	set := map[string]bool{}
	for _, f := range fds {
		set[filepath.Base(f.Location.File)] = true
	}
	var out []string
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// --binary-path <directory> used to yield nothing: the directory itself was
// handed to the artifact scanner, which does not recognise a directory.
func TestEngine_ExplicitPathDirectoryIsWalked(t *testing.T) {
	dir := t.TempDir()
	writeFileAt(t, filepath.Join(dir, "a.jar"), buildMinimalJar("AES/GCM/NoPadding"))
	writeFileAt(t, filepath.Join(dir, "sub", "deep", "b.jar"), buildMinimalJar("RSA/ECB/PKCS1Padding"))
	writeFileAt(t, filepath.Join(dir, "notes.txt"), []byte("AES"))
	warnings := captureEngineWarnings(t)

	fds, err := New().Scan(context.Background(), engines.ScanOptions{
		TargetPath:  t.TempDir(),
		BinaryPaths: []string{dir},
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if got := scannedFiles(fds); strings.Join(got, ",") != "a.jar,b.jar" {
		t.Errorf("scanned %v, want a.jar and b.jar", got)
	}
	if len(*warnings) != 0 {
		t.Errorf("unexpected warnings: %v", *warnings)
	}
}

// A path the user named explicitly that cannot be scanned is reported, and
// the other paths are still scanned.
func TestEngine_ExplicitPathErrorsAreReported(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.jar")
	corrupt := filepath.Join(dir, "corrupt.jar")
	missing := filepath.Join(dir, "missing.jar")
	writeFileAt(t, good, buildMinimalJar("AES/GCM/NoPadding"))
	writeFileAt(t, corrupt, []byte("this is not a zip archive"))
	warnings := captureEngineWarnings(t)

	fds, err := New().Scan(context.Background(), engines.ScanOptions{
		BinaryPaths: []string{missing, corrupt, good},
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if got := scannedFiles(fds); strings.Join(got, ",") != "good.jar" {
		t.Errorf("scanned %v, want good.jar", got)
	}
	if len(*warnings) != 2 || !strings.Contains((*warnings)[0], missing) || !strings.Contains((*warnings)[1], corrupt) {
		t.Errorf("want a warning for the missing and the corrupt path, got %v", *warnings)
	}
}

func TestEngine_WalkHonoursExcludesSizeAndSkippedDirs(t *testing.T) {
	dir := t.TempDir()
	jar := buildMinimalJar("AES/GCM/NoPadding")
	for _, rel := range []string{
		"app.jar",
		"build/out.jar",
		"third_party/lib/dep.jar",
		"fixtures/sample.jar",
		".git/objects/x.jar",
		"node_modules/pkg/y.jar",
		"vendor/z.jar",
		"src/vendor/w.jar",
	} {
		writeFileAt(t, filepath.Join(dir, filepath.FromSlash(rel)), jar)
	}

	run := func(opts engines.ScanOptions) []string {
		t.Helper()
		opts.TargetPath = dir
		fds, err := New().Scan(context.Background(), opts)
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		return scannedFiles(fds)
	}

	// .git, node_modules and vendor are never descended into, at any depth.
	if got := strings.Join(run(engines.ScanOptions{}), ","); got != "app.jar,dep.jar,out.jar,sample.jar" {
		t.Errorf("default walk scanned %s", got)
	}
	// Directory patterns and file-name patterns, as the orchestrator
	// interprets them.
	got := run(engines.ScanOptions{ExcludePatterns: []string{"third_party/**", "fixtures/*", "OUT.jar"}})
	if strings.Join(got, ",") != "app.jar" {
		t.Errorf("with excludes scanned %v, want app.jar", got)
	}
	// MaxFileMB lowers the size limit. The fixture is far below 1 MB, so
	// use the engine limit to prove the smaller of the two applies.
	e := &Engine{maxArchiveDepth: defaultMaxArchiveDepth, maxBinarySize: 10}
	if cfg := e.walkConfig(engines.ScanOptions{MaxFileMB: 1}); cfg.maxSize != 10 {
		t.Errorf("maxSize = %d, want the engine limit 10", cfg.maxSize)
	}
	if cfg := New().walkConfig(engines.ScanOptions{MaxFileMB: 1}); cfg.maxSize != 1024*1024 {
		t.Errorf("maxSize = %d, want 1 MiB", cfg.maxSize)
	}
}

func TestIsExcluded(t *testing.T) {
	tests := []struct {
		path     string
		patterns []string
		want     bool
	}{
		{"vendor/a/b.jar", []string{"vendor/*"}, true},
		{"src/vendor/a/b.jar", []string{"vendor/**"}, true},
		{"myvendor/b.jar", []string{"vendor/**"}, false},
		{"lib/app.min.jar", []string{"*.min.jar"}, true},
		{"src/test/foo.jar", []string{"test/*.jar"}, true},
		{"src/test/sub/foo.jar", []string{"test/*.jar"}, false},
		{"Lib/App.JAR", []string{"lib/app.jar"}, true},
		{"lib/app.jar", nil, false},
		{"lib/app.jar", []string{"[bad"}, false},
	}
	for _, tc := range tests {
		path := filepath.Join("/base", filepath.FromSlash(tc.path))
		if got := isExcluded(path, "/base", tc.patterns); got != tc.want {
			t.Errorf("isExcluded(%q, %v) = %v, want %v", tc.path, tc.patterns, got, tc.want)
		}
	}
}

// A class file that is not inside an archive (target/classes) is scanned.
func TestEngine_StandaloneClassFile(t *testing.T) {
	dir := t.TempDir()
	classPath := filepath.Join(dir, "target", "classes", "com", "App.class")
	writeFileAt(t, classPath, buildClassBytes("RSA/ECB/PKCS1Padding"))

	fds, err := New().Scan(context.Background(), engines.ScanOptions{TargetPath: dir})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(fds) != 1 || fds[0].Algorithm == nil || fds[0].Algorithm.Name != "RSA" ||
		fds[0].Location.File != classPath || fds[0].Location.ArtifactType != "class" {
		t.Errorf("want one RSA finding at the class file, got %+v", fds)
	}
}

// A .nupkg is a zip of assemblies; each is scanned and located inside the
// package.
func TestEngine_NuGetPackage(t *testing.T) {
	assembly := buildMinimalDotNetPE(t, true, []byte("System.Security.Cryptography.RSA"))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{
		"lib/net8.0/Contoso.Crypto.dll": assembly,
		"Contoso.Crypto.nuspec":         []byte("<package/>"),
		"lib/net8.0/broken.dll":         []byte("not a PE file"),
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(t.TempDir(), "Contoso.Crypto.1.0.0.nupkg")
	writeFileAt(t, pkg, buf.Bytes())

	fds, err := New().Scan(context.Background(), engines.ScanOptions{BinaryPaths: []string{pkg}})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(fds) != 1 || fds[0].Algorithm == nil || fds[0].Algorithm.Name != "RSA" {
		t.Fatalf("want one RSA finding, got %+v", fds)
	}
	loc := fds[0].Location
	if loc.File != pkg || loc.InnerPath != "lib/net8.0/Contoso.Crypto.dll" || loc.ArtifactType != "dotnet-assembly" {
		t.Errorf("Location = %+v", loc)
	}
}
