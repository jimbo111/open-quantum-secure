package enginemgr

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func buildZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	content  string
	typeflag byte
	linkname string
}

func buildTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o755, Typeflag: tf, Linkname: e.linkname}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(e.content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// installFromArchive serves body and runs downloadOne against a manifest
// entry describing it as an archive.
func installFromArchive(t *testing.T, body []byte, plat ManifestPlatform) (DownloadResult, string) {
	t.Helper()
	ts, client := newTLSTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
	t.Cleanup(ts.Close)

	dir := t.TempDir()
	plat.URL = ts.URL + "/asset"
	info := EngineInfo{Name: "arch-engine", BinaryName: "arch-engine-bin"}
	entry := ManifestEngine{
		Version:           "1.0.0",
		DownloadSupported: true,
		Platforms:         map[string]ManifestPlatform{PlatformKey(): plat},
	}
	res := downloadOne(context.Background(), info, entry, DownloadOptions{InstallDir: dir, HTTPClient: client, Force: true})
	name := "arch-engine-bin"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return res, filepath.Join(dir, name)
}

func assertNothingInstalled(t *testing.T, dest string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(dest))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("unexpected file left in install dir: %s", e.Name())
	}
}

// Upstream projects publish archives, not bare binaries. The checksum covers
// the archive; the named member is what gets installed.
func TestDownloadOne_ZipArchiveMember(t *testing.T) {
	body := buildZip(t, map[string]string{"sg": "WRAPPER", "ast-grep": "REAL-BINARY"})
	res, dest := installFromArchive(t, body, ManifestPlatform{SHA256: sha256Hex(body), Archive: "zip", ArchivePath: "ast-grep"})
	if res.Err != nil {
		t.Fatalf("install: %v", res.Err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "REAL-BINARY" {
		t.Errorf("installed content = %q, want the archive member, not the archive", got)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(dest)
		if fi.Mode()&0o111 == 0 {
			t.Errorf("installed binary is not executable: %v", fi.Mode())
		}
	}
	// Only the binary remains: no archive, no temp files.
	entries, _ := os.ReadDir(filepath.Dir(dest))
	if len(entries) != 1 {
		t.Errorf("install dir has %d entries, want exactly the binary", len(entries))
	}
}

func TestDownloadOne_TarGzArchiveMember(t *testing.T) {
	body := buildTarGz(t, []tarEntry{
		{name: "LICENSE", content: "license text"},
		{name: "./syft", content: "SYFT-BINARY"},
	})
	res, dest := installFromArchive(t, body, ManifestPlatform{SHA256: sha256Hex(body), Archive: "tar.gz", ArchivePath: "syft"})
	if res.Err != nil {
		t.Fatalf("install: %v", res.Err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "SYFT-BINARY" {
		t.Errorf("installed content = %q", got)
	}
}

// ArchivePath defaults to the engine's binary name.
func TestDownloadOne_ArchiveMemberDefaultsToBinaryName(t *testing.T) {
	member := "arch-engine-bin"
	if runtime.GOOS == "windows" {
		member += ".exe"
	}
	body := buildZip(t, map[string]string{member: "BIN"})
	res, dest := installFromArchive(t, body, ManifestPlatform{SHA256: sha256Hex(body), Archive: "zip"})
	if res.Err != nil {
		t.Fatalf("install: %v", res.Err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "BIN" {
		t.Errorf("installed content = %q", got)
	}
}

func TestDownloadOne_ArchiveFailuresInstallNothing(t *testing.T) {
	goodZip := buildZip(t, map[string]string{"ast-grep": "REAL"})
	symlinkTar := buildTarGz(t, []tarEntry{{name: "syft", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}})
	emptyMember := buildZip(t, map[string]string{"ast-grep": ""})

	cases := []struct {
		name    string
		body    []byte
		plat    ManifestPlatform
		wantErr string
	}{
		{"member missing", goodZip, ManifestPlatform{SHA256: sha256Hex(goodZip), Archive: "zip", ArchivePath: "nope"}, "does not contain"},
		{"checksum mismatch", goodZip, ManifestPlatform{SHA256: strings.Repeat("0", 64), Archive: "zip", ArchivePath: "ast-grep"}, "SHA-256 mismatch"},
		{"not an archive", []byte("plain bytes"), ManifestPlatform{SHA256: sha256Hex([]byte("plain bytes")), Archive: "zip", ArchivePath: "ast-grep"}, "zip"},
		{"unsupported format", goodZip, ManifestPlatform{SHA256: sha256Hex(goodZip), Archive: "rar", ArchivePath: "ast-grep"}, "unsupported archive format"},
		{"parent traversal member", goodZip, ManifestPlatform{SHA256: sha256Hex(goodZip), Archive: "zip", ArchivePath: "../ast-grep"}, "invalid archive member"},
		{"absolute member", goodZip, ManifestPlatform{SHA256: sha256Hex(goodZip), Archive: "zip", ArchivePath: "/bin/sh"}, "invalid archive member"},
		{"symlink member", symlinkTar, ManifestPlatform{SHA256: sha256Hex(symlinkTar), Archive: "tar.gz", ArchivePath: "syft"}, "not a regular file"},
		{"empty member", emptyMember, ManifestPlatform{SHA256: sha256Hex(emptyMember), Archive: "zip", ArchivePath: "ast-grep"}, "empty file"},
		{"unverified archive refused", goodZip, ManifestPlatform{SHA256: PlaceholderSHA256, Archive: "zip", ArchivePath: "ast-grep"}, "refusing to install unverified"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, dest := installFromArchive(t, tc.body, tc.plat)
			if res.Err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(res.Err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", res.Err, tc.wantErr)
			}
			assertNothingInstalled(t, dest)
		})
	}
}

func TestDownloadOne_UnverifiedIsErrUnverified(t *testing.T) {
	res, _ := installFromArchive(t, []byte("x"), ManifestPlatform{SHA256: PlaceholderSHA256})
	if !errors.Is(res.Err, ErrUnverified) {
		t.Fatalf("err = %v, want errors.Is(ErrUnverified)", res.Err)
	}
	if !strings.Contains(res.Err.Error(), "allow-unverified") {
		t.Errorf("refusal should still mention --allow-unverified: %v", res.Err)
	}
}

func TestManualInstallHint(t *testing.T) {
	byName := map[string]EngineInfo{}
	for _, e := range Registry() {
		byName[e.Name] = e
	}
	for name, wants := range map[string][]string{
		"astgrep": {"cargo install ast-grep", "npm install -g @ast-grep/cli", "brew install ast-grep"},
		"semgrep": {"pip install semgrep", "brew install semgrep"},
		"syft":    {"brew install syft"},
		"cdxgen":  {"npm install -g @cyclonedx/cdxgen"},
		// Third-party scanners: the upstream project's own install route.
		"cipherscope":   {"cargo install --git https://github.com/script3r/cipherscope"},
		"cryptoscan":    {"go install github.com/csnp/cryptoscan/cmd/cryptoscan@"},
		"cryptodeps":    {"go install github.com/csnp/qramm-cryptodeps/cmd/cryptodeps@"},
		"cbomkit-theia": {"go install github.com/cbomkit/cbomkit-theia@"},
	} {
		hint := ManualInstallHint(byName[name])
		for _, w := range wants {
			if !strings.Contains(hint, w) {
				t.Errorf("%s: manual hint %q lacks %q", name, hint, w)
			}
		}
	}
	// Built-in engines need no installation, so they have no manual hint.
	for _, name := range []string{"config-scanner"} {
		if hint := ManualInstallHint(byName[name]); hint != "" {
			t.Errorf("%s: expected no manual hint, got %q", name, hint)
		}
	}
}
