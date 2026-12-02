package enginemgr

import (
	"strings"
	"testing"
)

// ast-grep and syft are pinned to their upstream GitHub release archives with
// real checksums, so `engines install astgrep syft` works out of the box.
func TestEmbeddedManifest_UpstreamEnginesAreVerified(t *testing.T) {
	m, err := LoadEmbeddedManifest()
	if err != nil {
		t.Fatalf("LoadEmbeddedManifest: %v", err)
	}
	for name, urlPrefix := range map[string]string{
		"astgrep": "https://github.com/ast-grep/ast-grep/releases/download/",
		"syft":    "https://github.com/anchore/syft/releases/download/",
	} {
		e, ok := m.Engines[name]
		if !ok || !e.DownloadSupported {
			t.Fatalf("%s: missing or not downloadable", name)
		}
		for _, plat := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"} {
			p, ok := e.Platforms[plat]
			if !ok {
				t.Errorf("%s: no entry for %s", name, plat)
				continue
			}
			if !strings.HasPrefix(p.URL, urlPrefix) {
				t.Errorf("%s/%s: URL %q is not an upstream release asset", name, plat, p.URL)
			}
			if !strings.Contains(p.URL, e.Version) {
				t.Errorf("%s/%s: URL %q does not carry manifest version %s", name, plat, p.URL, e.Version)
			}
			if len(p.SHA256) != 64 || strings.Trim(p.SHA256, "0123456789abcdef") != "" {
				t.Errorf("%s/%s: sha256 %q is not a real digest", name, plat, p.SHA256)
			}
			wantArchive := "zip"
			if strings.HasSuffix(p.URL, ".tar.gz") {
				wantArchive = "tar.gz"
			}
			if p.Archive != wantArchive {
				t.Errorf("%s/%s: archive = %q, want %q for %s", name, plat, p.Archive, wantArchive, p.URL)
			}
			if !validArchiveMember(p.ArchivePath) {
				t.Errorf("%s/%s: archivePath %q invalid", name, plat, p.ArchivePath)
			}
			if strings.HasPrefix(plat, "windows/") != strings.HasSuffix(p.ArchivePath, ".exe") {
				t.Errorf("%s/%s: archivePath %q has the wrong extension for the platform", name, plat, p.ArchivePath)
			}
		}
	}
	for _, key := range m.UnverifiedEntries() {
		if strings.HasPrefix(key, "astgrep/") || strings.HasPrefix(key, "syft/") {
			t.Errorf("%s still unverified", key)
		}
	}
}

func TestManifest_UnverifiedEntries(t *testing.T) {
	m := &Manifest{SchemaVersion: 1, Engines: map[string]ManifestEngine{
		"a": {DownloadSupported: true, Platforms: map[string]ManifestPlatform{
			"linux/amd64":  {URL: "https://x/a", SHA256: PlaceholderSHA256},
			"darwin/arm64": {URL: "https://x/a", SHA256: strings.Repeat("a", 64)},
			"linux/arm64":  {URL: "https://x/a", SHA256: ""},
		}},
		"hint-only": {DownloadSupported: false, Platforms: map[string]ManifestPlatform{
			"linux/amd64": {URL: "https://x/h", SHA256: PlaceholderSHA256},
		}},
	}}
	got := strings.Join(m.UnverifiedEntries(), ",")
	if got != "a/linux/amd64,a/linux/arm64" {
		t.Errorf("UnverifiedEntries = %q", got)
	}
}
