package enginemgr

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"time"
)

//go:embed manifest.json
var embeddedManifest []byte

// Manifest is the top-level structure for the engine download manifest.
type Manifest struct {
	SchemaVersion int                       `json:"schemaVersion"`
	Engines       map[string]ManifestEngine `json:"engines"`
}

// ManifestEngine describes an engine's pinned upstream release.
//
// With DownloadSupported, `engines install` downloads Platforms[os/arch].
// Without it the engine is installed by hand (InstallHintOverride); any
// Platforms entries are then the pinned release artifacts CI installs to run
// the adapter's end-to-end tests (.github/workflows/ci.yml), and are not
// offered for download.
type ManifestEngine struct {
	Version             string                      `json:"version"`
	DownloadSupported   bool                        `json:"downloadSupported"`
	BinaryOverride      string                      `json:"binaryOverride,omitempty"`
	InstallHintOverride string                      `json:"installHintOverride,omitempty"`
	Platforms           map[string]ManifestPlatform `json:"platforms,omitempty"`
}

// ManifestPlatform describes a platform-specific binary download.
//
// When Archive is empty the URL serves the bare executable. Upstream projects
// (ast-grep, syft) publish archives instead; for those Archive names the
// format ("zip" or "tar.gz") and ArchivePath the member to install (default:
// the engine's binary name, with ".exe" on Windows). SHA256 always covers the
// downloaded file itself — the archive, not the extracted member — so it can
// be checked against the upstream project's published checksums.
type ManifestPlatform struct {
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	Archive     string `json:"archive,omitempty"`
	ArchivePath string `json:"archivePath,omitempty"`
}

// PlaceholderSHA256 is the sentinel for "hash not computed yet". Entries
// carrying it (or an empty hash) are refused at install time.
const PlaceholderSHA256 = "placeholder"

// UnverifiedEntries lists "engine/platform" keys of downloadable manifest
// entries without a real SHA-256, sorted. A release must have none: such
// entries make `engines install` refuse to install the engine.
func (m *Manifest) UnverifiedEntries() []string {
	var out []string
	for name, e := range m.Engines {
		if !e.DownloadSupported {
			continue
		}
		for plat, p := range e.Platforms {
			if p.SHA256 == "" || p.SHA256 == PlaceholderSHA256 {
				out = append(out, name+"/"+plat)
			}
		}
	}
	sort.Strings(out)
	return out
}

// PlatformKey returns the manifest key for the current OS/arch (e.g. "darwin/arm64").
func PlatformKey() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// parseManifest decodes JSON bytes into a Manifest.
func parseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if m.SchemaVersion < 1 {
		return nil, fmt.Errorf("unsupported manifest schemaVersion: %d", m.SchemaVersion)
	}
	return &m, nil
}

// LoadEmbeddedManifest returns the manifest embedded at build time.
func LoadEmbeddedManifest() (*Manifest, error) {
	return parseManifest(embeddedManifest)
}

// LoadManifest fetches a remote manifest from url. If the fetch fails or url is
// empty, it falls back to the embedded manifest. The remoteErr return value
// contains the remote fetch error (if any) for diagnostic logging by callers.
func LoadManifest(ctx context.Context, url string, client *http.Client) (manifest *Manifest, fallback bool, remoteErr error, err error) {
	if url != "" && client != nil {
		m, fetchErr := fetchRemoteManifest(ctx, url, client)
		if fetchErr == nil {
			return m, false, nil, nil // remote success
		}
		remoteErr = fetchErr
		// Fall back to embedded on any remote failure.
	}
	m, err := LoadEmbeddedManifest()
	if err != nil {
		return nil, false, remoteErr, err
	}
	return m, true, remoteErr, nil // fallback
}

// fetchRemoteManifest downloads and parses a manifest from the given URL.
// The URL must use HTTPS to prevent manifest tampering over plaintext.
func fetchRemoteManifest(ctx context.Context, rawURL string, client *http.Client) (*Manifest, error) {
	// Enforce HTTPS on manifest URL (same policy as binary downloads).
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("manifest URL must use HTTPS: %s", rawURL)
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest fetch: HTTP %d", resp.StatusCode)
	}

	// Read up to 1MB+1 to detect oversized manifests.
	const maxManifestSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestSize {
		return nil, fmt.Errorf("manifest exceeds %d byte size limit", maxManifestSize)
	}
	return parseManifest(data)
}
