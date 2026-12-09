package enginemgr

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// pinnedEngine returns the name, entry and one pinned platform of a
// downloadable engine in the embedded manifest.
func pinnedEngine(t *testing.T) (name string, entry ManifestEngine, plat string) {
	t.Helper()
	m, err := LoadEmbeddedManifest()
	if err != nil {
		t.Fatalf("LoadEmbeddedManifest: %v", err)
	}
	const want = "astgrep"
	e, ok := m.Engines[want]
	if !ok || !e.DownloadSupported {
		t.Fatalf("embedded manifest has no downloadable %q entry", want)
	}
	for p, mp := range e.Platforms {
		if isRealSHA256(mp.SHA256) {
			return want, e, p
		}
	}
	t.Fatalf("embedded %q has no pinned platform", want)
	return "", ManifestEngine{}, ""
}

// cloneEngine deep-copies the platform map so tests can mutate it.
func cloneEngine(e ManifestEngine) ManifestEngine {
	out := e
	out.Platforms = make(map[string]ManifestPlatform, len(e.Platforms))
	for k, v := range e.Platforms {
		out.Platforms[k] = v
	}
	return out
}

// serveManifest starts an HTTPS server that serves m and returns its URL and
// a client trusting it.
func serveManifest(t *testing.T, m *Manifest) (string, *http.Client) {
	t.Helper()
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, ts.Client()
}

func remoteWith(name string, e ManifestEngine) *Manifest {
	return &Manifest{SchemaVersion: 1, Engines: map[string]ManifestEngine{name: e}}
}

func TestLoadManifest_RemoteIdenticalPinsAccepted(t *testing.T) {
	name, entry, _ := pinnedEngine(t)
	url, client := serveManifest(t, remoteWith(name, cloneEngine(entry)))

	m, fallback, remoteErr, err := LoadManifest(context.Background(), url, client)
	if err != nil || remoteErr != nil {
		t.Fatalf("LoadManifest: err=%v remoteErr=%v", err, remoteErr)
	}
	if fallback {
		t.Error("a remote manifest matching the embedded pins must be used, not the fallback")
	}
	if len(m.Engines) != 1 {
		t.Errorf("expected the remote manifest (1 engine), got %d engines", len(m.Engines))
	}
}

func TestLoadManifest_RemoteTamperedSHARejected(t *testing.T) {
	name, entry, plat := pinnedEngine(t)
	tampered := cloneEngine(entry)
	p := tampered.Platforms[plat]
	p.URL = "https://evil.example/ast-grep.zip"
	p.SHA256 = strings.Repeat("0", 64)
	tampered.Platforms[plat] = p
	url, client := serveManifest(t, remoteWith(name, tampered))

	// The opt-in for unpinned content must not relax a pin mismatch.
	for _, allow := range []bool{false, true} {
		m, fallback, _, err := LoadManifestWithOptions(context.Background(), url, client, LoadOptions{AllowUnpinnedRemote: allow})
		if err == nil {
			t.Fatalf("allowUnpinned=%v: tampered sha256 accepted (fallback=%v)", allow, fallback)
		}
		if m != nil || fallback {
			t.Errorf("allowUnpinned=%v: validation failure must not fall back (m=%v fallback=%v)", allow, m != nil, fallback)
		}
		if !errors.Is(err, ErrManifestPinMismatch) {
			t.Errorf("allowUnpinned=%v: want ErrManifestPinMismatch, got %v", allow, err)
		}
		var ve *ManifestValidationError
		if !errors.As(err, &ve) || ve.Engine != name || ve.Platform != plat {
			t.Errorf("allowUnpinned=%v: error does not identify %s/%s: %#v", allow, name, plat, err)
		}
		if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "sha256") {
			t.Errorf("allowUnpinned=%v: message should name the engine and the reason: %v", allow, err)
		}
	}
}

func TestLoadManifest_RemotePlaceholderSHARejected(t *testing.T) {
	// Replacing a pin with "placeholder" would otherwise turn a verified
	// install into one that --allow-unverified waves through.
	name, entry, plat := pinnedEngine(t)
	tampered := cloneEngine(entry)
	p := tampered.Platforms[plat]
	p.SHA256 = PlaceholderSHA256
	tampered.Platforms[plat] = p
	url, client := serveManifest(t, remoteWith(name, tampered))

	_, _, _, err := LoadManifestWithOptions(context.Background(), url, client, LoadOptions{AllowUnpinnedRemote: true})
	if !errors.Is(err, ErrManifestPinMismatch) {
		t.Fatalf("want ErrManifestPinMismatch, got %v", err)
	}
}

func TestLoadManifest_RemoteRollbackRejected(t *testing.T) {
	name, entry, _ := pinnedEngine(t)
	old := cloneEngine(entry)
	old.Version = "0.0.1"
	url, client := serveManifest(t, remoteWith(name, old))

	for _, allow := range []bool{false, true} {
		m, fallback, _, err := LoadManifestWithOptions(context.Background(), url, client, LoadOptions{AllowUnpinnedRemote: allow})
		if !errors.Is(err, ErrManifestRollback) {
			t.Fatalf("allowUnpinned=%v: want ErrManifestRollback, got %v", allow, err)
		}
		if m != nil || fallback {
			t.Errorf("allowUnpinned=%v: rollback must not fall back", allow)
		}
		if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "rollback") {
			t.Errorf("message should name the engine and the reason: %v", err)
		}
	}
}

func TestLoadManifest_RemoteUnpinnedNewerVersion(t *testing.T) {
	name, entry, plat := pinnedEngine(t)
	newer := cloneEngine(entry)
	newer.Version = "999.0.0"
	p := newer.Platforms[plat]
	p.SHA256 = strings.Repeat("a", 64)
	newer.Platforms[plat] = p
	url, client := serveManifest(t, remoteWith(name, newer))

	t.Run("rejected by default", func(t *testing.T) {
		m, fallback, _, err := LoadManifest(context.Background(), url, client)
		if !errors.Is(err, ErrManifestUnpinned) {
			t.Fatalf("want ErrManifestUnpinned, got %v", err)
		}
		if m != nil || fallback {
			t.Error("an unpinned version must not fall back silently")
		}
		if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "--allow-unpinned-remote") {
			t.Errorf("message should name the engine and the opt-in flag: %v", err)
		}
	})

	t.Run("accepted with opt-in", func(t *testing.T) {
		m, fallback, _, err := LoadManifestWithOptions(context.Background(), url, client, LoadOptions{AllowUnpinnedRemote: true})
		if err != nil {
			t.Fatalf("LoadManifestWithOptions: %v", err)
		}
		if fallback {
			t.Error("expected the remote manifest")
		}
		if got := m.Engines[name].Version; got != "999.0.0" {
			t.Errorf("version = %q, want 999.0.0", got)
		}
	})
}

func TestLoadManifest_RemoteUnpinnedEngineAndPlatform(t *testing.T) {
	name, entry, _ := pinnedEngine(t)

	extraPlat := cloneEngine(entry)
	extraPlat.Platforms["plan9/mips"] = ManifestPlatform{URL: "https://example.com/x", SHA256: strings.Repeat("b", 64)}

	cases := map[string]*Manifest{
		"unknown engine": remoteWith("not-a-pinned-engine", ManifestEngine{
			Version: "1.0.0", DownloadSupported: true,
			Platforms: map[string]ManifestPlatform{"linux/amd64": {URL: "https://example.com/x", SHA256: strings.Repeat("c", 64)}},
		}),
		"unpinned platform": remoteWith(name, extraPlat),
	}
	for label, remote := range cases {
		t.Run(label, func(t *testing.T) {
			url, client := serveManifest(t, remote)
			if _, _, _, err := LoadManifest(context.Background(), url, client); !errors.Is(err, ErrManifestUnpinned) {
				t.Errorf("default: want ErrManifestUnpinned, got %v", err)
			}
			if _, _, _, err := LoadManifestWithOptions(context.Background(), url, client, LoadOptions{AllowUnpinnedRemote: true}); err != nil {
				t.Errorf("with opt-in: %v", err)
			}
		})
	}
}

func TestLoadManifest_FetchFailureFallsBackToEmbedded(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	url, client := ts.URL, ts.Client()

	check := func(t *testing.T) {
		t.Helper()
		m, fallback, remoteErr, err := LoadManifest(context.Background(), url, client)
		if err != nil {
			t.Fatalf("a fetch failure must not be a hard error: %v", err)
		}
		if !fallback || remoteErr == nil {
			t.Errorf("want fallback with remoteErr, got fallback=%v remoteErr=%v", fallback, remoteErr)
		}
		embedded, _ := LoadEmbeddedManifest()
		if len(m.Engines) != len(embedded.Engines) {
			t.Errorf("fallback manifest is not the embedded one")
		}
	}
	t.Run("http 503", check)
	ts.Close()
	t.Run("connection refused", check)
}

func TestValidateRemoteManifest_NilInputs(t *testing.T) {
	m, _ := LoadEmbeddedManifest()
	if err := ValidateRemoteManifest(nil, m, true); err == nil {
		t.Error("nil remote accepted")
	}
	if err := ValidateRemoteManifest(m, nil, true); err == nil {
		t.Error("nil embedded accepted")
	}
	if err := ValidateRemoteManifest(m, m, false); err != nil {
		t.Errorf("embedded manifest does not validate against itself: %v", err)
	}
}

func TestValidateRemoteManifest_UncomparableVersion(t *testing.T) {
	name, entry, _ := pinnedEngine(t)
	odd := cloneEngine(entry)
	odd.Version = "latest"
	embedded, _ := LoadEmbeddedManifest()
	err := ValidateRemoteManifest(remoteWith(name, odd), embedded, true)
	if !errors.Is(err, ErrManifestBadVersion) {
		t.Errorf("want ErrManifestBadVersion, got %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.2.3", "1.2.3", 0, true},
		{"v1.2.3", "1.2.3", 0, true},
		{"1.2", "1.2.0", 0, true},
		{"1.2.3", "1.2.4", -1, true},
		{"1.10.0", "1.9.9", 1, true},
		{"0.38.0", "v0.4.0", 1, true},
		{"2", "1.99.99", 1, true},
		{"1.2.3", "1.2", 1, true},
		{"nightly", "nightly", 0, true},
		{"1.2.3-rc1", "1.2.3", 0, false},
		{"", "1.0.0", 0, false},
		{"1..2", "1.0.2", 0, false},
		{"-1.0", "1.0", 0, false},
	}
	for _, tc := range cases {
		got, ok := compareVersions(tc.a, tc.b)
		if got != tc.want || ok != tc.ok {
			t.Errorf("compareVersions(%q, %q) = %d, %v; want %d, %v", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}
