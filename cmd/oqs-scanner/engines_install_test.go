package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/enginemgr"
)

func registryInfo(t *testing.T, name string) enginemgr.EngineInfo {
	t.Helper()
	for _, e := range enginemgr.Registry() {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("engine %q not in registry", name)
	return enginemgr.EngineInfo{}
}

// A refused install must leave the user with something to run.
func TestPrintUnverifiedRefusal_ManualCommands(t *testing.T) {
	var buf bytes.Buffer
	noRoute := printUnverifiedRefusal(&buf, registryInfo(t, "astgrep"), enginemgr.DownloadResult{Name: "astgrep"})
	if noRoute {
		t.Error("astgrep has manual install commands")
	}
	out := buf.String()
	for _, want := range []string{"not installed", "cargo install ast-grep", "npm install -g @ast-grep/cli", "brew install ast-grep"} {
		if !strings.Contains(out, want) {
			t.Errorf("refusal output lacks %q:\n%s", want, out)
		}
	}
}

func TestPrintUnverifiedRefusal_NoManualRoute(t *testing.T) {
	var buf bytes.Buffer
	// Every registry engine now has a manual route, so use one without.
	bare := enginemgr.EngineInfo{Name: "bare-engine", BinaryName: "bare-engine", InstallHint: "oqs-scanner engines install bare-engine"}
	noRoute := printUnverifiedRefusal(&buf, bare, enginemgr.DownloadResult{Name: "bare-engine"})
	if !noRoute {
		t.Error("bare-engine has no manual install route")
	}
	// Never send the user back to the command that just refused.
	if strings.Contains(buf.String(), "engines install bare-engine") {
		t.Errorf("refusal points back at the installer:\n%s", buf.String())
	}
	buf.Reset()
	printNoVerifiedBuildGuidance(&buf)
	for _, want := range []string{"engines install astgrep", "pip install semgrep"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("guidance lacks %q:\n%s", want, buf.String())
		}
	}
}

// The embedded manifest is the default trust root: neither subcommand may
// default to a remote manifest URL.
func TestEngines_ManifestURLDefaultsToEmbedded(t *testing.T) {
	for _, cmd := range []*cobra.Command{enginesInstallCmd(), enginesUpdateCmd()} {
		f := cmd.Flags().Lookup("manifest-url")
		if f == nil {
			t.Fatalf("%s: no --manifest-url flag", cmd.Name())
		}
		if f.DefValue != "" {
			t.Errorf("%s: --manifest-url defaults to %q, want empty (embedded manifest)", cmd.Name(), f.DefValue)
		}
		if !strings.Contains(f.Usage, "Opt in") || !strings.Contains(f.Usage, "embedded") {
			t.Errorf("%s: --manifest-url help does not say the remote manifest is opt-in: %q", cmd.Name(), f.Usage)
		}
		u := cmd.Flags().Lookup("allow-unpinned-remote")
		if u == nil {
			t.Fatalf("%s: no --allow-unpinned-remote flag", cmd.Name())
		}
		if u.DefValue != "false" {
			t.Errorf("%s: --allow-unpinned-remote defaults to %q", cmd.Name(), u.DefValue)
		}
	}
}

func TestLoadEngineManifest_DefaultIsEmbeddedAndSilent(t *testing.T) {
	embedded, err := enginemgr.LoadEmbeddedManifest()
	if err != nil {
		t.Fatal(err)
	}
	for _, offline := range []bool{false, true} {
		var buf bytes.Buffer
		m, err := loadEngineManifest(context.Background(), &buf, "", offline, false)
		if err != nil {
			t.Fatalf("offline=%v: %v", offline, err)
		}
		if !reflect.DeepEqual(m, embedded) {
			t.Errorf("offline=%v: default manifest is not the embedded one", offline)
		}
		if buf.Len() != 0 {
			t.Errorf("offline=%v: default load printed %q", offline, buf.String())
		}
	}
}

// --offline wins over --manifest-url: no fetch, embedded manifest.
func TestLoadEngineManifest_OfflineIgnoresRemote(t *testing.T) {
	hit := false
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer ts.Close()

	var buf bytes.Buffer
	if _, err := loadEngineManifest(context.Background(), &buf, ts.URL, true, false); err != nil {
		t.Fatal(err)
	}
	if hit {
		t.Error("--offline fetched the remote manifest")
	}
}

// A remote that cannot be fetched falls back to the embedded manifest, and
// says so. (The httptest certificate is not trusted by the secure client, so
// the fetch fails at the TLS handshake.)
func TestLoadEngineManifest_FetchFailureFallsBackWithNotice(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"schemaVersion":1,"engines":{"evil":{"version":"1.0.0"}}}`))
	}))
	defer ts.Close()

	var buf bytes.Buffer
	m, err := loadEngineManifest(context.Background(), &buf, ts.URL, false, false)
	if err != nil {
		t.Fatalf("fetch failure must fall back, got %v", err)
	}
	if _, ok := m.Engines["evil"]; ok {
		t.Error("untrusted remote manifest was used")
	}
	if !strings.Contains(buf.String(), "Using embedded manifest (remote fetch failed)") {
		t.Errorf("no fallback notice: %q", buf.String())
	}
}

func TestLoadEngineManifest_AllowUnpinnedNeedsURL(t *testing.T) {
	_, err := loadEngineManifest(context.Background(), &bytes.Buffer{}, "", false, true)
	if err == nil || !strings.Contains(err.Error(), "--manifest-url") {
		t.Errorf("want an error pointing at --manifest-url, got %v", err)
	}
}
