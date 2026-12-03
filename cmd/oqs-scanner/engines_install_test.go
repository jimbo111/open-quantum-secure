package main

import (
	"bytes"
	"strings"
	"testing"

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
