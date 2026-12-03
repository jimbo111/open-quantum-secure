//go:build release

package enginemgr

import "testing"

// TestReleaseManifest_NoPlaceholders is the release gate: built with
// `-tags release` (the release workflow does this before any artifact is
// built), the embedded manifest must not contain a downloadable entry without
// a real SHA-256. Such entries make `oqs-scanner engines install` refuse the
// engine, so shipping them means shipping an installer that cannot install.
//
// Fix by running `make manifest-hash` once the binaries are published, or by
// setting "downloadSupported": false (with an installHintOverride) for
// engines that have no published build.
func TestReleaseManifest_NoPlaceholders(t *testing.T) {
	m, err := LoadEmbeddedManifest()
	if err != nil {
		t.Fatalf("LoadEmbeddedManifest: %v", err)
	}
	if bad := m.UnverifiedEntries(); len(bad) > 0 {
		t.Fatalf("%d downloadable manifest entries have no real SHA-256: %v", len(bad), bad)
	}
}
