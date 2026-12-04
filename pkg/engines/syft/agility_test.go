package syft

import "testing"

// syft and cdxgen components often carry the version only in the PURL; the
// dependency must still get it so PQC readiness can be checked.
func TestNormalize_VersionFromPURL(t *testing.T) {
	ff := normalize(rawBOM{Components: []rawComponent{
		{Type: "library", Name: "bcprov-jdk18on", PURL: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar"},
		{Type: "library", Name: "openssl", Version: "3.0.13", PURL: "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?arch=amd64"},
		{Type: "library", Name: "left-pad"},
	}}, "/repo")
	if len(ff) != 3 {
		t.Fatalf("got %d findings", len(ff))
	}
	for i, want := range []string{"1.78", "3.0.13", ""} {
		if got := ff[i].Dependency.Version; got != want {
			t.Errorf("component %d: version %q, want %q", i, got, want)
		}
	}
}
