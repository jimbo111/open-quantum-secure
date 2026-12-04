package cdxgen

import "testing"

func TestNormalize_VersionFromPURL(t *testing.T) {
	f := normalize(rawComponent{Type: "library", Name: "bcprov-jdk18on", Group: "org.bouncycastle",
		PURL: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar"}, "/repo")
	if f.Dependency == nil || f.Dependency.Version != "1.78" {
		t.Errorf("version from PURL: %+v", f.Dependency)
	}
	f = normalize(rawComponent{Type: "library", Name: "node-forge", Version: "1.3.1", PURL: "pkg:npm/node-forge@1.3.0"}, "/repo")
	if f.Dependency.Version != "1.3.1" {
		t.Errorf("an explicit version wins over the PURL, got %q", f.Dependency.Version)
	}
}
