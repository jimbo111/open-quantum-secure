package findings

import "testing"

// Package-level dependencies are keyed on the PURL identity, not the file the
// reporting engine happened to attribute them to.
func TestDedupeKey_DependencyPURL(t *testing.T) {
	dep := func(file, raw string) *UnifiedFinding {
		return &UnifiedFinding{
			Location:      Location{File: file},
			Dependency:    &Dependency{Library: "x"},
			RawIdentifier: raw,
		}
	}
	tests := []struct {
		name string
		f    *UnifiedFinding
		want string
	}{
		{"maven", dep("/repo", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"), "dep|maven|org.bouncycastle/bcprov-jdk18on@1.78"},
		{"qualifiers dropped", dep("/repo/pom.xml", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar#sub"), "dep|maven|org.bouncycastle/bcprov-jdk18on@1.78"},
		{"npm scope encoded", dep("/repo", "pkg:npm/%40noble/curves@1.4.0"), "dep|npm|@noble/curves@1.4.0"},
		{"npm scope plain", dep("/repo", "pkg:npm/@noble/curves@1.4.0"), "dep|npm|@noble/curves@1.4.0"},
		{"pypi case and underscore", dep("/repo", "pkg:pypi/PyNaCl_x@1.5.0"), "dep|pypi|pynacl-x@1.5.0"},
		{"no version", dep("/repo", "pkg:golang/golang.org/x/crypto"), "dep|golang|golang.org/x/crypto"},
		{"not a purl", dep("/repo", "openssl@3.0"), "/repo|dep|x"},
		{"malformed purl", dep("/repo", "pkg:npm"), "/repo|dep|x"},
	}
	for _, tt := range tests {
		if got := tt.f.DedupeKey(); got != tt.want {
			t.Errorf("%s: DedupeKey() = %q, want %q", tt.name, got, tt.want)
		}
	}

	// Inside a binary artifact the artifact stays part of the identity: the
	// same library bundled in two jars is two findings.
	jar := dep("/repo/a.jar", "pkg:maven/g/a@1")
	jar.Location.ArtifactType = "jar"
	if got, want := jar.DedupeKey(), "/repo/a.jar|dep|x"; got != want {
		t.Errorf("artifact dependency: DedupeKey() = %q, want %q", got, want)
	}
}
