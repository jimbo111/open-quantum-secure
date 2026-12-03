package gobinary

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// A Go binary that links public-key crypto reports its toolchain as the
// "stdlib" dependency, so library PQC readiness can be judged for it.
func TestScan_ReportsToolchainAsDependency(t *testing.T) {
	bin := goBuild(t, asymProg, "app", nil, "GOOS=linux", "GOARCH=amd64")
	fds, err := Scan(context.Background(), bin)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var dep *findings.UnifiedFinding
	for i := range fds {
		if fds[i].Dependency != nil && fds[i].Dependency.Library == "stdlib" {
			if dep != nil {
				t.Fatal("toolchain reported twice")
			}
			dep = &fds[i]
		}
	}
	if dep == nil {
		t.Fatal("no stdlib dependency finding")
	}
	want := strings.TrimPrefix(runtime.Version(), "go")
	if i := strings.IndexAny(want, " -+"); i >= 0 {
		want = want[:i]
	}
	if !strings.HasPrefix(want, dep.Dependency.Version) && dep.Dependency.Version != want {
		t.Errorf("version = %q, want the build toolchain %q", dep.Dependency.Version, want)
	}
	if dep.RawIdentifier != "pkg:golang/stdlib@"+dep.Dependency.Version {
		t.Errorf("RawIdentifier = %q", dep.RawIdentifier)
	}
	if dep.AlgorithmSource != findings.AlgSourceLibraryDefault || dep.Location.ArtifactType != "go-binary" || dep.Algorithm != nil {
		t.Errorf("unexpected finding: %+v", dep)
	}
}

// A binary without reportable crypto gets no toolchain dependency either.
func TestScan_NoToolchainDependencyWithoutCrypto(t *testing.T) {
	bin := buildTestBinary(t)
	fds, err := Scan(context.Background(), bin)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	other, toolchain := 0, 0
	for _, f := range fds {
		if f.Dependency != nil && f.Dependency.Library == "stdlib" {
			toolchain++
		} else {
			other++
		}
	}
	if other == 0 && toolchain != 0 {
		t.Errorf("toolchain reported for a binary with no crypto finding")
	}
}

func TestGoToolchainRE(t *testing.T) {
	for in, want := range map[string]string{
		"go1.25.0":            "1.25.0",
		"go1.24rc1":           "1.24",
		"devel go1.26-abcdef": "1.26",
		"go1.23.12 X:boring":  "1.23.12",
	} {
		m := goToolchainRE.FindStringSubmatch(in)
		if m == nil || m[1] != want {
			t.Errorf("%q -> %v, want %q", in, m, want)
		}
	}
	if goToolchainRE.MatchString("unknown") {
		t.Error("no version must not match")
	}
}
