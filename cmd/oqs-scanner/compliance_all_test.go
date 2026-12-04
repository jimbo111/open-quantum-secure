package main

// compliance_all_test.go — regression test for ultrareview bug_007.
//
// Before the fix: validateComplianceFlags whitelisted "all" but nothing
// expanded it into the registered framework IDs. evaluateCompliance then
// failed post-scan with "unsupported standard \"all\"", wasting the whole
// scan on TLS/SSH probes that had already run.
//
// After: expandComplianceAll is called before validateComplianceFlags, so
// "all" becomes the current compliance.SupportedIDs() slice.

import (
	"reflect"
	"sort"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/compliance"
)

func TestExpandComplianceAll_ExpandsSentinel(t *testing.T) {
	expanded := expandComplianceAll([]string{"all"})
	want := compliance.SupportedIDs()
	sort.Strings(expanded)
	sort.Strings(want)
	if !reflect.DeepEqual(expanded, want) {
		t.Errorf("expandComplianceAll([\"all\"]) = %v, want %v", expanded, want)
	}
}

// TestExpandComplianceAll_CoversEveryFrameworkOnce pins the set "all" expands
// to: the eleven shipped frameworks, each once. Aliases (pci-dss-4.0.1) resolve
// for validation but must not make a framework run twice.
func TestExpandComplianceAll_CoversEveryFrameworkOnce(t *testing.T) {
	expanded := expandComplianceAll([]string{"all"})
	want := []string{
		"anssi-guide-pqc", "asd-ism", "bsi-tr-02102", "canada-cccs", "cnsa-2.0",
		"eu-pqc-roadmap", "ncsc-uk", "nist-ir-8547", "nsa-pqc-immediate-actions",
		"pci-dss-4.0", "us-eo-14412",
	}
	sort.Strings(expanded)
	if !reflect.DeepEqual(expanded, want) {
		t.Errorf("expandComplianceAll([\"all\"]) = %v, want %v", expanded, want)
	}
	if err := validateComplianceFlags([]string{"pci-dss-4.0.1", "eu-pqc-roadmap", "canada-cccs", "us-federal", "omb-m-26-15", "nsa-pqc-actions"}); err != nil {
		t.Errorf("alias and new framework IDs should validate, got %v", err)
	}
}

func TestExpandComplianceAll_NoSentinel(t *testing.T) {
	in := []string{"cnsa-2.0", "pci-dss-4.0"}
	out := expandComplianceAll(in)
	if !reflect.DeepEqual(out, in) {
		t.Errorf("expandComplianceAll(%v) = %v, want unchanged", in, out)
	}
}

func TestExpandComplianceAll_MixedDedup(t *testing.T) {
	// "all" + an explicit cnsa-2.0 → dedup to one cnsa-2.0 entry.
	out := expandComplianceAll([]string{"all", "cnsa-2.0"})
	seen := make(map[string]int, len(out))
	for _, id := range out {
		seen[id]++
	}
	if seen["cnsa-2.0"] != 1 {
		t.Errorf("cnsa-2.0 appeared %d times after dedup, want 1. Full: %v", seen["cnsa-2.0"], out)
	}
}

func TestExpandComplianceAll_EmptyAndNil(t *testing.T) {
	if out := expandComplianceAll(nil); len(out) != 0 {
		t.Errorf("expandComplianceAll(nil) = %v, want empty", out)
	}
	if out := expandComplianceAll([]string{}); len(out) != 0 {
		t.Errorf("expandComplianceAll([]) = %v, want empty", out)
	}
}

// TestValidateComplianceFlags_AllFailsWithoutExpansion asserts that the
// validator now rejects raw "all" (since expansion is meant to happen first).
// If a future refactor re-introduces the whitelist shortcut without doing
// the expansion, this test fires.
func TestValidateComplianceFlags_AllFailsWithoutExpansion(t *testing.T) {
	err := validateComplianceFlags([]string{"all"})
	if err == nil {
		t.Error("validateComplianceFlags([\"all\"]) returned nil — \"all\" must be expanded before validation, never whitelisted through")
	}
}

// TestExpandComplianceAll_AliasDedup: an alias names the same framework as its
// canonical ID, so listing both (or "all" plus the alias) must evaluate and
// report that framework once, not twice.
func TestExpandComplianceAll_AliasDedup(t *testing.T) {
	for _, in := range [][]string{
		{"all", "pci-dss-4.0.1"},
		{"pci-dss-4.0", "pci-dss-4.0.1"},
		{"pci-dss-4.0.1", "pci-dss-4.0"},
	} {
		out := expandComplianceAll(in)
		n := 0
		for _, id := range out {
			if fw, ok := compliance.Get(id); ok && fw.ID() == "pci-dss-4.0" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("expandComplianceAll(%v) = %v: PCI DSS appears %d times, want 1", in, out, n)
		}
	}
	// An alias on its own is kept as typed.
	if out := expandComplianceAll([]string{"pci-dss-4.0.1"}); !reflect.DeepEqual(out, []string{"pci-dss-4.0.1"}) {
		t.Errorf("expandComplianceAll([pci-dss-4.0.1]) = %v, want unchanged", out)
	}
}
