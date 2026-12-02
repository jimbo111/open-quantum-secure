package main

import (
	"reflect"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// applyNoConfigSuppressionPolicy must never panic, and must set the field
// exactly when ScanOptions has it (it arrives with work item X2).
func TestApplyNoConfigSuppressionPolicy(t *testing.T) {
	var opts engines.ScanOptions
	applied := applyNoConfigSuppressionPolicy(&opts, true)
	f := reflect.ValueOf(&opts).Elem().FieldByName("IgnoreRepoSuppressions")
	if f.IsValid() != applied {
		t.Fatalf("applied=%v but field present=%v", applied, f.IsValid())
	}
	if !applied {
		return
	}
	if !f.Bool() {
		t.Error("IgnoreRepoSuppressions not set under --no-config")
	}
	applyNoConfigSuppressionPolicy(&opts, false)
	if f.Bool() {
		t.Error("IgnoreRepoSuppressions left set without --no-config")
	}
}
