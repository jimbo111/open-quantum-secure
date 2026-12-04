package findings

import "testing"

func TestMoreSpecificAlgSource(t *testing.T) {
	order := []string{"", AlgSourceUnknown, AlgSourceLibraryDefault, AlgSourceNegotiated, AlgSourceConfig, AlgSourceVariable, AlgSourceHardcoded}
	for i, lo := range order {
		for _, hi := range order[i:] {
			if got := MoreSpecificAlgSource(lo, hi); got != hi {
				t.Errorf("MoreSpecificAlgSource(%q, %q) = %q, want %q", lo, hi, got, hi)
			}
			if got := MoreSpecificAlgSource(hi, lo); got != hi {
				t.Errorf("MoreSpecificAlgSource(%q, %q) = %q, want %q", hi, lo, got, hi)
			}
		}
	}
}

func TestIsAgilityNote(t *testing.T) {
	note := UnifiedFinding{RawIdentifier: AgilityNoteNoHybridKex + "ssl_ecdh_curve=X25519"}
	if !note.IsAgilityNote() {
		t.Error("a note without algorithm must be recognised")
	}
	withAlg := note
	withAlg.Algorithm = &Algorithm{Name: "X25519"}
	if withAlg.IsAgilityNote() {
		t.Error("a finding with an algorithm is an asset, not a note")
	}
	plain := UnifiedFinding{RawIdentifier: "crypto-java-signature"}
	if plain.IsAgilityNote() || plain.IsCodeTLSPin() {
		t.Error("an ordinary algorithm-less finding is neither a note nor a TLS pin")
	}
	pin := UnifiedFinding{RawIdentifier: RuleGoTLSMaxVersion}
	if !pin.IsCodeTLSPin() {
		t.Error("the Go MaxVersion rule must be recognised as a TLS pin")
	}
}

func TestAlgorithmSourceNotInDedupeKey(t *testing.T) {
	a := UnifiedFinding{Location: Location{File: "a.go", Line: 3}, Algorithm: &Algorithm{Name: "RSA"}, AlgorithmSource: AlgSourceHardcoded}
	b := a
	b.AlgorithmSource = AlgSourceVariable
	if a.DedupeKey() != b.DedupeKey() {
		t.Error("AlgorithmSource must not take part in DedupeKey")
	}
	d1 := UnifiedFinding{Location: Location{File: "pom.xml"}, Dependency: &Dependency{Library: "bcprov", Version: "1.78"}}
	d2 := d1.Clone()
	d2.Dependency.PQCReady = "no"
	d2.Dependency.PQCMinVersion = "1.79"
	if d1.DedupeKey() != d2.DedupeKey() {
		t.Error("PQC readiness must not take part in DedupeKey")
	}
	if d1.Dependency.PQCReady != "" {
		t.Error("Clone must deep-copy Dependency")
	}
}
