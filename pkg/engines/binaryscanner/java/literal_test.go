package java

import (
	"bytes"
	"testing"
)

// A field named "seed", a method named "md5" and a class named Sha2Engine
// are Utf8 constant-pool entries, but they are identifiers, not algorithm
// strings. Only the string literal "AES/GCM/NoPadding" is evidence.
func TestParseClassFile_OnlyStringLiteralsClassified(t *testing.T) {
	data := buildMinimalClass(61, 9, func(b *classFileBuilder) {
		b.writeUtf8("seed")              // 1: field name
		b.writeUtf8("[B")                // 2: field descriptor
		b.writeNameAndType(1, 2)         // 3
		b.writeUtf8("md5")               // 4: method name
		b.writeUtf8("SHA256")            // 5: unreferenced Utf8 (e.g. an enum constant name)
		b.writeUtf8("AES/GCM/NoPadding") // 6: literal text
		b.writeString(6)                 // 7: the literal
		b.writeString(6)                 // 8: same literal referenced twice
	})

	ev, err := ParseClassFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("ParseClassFile: %v", err)
	}
	if len(ev.AlgorithmStrings) != 1 || ev.AlgorithmStrings[0].Value != "AES/GCM/NoPadding" {
		t.Fatalf("AlgorithmStrings = %+v, want exactly AES/GCM/NoPadding", ev.AlgorithmStrings)
	}
	if ev.AlgorithmStrings[0].Source != "constant-pool-string" {
		t.Errorf("Source = %q, want constant-pool-string", ev.AlgorithmStrings[0].Source)
	}
}

// A CONSTANT_String whose index is out of range or points at a non-Utf8
// entry must be ignored, not crash.
func TestParseClassFile_StringLiteralBadIndex(t *testing.T) {
	data := buildMinimalClass(61, 5, func(b *classFileBuilder) {
		b.writeUtf8("AES") // 1
		b.writeString(200) // 2: out of range
		b.writeString(2)   // 3: points at a String, not a Utf8
		b.writeString(0)   // 4: slot 0 is unused
	})
	ev, err := ParseClassFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("ParseClassFile: %v", err)
	}
	if len(ev.AlgorithmStrings) != 0 {
		t.Errorf("AlgorithmStrings = %+v, want none", ev.AlgorithmStrings)
	}
}

func TestClassifyAlgorithmString_AmbiguousWordsAndHashNames(t *testing.T) {
	tests := []struct {
		input     string
		wantNil   bool
		name      string
		primitive string
	}{
		// Everyday words that are also cipher names: canonical spelling only.
		{input: "seed", wantNil: true},
		{input: "Seed", wantNil: true},
		{input: "idea", wantNil: true},
		{input: "aria", wantNil: true},
		{input: "lea", wantNil: true},
		{input: "SEED", name: "SEED", primitive: "symmetric"},
		{input: "ARIA", name: "ARIA", primitive: "symmetric"},
		{input: "IDEA", name: "IDEA", primitive: "symmetric"},
		// Exact digest names.
		{input: "SHA-256", name: "SHA-256", primitive: "hash"},
		{input: "sha256", name: "sha256", primitive: "hash"},
		{input: "SHA-512/256", name: "SHA-512/256", primitive: "hash"},
		{input: "SHA3-384", name: "SHA3-384", primitive: "hash"},
		{input: "SHAKE256", name: "SHAKE256", primitive: "hash"},
		// Identifiers that merely start with a digest name.
		{input: "Sha2Engine", wantNil: true},
		{input: "SHA2Digest", wantNil: true},
		{input: "SHA-", wantNil: true},
		{input: "SHA3Something", wantNil: true},
		// Hash-based signature parameter sets.
		{input: "sha2_128s", name: "SLH-DSA", primitive: "signature"},
		{input: "sha2_256f_robust", name: "SLH-DSA", primitive: "signature"},
		{input: "shake_192s_simple", name: "SLH-DSA", primitive: "signature"},
		{input: "shake_256f", name: "SLH-DSA", primitive: "signature"},
		{input: "sha256_n32_w2", name: "LMS", primitive: "signature"},
		{input: "sha256_n24_h10", name: "LMS", primitive: "signature"},
		{input: "sha2_128x", wantNil: true},
		{input: "shake_", wantNil: true},
	}
	for _, tc := range tests {
		got := classifyAlgorithmString(tc.input)
		if tc.wantNil {
			if got != nil {
				t.Errorf("classifyAlgorithmString(%q) = %+v, want nil", tc.input, got)
			}
			continue
		}
		if got == nil {
			t.Errorf("classifyAlgorithmString(%q) = nil, want %s/%s", tc.input, tc.name, tc.primitive)
			continue
		}
		if got.Name != tc.name || got.Primitive != tc.primitive {
			t.Errorf("classifyAlgorithmString(%q) = %s/%s, want %s/%s", tc.input, got.Name, got.Primitive, tc.name, tc.primitive)
		}
	}
}
