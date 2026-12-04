package suppress

import (
	"os"
	"path/filepath"
	"testing"
)

// A directive that trails code covers that line only; a directive alone on
// its line covers its own line and the next one.
func TestIsSuppressed_TrailingDirectiveDoesNotCoverNextLine(t *testing.T) {
	cases := []struct {
		name, file, content string
	}{
		{"python", "a.py", "x = rsa.generate()  # oqs:ignore\ny = rsa.generate()\n# oqs:ignore\nz = rsa.generate()\nw = rsa.generate()\n"},
		{"go", "a.go", "x := rsa.GenerateKey()  // oqs:ignore\ny := rsa.GenerateKey()\n\t// oqs:ignore\nz := rsa.GenerateKey()\nw := rsa.GenerateKey()\n"},
		{"js", "a.js", "const x = gen('rsa'); // oqs:ignore\nconst y = gen('rsa');\n/* oqs:ignore */\nconst z = gen('rsa');\nconst w = gen('rsa');\n"},
		{"java", "A.java", "KeyPairGenerator.getInstance(\"RSA\"); /* oqs:ignore */\nKeyPairGenerator.getInstance(\"RSA\");\n    // oqs:ignore[RSA] -- legacy\nKeyPairGenerator.getInstance(\"RSA\");\nKeyPairGenerator.getInstance(\"RSA\");\n"},
		{"string-then-comment", "b.py", "\"rsa\"  # oqs:ignore\ny = rsa.generate()\n# oqs:ignore\nz = 1\nw = 2\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.file)
			if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			s, err := NewScanner(dir)
			if err != nil {
				t.Fatal(err)
			}
			want := map[int]bool{
				1: true,  // trailing directive: its own line
				2: false, // ...but not the line after
				3: true,  // standalone directive line
				4: true,  // line after a standalone directive
				5: false,
			}
			for line, w := range want {
				if got := s.IsSuppressed(path, line, "RSA"); got != w {
					t.Errorf("line %d: IsSuppressed = %v, want %v", line, got, w)
				}
			}
		})
	}
}
