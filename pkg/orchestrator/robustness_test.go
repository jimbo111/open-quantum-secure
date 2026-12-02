package orchestrator

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Constant resolution now parses only the files that hold a finding without
// a key size. It must still backfill from a constant declared in that file.
func TestPipeline_KeySizeBackfilledFromSameFileConstant(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"crypto/enc.go":  "package crypto\n\nconst KeySize = 256\n\nfunc enc() {}\n",
		"other/noise.go": "package other\n\nconst KeySize = 128\n",
	})
	target := filepath.Join(dir, "crypto", "enc.go")
	eng := &mockEngine{name: "cipherscope", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{
			{Location: loc(target, 5), Algorithm: alg("AES", "", 0), Confidence: findings.ConfidenceMedium,
				SourceEngine: "cipherscope", RawIdentifier: "AES"},
			{Location: findings.Location{File: "(tls-probe)/h:443#kex"}, Algorithm: alg("X25519", "key-agree", 0),
				SourceEngine: "cipherscope"},
		}}
	got, err := New(eng).Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatal(err)
	}
	var aes *findings.UnifiedFinding
	for i := range got {
		if got[i].Location.File == target {
			aes = &got[i]
		}
	}
	if aes == nil {
		t.Fatalf("AES finding missing from %d results", len(got))
	}
	if aes.Algorithm.KeySize != 256 {
		t.Errorf("KeySize = %d, want 256 backfilled from the file's constant", aes.Algorithm.KeySize)
	}
}

func TestFilesNeedingKeySize(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: loc("/r/b.go", 1), Algorithm: alg("AES", "", 0)},
		{Location: loc("/r/a.go", 1), Algorithm: alg("AES", "", 0)},
		{Location: loc("/r/a.go", 9), Algorithm: alg("RSA", "", 0)},
		{Location: loc("/r/sized.go", 1), Algorithm: alg("AES", "", 256)},
		{Location: loc("/r/dep.go", 1), Dependency: &findings.Dependency{Library: "x"}},
		{Location: loc("(ssh-probe)/h:22#kex", 0), Algorithm: alg("X25519", "", 0)},
		{Location: findings.Location{File: "/r/a.jar", InnerPath: "A.class"}, Algorithm: alg("RSA", "", 0)},
	}
	got := filesNeedingKeySize(ff)
	if len(got) != 2 || got[0] != "/r/a.go" || got[1] != "/r/b.go" {
		t.Errorf("filesNeedingKeySize = %v, want [/r/a.go /r/b.go]", got)
	}
	if got := filesNeedingKeySize(ff[3:5]); len(got) != 0 {
		t.Errorf("nothing needs a key size, got %v", got)
	}
}
