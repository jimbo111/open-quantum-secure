package cryptodeps

// Adversarial / cross-layer audit tests for the cryptodeps Tier 2 SBOM engine.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func writeFakeBin(t *testing.T, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	var p string
	if runtime.GOOS == "windows" {
		p = filepath.Join(dir, name+".bat")
		_ = os.WriteFile(p, []byte("@echo off\r\n"+body+"\r\n"), 0o755)
	} else {
		p = filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	return p
}

// oneDepJSON is a minimal cryptodeps 1.x document: one go.mod with one
// dependency that provides RSA.
const oneDepJSON = `{"projects":[{"manifest":"/p/go.mod","ecosystem":"go","dependencies":[{"dependency":{"name":"lib","version":"v1.0.0","ecosystem":"go","line":3},"analysis":{"crypto":[{"algorithm":"RSA","type":"encryption","reachability":"CONFIRMED"}]}}]}]}`

// TestAudit_CryptodepsStdoutExitNonZeroWithData — cryptodeps writes valid JSON
// and then exits 2 (analysis error on one manifest). Findings ARE returned
// alongside the error.
func TestAudit_CryptodepsStdoutExitNonZeroWithData(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := "cat <<'JSON'\n" + oneDepJSON + "\nJSON\nexit 2\n"
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Error("expected wait error when cryptodeps exits non-zero")
	}
	if len(res) != 2 {
		t.Fatalf("findings lost on non-zero exit: got %d, want 2", len(res))
	}
	if res[1].Algorithm == nil || res[1].Algorithm.Name != "RSA" {
		t.Errorf("expected RSA algorithm finding, got %+v", res[1].Algorithm)
	}
	if res[1].Reachable != findings.ReachableYes {
		t.Errorf("Reachable = %q", res[1].Reachable)
	}
}

// TestAudit_CryptodepsArgsMatchV1CLI records the arguments the adapter
// passes and rejects the pre-1.x flags the way the real binary does.
func TestAudit_CryptodepsArgsMatchV1CLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	target := t.TempDir()
	body := `
for a in "$@"; do
  case "$a" in
    --path|--output) echo "Error: unknown flag: $a" 1>&2; exit 2 ;;
  esac
done
[ "$1" = "analyze" ] || { echo "Error: unknown command" 1>&2; exit 2; }
last=""
for a in "$@"; do last="$a"; done
[ "$last" = "` + target + `" ] || { echo "Error: target not last: $last" 1>&2; exit 2; }
cat <<'JSON'
` + oneDepJSON + `
JSON
`
	e := &Engine{binaryPath: writeFakeBin(t, "cryptodeps", body)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: target})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res) != 2 {
		t.Errorf("got %d findings, want 2", len(res))
	}
}

// TestAudit_CryptodepsNoManifestIsNotAnError — a tree with no manifest makes
// cryptodeps exit 2 with this message. There is nothing to analyze; the scan
// must not report the engine as failed.
func TestAudit_CryptodepsNoManifestIsNotAnError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := `echo "Error: analysis failed: no supported manifest files found in /some/dir" 1>&2; exit 2`
	e := &Engine{binaryPath: writeFakeBin(t, "cryptodeps", body)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err != nil {
		t.Errorf("unexpected err: %v", err)
	}
	if len(res) != 0 {
		t.Errorf("expected no findings, got %d", len(res))
	}
}

// TestAudit_CryptodepsMalformedStdoutJSON — stdout produces garbage; return
// parse error without findings.
func TestAudit_CryptodepsMalformedStdoutJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := `printf 'not valid json'; exit 0`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	_, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Fatal("expected JSON parse error")
	}
	if !strings.Contains(err.Error(), "JSON parse") {
		t.Errorf("expected parse error, got %v", err)
	}
}

// TestAudit_CryptodepsEmptyStdoutExitZero — subprocess exits 0 with no output.
// Engine returns nil,nil.
func TestAudit_CryptodepsEmptyStdoutExitZero(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := `exit 0`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err != nil {
		t.Errorf("unexpected err: %v", err)
	}
	if res != nil {
		t.Errorf("expected nil findings, got %v", res)
	}
}

// TestAudit_CryptodepsStderrRedacted — subprocess writes a secret-looking
// line to stderr and exits non-zero. The secret value must be redacted from
// the returned error while the key name is preserved so operators can still
// debug.
func TestAudit_CryptodepsStderrRedacted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	secret := "hunter2-very-secret"
	body := `
echo "DB_PASSWORD=` + secret + `" 1>&2
exit 2
`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	_, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("stderr secret leaked into error: %v", err)
	}
	if !strings.Contains(err.Error(), "<redacted>") {
		t.Errorf("expected <redacted> marker in error, got: %v", err)
	}
}

// TestAudit_CryptodepsLargeStdout — 1000 dependencies; parsing should finish
// quickly.
func TestAudit_CryptodepsLargeStdout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	var sb strings.Builder
	sb.WriteString(`{"projects":[{"manifest":"/p/go.mod","ecosystem":"go","dependencies":[`)
	for i := 0; i < 1000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"dependency":{"name":"lib%d","version":"v1.0.0","ecosystem":"go","line":%d},"analysis":{"crypto":[{"algorithm":"RSA","type":"encryption"},{"algorithm":"X25519","type":"key-exchange"}]}}`, i, i+3)
	}
	sb.WriteString(`]}]}`)

	dir := t.TempDir()
	payload := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(payload, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	body := `cat "` + payload + `"; exit 0`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}

	start := time.Now()
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	// 1000 deps × (1 dep finding + 2 alg findings) = 3000 findings
	if len(res) != 3000 {
		t.Errorf("expected 3000 findings, got %d", len(res))
	}
	if elapsed > 3*time.Second {
		t.Errorf("1000-dep payload took %v — performance regression", elapsed)
	}
}

// TestAudit_CryptodepsCtxCancelMidRead — subprocess writes nothing and sleeps.
// Verify Scan unblocks when ctx is cancelled.
func TestAudit_CryptodepsCtxCancelMidRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := `sleep 2`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.Scan(ctx, engines.ScanOptions{TargetPath: t.TempDir()})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error on cancelled ctx")
	}
	t.Logf("cryptodeps Scan returned after %v err=%v", elapsed, err)
}

// TestAudit_CryptodepsNilProjectsHandling — projects field missing entirely.
func TestAudit_CryptodepsNilProjectsHandling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := `echo '{}'; exit 0`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(res) != 0 {
		t.Errorf("expected 0 findings for empty {}, got %d", len(res))
	}
}

// TestAudit_CryptodepsWrongFieldType — a field of the wrong JSON type is a
// parse error, not a silent zero value.
func TestAudit_CryptodepsWrongFieldType(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
	body := `
echo '{"projects":[{"manifest":"/p/go.mod","dependencies":[{"dependency":{"name":"lib","line":"three"}}]}]}'
exit 0
`
	bin := writeFakeBin(t, "cryptodeps", body)
	e := &Engine{binaryPath: bin}
	_, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Error(`expected JSON parse error for line:"three"`)
	}
}
