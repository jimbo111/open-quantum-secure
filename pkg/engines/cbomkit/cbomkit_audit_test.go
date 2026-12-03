package cbomkit

// Subprocess contract tests for the cbomkit-theia adapter, against fake
// binaries: the command line, where the CBOM is read from, and what counts
// as failure. cbomkit-theia v1.x prints the CBOM on stdout and logs errors
// to stderr without changing its exit status.

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// writeFakeBin writes a shell script standing in for the engine binary.
func writeFakeBin(t *testing.T, name, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake-binary tests need a POSIX shell")
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

const fakeBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"bom-ref":"k","type":"cryptographic-asset","name":"RSA-4096",
  "evidence":{"occurrences":[{"location":"keys/id_rsa","line":1}]},
  "cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","size":4096}}}
]}`

// The fake fails unless it is invoked exactly as `dir --log-level error -- <target>`.
func TestAudit_CbomkitInvocation(t *testing.T) {
	t.Parallel()
	target := t.TempDir()
	body := `
if [ "$#" -ne 5 ] || [ "$1" != dir ] || [ "$2" != --log-level ] || [ "$3" != error ] || [ "$4" != -- ] || [ "$5" != "` + target + `" ]; then
  echo "unexpected arguments: $*" >&2
  exit 64
fi
cat <<'JSON'
` + fakeBOM + `
JSON
`
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", body)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: target})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("got %d findings, want 1", len(res))
	}
	f := res[0]
	if f.Algorithm.Name != "RSA" || f.Algorithm.KeySize != 4096 || f.RawIdentifier != "private-key" {
		t.Errorf("finding = %+v alg %+v", f, f.Algorithm)
	}
	if want := filepath.Join(target, "keys", "id_rsa"); f.Location.File != want || f.Location.Line != 1 {
		t.Errorf("location = %s:%d, want %s:1", f.Location.File, f.Location.Line, want)
	}
}

// cbomkit-theia prints a plain line on stdout when it cannot create its
// config folder; the CBOM that follows must still be read.
func TestAudit_CbomkitStdoutPreamble(t *testing.T) {
	t.Parallel()
	body := `echo "Could not create cbomkit-theia folder in home directory"
cat <<'JSON'
` + fakeBOM + `
JSON
`
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", body)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err != nil || len(res) != 1 {
		t.Fatalf("got %d findings, err %v", len(res), err)
	}
}

// A CBOM on stdout is used even when the exit status is non-zero.
func TestAudit_CbomkitToleratesNonZeroExitWithValidOutput(t *testing.T) {
	t.Parallel()
	body := `cat <<'JSON'
` + fakeBOM + `
JSON
exit 1
`
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", body)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err != nil || len(res) != 1 {
		t.Fatalf("got %d findings, err %v", len(res), err)
	}
}

// cbomkit-theia logs a failed scan and exits 0 with nothing on stdout. That
// is an engine failure, reported with what it logged.
func TestAudit_CbomkitExitZeroEmptyOutputIsError(t *testing.T) {
	t.Parallel()
	body := `echo 'level=error msg="could not scan: no such directory"' >&2
exit 0`
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", body)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Fatal("expected an error for exit 0 with empty stdout")
	}
	if res != nil {
		t.Errorf("findings = %v, want nil", res)
	}
	if !strings.Contains(err.Error(), "no output") || !strings.Contains(err.Error(), "no such directory") {
		t.Errorf("error should say there was no output and carry stderr: %v", err)
	}
}

func TestAudit_CbomkitExitZeroSilentIsError(t *testing.T) {
	t.Parallel()
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", `exit 0`)}
	if _, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()}); err == nil ||
		!strings.Contains(err.Error(), "no output") {
		t.Fatalf("err = %v, want a no-output error", err)
	}
}

// The old adapter's flags make cbomkit-theia v1.x print a usage error; that
// shape of failure (non-zero exit, stderr only) must be an error too.
func TestAudit_CbomkitNonZeroExitNoOutput(t *testing.T) {
	t.Parallel()
	body := `echo "Error: unknown flag: --dir" >&2
exit 1`
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", body)}
	_, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("err = %v, want the usage error", err)
	}
}

func TestAudit_CbomkitMalformedJSON(t *testing.T) {
	t.Parallel()
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", `echo '{"bomFormat":"CycloneDX","components":[{'`)}
	_, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "JSON parse") {
		t.Fatalf("err = %v, want a JSON parse error", err)
	}
}

// An empty CBOM (no components key at all) is a clean scan with no findings.
func TestAudit_CbomkitEmptyBOM(t *testing.T) {
	t.Parallel()
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", `echo '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}'`)}
	res, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err != nil || len(res) != 0 {
		t.Fatalf("got %d findings, err %v", len(res), err)
	}
}

func TestAudit_CbomkitContextTimeout(t *testing.T) {
	t.Parallel()
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", `sleep 5`)}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.Scan(ctx, engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Fatal("expected an error on timeout")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Errorf("Scan took %v after a 100ms deadline", elapsed)
	}
}

// A CBOM printed before the deadline must not be returned once the context
// is done: the scan was cut short.
func TestAudit_CbomkitContextCancelledDiscardsOutput(t *testing.T) {
	t.Parallel()
	body := `cat <<'JSON'
` + fakeBOM + `
JSON
sleep 5
`
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", body)}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res, err := e.Scan(ctx, engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil || res != nil {
		t.Fatalf("got %d findings, err %v; want a context error", len(res), err)
	}
	if !strings.Contains(err.Error(), "deadline") && !strings.Contains(err.Error(), "context") {
		t.Errorf("err = %v, want a context error", err)
	}
}

// A grand-child holding stderr open must not keep Scan waiting past the
// subprocess WaitDelay.
func TestAudit_CbomkitGrandChildPipeHang(t *testing.T) {
	t.Parallel()
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", "sleep 30 >&2 &\nexit 0")}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := e.Scan(ctx, engines.ScanOptions{TargetPath: t.TempDir()}); err == nil {
		t.Fatal("expected an error when the context is cancelled")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Errorf("Scan blocked %v", elapsed)
	}
}

// Credential-like values in stderr are scrubbed before they reach the error.
func TestAudit_CbomkitStderrSecretRedacted(t *testing.T) {
	t.Parallel()
	secret := "cbomkit-api-secret-value"
	e := &Engine{binaryPath: writeFakeBin(t, "cbomkit-theia", `echo "API_KEY=`+secret+`" 1>&2
exit 2`)}
	_, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: t.TempDir()})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "<redacted>") {
		t.Errorf("stderr secret not redacted: %v", err)
	}
}
