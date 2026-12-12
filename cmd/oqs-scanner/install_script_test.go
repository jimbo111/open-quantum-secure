package main

// install_script_test.go runs install.sh end to end against a stubbed `curl`
// that serves release assets from a local directory. The installer must fail
// closed: when the binary's checksum cannot be verified it installs nothing,
// unless OQS_ALLOW_UNVERIFIED=1.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// curlStub stands in for curl: `curl -fsSL URL -o DEST` copies the release
// asset named by the URL's last path element from $STUB_ASSETS, and fails
// with curl's HTTP-error status when the asset does not exist.
const curlStub = `#!/bin/sh
url="" dest=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) dest="$2"; shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
src="$STUB_ASSETS/${url##*/}"
[ -f "$src" ] || exit 22
cp "$src" "$dest"
`

type installEnv struct {
	t          *testing.T
	script     string
	assets     string // served by the curl stub
	stubBin    string // holds the curl stub
	installDir string
	binaryName string
	payload    []byte
}

func newInstallEnv(t *testing.T) *installEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("install.sh needs a POSIX shell")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("install.sh does not support %s", runtime.GOARCH)
	}
	for _, tool := range []string{"sh", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}

	e := &installEnv{
		t:          t,
		script:     script,
		assets:     t.TempDir(),
		stubBin:    t.TempDir(),
		installDir: t.TempDir(),
		binaryName: "oqs-scanner-" + runtime.GOOS + "-" + runtime.GOARCH,
		payload:    []byte("#!/bin/sh\necho fake oqs-scanner\n"),
	}
	if err := os.WriteFile(filepath.Join(e.stubBin, "curl"), []byte(curlStub), 0o755); err != nil {
		t.Fatal(err)
	}
	e.writeAsset(e.binaryName, e.payload)
	return e
}

func (e *installEnv) writeAsset(name string, data []byte) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.assets, name), data, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *installEnv) writeChecksums(hash, name string) {
	e.writeAsset("checksums.txt", []byte(hash+"  "+name+"\n"))
}

func (e *installEnv) goodHash() string {
	sum := sha256.Sum256(e.payload)
	return hex.EncodeToString(sum[:])
}

// run executes install.sh with pathDirs as PATH and returns its exit code and
// combined output.
func (e *installEnv) run(pathDirs []string, extraEnv ...string) (int, string) {
	e.t.Helper()
	cmd := exec.Command("bash", e.script)
	cmd.Env = append([]string{
		"PATH=" + strings.Join(pathDirs, string(os.PathListSeparator)),
		"HOME=" + e.t.TempDir(),
		"TMPDIR=" + e.t.TempDir(),
		"STUB_ASSETS=" + e.assets,
		"OQS_VERSION=v9.9.9",
		"OQS_INSTALL_DIR=" + e.installDir,
	}, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		e.t.Fatalf("run install.sh: %v\n%s", err, out)
	}
	return ee.ExitCode(), string(out)
}

// hostPath is the stub directory followed by the real PATH.
func (e *installEnv) hostPath() []string {
	return []string{e.stubBin, os.Getenv("PATH")}
}

// pathWithoutSHATools builds a PATH holding the curl stub and every tool
// install.sh needs except sha256sum and shasum (and without cosign or wget).
func (e *installEnv) pathWithoutSHATools() []string {
	e.t.Helper()
	dir := e.t.TempDir()
	for _, tool := range []string{"bash", "sh", "uname", "mktemp", "awk", "grep", "sed", "chmod", "mv", "rm", "mkdir", "cp"} {
		p := systemTool(tool)
		if p == "" {
			e.t.Skipf("%s not available", tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			e.t.Fatal(err)
		}
	}
	return []string{e.stubBin, dir}
}

// systemTool resolves tool to its real binary, preferring the system
// directories over PATH so a wrapper script earlier on PATH (which may itself
// need tools the restricted PATH lacks) is not picked up.
func systemTool(tool string) string {
	for _, dir := range []string{"/bin", "/usr/bin"} {
		p := filepath.Join(dir, tool)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	p, err := exec.LookPath(tool)
	if err != nil {
		return ""
	}
	return p
}

func (e *installEnv) installed() bool {
	_, err := os.Stat(filepath.Join(e.installDir, "oqs-scanner"))
	return err == nil
}

func (e *installEnv) wantRefused(t *testing.T, code int, out, reason string) {
	t.Helper()
	if code == 0 {
		t.Errorf("install.sh exited 0, want a refusal\n%s", out)
	}
	if e.installed() {
		t.Error("a binary was installed despite the refusal")
	}
	if !strings.Contains(out, reason) {
		t.Errorf("output lacks %q:\n%s", reason, out)
	}
	if !strings.Contains(out, "OQS_ALLOW_UNVERIFIED=1") {
		t.Errorf("refusal does not name the override:\n%s", out)
	}
}

func (e *installEnv) wantInstalled(t *testing.T, code int, out string) {
	t.Helper()
	if code != 0 {
		t.Fatalf("install.sh exited %d, want 0\n%s", code, out)
	}
	got, err := os.ReadFile(filepath.Join(e.installDir, "oqs-scanner"))
	if err != nil {
		t.Fatalf("binary not installed: %v\n%s", err, out)
	}
	if string(got) != string(e.payload) {
		t.Error("installed binary differs from the downloaded one")
	}
}

func TestInstallScript_Syntax(t *testing.T) {
	e := newInstallEnv(t)
	for _, shell := range []string{"sh", "bash"} {
		if out, err := exec.Command(shell, "-n", e.script).CombinedOutput(); err != nil {
			t.Errorf("%s -n install.sh: %v\n%s", shell, err, out)
		}
	}
}

func TestInstallScript_VerifiedInstall(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(e.goodHash(), e.binaryName)
	code, out := e.run(e.hostPath())
	e.wantInstalled(t, code, out)
	if !strings.Contains(out, "Checksum verified.") {
		t.Errorf("no verification message:\n%s", out)
	}
}

func TestInstallScript_MissingChecksumsFailsClosed(t *testing.T) {
	e := newInstallEnv(t) // no checksums.txt among the release assets
	code, out := e.run(e.hostPath())
	e.wantRefused(t, code, out, "checksums.txt is not available")

	t.Run("override", func(t *testing.T) {
		code, out := e.run(e.hostPath(), "OQS_ALLOW_UNVERIFIED=1")
		e.wantInstalled(t, code, out)
		if !strings.Contains(out, "UNVERIFIED") {
			t.Errorf("an unverified install must say so:\n%s", out)
		}
	})
}

func TestInstallScript_EmptyChecksumsFailsClosed(t *testing.T) {
	e := newInstallEnv(t)
	e.writeAsset("checksums.txt", nil)
	code, out := e.run(e.hostPath())
	e.wantRefused(t, code, out, "checksums.txt is not available")
}

func TestInstallScript_MissingEntryFailsClosed(t *testing.T) {
	e := newInstallEnv(t)
	// An entry whose name merely contains the binary name is not a match.
	e.writeChecksums(e.goodHash(), e.binaryName+".exe")
	code, out := e.run(e.hostPath())
	e.wantRefused(t, code, out, "has no entry for "+e.binaryName)

	t.Run("override", func(t *testing.T) {
		code, out := e.run(e.hostPath(), "OQS_ALLOW_UNVERIFIED=1")
		e.wantInstalled(t, code, out)
	})
}

func TestInstallScript_NoSHAToolFailsClosed(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(e.goodHash(), e.binaryName)
	path := e.pathWithoutSHATools()
	code, out := e.run(path)
	e.wantRefused(t, code, out, "No sha256sum or shasum available")

	t.Run("override", func(t *testing.T) {
		code, out := e.run(path, "OQS_ALLOW_UNVERIFIED=1")
		e.wantInstalled(t, code, out)
		if !strings.Contains(out, "UNVERIFIED") {
			t.Errorf("an unverified install must say so:\n%s", out)
		}
	})
}

// A wrong checksum is never installable, override or not.
func TestInstallScript_ChecksumMismatchAlwaysFails(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(strings.Repeat("0", 64), e.binaryName)
	for _, env := range [][]string{nil, {"OQS_ALLOW_UNVERIFIED=1"}} {
		code, out := e.run(e.hostPath(), env...)
		if code == 0 || e.installed() {
			t.Errorf("env %v: mismatching binary installed (exit %d)\n%s", env, code, out)
		}
		if !strings.Contains(out, "Checksum mismatch") {
			t.Errorf("env %v: no mismatch message:\n%s", env, out)
		}
	}
}

// cosignStub mimics `cosign version` and `cosign verify-blob` for the
// version in COSIGN_STUB_VERSION (default v2.5.0). Like the real v2.4+, a
// v2 stub reads a Sigstore bundle only when --new-bundle-format is passed
// (v2 defaults the flag to false); before v2.4 the flag does not exist.
// cosign v3 reads the bundle by default and deprecates the flag, hiding it
// from --help; the v3 stub rejects it, as a cosign that has removed it will.
const cosignStub = `#!/bin/sh
v=${COSIGN_STUB_VERSION:-v2.5.0}
case "$1" in
version)
  echo "cosign: A tool for Container Signing, Verification and Storage in an OCI registry" >&2
  echo "GitVersion:    $v" >&2
  exit 0 ;;
verify-blob) shift ;;
*) exit 2 ;;
esac
flag=
for a in "$@"; do
  [ "$a" = --new-bundle-format ] && flag=1
done
case "$v" in
v2.[0-3].*) exit 1 ;;
v2.*) [ -n "$flag" ] ;;
*) [ -z "$flag" ] ;;
esac
`

func (e *installEnv) withCosignStub() {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.stubBin, "cosign"), []byte(cosignStub), 0o755); err != nil {
		e.t.Fatal(err)
	}
	e.writeAsset("checksums.txt.sigstore.json", []byte("{}"))
}

func TestInstallScript_CosignReadsSigstoreBundle(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(e.goodHash(), e.binaryName)
	e.withCosignStub()
	code, out := e.run(e.hostPath(), "OQS_REQUIRE_SIGNATURE=1")
	e.wantInstalled(t, code, out)
	if !strings.Contains(out, "Signature on checksums.txt verified.") {
		t.Errorf("signature not reported as verified:\n%s", out)
	}
}

// cosign v3 hides the deprecated --new-bundle-format from --help; it must
// not be mistaken for a cosign too old to read the bundle.
func TestInstallScript_Cosign3ReadsSigstoreBundle(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(e.goodHash(), e.binaryName)
	e.withCosignStub()
	code, out := e.run(e.hostPath(), "COSIGN_STUB_VERSION=v3.1.6", "OQS_REQUIRE_SIGNATURE=1")
	e.wantInstalled(t, code, out)
	if !strings.Contains(out, "Signature on checksums.txt verified.") {
		t.Errorf("signature not reported as verified:\n%s", out)
	}
}

func TestInstallScript_OldCosignSkipsSignature(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(e.goodHash(), e.binaryName)
	e.withCosignStub()
	code, out := e.run(e.hostPath(), "COSIGN_STUB_VERSION=v2.2.4")
	e.wantInstalled(t, code, out)
	if !strings.Contains(out, "older than v2.4") {
		t.Errorf("no warning about the old cosign:\n%s", out)
	}
}

func TestInstallScript_OldCosignRefusedWhenSignatureRequired(t *testing.T) {
	e := newInstallEnv(t)
	e.writeChecksums(e.goodHash(), e.binaryName)
	e.withCosignStub()
	code, out := e.run(e.hostPath(), "COSIGN_STUB_VERSION=v2.2.4", "OQS_REQUIRE_SIGNATURE=1")
	if code == 0 || e.installed() {
		t.Fatalf("install.sh installed despite OQS_REQUIRE_SIGNATURE=1 and an old cosign (exit %d)\n%s", code, out)
	}
	if !strings.Contains(out, "too old to read Sigstore bundles") {
		t.Errorf("refusal does not name the cause:\n%s", out)
	}
}
