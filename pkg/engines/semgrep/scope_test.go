package semgrep

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// semgrep prefixes rule ids with the dotted path of the rules directory,
// which for the embedded rules is a new temp directory on every run. The
// finding's rawIdentifier must be the id written in the rule file.
func TestStableRuleID(t *testing.T) {
	meta := map[string]ruleMetadata{
		"go-crypto-rsa-usage": {Algorithm: "RSA"},
		"rsa-usage":           {Algorithm: "RSA"},
		"js-node-ecdh":        {Algorithm: "ECDH"},
	}
	for in, want := range map[string]string{
		"tmp.oqs-semgrep-rules-784027657.go-crypto-rsa-usage":       "go-crypto-rsa-usage",
		"tmp.oqs-semgrep-rules-109720327.js-node-ecdh":              "js-node-ecdh",
		"var.folders.x1.T.oqs-semgrep-rules-42.go-crypto-rsa-usage": "go-crypto-rsa-usage",
		"home.user.engines.semgrep-rules.crypto-taint.js-node-ecdh": "js-node-ecdh",
		"go-crypto-rsa-usage": "go-crypto-rsa-usage",
		"rsa-usage":           "rsa-usage",
		// Not a known rule: only the temp-directory part is removed.
		"tmp.oqs-semgrep-rules-784027657.custom.pack.some-rule": "custom.pack.some-rule",
		"some.other.rule": "some.other.rule",
		"":                "",
	} {
		if got := stableRuleID(in, meta); got != want {
			t.Errorf("stableRuleID(%q) = %q, want %q", in, got, want)
		}
	}

	sarif := `{"runs":[{"results":[
	  {"ruleId":"tmp.oqs-semgrep-rules-1.go-crypto-rsa-usage","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":3,"startColumn":2}}}]},
	  {"ruleId":"tmp.oqs-semgrep-rules-2.go-crypto-rsa-usage","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":3,"startColumn":2}}}]}
	]}]}`
	ff, err := parseSARIF([]byte(sarif))
	if err != nil || len(ff) != 2 {
		t.Fatalf("parseSARIF: %d findings, err %v", len(ff), err)
	}
	for _, f := range ff {
		if f.RawIdentifier != "go-crypto-rsa-usage" {
			t.Errorf("RawIdentifier = %q, want the bare rule id", f.RawIdentifier)
		}
		if f.Algorithm == nil || f.Algorithm.Name != "RSA" {
			t.Errorf("algorithm lost: %+v", f.Algorithm)
		}
	}
}

func TestScanArgsFor_TargetsAndIgnoreFlag(t *testing.T) {
	opts := engines.ScanOptions{TargetPath: "/src", MaxFileMB: 2, ExcludePatterns: []string{"vendor/**"}}

	tree := scanArgsFor("/rules", "/o.sarif", opts, nil, true)
	if got := strings.Join(tree, " "); got != "scan --metrics=off --disable-version-check "+ignoreSemgrepignoreFlag+
		" --config /rules --sarif --output /o.sarif --exclude vendor/** --max-target-bytes 1000000 /src" {
		t.Errorf("tree scan args: %s", got)
	}

	// Explicit files: they are the final arguments, the root is not passed,
	// and --exclude (which semgrep does not apply to named files, and which
	// was applied when the list was built) is left out.
	files := scanArgsFor("/rules", "/o.sarif", opts, []string{"/src/a.go", "/src/b c.py"}, true)
	joined := strings.Join(files, "\x00")
	if !strings.HasSuffix(joined, "\x00/src/a.go\x00/src/b c.py") {
		t.Errorf("targets are not the final arguments: %q", files)
	}
	for _, a := range files {
		if a == "/src" || a == "--exclude" {
			t.Errorf("unexpected argument %q in a file-list scan: %q", a, files)
		}
	}
	if !strings.Contains(joined, "\x00--max-target-bytes\x001000000\x00") {
		t.Errorf("file-list scan lost the size limit: %q", files)
	}
}

// A semgrep build that rejects the (non-stable) ignore flag must not cost
// the engine: the scan is repeated without it.
func TestScan_FallsBackWhenIgnoreFlagIsUnknown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake binary")
	}
	log := filepath.Join(t.TempDir(), "calls.log")
	// Reject the flag like semgrep rejects any unknown option; otherwise
	// write a SARIF result to the --output path.
	body := `echo "$*" >> ` + log + `
out=""
prev=""
for a in "$@"; do
  if [ "$a" = "` + ignoreSemgrepignoreFlag + `" ]; then
    echo "semgrep scan: unknown option '` + ignoreSemgrepignoreFlag + `'." >&2
    exit 2
  fi
  if [ "$prev" = "--output" ]; then out="$a"; fi
  prev="$a"
done
cat > "$out" <<'SARIF'
{"runs":[{"results":[{"ruleId":"tmp.oqs-semgrep-rules-1.go-crypto-rsa-usage","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"pkg/a.go"},"region":{"startLine":3,"startColumn":2}}}]}]}]}
SARIF
exit 1`
	bin := writeFakeBinSG(t, "semgrep", body)
	e := &Engine{binaryPath: bin}
	root := t.TempDir()

	ff, err := e.Scan(context.Background(), engines.ScanOptions{TargetPath: root})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(ff) != 1 || ff[0].RawIdentifier != "go-crypto-rsa-usage" {
		t.Fatalf("findings: %+v", ff)
	}
	// The tree scan ran inside the root with "." as the target; the
	// relative path semgrep reported comes back absolute.
	if want := filepath.Join(root, "pkg", "a.go"); ff[0].Location.File != want {
		t.Errorf("Location.File = %q, want %q", ff[0].Location.File, want)
	}
	data, _ := os.ReadFile(log)
	calls := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(calls) != 2 {
		t.Fatalf("semgrep ran %d times, want 2 (with the flag, then without):\n%s", len(calls), data)
	}
	if !strings.Contains(calls[0], ignoreSemgrepignoreFlag) || strings.Contains(calls[1], ignoreSemgrepignoreFlag) {
		t.Errorf("calls:\n%s", data)
	}
	for _, c := range calls {
		if !strings.HasSuffix(c, " .") {
			t.Errorf("tree scan target is not \".\": %s", c)
		}
	}
}
