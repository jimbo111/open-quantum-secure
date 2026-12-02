package sshprobe

// End-to-end check against a real, independent SSH implementation: AsyncSSH
// (Python), which implements the hybrid ML-KEM key exchanges natively.
// Opt-in via OQS_SSH_E2E=1 because it needs python3 with asyncssh installed
// (`pip install asyncssh==2.24.2`, the version CI pins); OQS_SSH_E2E_PYTHON overrides the interpreter.
//
// The unit tests in this package talk to hand-built KEXINIT fixtures. This
// test proves the probe parses a KEXINIT written by someone else and that the
// methods real servers advertise classify the way the README promises: the
// three ML-KEM hybrids quantum-safe, classical ECDH/DH quantum-vulnerable.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const asyncsshServer = `
import asyncio, sys, warnings
warnings.filterwarnings("ignore")
import asyncssh

async def main():
    ed = asyncssh.generate_private_key("ssh-ed25519")
    rsa = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
    pqc = await asyncssh.create_server(asyncssh.SSHServer, "127.0.0.1", 0, server_host_keys=[ed],
        kex_algs=["mlkem768x25519-sha256", "mlkem768nistp256-sha256",
                  "mlkem1024nistp384-sha384", "curve25519-sha256"])
    legacy = await asyncssh.create_server(asyncssh.SSHServer, "127.0.0.1", 0, server_host_keys=[rsa],
        kex_algs=["curve25519-sha256", "ecdh-sha2-nistp256",
                  "diffie-hellman-group14-sha256", "diffie-hellman-group1-sha1"])
    port = lambda s: s.sockets[0].getsockname()[1]
    print(port(pqc), port(legacy), flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
`

func startAsyncSSH(t *testing.T) (pqcAddr, legacyAddr string) {
	t.Helper()
	python := os.Getenv("OQS_SSH_E2E_PYTHON")
	if python == "" {
		python = "python3"
	}
	script := filepath.Join(t.TempDir(), "server.py")
	if err := os.WriteFile(script, []byte(asyncsshServer), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, python, "-I", script)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", python, err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })

	ports := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(out).ReadString('\n')
		ports <- strings.TrimSpace(line)
	}()
	var line string
	select {
	case line = <-ports:
	case <-time.After(30 * time.Second):
		t.Fatal("asyncssh server did not report its ports within 30s")
	}
	var p1, p2 int
	if _, err := fmt.Sscanf(line, "%d %d", &p1, &p2); err != nil {
		t.Fatalf("asyncssh server output %q: %v (is asyncssh installed?)", line, err)
	}
	return net.JoinHostPort("127.0.0.1", fmt.Sprint(p1)), net.JoinHostPort("127.0.0.1", fmt.Sprint(p2))
}

func TestE2E_AsyncSSH_KexInventory(t *testing.T) {
	if os.Getenv("OQS_SSH_E2E") == "" {
		t.Skip("set OQS_SSH_E2E=1 to run against a real AsyncSSH server")
	}
	pqcAddr, legacyAddr := startAsyncSSH(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := New().Scan(ctx, engines.ScanOptions{SSHTargets: []string{pqcAddr, legacyAddr}})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	risk := map[string]map[string]quantum.Risk{pqcAddr: {}, legacyAddr: {}}
	for _, f := range res {
		if f.Algorithm == nil {
			continue
		}
		for addr := range risk {
			if strings.Contains(f.Location.File, addr) {
				c := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, f.Algorithm.KeySize)
				risk[addr][f.Algorithm.Name] = c.Risk
				t.Logf("%s %-28s %s", addr, f.Algorithm.Name, c.Risk)
			}
		}
	}

	for _, name := range []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
		got, ok := risk[pqcAddr][name]
		if !ok {
			t.Errorf("PQC server: %s not reported", name)
		} else if got != quantum.RiskSafe {
			t.Errorf("PQC server: %s classified %s, want %s", name, got, quantum.RiskSafe)
		}
	}
	if got := risk[pqcAddr]["curve25519-sha256"]; got != quantum.RiskVulnerable {
		t.Errorf("PQC server: classical fallback curve25519-sha256 = %q, want %s", got, quantum.RiskVulnerable)
	}
	for name, got := range risk[legacyAddr] {
		if got == quantum.RiskSafe {
			t.Errorf("legacy server: %s classified quantum-safe; the server offers no PQC method", name)
		}
	}
	if len(risk[legacyAddr]) == 0 {
		t.Error("legacy server: no findings")
	}
}
