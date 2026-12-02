package sshprobe

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// buildFullKEXInit builds a KEXINIT payload with all ten name-lists populated.
func buildFullKEXInit(lists [kexinitNameListCount][]string) []byte {
	buf := []byte{sshMsgKexInit}
	buf = append(buf, make([]byte, kexinitCookieLen)...)
	for _, l := range lists {
		buf = append(buf, encodeNameList(l)...)
	}
	return append(buf, 0, 0, 0, 0, 0)
}

func findingsByFile(ff []findings.UnifiedFinding, suffix string) map[string]findings.UnifiedFinding {
	out := map[string]findings.UnifiedFinding{}
	for _, f := range ff {
		if strings.HasSuffix(f.Location.File, suffix) && f.Algorithm != nil {
			out[f.Algorithm.Name] = f
		}
	}
	return out
}

func TestKEXInit_AllNameListsBecomeFindings(t *testing.T) {
	payload := buildFullKEXInit([kexinitNameListCount][]string{
		{"curve25519-sha256", "mlkem1024nistp384-sha384", "ext-info-s", "kex-strict-s-v00@openssh.com"},
		{"ssh-ed25519", "rsa-sha2-512"},
		{"aes128-ctr", "3des-cbc"},
		{"aes128-ctr", "3des-cbc"},
		{"hmac-sha2-256", "hmac-sha1"},
		{"hmac-sha2-256", "hmac-md5"},
		{"none"}, {"none"}, nil, nil,
	})
	ki, err := parseKEXInit(payload)
	if err != nil {
		t.Fatalf("parseKEXInit: %v", err)
	}
	if got := strings.Join(ki.HostKeyAlgs, ","); got != "ssh-ed25519,rsa-sha2-512" {
		t.Fatalf("host key algorithms = %q", got)
	}

	ff := kexInitToFindings(ProbeResult{
		Target:      "203.0.113.7:22",
		ServerID:    "SSH-2.0-OpenSSH_9.6",
		KEXMethods:  ki.KEXMethods,
		HostKeyAlgs: ki.HostKeyAlgs,
		Ciphers:     ki.Ciphers(),
		MACs:        ki.MACs(),
	})

	kex := findingsByFile(ff, "#kex")
	for _, pseudo := range []string{"ext-info-s", "kex-strict-s-v00@openssh.com"} {
		if _, ok := kex[pseudo]; ok {
			t.Errorf("pseudo-algorithm %q must not produce a finding", pseudo)
		}
	}
	if len(kex) != 2 {
		t.Errorf("got %d kex findings, want 2: %v", len(kex), kex)
	}
	if f := kex["mlkem1024nistp384-sha384"]; !f.PQCPresent || f.PQCMaturity != "final" || f.QuantumRisk != findings.QRSafe {
		t.Errorf("mlkem1024nistp384-sha384: pqc=%v maturity=%q risk=%q", f.PQCPresent, f.PQCMaturity, f.QuantumRisk)
	}
	c := kex["curve25519-sha256"]
	if c.QuantumRisk != findings.QRVulnerable {
		t.Errorf("curve25519-sha256 risk = %q, want quantum-vulnerable", c.QuantumRisk)
	}
	if !strings.Contains(c.RawIdentifier, "banner=SSH-2.0-OpenSSH_9.6") || !strings.Contains(c.RawIdentifier, "kex-strict=true") {
		t.Errorf("RawIdentifier lacks banner / kex-strict properties: %q", c.RawIdentifier)
	}
	// mlkem768x25519-sha256 is not offered and the server is older than
	// OpenSSH 10, so the classical finding must say how to get it.
	if !strings.Contains(c.Recommendation, "OpenSSH 10") {
		t.Errorf("no upgrade guidance in %q", c.Recommendation)
	}

	hk := findingsByFile(ff, "#hostkey")
	for _, name := range []string{"ssh-ed25519", "rsa-sha2-512"} {
		f, ok := hk[name]
		if !ok {
			t.Errorf("no host-key finding for %s", name)
			continue
		}
		if f.Algorithm.Primitive != "signature" || f.QuantumRisk != findings.QRVulnerable {
			t.Errorf("%s: primitive=%q risk=%q", name, f.Algorithm.Primitive, f.QuantumRisk)
		}
	}

	var saw3DES, sawSHA1, sawMD5, sawOK bool
	for _, f := range ff {
		if f.Algorithm == nil {
			continue
		}
		switch {
		case strings.Contains(f.RawIdentifier, "ssh-cipher:3des-cbc|"):
			saw3DES = f.Algorithm.Primitive == "symmetric" && f.QuantumRisk == findings.QRDeprecated
		case strings.Contains(f.RawIdentifier, "ssh-mac:hmac-sha1|"):
			sawSHA1 = f.Algorithm.Primitive == "mac"
		case strings.Contains(f.RawIdentifier, "ssh-mac:hmac-md5|"):
			sawMD5 = f.Algorithm.Primitive == "mac"
		case strings.Contains(f.RawIdentifier, "aes128-ctr"), strings.Contains(f.RawIdentifier, "hmac-sha2-256"):
			sawOK = true
		}
	}
	if !saw3DES || !sawSHA1 || !sawMD5 {
		t.Errorf("weak cipher/MAC findings: 3des=%v hmac-sha1=%v hmac-md5=%v", saw3DES, sawSHA1, sawMD5)
	}
	if sawOK {
		t.Error("acceptable ciphers/MACs must not produce findings")
	}
}

func TestKEXInit_NoGuidanceWhenMLKEMOfferedOrNew(t *testing.T) {
	for _, r := range []ProbeResult{
		{Target: "h:22", ServerID: "SSH-2.0-OpenSSH_9.9", KEXMethods: []string{"mlkem768x25519-sha256", "curve25519-sha256"}},
		{Target: "h:22", ServerID: "SSH-2.0-OpenSSH_10.2", KEXMethods: []string{"curve25519-sha256"}},
		{Target: "h:22", ServerID: "SSH-2.0-dropbear_2024.86", KEXMethods: []string{"curve25519-sha256"}},
	} {
		for _, f := range kexInitToFindings(r) {
			if strings.Contains(f.Recommendation, "pgrade to OpenSSH 10") {
				t.Errorf("%s: unexpected upgrade guidance: %q", r.ServerID, f.Recommendation)
			}
		}
	}
}

func TestClassifyKex_RFC10042(t *testing.T) {
	for _, m := range []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
		if got := classifyKex(m); !got.pqcPresent || got.maturity != "final" {
			t.Errorf("%s = %+v, want PQC final", m, got)
		}
	}
	if got := classifyKex("sntrup761x25519-sha512"); !got.pqcPresent || got.maturity != "draft" {
		t.Errorf("sntrup761x25519-sha512 = %+v", got)
	}
}

func TestSSHParseTarget_Forms(t *testing.T) {
	cases := []struct{ in, host, port string }{
		{"2001:db8::1", "2001:db8::1", "22"},
		{"[2001:db8::1]", "2001:db8::1", "22"},
		{"[2001:db8::1]:2222", "2001:db8::1", "2222"},
		{"ssh://example.com", "example.com", "22"},
		{"ssh://example.com:2200", "example.com", "2200"},
		{"ssh://git@example.com:2200/", "example.com", "2200"},
		{"ssh://[2001:db8::1]:2200", "2001:db8::1", "2200"},
		{"example.com", "example.com", "22"},
		{"example.com:22", "example.com", "22"},
	}
	for _, c := range cases {
		h, p, err := sshParseTarget(c.in)
		if err != nil || h != c.host || p != c.port {
			t.Errorf("sshParseTarget(%q) = %q, %q, %v; want %q, %q", c.in, h, p, err, c.host, c.port)
		}
	}
	for _, bad := range []string{"", "ssh://", ":22", "http://example.com"} {
		if _, _, err := sshParseTarget(bad); err == nil {
			t.Errorf("sshParseTarget(%q) should fail", bad)
		}
	}
}
