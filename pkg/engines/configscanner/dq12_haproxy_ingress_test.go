package configscanner

// DQ-12 / DQ-03: hyphenated ingress-nginx keys, HAProxy configs, and the
// signature primitive of SSH signature-algorithm lists.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

func algAt(fds []findings.UnifiedFinding, name string, line int) *findings.UnifiedFinding {
	for i := range fds {
		if a := fds[i].Algorithm; a != nil && a.Name == name && (line == 0 || fds[i].Location.Line == line) {
			return &fds[i]
		}
	}
	return nil
}

// The ingress-nginx ConfigMap spells nginx directives with hyphens.
func TestIngressNginx_HyphenatedKeys(t *testing.T) {
	const manifest = `apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  ssl-ecdh-curve: "X25519MLKEM768:X25519"
  ssl-protocols: "TLSv1.2 TLSv1.3"
  ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256"
  ssl-session-tickets: "false"
  use-forwarded-headers: "true"
`
	fds := scanFixture(t, "ingress.yaml", manifest)
	hybrid := algAt(fds, "X25519MLKEM768", 7)
	if hybrid == nil || hybrid.Algorithm.Primitive != "kem" {
		t.Fatalf("ssl-ecdh-curve: no X25519MLKEM768 kem finding on line 7 (got %+v)", hybrid)
	}
	if c := quantum.ClassifyAlgorithm(hybrid.Algorithm.Name, hybrid.Algorithm.Primitive, 0); c.Risk != quantum.RiskSafe {
		t.Errorf("X25519MLKEM768 classified %s, want quantum-safe", c.Risk)
	}
	if x := algAt(fds, "X25519", 7); x == nil || x.Algorithm.Primitive != "key-exchange" {
		t.Errorf("ssl-ecdh-curve: no X25519 key-exchange finding on line 7 (got %+v)", x)
	}
	for _, name := range []string{"TLSv1.2", "TLSv1.3"} {
		if algAt(fds, name, 8) == nil {
			t.Errorf("ssl-protocols: no %s finding on line 8", name)
		}
	}
	if algAt(fds, "ECDHE", 9) == nil && algAt(fds, "ECDH", 9) == nil {
		t.Errorf("ssl-ciphers: no key-exchange finding on line 9")
	}
	for _, f := range fds {
		if f.Location.Line >= 10 {
			t.Errorf("unexpected finding on a non-crypto line: %+v line %d", f.Algorithm, f.Location.Line)
		}
	}

	// The underscore spelling reports exactly the same algorithms.
	under := scanFixture(t, "ingress.yaml", `apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  ssl_ecdh_curve: "X25519MLKEM768:X25519"
`)
	if algAt(under, "X25519MLKEM768", 7) == nil || algAt(under, "X25519", 7) == nil {
		t.Error("ssl_ecdh_curve control lost its findings")
	}
}

// Reading '-' as '_' must not turn ordinary hyphenated keys into list keys.
func TestListValueKind_HyphenNormalisation(t *testing.T) {
	for key, want := range map[string]bool{
		"ssl-ecdh-curve":               true,
		"ssl_ecdh_curve":               true,
		"data.ssl-ecdh-curve":          true,
		"ssl-conf-command":             true,
		"tls-minimum-protocol-version": true,
		"ecdh-curves":                  true,
		"ssl-min-ver":                  true,
		// Not list directives, before or after normalisation.
		"ssl-session-tickets":     false,
		"use-forwarded-headers":   false,
		"ssl-redirect":            false,
		"proxy-ssl-server-name":   false,
		"learning-curve":          false,
		"ssl-certificate":         false,
		"ecdh-curve-name":         false,
		"default-ssl-certificate": false,
	} {
		if got := isListValueKey(key); got != want {
			t.Errorf("isListValueKey(%q) = %v, want %v", key, got, want)
		}
	}
	if kind, _ := newKeyProbe("ssl-ecdh-curve").listValueKind(); kind != listGroups {
		t.Errorf("ssl-ecdh-curve kind = %v, want listGroups", kind)
	}
}

const haproxyCfg = `global
    log /dev/log local0
    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets
    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA
    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256

defaults
    mode http
    timeout connect 5s  # not crypto

frontend fe_https
    bind :443 ssl crt /etc/haproxy/site.pem curves X25519MLKEM768:X25519 ssl-min-ver TLSv1.2 alpn h2,http/1.1
    bind :8443 ssl crt /etc/haproxy/site.pem ciphers DES-CBC3-SHA ciphersuites TLS_CHACHA20_POLY1305_SHA256
    default_backend be_app

backend be_app
    server app1 10.0.0.5:8443 ssl verify required ssl-max-ver TLSv1.2 curves secp384r1
    server app2 10.0.0.6:8080 check
`

func TestHAProxy_ParseInlineOptions(t *testing.T) {
	kvs, err := parseHAProxy([]byte(haproxyCfg))
	if err != nil {
		t.Fatal(err)
	}
	type kv struct {
		key, value string
		line       int
	}
	want := []kv{
		{"log", "/dev/log local0", 2},
		{"ssl-min-ver", "TLSv1.0", 3},
		{"ssl-default-bind-ciphers", "ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA", 4},
		{"ssl-default-bind-ciphersuites", "TLS_AES_128_GCM_SHA256", 5},
		{"mode", "http", 8},
		{"timeout", "connect 5s", 9},
		{"frontend", "fe_https", 11},
		{"curves", "X25519MLKEM768:X25519", 12},
		{"ssl-min-ver", "TLSv1.2", 12},
		{"ciphers", "DES-CBC3-SHA", 13},
		{"ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", 13},
		{"default_backend", "be_app", 14},
		{"backend", "be_app", 16},
		{"ssl-max-ver", "TLSv1.2", 17},
		{"curves", "secp384r1", 17},
	}
	if len(kvs) != len(want) {
		t.Fatalf("got %d pairs, want %d: %+v", len(kvs), len(want), kvs)
	}
	for i, w := range want {
		if kvs[i].Key != w.key || kvs[i].Value != w.value || kvs[i].Line != w.line {
			t.Errorf("pair %d = %+v, want %+v", i, kvs[i], w)
		}
	}
}

func TestHAProxy_ScanFindings(t *testing.T) {
	fds := scanFixture(t, "haproxy.cfg", haproxyCfg)
	for _, w := range []struct {
		name string
		line int
	}{
		{"TLSv1.0", 3},         // ssl-default-bind-options ssl-min-ver TLSv1.0
		{"DHE", 4},             // ssl-default-bind-ciphers
		{"X25519MLKEM768", 12}, // bind ... curves
		{"X25519", 12},
		{"TLSv1.2", 12}, // bind ... ssl-min-ver
		{"3DES", 13},    // bind ... ciphers DES-CBC3-SHA
		{"TLSv1.2", 17}, // server ... ssl-max-ver
	} {
		if algAt(fds, w.name, w.line) == nil {
			t.Errorf("no %s finding on line %d", w.name, w.line)
		}
	}
	if f := algAt(fds, "TLSv1.0", 3); f != nil {
		if c := quantum.ClassifyAlgorithm("TLSv1.0", "protocol", 0); c.Risk != quantum.RiskDeprecated {
			t.Errorf("TLSv1.0 classified %s, want deprecated", c.Risk)
		}
	}
	for _, f := range fds {
		switch f.Location.Line {
		case 2, 8, 9, 11, 14, 16, 18:
			t.Errorf("finding on a non-crypto line %d: %+v", f.Location.Line, f.Algorithm)
		}
	}

	// A split config under a haproxy/ directory is recognised too; any other
	// .cfg is not parsed as HAProxy.
	dir := t.TempDir()
	sub := filepath.Join(dir, "haproxy", "conf.d")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "tls.cfg"), []byte("frontend f\n    bind :443 ssl curves X25519MLKEM768\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := New().Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatal(err)
	}
	if algAt(got, "X25519MLKEM768", 2) == nil {
		t.Errorf("haproxy/conf.d/tls.cfg: no X25519MLKEM768 finding (got %d findings)", len(got))
	}
	if isHAProxyConfig("/etc/app/setup.cfg") || isHAProxyConfig("/srv/haproxy.cfg.bak") {
		t.Error("isHAProxyConfig matched a non-HAProxy file")
	}
}

// SSH host-key / public-key / CA signature lists only name signature
// algorithms: "ssh-rsa" there is an RSA signing key (DQ-03).
func TestSshd_SignatureListsTagRSAAsSignature(t *testing.T) {
	fds := scanFixture(t, "sshd_config", `Port 22
HostKeyAlgorithms ssh-rsa,ssh-ed25519
PubkeyAcceptedAlgorithms rsa-sha2-512
CASignatureAlgorithms ssh-rsa
KexAlgorithms diffie-hellman-group14-sha256
`)
	for _, line := range []int{2, 3, 4} {
		f := algAt(fds, "RSA", line)
		if f == nil {
			t.Errorf("line %d: no RSA finding", line)
			continue
		}
		if f.Algorithm.Primitive != "signature" {
			t.Errorf("line %d: RSA primitive = %q, want signature", line, f.Algorithm.Primitive)
		}
		c := quantum.ClassifyAlgorithm(f.Algorithm.Name, f.Algorithm.Primitive, f.Algorithm.KeySize)
		if c.HNDLRisk != quantum.HNDLDeferred || c.TargetAlgorithm != "ML-DSA-65" || c.Severity != quantum.SeverityHigh {
			t.Errorf("line %d: classified %s / %s / %s, want high / deferred / ML-DSA-65", line, c.Severity, c.HNDLRisk, c.TargetAlgorithm)
		}
	}
	// Key exchange on the next line is untouched.
	for _, f := range fds {
		if f.Location.Line == 5 && f.Algorithm != nil && f.Algorithm.Primitive == "signature" {
			t.Errorf("KexAlgorithms produced a signature finding: %+v", f.Algorithm)
		}
	}
}
