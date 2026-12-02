package configscanner

// File-coverage and TLS-directive tests: IaC / Kubernetes / Envoy / nginx
// drop-ins that isConfigFile used to skip, TLS directive keys whose values
// are algorithm lists, and multi-line directives.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// scanTree writes files (relative path → content) under a temp dir and runs
// a full engine scan of it.
func scanTree(t *testing.T, files map[string]string) []findings.UnifiedFinding {
	t.Helper()
	// The temp dir name is derived from the test name; keep config-ish
	// words out of it so path keywords cannot mask a detection gap.
	dir, err := os.MkdirTemp("", "oqs-scan-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fds, err := New().Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fds {
		t.Logf("finding: algo=%+v line=%d raw=%q", f.Algorithm, f.Location.Line, f.RawIdentifier)
	}
	return fds
}

func TestIsConfigFile_InfraAndServerDropIns(t *testing.T) {
	for _, p := range []string{
		"infra/kms.tf",
		"modules/vault/keys.tf",
		"env/prod.tfvars",
		"terragrunt.hcl",
		"k8s/ingress.yaml",
		"istio/destinationrule.yaml",
		"deploy/destinationrule.yaml",
		"charts/api/values.yaml",
		"envoy.yaml",
		"envoy/bootstrap.json",
		"etc/nginx/sites-available/default",
		"etc/nginx/sites-enabled/example.com",
		"etc/nginx/conf.d/tls.conf",
		"nginx/snippets/ssl-params.conf",
		"conf.d/default.conf",
		"etc/apache2/mods-enabled/ssl.conf",
		"etc/httpd/conf.d/vhost.conf",
		"etc/ssh/sshd_config.d/50-hardening.conf",
		"etc/ssh/ssh_config.d/10-kex.conf",
		"jre/lib/security/java.security",
		"java.security",
	} {
		if !isConfigFile(p) {
			t.Errorf("isConfigFile(%q) = false, want true", p)
		}
	}
	for _, p := range []string{
		"src/main.go",
		"docs/readme.md",
		"build/app.conf",        // arbitrary .conf stays excluded
		"sites-available.d/x.c", // not a sites-available directory
	} {
		if isConfigFile(p) {
			t.Errorf("isConfigFile(%q) = true, want false", p)
		}
	}
}

// YAML/JSON outside any config-ish path is picked up when its head looks
// like a Kubernetes manifest, an Envoy bootstrap or a TLS/KMS config.
func TestScan_SniffsYAMLAndJSONContent(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"apps/web/dr.yaml": `apiVersion: networking.istio.io/v1
kind: DestinationRule
spec:
  trafficPolicy:
    tls:
      mode: SIMPLE
      minProtocolVersion: TLSV1_2
`,
		"apps/web/listener.json": `{"common_tls_context": {"tls_params": {"tls_minimum_protocol_version": "TLSv1_3"}}}`,
		// No crypto markers in the head: never parsed.
		"apps/web/data.yaml": "users:\n  - name: a\n    algorithm: RSA\n",
	})
	if !hasFinding(fds, "TLSv1.2", 0, 7) {
		t.Error("istio minProtocolVersion TLSV1_2 not detected")
	}
	if !hasFinding(fds, "TLSv1.3", 0, 0) {
		t.Error("envoy JSON tls_minimum_protocol_version not detected")
	}
	if hasFinding(fds, "RSA", 0, 0) {
		t.Error("unrelated YAML was scanned")
	}
}

func TestSpring_EnabledProtocols(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"application.properties": "server.ssl.enabled-protocols=TLSv1.3\nserver.ssl.ciphers=TLS_AES_256_GCM_SHA384\n",
	})
	if !hasFinding(fds, "TLSv1.3", 0, 1) {
		t.Error("enabled-protocols=TLSv1.3 not detected")
	}
	fds = scanTree(t, map[string]string{
		"application.yml": "server:\n  ssl:\n    enabled-protocols: TLSv1.1,TLSv1.2\n",
	})
	if !hasFinding(fds, "TLSv1.1", 0, 3) || !hasFinding(fds, "TLSv1.2", 0, 3) {
		t.Error("enabled-protocols list not decomposed")
	}
}

func TestEnvoy_TLSParams(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"envoy.yaml": `static_resources:
  listeners:
  - filter_chains:
    - transport_socket:
        typed_config:
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_2
              tls_maximum_protocol_version: TLSv1_3
              cipher_suites:
              - ECDHE-RSA-AES128-GCM-SHA256
              ecdh_curves: [X25519MLKEM768, P-256]
`,
	})
	if !hasFinding(fds, "TLSv1.2", 0, 8) {
		t.Error("tls_minimum_protocol_version: TLSv1_2 not detected")
	}
	if !hasFinding(fds, "TLSv1.3", 0, 9) {
		t.Error("tls_maximum_protocol_version: TLSv1_3 not detected")
	}
	var pqc *findings.UnifiedFinding
	for i := range fds {
		if fds[i].Algorithm.Name == "X25519MLKEM768" {
			pqc = &fds[i]
		}
	}
	if pqc == nil {
		t.Fatal("ecdh_curves [X25519MLKEM768] not detected")
	}
	if r := riskOf(pqc); r != quantum.RiskSafe {
		t.Errorf("X25519MLKEM768 risk = %q, want safe", r)
	}
	if !hasFinding(fds, "ECDH", 256, 0) {
		t.Error("ecdh_curves P-256 not detected")
	}
	if !hasFinding(fds, "ECDHE", 0, 0) || !hasFinding(fds, "AES", 128, 0) {
		t.Error("cipher_suites not decomposed")
	}
}

func TestOpenSSLCnf_CipherString(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"openssl.cnf": `[system_default_sect]
MinProtocol = TLSv1.2
CipherString = ECDHE-RSA-AES128-SHA:DES-CBC3-SHA
Groups = X25519MLKEM768:x25519
SignatureAlgorithms = mldsa65:rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256
`,
	})
	for _, want := range []struct {
		name string
		size int
	}{{"ECDHE", 0}, {"RSA", 0}, {"AES", 128}, {"3DES", 0}, {"TLSv1.2", 0}, {"X25519MLKEM768", 0}, {"X25519", 0}, {"ML-DSA-65", 0}, {"RSASSA-PSS", 0}, {"ECDSA", 256}} {
		if !hasFinding(fds, want.name, want.size, 0) {
			t.Errorf("missing %s (size %d)", want.name, want.size)
		}
	}
	if hasFinding(fds, "DES", 0, 0) {
		t.Error("DES-CBC3-SHA reported as single DES")
	}
	if hasFinding(fds, "ECDH", 256, 0) {
		t.Error("ecdsa_secp256r1_sha256 reported as a separate ECDH key exchange")
	}
}

func TestNginx_ConfCommandAndMultiLine(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"etc/nginx/conf.d/tls.conf": `server {
    listen 443 ssl; # public
    ssl_conf_command Groups X25519MLKEM768;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384
                :DES-CBC3-SHA;  # legacy
    ssl_protocols TLSv1.2
        TLSv1.3;# trailing
}
`,
	})
	if !hasFinding(fds, "X25519MLKEM768", 0, 3) {
		t.Error("ssl_conf_command Groups X25519MLKEM768 not detected")
	}
	if !hasFinding(fds, "3DES", 0, 4) {
		t.Error("DES-CBC3-SHA on the continuation line not detected (want start line 4)")
	}
	if !hasFinding(fds, "TLSv1.3", 0, 6) {
		t.Error("TLSv1.3 on the continuation line not detected")
	}
	if !hasFinding(fds, "TLSv1.2", 0, 6) {
		t.Error("TLSv1.2 not detected")
	}
}

func TestApacheAndSSHD_BackslashContinuation(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"etc/apache2/mods-enabled/ssl.conf": "SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:\\\n    DES-CBC3-SHA\nSSLProtocol all -SSLv3\n",
		"etc/ssh/sshd_config.d/50-kex.conf": "KexAlgorithms mlkem768x25519-sha256,\\\n  diffie-hellman-group14-sha1\nCiphers=aes256-ctr\n",
	})
	if !hasFinding(fds, "3DES", 0, 1) {
		t.Error("Apache continuation line not joined")
	}
	if hasFinding(fds, "SSLv3", 0, 0) {
		t.Error("excluded -SSLv3 reported")
	}
	if !hasFinding(fds, "DH", 2048, 1) || !hasFinding(fds, "X25519MLKEM768", 0, 1) {
		t.Error("sshd_config.d continuation line not joined")
	}
	if !hasFinding(fds, "AES", 256, 3) {
		t.Error("sshd Keyword=value form not parsed")
	}
}

func TestJavaSecurity_Properties(t *testing.T) {
	fds := scanTree(t, map[string]string{
		"jre/lib/security/java.security": "jdk.tls.namedGroups=X25519MLKEM768, x25519, secp256r1\nkeystore.type=pkcs12\n",
	})
	if !hasFinding(fds, "X25519MLKEM768", 0, 1) {
		t.Error("java.security jdk.tls.namedGroups not detected")
	}
}

// Generic "groups"/"protocols" keys are everywhere in non-crypto configs;
// only key-exchange groups / protocol versions may come out of them.
func TestListKeys_NoFindingsFromUnrelatedLists(t *testing.T) {
	fds := matchCryptoParams("x.yml", []KeyValue{
		{Key: "ldap.groups", Value: "idea, des, seed, sha, rsa"},
		{Key: "server.protocols", Value: "http, https, ssh, rsa"},
		{Key: "plot.curves", Value: "des, md5"},
	})
	if len(fds) != 0 {
		t.Errorf("unexpected findings: %v", algNames(fds))
	}
}

func TestProtocolTokens_UnderscoreAndUpperForms(t *testing.T) {
	for in, want := range map[string]string{
		"TLSv1_2": "TLSv1.2", "TLSV1_3": "TLSv1.3", "TLS1_2": "TLSv1.2",
		"tls1_3": "TLSv1.3", "TLS_1_2": "TLSv1.2", "TLSv1_0": "TLSv1.0",
		"TLSv1.1": "TLSv1.1", "TLS1_1": "TLSv1.1",
	} {
		atoms := decomposeAlgorithmToken(in)
		if len(atoms) != 1 || atoms[0].Name != want {
			t.Errorf("%s: got %v, want %s", in, atoms, want)
		}
	}
}

// .tf files are now scanned wherever they live, which must not extend to
// the module cache Terraform / Terragrunt download into: those are
// third-party modules, the same as vendor/ and node_modules/.
func TestScan_SkipsTerraformModuleCaches(t *testing.T) {
	fds := scanTree(t, map[string]string{
		".terraform/modules/kms/kms.tf":    "resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n}\n",
		".terragrunt-cache/abc/def/kms.tf": "resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_3072\"\n}\n",
		"infra/kms.tf":                     "resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_4096\"\n}\n",
	})
	if len(fds) != 1 || fds[0].Algorithm == nil || fds[0].Algorithm.KeySize != 4096 {
		t.Fatalf("want only the project's RSA-4096 key, got %v", algNames(fds))
	}
}
