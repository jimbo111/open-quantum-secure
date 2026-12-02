package engines

import "testing"

// The config scanner ingests well-known server configs by basename. The
// incremental scan must consider them relevant, or an edit to nginx.conf or
// sshd_config never triggers a re-scan.
func TestIsRelevantFile_ServerConfigs(t *testing.T) {
	exts := map[string]bool{}
	for _, lang := range []string{"yaml", "json", "properties", "env", "toml", "xml", "ini", "hcl"} {
		for _, e := range LanguageExtensions[lang] {
			exts[e] = true
		}
	}
	for _, p := range []string{
		"/etc/nginx/nginx.conf",
		"/etc/ssh/sshd_config",
		"/etc/ssh/ssh_config",
		"/etc/krb5.conf",
		"/etc/ipsec.conf",
		"/etc/ssl/openssl.cnf",
		"/usr/lib/jvm/conf/security/java.security",
		"/srv/app/tls.conf",
		"/srv/app/SSHD_CONFIG",
	} {
		if !IsRelevantFile(p, exts) {
			t.Errorf("IsRelevantFile(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"/srv/app/README", "/srv/app/main.go", "/srv/app/sshd_config.bak"} {
		if IsRelevantFile(p, exts) {
			t.Errorf("IsRelevantFile(%q) = true, want false", p)
		}
	}
}
