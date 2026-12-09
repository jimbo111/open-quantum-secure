// Package configscanner implements a Tier 1 config-file scanner that detects
// cryptographic parameters in YAML, JSON, .properties, .env, TOML, XML, INI, and HCL files.
package configscanner

import (
	"path/filepath"
	"strings"
)

// wellKnownConfigs maps lower-case base filenames to whether they are
// supported config files. false entries are listed for documentation but
// are explicitly excluded (e.g. XML).
var wellKnownConfigs = map[string]bool{
	"application.yml":              true,
	"application.yaml":             true,
	"application.json":             true,
	"application.properties":       true,
	"application-prod.yml":         true,
	"application-prod.yaml":        true,
	"application-dev.yml":          true,
	"application-dev.yaml":         true,
	"application-test.yml":         true,
	"application-test.yaml":        true,
	"application-staging.yml":      true,
	"application-staging.yaml":     true,
	"config.yml":                   true,
	"config.yaml":                  true,
	"config.json":                  true,
	"config.toml":                  true,
	"settings.toml":                true,
	"cargo.toml":                   true,
	"pyproject.toml":               true,
	"netlify.toml":                 true,
	"hugo.toml":                    true,
	".env":                         true,
	".env.local":                   true,
	".env.production":              true,
	".env.development":             true,
	".env.test":                    true,
	".env.staging":                 true,
	"appsettings.json":             true,
	"appsettings.development.json": true,
	"appsettings.production.json":  true,
	"web.config":                   true, // XML — ASP.NET config
	"crypto.properties":            true,
	"security.properties":          true,
	"ssl.properties":               true,
	"tls.properties":               true,
	"cipher.properties":            true,
	"keystore.properties":          true,
	// Well-known XML config files.
	"web.xml":                true, // Java EE deployment descriptor
	"pom.xml":                true, // Maven build (may contain crypto plugin config)
	"applicationcontext.xml": true, // Spring application context
	"server.xml":             true, // Tomcat server config
	"struts.xml":             true, // Struts2 action config
	"hibernate.cfg.xml":      true, // Hibernate ORM config
	"persistence.xml":        true, // JPA persistence unit
	"log4j2.xml":             true, // Log4j2 appender config
	"beans.xml":              true, // CDI / Spring beans
	// Well-known INI/CFG config files.
	"php.ini":     true, // PHP configuration
	"my.cnf":      true, // MySQL configuration
	"my.ini":      true, // MySQL on Windows
	"openssl.cnf": true, // OpenSSL configuration
	"openssl.cfg": true, // OpenSSL configuration (alt)
	"setup.cfg":   true, // Python setup configuration
	"tox.ini":     true, // Tox test runner
	"pytest.ini":  true, // Pytest configuration
	// Well-known HCL/Terraform files.
	"main.tf":          true, // Terraform main config
	"variables.tf":     true, // Terraform variables
	"outputs.tf":       true, // Terraform outputs
	"provider.tf":      true, // Terraform provider config
	"backend.tf":       true, // Terraform backend config
	"terraform.tfvars": true, // Terraform variable values
	// Well-known server config files (.conf is deliberately NOT in
	// configExtensions — only these exact basenames are ingested, so
	// arbitrary *.conf noise stays excluded).
	"nginx.conf":   true, // nginx (directive syntax)
	"httpd.conf":   true, // Apache httpd (directive syntax)
	"apache2.conf": true, // Apache on Debian/Ubuntu (directive syntax)
	"ssl.conf":     true, // Apache/nginx SSL drop-in (directive syntax)
	"tls.conf":     true, // TLS drop-in (directive syntax)
	"krb5.conf":    true, // Kerberos (INI syntax)
	"ipsec.conf":   true, // strongSwan/Libreswan (key=value syntax)
	// Extensionless well-known basenames (would otherwise be rejected by
	// the extension gate below).
	"haproxy.cfg":   true, // HAProxy (see parseHAProxy)
	"sshd_config":   true, // OpenSSH server (directive syntax)
	"ssh_config":    true, // OpenSSH client (directive syntax)
	"java.security": true, // JDK security properties (jdk.tls.*, jdk.certpath.*)
	// Deployment configs that carry TLS settings but sit outside any
	// config-named directory.
	"envoy.yaml":  true,
	"envoy.yml":   true,
	"envoy.json":  true,
	"values.yaml": true, // Helm chart values
	"values.yml":  true,
}

// directiveConfigs maps lower-case basenames that use "directive value1
// value2[;]" line syntax (nginx / Apache / OpenSSH) to true. These are parsed
// by parseDirectives rather than by an extension-selected parser.
var directiveConfigs = map[string]bool{
	"nginx.conf":   true,
	"httpd.conf":   true,
	"apache2.conf": true,
	"ssl.conf":     true,
	"tls.conf":     true,
	"sshd_config":  true,
	"ssh_config":   true,
}

// iniStyleConfConfigs maps lower-case .conf basenames that are INI-shaped
// ([section] headers + key = value) to true. Parsed by parseINI.
var iniStyleConfConfigs = map[string]bool{
	"krb5.conf":  true,
	"ipsec.conf": true,
}

// configExtensions lists file extensions that may contain crypto config.
var configExtensions = map[string]bool{
	".yml":        true,
	".yaml":       true,
	".json":       true,
	".properties": true,
	".toml":       true,
	".xml":        true,
	".config":     true,
	".ini":        true,
	".cfg":        true,
	".cnf":        true,
	".tf":         true,
	".hcl":        true,
	".tfvars":     true,
}

// alwaysScanExtensions are infrastructure-as-code extensions that are
// scanned wherever they live: Terraform/OpenTofu modules are rarely under a
// "config" directory or named after crypto, yet they are where cloud KMS
// keys, TLS policies and certificates are declared.
var alwaysScanExtensions = map[string]bool{
	".tf":     true,
	".tfvars": true,
	".hcl":    true,
}

// sniffExtensions are extensions whose files are scanned when their content
// (not their path) looks like a deployment or TLS config — see
// looksLikeCryptoConfig.
var sniffExtensions = map[string]bool{
	".yaml": true,
	".yml":  true,
	".json": true,
}

// sniffSkipBasenames are large machine-generated YAML/JSON files that are
// never worth parsing even when a dependency name in them contains "tls".
var sniffSkipBasenames = map[string]bool{
	"package-lock.json":   true,
	"npm-shrinkwrap.json": true,
	"pnpm-lock.yaml":      true,
	"composer.json":       true,
	"package.json":        true,
}

// sniffLen is how much of a YAML/JSON file is inspected by content sniffing.
const sniffLen = 4096

// cryptoDirKeywords are path segments that suggest a config directory.
var cryptoDirKeywords = []string{
	"config", "conf", "resources", "settings",
	// deployment trees
	"k8s", "kubernetes", "manifests", "helm", "charts", "kustomize",
	"istio", "envoy", "ingress",
}

// cryptoFileKeywords are base-name substrings that suggest a crypto config file.
var cryptoFileKeywords = []string{
	"config", "crypto", "security", "ssl", "tls", "encrypt", "cipher",
	"keystore", "truststore",
	// deployment manifests that carry TLS policy
	"ingress", "envoy", "istio", "gateway", "destinationrule",
	"peerauthentication", "kms",
}

// webServerDirs are directory names under which every *.conf file is an
// nginx / Apache httpd directive file.
var webServerDirs = map[string]bool{
	"nginx":   true,
	"apache2": true,
	"httpd":   true,
}

// isDirectivePath reports whether path is a directive-syntax server config
// identified by its location rather than its basename:
//
//	**/nginx/**/*.conf, **/apache2/**/*.conf, **/httpd/**/*.conf, conf.d/*.conf
//	**/sites-available/*, **/sites-enabled/*        (any file name)
//	**/sshd_config.d/*.conf, **/ssh_config.d/*.conf
//
// .conf stays out of configExtensions, so arbitrary *.conf files elsewhere
// are still not ingested.
func isDirectivePath(path string) bool {
	slash := strings.ToLower(filepath.ToSlash(path))
	segs := strings.Split(slash, "/")
	if len(segs) < 2 {
		return false
	}
	base := segs[len(segs)-1]
	dirs := segs[:len(segs)-1]
	parent := dirs[len(dirs)-1]
	if base == "" || strings.HasPrefix(base, ".") {
		return false
	}
	if parent == "sites-available" || parent == "sites-enabled" {
		return true
	}
	if !strings.HasSuffix(base, ".conf") {
		return false
	}
	if parent == "sshd_config.d" || parent == "ssh_config.d" || parent == "conf.d" {
		return true
	}
	for _, d := range dirs {
		if webServerDirs[d] {
			return true
		}
	}
	return false
}

// looksLikeCryptoConfig reports whether the head of a YAML/JSON file marks
// it as a config worth parsing: a Kubernetes manifest (apiVersion + kind),
// an Envoy bootstrap/listener, or anything that mentions TLS/cipher/KMS
// settings. head is at most sniffLen bytes.
func looksLikeCryptoConfig(head []byte) bool {
	h := strings.ToLower(string(head))
	if strings.Contains(h, "apiversion") && strings.Contains(h, "kind") {
		return true
	}
	for _, marker := range []string{
		"static_resources", "common_tls_context",
		"tls", "ssl", "cipher", "kms", "minprotocolversion",
	} {
		if strings.Contains(h, marker) {
			return true
		}
	}
	return false
}

// needsContentSniff reports whether path was not selected by isConfigFile
// but has an extension that is scanned when its content qualifies.
func needsContentSniff(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if sniffSkipBasenames[base] {
		return false
	}
	return sniffExtensions[strings.ToLower(filepath.Ext(base))]
}

// isConfigFile returns true if path should be scanned by the config scanner
// on the strength of its path alone. YAML/JSON files it rejects may still be
// scanned after content sniffing (needsContentSniff + looksLikeCryptoConfig).
func isConfigFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))

	// Explicit well-known filenames take priority.
	if v, ok := wellKnownConfigs[base]; ok {
		return v
	}

	// .env files with arbitrary suffixes (e.g. ".env.staging", ".env.local").
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}

	if isDirectivePath(path) || isHAProxyConfig(path) {
		return true
	}

	ext := strings.ToLower(filepath.Ext(path))
	if !configExtensions[ext] {
		return false
	}
	if alwaysScanExtensions[ext] {
		return true
	}

	// For config extensions, require either a crypto-related directory or
	// a crypto-related filename to avoid scanning all YAML/JSON in the repo.
	dir := strings.ToLower(filepath.ToSlash(filepath.Dir(path)))
	for _, kw := range cryptoDirKeywords {
		if strings.Contains(dir, kw) {
			return true
		}
	}
	for _, kw := range cryptoFileKeywords {
		if strings.Contains(base, kw) {
			return true
		}
	}

	return false
}

// ruleBodyKeys are the keys that, next to an "id", make an entry of a
// top-level "rules" list a static-analysis rule: semgrep (pattern,
// patterns, pattern-either, pattern-regex, languages, mode: taint with
// pattern-sources / pattern-sinks) and ast-grep (rule, language).
var ruleBodyKeys = map[string]bool{
	"pattern": true, "patterns": true, "pattern-either": true, "pattern-regex": true,
	"pattern-sources": true, "pattern-sinks": true,
	"languages": true, "language": true, "rule": true,
}

// isScannerRuleFile reports whether the flattened document is a semgrep or
// ast-grep rule file: a document whose only top-level key is a "rules" list
// in which every entry has an "id" and a rule body, or a single ast-grep
// rule document (top-level id, language and rule). A config that merely has
// a "rules" section of its own (firewall rules, alert rules) or other
// top-level settings next to it is not skipped.
func isScannerRuleFile(kvPairs []KeyValue) bool {
	type entry struct{ id, body bool }
	entries := map[string]*entry{}
	top := map[string]bool{}
	for _, kv := range kvPairs {
		rest, ok := strings.CutPrefix(kv.Key, "rules[")
		if !ok {
			name := kv.Key
			if i := strings.IndexAny(name, ".["); i >= 0 {
				name = name[:i]
			}
			top[name] = true
			continue
		}
		end := strings.Index(rest, "].")
		if end < 0 {
			return false // a list of scalars, not of rules
		}
		e := entries[rest[:end]]
		if e == nil {
			e = &entry{}
			entries[rest[:end]] = e
		}
		field := rest[end+2:]
		if i := strings.IndexAny(field, ".["); i >= 0 {
			field = field[:i]
		}
		e.id = e.id || field == "id"
		e.body = e.body || ruleBodyKeys[field]
	}
	if len(entries) == 0 {
		return top["id"] && top["language"] && top["rule"]
	}
	if len(top) > 0 {
		return false
	}
	for _, e := range entries {
		if !e.id || !e.body {
			return false
		}
	}
	return true
}
