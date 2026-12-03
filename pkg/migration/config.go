package migration

import (
	"path/filepath"
	"strings"
)

// configServerType returns one of "nginx", "apache", "haproxy", "ssh",
// "terraform" or "generic" based on whether the file name or path contains a
// recognisable keyword (case-insensitive). Paths that match none of the known
// servers return "generic" — they must NOT silently default to nginx (B5): a
// generic-guidance snippet is the only safe thing to emit for a server we
// can't identify, since nginx directives are wrong syntax for anything else.
func configServerType(filePath string) string {
	lower := strings.ToLower(filepath.ToSlash(filePath))
	base := strings.ToLower(filepath.Base(filePath))
	switch {
	case strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".tfvars"):
		return "terraform"
	case strings.Contains(lower, "haproxy"):
		return "haproxy"
	case strings.Contains(lower, "apache") || strings.Contains(lower, "httpd"):
		return "apache"
	case strings.Contains(lower, "nginx"):
		return "nginx"
	case base == "sshd_config" || base == "ssh_config" ||
		strings.Contains(lower, "/sshd_config.d/") || strings.Contains(lower, "/ssh/"):
		return "ssh"
	default:
		return "generic"
	}
}

// isExtensionlessConfigPath reports whether filePath looks like a server
// configuration file even though it has no file extension (e.g.
// /etc/nginx/sites-available/default, /etc/ssh/sshd_config).
func isExtensionlessConfigPath(filePath string) bool {
	if filepath.Ext(filePath) != "" {
		return false
	}
	lower := strings.ToLower(filepath.ToSlash(filePath))
	base := strings.ToLower(filepath.Base(filePath))
	if base == "sshd_config" || base == "ssh_config" {
		return true
	}
	for _, marker := range []string{"/nginx/", "/apache/", "/apache2/", "/httpd/", "/haproxy/", "/ssh/"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// certFileStem names the example PQC certificate files after the target
// family: "ML-DSA-65" → "mldsa", "SLH-DSA-SHA2-128f" → "slhdsa".
func certFileStem(targetAlg string) string {
	switch targetFamily(targetAlg) {
	case targetSLHDSA:
		return "slhdsa"
	case targetMLDSA:
		return "mldsa"
	}
	return "pqc"
}

// certGenComment returns the commented OpenSSL commands that create a
// self-signed certificate for target, plus the deployment caveat. Every line
// is a "#" comment, valid in nginx, Apache, HAProxy and generic configs.
func certGenComment(target string) string {
	stem := certFileStem(target)
	return `# Generate the key and a self-signed certificate (OpenSSL 3.5+):
#   openssl genpkey -algorithm ` + target + ` -out server-` + stem + `.key
#   openssl req -new -x509 -key server-` + stem + `.key -out server-` + stem + `.crt -days 365 -subj "/CN=service.internal"
# ` + target + ` certificates are for private PKI and internal mTLS until public CAs and
# mainstream clients support them; clients without support keep using the classical certificate.`
}

// configSnippet generates a server-specific PQC migration snippet for config
// files. The filePath is used to detect whether the target is nginx, Apache,
// HAProxy, OpenSSH or Terraform (configServerType); paths matching none of
// those get a generic guidance snippet rather than defaulting to any one
// server's syntax (B5 — SSH and unrecognised configs must never receive nginx
// directives).
//
// Certificate snippets are dual-certificate: the existing RSA/ECDSA
// certificate stays and a certificate for target is added next to it.
// Replacing the only certificate with ML-DSA would lock out every client
// that cannot verify it yet.
func configSnippet(c snippetCtx, filePath string) *Snippet {
	server := configServerType(filePath)
	target := c.target
	std := pqcStdSuffix(target)

	if c.family == "sign" {
		// The certificate must carry a signature algorithm; a caller that
		// passes something else gets the ML-DSA default.
		if tf := targetFamily(target); tf != targetMLDSA && tf != targetSLHDSA {
			target = "ML-DSA-65"
			std = pqcStdSuffix(target)
		}
		stem := certFileStem(target)
		dual := "Keep the existing RSA/ECDSA certificate and add a second " + target + std +
			" certificate next to it (dual-certificate deployment); use it for private PKI and internal mTLS until clients support it."

		switch server {
		case "apache":
			before := `# Apache TLS certificate (classical only)
SSLCertificateFile    /etc/ssl/certs/server-rsa.crt
SSLCertificateKeyFile /etc/ssl/private/server-rsa.key`

			after := `# Keep the classical certificate for clients without ` + target + ` support.
SSLCertificateFile    /etc/ssl/certs/server-rsa.crt
SSLCertificateKeyFile /etc/ssl/private/server-rsa.key
# Add a second ` + target + ` certificate; mod_ssl offers the one each client can verify.
SSLCertificateFile    /etc/ssl/certs/server-` + stem + `.crt
SSLCertificateKeyFile /etc/ssl/private/server-` + stem + `.key
` + certGenComment(target)

			return &Snippet{Language: "config", Before: before, After: after, Explanation: dual}

		case "haproxy":
			before := `# Classical RSA certificate bundle (cert + key in one file per HAProxy convention)
bind *:443 ssl crt /etc/haproxy/certs/server-rsa.pem`

			after := `# Keep the classical bundle and add a second ` + target + ` bundle (cert + key in one file);
# needs an HAProxy build linked against OpenSSL 3.5+.
bind *:443 ssl crt /etc/haproxy/certs/server-rsa.pem crt /etc/haproxy/certs/server-` + stem + `.pem
` + certGenComment(target) + `
#   cat server-` + stem + `.crt server-` + stem + `.key > /etc/haproxy/certs/server-` + stem + `.pem`

			return &Snippet{Language: "config", Before: before, After: after, Explanation: dual + " Applies to the HAProxy bind directive."}

		case "nginx":
			before := `# Certificate key type (classical RSA)
ssl_certificate     /etc/ssl/certs/server-rsa.crt;
ssl_certificate_key /etc/ssl/private/server-rsa.key;`

			after := `# Keep the classical certificate for clients without ` + target + ` support.
ssl_certificate     /etc/ssl/certs/server-rsa.crt;
ssl_certificate_key /etc/ssl/private/server-rsa.key;
# Add a second ` + target + ` certificate; nginx serves the one each client can verify.
ssl_certificate     /etc/ssl/certs/server-` + stem + `.crt;
ssl_certificate_key /etc/ssl/private/server-` + stem + `.key;
` + certGenComment(target)

			return &Snippet{Language: "config", Before: before, After: after, Explanation: dual}

		case "terraform":
			return terraformSnippet(c)

		case "ssh":
			// OpenSSH ships no post-quantum signature algorithm, so there is
			// no key type to switch to. Say so, and point at the change that
			// does help today, instead of the "unrecognised config" text.
			before := `# Classical host / user key signature algorithm
# e.g. HostKeyAlgorithms rsa-sha2-512,ecdsa-sha2-nistp256`

			after := `# OpenSSH has no standardised post-quantum signature algorithm for host or user
# keys (as of OpenSSH 10.0), so there is no ` + target + ` key type to configure yet.
# Signatures are not exposed to harvest-now-decrypt-later. Protect sessions now with
# hybrid post-quantum key exchange and keep Ed25519 keys until PQ signatures ship:
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
# mlkem768x25519-sha256 needs OpenSSH 9.9+: validate with "sshd -t" before reload.`

			return &Snippet{
				Language: "config",
				Before:   before,
				After:    after,
				Explanation: "OpenSSH has no post-quantum signature algorithm yet (planned target: " + target + std +
					"); enable hybrid post-quantum key exchange now and migrate host and user keys when OpenSSH adds one.",
			}

		default: // "generic" — no server-specific directive can be assumed
			// safely, so fall through to generic guidance.
			return genericConfigSnippet(c.family, target)
		}
	}

	// TLS cipher / group configuration for key-exchange algorithms.
	switch server {
	case "apache":
		before := `# Apache TLS key-exchange groups (classical only)
SSLOpenSSLConfCmd Curves prime256v1:secp384r1`

		after := `# Apache TLS key-exchange groups — add the PQC hybrid group first (OpenSSL 3.5+)
SSLOpenSSLConfCmd Curves X25519MLKEM768:prime256v1:secp384r1`

		return &Snippet{
			Language:    "config",
			Before:      before,
			After:       after,
			Explanation: "Add X25519MLKEM768 to the Apache TLS key-exchange group list to enable PQC hybrid key exchange (FIPS 203).",
		}

	case "haproxy":
		before := `bind *:443 ssl crt /etc/haproxy/certs/ curves secp256r1:secp384r1`

		after := `bind *:443 ssl crt /etc/haproxy/certs/ curves X25519MLKEM768:secp256r1:secp384r1`

		return &Snippet{
			Language:    "config",
			Before:      before,
			After:       after,
			Explanation: "Add X25519MLKEM768 to HAProxy TLS curve list to enable PQC hybrid key exchange (FIPS 203).",
		}

	case "nginx":
		before := `# TLS curve preference (classical only)
ssl_ecdh_curve secp384r1:prime256v1;`

		after := `# TLS curve preference — add X25519MLKEM768 for PQC hybrid key exchange
ssl_ecdh_curve X25519MLKEM768:secp384r1:prime256v1;`

		return &Snippet{
			Language:    "config",
			Before:      before,
			After:       after,
			Explanation: "Add X25519MLKEM768 to TLS curve list to enable PQC hybrid key exchange (FIPS 203).",
		}

	case "ssh":
		// "^" prepends to the built-in default list instead of replacing it,
		// so classical fallbacks stay available to older peers.
		//
		// mlkem768x25519-sha256: OpenSSH 9.9+ (default since 10.0), hybrid
		// ML-KEM-768/X25519. sntrup761x25519-sha512@openssh.com: OpenSSH 8.5+
		// (default since 9.0); the un-suffixed sntrup761x25519-sha512 alias
		// only exists from 9.9, so the @openssh.com spelling is used.
		before := `# sshd_config / ssh_config (classical key exchange only)
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256`

		after := `# "^" prepends to the default list instead of replacing it, so classical
# key exchange stays available as a fallback for older peers.
# mlkem768x25519-sha256: OpenSSH 9.9+ (default since 10.0), ML-KEM-768 hybrid (FIPS 203).
# sntrup761x25519-sha512@openssh.com: OpenSSH 8.5+ (default since 9.0).
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
# An OpenSSH older than 9.9 rejects the unknown mlkem768x25519-sha256 name and
# refuses to start: validate with "sshd -t" before reload.`

		return &Snippet{
			Language:    "config",
			Before:      before,
			After:       after,
			Explanation: "Prepend the hybrid post-quantum key exchanges mlkem768x25519-sha256 (OpenSSH 9.9+, FIPS 203) and sntrup761x25519-sha512@openssh.com (OpenSSH 8.5+) to KexAlgorithms; validate with sshd -t before reload.",
		}

	case "terraform":
		return terraformSnippet(c)

	default: // "generic" — no server-specific directive can be assumed safely.
		return genericConfigSnippet(c.family, "ML-KEM-768")
	}
}

// terraformSnippet gives load-balancer guidance for Terraform files. Cloud
// TLS policy names change with every release, so the snippet shows how to
// list the provider's post-quantum policies instead of hardcoding one.
func terraformSnippet(c snippetCtx) *Snippet {
	if c.family == "sign" {
		before := `# Classical key or certificate resource
resource "tls_private_key" "server" {
  algorithm = "RSA"
  rsa_bits  = 2048
}`
		after := `# Terraform's tls provider cannot create ` + c.target + ` keys. Issue the PQC certificate
# outside Terraform (OpenSSL 3.5+ or your private CA) and reference it as data, keeping
# the classical certificate in place for clients without ` + c.target + ` support.
` + certGenComment(c.target)
		return &Snippet{
			Language: "config",
			Before:   before,
			After:    after,
			Explanation: "Keep the classical certificate resource and add an " + c.target + pqcStdSuffix(c.target) +
				" certificate issued outside Terraform for private PKI and internal mTLS.",
		}
	}

	before := `resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06" # classical key exchange only
}`
	after := `resource "aws_lb_listener" "https" {
  protocol = "HTTPS"
  # Select a post-quantum TLS security policy (hybrid ML-KEM key exchange). Policy names
  # are versioned; list the ones your region offers and pick the newest "PQ" policy:
  #   aws elbv2 describe-ssl-policies --query "SslPolicies[].Name" --output text | tr '\t' '\n' | grep -i pq
  ssl_policy = var.pq_tls_security_policy
}`
	return &Snippet{
		Language:    "config",
		Before:      before,
		After:       after,
		Explanation: "Switch the load-balancer listener to a post-quantum TLS security policy so it negotiates hybrid ML-KEM key exchange (X25519MLKEM768, FIPS 203); other clouds expose the same choice as a TLS/SSL policy setting.",
	}
}

// genericConfigSnippet returns server-agnostic migration guidance for config
// paths where configServerType could not identify a known server (or, for
// the "sign" family, identified "ssh" — SSH host-key signatures have no
// shipping NIST-standard PQC replacement, so no specific directive is safe to
// assume). defaultTarget names the algorithm to recommend when the caller
// didn't already bake one into an existing directive example.
func genericConfigSnippet(family, defaultTarget string) *Snippet {
	if family == "sign" {
		before := `# Classical certificate/key configuration (directive names vary by server)
# e.g. certificate_file = /etc/ssl/certs/server-rsa.crt`

		after := `# Keep the classical certificate and add an ` + defaultTarget + pqcStdSuffix(defaultTarget) + ` certificate next to it
# if your server supports more than one certificate.
` + certGenComment(defaultTarget) + `
# This config format was not recognised — consult your server's documentation
# for its certificate/key directive name; do not assume another server's syntax.`

		return &Snippet{
			Language:    "config",
			Before:      before,
			After:       after,
			Explanation: "Add an " + defaultTarget + pqcStdSuffix(defaultTarget) + " certificate alongside the classical one — unrecognised config format, apply to your server's certificate directive.",
		}
	}

	before := `# Classical TLS/key-exchange configuration (directive names vary by server)
# e.g. key_exchange_curves = secp256r1`

	after := `# Add a PQC hybrid key-exchange group, e.g. X25519MLKEM768` + pqcStdSuffix("ML-KEM-768") + `.
# This config format was not recognised — consult your server's documentation
# for its cipher/curve/key-exchange directive name; do not assume another server's syntax.`

	return &Snippet{
		Language:    "config",
		Before:      before,
		After:       after,
		Explanation: "Add a PQC hybrid key-exchange group (e.g. X25519MLKEM768, FIPS 203) — unrecognised config format, apply to your server's cipher/curve directive.",
	}
}
