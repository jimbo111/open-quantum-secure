package sshprobe

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const engineName = "ssh-probe"

// mlkemDefaultKex is the hybrid method OpenSSH 10.0 made its default
// (RFC 10042, formerly draft-ietf-sshm-mlkem-hybrid-kex).
const mlkemDefaultKex = "mlkem768x25519-sha256"

// kexInitToFindings converts a ProbeResult into findings:
//
//   - one per key-exchange method the server advertises (file "…#kex"),
//   - one per host-key signature algorithm ("…#hostkey"),
//   - one per weak cipher or MAC still offered ("…#cipher", "…#mac").
//
// Pseudo-algorithms that only signal protocol extensions (ext-info-*,
// kex-strict-*) are never reported as algorithms. UnifiedFinding has no
// generic property bag, so the server banner and the strict-KEX (Terrapin
// mitigation) flag are appended to RawIdentifier as "|key=value" pairs.
func kexInitToFindings(result ProbeResult) []findings.UnifiedFinding {
	if result.Error != nil {
		return nil
	}

	basePath := fmt.Sprintf("(ssh-probe)/%s", result.Target)
	props := endpointProps(result)
	guidance := upgradeGuidance(result)
	var ff []findings.UnifiedFinding

	for _, method := range result.KEXMethods {
		if method == "" || isPseudoKex(method) {
			continue
		}

		info := classifyKex(method)
		c := classifyClassicalKex(method)

		// kex.go is authoritative for SSH method names: the generic classifier
		// does not know every SSH-specific spelling of a PQC hybrid.
		if info.pqcPresent {
			c.Risk = quantum.RiskSafe
			c.Severity = quantum.SeverityInfo
			c.Recommendation = "PQC-capable KEX method advertised. No migration required."
			c.HNDLRisk = ""
		} else if guidance != "" {
			c.Recommendation = strings.TrimSpace(c.Recommendation + " " + guidance)
		}

		f := newFinding(basePath+"#kex", method, "kex",
			fmt.Sprintf("ssh-kex:%s|%s%s", method, result.Target, props), c)
		f.PQCPresent = info.pqcPresent
		f.PQCMaturity = info.maturity
		ff = append(ff, f)
	}

	for _, alg := range result.HostKeyAlgs {
		if alg == "" {
			continue
		}
		c := classifyHostKey(alg)
		ff = append(ff, newFinding(basePath+"#hostkey", alg, "signature",
			fmt.Sprintf("ssh-hostkey:%s|%s%s", alg, result.Target, props), c))
	}

	for _, name := range result.Ciphers {
		canonical, ok := weakCipher(name)
		if !ok {
			continue
		}
		c := quantum.ClassifyAlgorithm(canonical, "symmetric", 0)
		ff = append(ff, newFinding(basePath+"#cipher", canonical, "symmetric",
			fmt.Sprintf("ssh-cipher:%s|%s%s", name, result.Target, props), c))
	}

	for _, name := range result.MACs {
		canonical, ok := weakMAC(name)
		if !ok {
			continue
		}
		c := quantum.ClassifyAlgorithm(canonical, "mac", 0)
		if canonical == "HMAC-SHA1" {
			// HMAC-SHA1 is not practically broken as a MAC (SHA-1's collision
			// weakness does not carry over), so it is reported for inventory
			// and policy purposes at low severity rather than as critical.
			c.Severity = quantum.SeverityLow
			c.Recommendation = "HMAC-SHA1 is still offered. Disable it in favour of hmac-sha2-256/512 (ETM variants) or an AEAD cipher."
		}
		ff = append(ff, newFinding(basePath+"#mac", canonical, "mac",
			fmt.Sprintf("ssh-mac:%s|%s%s", name, result.Target, props), c))
	}

	return ff
}

func newFinding(file, name, primitive, rawID string, c quantum.Classification) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location: findings.Location{
			File:         file,
			Line:         0,
			ArtifactType: "ssh-endpoint",
		},
		Algorithm: &findings.Algorithm{
			Name:      name,
			Primitive: primitive,
		},
		Confidence:      findings.ConfidenceHigh,
		SourceEngine:    engineName,
		Reachable:       findings.ReachableYes,
		RawIdentifier:   rawID,
		QuantumRisk:     findings.QuantumRisk(c.Risk),
		Severity:        findings.Severity(c.Severity),
		Recommendation:  c.Recommendation,
		HNDLRisk:        c.HNDLRisk,
		TargetAlgorithm: c.TargetAlgorithm,
		TargetStandard:  c.TargetStandard,
		MigrationEffort: c.MigrationEffort,
	}
}

// classifyClassicalKex classifies a KEX method name. The generic classifier
// does not recognise the SSH spellings of the Curve25519/Curve448 exchanges
// (it returns "unknown"), yet they are ECDH and fall to Shor's algorithm like
// any other; for those the verdict of the underlying curve is used.
func classifyClassicalKex(method string) quantum.Classification {
	c := quantum.ClassifyAlgorithm(method, "kex", 0)
	if c.Risk != quantum.RiskUnknown {
		return c
	}
	var curve string
	switch {
	case strings.HasPrefix(method, "curve25519-"):
		curve = "X25519"
	case strings.HasPrefix(method, "curve448-"):
		curve = "X448"
	default:
		return c
	}
	if cc := quantum.ClassifyAlgorithm(curve, "key-agree", 0); cc.Risk != quantum.RiskUnknown {
		return cc
	}
	c.Risk = quantum.RiskVulnerable
	c.Severity = quantum.SeverityHigh
	return c
}

// classifyHostKey classifies a server_host_key_algorithms entry. Certificate
// variants (…-cert-v01@openssh.com) and FIDO variants (sk-…) use the same
// signature scheme as their base algorithm.
func classifyHostKey(alg string) quantum.Classification {
	c := quantum.ClassifyAlgorithm(alg, "signature", 0)
	if c.Risk == quantum.RiskUnknown {
		if family := hostKeyFamily(alg); family != "" {
			c = quantum.ClassifyAlgorithm(family, "signature", 0)
		}
	}
	if alg == "ssh-rsa" || alg == "ssh-dss" {
		c.Recommendation = strings.TrimSpace(c.Recommendation +
			" This algorithm also signs with SHA-1, which OpenSSH has disabled by default since 8.8.")
	}
	return c
}

func hostKeyFamily(alg string) string {
	base := strings.TrimPrefix(alg, "sk-")
	base = strings.TrimSuffix(base, "@openssh.com")
	base = strings.TrimSuffix(base, "-cert-v01")
	switch {
	case base == "ssh-rsa" || strings.HasPrefix(base, "rsa-sha2-"):
		return "RSA"
	case strings.HasPrefix(base, "ecdsa-sha2-"):
		return "ECDSA"
	case base == "ssh-ed25519":
		return "Ed25519"
	case base == "ssh-ed448":
		return "Ed448"
	case base == "ssh-dss":
		return "DSA"
	}
	return ""
}

// weakCipher maps an SSH cipher name that should no longer be offered to the
// canonical algorithm name the classifier knows.
func weakCipher(name string) (string, bool) {
	switch {
	case name == "3des-cbc" || name == "3des-ctr":
		return "3DES", true
	case name == "des-cbc" || name == "des-cbc@ssh.com":
		return "DES", true
	case strings.HasPrefix(name, "arcfour"):
		return "RC4", true
	case strings.HasPrefix(name, "blowfish-"):
		return "Blowfish", true
	}
	return "", false
}

// weakMAC maps an SSH MAC name built on MD5 or SHA-1 to its canonical name.
// Covers the truncated (-96) and encrypt-then-MAC (-etm@openssh.com) variants.
func weakMAC(name string) (string, bool) {
	switch {
	case strings.HasPrefix(name, "hmac-md5"):
		return "HMAC-MD5", true
	case strings.HasPrefix(name, "hmac-sha1"):
		return "HMAC-SHA1", true
	}
	return "", false
}

// isPseudoKex reports whether a kex_algorithms entry is an extension marker
// rather than a key-exchange method: ext-info-c/-s (RFC 8308) and the
// kex-strict-*-v00@openssh.com strict-KEX markers.
func isPseudoKex(method string) bool {
	return strings.HasPrefix(method, "ext-info-") || strings.HasPrefix(method, "kex-strict-")
}

// endpointProps renders per-endpoint properties appended to RawIdentifier.
func endpointProps(r ProbeResult) string {
	var b strings.Builder
	if r.ServerID != "" {
		b.WriteString("|banner=" + r.ServerID)
		// kex-strict is the Terrapin (CVE-2023-48795) countermeasure; its
		// presence is a positive property of the endpoint.
		strict := false
		for _, m := range r.KEXMethods {
			if strings.HasPrefix(m, "kex-strict-s-") {
				strict = true
			}
		}
		b.WriteString("|kex-strict=" + strconv.FormatBool(strict))
	}
	return b.String()
}

// upgradeGuidance returns advice for servers that identify as OpenSSH older
// than 10.0 and do not offer mlkem768x25519-sha256. Empty otherwise.
func upgradeGuidance(r ProbeResult) string {
	for _, m := range r.KEXMethods {
		if m == mlkemDefaultKex {
			return ""
		}
	}
	major, ok := openSSHMajor(r.ServerID)
	if !ok || major >= 10 {
		return ""
	}
	version := r.ServerID[strings.Index(r.ServerID, "OpenSSH_"):]
	if i := strings.IndexByte(version, ' '); i >= 0 {
		version = version[:i]
	}
	return fmt.Sprintf("Server identifies as %s: upgrade to OpenSSH 10.0 or later, where %s is the default key exchange.",
		version, mlkemDefaultKex)
}

// openSSHMajor extracts the major version from a banner such as
// "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".
func openSSHMajor(banner string) (int, bool) {
	i := strings.Index(banner, "OpenSSH_")
	if i < 0 {
		return 0, false
	}
	rest := banner[i+len("OpenSSH_"):]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	n, err := strconv.Atoi(rest[:j])
	if err != nil {
		return 0, false
	}
	return n, true
}
