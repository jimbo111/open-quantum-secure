package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

// ProbeResult captures the TLS handshake data from a single endpoint.
type ProbeResult struct {
	Target            string // original host:port
	ResolvedIP        string // IP used for connection (DNS-pinned)
	TLSVersion        uint16
	CipherSuiteID     uint16
	CipherSuiteName   string
	NegotiatedGroupID uint16 // IANA SupportedGroup codepoint from ConnectionState().CurveID; 0 = none/unknown
	LeafCertKeyAlgo   string // "RSA", "ECDSA", "Ed25519"
	LeafCertKeySize   int    // bits
	LeafCertSigAlgo   string // human-readable sig alg, e.g. "SHA256-RSA", "mldsa65"
	LeafCertSigAlgOID string // dotted OID, e.g. "2.16.840.1.101.3.4.3.18"; empty for unknown
	// CertChain describes every certificate the server presented, in wire
	// order (leaf first). Intermediates carry their own keys and signatures,
	// and all of them have to be replaced for the chain to be quantum-safe.
	CertChain   []CertInfo
	Verified    bool   // true if manual cert verification passed
	VerifyError string // non-empty if verification failed
	Error       error  // non-nil means handshake failed entirely
	Duration    time.Duration

	// Size-based passive detection fields (Sprint 2, S2.1–S2.3).
	// Diagnostic: surfaced in JSON output via /dashboard only; not consumed by classifier.
	IncomingSegments int64 // approximate number of incoming TCP segments during handshake
	// Diagnostic: surfaced in JSON output via /dashboard only; not consumed by classifier.
	OutgoingSegments     int64  // approximate number of outgoing TCP segments during handshake
	BytesIn              int64  // total bytes received during handshake (authoritative volume signal)
	BytesOut             int64  // total bytes sent during handshake (authoritative volume signal)
	HandshakeVolumeClass string // "classical", "hybrid-kem", "full-pqc", or "unknown" (S2.3)

	// ECH detection fields (Sprint 2, S2.4).
	ECHDetected bool // true when Encrypted Client Hello is detected
	// Diagnostic: surfaced in JSON output via /dashboard only; not consumed by classifier.
	ECHSource string // "dns-https-rr", "tls-ext", or "" when not detected

	// Deep-probe fields (Sprint 7, S7.4).
	// DeepProbeAcceptedGroups lists IANA SupportedGroup codepoints for which the
	// server returned a ServerHello (not HRR, not Alert) during the raw probe pass.
	DeepProbeAcceptedGroups []uint16
	// DeepProbeHRRGroups lists IANA SupportedGroup codepoints named by the server
	// via HelloRetryRequest. HRR means "supported but not the server's first choice" —
	// positive PQC evidence worth recording separately from full ServerHello acceptance.
	DeepProbeHRRGroups []uint16

	// Sprint 8 enumeration fields (--enumerate-groups / --enumerate-sigalgs / --detect-server-preference).
	// Set on the ProbeResult for a target when the corresponding flag is enabled.

	// EnumAcceptedGroups lists groups where the server sent ServerHello (full acceptance).
	// From --enumerate-groups (GroupEnumResult.AcceptedGroups).
	EnumAcceptedGroups []uint16
	// EnumHRRGroups lists groups the server named via HRR (supported, not first choice).
	// From --enumerate-groups (GroupEnumResult.HRRGroups).
	EnumHRRGroups []uint16
	// EnumSupportedSigAlgs lists TLS SignatureScheme codepoints provisionally accepted.
	// From --enumerate-sigalgs (SigAlgEnumResult.AcceptedSigAlgs).
	EnumSupportedSigAlgs []uint16
	// EnumServerPrefGroup is the IANA codepoint the server chose in the forward-order
	// probe during --detect-server-preference.
	EnumServerPrefGroup uint16
	// EnumServerPrefMode classifies the server's preference behaviour:
	// "server-fixed", "client-order", or "indeterminate".
	EnumServerPrefMode string
	// EnumerationMode records which S8 passes ran; joined by "+" (e.g. "groups+preference").
	EnumerationMode string
	// EnumTruncated is true when at least one enumeration pass returned partial results
	// (some probes succeeded before the context expired or a transport error occurred).
	EnumTruncated bool
	// EnumTruncationReason is a human-readable explanation set when EnumTruncated is true.
	EnumTruncationReason string

	// TLS 1.2 fallback probe fields (Sprint 9, Feature 3).
	// Set after the primary TLS 1.3 probe when the target negotiated PQC and
	// --skip-tls12-fallback is not set. AcceptedTLS12=true means the server also
	// accepted a TLS 1.2 handshake — a downgrade vulnerability when PQC is present.
	AcceptedTLS12        bool   // true when server accepted TLS 1.2
	TLS12CipherSuite     uint16 // cipher suite ID negotiated in TLS 1.2 handshake
	TLS12CipherSuiteName string // human-readable name of the TLS 1.2 cipher suite

	// Raw-ClientHello fallback fields (see fallback.go). RawFallback is true
	// when crypto/tls could not complete the handshake and the TLS version,
	// cipher suite and group above were read from the plaintext ServerHello
	// of a hand-built ClientHello instead. No certificate was observed in
	// that case: CertChain and the Leaf* fields stay empty.
	RawFallback bool
	// RawFallbackCause is the crypto/tls handshake error that triggered it.
	RawFallbackCause string
	// FallbackSigSchemes lists the TLS SignatureScheme codepoints outside
	// crypto/tls's list that the server holds a certificate for (it answered
	// a ClientHello offering only that scheme with a ServerHello).
	FallbackSigSchemes []uint16
	// FallbackSigInconclusive is true when the server answered the control
	// scheme too, so the per-scheme probes identified nothing.
	FallbackSigInconclusive bool
	// ExtraProbes counts the connections the fallback opened, so the
	// follow-up phases charge them to the per-target probe budget.
	ExtraProbes int

	// Dual-certificate check fields (see dualcert.go). AltPQSigSchemes lists
	// the ML-DSA SignatureScheme codepoints the server holds a certificate
	// for in addition to the classical certificate it presented in the
	// completed handshake. That ML-DSA certificate was not observed.
	AltPQSigSchemes []uint16
	// AltPQSigInconclusive is true when the server answered a ClientHello
	// offering only ML-DSA schemes but the scheme could not be validated
	// (it answered the control scheme as well).
	AltPQSigInconclusive bool
}

// CertInfo is the cryptographic summary of one certificate in the presented chain.
type CertInfo struct {
	KeyAlgo    string    // subject public key algorithm: "RSA", "ECDSA", "Ed25519", ...
	KeySize    int       // bits; 0 when not applicable or unknown
	SigAlgo    string    // algorithm the issuer signed this certificate with
	SigAlgOID  string    // dotted OID of SigAlgo; empty when it could not be parsed
	NotAfter   time.Time // end of validity
	IsCA       bool      // basicConstraints CA flag
	SelfSigned bool      // subject == issuer (a root sent in the chain)
}

// certInfoFrom extracts the CertInfo for one parsed certificate.
//
// For known algorithms Go's SignatureAlgorithm.String() returns a readable
// name (e.g. "SHA256-RSA"). For PQC algorithms not yet in the standard library
// it returns "UnknownSignatureAlgorithm"; the OID is then read from the raw
// TBSCertificate and resolved through the PQC OID table (e.g. "mldsa65"),
// then through the classical one (e.g. "md2WithRSAEncryption", which Go no
// longer parses). Only an OID in neither table is reported as "unknown-<oid>".
func certInfoFrom(cert *x509.Certificate) CertInfo {
	ci := CertInfo{
		NotAfter:   cert.NotAfter,
		IsCA:       cert.IsCA,
		SelfSigned: len(cert.RawSubject) > 0 && bytes.Equal(cert.RawSubject, cert.RawIssuer),
	}
	ci.KeyAlgo, ci.KeySize = extractKeyInfo(cert)
	ci.SigAlgOID = extractSigAlgOIDFromRawTBS(cert.RawTBSCertificate)
	name := cert.SignatureAlgorithm.String()
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || name == "UnknownSignatureAlgorithm" {
		if pqcName := quantum.LookupPQCSigAlgName(ci.SigAlgOID); pqcName != "" {
			name = pqcName
		} else if classical := quantum.LookupClassicalSigAlgName(ci.SigAlgOID); classical != "" {
			// A classical algorithm crypto/x509 does not name — MD2 or MD4
			// with RSA, a SHA-224 form, RSASSA-PSS with unusual parameters.
			name = classical
		} else if ci.SigAlgOID != "" {
			oid := ci.SigAlgOID
			if len(oid) > 128 {
				oid = oid[:128]
			}
			name = "unknown-" + oid
		}
	}
	ci.SigAlgo = name
	return ci
}

// ProbeOpts configures a single TLS probe.
type ProbeOpts struct {
	Insecure    bool
	DenyPrivate bool
	Timeout     time.Duration
	CACertPath  string

	// DetectECH controls whether the probe performs DNS HTTPS RR (Type=65)
	// queries to detect Encrypted Client Hello support. Off by default
	// because every successful TLS probe would emit one DNS query per
	// host — leaking the scanned hostname to the resolver (and, under
	// DenyPrivate, to the public fallback 1.1.1.1/8.8.8.8 when the
	// system resolver is private). Opt in with --detect-ech.
	DetectECH bool
}

// probe connects to a TLS endpoint, captures handshake data, and optionally
// verifies the certificate chain. It always uses InsecureSkipVerify=true at
// the TLS layer to ensure VerifyPeerCertificate fires even for invalid certs
// (Go aborts the callback chain if normal verification fails first).
// Manual verification is performed in application code afterward.
func probe(ctx context.Context, target string, opts ProbeOpts) ProbeResult {
	start := time.Now()
	result := ProbeResult{Target: target}

	host, port, err := parseHostPort(target)
	if err != nil {
		result.Error = err
		result.Duration = time.Since(start)
		return result
	}

	// DNS resolution with pinning.
	resolvedIP, err := resolveAndValidate(ctx, host, opts.DenyPrivate)
	if err != nil {
		result.Error = err
		result.Duration = time.Since(start)
		return result
	}
	result.ResolvedIP = resolvedIP

	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	// Dial TCP to the resolved IP (DNS pinning prevents rebinding).
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(resolvedIP, port))
	if err != nil {
		result.Error = fmt.Errorf("TCP dial to %s (%s): %w", target, resolvedIP, err)
		result.Duration = time.Since(start)
		return result
	}

	// Wrap the raw connection in a countingConn to observe handshake byte volumes
	// and segment counts. This is the S2.1 instrumentation layer.
	counting := newCountingConn(rawConn)

	// Capture certs via callback. Always use InsecureSkipVerify=true so the
	// callback fires even for expired/self-signed certs (Round 3 critical finding).
	var capturedCerts []*x509.Certificate
	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // intentional: capture certs before manual verify
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			for _, raw := range rawCerts {
				cert, parseErr := x509.ParseCertificate(raw)
				if parseErr == nil {
					capturedCerts = append(capturedCerts, cert)
				}
			}
			return nil
		},
	}

	// Load custom CA if provided.
	if opts.CACertPath != "" {
		pool, poolErr := loadCACert(opts.CACertPath)
		if poolErr != nil {
			result.Error = fmt.Errorf("load CA cert: %w", poolErr)
			rawConn.Close()
			result.Duration = time.Since(start)
			return result
		}
		tlsCfg.RootCAs = pool
	}

	tlsConn := tls.Client(counting, tlsCfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		result.Error = fmt.Errorf("TLS handshake with %s: %w", target, err)
		// The server (or crypto/tls) aborted at the TLS level. That is what
		// a server whose certificate needs a signature scheme Go does not
		// offer — ML-DSA above all — looks like; ask again with raw
		// ClientHellos before writing the target off.
		if isTLSAlertError(err) && ctx.Err() == nil {
			tlsConn.Close()
			fbCtx, fbCancel := context.WithTimeout(ctx, fallbackBudget(timeout))
			fb, ok := rawFallbackFn(fbCtx, net.JoinHostPort(resolvedIP, port), fallbackSNI(host), timeout)
			fbCancel()
			result.ExtraProbes = fb.Probes
			if ok {
				result.RawFallback = true
				result.RawFallbackCause = err.Error()
				result.Error = nil
				result.TLSVersion = tlsVersion13
				result.CipherSuiteID = fb.CipherSuite
				result.CipherSuiteName = tls.CipherSuiteName(fb.CipherSuite)
				result.NegotiatedGroupID = fb.Group
				result.FallbackSigSchemes = fb.SigSchemes
				result.FallbackSigInconclusive = fb.SigInconclusive
				result.Verified = false
				result.VerifyError = "certificate not observed (encrypted in TLS 1.3; raw ClientHello fallback)"
				if opts.DetectECH {
					result.ECHDetected, result.ECHSource = detectECH(ctx, host, opts.Timeout, opts.DenyPrivate)
				}
			}
		}
		result.Duration = time.Since(start)
		return result
	}

	state := tlsConn.ConnectionState()
	result.TLSVersion = state.Version
	result.CipherSuiteID = state.CipherSuite
	result.CipherSuiteName = tls.CipherSuiteName(state.CipherSuite)
	// CurveID carries the IANA SupportedGroup codepoint negotiated during the
	// handshake (e.g., 0x11EC for X25519MLKEM768, 0x001d for X25519). It is 0
	// for TLS 1.2 sessions that used an RSA KEM (no ECDHE, no named group).
	// tls.CurveID is a uint16 alias, so the conversion is always safe.
	result.NegotiatedGroupID = uint16(state.CurveID)

	// Populate S2.1 size-based observability fields from countingConn.
	result.IncomingSegments = counting.ReadCalls()
	result.OutgoingSegments = counting.WriteCalls()
	result.BytesIn = counting.BytesIn()
	result.BytesOut = counting.BytesOut()
	result.HandshakeVolumeClass = ClassifyHandshakeVolume(result.BytesIn + result.BytesOut).String()

	// Detect ECH (S2.4) — opt-in via --detect-ech. The probe emits a DNS
	// HTTPS RR query per host, leaking the scanned hostname to the
	// resolver. Default-off avoids that leak; users who need ECH-presence
	// signals explicitly opt in.
	if opts.DetectECH {
		echDetected, echSource := detectECH(ctx, host, opts.Timeout, opts.DenyPrivate)
		result.ECHDetected = echDetected
		result.ECHSource = echSource
	}

	// Extract cert info for the whole presented chain; the Leaf* fields
	// mirror entry 0.
	for _, c := range capturedCerts {
		result.CertChain = append(result.CertChain, certInfoFrom(c))
	}
	if len(result.CertChain) > 0 {
		leaf := result.CertChain[0]
		result.LeafCertKeyAlgo, result.LeafCertKeySize = leaf.KeyAlgo, leaf.KeySize
		result.LeafCertSigAlgOID = leaf.SigAlgOID
		result.LeafCertSigAlgo = leaf.SigAlgo
	}

	// Manual certificate verification (unless --tls-insecure).
	if !opts.Insecure && len(capturedCerts) > 0 {
		verifyOpts := x509.VerifyOptions{
			DNSName: host,
		}
		if tlsCfg.RootCAs != nil {
			verifyOpts.Roots = tlsCfg.RootCAs
		}
		// Build intermediates from captured chain.
		if len(capturedCerts) > 1 {
			intermediates := x509.NewCertPool()
			for _, c := range capturedCerts[1:] {
				intermediates.AddCert(c)
			}
			verifyOpts.Intermediates = intermediates
		}
		if _, verifyErr := capturedCerts[0].Verify(verifyOpts); verifyErr != nil {
			result.Verified = false
			result.VerifyError = verifyErr.Error()
		} else {
			result.Verified = true
		}
	} else if opts.Insecure {
		result.Verified = false
		result.VerifyError = "verification skipped (--tls-insecure)"
	}

	result.Duration = time.Since(start)
	return result
}

// fallbackBudget is the wall-clock allowance for the whole raw fallback of
// one target: three per-connection timeouts, at most 60 seconds (the same
// ceiling the follow-up phases use). A healthy server answers each of the
// (at most maxFallbackProbes) hellos in a round trip.
func fallbackBudget(timeout time.Duration) time.Duration {
	if d := 3 * timeout; d < 60*time.Second {
		return d
	}
	return 60 * time.Second
}

// extractKeyInfo returns the key algorithm name and size from a certificate.
func extractKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		if params := pub.Params(); params != nil {
			return "ECDSA", params.BitSize
		}
		return "ECDSA", 0
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
			return cert.PublicKeyAlgorithm.String(), 0
		}
		// A key type crypto/x509 does not model (ML-DSA, SLH-DSA, ...). Name
		// it from the SubjectPublicKeyInfo OID; "0" — what String() returns
		// for the unknown enum — must never reach the classifier.
		oid := extractSPKIAlgOID(cert.RawSubjectPublicKeyInfo)
		if name := quantum.LookupPQCSigAlgName(oid); name != "" {
			return name, 0
		}
		if oid != "" {
			return "unknown-" + oid, 0
		}
		return "unknown", 0
	}
}

// parseHostPort splits a target into host and port, defaulting to 443.
func parseHostPort(target string) (string, string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		// Try adding default port.
		host, port, err = net.SplitHostPort(target + ":443")
		if err != nil {
			return "", "", fmt.Errorf("invalid target %q: %w", target, err)
		}
	}
	if host == "" {
		return "", "", fmt.Errorf("empty host in target %q", target)
	}
	// Validate port is in valid range.
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", "", fmt.Errorf("invalid port %q in target %q (must be 1-65535)", port, target)
	}
	return host, port, nil
}

// tbsCertPartial is used to extract the signature algorithm from a TBSCertificate
// without unmarshalling the full structure. Only the first three fields are needed.
type tbsCertPartial struct {
	Version            int           `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       asn1.RawValue // parsed as raw bytes to avoid math/big import
	SignatureAlgorithm pkix.AlgorithmIdentifier
}

// extractSigAlgOIDFromRawTBS parses the signature algorithm OID from the
// DER-encoded TBSCertificate in rawTBS and returns the dotted OID string.
// Returns "" on any parse error — callers must treat "" as "unknown".
func extractSigAlgOIDFromRawTBS(rawTBS []byte) string {
	var tbs tbsCertPartial
	if _, err := asn1.Unmarshal(rawTBS, &tbs); err != nil {
		return ""
	}
	if len(tbs.SignatureAlgorithm.Algorithm) == 0 {
		return ""
	}
	return tbs.SignatureAlgorithm.Algorithm.String()
}

// extractSPKIAlgOID returns the dotted algorithm OID of a DER-encoded
// SubjectPublicKeyInfo, or "" on parse error.
func extractSPKIAlgOID(rawSPKI []byte) string {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(rawSPKI, &spki); err != nil || len(spki.Algorithm.Algorithm) == 0 {
		return ""
	}
	return spki.Algorithm.Algorithm.String()
}

// loadCACert reads a PEM file and returns a certificate pool.
func loadCACert(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no valid certificates found in %s", path)
	}
	return pool, nil
}
