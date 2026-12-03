package tlsprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe/rawhello"
)

// Raw-ClientHello fallback for endpoints crypto/tls cannot complete a
// handshake with.
//
// A TLS 1.3 server picks its certificate and signature scheme while it
// processes the ClientHello. When the client's signature_algorithms list has
// nothing its certificate can sign with, it aborts with a plaintext
// handshake_failure before sending anything else. Go's crypto/tls offers no
// ML-DSA scheme (draft-ietf-tls-mldsa), so a server whose only certificate is
// ML-DSA — a fully post-quantum-authenticated endpoint — looks "unreachable"
// to the standard probe. The same happens with the few classical schemes Go
// does not offer (Ed448, RSASSA-PSS keys).
//
// The fallback sends hand-built ClientHellos instead:
//
//  1. One "wide" hello offering every signature scheme we know, with the key
//     shares a current client sends (X25519MLKEM768 + X25519). The
//     ServerHello is plaintext in TLS 1.3 and carries the cipher suite and
//     the key-exchange group.
//  2. One hello per signature scheme Go does not offer. The server answers
//     ServerHello only when it holds a certificate usable with that scheme,
//     which identifies how it authenticates.
//  3. One control hello offering only an unassigned scheme. A server that
//     answers that one too is not selecting on signature_algorithms at all,
//     and the result of step 2 is discarded.
//
// Everything after ServerHello is encrypted under keys the probe never
// derives, so the certificate itself is not observed: no key size, chain,
// validity or verification result is reported.

const (
	tlsVersion13 = 0x0304

	// fallbackControlSigAlg is a SignatureScheme from the private-use range
	// (RFC 8446 §4.2.3: 0xFE00–0xFFFF) that no server has a certificate for.
	fallbackControlSigAlg = 0xfefe

	// maxFallbackProbes is the worst-case connection count of one fallback:
	// wide hello + HRR retry + every candidate scheme + control.
	maxFallbackProbes = 2 + 3 + 4 + 1
)

// fallbackGroups is the supported_groups list of fallback ClientHellos, in
// client preference order. Every entry has a rawhello key-share generator.
var fallbackGroups = []uint16{
	0x11ec, // X25519MLKEM768
	0x001d, // X25519
	0x0017, // secp256r1
	0x0018, // secp384r1
	0x0019, // secp521r1
	0x11eb, // SecP256r1MLKEM768
	0x11ed, // SecP384r1MLKEM1024
	0x0201, // MLKEM768
	0x0202, // MLKEM1024
}

// fallbackInitialShares are the groups a key share is sent for up front —
// the same pair Go 1.24+ and current browsers send, so the group the server
// picks is the one a modern client would negotiate.
var fallbackInitialShares = []uint16{0x11ec, 0x001d}

// fallbackPQSigAlgs are the post-quantum signature schemes crypto/tls does
// not offer. All of them are probed, so a server holding certificates for
// more than one parameter set has each reported.
var fallbackPQSigAlgs = []uint16{
	0x0904, // mldsa44
	0x0905, // mldsa65
	0x0906, // mldsa87
}

// fallbackClassicalSigAlgs are the classical schemes crypto/tls does not
// offer. They are probed only when no post-quantum scheme was accepted.
var fallbackClassicalSigAlgs = []uint16{
	0x0808, // ed448
	0x0809, // rsa_pss_pss_sha256
	0x080a, // rsa_pss_pss_sha384
	0x080b, // rsa_pss_pss_sha512
}

// sigSchemeAlgorithms maps a TLS SignatureScheme the fallback can identify
// to the algorithm name the classifier knows. In TLS 1.3 each of these
// schemes fixes the type of the server's certificate key.
var sigSchemeAlgorithms = map[uint16]string{
	0x0904: "ML-DSA-44",
	0x0905: "ML-DSA-65",
	0x0906: "ML-DSA-87",
	0x0808: "Ed448",
	0x0809: "RSASSA-PSS",
	0x080a: "RSASSA-PSS",
	0x080b: "RSASSA-PSS",
}

// fallbackResult is what the raw fallback learned about one endpoint.
type fallbackResult struct {
	CipherSuite uint16
	Group       uint16 // 0 when the ServerHello carried no key_share
	// SigSchemes are the schemes from fallbackPQSigAlgs /
	// fallbackClassicalSigAlgs the server answered with a ServerHello.
	SigSchemes []uint16
	// SigInconclusive is true when the server also accepted the control
	// scheme, so accepted schemes say nothing about its certificate.
	SigInconclusive bool
	// Probes is the number of TCP connections opened.
	Probes int
}

// rawFallbackFn is the fallback prober; a package-level variable so tests
// can count or stub it (same pattern as probeFn / deepProbeFn).
var rawFallbackFn = rawFallback

// isTLSAlertError reports whether a crypto/tls handshake error is a TLS-level
// abort — an alert received from the peer ("remote error") or one crypto/tls
// raised itself over something the server sent ("local error") — as opposed
// to a transport failure (timeout, reset, EOF) or a non-TLS peer. Only the
// former can be explained by a ClientHello the server did not like.
//
// crypto/tls wraps both in *net.OpError with these Op strings; the alert
// type itself is unexported (tls.AlertError is only returned for QUIC).
func isTLSAlertError(err error) bool {
	var oe *net.OpError
	if !errors.As(err, &oe) {
		return false
	}
	return oe.Op == "remote error" || oe.Op == "local error"
}

// rawFallback probes addr with raw TLS 1.3 ClientHellos. addr must be a
// pre-resolved "ip:port" that already passed the SSRF guard. ctx bounds the
// whole fallback, timeout each connection. ok is false when the server did
// not answer the wide hello with a TLS 1.3 ServerHello — the endpoint then
// stays a failed target.
func rawFallback(ctx context.Context, addr, sni string, timeout time.Duration) (res fallbackResult, ok bool) {
	if h, _, err := net.SplitHostPort(addr); err != nil || net.ParseIP(h) == nil {
		return res, false
	}

	allSigAlgs := append([]uint16(nil), fullSigAlgList...)

	// Step 1: the wide hello.
	res.Probes++
	sh, err := rawHelloExchange(ctx, addr, sni, timeout, fallbackInitialShares, allSigAlgs)
	if err == nil && sh.IsHRR && sh.SelectedGroup != 0 {
		// The server wants a share for another group. A fresh connection
		// with that share is equivalent to completing the retry and needs
		// no transcript handling.
		res.Probes++
		sh, err = rawHelloExchange(ctx, addr, sni, timeout, []uint16{sh.SelectedGroup}, allSigAlgs)
	}
	if err != nil || sh.IsAlert || sh.IsHRR || sh.SelectedVersion != tlsVersion13 {
		return res, false
	}
	res.CipherSuite = sh.SelectedCipher
	res.Group = sh.SelectedGroup

	// Send the share the server just accepted in the per-scheme probes, so
	// their outcome depends on the signature scheme alone.
	sp := sigProber{ctx: ctx, addr: addr, sni: sni, timeout: timeout, shares: fallbackInitialShares}
	if sh.SelectedGroup != 0 {
		sp.shares = []uint16{sh.SelectedGroup}
	}

	// Step 2: which schemes outside Go's list does the server sign with?
	res.SigSchemes = sp.accepted(fallbackPQSigAlgs)
	if len(res.SigSchemes) == 0 {
		res.SigSchemes = sp.accepted(fallbackClassicalSigAlgs)
	}

	// Step 3: control.
	if len(res.SigSchemes) > 0 && !sp.controlRejected() {
		res.SigSchemes = nil
		res.SigInconclusive = true
	}
	res.Probes += sp.probes
	return res, true
}

// sigProber sends ClientHellos that differ only in signature_algorithms, one
// connection each, and counts the connections it opens.
type sigProber struct {
	ctx     context.Context
	addr    string
	sni     string
	timeout time.Duration
	shares  []uint16 // key shares sent in every hello
	probes  int
}

// accepts reports whether the server answers a ClientHello offering exactly
// sigAlgs with a TLS 1.3 ServerHello, i.e. holds a certificate usable with
// one of them.
func (p *sigProber) accepts(sigAlgs ...uint16) bool {
	if p.ctx.Err() != nil {
		return false
	}
	p.probes++
	r, err := rawHelloExchange(p.ctx, p.addr, p.sni, p.timeout, p.shares, sigAlgs)
	return err == nil && !r.IsAlert && !r.IsHRR && r.SelectedVersion == tlsVersion13
}

// accepted returns the schemes the server accepts when offered alone.
func (p *sigProber) accepted(schemes []uint16) []uint16 {
	var out []uint16
	for _, s := range schemes {
		if p.accepts(s) {
			out = append(out, s)
		}
	}
	return out
}

// controlRejected reports whether the server refuses, with an alert, a
// ClientHello offering only a scheme nobody has a certificate for. A server
// that answers that one too is not selecting on signature_algorithms, and
// without a verdict (context expired, transport error) accepted schemes are
// not trusted either.
func (p *sigProber) controlRejected() bool {
	if p.ctx.Err() != nil {
		return false
	}
	p.probes++
	r, err := rawHelloExchange(p.ctx, p.addr, p.sni, p.timeout, p.shares, []uint16{fallbackControlSigAlg})
	return err == nil && r.IsAlert
}

// rawHelloExchange opens one connection to addr, sends a TLS 1.3 ClientHello
// advertising fallbackGroups with key shares for shareGroups and the given
// signature schemes, and returns the server's first response.
func rawHelloExchange(ctx context.Context, addr, sni string, timeout time.Duration, shareGroups, sigAlgs []uint16) (rawhello.ParseResult, error) {
	if timeout == 0 {
		timeout = defaultTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	groups := append([]uint16(nil), fallbackGroups...)
	var shares []rawhello.KeyShareEntry
	for _, g := range shareGroups {
		ks, err := rawhello.ProbeKeyShare(g)
		if err != nil {
			return rawhello.ParseResult{}, err
		}
		shares = append(shares, ks)
		groups = appendUniqueGroup(groups, g)
	}
	ch, err := rawhello.BuildClientHello(rawhello.ClientHelloOpts{
		SNI:             sni,
		SupportedGroups: groups,
		KeyShares:       shares,
		SigAlgs:         sigAlgs,
	})
	if err != nil {
		return rawhello.ParseResult{}, err
	}

	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return rawhello.ParseResult{}, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()
	if dl, ok := dialCtx.Deadline(); ok {
		conn.SetDeadline(dl) //nolint:errcheck
	}
	if _, err := conn.Write(ch); err != nil {
		return rawhello.ParseResult{}, fmt.Errorf("write ClientHello: %w", err)
	}
	return rawhello.ParseServerResponse(dialCtx, conn)
}

// fallbackSNI returns the server_name to send for host: empty for an IP
// literal (RFC 6066 §3 forbids literal addresses in server_name).
func fallbackSNI(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}
