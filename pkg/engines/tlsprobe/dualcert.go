package tlsprobe

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe/rawhello"
)

// Detection of a post-quantum certificate held next to a classical one.
//
// A TLS 1.3 server can be configured with several certificates and pick one
// per connection from the client's signature_algorithms (OpenSSL does this
// out of the box). crypto/tls offers no ML-DSA scheme, so against a server
// holding an RSA or ECDSA certificate and an ML-DSA certificate the standard
// probe completes with the classical one and never learns about the other.
//
// After a successful TLS 1.3 handshake the follow-up phase therefore sends
// one more ClientHello, offering only the three ML-DSA schemes. A classical
// server aborts it with handshake_failure and that is the whole cost: one
// connection. Only when the server answers with a ServerHello are the
// per-scheme probes and the private-use control of the raw fallback
// (fallback.go) run to name the parameter set(s), for 5 connections in all.
//
// As in the fallback, the ML-DSA certificate itself travels encrypted and is
// not observed.

const (
	// altSigMaxProbes is the worst-case connection count of one check:
	// screening hello + HRR retry + three schemes + control.
	altSigMaxProbes = 1 + 1 + 3 + 1

	// altSigConfirmProbes is what naming the parameter sets costs once the
	// screening hello was answered: three schemes + control.
	altSigConfirmProbes = 3 + 1
)

// altSigResult is the outcome of one dual-certificate check.
type altSigResult struct {
	// Schemes are the ML-DSA SignatureSchemes the server holds a
	// certificate for, validated by the control probe.
	Schemes []uint16
	// Inconclusive is true when the server answered the screening hello but
	// the schemes could not be validated: it accepted the control scheme too
	// (it does not select on signature_algorithms) or the control got no
	// verdict.
	Inconclusive bool
	// Truncated is true when the server answered the screening hello but
	// the budget did not cover the probes that name the scheme.
	Truncated bool
	// Probes is the number of TCP connections opened.
	Probes int
}

// altSigProbeFn is the dual-certificate prober; a package-level variable so
// tests can count or stub it (same pattern as rawFallbackFn / deepProbeFn).
var altSigProbeFn = probeAltPQSig

// probeAltPQSig checks whether the TLS 1.3 server at addr holds an ML-DSA
// certificate. addr must be a pre-resolved "ip:port" that already passed the
// SSRF guard. group is the key-exchange group of the completed handshake:
// sending a share for it keeps the server from answering HelloRetryRequest,
// so the outcome depends on the signature schemes alone. ctx bounds the
// whole check, timeout each connection, limit the connections opened.
func probeAltPQSig(ctx context.Context, addr, sni string, timeout time.Duration, group uint16, limit int) (res altSigResult) {
	if h, _, err := net.SplitHostPort(addr); err != nil || net.ParseIP(h) == nil {
		return res
	}
	if limit < 1 || ctx.Err() != nil {
		return res
	}
	shares := fallbackInitialShares
	if group != 0 {
		if _, err := rawhello.ProbeKeyShare(group); err == nil {
			shares = []uint16{group}
		}
	}

	// Screening hello: all ML-DSA schemes at once.
	res.Probes++
	sh, err := rawHelloExchange(ctx, addr, sni, timeout, shares, fallbackPQSigAlgs)
	if err == nil && sh.IsHRR && sh.SelectedGroup != 0 && res.Probes < limit {
		res.Probes++
		shares = []uint16{sh.SelectedGroup}
		sh, err = rawHelloExchange(ctx, addr, sni, timeout, shares, fallbackPQSigAlgs)
	}
	if err != nil || sh.IsAlert || sh.IsHRR || sh.SelectedVersion != tlsVersion13 {
		return res
	}

	if limit-res.Probes < altSigConfirmProbes {
		res.Truncated = true
		return res
	}
	sp := sigProber{ctx: ctx, addr: addr, sni: sni, timeout: timeout, shares: shares}
	res.Schemes = sp.accepted(fallbackPQSigAlgs)
	if !sp.controlRejected() {
		res.Schemes = nil
		res.Inconclusive = true
	}
	res.Probes += sp.probes
	return res
}

// confirmEnumeratedPQSig is the dual-certificate check for a target whose
// signature schemes --enumerate-sigalgs already probed one by one: the ML-DSA
// schemes among accepted only need the control probe. It opens at most one
// connection.
func confirmEnumeratedPQSig(ctx context.Context, addr, sni string, timeout time.Duration, accepted []uint16, limit int) (res altSigResult) {
	var pq []uint16
	for _, s := range accepted {
		if containsScheme(fallbackPQSigAlgs, s) {
			pq = append(pq, s)
		}
	}
	if len(pq) == 0 {
		return res
	}
	if limit < 1 {
		res.Truncated = true
		return res
	}
	// probeSigAlg (sigalg_enum.go) sends an X25519 share; so does the control.
	sp := sigProber{ctx: ctx, addr: addr, sni: sni, timeout: timeout, shares: []uint16{0x001d}}
	if sp.controlRejected() {
		res.Schemes = pq
	} else {
		res.Inconclusive = true
	}
	res.Probes = sp.probes
	return res
}

func containsScheme(s []uint16, v uint16) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// altSigRecommendation is the note on the finding for an ML-DSA certificate
// served next to a classical one.
func altSigRecommendation(scheme uint16) string {
	return "The server holds an " + sigSchemeAlgorithms[scheme] + " certificate next to its classical one and authenticates with it " +
		"when the client offers " + TLSSignatureSchemeName(scheme) + " in signature_algorithms (draft-ietf-tls-mldsa). " +
		"Clients that do not offer it still get the classical certificate, so that one stays quantum-vulnerable " +
		"until it is retired. Inferred from the server's answers to raw ClientHellos; the ML-DSA certificate " +
		"is encrypted in TLS 1.3 and was not observed or verified."
}

// describeAltSig summarises for stderr what the dual-certificate check found.
func describeAltSig(r ProbeResult) string {
	names := make([]string, len(r.AltPQSigSchemes))
	for i, s := range r.AltPQSigSchemes {
		names[i] = TLSSignatureSchemeName(s)
	}
	return "server also holds an ML-DSA certificate (" + strings.Join(names, ", ") +
		") and presents it to clients that offer that scheme in signature_algorithms; other clients get the " +
		"classical certificate reported here. ML-DSA certificate not observed (encrypted) and not verified."
}
