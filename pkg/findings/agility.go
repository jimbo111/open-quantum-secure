package findings

import "strings"

// AlgorithmSource values: where the algorithm named by a finding is chosen.
// The order of specificity (most to least) is the order below; when findings
// from several engines merge, the most specific source wins.
const (
	// AlgSourceHardcoded: a string literal, constant or algorithm-specific
	// API at the call site. Swapping the algorithm needs a code change.
	AlgSourceHardcoded = "hardcoded"
	// AlgSourceVariable: the algorithm is taken from a runtime value that
	// static analysis could not resolve. This is the agile pattern when the
	// value comes from configuration.
	AlgSourceVariable = "variable"
	// AlgSourceConfig: the algorithm is set in a configuration file or a
	// deployed artifact (certificate, key file). Swapping is an operations
	// change.
	AlgSourceConfig = "config"
	// AlgSourceNegotiated: observed on the wire (TLS/SSH handshake, passive
	// logs); the algorithm is the outcome of protocol negotiation.
	AlgSourceNegotiated = "negotiated"
	// AlgSourceLibraryDefault: implied by a library or toolchain version
	// (Go crypto/tls default key exchange, a linked crypto library).
	AlgSourceLibraryDefault = "library-default"
	// AlgSourceUnknown: the engine cannot tell.
	AlgSourceUnknown = "unknown"
)

// AgilityNotePrefix starts the RawIdentifier of a finding that reports a
// crypto-agility gap (a key-exchange list without a hybrid group, a protocol
// pinned below TLS 1.3) rather than a cryptographic asset.
const AgilityNotePrefix = "agility:"

// Raw-identifier prefixes of the agility notes the config scanner emits; the
// directive and its value follow ("...:ssl_ecdh_curve=X25519:prime256v1").
const (
	// AgilityNoteNoHybridKex marks a key-exchange group list (TLS groups,
	// SSH KexAlgorithms) with no hybrid post-quantum entry.
	AgilityNoteNoHybridKex = AgilityNotePrefix + "no-hybrid-kex:"
	// AgilityNoteTLSPinned marks a protocol-version setting that excludes
	// TLS 1.3, the only TLS version that can carry ML-KEM key exchange.
	AgilityNoteTLSPinned = AgilityNotePrefix + "tls-max-version:"
)

// Rule IDs (RawIdentifier) of the source-code findings the agility report
// reads for negotiation readiness. They are defined here so the ast-grep
// engine and pkg/quantum cannot drift apart.
const (
	// RuleGoTLSCurvePreferences: an explicit Go tls.Config.CurvePreferences
	// list (hybrid or classical-only, by its classification).
	RuleGoTLSCurvePreferences = "crypto-go-tls-curve-preferences"
	// RuleGoTLSMaxVersion / RuleJavaSSLContextMaxVersion: the TLS version
	// is capped below 1.3 in code.
	RuleGoTLSMaxVersion          = "crypto-go-tls-max-version"
	RuleJavaSSLContextMaxVersion = "crypto-java-ssl-context-max-version"
)

// IsCodeTLSPin reports whether f is a source-code finding that caps the TLS
// version below 1.3.
func (f *UnifiedFinding) IsCodeTLSPin() bool {
	return f.Algorithm == nil &&
		(f.RawIdentifier == RuleGoTLSMaxVersion || f.RawIdentifier == RuleJavaSSLContextMaxVersion)
}

// IsAgilityNote reports whether f is an agility observation rather than a
// cryptographic asset. Such findings carry no algorithm and are left out of
// the Quantum Readiness Score, which measures the asset inventory.
func (f *UnifiedFinding) IsAgilityNote() bool {
	return f.Algorithm == nil && f.Dependency == nil && strings.HasPrefix(f.RawIdentifier, AgilityNotePrefix)
}

func algSourceRank(s string) int {
	switch s {
	case AlgSourceHardcoded:
		return 6
	case AlgSourceVariable:
		return 5
	case AlgSourceConfig:
		return 4
	case AlgSourceNegotiated:
		return 3
	case AlgSourceLibraryDefault:
		return 2
	case AlgSourceUnknown:
		return 1
	}
	return 0
}

// MoreSpecificAlgSource returns whichever of a and b says more about where
// the algorithm comes from (hardcoded > variable > config > negotiated >
// library-default > unknown > unset).
func MoreSpecificAlgSource(a, b string) string {
	if algSourceRank(b) > algSourceRank(a) {
		return b
	}
	return a
}
