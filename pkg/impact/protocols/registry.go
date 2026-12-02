package protocols

import "strings"

// ArtifactKind names what a protocol check measures against its limit. A
// single signature never approaches a TLS record or an SSH packet, so the
// checks model the message that actually grows with PQC: a certificate chain,
// a ClientHello key share, an SSH host key plus signature.
type ArtifactKind string

const (
	// ArtifactAny measures the largest single artifact of the algorithm
	// (public key, signature or ciphertext).
	ArtifactAny ArtifactKind = ""
	// ArtifactCertChain measures a certificate chain of DefaultChainCerts
	// certificates, each carrying one public key, one signature and
	// CertOverheadBytes of names, validity and extensions. Applies to
	// signature algorithms only.
	ArtifactCertChain ArtifactKind = "certificate-chain"
	// ArtifactKeyShare measures a TLS/DTLS ClientHello: the client key share
	// plus ClientHelloOverheadBytes. Applies to key-establishment algorithms
	// only.
	ArtifactKeyShare ArtifactKind = "client-hello-key-share"
	// ArtifactHostKeySig measures the SSH key-exchange reply: host public key
	// plus exchange-hash signature for signature algorithms, or the larger
	// key-exchange value for key-establishment algorithms.
	ArtifactHostKeySig ArtifactKind = "host-key-and-signature"
)

// Modelling constants. They are estimates, chosen to be representative
// rather than worst-case.
const (
	// DefaultChainCerts is the assumed chain length sent in a handshake:
	// leaf plus one intermediate (the root is not transmitted).
	DefaultChainCerts = 2
	// CertOverheadBytes approximates the non-cryptographic part of one X.509
	// certificate (names, validity, extensions, DER framing).
	CertOverheadBytes = 500
	// ClientHelloOverheadBytes approximates a ClientHello without its key
	// share (cipher suites, SNI, ALPN, other extensions) plus the TCP/IP
	// headers that share the first packet.
	ClientHelloOverheadBytes = 350
	// InitCwndBytes is the TCP initial congestion window of 10 segments
	// (RFC 6928) at a 1460-byte MSS. A server flight above it costs an
	// extra round trip.
	InitCwndBytes = 14600
	// MTUBytes is the Ethernet MTU. A ClientHello above it is split across
	// packets, which some middleboxes mishandle.
	MTUBytes = 1500
)

// Sizes carries the artifact sizes of one algorithm, in bytes. Fields are
// zero when the algorithm has no such artifact.
type Sizes struct {
	PublicKey  int
	Signature  int
	Ciphertext int
}

// ProtocolConstraint describes one size check for a protocol.
//
// HardLimit is true only when exceeding MaxBytes breaks the protocol. Soft
// limits cost performance or compatibility (extra round trips, fragmentation)
// but the protocol still works.
type ProtocolConstraint struct {
	Name        string
	MaxBytes    int
	HardLimit   bool
	Artifact    ArtifactKind
	Description string
}

// registry holds the primary constraint of each of the 8 supported protocols
// in definition order.
var registry = []ProtocolConstraint{
	{
		Name:        "JWT",
		MaxBytes:    4096,
		HardLimit:   true,
		Description: "JSON Web Token header limit",
	},
	{
		Name:        "TLS",
		MaxBytes:    InitCwndBytes,
		HardLimit:   false,
		Artifact:    ArtifactCertChain,
		Description: "TLS certificate chain vs TCP initial congestion window (extra round trip when exceeded)",
	},
	{
		Name:        "gRPC",
		MaxBytes:    8192,
		HardLimit:   false,
		Description: "gRPC metadata soft limit",
	},
	{
		Name:        "X.509",
		MaxBytes:    InitCwndBytes,
		HardLimit:   false,
		Artifact:    ArtifactCertChain,
		Description: "X.509 certificate chain vs TCP initial congestion window when served in a handshake",
	},
	{
		Name:        "DTLS",
		MaxBytes:    MTUBytes,
		HardLimit:   false,
		Description: "DTLS datagram MTU (handshake messages fragment when exceeded)",
	},
	{
		Name:        "SSH",
		MaxBytes:    35000,
		HardLimit:   true,
		Artifact:    ArtifactHostKeySig,
		Description: "SSH host key plus signature vs max packet size (RFC 4253 section 6.1)",
	},
	{
		Name:        "OCSP",
		MaxBytes:    2048,
		HardLimit:   false,
		Description: "OCSP response practical limit",
	},
	{
		Name:        "S/MIME",
		MaxBytes:    51200,
		HardLimit:   false,
		Description: "S/MIME attachment practical limit",
	},
}

// secondary holds additional checks for protocols that have more than one
// PQC-sensitive message.
var secondary = []ProtocolConstraint{
	{
		Name:        "TLS",
		MaxBytes:    MTUBytes,
		HardLimit:   false,
		Artifact:    ArtifactKeyShare,
		Description: "TLS ClientHello vs one packet (split ClientHello when exceeded)",
	},
	{
		Name:        "DTLS",
		MaxBytes:    InitCwndBytes,
		HardLimit:   false,
		Artifact:    ArtifactCertChain,
		Description: "DTLS certificate chain flight size",
	},
}

// All returns a copy of the primary constraint of every protocol.
func All() []ProtocolConstraint {
	out := make([]ProtocolConstraint, len(registry))
	copy(out, registry)
	return out
}

// Lookup returns the primary ProtocolConstraint for the given protocol name.
// Matching is case-insensitive. Returns false when not found.
func Lookup(protocol string) (ProtocolConstraint, bool) {
	upper := strings.ToUpper(protocol)
	for _, p := range registry {
		if strings.ToUpper(p.Name) == upper {
			return p, true
		}
	}
	return ProtocolConstraint{}, false
}

// Checks returns every constraint for the given protocol: the primary one
// first, then any secondary checks. Matching is case-insensitive. Returns nil
// when the protocol is unknown.
func Checks(protocol string) []ProtocolConstraint {
	upper := strings.ToUpper(protocol)
	var out []ProtocolConstraint
	for _, list := range [][]ProtocolConstraint{registry, secondary} {
		for _, p := range list {
			if strings.ToUpper(p.Name) == upper {
				out = append(out, p)
			}
		}
	}
	return out
}

// Project returns the number of bytes the constraint's artifact occupies for
// an algorithm with the given sizes, before any wire encoding. ok is false
// when the check does not apply to the algorithm (a certificate chain for a
// KEM, a key share for a signature scheme, or an algorithm with no sizes).
func (c ProtocolConstraint) Project(s Sizes) (bytes int, ok bool) {
	switch c.Artifact {
	case ArtifactCertChain:
		if s.Signature <= 0 {
			return 0, false
		}
		return DefaultChainCerts * (s.PublicKey + s.Signature + CertOverheadBytes), true
	case ArtifactKeyShare:
		if s.Signature > 0 || s.PublicKey <= 0 {
			return 0, false
		}
		return s.PublicKey + ClientHelloOverheadBytes, true
	case ArtifactHostKeySig:
		if s.Signature > 0 {
			return s.PublicKey + s.Signature, true
		}
		n := max(s.PublicKey, s.Ciphertext)
		return n, n > 0
	default:
		n := max(s.PublicKey, s.Signature, s.Ciphertext)
		return n, n > 0
	}
}
