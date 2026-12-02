package quantum

// GroupInfo describes a TLS SupportedGroup (named group / key-share) codepoint.
// Sources: IANA TLS Parameters registry (TLS Supported Groups) and the
// specifications cited per block below.
type GroupInfo struct {
	Name       string // canonical human-readable name, e.g. "X25519MLKEM768"
	PQCPresent bool   // true when a post-quantum KEM component is present
	// Maturity of the codepoint's specification:
	//   "final"         — published standard (RFC) over a final FIPS KEM
	//   "standardizing" — IANA-registered codepoint over a final FIPS KEM
	//                     whose TLS specification is still an Internet-Draft
	//   "draft"         — obsolete pre-standard codepoint (round-3 Kyber);
	//                     must not be used in new deployments
	//   ""              — classical group
	Maturity string
	// RiskLevel was removed: callers derive risk via ClassifyAlgorithm(groupInfo.Name)
	// to avoid duplicating the classification logic here. No production code consumed
	// the field (Option A chosen over Option B, X3 fix).
}

// TLS group maturity values. See GroupInfo.Maturity.
const (
	MaturityFinal         = "final"
	MaturityStandardizing = "standardizing"
	MaturityDraft         = "draft"
)

// tlsGroupRegistry maps IANA TLS SupportedGroup codepoints → GroupInfo.
var tlsGroupRegistry = map[uint16]GroupInfo{
	// ── Hybrid KEMs: classical ECDH + ML-KEM ────────────────────────────────
	// RFC 10024 (formerly draft-ietf-tls-ecdhe-mlkem), Proposed Standard.
	0x11EB: {Name: "SecP256r1MLKEM768", PQCPresent: true, Maturity: MaturityFinal},
	0x11EC: {Name: "X25519MLKEM768", PQCPresent: true, Maturity: MaturityFinal},
	0x11ED: {Name: "SecP384r1MLKEM1024", PQCPresent: true, Maturity: MaturityFinal},
	// SM2 + ML-KEM-768 hybrid. Not part of RFC 10024: the codepoint is
	// registered from a separate individual Internet-Draft
	// (draft-yang-tls-hybrid-sm2-mlkem; draft name as recalled from the IANA
	// registry, which was unreachable when this table was last revised —
	// recheck there). The ML-KEM component is final FIPS 203, so the group
	// stays PQC-present, but its TLS specification is not an RFC.
	0x11EE: {Name: "curveSM2MLKEM768", PQCPresent: true, Maturity: MaturityStandardizing},

	// ── Pure ML-KEM (FIPS 203) ──────────────────────────────────────────────
	// draft-ietf-tls-mlkem: Informational, in the RFC Editor queue as of
	// 2026-09 (draft -11) but not yet published, IANA Recommended=N. Promote
	// to MaturityFinal once the RFC is out.
	0x0200: {Name: "MLKEM512", PQCPresent: true, Maturity: MaturityStandardizing},
	0x0201: {Name: "MLKEM768", PQCPresent: true, Maturity: MaturityStandardizing},
	0x0202: {Name: "MLKEM1024", PQCPresent: true, Maturity: MaturityStandardizing},

	// ── Deprecated draft Kyber (pre-FIPS 203) ───────────────────────────────
	// PQCPresent=true because a PQ component is present, but Maturity="draft"
	// signals that these codepoints must not be used in new deployments.
	// 25497 (0x6399, X25519Kyber768Draft00) and 25498 (0x639A,
	// SecP256r1Kyber768Draft00) are obsoleted by RFC 10024 (0x11EC / 0x11EB).
	0x6399: {Name: "X25519Kyber768Draft00", PQCPresent: true, Maturity: MaturityDraft},
	0x639A: {Name: "SecP256r1Kyber768Draft00", PQCPresent: true, Maturity: MaturityDraft},
	// TODO: verify 0x636D against the IANA TLS Supported Groups registry. It
	// has been labelled as a second X25519Kyber768Draft00 codepoint since
	// this table was written; the IANA name for X25519Kyber768Draft00 is
	// 0x6399, and the registry could not be reached to confirm what, if
	// anything, 0x636D is assigned to. Kept so existing captures that carry
	// it keep classifying as a pre-standard Kyber hybrid.
	0x636D: {Name: "X25519Kyber768Draft00", PQCPresent: true, Maturity: MaturityDraft},

	// ── Classical ECDH / FFDH groups ────────────────────────────────────────
	// All broken by Shor's algorithm; PQCPresent=false.
	0x0017: {Name: "secp256r1", PQCPresent: false, Maturity: ""},
	0x0018: {Name: "secp384r1", PQCPresent: false, Maturity: ""},
	0x0019: {Name: "secp521r1", PQCPresent: false, Maturity: ""},
	0x001d: {Name: "X25519", PQCPresent: false, Maturity: ""},
	0x001e: {Name: "X448", PQCPresent: false, Maturity: ""},
	// Brainpool curves for TLS 1.3 (RFC 8734).
	0x001f: {Name: "brainpoolP256r1tls13", PQCPresent: false, Maturity: ""},
	0x0020: {Name: "brainpoolP384r1tls13", PQCPresent: false, Maturity: ""},
	0x0021: {Name: "brainpoolP512r1tls13", PQCPresent: false, Maturity: ""},
	0x0100: {Name: "ffdhe2048", PQCPresent: false, Maturity: ""},
	0x0101: {Name: "ffdhe3072", PQCPresent: false, Maturity: ""},
	0x0102: {Name: "ffdhe4096", PQCPresent: false, Maturity: ""},
	0x0103: {Name: "ffdhe6144", PQCPresent: false, Maturity: ""},
	0x0104: {Name: "ffdhe8192", PQCPresent: false, Maturity: ""},
}

// ClassifyTLSGroup looks up a TLS SupportedGroup codepoint in the registry.
// Returns (GroupInfo, true) for known codepoints, (GroupInfo{}, false) for
// unknown ones. Callers must treat unknown codepoints as PQCPresent=false.
func ClassifyTLSGroup(id uint16) (GroupInfo, bool) {
	info, ok := tlsGroupRegistry[id]
	return info, ok
}
