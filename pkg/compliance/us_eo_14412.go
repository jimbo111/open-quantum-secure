package compliance

// usEO14412Framework implements Framework for the US federal post-quantum
// migration requirements for high-value assets (HVAs) and high-impact systems:
// Executive Order 14412 (2026-06-22) as implemented by OMB Memorandum M-26-15,
// plus the TLS 1.3 requirement of Executive Order 14306.
//
// SOURCE CAVEAT: whitehouse.gov, cisa.gov and nsa.gov were unreachable when
// this was written (2026-12). Every date below is taken from secondary
// coverage on which two independent research passes agreed:
//   - HVAs / high-impact systems: post-quantum key establishment by
//     2030-12-31 and post-quantum digital signatures by 2031-12-31;
//   - all other federal systems: 2035;
//   - TLS 1.3 (or a successor) by 2030-01-02 (EO 14306);
//   - automated cryptographic discovery feeding a central CBOM.
//
// The two HVA dates and the FAR contractor date (covered contractors comply
// with PQC FIPS by 2030-12-31, EO 14412 Sec. 6(c)) were checked against the
// order's text on whitehouse.gov. The order sets no date for other systems
// (2035 is NSM-10's goal) and does not mention TLS (the TLS 1.3 date is
// EO 14306's).
//
// The ONCD / NSA / CISA "Joint Statement on Recent Advances in Cryptographic
// and Cybersecurity Capabilities" (2026-12-02) names no new algorithm and no
// new deadline; it urges agencies to accelerate the migration EO 14412
// already requires. The companion NSA advisory is evaluated by the separate
// nsa-pqc-immediate-actions checklist.
//
// Deliberately NOT encoded: a single-outlet report of an "RSA-3072 stopgap".
// It contradicts NIST IR 8547 (final), which deprecates every classical
// public-key algorithm after 2030 at every key size.
//
// How findings map to the dates (the scanner's reading, as in the other
// timeline frameworks):
//   - the scanned system is evaluated as an HVA / high-impact system; nothing
//     in a finding says which FIPS 199 category its system has;
//   - harvest-now-decrypt-later exposed findings (the classifier's HNDLRisk,
//     else the finding's use — see isHNDLExposed) are key establishment;
//   - signature findings get the signature date;
//   - a quantum-vulnerable finding whose use cannot be determined gets the
//     earlier of the two dates;
//   - TLS below 1.3 is read from protocol-version findings, the tls-probe
//     TLS 1.2 fallback finding, TLS 1.2-or-earlier sessions seen by the
//     probe, and TLS-version pins in configuration or code.
//
// Severity follows the deadline. A violation whose deadline is still ahead
// (RSA key exchange against 2030-12-31, TLS 1.2 against 2030-01-02) is a
// warning: it is reported with its date but does not fail the run. Anything
// due today (classically deprecated algorithms, SSL and TLS 1.0/1.1) blocks,
// and each future violation starts blocking on its own the day after its
// date, without a code change (see eoSeverity). This differs from cnsa-2.0 and
// nist-ir-8547, which block on future deadlines.

import (
	"regexp"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const (
	// jointStatementDate: ONCD / NSA / CISA joint statement (no new dates).
	jointStatementDate = "2026-12-02"
	// eo14412TLS13Date: TLS 1.3 required (EO 14306).
	eo14412TLS13Date = "2030-01-02"
	// eo14412KeyEstablishmentDate: HVA / high-impact post-quantum key establishment.
	eo14412KeyEstablishmentDate = "2030-12-31"
	// eo14412SignatureDate: HVA / high-impact post-quantum digital signatures.
	eo14412SignatureDate = "2031-12-31"

	// eo14412GeneralDate: all other federal systems. The order sets no date
	// for them; 2035 is the government-wide goal of NSM-10.
	eo14412GeneralDate = "2035-12-31"
	nsm10Source        = "NSM-10 (2022-05-04)"

	eo14412Source   = "EO 14412 (2026-06-22) / OMB M-26-15"
	eo14306Source   = "EO 14306"
	jointStmtSource = "ONCD/NSA/CISA Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (2026-12-02)"
)

type usEO14412Framework struct{}

func (usEO14412Framework) ID() string   { return "us-eo-14412" }
func (usEO14412Framework) Name() string { return "US EO 14412 / OMB M-26-15 (federal HVA)" }
func (usEO14412Framework) Description() string {
	return "US Executive Order 14412 (June 2026) and OMB M-26-15 — post-quantum migration of federal " +
		"high-value assets and high-impact systems; TLS 1.3 per EO 14306; reaffirmed by the " +
		"ONCD/NSA/CISA joint statement of 2026-12-02"
}

func (usEO14412Framework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Establishment (HVA / high-impact: by " + eo14412KeyEstablishmentDate + ")",
			"ML-KEM-512/768/1024; hybrids of ML-KEM with a classical group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)",
			"FIPS 203 — " + eo14412Source},
		{"Digital Signatures (HVA / high-impact: by " + eo14412SignatureDate + ")",
			"ML-DSA-44/65/87, SLH-DSA (all)",
			"FIPS 204, FIPS 205 — " + eo14412Source},
		{"Firmware/Software Signing", "LMS/HSS, XMSS/XMSS^MT", "SP 800-208 — " + eo14412Source},
		{"Transport Protocol (by " + eo14412TLS13Date + ")", "TLS 1.3 or a successor", "RFC 8446 — " + eo14306Source + ", carried into OMB M-26-15"},
		{"Symmetric Encryption", "AES-128/192/256", "FIPS 197"},
		{"Hashing", "SHA-256/384/512, SHA-3 family", "FIPS 180-4, FIPS 202"},
		{"Cryptographic Inventory", "Automated discovery feeding a central CBOM", "OMB M-26-15"},
	}
}

func (usEO14412Framework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{jointStatementDate, jointStmtSource + ": no new algorithms or deadlines; agencies are urged to accelerate the migration required by EO 14412. " +
			"A companion NSA advisory (reported title \"Immediate Actions to Push Toward Post-Quantum\", not verified against the primary source) lists six actions — see the nsa-pqc-immediate-actions framework"},
		{eo14412TLS13Date, "TLS 1.3 (or a successor) in use; TLS 1.2 and earlier retired (" + eo14306Source + ", carried into OMB M-26-15)"},
		{eo14412KeyEstablishmentDate, "High-value assets and high-impact systems: post-quantum key establishment (" + eo14412Source + ")"},
		{eo14412SignatureDate, "High-value assets and high-impact systems: post-quantum digital signatures (" + eo14412Source + ")"},
		{eo14412GeneralDate, "All other federal systems migrated to post-quantum cryptography (" + nsm10Source + " goal)"},
	}
}

// Evaluate checks each finding against the EO 14412 / OMB M-26-15 dates.
func (usEO14412Framework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]

		if why := tlsBelow13Reason(f); why != "" {
			violations = append(violations, eoTLSViolation(f, why))
			continue
		}

		if f.Algorithm == nil {
			deadline := eo14412KeyEstablishmentDate
			if f.HNDLRisk == "deferred" {
				deadline = eo14412SignatureDate
			}
			if v := depViolation(f, "us-eo14412-quantum-vulnerable",
				overdueNote("quantum-vulnerable dependency must be migrated to post-quantum cryptography; "+eo14412Source+
					" requires it on high-value assets and high-impact systems by "+deadline, deadline),
				deadline,
				"Move to a library release that provides NIST-standardised PQC (ML-KEM, ML-DSA, SLH-DSA) and switch the affected usage to it"); v != nil {
				v.Severity = eoSeverity(deadline)
				violations = append(violations, *v)
			}
			continue
		}

		name := f.Algorithm.Name
		upper := strings.ToUpper(name)

		switch {
		case f.QuantumRisk == findings.QRDeprecated && isPreStandardPQCName(upper):
			fips := fipsNameForPreStandard(upper)
			deadline := eo14412SignatureDate
			if strings.Contains(upper, "KYBER") {
				deadline = eo14412KeyEstablishmentDate
			}
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "us-eo14412-pre-standard-pqc",
				Severity:  SeverityWarn,
				Message: name + " is a pre-standard PQC algorithm; the federal migration targets the standardised " + fips +
					", with which pre-standard implementations do not interoperate",
				Deadline:    deadline,
				Remediation: "Switch to " + fips + " using a FIPS-conformant implementation",
			})

		case f.QuantumRisk == findings.QRDeprecated:
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "us-eo14412-deprecated",
				Message:     name + " is deprecated on classical security grounds (NIST SP 800-131A); replace it now, independent of the post-quantum deadlines",
				Deadline:    todayISO(),
				Remediation: classicalRemediation(upper),
			})

		case f.QuantumRisk == findings.QRVulnerable:
			violations = append(violations, eoQuantumVulnerable(f))
		}

		// ML-KEM (pure or hybrid), ML-DSA, SLH-DSA and LMS/XMSS at every
		// parameter set satisfy the order; nothing further to check.
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

// eoSeverity is the severity of a migration violation with a future EO
// deadline: a warning while the date has not passed (the deadline day itself
// is still in time), blocking from the day after.
func eoSeverity(deadline string) string {
	if deadlinePassed(deadline) {
		return ""
	}
	return SeverityWarn
}

func init() {
	Register(usEO14412Framework{})
	RegisterAlias("eo-14412", "us-eo-14412")
	RegisterAlias("omb-m-26-15", "us-eo-14412")
	RegisterAlias("us-federal", "us-eo-14412")
}

// eoQuantumVulnerable builds the violation for a quantum-vulnerable
// public-key finding, by what the finding is used for.
func eoQuantumVulnerable(f *findings.UnifiedFinding) Violation {
	name := f.Algorithm.Name
	switch {
	case isHNDLExposed(f):
		d := eo14412KeyEstablishmentDate
		return Violation{
			Algorithm: name,
			Rule:      "us-eo14412-key-establishment",
			Message: overdueNote(name+" is quantum-vulnerable key establishment, exposed to harvest-now-decrypt-later; "+eo14412Source+
				" requires post-quantum key establishment on high-value assets and high-impact systems by "+d+
				" (other federal systems: "+eo14412GeneralDate+", "+nsm10Source+" goal)", d),
			Deadline:    d,
			Severity:    eoSeverity(d),
			Remediation: "Migrate to ML-KEM (FIPS 203): a hybrid group such as X25519MLKEM768 or SecP384r1MLKEM1024, or pure ML-KEM",
		}
	case findingUse(f) == useSignature || f.HNDLRisk == "deferred":
		d := eo14412SignatureDate
		return Violation{
			Algorithm: name,
			Rule:      "us-eo14412-signature",
			Message: overdueNote(name+" is a quantum-vulnerable digital signature; "+eo14412Source+
				" requires post-quantum signatures on high-value assets and high-impact systems by "+d+
				" (other federal systems: "+eo14412GeneralDate+", "+nsm10Source+" goal)", d),
			Deadline:    d,
			Severity:    eoSeverity(d),
			Remediation: "Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); LMS/XMSS (SP 800-208) for firmware and software signing",
		}
	default:
		d := eo14412KeyEstablishmentDate
		return Violation{
			Algorithm: name,
			Rule:      "us-eo14412-quantum-vulnerable",
			Message: overdueNote(name+" is quantum-vulnerable public-key cryptography whose use (key establishment or signature) could not be determined; "+
				eo14412Source+" requires migration on high-value assets and high-impact systems by "+d+
				" for key establishment and "+eo14412SignatureDate+" for signatures — the earlier date is applied", d),
			Deadline: d,
			Severity: eoSeverity(d),
			Remediation: "Migrate to ML-KEM (FIPS 203) where this is used for key establishment or encryption, " +
				"and to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) where it is used for signatures",
		}
	}
}

// eoTLSViolation builds the TLS 1.3 violation. Legacy versions the classifier
// already marks deprecated (SSL, TLS 1.0, TLS 1.1) are overdue today; TLS 1.2
// carries the EO 14306 date.
func eoTLSViolation(f *findings.UnifiedFinding, why string) Violation {
	deadline := eo14412TLS13Date
	msg := why + "; " + eo14306Source + " (carried into OMB M-26-15) requires TLS 1.3 by " + deadline +
		", and TLS 1.2 cannot carry post-quantum key exchange"
	if f.QuantumRisk == findings.QRDeprecated {
		deadline = todayISO()
		msg = why + "; this protocol version is already disallowed on classical grounds (NIST SP 800-52), and " +
			eo14306Source + " requires TLS 1.3 by " + eo14412TLS13Date
	}
	severity := eoSeverity(deadline)
	if f.QuantumRisk == findings.QRDeprecated {
		severity = "" // already disallowed: blocks today
	}
	return Violation{
		Algorithm:   violationAlgorithm(f),
		Rule:        "us-eo14412-tls-below-1.3",
		Message:     overdueNote(msg, deadline),
		Deadline:    deadline,
		Severity:    severity,
		Remediation: tls13Remediation,
	}
}

const tls13Remediation = "Enable TLS 1.3 and retire TLS 1.2 and earlier (remove the version cap or pin), " +
	"then negotiate a post-quantum group: X25519MLKEM768, SecP384r1MLKEM1024 or pure ML-KEM"

// violationAlgorithm is the name a per-finding Violation carries: the
// algorithm name when the finding has one, otherwise the raw identifier
// (agility notes and code pins have no algorithm). It is the key the console
// summary and the report use to tie a violation back to its findings.
func violationAlgorithm(f *findings.UnifiedFinding) string {
	if f.Algorithm != nil {
		return f.Algorithm.Name
	}
	return f.RawIdentifier
}

// overdueNote appends a marker to msg once deadline (ISO 8601) has passed.
// The deadline day itself is still in time.
func overdueNote(msg, deadline string) string {
	if deadlinePassed(deadline) {
		return msg + " — this deadline has passed"
	}
	return msg
}

// deadlinePassed reports whether today (complianceNow, UTC) is after the ISO
// 8601 date deadline. ISO dates order lexically.
func deadlinePassed(deadline string) bool {
	return todayISO() > deadline
}

// tlsVersionNameRe matches a protocol-version algorithm name as the engines
// and the classifier spell it: "TLSv1.2", "TLS1.2", "TLS 1.2", "TLS_1_2", "TLS12",
// "SSLv3", "SSL 3.0". A bare "TLS" or "SSL" carries no version.
var tlsVersionNameRe = regexp.MustCompile(`^(SSL|TLS)[ _-]?V?[ _-]?(\d)(?:[._]?(\d))?$`)

// tlsVersionBelow13 reports whether upper (an uppercased algorithm name) is a
// TLS/SSL protocol version older than TLS 1.3.
func tlsVersionBelow13(upper string) bool {
	m := tlsVersionNameRe.FindStringSubmatch(upper)
	if m == nil {
		return false
	}
	if m[1] == "SSL" {
		return true
	}
	return m[2] == "1" && m[3] < "3" // "TLS 1" (no minor) is TLS 1.0
}

// tlsProbeLegacyKexPrefix starts the RawIdentifier of the key-exchange
// component tls-probe decomposes out of a negotiated cipher suite
// ("key-exchange:ECDHE|TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256|host:443").
// Only TLS 1.2-and-earlier suites have such a component: a TLS 1.3 suite
// names no key exchange, and the probe reports its group as "kex:<group>|…".
const tlsProbeLegacyKexPrefix = "key-exchange:"

// tlsBelow13Reason returns a description of why the finding shows TLS below
// 1.3 in use or enforced, or "" when it does not. Signals, all emitted by
// the engines today:
//   - a protocol-version finding (config-scanner, cbomkit): TLSv1.2, TLSv1.1,
//     TLSv1.0, SSLv3, SSLv2;
//   - tls-probe's TLS 1.2 fallback finding (quantum.TLS12FallbackName);
//   - the key-exchange component of a TLS 1.2-or-earlier suite a probed
//     endpoint negotiated;
//   - a configuration agility note for a protocol setting that excludes
//     TLS 1.3 (findings.AgilityNoteTLSPinned);
//   - a source-code TLS version cap below 1.3 (IsCodeTLSPin).
func tlsBelow13Reason(f *findings.UnifiedFinding) string {
	if f.Algorithm == nil {
		switch {
		case f.IsCodeTLSPin():
			return "the TLS version is capped below 1.3 in code (" + f.RawIdentifier + ")"
		case f.IsAgilityNote() && strings.HasPrefix(f.RawIdentifier, findings.AgilityNoteTLSPinned):
			return "a protocol setting excludes TLS 1.3 (" +
				strings.TrimPrefix(f.RawIdentifier, findings.AgilityNoteTLSPinned) + ")"
		}
		return ""
	}
	name := f.Algorithm.Name
	upper := strings.ToUpper(name)
	switch {
	case strings.EqualFold(name, quantum.TLS12FallbackName):
		return "the endpoint negotiates a post-quantum group in TLS 1.3 but still accepts TLS 1.2"
	case tlsVersionBelow13(upper):
		return name + " is enabled"
	case f.SourceEngine == "tls-probe" && isKEMPrimitive(f) && strings.HasPrefix(f.RawIdentifier, tlsProbeLegacyKexPrefix):
		suite := ""
		if parts := strings.Split(f.RawIdentifier, "|"); len(parts) > 1 && parts[1] != "" {
			suite = " (" + parts[1] + ")"
		}
		return "the endpoint negotiated a TLS 1.2-or-earlier cipher suite" + suite + " with classical " + name + " key exchange"
	}
	return ""
}
