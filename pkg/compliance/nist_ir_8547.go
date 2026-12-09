package compliance

// nistIR8547Framework implements Framework for NIST IR 8547.
//
// Source: NIST Internal Report 8547, "Transition to Post-Quantum Cryptography
// Standards", FINAL, published 2026-10-27. It supersedes and withdraws the
// November 2024 initial public draft this file used to cite.
// https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
//
// What the final says, as encoded here:
//   - Every quantum-vulnerable public-key algorithm — RSA, ECDSA, EdDSA, DSA,
//     finite-field DH, ECDH, MQV — is deprecated after 2030 and disallowed
//     after 2035, at every approved security strength. The draft's split
//     (112-bit deprecated 2030, 128-bit straight to disallowed 2035) is gone,
//     so RSA-3072 and P-256/P-384 get the same 2030 date as RSA-2048.
//   - The dates are not limited to "new" systems.
//
// SOURCE CAVEAT: nvlpubs.nist.gov was unreachable when this was written
// (2026-12). The two points above are taken from NIST's CSRC announcement as
// quoted in secondary coverage (helpnetsecurity.com 2026-10-28;
// postquantum.com/security-pqc/nist-ir-8547-final/; CSA research note
// 2026-10-30). Section numbers are therefore not cited in messages.
//
// Reported by secondary sources only and deliberately NOT encoded as rules:
//   - a "legacy use" status (verifying old signatures, decrypting old
//     ciphertext) distinct from deprecated/disallowed. The scanner cannot tell
//     verify-only from sign anyway;
//   - a statement that the 2035 disallowance does not cover hybrid modes that
//     pair an approved PQC algorithm with a classical one. Hybrid KEMs are
//     classified quantum-safe upstream and are not flagged here, which is
//     consistent with it;
//   - alignment with EO 14412 dates (key establishment 2030-12-31, signatures
//     2031-12-31 for high-value federal systems).
//
// Algorithms that are weak on classical grounds are not IR 8547's subject.
// They are reported under separate rules that cite NIST SP 800-131A:
//   - nist8547-disallowed: RSA/DSA/DH below 2048 bits, ECC below 224 bits
//     (less than 112 bits of security — already disallowed);
//   - nist-sp800-131a-disallowed: MD5, SHA-1, DES, RC4, SSL/TLS 1.0 and other
//     findings the classifier marks deprecated, with classical remediation;
//   - nist8547-pre-standard-pqc (warn): CRYSTALS-Kyber / CRYSTALS-Dilithium /
//     SPHINCS+ — move to the FIPS 203/204/205 algorithm.
//
// Key divergences from CNSA 2.0 (which covers NSS only):
//   - SLH-DSA IS approved.
//   - ML-KEM-512/768/1024 and ML-DSA-44/65/87 are all acceptable.
//   - AES-128 and SHA-256 remain acceptable.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	// nist8547DeprecateDate: quantum-vulnerable public-key algorithms are
	// deprecated after this date, at every security strength.
	nist8547DeprecateDate = "2030-12-31"
	// nist8547DisallowDate: the same algorithms are disallowed after this date.
	nist8547DisallowDate = "2035-12-31"
)

type nistIR8547Framework struct{}

func (nistIR8547Framework) ID() string   { return "nist-ir-8547" }
func (nistIR8547Framework) Name() string { return "NIST IR 8547" }
func (nistIR8547Framework) Description() string {
	return "NIST IR 8547 (Final, Oct 2026) — Transition to Post-Quantum Cryptography Standards"
}

func (nistIR8547Framework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Key Establishment", "ML-KEM-512/768/1024", "FIPS 203"},
		{"Key Establishment (usage guidance)", "ML-KEM and KEM combiners", "SP 800-227"},
		{"Key Establishment (pending)", "HQC-KEM — selected March 2025, standard not yet published", "FIPS 207 (pending)"},
		{"Digital Signatures", "ML-DSA-44/65/87", "FIPS 204"},
		{"Digital Signatures (stateless hash)", "SLH-DSA (all)", "FIPS 205"},
		{"Digital Signatures (stateful hash)", "LMS/HSS, XMSS/XMSS^MT", "SP 800-208"},
		{"Digital Signatures (pending)", "FN-DSA (Falcon) — standard not yet published", "FIPS 206 (pending)"},
		{"Symmetric Encryption", "AES-128/192/256", "FIPS 197"},
		{"Hashing", "SHA-256/384/512, SHA-3 family", "FIPS 180-4, FIPS 202"},
	}
}

func (nistIR8547Framework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{nist8547DeprecateDate, "RSA, ECDSA, EdDSA, DSA, DH, ECDH and MQV deprecated after this date, at every security strength (including RSA-3072 and P-256/P-384)"},
		{nist8547DisallowDate, "RSA, ECDSA, EdDSA, DSA, DH, ECDH and MQV disallowed after this date"},
	}
}

// Evaluate checks each finding in ff against the NIST IR 8547 transition
// schedule, and against SP 800-131A for classically weak algorithms.
func (nistIR8547Framework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation

	for i := range ff {
		f := &ff[i]

		if f.Algorithm == nil {
			if v := depViolation(f, "nist8547-quantum-vulnerable",
				"quantum-vulnerable dependency must be replaced per the NIST IR 8547 PQC transition schedule (deprecated after 2030, disallowed after 2035)",
				nist8547DeprecateDate,
				"Migrate to NIST FIPS 203 (ML-KEM) or FIPS 204 (ML-DSA) per NIST IR 8547; disallowed after "+nist8547DisallowDate); v != nil {
				v.Severity = eoSeverity(nist8547DeprecateDate)
				violations = append(violations, *v)
			}
			continue
		}

		name := f.Algorithm.Name
		upper := strings.ToUpper(name)

		switch {
		case f.QuantumRisk == findings.QRDeprecated && isPreStandardPQCName(upper):
			// Pre-standard PQC: quantum-safe design, but not the FIPS
			// algorithm. A strong recommendation, not a transition violation.
			fips := fipsNameForPreStandard(upper)
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "nist8547-pre-standard-pqc",
				Severity:  "warn",
				Message: name + " is a pre-standard PQC algorithm; only the standardised form " + fips +
					" is approved, and pre-standard implementations do not interoperate with it",
				Deadline:    nist8547DeprecateDate,
				Remediation: "Switch to " + fips + " and use the FIPS algorithm name and a FIPS-conformant implementation",
			})

		case f.QuantumRisk == findings.QRDeprecated:
			// MD5, SHA-1, DES, RC4, SSL/TLS 1.0 ...: governed by SP 800-131A,
			// not by the PQC transition report. PQC is not the fix.
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "nist-sp800-131a-disallowed",
				Message: name + " is deprecated on classical security grounds (NIST SP 800-131A algorithm transitions; " +
					"SP 800-52 for TLS versions); this is independent of the PQC transition",
				Deadline:    todayISO(),
				Remediation: classicalRemediation(upper),
			})

		case f.QuantumRisk == findings.QRVulnerable && classicalBelow112(f):
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "nist8547-disallowed",
				Message: name + " provides less than 112 bits of classical security and is already disallowed " +
					"(NIST SP 800-131A); it is also quantum-vulnerable",
				Deadline:    todayISO(),
				Remediation: "Replace now. " + nist8547Remediation(f),
			})

		case f.QuantumRisk == findings.QRVulnerable:
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "nist8547-quantum-vulnerable",
				Message: name + " relies on quantum-vulnerable public-key cryptography; NIST IR 8547 deprecates it after " +
					nist8547DeprecateDate + " and disallows it after " + nist8547DisallowDate +
					" at every security strength; migrate to NIST PQC standards (FIPS 203/204/205)",
				Deadline:    nist8547DeprecateDate,
				Severity:    eoSeverity(nist8547DeprecateDate), // warn until the 2030 date passes
				Remediation: nist8547Remediation(f),
			})
		}

		// All NIST PQC standards (ML-KEM, ML-DSA, SLH-DSA) at all parameter sets
		// are approved. LMS/HSS/XMSS are also approved. No further restrictions.
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

func init() {
	Register(nistIR8547Framework{})
}

// nist8547Remediation picks the PQC replacement by what the finding is used
// for: signatures go to ML-DSA / SLH-DSA, key establishment goes to ML-KEM.
func nist8547Remediation(f *findings.UnifiedFinding) string {
	switch findingUse(f) {
	case useSignature:
		return "Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for digital signatures per NIST IR 8547"
	case useKeyEstablishment:
		return "Migrate to ML-KEM (FIPS 203; usage guidance in SP 800-227) for key establishment per NIST IR 8547"
	default:
		return "Migrate to ML-KEM (FIPS 203) where this is used for key establishment or encryption, " +
			"and to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) where it is used for signatures, per NIST IR 8547"
	}
}
