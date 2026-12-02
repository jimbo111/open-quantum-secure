package compliance

// pciDSS40Framework implements Framework for the cryptography requirements of
// PCI DSS v4.0.1 that a cryptographic scan can evidence.
//
// Source: PCI Security Standards Council, PCI DSS v4.0.1 (June 2024; v4.0
// March 2022). https://www.pcisecuritystandards.org/document_library/
// The document library is login-gated; requirement wording below is
// paraphrased, not quoted.
//
// Three things are checked:
//
//  1. Strong cryptography (rule pci-strong-crypto, error). Req 4.2.1 requires
//     strong cryptography and security protocols for cardholder data in
//     transit, and Req 3.5-3.7 for stored account data and its keys. Findings
//     that are deprecated on classical grounds — SSL and TLS before 1.2, DES
//     and 3DES, RC4, MD5, SHA-1 — or that use parameters below 112 bits of
//     security (RSA/DH below 2048 bits, ECC below 224 bits; the floor in the
//     PCI glossary's definition of strong cryptography) are violations.
//     Before this rule existed the framework returned PASS for a scan that
//     found nothing but MD5, DES, RC4, TLS 1.0 and RSA-1024.
//
//  2. Inventory evidence (rule pci-no-inventory-evidence, error). Req 12.3.3,
//     mandatory since 2025-03-31, requires that cryptographic cipher suites
//     and protocols in use are documented and reviewed at least once every 12
//     months: an up-to-date inventory including purpose and where used,
//     active monitoring of industry trends regarding their continued
//     viability, and a documented strategy to respond to anticipated changes
//     in cryptographic vulnerabilities. A scan with no risk-classified finding
//     provides no such inventory.
//
//  3. PQC strategy (rule pci-12.3.3-pqc-strategy, warn). Quantum-vulnerable
//     public-key algorithms are still strong cryptography under PCI DSS today,
//     so they are not violations. They are the "anticipated change" the
//     Req 12.3.3 response strategy has to cover, and are reported as
//     advisories. PCI DSS sets no PQC migration date.

import (
	"regexp"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

const (
	// pciDSS40RequirementDate is the date Req 12.3.3 became mandatory (it was
	// a best practice until then).
	pciDSS40RequirementDate = "2025-03-31"
	// pciDSS40MigrationDate is a planning horizon borrowed from NIST IR 8547
	// (quantum-vulnerable algorithms deprecated after 2030). It is NOT a PCI
	// DSS requirement; PCI DSS sets no PQC date.
	pciDSS40MigrationDate = "2030-12-31"
)

type pciDSS40Framework struct{}

// ID stays "pci-dss-4.0" for compatibility with existing configs and CI
// invocations; "pci-dss-4.0.1" is registered as an alias.
func (pciDSS40Framework) ID() string   { return "pci-dss-4.0" }
func (pciDSS40Framework) Name() string { return "PCI DSS v4.0.1" }
func (pciDSS40Framework) Description() string {
	return "PCI DSS v4.0.1 (PCI SSC, June 2024) — strong cryptography (Req 4.2.1, 3.5-3.7) and cryptographic inventory (Req 12.3.3)"
}

func (pciDSS40Framework) ApprovedAlgos() []ApprovedAlgoRef {
	// PCI DSS does not define an approved-algorithm list; it requires "strong
	// cryptography" based on industry-tested and accepted algorithms.
	return []ApprovedAlgoRef{
		{"Strong Cryptography (transit)", "TLS 1.2 or later with strong cipher suites", "PCI DSS v4.0.1 Req 4.2.1"},
		{"Strong Cryptography (minimum strength)", "At least 112 bits of effective key strength: AES-128+, RSA/DH 2048+, ECC 224+, SHA-256+", "PCI DSS v4.0.1 Glossary"},
		{"Cryptographic Inventory", "Cipher suites and protocols in use, with purpose and where used, reviewed every 12 months", "PCI DSS v4.0.1 Req 12.3.3"},
		{"Response Strategy", "Documented strategy for anticipated cryptographic vulnerabilities, e.g. migration to NIST PQC standards (FIPS 203/204/205)", "PCI DSS v4.0.1 Req 12.3.3"},
	}
}

func (pciDSS40Framework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{pciDSS40RequirementDate, "Req 12.3.3 effective (mandatory): cryptographic inventory, 12-monthly review, and response strategy"},
		{pciDSS40MigrationDate, "NIST-aligned planning horizon for quantum-vulnerable algorithms (not a PCI requirement)"},
	}
}

// legacyProtocolRe matches SSL (any version) and TLS version names:
// "SSLv3", "SSL 3.0", "TLSv1.0", "TLS 1.1", "TLS1.2", "TLSv1".
var legacyProtocolRe = regexp.MustCompile(`^(SSL|TLS)[ _-]?V?(\d)?(?:[._](\d))?`)

// pciWeakCryptoReason returns a non-empty reason when the finding does not
// qualify as strong cryptography under PCI DSS.
func pciWeakCryptoReason(f *findings.UnifiedFinding) string {
	if f.Algorithm == nil {
		return ""
	}
	upper := strings.ToUpper(strings.TrimSpace(f.Algorithm.Name))

	// Name-based checks first: they give the most specific reason and also
	// catch findings an engine left unclassified.
	if m := legacyProtocolRe.FindStringSubmatch(upper); m != nil {
		if m[1] == "SSL" {
			return "SSL is not a secure protocol"
		}
		if m[2] == "1" && (m[3] == "" || m[3] == "0" || m[3] == "1") {
			return "TLS versions before 1.2 are not strong cryptography"
		}
	}
	switch {
	case upper == "DES", strings.HasPrefix(upper, "DES-"), strings.HasPrefix(upper, "DES_"),
		strings.HasPrefix(upper, "3DES"), strings.HasPrefix(upper, "TDEA"), strings.HasPrefix(upper, "TDES"),
		strings.HasPrefix(upper, "TRIPLEDES"), strings.HasPrefix(upper, "TRIPLE-DES"), strings.HasPrefix(upper, "DESEDE"):
		return "DES and 3DES are deprecated 64-bit block ciphers (NIST SP 800-131A disallows TDEA encryption after 2023)"
	case strings.HasPrefix(upper, "RC4"), strings.HasPrefix(upper, "ARCFOUR"), strings.HasPrefix(upper, "RC2"):
		return "RC2/RC4 are broken ciphers"
	case strings.HasPrefix(upper, "MD5"), strings.HasPrefix(upper, "MD4"), strings.HasPrefix(upper, "MD2"):
		return "MD2/MD4/MD5 are broken hash functions"
	case sha1NameRe.MatchString(upper):
		return "SHA-1 is not collision resistant"
	}
	if classicalBelow112(f) {
		return "key size gives less than 112 bits of security (RSA/DH below 2048 bits, ECC below 224 bits)"
	}
	// Anything else the classifier marks deprecated on classical grounds.
	// Pre-standard PQC (Kyber, Dilithium) is deprecated for a different
	// reason and is not weak cryptography.
	if f.QuantumRisk == findings.QRDeprecated && !isPreStandardPQCName(upper) {
		return "deprecated algorithm or protocol"
	}
	return ""
}

// Evaluate implements the PCI DSS v4.0.1 checks described at the top of this
// file.
func (pciDSS40Framework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation
	classifiedCount := 0

	for i := range ff {
		f := &ff[i]
		if f.QuantumRisk != "" && f.QuantumRisk != findings.QRUnknown {
			classifiedCount++
		}

		if f.Algorithm == nil {
			if f.QuantumRisk == findings.QRVulnerable {
				violations = append(violations, Violation{
					Algorithm:   f.RawIdentifier,
					Rule:        "pci-12.3.3-pqc-strategy",
					Severity:    SeverityWarn,
					Message:     "quantum-vulnerable cryptographic dependency; PCI DSS Req 12.3.3 requires a documented strategy for anticipated cryptographic vulnerabilities",
					Deadline:    pciDSS40MigrationDate,
					Remediation: "Record the dependency in the cryptographic inventory and include it in the PQC migration strategy (the date is a NIST-aligned planning horizon, not a PCI requirement)",
				})
			}
			continue
		}

		name := f.Algorithm.Name
		if reason := pciWeakCryptoReason(f); reason != "" {
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "pci-strong-crypto",
				Message: name + " is not strong cryptography under PCI DSS v4.0.1 (Req 4.2.1 for data in transit, Req 3.5-3.7 for stored data and keys): " +
					reason,
				Deadline:    todayISO(),
				Remediation: pciStrongCryptoRemediation(f),
			})
			continue
		}

		if f.QuantumRisk == findings.QRVulnerable {
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "pci-12.3.3-pqc-strategy",
				Severity:  SeverityWarn,
				Message: name + " is strong cryptography today but quantum-vulnerable; PCI DSS Req 12.3.3 requires a documented strategy " +
					"for anticipated cryptographic vulnerabilities",
				Deadline:    pciDSS40MigrationDate,
				Remediation: "Record it in the cryptographic inventory (purpose, where used) and plan migration to NIST PQC standards (FIPS 203/204/205); the date is a NIST-aligned planning horizon, not a PCI requirement",
			})
		}
	}

	// No risk-classified findings — cannot demonstrate the Req 12.3.3 inventory.
	if classifiedCount == 0 {
		msg := "Findings exist but none carry quantum risk classifications; " +
			"risk assessment is required for PCI DSS v4.0.1 Req 12.3.3 inventory evidence"
		if len(ff) == 0 {
			msg = "No findings produced; scan must include cryptographic inventory to satisfy PCI DSS v4.0.1 Req 12.3.3"
		}
		violations = append(violations, Violation{
			Algorithm:   "",
			Rule:        "pci-no-inventory-evidence",
			Message:     msg,
			Deadline:    pciDSS40RequirementDate,
			Remediation: "Ensure scanner engines produce risk classifications for all cryptographic algorithms in scope; document the inventory (purpose, where used), review it every 12 months and maintain a response strategy per PCI DSS v4.0.1 Req 12.3.3",
		})
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

// pciStrongCryptoRemediation gives classical replacement guidance; weak
// public-key parameters are pointed at stronger parameters now and PQC as the
// longer-term direction.
func pciStrongCryptoRemediation(f *findings.UnifiedFinding) string {
	upper := strings.ToUpper(f.Algorithm.Name)
	if classicalBelow112(f) {
		return "Replace now with at least RSA/DH 2048-bit (3072-bit preferred) or ECC P-256 or stronger; plan migration to NIST PQC standards (FIPS 203/204/205)"
	}
	return classicalRemediation(upper)
}

func init() {
	Register(pciDSS40Framework{})
	RegisterAlias("pci-dss-4.0.1", "pci-dss-4.0")
}
