package compliance

// nsaPQCActionsFramework is a checklist framework for the NSA advisory that
// accompanied the ONCD / NSA / CISA joint statement of 2026-12-02.
//
// SOURCE CAVEAT: the advisory's title ("Immediate Actions to Push Toward
// Post-Quantum") and document number (PP-26-4956) are REPORTED by secondary
// coverage only; nsa.gov was unreachable when this was written (2026-12).
// Both research passes agree on its six actions, quick wins first:
//
//  1. inventory cryptography;
//  2. move TLS to 1.3 with post-quantum or hybrid key exchange and leave TLS 1.2;
//  3. stand up PQC-capable certificate authorities / roots of trust;
//  4. reissue certificates and re-sign firmware;
//  5. apply vendor updates that add PQC;
//  6. isolate and triage equipment that cannot be upgraded.
//
// The advisory sets no dates of its own and changes no CNSA 2.0 algorithm.
// Violations therefore carry the existing federal date the action serves
// (EO 14306 TLS 1.3, EO 14412 key establishment / signatures) — except a
// missing inventory, which is due now.
//
// What a scan can and cannot evaluate:
//
//	Action 1  evaluated: no risk-classified findings = no inventory evidence
//	          (the rule the timeline frameworks and PCI DSS use). Every
//	          quantum-vulnerable finding that no later action covers is
//	          reported as an inventory item (warn) so nothing is silent.
//	Action 2  evaluated: TLS below 1.3 (same signals as us-eo-14412), a
//	          probed TLS endpoint that negotiated a classical group, and
//	          key-exchange configuration without a hybrid group. A hybrid or
//	          pure ML-KEM group below ML-KEM-1024 passes with a warning: it is
//	          an accepted transitional choice, but only ML-KEM-1024 and
//	          SecP384r1MLKEM1024 meet the CNSA 2.0 level NSS need.
//	Action 3  evaluated: classical CA / root keys in a probed chain and
//	          classical issuer signatures on certificates.
//	Action 4  certificates evaluated (classical leaf / certificate-file keys).
//	          Firmware and code signing is NOT evaluated: no engine reports
//	          that a signature finding belongs to a firmware or code-signing
//	          pipeline, and guessing from file names would invent a signal.
//	Action 5  evaluated: dependencies the library-readiness table marks as
//	          below their first PQC-capable release (Dependency.PQCReady "no").
//	Action 6  NOT evaluated: whether equipment can be upgraded is not visible
//	          in a scan.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/quantum"
)

const nsaActionsSource = "NSA advisory \"Immediate Actions to Push Toward Post-Quantum\" (reported; companion to the 2026-12-02 ONCD/NSA/CISA joint statement)"

type nsaPQCActionsFramework struct{}

func (nsaPQCActionsFramework) ID() string   { return "nsa-pqc-immediate-actions" }
func (nsaPQCActionsFramework) Name() string { return "NSA PQC Immediate Actions" }
func (nsaPQCActionsFramework) Description() string {
	return "NSA \"Immediate Actions to Push Toward Post-Quantum\" (PP-26-4956, as reported; companion to the " +
		"ONCD/NSA/CISA joint statement of 2026-12-02) — six-action PQC checklist"
}

func (nsaPQCActionsFramework) ApprovedAlgos() []ApprovedAlgoRef {
	return []ApprovedAlgoRef{
		{"Action 2 — TLS key exchange (transitional)", "X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-768 over TLS 1.3", "FIPS 203 — " + nsaActionsSource},
		{"Action 2 — TLS key exchange (CNSA 2.0 level, NSS)", "ML-KEM-1024, SecP384r1MLKEM1024 over TLS 1.3", "FIPS 203 — CNSA 2.0"},
		{"Actions 3–4 — CA, root-of-trust and certificate signatures", "ML-DSA-87 (CNSA 2.0); ML-DSA-44/65 and SLH-DSA outside NSS", "FIPS 204, FIPS 205 — CNSA 2.0 / " + eo14412Source},
		{"Action 4 — firmware and software signing", "LMS/HSS, XMSS/XMSS^MT, ML-DSA-87", "SP 800-208, FIPS 204 — CNSA 2.0"},
		{"Symmetric Encryption (CNSA 2.0, unchanged)", "AES-256", "FIPS 197 — CNSA 2.0"},
		{"Hashing (CNSA 2.0, unchanged)", "SHA-384, SHA-512", "FIPS 180-4 — CNSA 2.0"},
	}
}

func (nsaPQCActionsFramework) Deadlines() []DeadlineRef {
	return []DeadlineRef{
		{jointStatementDate, jointStmtSource + " and the companion NSA advisory (reported): six immediate actions, no new deadlines, CNSA 2.0 algorithms unchanged"},
		{deadlineAcquisitionGate, "CNSSP 15: new NSS acquisitions must be CNSA 2.0 compliant (existing date, served by actions 3–5)"},
		{eo14412TLS13Date, "Action 2 serves: TLS 1.3 required (" + eo14306Source + ", carried into OMB M-26-15)"},
		{eo14412KeyEstablishmentDate, "Actions 2 and 5 serve: post-quantum key establishment on high-value assets and high-impact systems (" + eo14412Source + ")"},
		{eo14412SignatureDate, "Actions 3 and 4 serve: post-quantum digital signatures on high-value assets and high-impact systems (" + eo14412Source + ")"},
	}
}

// Evaluate maps findings to the six actions; see the file comment for what
// is and is not evaluated.
func (nsaPQCActionsFramework) Evaluate(ff []findings.UnifiedFinding) []Violation {
	var violations []Violation
	classified := 0

	for i := range ff {
		f := &ff[i]
		if f.QuantumRisk != "" && f.QuantumRisk != findings.QRUnknown {
			classified++
		}

		// Action 5 — vendor updates. Independent of the other checks: the
		// same finding can also name a quantum-vulnerable algorithm.
		if v := nsaLibraryViolation(f); v != nil {
			violations = append(violations, *v)
			if f.Algorithm == nil {
				continue
			}
		}

		// Action 2 — TLS below 1.3.
		if why := tlsBelow13Reason(f); why != "" {
			deadline := eo14412TLS13Date
			if f.QuantumRisk == findings.QRDeprecated {
				deadline = todayISO()
			}
			violations = append(violations, Violation{
				Algorithm:   violationAlgorithm(f),
				Rule:        "nsa-action2-tls-below-1.3",
				Message:     "Action 2 (TLS 1.3 with post-quantum key exchange): " + why + "; the advisory says to leave TLS 1.2, which cannot carry post-quantum key exchange",
				Deadline:    deadline,
				Remediation: tls13Remediation,
			})
			continue
		}

		if f.Algorithm == nil {
			switch {
			case f.IsAgilityNote() && strings.HasPrefix(f.RawIdentifier, findings.AgilityNoteNoHybridKex):
				violations = append(violations, Violation{
					Algorithm: f.RawIdentifier,
					Rule:      "nsa-action2-no-pq-key-exchange",
					Message: "Action 2 (TLS 1.3 with post-quantum key exchange): the key-exchange group list has no post-quantum or hybrid entry (" +
						strings.TrimPrefix(f.RawIdentifier, findings.AgilityNoteNoHybridKex) + ")",
					Deadline:    eo14412KeyEstablishmentDate,
					Remediation: nsaKexRemediation,
				})
			case f.QuantumRisk == findings.QRVulnerable && f.Dependency == nil:
				violations = append(violations, Violation{
					Algorithm:   f.RawIdentifier,
					Rule:        "nsa-action1-inventory-item",
					Severity:    SeverityWarn,
					Message:     "Action 1 (inventory): quantum-vulnerable cryptography found; record it in the cryptographic inventory and schedule its migration",
					Deadline:    eo14412KeyEstablishmentDate,
					Remediation: nsaInventoryRemediation,
				})
			case f.QuantumRisk == findings.QRVulnerable:
				violations = append(violations, Violation{
					Algorithm:   f.Dependency.Library,
					Rule:        "nsa-action1-inventory-item",
					Severity:    SeverityWarn,
					Message:     "Action 1 (inventory): quantum-vulnerable dependency found; record it in the cryptographic inventory and schedule its migration",
					Deadline:    eo14412KeyEstablishmentDate,
					Remediation: nsaInventoryRemediation,
				})
			}
			continue
		}

		name := f.Algorithm.Name

		// Action 2 — post-quantum group below the CNSA 2.0 level (advisory).
		// Hybrid group names are key-exchange groups wherever they appear;
		// a pure ML-KEM finding counts only on a probed TLS endpoint, so
		// library-level ML-KEM-768 use is not reported as a TLS setting.
		if !quantumVulnerableOrDeprecated(f) && isMLKEMKEX(f) && (isHybridKEM(f) || isTLSEndpoint(f)) {
			group := kexGroupName(f)
			if level := mlVariantLevel(group); level > 0 && level < 1024 {
				violations = append(violations, Violation{
					Algorithm: name,
					Rule:      "nsa-action2-pq-group-below-cnsa",
					Severity:  SeverityWarn,
					Message: "Action 2 (TLS 1.3 with post-quantum key exchange): " + group + " is an accepted transitional post-quantum group, " +
						"but it is below the CNSA 2.0 level; National Security Systems need ML-KEM-1024 or SecP384r1MLKEM1024",
					Deadline:    eo14412KeyEstablishmentDate,
					Remediation: "No change needed outside National Security Systems. For NSS, prefer SecP384r1MLKEM1024 or ML-KEM-1024",
				})
			}
			continue
		}

		if f.QuantumRisk != findings.QRVulnerable {
			continue
		}

		switch certRole(f) {
		case certRoleCAKey:
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "nsa-action3-classical-ca",
				Message: "Action 3 (PQC-capable CAs and roots of trust): a CA / root certificate in the chain has a classical " + name +
					" key; certificates it issues cannot be post-quantum",
				Deadline:    eo14412SignatureDate,
				Remediation: nsaCARemediation,
			})
		case certRoleIssuerSignature:
			violations = append(violations, Violation{
				Algorithm: name,
				Rule:      "nsa-action3-classical-ca",
				Message: "Action 3 (PQC-capable CAs and roots of trust): the certificate is signed by its issuer with classical " + name +
					"; the issuing CA is not post-quantum",
				Deadline:    eo14412SignatureDate,
				Remediation: nsaCARemediation,
			})
		case certRoleLeafKey:
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "nsa-action4-reissue-certificate",
				Message:     "Action 4 (reissue certificates, re-sign firmware): the certificate has a classical " + name + " key and must be reissued",
				Deadline:    eo14412SignatureDate,
				Remediation: "Reissue the certificate with an ML-DSA key (ML-DSA-87 for National Security Systems) from a PQC-capable CA; where clients are not ready, deploy it next to the classical certificate",
			})
		default:
			if isTLSEndpoint(f) && isKEMPrimitive(f) {
				violations = append(violations, Violation{
					Algorithm:   name,
					Rule:        "nsa-action2-classical-key-exchange",
					Message:     "Action 2 (TLS 1.3 with post-quantum key exchange): the TLS endpoint negotiated classical " + name + " key exchange, with no post-quantum group",
					Deadline:    eo14412KeyEstablishmentDate,
					Remediation: nsaKexRemediation,
				})
				continue
			}
			deadline, target := eo14412KeyEstablishmentDate, "ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures"
			switch {
			case isHNDLExposed(f):
				target = "ML-KEM (FIPS 203; ML-KEM-1024 for National Security Systems)"
			case findingUse(f) == useSignature || f.HNDLRisk == "deferred":
				deadline = eo14412SignatureDate
				target = "ML-DSA (FIPS 204; ML-DSA-87 for National Security Systems), or LMS/XMSS where this signs firmware or software"
			}
			violations = append(violations, Violation{
				Algorithm:   name,
				Rule:        "nsa-action1-inventory-item",
				Severity:    SeverityWarn,
				Message:     "Action 1 (inventory): " + name + " is quantum-vulnerable; record it in the cryptographic inventory and schedule its migration",
				Deadline:    deadline,
				Remediation: "Keep this finding in the CBOM and plan its migration to " + target,
			})
		}
	}

	if classified == 0 {
		msg := "Action 1 (inventory): findings exist but none carry a quantum risk classification, so the scan is not evidence of a cryptographic inventory"
		if len(ff) == 0 {
			msg = "Action 1 (inventory): the scan produced no findings, so there is no evidence of a cryptographic inventory"
		}
		violations = append(violations, Violation{
			Rule:        "nsa-action1-no-inventory-evidence",
			Message:     msg,
			Deadline:    todayISO(),
			Remediation: "Run the scan with engines that classify cryptographic usage (source, configuration, dependencies, TLS endpoints) and keep the resulting CBOM as the inventory",
		})
	}

	if len(violations) == 0 {
		return nil
	}
	return violations
}

func init() {
	Register(nsaPQCActionsFramework{})
	RegisterAlias("nsa-immediate-actions", "nsa-pqc-immediate-actions")
	RegisterAlias("nsa-pqc-actions", "nsa-pqc-immediate-actions")
}

const (
	nsaKexRemediation = "Enable a post-quantum key-exchange group on TLS 1.3 and prefer it: X25519MLKEM768 as a transitional choice, " +
		"SecP384r1MLKEM1024 or ML-KEM-1024 for National Security Systems"
	nsaCARemediation = "Stand up a PQC-capable CA hierarchy (ML-DSA-87 for National Security Systems) and reissue the chain from it; " +
		"update trust stores with the new root"
	nsaInventoryRemediation = "Keep this finding in the CBOM and plan its migration to ML-KEM (FIPS 203) for key establishment or ML-DSA (FIPS 204) for signatures"
)

// isTLSEndpoint reports whether the finding was observed on a probed TLS
// endpoint (tls-probe stamps this artifact type on every finding it emits).
func isTLSEndpoint(f *findings.UnifiedFinding) bool {
	return f.Location.ArtifactType == "tls-endpoint"
}

// nsaLibraryViolation returns the Action 5 violation for a dependency below
// its first PQC-capable release, or nil. PQCReady is filled in centrally by
// quantum.AnnotateAgility from the library-readiness table; "unknown" and
// "yes" are not reported.
func nsaLibraryViolation(f *findings.UnifiedFinding) *Violation {
	dep := f.Dependency
	if dep == nil || dep.Library == "" || dep.PQCReady != quantum.PQCReadyNo {
		return nil
	}
	lib := dep.Library
	if dep.Version != "" {
		lib += " " + dep.Version
	}
	msg := "Action 5 (vendor updates): " + lib + " is below its first PQC-capable release"
	rem := "Update " + dep.Library + " to a release that provides ML-KEM and ML-DSA"
	if dep.PQCMinVersion != "" {
		msg += " (" + dep.PQCMinVersion + ")"
		rem = "Update " + dep.Library + " to " + dep.PQCMinVersion + " or later"
	}
	if dep.PQCNote != "" {
		msg += ": " + dep.PQCNote
	}
	alg := dep.Library
	if f.Algorithm != nil {
		alg = f.Algorithm.Name
	}
	return &Violation{
		Algorithm:   alg,
		Rule:        "nsa-action5-library-not-pqc-ready",
		Message:     msg,
		Deadline:    eo14412KeyEstablishmentDate,
		Remediation: rem,
	}
}

// certRoleKind says which part of a certificate a finding describes.
type certRoleKind int

const (
	certRoleNone            certRoleKind = iota
	certRoleLeafKey                      // subject key of a leaf / standalone certificate
	certRoleCAKey                        // subject key of an intermediate or root in a probed chain
	certRoleIssuerSignature              // the issuer's signature on a certificate
)

// certRole reads the certificate role from the RawIdentifier the engines
// write today:
//
//	tls-probe  "cert:<alg>|<target>|chain=<i>|role=leaf|intermediate|root[|notAfter=…]"
//	tls-probe  "cert-sig:<alg>|…"
//	keyfile    "certificate cn=… issuer=… not-before=… not-after=…"
//	keyfile    "certificate-signature cn=… issuer=…"
//	ct-lookup  "ct-<kind>:…" is not read: its kinds are not role-specific
//	           enough to assign an action.
//
// A certificate file on disk carries no chain position, so its subject key
// is treated as a certificate to reissue (Action 4).
func certRole(f *findings.UnifiedFinding) certRoleKind {
	raw := f.RawIdentifier
	switch {
	case strings.HasPrefix(raw, "cert-sig:"), strings.HasPrefix(raw, "certificate-signature"):
		return certRoleIssuerSignature
	case strings.HasPrefix(raw, "cert:"):
		if strings.Contains(raw, "|role=intermediate") || strings.Contains(raw, "|role=root") {
			return certRoleCAKey
		}
		return certRoleLeafKey
	case strings.HasPrefix(raw, "certificate cn="):
		return certRoleLeafKey
	}
	return certRoleNone
}
