package orchestrator

import (
	"context"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// findByName returns the first finding whose algorithm name matches.
func findByName(ff []findings.UnifiedFinding, name string) *findings.UnifiedFinding {
	for i := range ff {
		if ff[i].Algorithm != nil && ff[i].Algorithm.Name == name {
			return &ff[i]
		}
	}
	return nil
}

// An nginx "ssl_ecdh_curve X25519MLKEM768:X25519" line yields two findings at
// the same file:line. Normalization used to rewrite the hybrid to its
// classical prefix, after which dedupe merged the pair into a single
// "X25519 quantum-vulnerable" finding and the PQC hybrid vanished.
func TestPipeline_HybridGroupSurvivesNormalizeAndDedupe(t *testing.T) {
	dir := t.TempDir()
	conf := dir + "/nginx.conf"
	eng := &mockEngine{
		name: "config-scanner", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{
			{
				Location:     loc(conf, 3),
				Algorithm:    alg("X25519MLKEM768", "kem", 0),
				Confidence:   findings.ConfidenceHigh,
				SourceEngine: "config-scanner",
				PQCPresent:   true,
			},
			{
				Location:     loc(conf, 3),
				Algorithm:    alg("X25519", "key-agree", 0),
				Confidence:   findings.ConfidenceHigh,
				SourceEngine: "config-scanner",
			},
		},
	}
	got, err := New(eng).Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (hybrid + classical): %+v", len(got), got)
	}
	hybrid := findByName(got, "X25519MLKEM768")
	if hybrid == nil {
		t.Fatalf("hybrid finding lost; names: %q, %q", got[0].Algorithm.Name, got[1].Algorithm.Name)
	}
	if hybrid.QuantumRisk != findings.QRSafe {
		t.Errorf("hybrid risk = %q, want %q", hybrid.QuantumRisk, findings.QRSafe)
	}
	classical := findByName(got, "X25519")
	if classical == nil || classical.QuantumRisk != findings.QRVulnerable {
		t.Errorf("classical X25519 finding = %+v, want quantum-vulnerable", classical)
	}
}

// The generic classifier does not know every engine-specific PQC name; an
// engine verdict backed by PQCPresent must survive re-classification.
func TestClassifyFindings_KeepsEnginePQCVerdict(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Location:       findings.Location{File: "(ssh-probe)/host:22#kex"},
		Algorithm:      alg("x25519-kyber-512-sha256@ietf.org", "kex", 0),
		SourceEngine:   "ssh-probe",
		QuantumRisk:    findings.QRSafe,
		Severity:       findings.SevInfo,
		Recommendation: "PQC-capable KEX method advertised. No migration required.",
		PQCPresent:     true,
		PQCMaturity:    "draft",
	}}
	normalizeFindings(ff)
	classifyFindings(ff)
	f := ff[0]
	if f.Algorithm.Name != "x25519-kyber-512-sha256@ietf.org" {
		t.Errorf("name rewritten to %q", f.Algorithm.Name)
	}
	if f.QuantumRisk != findings.QRSafe || f.Severity != findings.SevInfo {
		t.Errorf("risk/severity = %q/%q, want quantum-safe/info", f.QuantumRisk, f.Severity)
	}
	if f.Recommendation != "PQC-capable KEX method advertised. No migration required." {
		t.Errorf("recommendation overwritten: %q", f.Recommendation)
	}
	if f.HNDLRisk != "" || f.TargetAlgorithm != "" {
		t.Errorf("safe finding got HNDL=%q target=%q", f.HNDLRisk, f.TargetAlgorithm)
	}
}

// A network engine that already judged a finding safe keeps that verdict even
// without PQCPresent; other engines are still classified normally.
func TestClassifyFindings_NetworkSafeVerdictKept_FileEngineReclassified(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{
			Location:     findings.Location{File: "(zeek-log)/h:443#curve"},
			Algorithm:    alg("some-future-pq-group", "key-agree", 0),
			SourceEngine: "zeek-log",
			QuantumRisk:  findings.QRSafe,
			Severity:     findings.SevInfo,
		},
		{
			Location:     findings.Location{File: "/a.go", Line: 1},
			Algorithm:    alg("RSA", "signature", 2048),
			SourceEngine: "cipherscope",
			QuantumRisk:  findings.QRSafe, // a file engine's own verdict is not authoritative
		},
		{
			// PQCPresent is session-level on tls-probe findings: with no engine
			// verdict there is nothing to keep, so the classifier decides.
			Location:     findings.Location{File: "(tls-probe)/h:443#sig"},
			Algorithm:    alg("RSA", "signature", 2048),
			SourceEngine: "tls-probe",
			PQCPresent:   true,
		},
	}
	classifyFindings(ff)
	if ff[0].QuantumRisk != findings.QRSafe {
		t.Errorf("network safe verdict overwritten: %q", ff[0].QuantumRisk)
	}
	if ff[1].QuantumRisk != findings.QRVulnerable {
		t.Errorf("file-engine RSA = %q, want quantum-vulnerable", ff[1].QuantumRisk)
	}
	if ff[2].QuantumRisk != findings.QRVulnerable {
		t.Errorf("tls-probe RSA without engine verdict = %q, want quantum-vulnerable", ff[2].QuantumRisk)
	}
}

// Confidence is boosted once per distinct corroborating engine, so the result
// cannot depend on the order duplicates arrive in.
func TestDedupe_ConfidenceIndependentOfOrder(t *testing.T) {
	mk := func(engine string) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location:     loc("/a.go", 10),
			Algorithm:    alg("RSA", "", 0),
			Confidence:   findings.ConfidenceLow,
			SourceEngine: engine,
		}
	}
	a, b := "cipherscope", "cryptoscan"
	r1 := dedupe([]findings.UnifiedFinding{mk(a), mk(b), mk(a), mk(a)})
	r2 := dedupe([]findings.UnifiedFinding{mk(a), mk(a), mk(a), mk(b)})
	if len(r1) != 1 || len(r2) != 1 {
		t.Fatalf("len = %d, %d; want 1, 1", len(r1), len(r2))
	}
	if r1[0].Confidence != r2[0].Confidence {
		t.Errorf("confidence depends on order: %q vs %q", r1[0].Confidence, r2[0].Confidence)
	}
	if r1[0].Confidence != findings.ConfidenceMediumLow {
		t.Errorf("confidence = %q, want one boost (%q)", r1[0].Confidence, findings.ConfidenceMediumLow)
	}
	// Same-engine duplicates alone are not corroboration.
	r3 := dedupe([]findings.UnifiedFinding{mk(a), mk(a), mk(a)})
	if len(r3) != 1 || r3[0].Confidence != findings.ConfidenceLow || len(r3[0].CorroboratedBy) != 0 {
		t.Errorf("same-engine duplicates: %+v", r3)
	}
}

// Exact duplicates collapse even when only one engine ran.
func TestPipeline_SingleEngineDuplicatesCollapse(t *testing.T) {
	dir := t.TempDir()
	dup := findings.UnifiedFinding{
		Location:     loc(dir+"/a.go", 7),
		Algorithm:    alg("RSA", "signature", 2048),
		Confidence:   findings.ConfidenceMedium,
		SourceEngine: "cipherscope",
	}
	eng := &mockEngine{name: "cipherscope", tier: engines.Tier1Pattern, available: true,
		results: []findings.UnifiedFinding{dup, dup, dup}}
	got, err := New(eng).Scan(context.Background(), engines.ScanOptions{TargetPath: dir, Mode: engines.ModeFull})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if got[0].Confidence != findings.ConfidenceMedium {
		t.Errorf("confidence = %q, want unchanged medium", got[0].Confidence)
	}
}

// SCA engines report the same package against different files (syft: the
// scan root, cdxgen: the manifest). The package identity is the PURL.
func TestDedupe_DependenciesMergeAcrossSCAEngines(t *testing.T) {
	const purl = "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"
	all := []findings.UnifiedFinding{
		{
			Location:      loc("/repo", 0),
			Dependency:    &findings.Dependency{Library: "org.bouncycastle:bcprov-jdk18on"},
			Confidence:    findings.ConfidenceLow,
			SourceEngine:  "syft",
			RawIdentifier: purl,
		},
		{
			Location:      loc("/repo/pom.xml", 0),
			Dependency:    &findings.Dependency{Library: "org.bouncycastle:bcprov-jdk18on"},
			Confidence:    findings.ConfidenceLow,
			SourceEngine:  "cdxgen",
			RawIdentifier: purl + "?type=jar",
		},
		{
			Location:      loc("/repo", 0),
			Dependency:    &findings.Dependency{Library: "org.bouncycastle:bcprov-jdk18on"},
			Confidence:    findings.ConfidenceLow,
			SourceEngine:  "syft",
			RawIdentifier: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70",
		},
	}
	got := dedupe(all)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (1.78 merged, 1.70 separate)", len(got))
	}
	if len(got[0].CorroboratedBy) != 1 || got[0].CorroboratedBy[0] != "cdxgen" {
		t.Errorf("CorroboratedBy = %v, want [cdxgen]", got[0].CorroboratedBy)
	}
	if got[0].Confidence != findings.ConfidenceMediumLow {
		t.Errorf("confidence = %q, want boosted to medium-low", got[0].Confidence)
	}
}

// The token-boundary rule for family prefixes must not turn well-known JCA
// composites into unclassifiable raw names. "MD5withRSA" was rated
// deprecated/critical (via its MD5 digest) before the boundary rule and
// dropped to unknown/low after it; "DESedeWrap" fell from 3DES-deprecated to
// unknown.
func TestNormalizeClassify_JCACompositesKeepVerdict(t *testing.T) {
	tests := []struct {
		raw  string
		risk findings.QuantumRisk
	}{
		{"MD5withRSA", findings.QRDeprecated},
		{"DESedeWrap", findings.QRDeprecated},
		{"PBKDF2WithHmacSHA1", findings.QRResistant},
		{"ECDSAwithSHA256", findings.QRVulnerable},
	}
	for _, tt := range tests {
		ff := []findings.UnifiedFinding{{Algorithm: alg(tt.raw, "", 0), SourceEngine: "cipherscope"}}
		normalizeFindings(ff)
		classifyFindings(ff)
		if ff[0].QuantumRisk != tt.risk {
			t.Errorf("%s: normalized to %q, risk %q, want %q", tt.raw, ff[0].Algorithm.Name, ff[0].QuantumRisk, tt.risk)
		}
	}
}

// A signature over a broken digest must reach the classifier under its own
// name. The registry's family-prefix match would otherwise reduce
// "MD5-RSA" / "md5WithRSAEncryption" to a bare MD5 hash (target SHA-256, no
// HNDL tag) and "ECDSA-SHA1" / "RSA-SHA1" to the bare scheme (no mention of
// the forgeable digest).
func TestNormalizeClassify_BrokenDigestSignaturesKeepName(t *testing.T) {
	for _, raw := range []string{
		"MD5-RSA", "SHA1-RSA", "ECDSA-SHA1", "DSA-SHA1",
		"SHA1withRSA", "MD5withRSA", "MD2withRSA", "SHA1withECDSA", "SHA1withDSA", "SHA1withRSA/PSS",
		"sha1WithRSAEncryption", "md5WithRSAEncryption", "md4WithRSAEncryption", "md2WithRSAEncryption",
		"ecdsa-with-SHA1", "dsaWithSHA1", "dsa-with-sha1", "RSA-SHA1", "RSA-MD5",
	} {
		for _, prim := range []string{"signature", "digital-signature", "hash", ""} {
			ff := []findings.UnifiedFinding{{Algorithm: alg(raw, prim, 0), SourceEngine: "tls-probe"}}
			normalizeFindings(ff)
			classifyFindings(ff)
			f := ff[0]
			if f.Algorithm.Name != raw {
				t.Errorf("%s/%s: renamed to %q", raw, prim, f.Algorithm.Name)
			}
			if f.QuantumRisk != findings.QRDeprecated || f.Severity != findings.SevCritical ||
				f.HNDLRisk != "deferred" || f.TargetAlgorithm != "ML-DSA-65" {
				t.Errorf("%s/%s: got %s/%s/%s → %q, want deprecated/critical/deferred → ML-DSA-65",
					raw, prim, f.QuantumRisk, f.Severity, f.HNDLRisk, f.TargetAlgorithm)
			}
		}
	}
	// SHA-2 spellings are still normalized exactly as before.
	for raw, want := range map[string]string{"ECDSA-SHA256": "ECDSA", "RSA-SHA256": "RSA", "SHA256-RSA": "SHA256-RSA"} {
		ff := []findings.UnifiedFinding{{Algorithm: alg(raw, "signature", 0), SourceEngine: "tls-probe"}}
		normalizeFindings(ff)
		classifyFindings(ff)
		if ff[0].Algorithm.Name != want || ff[0].QuantumRisk != findings.QRVulnerable || ff[0].TargetAlgorithm != "ML-DSA-65" {
			t.Errorf("%s: got %q %s → %q", raw, ff[0].Algorithm.Name, ff[0].QuantumRisk, ff[0].TargetAlgorithm)
		}
	}
}

// ct-lookup reports a certificate as two findings at two synthetic
// locations: "#cert-sig:<serial>" for the issuer's signature and
// "#cert:<serial>" for the subject key. When the signature is over a broken
// digest its name ("SHA1-RSA", "md2WithRSAEncryption") starts with or
// contains the key's family, so the pipeline must neither normalize it down
// to that family nor fold or merge it with the key finding, in either input
// order: the deprecated verdict has to survive next to the plain
// quantum-vulnerable key.
func TestPipeline_CTLookupBrokenDigestSigNotFoldedIntoKey(t *testing.T) {
	ct := func(kind, name string, keySize int) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location: findings.Location{
				File:         "(ct-lookup)/legacy.example#" + kind + ":5A17C0DE",
				ArtifactType: "ct-log",
			},
			Algorithm:     alg(name, "signature", keySize),
			Confidence:    findings.ConfidenceMedium,
			SourceEngine:  "ct-lookup",
			RawIdentifier: "ct-" + kind + ":legacy.example|" + name + "|5A17C0DE",
		}
	}
	for _, sigName := range []string{
		"SHA1-RSA", "MD5-RSA", "ECDSA-SHA1", "DSA-SHA1",
		"md2WithRSAEncryption", "md4WithRSAEncryption", "md5WithRSA", "dsaWithSHA",
	} {
		for _, sigFirst := range []bool{true, false} {
			sig, key := ct("cert-sig", sigName, 0), ct("cert", "RSA", 2048)
			// A second certificate of the host with a sound signature.
			other := ct("cert-sig", "RSA", 0)
			other.Location.File = "(ct-lookup)/legacy.example#cert-sig:0DDBA11"
			ff := []findings.UnifiedFinding{key, other, sig}
			if sigFirst {
				ff = []findings.UnifiedFinding{sig, other, key}
			}
			normalizeFindings(ff)
			ff = dedupe(ff)
			classifyFindings(ff)
			if len(ff) != 3 {
				t.Fatalf("%s: %d findings after dedupe, want 3", sigName, len(ff))
			}
			var gotSig, gotKey, gotOther *findings.UnifiedFinding
			for i := range ff {
				switch ff[i].Location.File {
				case sig.Location.File:
					gotSig = &ff[i]
				case key.Location.File:
					gotKey = &ff[i]
				case other.Location.File:
					gotOther = &ff[i]
				}
			}
			if gotSig == nil || gotKey == nil || gotOther == nil {
				t.Fatalf("%s: a finding lost its location: %+v", sigName, ff)
			}
			if gotSig.Algorithm.Name != sigName || gotSig.QuantumRisk != findings.QRDeprecated ||
				gotSig.Severity != findings.SevCritical || gotSig.TargetAlgorithm != "ML-DSA-65" {
				t.Errorf("%s: cert-sig = %q %s/%s → %q, want the name kept, deprecated/critical → ML-DSA-65",
					sigName, gotSig.Algorithm.Name, gotSig.QuantumRisk, gotSig.Severity, gotSig.TargetAlgorithm)
			}
			// The registry spells a sized RSA key "RSA-2048"; that is the
			// key finding's own canonical name, not the signature's.
			for f, want := range map[*findings.UnifiedFinding]string{gotKey: "RSA-2048", gotOther: "RSA"} {
				if f.Algorithm.Name != want || f.QuantumRisk != findings.QRVulnerable || f.Severity == findings.SevCritical {
					t.Errorf("%s: %s = %q %s/%s, want %s quantum-vulnerable", sigName, f.Location.File,
						f.Algorithm.Name, f.QuantumRisk, f.Severity, want)
				}
			}
			if gotKey.Algorithm.KeySize != 2048 || gotSig.Algorithm.KeySize != 0 {
				t.Errorf("%s: key size leaked between findings: key %d, sig %d", sigName,
					gotKey.Algorithm.KeySize, gotSig.Algorithm.KeySize)
			}
		}
	}
}

// tls-probe explains on a dual-certificate endpoint's ML-DSA finding how it
// was inferred. The classifier has no recommendation for a quantum-safe
// algorithm, so that note must survive; where the classifier has one (the
// classical certificate), the classifier's wins.
func TestClassifyFindings_NetworkEngineNoteKeptWhenClassifierHasNone(t *testing.T) {
	const note = "The server holds an ML-DSA-65 certificate next to its classical one."
	ff := []findings.UnifiedFinding{
		{
			Location:       findings.Location{File: "(tls-probe)/h:443#sig"},
			Algorithm:      alg("ML-DSA-65", "signature", 0),
			SourceEngine:   "tls-probe",
			Recommendation: note,
		},
		{
			Location:       findings.Location{File: "(tls-probe)/h:443#cert"},
			Algorithm:      alg("RSA", "signature", 2048),
			SourceEngine:   "tls-probe",
			Recommendation: "engine text",
		},
		{
			Location:       findings.Location{File: "/a.go", Line: 1},
			Algorithm:      alg("ML-DSA-65", "signature", 0),
			SourceEngine:   "cipherscope",
			Recommendation: "stale file-engine text",
		},
	}
	classifyFindings(ff)
	if ff[0].QuantumRisk != findings.QRSafe || ff[0].Recommendation != note {
		t.Errorf("ML-DSA finding = %q / %q, want quantum-safe with the engine note", ff[0].QuantumRisk, ff[0].Recommendation)
	}
	if ff[1].QuantumRisk != findings.QRVulnerable || ff[1].Recommendation == "engine text" || ff[1].Recommendation == "" {
		t.Errorf("RSA finding = %q / %q, want the classifier's recommendation", ff[1].QuantumRisk, ff[1].Recommendation)
	}
	if ff[2].Recommendation != "" {
		t.Errorf("file-engine recommendation kept: %q", ff[2].Recommendation)
	}
}

// Node's crypto.createSign('SHA256') reaches the pipeline as SHA-256 with a
// signature primitive: it must come out with a migration target, and the
// SHA-256 hash on another line must stay quantum-resistant.
func TestClassifyFindings_DigestNamedSignature(t *testing.T) {
	tests := []struct {
		name, primitive string
		wantRisk        findings.QuantumRisk
		wantSeverity    findings.Severity
		wantTarget      string
		wantEffort      string
	}{
		{"SHA-256", "signature", findings.QRVulnerable, findings.SevHigh, "ML-DSA-65", "moderate"},
		{"SHA-1", "signature", findings.QRDeprecated, findings.SevCritical, "ML-DSA-65", "simple"},
		{"MD5", "signature", findings.QRDeprecated, findings.SevCritical, "ML-DSA-65", "simple"},
		{"SHA-256", "hash", findings.QRResistant, findings.SevInfo, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.primitive, func(t *testing.T) {
			ff := []findings.UnifiedFinding{{
				Location:     findings.Location{File: "/repo/sign.ts", Line: 16},
				Algorithm:    alg(tt.name, tt.primitive, 0),
				SourceEngine: "ast-grep",
			}}
			normalizeFindings(ff)
			classifyFindings(ff)
			f := ff[0]
			if f.Algorithm.Name != tt.name || f.Algorithm.Primitive != tt.primitive {
				t.Errorf("algorithm rewritten to %q/%q", f.Algorithm.Name, f.Algorithm.Primitive)
			}
			if f.QuantumRisk != tt.wantRisk || f.Severity != tt.wantSeverity {
				t.Errorf("risk/severity = %q/%q, want %q/%q", f.QuantumRisk, f.Severity, tt.wantRisk, tt.wantSeverity)
			}
			if f.TargetAlgorithm != tt.wantTarget || f.MigrationEffort != tt.wantEffort {
				t.Errorf("target/effort = %q/%q, want %q/%q", f.TargetAlgorithm, f.MigrationEffort, tt.wantTarget, tt.wantEffort)
			}
			if tt.wantTarget != "" && (f.TargetStandard != "FIPS 204" || f.HNDLRisk != "deferred") {
				t.Errorf("standard/HNDL = %q/%q, want FIPS 204/deferred", f.TargetStandard, f.HNDLRisk)
			}
		})
	}
}

// tls-probe's TLS 1.2 fallback finding keeps the suite-specific severity and
// recommendation the engine gave it and leaves the pipeline with a target.
func TestClassifyFindings_TLS12Fallback(t *testing.T) {
	tests := []struct {
		label          string
		severity       findings.Severity
		recommendation string
		target         string // target the engine set; "" for a bare finding
		wantSeverity   findings.Severity
		wantEngineRec  bool
	}{
		{"ecdhe", findings.SevMedium, "TLS-1.2-only clients negotiate classical KEX. TLS 1.2 cipher: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.", "X25519MLKEM768", findings.SevMedium, true},
		{"static-rsa", findings.SevHigh, "TLS-1.2-only clients negotiate static RSA key transport. TLS 1.2 cipher: TLS_RSA_WITH_AES_128_GCM_SHA256.", "X25519MLKEM768", findings.SevHigh, true},
		{"no-engine-target", findings.SevHigh, "legacy note", "", findings.SevMedium, false},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			ff := []findings.UnifiedFinding{{
				Location:        findings.Location{File: "(tls-probe)/example.com:443#tls12-fallback", ArtifactType: "tls-endpoint"},
				Algorithm:       alg("TLS_1.2_Fallback", "key-exchange", 0),
				SourceEngine:    "tls-probe",
				QuantumRisk:     findings.QRVulnerable,
				Severity:        tt.severity,
				HNDLRisk:        "immediate",
				Recommendation:  tt.recommendation,
				TargetAlgorithm: tt.target,
				PQCPresent:      true,
			}}
			normalizeFindings(ff)
			classifyFindings(ff)
			f := ff[0]
			if f.Algorithm.Name != "TLS_1.2_Fallback" {
				t.Errorf("name rewritten to %q", f.Algorithm.Name)
			}
			if f.QuantumRisk != findings.QRVulnerable || f.HNDLRisk != "immediate" {
				t.Errorf("risk/HNDL = %q/%q, want quantum-vulnerable/immediate", f.QuantumRisk, f.HNDLRisk)
			}
			if f.Severity != tt.wantSeverity {
				t.Errorf("severity = %q, want %q", f.Severity, tt.wantSeverity)
			}
			if f.TargetAlgorithm != "X25519MLKEM768" || f.TargetStandard != "FIPS 203" {
				t.Errorf("target = %q (%q), want X25519MLKEM768 (FIPS 203)", f.TargetAlgorithm, f.TargetStandard)
			}
			if (f.Recommendation == tt.recommendation) != tt.wantEngineRec {
				t.Errorf("engine recommendation kept = %v, want %v: %q", f.Recommendation == tt.recommendation, tt.wantEngineRec, f.Recommendation)
			}
			if f.MigrationEffort != "moderate" {
				t.Errorf("effort = %q, want moderate", f.MigrationEffort)
			}
		})
	}
}
