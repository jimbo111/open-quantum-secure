package orchestrator

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func algFinding(file string, line int, engine, raw, name, prim string, keySize int, mode, curve string, conf findings.Confidence) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:      findings.Location{File: file, Line: line},
		Algorithm:     &findings.Algorithm{Name: name, Primitive: prim, KeySize: keySize, Mode: mode, Curve: curve},
		SourceEngine:  engine,
		RawIdentifier: raw,
		Confidence:    conf,
	}
}

func algNames(ff []findings.UnifiedFinding) []string {
	out := make([]string, 0, len(ff))
	for _, f := range ff {
		out = append(out, fmt.Sprintf("%s:%d:%s", f.Location.File, f.Location.Line, f.Algorithm.Name))
	}
	sort.Strings(out)
	return out
}

// The three duplicate pairs from the polyglot reproduction project: one engine
// names the algorithm generically, the other adds a key size or a mode.
func TestDedupe_MergesLessSpecificNameIntoMoreSpecific(t *testing.T) {
	med := findings.ConfidenceMedium
	cases := []struct {
		name        string
		in          []findings.UnifiedFinding
		wantName    string
		wantKeySize int
		wantMode    string
		wantCurve   string
		wantEngines []string // source engine + corroborators, sorted
		wantConf    findings.Confidence
	}{
		{
			name: "RSA-2048 (astgrep) then RSA (semgrep)",
			in: []findings.UnifiedFinding{
				algFinding("svc/main.go", 11, "astgrep", "crypto-go-rsa-generate-key", "RSA-2048", "pke", 2048, "", "", med),
				algFinding("svc/main.go", 11, "semgrep", "go-crypto-rsa-usage", "RSA", "asymmetric", 0, "", "", med),
			},
			wantName: "RSA-2048", wantKeySize: 2048,
			wantEngines: []string{"astgrep", "semgrep"}, wantConf: findings.ConfidenceMediumHigh,
		},
		{
			name: "generic first: RSA (astgrep), RSA (semgrep), RSA-2048 (astgrep, other rule)",
			in: []findings.UnifiedFinding{
				algFinding("web/auth.js", 2, "astgrep", "crypto-node-generate-key-pair-sync", "RSA", "pke", 0, "", "", med),
				algFinding("web/auth.js", 2, "semgrep", "js-node-keygen", "RSA", "asymmetric", 0, "", "", med),
				algFinding("web/auth.js", 2, "astgrep", "crypto-node-generate-key-pair-sync-modulus", "RSA-2048", "pke", 2048, "", "", med),
			},
			wantName: "RSA-2048", wantKeySize: 2048,
			wantEngines: []string{"astgrep", "semgrep"}, wantConf: findings.ConfidenceMediumHigh,
		},
		{
			name: "AES-CBC (astgrep) and AES (semgrep)",
			in: []findings.UnifiedFinding{
				algFinding("api/keys.py", 6, "astgrep", "crypto-python-pycryptodome-aes", "AES-CBC", "symmetric", 0, "CBC", "", med),
				algFinding("api/keys.py", 6, "semgrep", "python-aes-key", "AES", "symmetric", 0, "", "", med),
			},
			wantName: "AES-CBC", wantMode: "CBC",
			wantEngines: []string{"astgrep", "semgrep"}, wantConf: findings.ConfidenceMediumHigh,
		},
		{
			name: "AES (semgrep, high) then AES-128-GCM (astgrep): keeps higher confidence",
			in: []findings.UnifiedFinding{
				algFinding("a.py", 3, "semgrep", "r1", "AES", "symmetric", 0, "", "", findings.ConfidenceLow),
				algFinding("a.py", 3, "astgrep", "r2", "AES-128-GCM", "ae", 128, "GCM", "", findings.ConfidenceHigh),
			},
			wantName: "AES-128-GCM", wantKeySize: 128, wantMode: "GCM",
			wantEngines: []string{"astgrep", "semgrep"}, wantConf: findings.ConfidenceHigh,
		},
		{
			name: "ECDSA and ECDSA-P256",
			in: []findings.UnifiedFinding{
				algFinding("a.go", 9, "semgrep", "r1", "ECDSA", "signature", 0, "", "", med),
				algFinding("a.go", 9, "astgrep", "r2", "ECDSA-P256", "signature", 256, "", "P-256", med),
			},
			wantName: "ECDSA-P256", wantKeySize: 256, wantCurve: "P-256",
			wantEngines: []string{"astgrep", "semgrep"}, wantConf: findings.ConfidenceMediumHigh,
		},
		{
			name: "chain: AES, AES-128, AES-128-GCM",
			in: []findings.UnifiedFinding{
				algFinding("a.go", 9, "e1", "r1", "AES", "symmetric", 0, "", "", med),
				algFinding("a.go", 9, "e2", "r2", "AES-128", "symmetric", 128, "", "", med),
				algFinding("a.go", 9, "e3", "r3", "AES-128-GCM", "ae", 128, "GCM", "", med),
			},
			wantName: "AES-128-GCM", wantKeySize: 128, wantMode: "GCM",
			wantEngines: []string{"e1", "e2", "e3"}, wantConf: findings.ConfidenceHigh,
		},
		{
			// RSA-PSS is RSA with the padding scheme spelled out: a bare
			// "RSA" on the same line is the same call seen less precisely.
			name: "RSA and RSA-PSS",
			in: []findings.UnifiedFinding{
				algFinding("a.py", 4, "semgrep", "r1", "RSA", "asymmetric", 0, "", "", med),
				algFinding("a.py", 4, "astgrep", "r2", "RSA-PSS", "signature", 0, "", "", med),
			},
			wantName:    "RSA-PSS",
			wantEngines: []string{"astgrep", "semgrep"}, wantConf: findings.ConfidenceMediumHigh,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Both arrival orders must give the same merged finding.
			for _, reversed := range []bool{false, true} {
				in := make([]findings.UnifiedFinding, 0, len(tc.in))
				for _, f := range tc.in {
					c := f.Clone()
					in = append(in, c)
				}
				if reversed {
					for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
						in[i], in[j] = in[j], in[i]
					}
				}
				got := dedupe(in)
				if len(got) != 1 {
					t.Fatalf("reversed=%v: got %d findings %v, want 1", reversed, len(got), algNames(got))
				}
				f := got[0]
				if f.Algorithm.Name != tc.wantName || f.Algorithm.KeySize != tc.wantKeySize ||
					f.Algorithm.Mode != tc.wantMode || f.Algorithm.Curve != tc.wantCurve {
					t.Errorf("reversed=%v: algorithm = %+v, want name=%s keySize=%d mode=%q curve=%q",
						reversed, *f.Algorithm, tc.wantName, tc.wantKeySize, tc.wantMode, tc.wantCurve)
				}
				engs := append([]string{f.SourceEngine}, f.CorroboratedBy...)
				sort.Strings(engs)
				if fmt.Sprint(engs) != fmt.Sprint(tc.wantEngines) {
					t.Errorf("reversed=%v: engines = %v, want %v", reversed, engs, tc.wantEngines)
				}
				if f.Confidence != tc.wantConf {
					t.Errorf("reversed=%v: confidence = %s, want %s", reversed, f.Confidence, tc.wantConf)
				}
			}
		})
	}
}

// A merged finding takes the specific primitive over the generic
// "asymmetric" tag, whichever engine arrived first.
func TestDedupe_SpecificPrimitiveBeatsGenericAsymmetric(t *testing.T) {
	med := findings.ConfidenceMedium
	got := dedupe([]findings.UnifiedFinding{
		algFinding("a.py", 4, "semgrep", "r1", "RSA", "asymmetric", 0, "", "", med),
		algFinding("a.py", 4, "astgrep", "r2", "RSA-PSS", "signature", 0, "", "", med),
	})
	if len(got) != 1 || got[0].Algorithm.Primitive != "signature" {
		t.Fatalf("got %d findings, primitive %q; want 1 finding with primitive signature", len(got), got[0].Algorithm.Primitive)
	}
}

func TestDedupe_DoesNotMergeUnrelatedOrConflictingNames(t *testing.T) {
	med := findings.ConfidenceMedium
	cases := []struct {
		name string
		in   []findings.UnifiedFinding
		want int
	}{
		{"different families: ECDH and ECDSA", []findings.UnifiedFinding{
			algFinding("a.js", 3, "e1", "r1", "ECDH", "key-agree", 0, "", "", med),
			algFinding("a.js", 3, "e2", "r2", "ECDSA", "signature", 0, "", "", med),
		}, 2},
		{"ECDH and ECDHE", []findings.UnifiedFinding{
			algFinding("a.js", 3, "e1", "r1", "ECDH", "key-agree", 0, "", "", med),
			algFinding("a.js", 3, "e2", "r2", "ECDHE", "key-agree", 0, "", "", med),
		}, 2},
		{"AES and SHA-256", []findings.UnifiedFinding{
			algFinding("a.js", 3, "e1", "r1", "AES", "symmetric", 0, "", "", med),
			algFinding("a.js", 3, "e2", "r2", "SHA-256", "hash", 0, "", "", med),
		}, 2},
		{"classical X25519 and hybrid X25519MLKEM768", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "X25519", "key-agree", 0, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "X25519MLKEM768", "kem", 0, "", "", med),
		}, 2},
		{"classical X25519 and separator-spelled hybrid", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "X25519", "key-agree", 0, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "X25519-MLKEM768", "kem", 0, "", "", med),
		}, 2},
		{"ECDSA and composite ECDSA-MLDSA65", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "ECDSA", "signature", 0, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "ECDSA-MLDSA65", "signature", 0, "", "", med),
		}, 2},
		{"ECDHE and a cipher suite name", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "ECDHE", "key-agree", 0, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "ECDHE-RSA-AES128-GCM-SHA256", "", 0, "", "", med),
		}, 2},
		{"ML-KEM-768 and ML-DSA-65", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "ML-KEM-768", "kem", 0, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "ML-DSA-65", "signature", 0, "", "", med),
		}, 2},
		{"two specific siblings never merge: AES-128-GCM and AES-256-GCM", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "AES-128-GCM", "ae", 128, "GCM", "", med),
			algFinding("a.go", 3, "e2", "r2", "AES-256-GCM", "ae", 256, "GCM", "", med),
		}, 2},
		{"ambiguous: AES with two specific siblings stays separate", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "AES-128-GCM", "ae", 128, "GCM", "", med),
			algFinding("a.go", 3, "e2", "r2", "AES-256-GCM", "ae", 256, "GCM", "", med),
			algFinding("a.go", 3, "e3", "r3", "AES", "symmetric", 0, "", "", med),
		}, 3},
		{"ambiguous: RSA with RSA-PSS and RSA-OAEP", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "RSA-PSS", "signature", 0, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "RSA-OAEP", "pke", 0, "", "", med),
			algFinding("a.go", 3, "e3", "r3", "RSA", "asymmetric", 0, "", "", med),
		}, 3},
		{"conflicting key size: AES (256) vs AES-128-GCM", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "AES", "symmetric", 256, "", "", med),
			algFinding("a.go", 3, "e2", "r2", "AES-128-GCM", "ae", 128, "GCM", "", med),
		}, 2},
		{"conflicting mode: AES (CBC) vs AES-GCM", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "AES", "symmetric", 0, "CBC", "", med),
			algFinding("a.go", 3, "e2", "r2", "AES-GCM", "ae", 0, "", "", med),
		}, 2},
		{"conflicting curve: ECDSA (P-384) vs ECDSA-P256", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "ECDSA", "signature", 0, "", "P-384", med),
			algFinding("a.go", 3, "e2", "r2", "ECDSA-P256", "signature", 0, "", "P-256", med),
		}, 2},
		{"same family, different lines", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "RSA", "pke", 0, "", "", med),
			algFinding("a.go", 4, "e2", "r2", "RSA-2048", "pke", 2048, "", "", med),
		}, 2},
		{"same family, different files", []findings.UnifiedFinding{
			algFinding("a.go", 3, "e1", "r1", "RSA", "pke", 0, "", "", med),
			algFinding("b.go", 3, "e2", "r2", "RSA-2048", "pke", 2048, "", "", med),
		}, 2},
		{"same file, different archive members", []findings.UnifiedFinding{
			{Location: findings.Location{File: "a.jar", InnerPath: "A.class", Line: 3}, Algorithm: &findings.Algorithm{Name: "RSA"}, SourceEngine: "e1", Confidence: med},
			{Location: findings.Location{File: "a.jar", InnerPath: "B.class", Line: 3}, Algorithm: &findings.Algorithm{Name: "RSA-2048"}, SourceEngine: "e2", Confidence: med},
		}, 2},
		{"one engine listing entries of one config line", []findings.UnifiedFinding{
			algFinding("sshd_config", 3, "config-scanner", "Ciphers=aes128,aes128-gcm", "AES-128", "symmetric", 128, "", "", med),
			algFinding("sshd_config", 3, "config-scanner", "Ciphers=aes128,aes128-gcm", "AES-128-GCM", "ae", 128, "GCM", "", med),
		}, 2},
		{"no source line: network observation", []findings.UnifiedFinding{
			algFinding("(tls-probe)/example.com:443", 0, "tls-probe", "kex", "RSA", "key-exchange", 0, "", "", med),
			algFinding("(tls-probe)/example.com:443", 0, "tls-probe", "cert", "RSA-2048", "signature", 2048, "", "", med),
		}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, reversed := range []bool{false, true} {
				in := make([]findings.UnifiedFinding, 0, len(tc.in))
				for _, f := range tc.in {
					in = append(in, f.Clone())
				}
				if reversed {
					for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
						in[i], in[j] = in[j], in[i]
					}
				}
				got := dedupe(in)
				if len(got) != tc.want {
					t.Errorf("reversed=%v: got %d findings %v, want %d", reversed, len(got), algNames(got), tc.want)
				}
			}
		})
	}
}

// Folding groups by file+line; a result set with many findings on one line
// (minified bundle) or spread over many lines must not go quadratic.
func TestDedupe_SpecificityFoldScalesLinearly(t *testing.T) {
	const n = 200000
	all := make([]findings.UnifiedFinding, 0, 2*n+n)
	for i := 0; i < n; i++ {
		all = append(all,
			algFinding("big.go", i+1, "astgrep", "r1", "RSA-2048", "pke", 2048, "", "", findings.ConfidenceMedium),
			algFinding("big.go", i+1, "semgrep", "r2", "RSA", "asymmetric", 0, "", "", findings.ConfidenceMedium),
			// Everything on one line of a minified file.
			algFinding("min.js", 1, []string{"astgrep", "semgrep"}[i%2], "r3", []string{"AES-128-GCM", "AES"}[i%2], "symmetric", 0, "", "", findings.ConfidenceMedium),
		)
	}
	start := time.Now()
	got := dedupe(all)
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("dedupe of %d findings took %s", len(all), d)
	}
	if len(got) != n+1 {
		t.Fatalf("got %d findings, want %d", len(got), n+1)
	}
}

// A signature-only algorithm that an engine tagged "pke" must come out of
// classification as a signature finding: ML-DSA target, deferred HNDL, and
// the corrected primitive on the finding itself.
func TestClassifyFindings_SinglePurposeFamilyOverridesPrimitive(t *testing.T) {
	ff := []findings.UnifiedFinding{
		algFinding("web/auth.js", 5, "astgrep", "crypto-node-webcrypto-generate-key", "ECDSA", "pke", 0, "", "", findings.ConfidenceMedium),
		algFinding("web/auth.js", 6, "astgrep", "r", "ECDSA", "pke", 0, "", "P-521", findings.ConfidenceMedium),
		algFinding("web/auth.js", 7, "astgrep", "r", "X25519", "signature", 0, "", "", findings.ConfidenceMedium),
		algFinding("web/auth.js", 8, "astgrep", "r", "RSA", "pke", 2048, "", "", findings.ConfidenceMedium),
	}
	classifyFindings(ff)
	want := []struct{ prim, target, hndl, effort string }{
		{"signature", "ML-DSA-65", "deferred", "moderate"},
		{"signature", "ML-DSA-87", "deferred", "moderate"},
		{"key-agree", "ML-KEM-768", "immediate", "complex"},
		{"pke", "ML-KEM-768", "immediate", "complex"},
	}
	for i, w := range want {
		f := ff[i]
		if f.Algorithm.Primitive != w.prim || f.TargetAlgorithm != w.target || f.HNDLRisk != w.hndl || f.MigrationEffort != w.effort {
			t.Errorf("%s line %d: primitive=%q target=%q hndl=%q effort=%q, want %+v",
				f.Algorithm.Name, f.Location.Line, f.Algorithm.Primitive, f.TargetAlgorithm, f.HNDLRisk, f.MigrationEffort, w)
		}
	}
}
