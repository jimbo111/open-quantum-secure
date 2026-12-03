package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// richCBOMFixture returns a ScanResult that exercises the CBOM code paths
// most prone to referential-integrity defects: two curves of the same
// algorithm, two versions of the same library, a dependency with an empty
// Library name, an SSH KEX finding, TLS probe findings and a single-file
// target.
func richCBOMFixture(target string) ScanResult {
	ff := []findings.UnifiedFinding{
		{
			Location:     findings.Location{File: "/repo/sign.go", Line: 10, Column: 3},
			Algorithm:    &findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "P-256"},
			Confidence:   findings.ConfidenceHigh,
			SourceEngine: "astgrep",
			QuantumRisk:  findings.QRVulnerable,
			Severity:     findings.SevHigh,
		},
		{
			Location:     findings.Location{File: "/repo/sign.go", Line: 20},
			Algorithm:    &findings.Algorithm{Name: "ECDSA", Primitive: "signature", Curve: "P-384"},
			Confidence:   findings.ConfidenceHigh,
			SourceEngine: "astgrep",
			QuantumRisk:  findings.QRVulnerable,
			Severity:     findings.SevHigh,
		},
		{
			Location:     findings.Location{File: "/repo/go.mod", Line: 5},
			Dependency:   &findings.Dependency{Library: "golang.org/x/crypto", Version: "v0.1.0"},
			Confidence:   findings.ConfidenceHigh,
			SourceEngine: "cryptodeps",
		},
		{
			Location:     findings.Location{File: "/repo/sub/go.mod", Line: 7},
			Dependency:   &findings.Dependency{Library: "golang.org/x/crypto", Version: "v0.30.0"},
			Confidence:   findings.ConfidenceHigh,
			SourceEngine: "cryptodeps",
		},
		{
			Location:      findings.Location{File: "/repo/vendor/lib.so", Line: 0},
			Dependency:    &findings.Dependency{Library: ""},
			RawIdentifier: "libcrypto.so.3",
			Confidence:    findings.ConfidenceMedium,
			SourceEngine:  "binary-scanner",
		},
		{
			Location:      findings.Location{File: "/repo/other.bin", Line: 0},
			Dependency:    &findings.Dependency{Library: ""},
			RawIdentifier: "libgnutls.so.30",
			Confidence:    findings.ConfidenceMedium,
			SourceEngine:  "binary-scanner",
		},
		{
			Location:      findings.Location{File: "/repo/vendor/lib.so", Line: 0, ArtifactType: "elf"},
			Algorithm:     &findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 128, Mode: "GCM"},
			Confidence:    findings.ConfidenceMedium,
			SourceEngine:  "binary-scanner",
			RawIdentifier: "AES_gcm",
		},
		{
			Location:      findings.Location{File: "(ssh-probe)/host.example:22#kex", ArtifactType: "ssh-endpoint"},
			Algorithm:     &findings.Algorithm{Name: "curve25519-sha256", Primitive: "kex"},
			Confidence:    findings.ConfidenceHigh,
			SourceEngine:  "ssh-probe",
			RawIdentifier: "ssh-kex:curve25519-sha256|host.example:22",
		},
		{
			Location:      findings.Location{File: "(tls-probe)/host.example:443#kex", ArtifactType: "tls-endpoint"},
			Algorithm:     &findings.Algorithm{Name: "X25519MLKEM768", Primitive: "key-exchange"},
			Confidence:    findings.ConfidenceHigh,
			SourceEngine:  "tls-probe",
			RawIdentifier: "kex:X25519MLKEM768|host.example:443",
		},
		{
			Location:      findings.Location{File: "(tls-probe)/host.example:443#sym", ArtifactType: "tls-endpoint"},
			Algorithm:     &findings.Algorithm{Name: "AES", Primitive: "symmetric", KeySize: 256, Mode: "GCM"},
			Confidence:    findings.ConfidenceHigh,
			SourceEngine:  "tls-probe",
			RawIdentifier: "symmetric:AES|TLS_AES_256_GCM_SHA384|host.example:443",
		},
		{
			Location:      findings.Location{File: "(tls-probe)/host.example:443#cert", ArtifactType: "tls-endpoint"},
			Algorithm:     &findings.Algorithm{Name: "RSA", Primitive: "signature", KeySize: 2048},
			Confidence:    findings.ConfidenceHigh,
			SourceEngine:  "tls-probe",
			RawIdentifier: "cert:RSA|host.example:443",
		},
		{
			Location:      findings.Location{File: "(tls-probe)/host.example:443#cert-sig", ArtifactType: "tls-endpoint"},
			Algorithm:     &findings.Algorithm{Name: "SHA256-RSA", Primitive: "digital-signature"},
			Confidence:    findings.ConfidenceHigh,
			SourceEngine:  "tls-probe",
			RawIdentifier: "cert-sig:SHA256-RSA|host.example:443",
		},
		{
			Location:     findings.Location{File: "/repo/nginx.conf", Line: 12},
			Algorithm:    &findings.Algorithm{Name: "TLSv1.0", Primitive: "protocol"},
			Confidence:   findings.ConfidenceHigh,
			SourceEngine: "config-scanner",
			QuantumRisk:  findings.QRDeprecated,
		},
	}
	return BuildResult("1.0.0", target, []string{"astgrep", "cryptodeps", "tls-probe", "ssh-probe"}, ff)
}

// checkCBOMIntegrity decodes a CBOM generically and returns every
// referential-integrity problem found: duplicate bom-refs, dependency refs
// or dependsOn/provides entries that do not resolve, and in-component refs
// (cipherSuites algorithms, certificate refs, algorithmRef) that dangle.
func checkCBOMIntegrity(t *testing.T, raw []byte) []string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal CBOM: %v", err)
	}
	var problems []string
	refs := map[string]int{}
	if md, ok := doc["metadata"].(map[string]any); ok {
		if mc, ok := md["component"].(map[string]any); ok {
			if r, _ := mc["bom-ref"].(string); r != "" {
				refs[r]++
			}
		}
	}
	comps, _ := doc["components"].([]any)
	for _, c := range comps {
		cm := c.(map[string]any)
		r, _ := cm["bom-ref"].(string)
		if r == "" {
			problems = append(problems, fmt.Sprintf("component %v has empty bom-ref", cm["name"]))
			continue
		}
		refs[r]++
		if name, _ := cm["name"].(string); name == "" {
			problems = append(problems, fmt.Sprintf("component %s has empty name", r))
		}
	}
	for r, n := range refs {
		if n > 1 {
			problems = append(problems, fmt.Sprintf("bom-ref %s used %d times", r, n))
		}
	}
	resolve := func(where, r string) {
		if _, ok := refs[r]; !ok {
			problems = append(problems, fmt.Sprintf("%s: ref %q does not resolve", where, r))
		}
	}
	deps, _ := doc["dependencies"].([]any)
	for _, d := range deps {
		dm := d.(map[string]any)
		ref, _ := dm["ref"].(string)
		resolve("dependencies.ref", ref)
		for _, key := range []string{"dependsOn", "provides"} {
			list, _ := dm[key].([]any)
			for _, x := range list {
				resolve("dependencies["+ref+"]."+key, x.(string))
			}
		}
	}
	for _, c := range comps {
		cm := c.(map[string]any)
		cp, _ := cm["cryptoProperties"].(map[string]any)
		if cp == nil {
			continue
		}
		if pp, ok := cp["protocolProperties"].(map[string]any); ok {
			suites, _ := pp["cipherSuites"].([]any)
			for _, s := range suites {
				algs, _ := s.(map[string]any)["algorithms"].([]any)
				for _, a := range algs {
					resolve("cipherSuites.algorithms", a.(string))
				}
			}
		}
		if cert, ok := cp["certificateProperties"].(map[string]any); ok {
			for _, k := range []string{"signatureAlgorithmRef", "subjectPublicKeyRef"} {
				if v, ok := cert[k].(string); ok {
					resolve("certificateProperties."+k, v)
				}
			}
		}
		if rcm, ok := cp["relatedCryptoMaterialProperties"].(map[string]any); ok {
			if v, ok := rcm["algorithmRef"].(string); ok {
				resolve("relatedCryptoMaterialProperties.algorithmRef", v)
			}
		}
	}
	return problems
}

func TestWriteCBOM_ReferentialIntegrity_RichFixture(t *testing.T) {
	for _, target := range []string{"/repo", "/repo/sign.go"} {
		t.Run(target, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteCBOM(&buf, richCBOMFixture(target)); err != nil {
				t.Fatalf("WriteCBOM: %v", err)
			}
			for _, p := range checkCBOMIntegrity(t, buf.Bytes()) {
				t.Error(p)
			}
		})
	}
}

func TestWriteCBOM_MetadataComponentIsRoot(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, richCBOMFixture("/work/myrepo")); err != nil {
		t.Fatal(err)
	}
	bom := parseCBOM(t, &buf)
	mc := bom.Metadata.Component
	if mc == nil {
		t.Fatal("metadata.component missing")
	}
	if mc.Type != "application" || mc.Name != "myrepo" || mc.BOMRef == "" {
		t.Errorf("metadata.component = %+v, want application/myrepo with bom-ref", *mc)
	}
	if len(bom.Dependencies) == 0 || bom.Dependencies[0].Ref != mc.BOMRef {
		t.Fatalf("first dependency should be the root %q; got %+v", mc.BOMRef, bom.Dependencies)
	}
}

func TestWriteCBOM_CurvesGetDistinctRefsAndNames(t *testing.T) {
	bom := parseCBOM(t, writeCBOMOrFatal(t, richCBOMFixture("/repo")))
	p256 := findComponent(bom.Components, "ECDSA-P-256")
	p384 := findComponent(bom.Components, "ECDSA-P-384")
	if p256 == nil || p384 == nil {
		t.Fatalf("want ECDSA-P-256 and ECDSA-P-384, got %v", componentNames(bom.Components))
	}
	if p256.BOMRef == p384.BOMRef {
		t.Errorf("curves share bom-ref %s", p256.BOMRef)
	}
}

func TestWriteCBOM_LibraryVersionsKeptApart(t *testing.T) {
	bom := parseCBOM(t, writeCBOMOrFatal(t, richCBOMFixture("/repo")))
	versions := map[string]string{}
	for _, c := range bom.Components {
		if c.Type == "library" && c.Name == "golang.org/x/crypto" {
			versions[c.Version] = c.PURL
		}
	}
	if len(versions) != 2 {
		t.Fatalf("want 2 x/crypto components (v0.1.0, v0.30.0), got %v", versions)
	}
	if got := versions["v0.30.0"]; got != "pkg:golang/golang.org/x/crypto@v0.30.0" {
		t.Errorf("purl = %q, want pkg:golang/golang.org/x/crypto@v0.30.0", got)
	}
	if findComponent(bom.Components, "libcrypto.so.3") == nil || findComponent(bom.Components, "libgnutls.so.30") == nil {
		t.Errorf("empty-library deps should be named after RawIdentifier; got %v", componentNames(bom.Components))
	}
}

func TestWriteCBOM_LibraryProvidesCryptoAssetsInSameFile(t *testing.T) {
	bom := parseCBOM(t, writeCBOMOrFatal(t, richCBOMFixture("/repo")))
	lib := findComponent(bom.Components, "libcrypto.so.3")
	aes := findComponent(bom.Components, "AES-128-GCM")
	if lib == nil || aes == nil {
		t.Fatalf("fixture components missing: %v", componentNames(bom.Components))
	}
	for _, d := range bom.Dependencies {
		if d.Ref == lib.BOMRef {
			if !containsStr(d.Provides, aes.BOMRef) {
				t.Errorf("libcrypto provides = %v, want to include %s", d.Provides, aes.BOMRef)
			}
			return
		}
	}
	t.Errorf("no dependency entry for library %s", lib.BOMRef)
}

func TestWriteCBOM_SingleFileTargetLocation(t *testing.T) {
	ff := []findings.UnifiedFinding{{
		Location:     findings.Location{File: "/r/a.go", Line: 3},
		Algorithm:    &findings.Algorithm{Name: "MD5", Primitive: "hash"},
		SourceEngine: "astgrep",
	}}
	bom := parseCBOM(t, writeCBOMOrFatal(t, BuildResult("1", "/r/a.go", nil, ff)))
	if got := bom.Components[0].Evidence.Occurrences[0].Location; got != "a.go" {
		t.Errorf("location = %q, want a.go", got)
	}
}

func TestWriteCBOM_NetworkOccurrenceLocation(t *testing.T) {
	bom := parseCBOM(t, writeCBOMOrFatal(t, richCBOMFixture("/repo")))
	var comp *cdxComponent
	for i := range bom.Components {
		if bom.Components[i].Name == "curve25519-sha256" {
			comp = &bom.Components[i]
		}
	}
	if comp == nil {
		t.Fatalf("ssh kex component missing: %v", componentNames(bom.Components))
	}
	occ := comp.Evidence.Occurrences[0]
	if occ.Location != "host.example:22" {
		t.Errorf("location = %q, want host.example:22", occ.Location)
	}
	if occ.AdditionalContext != "kex" {
		t.Errorf("additionalContext = %q, want kex", occ.AdditionalContext)
	}
	ap := comp.CryptoProperties.AlgorithmProperties
	if ap.ExecutionEnvironment != "" {
		t.Errorf("network finding executionEnvironment = %q, want omitted", ap.ExecutionEnvironment)
	}
	if ap.Primitive != "key-agree" {
		t.Errorf("ssh kex primitive = %q, want key-agree", ap.Primitive)
	}
}

func TestWriteCBOM_OccurrencesDedupedSortedNoOffset(t *testing.T) {
	mk := func(line, col int) findings.UnifiedFinding {
		return findings.UnifiedFinding{
			Location:     findings.Location{File: "/r/x.go", Line: line, Column: col},
			Algorithm:    &findings.Algorithm{Name: "SHA-1", Primitive: "hash"},
			SourceEngine: "astgrep",
		}
	}
	ff := []findings.UnifiedFinding{mk(30, 1), mk(10, 9), mk(30, 1), mk(20, 2)}
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, BuildResult("1", "/r", nil, ff)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"offset"`) {
		t.Error("occurrence offset must not carry the column")
	}
	occ := parseCBOM(t, &buf).Components[0].Evidence.Occurrences
	if len(occ) != 3 || occ[0].Line != 10 || occ[1].Line != 20 || occ[2].Line != 30 {
		t.Errorf("occurrences = %+v, want lines 10,20,30", occ)
	}
}

func TestWriteCBOM_SerialNumberRandomUnlessSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "")
	os.Unsetenv("SOURCE_DATE_EPOCH")
	r := richCBOMFixture("/repo")
	a := parseCBOM(t, writeCBOMOrFatal(t, r))
	b := parseCBOM(t, writeCBOMOrFatal(t, r))
	if a.SerialNumber == b.SerialNumber {
		t.Errorf("two scans produced the same serialNumber %s", a.SerialNumber)
	}
	if !uuidV4Re.MatchString(a.SerialNumber) {
		t.Errorf("serial %q is not a urn:uuid v4", a.SerialNumber)
	}

	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	c := parseCBOM(t, writeCBOMOrFatal(t, r))
	d := parseCBOM(t, writeCBOMOrFatal(t, r))
	if c.SerialNumber != d.SerialNumber {
		t.Errorf("SOURCE_DATE_EPOCH serials differ: %s vs %s", c.SerialNumber, d.SerialNumber)
	}
	if c.Metadata.Timestamp != "2023-11-14T22:13:20Z" {
		t.Errorf("timestamp = %q, want SOURCE_DATE_EPOCH time", c.Metadata.Timestamp)
	}
	e := parseCBOM(t, writeCBOMOrFatal(t, richCBOMFixture("/other-repo")))
	if e.SerialNumber == c.SerialNumber {
		t.Error("different targets must not share a deterministic serialNumber")
	}
}

var uuidV4Re = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// engineEmittedPrimitives is the list of non-empty Primitive literals found
// under pkg/engines and pkg/quantum (grep -rhoE 'Primitive...: "..."',
// 2026-12-02). Every one of them must map to a concrete CycloneDX primitive.
var engineEmittedPrimitives = []string{
	"ae", "aead", "asymmetric", "block-cipher", "config-directive",
	"digital-signature", "hash", "kdf", "kem", "kex", "key-agree",
	"key-exchange", "mac", "pke", "protocol", "rng", "signature",
	"stream-cipher", "symmetric",
}

func TestMapToCDXPrimitive_NoEngineLiteralIsUnknown(t *testing.T) {
	for _, p := range engineEmittedPrimitives {
		if got := mapToCDXPrimitive(p); got == "unknown" {
			t.Errorf("mapToCDXPrimitive(%q) = unknown", p)
		}
	}
}

func TestCDXAlgorithmPrimitive_SymmetricRefinement(t *testing.T) {
	cases := []struct {
		alg  findings.Algorithm
		want string
	}{
		{findings.Algorithm{Name: "ChaCha20", Primitive: "symmetric"}, "stream-cipher"},
		{findings.Algorithm{Name: "ChaCha20-Poly1305", Primitive: "symmetric"}, "ae"},
		{findings.Algorithm{Name: "RC4", Primitive: "symmetric"}, "stream-cipher"},
		{findings.Algorithm{Name: "Salsa20", Primitive: "symmetric"}, "stream-cipher"},
		{findings.Algorithm{Name: "AES", Primitive: "symmetric", Mode: "GCM"}, "ae"},
		{findings.Algorithm{Name: "AES-256-CCM", Primitive: "symmetric"}, "ae"},
		{findings.Algorithm{Name: "AES", Primitive: "symmetric", Mode: "CBC"}, "block-cipher"},
		{findings.Algorithm{Name: "SHA256-RSA", Primitive: "digital-signature"}, "signature"},
		{findings.Algorithm{Name: "TLSv1.0", Primitive: "protocol"}, "other"},
	}
	for _, c := range cases {
		a := c.alg
		if got := cdxAlgorithmPrimitive(&a); got != c.want {
			t.Errorf("cdxAlgorithmPrimitive(%+v) = %q, want %q", c.alg, got, c.want)
		}
	}
}

// TestWriteCBOM_OfficialSchema would validate WriteCBOM output against the
// official CycloneDX bom-1.7.schema.json.
//
// TODO: vendor bom-1.7.schema.json, spdx.schema.json, jsf-0.82.schema.json
// and cryptography-defs.schema.json under pkg/output/testdata/cyclonedx and
// validate with a JSON Schema library. Both cyclonedx.org and
// raw.githubusercontent.com were unreachable from the build sandbox on
// 2026-12-02, and no JSON Schema validator is in go.mod. Until then the
// referential-integrity checker above guards the most common defects.
func TestWriteCBOM_OfficialSchema(t *testing.T) {
	if _, err := os.Stat("testdata/cyclonedx/bom-1.7.schema.json"); err != nil {
		t.Skip("bom-1.7.schema.json not vendored; see TODO")
	}
}

// crypto.createSign('SHA256') (SHA-256 tagged "signature") and
// crypto.createHash('sha256') are different assets: the first is a classical
// signature whose scheme the key decides. They must not collapse into one
// component whose primitive depends on finding order.
func TestWriteCBOM_DigestNamedSignatureKeptApartFromHash(t *testing.T) {
	hash := findings.UnifiedFinding{
		Location:     findings.Location{File: "/repo/sample.ts", Line: 3},
		Algorithm:    &findings.Algorithm{Name: "SHA-256", Primitive: "hash"},
		SourceEngine: "ast-grep",
		QuantumRisk:  findings.QRResistant,
	}
	sign := findings.UnifiedFinding{
		Location:        findings.Location{File: "/repo/sample.ts", Line: 16},
		Algorithm:       &findings.Algorithm{Name: "SHA-256", Primitive: "signature"},
		SourceEngine:    "ast-grep",
		QuantumRisk:     findings.QRVulnerable,
		TargetAlgorithm: "ML-DSA-65",
	}
	verify := sign
	verify.Location.Line = 18

	for _, tt := range []struct {
		name  string
		order []findings.UnifiedFinding
	}{
		{"hash-first", []findings.UnifiedFinding{hash, sign, verify}},
		{"signature-first", []findings.UnifiedFinding{sign, hash, verify}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bom := parseCBOM(t, writeCBOMOrFatal(t, ScanResult{Target: "/repo", Findings: tt.order}))
			byPrimitive := map[string]cdxComponent{}
			for _, c := range bom.Components {
				if c.Name != "SHA-256" || c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
					continue
				}
				p := c.CryptoProperties.AlgorithmProperties.Primitive
				if _, dup := byPrimitive[p]; dup {
					t.Errorf("two SHA-256 components with primitive %q", p)
				}
				byPrimitive[p] = c
			}
			h, okH := byPrimitive["hash"]
			s, okS := byPrimitive["signature"]
			if !okH || !okS || len(byPrimitive) != 2 {
				t.Fatalf("want one hash and one signature SHA-256 component, got %v", byPrimitive)
			}
			if h.BOMRef == s.BOMRef {
				t.Errorf("hash and signature share bom-ref %s", h.BOMRef)
			}
			if h.Evidence == nil || len(h.Evidence.Occurrences) != 1 {
				t.Errorf("hash component occurrences = %+v, want 1", h.Evidence)
			}
			if s.Evidence == nil || len(s.Evidence.Occurrences) != 2 {
				t.Errorf("signature component occurrences = %+v, want 2 (sign + verify)", s.Evidence)
			}
		})
	}
}
