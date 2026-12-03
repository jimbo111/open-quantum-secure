package output

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func intp(v int) *int { return &v }

func TestSecurityLevels_Table(t *testing.T) {
	cases := []struct {
		alg       findings.Algorithm
		nist      *int
		classical *int
	}{
		{findings.Algorithm{Name: "ML-KEM-512"}, intp(1), nil},
		{findings.Algorithm{Name: "ML-KEM-768"}, intp(3), nil},
		{findings.Algorithm{Name: "ML-KEM-1024"}, intp(5), nil},
		{findings.Algorithm{Name: "ML-DSA-44"}, intp(2), nil},
		{findings.Algorithm{Name: "ML-DSA-65"}, intp(3), nil},
		{findings.Algorithm{Name: "ML-DSA-87"}, intp(5), nil},
		{findings.Algorithm{Name: "SLH-DSA-SHA2-128s"}, intp(1), nil},
		{findings.Algorithm{Name: "SLH-DSA-SHAKE-192f"}, intp(3), nil},
		{findings.Algorithm{Name: "SLH-DSA-SHA2-256s"}, intp(5), nil},
		{findings.Algorithm{Name: "X25519MLKEM768"}, intp(3), nil},
		{findings.Algorithm{Name: "mlkem768x25519-sha256"}, intp(3), nil},
		{findings.Algorithm{Name: "SecP384r1MLKEM1024"}, intp(5), nil},
		{findings.Algorithm{Name: "AES", KeySize: 128}, intp(1), intp(128)},
		{findings.Algorithm{Name: "AES-192-CBC"}, intp(3), intp(192)},
		{findings.Algorithm{Name: "AES", KeySize: 256, Mode: "GCM"}, intp(5), intp(256)},
		{findings.Algorithm{Name: "SHA-256"}, intp(2), nil},
		{findings.Algorithm{Name: "SHA384"}, intp(4), nil},
		{findings.Algorithm{Name: "SHA-512"}, intp(5), nil},
		{findings.Algorithm{Name: "SHA2-256"}, intp(2), nil},
		{findings.Algorithm{Name: "SHA3-384"}, intp(4), nil},
		{findings.Algorithm{Name: "SHA-1"}, nil, nil},
		{findings.Algorithm{Name: "RSA", KeySize: 2048}, intp(0), intp(112)},
		{findings.Algorithm{Name: "RSA-3072"}, intp(0), intp(128)},
		{findings.Algorithm{Name: "RSA", KeySize: 1024}, intp(0), intp(80)},
		{findings.Algorithm{Name: "ECDSA", Curve: "P-256"}, intp(0), intp(128)},
		{findings.Algorithm{Name: "ECDH", Curve: "P-384"}, intp(0), intp(192)},
		{findings.Algorithm{Name: "X25519"}, intp(0), intp(128)},
		{findings.Algorithm{Name: "Ed25519"}, intp(0), intp(128)},
		{findings.Algorithm{Name: "ECDHE"}, intp(0), nil},
		{findings.Algorithm{Name: "DH", KeySize: 2048}, intp(0), intp(112)},
		{findings.Algorithm{Name: "SHA256-RSA"}, intp(0), nil},
		{findings.Algorithm{Name: "MD5"}, nil, nil},
		{findings.Algorithm{Name: "ML-KEM"}, nil, nil},
	}
	eq := func(a, b *int) bool {
		if a == nil || b == nil {
			return a == b
		}
		return *a == *b
	}
	show := func(p *int) string {
		if p == nil {
			return "nil"
		}
		return itoa(*p)
	}
	for _, c := range cases {
		a := c.alg
		n, cl := securityLevels(&a)
		if !eq(n, c.nist) || !eq(cl, c.classical) {
			t.Errorf("securityLevels(%+v) = (%s, %s), want (%s, %s)", c.alg, show(n), show(cl), show(c.nist), show(c.classical))
		}
	}
}

func itoa(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestPQCParameterSet(t *testing.T) {
	cases := map[string]string{
		"ML-KEM-768":         "768",
		"ML-DSA-65":          "65",
		"SLH-DSA-SHA2-128s":  "128s",
		"SLH-DSA-SHAKE-256f": "256f",
		"X25519MLKEM768":     "768",
		"AES":                "",
	}
	for name, want := range cases {
		if got := pqcParameterSet(name); got != want {
			t.Errorf("pqcParameterSet(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestAlgorithmOID(t *testing.T) {
	cases := map[string]string{
		"RSA":                "1.2.840.113549.1.1.1",
		"RSA-2048":           "1.2.840.113549.1.1.1",
		"ECDSA":              "1.2.840.10045.2.1",
		"Ed25519":            "1.3.101.112",
		"ML-KEM-512":         "2.16.840.1.101.3.4.4.1",
		"ML-KEM-1024":        "2.16.840.1.101.3.4.4.3",
		"ML-DSA-44":          "2.16.840.1.101.3.4.3.17",
		"ML-DSA-87":          "2.16.840.1.101.3.4.3.19",
		"SLH-DSA-SHA2-128s":  "2.16.840.1.101.3.4.3.20",
		"SLH-DSA-SHAKE-256f": "2.16.840.1.101.3.4.3.31",
		"X25519MLKEM768":     "",
		"AES":                "",
	}
	for name, want := range cases {
		a := findings.Algorithm{Name: name}
		if got := algorithmOID(&a); got != want {
			t.Errorf("algorithmOID(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCryptoFunctionsFor(t *testing.T) {
	cases := map[string][]string{
		"kem":          {"keygen", "encapsulate", "decapsulate"},
		"signature":    {"sign", "verify"},
		"block-cipher": {"encrypt", "decrypt"},
		"ae":           {"encrypt", "decrypt"},
		"hash":         {"digest"},
		"mac":          {"tag"},
		"kdf":          {"keyderive"},
		"key-agree":    {"keygen", "keyderive"},
		"unknown":      nil,
	}
	for p, want := range cases {
		if got := cryptoFunctionsFor(p); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("cryptoFunctionsFor(%q) = %v, want %v", p, got, want)
		}
	}
}

// rawComponent returns the JSON object of the component named name.
func rawComponent(t *testing.T, raw []byte, name string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc["components"].([]any) {
		cm := c.(map[string]any)
		if cm["name"] == name {
			return cm
		}
	}
	t.Fatalf("component %q not found", name)
	return nil
}

func TestWriteCBOM_QuantumFields(t *testing.T) {
	ff := []findings.UnifiedFinding{
		{Location: findings.Location{File: "/r/a.go", Line: 1}, Algorithm: &findings.Algorithm{Name: "ML-KEM-768", Primitive: "kem"}, SourceEngine: "astgrep"},
		{Location: findings.Location{File: "/r/a.go", Line: 2}, Algorithm: &findings.Algorithm{Name: "RSA", Primitive: "asymmetric", KeySize: 2048}, SourceEngine: "astgrep"},
		{Location: findings.Location{File: "/r/a.go", Line: 3}, Algorithm: &findings.Algorithm{Name: "ML-DSA-65", Primitive: "signature"}, SourceEngine: "astgrep"},
	}
	buf := writeCBOMOrFatal(t, BuildResult("1", "/r", nil, ff))
	raw := buf.Bytes()

	kem := rawComponent(t, raw, "ML-KEM-768")
	ap := kem["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	if ap["nistQuantumSecurityLevel"] != float64(3) {
		t.Errorf("ML-KEM-768 nistQuantumSecurityLevel = %v, want 3", ap["nistQuantumSecurityLevel"])
	}
	fns, _ := ap["cryptoFunctions"].([]any)
	found := false
	for _, f := range fns {
		if f == "encapsulate" {
			found = true
		}
	}
	if !found {
		t.Errorf("kem cryptoFunctions = %v, want encapsulate", fns)
	}
	if ap["parameterSetIdentifier"] != "768" {
		t.Errorf("ML-KEM-768 parameterSetIdentifier = %v, want 768", ap["parameterSetIdentifier"])
	}

	rsa := rawComponent(t, raw, "RSA-2048")
	cp := rsa["cryptoProperties"].(map[string]any)
	rap := cp["algorithmProperties"].(map[string]any)
	if v, ok := rap["nistQuantumSecurityLevel"]; !ok || v != float64(0) {
		t.Errorf("RSA-2048 nistQuantumSecurityLevel = %v (present=%v), want explicit 0", v, ok)
	}
	if rap["classicalSecurityLevel"] != float64(112) {
		t.Errorf("RSA-2048 classicalSecurityLevel = %v, want 112", rap["classicalSecurityLevel"])
	}
	if cp["oid"] != "1.2.840.113549.1.1.1" {
		t.Errorf("RSA oid = %v, want 1.2.840.113549.1.1.1", cp["oid"])
	}

	dsa := rawComponent(t, raw, "ML-DSA-65")
	dap := dsa["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	if dap["parameterSetIdentifier"] != "65" {
		t.Errorf("ML-DSA-65 parameterSetIdentifier = %v, want 65", dap["parameterSetIdentifier"])
	}
}

func TestWriteCBOM_ProtocolAndCertificateAssets(t *testing.T) {
	buf := writeCBOMOrFatal(t, richCBOMFixture("/repo"))
	raw := buf.Bytes()
	for _, p := range checkCBOMIntegrity(t, raw) {
		t.Error(p)
	}
	bom := parseCBOM(t, buf)

	refs := map[string]bool{}
	for _, c := range bom.Components {
		refs[c.BOMRef] = true
	}

	var tls, ssh, cfg, cert, key *cdxComponent
	for i := range bom.Components {
		c := &bom.Components[i]
		if c.CryptoProperties == nil {
			continue
		}
		switch c.CryptoProperties.AssetType {
		case "protocol":
			pp := c.CryptoProperties.ProtocolProperties
			if pp == nil {
				t.Fatalf("protocol component %s has no protocolProperties", c.Name)
			}
			switch {
			case pp.Type == "tls" && len(pp.CipherSuites) > 0:
				tls = c
			case pp.Type == "ssh":
				ssh = c
			case pp.Type == "tls" && pp.Version == "1.0":
				cfg = c
			}
		case "certificate":
			cert = c
		case "related-crypto-material":
			key = c
		}
	}
	if tls == nil {
		t.Fatal("no TLS protocol asset with cipherSuites")
	}
	suite := tls.CryptoProperties.ProtocolProperties.CipherSuites[0]
	if suite.Name != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("cipher suite name = %q", suite.Name)
	}
	if len(suite.Algorithms) < 2 {
		t.Errorf("cipher suite algorithms = %v, want kex and cipher refs", suite.Algorithms)
	}
	for _, r := range suite.Algorithms {
		if !refs[r] {
			t.Errorf("cipher suite references unknown bom-ref %s", r)
		}
	}
	if tls.CryptoProperties.ProtocolProperties.Version != "1.3" {
		t.Errorf("TLS version = %q, want 1.3 (tls-probe only emits #kex for TLS 1.3)", tls.CryptoProperties.ProtocolProperties.Version)
	}
	if ssh == nil {
		t.Error("no SSH protocol asset")
	}
	if cfg == nil {
		t.Error("config TLSv1.0 finding should be a protocol asset with version 1.0")
	}
	if findComponent(bom.Components, "TLSv1.0") != nil && findComponent(bom.Components, "TLSv1.0").CryptoProperties.AssetType != "protocol" {
		t.Error("TLSv1.0 must not be an algorithm asset")
	}
	if cert == nil || cert.CryptoProperties.CertificateProperties == nil {
		t.Fatal("no certificate asset for the TLS endpoint")
	}
	cp := cert.CryptoProperties.CertificateProperties
	if !refs[cp.SignatureAlgorithmRef] || !refs[cp.SubjectPublicKeyRef] {
		t.Errorf("certificate refs do not resolve: %+v", *cp)
	}
	if key == nil || key.CryptoProperties.RelatedCryptoMaterialProperties == nil {
		t.Fatal("no public-key related-crypto-material asset")
	}
	rp := key.CryptoProperties.RelatedCryptoMaterialProperties
	if rp.Type != "public-key" || rp.Size != 2048 || !refs[rp.AlgorithmRef] {
		t.Errorf("public key = %+v, want public-key size 2048 with resolving algorithmRef", *rp)
	}
}

// Engines often report SLH-DSA without the hash family ("SLH-DSA-128f",
// "SLH-DSA-256s"). The FIPS 205 category depends only on the security
// parameter, so the level and parameter set must still be emitted; the OID
// needs the hash family and stays empty.
func TestSLHDSAWithoutHashFamily(t *testing.T) {
	cases := []struct {
		name  string
		level int
		ps    string
	}{
		{"SLH-DSA-128f", 1, "128f"},
		{"SLH-DSA-192s", 3, "192s"},
		{"SLH-DSA-256s", 5, "256s"},
	}
	for _, c := range cases {
		a := findings.Algorithm{Name: c.name}
		n, _ := securityLevels(&a)
		if n == nil || *n != c.level {
			t.Errorf("securityLevels(%q) nist = %v, want %d", c.name, n, c.level)
		}
		if got := pqcParameterSet(c.name); got != c.ps {
			t.Errorf("pqcParameterSet(%q) = %q, want %q", c.name, got, c.ps)
		}
		if oid := algorithmOID(&a); oid != "" {
			t.Errorf("algorithmOID(%q) = %q, want empty (hash family unknown)", c.name, oid)
		}
	}
	a := findings.Algorithm{Name: "SLH-DSA-SHAKE-256f"}
	if oid := algorithmOID(&a); oid != "2.16.840.1.101.3.4.3.31" {
		t.Errorf("algorithmOID(SLH-DSA-SHAKE-256f) = %q", oid)
	}
}

// Hybrids and PQC names outside ML-KEM/ML-DSA/SLH-DSA must not be labelled
// nistQuantumSecurityLevel 0 (quantum-vulnerable) just because they contain
// a classical component name such as X25519.
func TestNonFIPSPQCNotLevelZero(t *testing.T) {
	for _, name := range []string{
		"X25519Kyber768Draft00", "x25519-kyber-768-sha256@ietf.org",
		"sntrup761x25519-sha512@openssh.com", "Falcon-512", "FN-DSA-512", "HQC-128",
	} {
		a := findings.Algorithm{Name: name}
		if n, _ := securityLevels(&a); n != nil && *n == 0 {
			t.Errorf("securityLevels(%q) nist = 0, want unset (PQC or hybrid)", name)
		}
	}
}

// SHA-512/t is truncated to t bits, so its category follows the output
// length (SHA-512/256 like SHA-256), not the SHA-512 internal state.
func TestTruncatedSHA512Levels(t *testing.T) {
	cases := map[string]*int{
		"SHA-512/256": intp(2),
		"SHA512/256":  intp(2),
		"SHA-512/224": nil,
		"SHA-512":     intp(5),
	}
	for name, want := range cases {
		a := findings.Algorithm{Name: name}
		got, _ := securityLevels(&a)
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("securityLevels(%q) nist = %v, want %v", name, got, want)
		}
	}
}
