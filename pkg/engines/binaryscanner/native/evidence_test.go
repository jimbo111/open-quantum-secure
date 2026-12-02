package native

import (
	"bytes"
	"context"
	"debug/macho"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// findingsFrom builds findings from a symbol list, a library list and raw
// section data, exactly as Scan does after parsing a binary.
func findingsFrom(t *testing.T, syms []SymbolMatch, libs []DynLibMatch, data []byte) []findings.UnifiedFinding {
	t.Helper()
	ev := newEvidence()
	ev.syms = syms
	ev.libs = libs
	if err := ev.scanReader(context.Background(), bytes.NewReader(data)); err != nil {
		t.Fatalf("scanReader: %v", err)
	}
	return ev.findings("/bin/app", formatELF)
}

func algorithmNames(fds []findings.UnifiedFinding) map[string]bool {
	out := make(map[string]bool)
	for _, f := range fds {
		if f.Algorithm != nil {
			out[f.Algorithm.Name] = true
		}
	}
	return out
}

func dependencyNames(fds []findings.UnifiedFinding) map[string]string {
	out := make(map[string]string)
	for _, f := range fds {
		if f.Dependency != nil {
			out[f.Dependency.Library] = f.Dependency.Version
		}
	}
	return out
}

// Generic OpenSSL 3.0 EVP entry points exist in every OpenSSL 3.x binary and
// serve RSA-KEM, RSA, ECDSA, ... They must not be reported as ML-KEM, ML-DSA
// or RSA: only as a dependency on the library.
func TestGenericEVPSymbols_NoAlgorithmFindings(t *testing.T) {
	syms := matchSymbolNames([]string{
		"EVP_PKEY_encapsulate", "EVP_KEM_fetch", "EVP_PKEY_CTX_new",
		"EVP_SIGNATURE_fetch", "EVP_PKEY_keygen", "BN_CTX_new",
		"EVP_EncryptInit_ex", "EVP_DigestInit_ex",
	}, true)
	fds := findingsFrom(t, syms, nil, []byte("no crypto strings here"))

	if algs := algorithmNames(fds); len(algs) != 0 {
		t.Errorf("generic EVP symbols produced algorithm findings: %v", algs)
	}
	if len(fds) != 1 {
		t.Fatalf("got %d findings, want exactly 1 library dependency: %+v", len(fds), fds)
	}
	if fds[0].Dependency == nil || fds[0].Dependency.Library != "OpenSSL EVP" {
		t.Errorf("finding = %+v, want Dependency OpenSSL EVP", fds[0])
	}
	if fds[0].Confidence != findings.ConfidenceMedium {
		t.Errorf("confidence = %v, want medium for dynamic imports", fds[0].Confidence)
	}
}

// The same symbols plus the algorithm name in read-only data is evidence of
// ML-KEM-768.
func TestGenericEVPSymbols_WithPQCString(t *testing.T) {
	syms := matchSymbolNames([]string{"EVP_PKEY_encapsulate", "EVP_KEM_fetch", "EVP_PKEY_CTX_new"}, true)
	data := append([]byte("\x00\x00provider=default\x00"), []byte("ML-KEM-768\x00")...)
	fds := findingsFrom(t, syms, nil, data)

	algs := algorithmNames(fds)
	if !algs["ML-KEM-768"] {
		t.Errorf("want ML-KEM-768 from string evidence, got %v", algs)
	}
	if algs["RSA"] || algs["ML-DSA"] || algs["ML-KEM"] {
		t.Errorf("unexpected algorithm findings: %v", algs)
	}
	for _, f := range fds {
		if f.Algorithm != nil && f.Algorithm.Name == "ML-KEM-768" {
			if f.Algorithm.Primitive != "kem" || f.RawIdentifier != "ML-KEM-768" {
				t.Errorf("ML-KEM-768 finding = %+v / raw %q", f.Algorithm, f.RawIdentifier)
			}
		}
	}
}

func TestScanStrings(t *testing.T) {
	tests := []struct {
		name     string
		data     string
		wantAlgs []string
		notAlgs  []string
		wantDep  string // OpenSSL version, "" for none
	}{
		{"openssl 3.0 banner", "x\x00OpenSSL 3.0.13 30 Jan 2024\x00", nil, []string{"ML-KEM", "ML-DSA", "SLH-DSA"}, "3.0.13"},
		{"openssl 1.1.1 letter suffix", "OpenSSL 1.1.1w  11 Sep 2023", nil, []string{"ML-KEM"}, "1.1.1"},
		{"openssl 3.5 banner", "OpenSSL 3.5.0 8 Apr 2025", []string{"ML-KEM", "ML-DSA", "SLH-DSA"}, nil, "3.5.0"},
		{"openssl 4", "OpenSSL 4.0.0-dev ", []string{"ML-KEM"}, nil, "4.0.0"},
		{"openssl dev date placeholder", "OpenSSL 3.6.0-dev  xx XXX xxxx\x00", []string{"ML-KEM"}, nil, "3.6.0"},
		{"openssl pre-release", "OpenSSL 3.5.0-alpha1 20 Feb 2025\x00", []string{"ML-KEM"}, nil, "3.5.0"},
		// A version named in a message is not the banner of a linked
		// library: it must neither claim PQC nor become the version.
		{"requirement message", "error: requires OpenSSL 3.5.0 or later\x00", nil, []string{"ML-KEM", "ML-DSA", "SLH-DSA"}, ""},
		{"boringssl compat string", "OpenSSL 1.1.1 (compatible; BoringSSL)\x00", nil, nil, ""},
		{"message before banner", "needs OpenSSL 3.5.0 or newer\x00OpenSSL 3.0.13 30 Jan 2024\x00", nil, []string{"ML-KEM"}, "3.0.13"},
		{"hybrid group", "X25519MLKEM768", []string{"X25519MLKEM768", "ML-KEM-768"}, nil, ""},
		{"ml-dsa and slh-dsa", "ML-DSA-65\x00SLH-DSA-SHA2-128s", []string{"ML-DSA-65", "SLH-DSA"}, []string{"ML-KEM-768"}, ""},
		{"boringssl spelling", "MLDSA65 MLKEM1024", []string{"ML-DSA-65", "ML-KEM-1024"}, nil, ""},
		{"ssh kex", "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com", []string{"mlkem768x25519", "sntrup761x25519"}, nil, ""},
		{"ssh nist hybrid kex", "mlkem768nistp256-sha256,mlkem1024nistp384-sha384", []string{"mlkem768nistp256", "mlkem1024nistp384"}, nil, ""},
		{"prose is not evidence", "the OpenSSL project and ml-kem-768 in lowercase", nil, []string{"ML-KEM-768", "ML-KEM"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := map[string]bool{}
			dep := ""
			for _, m := range ScanStrings([]byte(tc.data)) {
				if m.Algorithm != "" {
					got[m.Algorithm] = true
				}
				if m.Library == "OpenSSL" {
					dep = m.Version
				}
			}
			for _, a := range tc.wantAlgs {
				if !got[a] {
					t.Errorf("missing %q in %v", a, got)
				}
			}
			for _, a := range tc.notAlgs {
				if got[a] {
					t.Errorf("unexpected %q in %v", a, got)
				}
			}
			if dep != tc.wantDep {
				t.Errorf("OpenSSL version = %q, want %q", dep, tc.wantDep)
			}
		})
	}
}

// A pattern that straddles a chunk boundary must still be found.
func TestScanReader_PatternAcrossChunkBoundary(t *testing.T) {
	ev := newEvidence()
	chunk := ev.overlap + scanChunkSize
	data := make([]byte, chunk+4096)
	needle := []byte("ML-KEM-1024")
	copy(data[chunk-5:], needle) // 5 bytes in the first read, 6 in the second
	sbox := cryptoConstants[0].pattern
	copy(data[chunk-len(sbox)/2+200:], sbox) // entirely after the boundary region

	// A second boundary case for constants: place SM4's S-box across it.
	var sm4 []byte
	for _, cc := range cryptoConstants {
		if cc.algorithm == "SM4" {
			sm4 = cc.pattern
		}
	}
	data2 := make([]byte, chunk+4096)
	copy(data2[chunk-7:], sm4)

	if err := ev.scanReader(context.Background(), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if err := ev.scanReader(context.Background(), bytes.NewReader(data2)); err != nil {
		t.Fatal(err)
	}
	fds := ev.findings("/bin/app", formatELF)
	algs := algorithmNames(fds)
	for _, want := range []string{"ML-KEM-1024", "AES", "SM4"} {
		if !algs[want] {
			t.Errorf("missing %s across chunk boundary; got %v", want, algs)
		}
	}
}

// Scan falls back to streaming the whole file when the ELF cannot be parsed.
func TestScan_StringEvidenceInUnparseableELF(t *testing.T) {
	data := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, make([]byte, 64)...)
	data = append(data, []byte("SLH-DSA-SHAKE-128f\x00")...)
	path := filepath.Join(t.TempDir(), "app")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fds, err := Scan(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if !algorithmNames(fds)["SLH-DSA"] {
		t.Errorf("want SLH-DSA finding, got %+v", fds)
	}
}

// advapi32.dll is imported by almost every Windows executable. Importing it
// for registry access must not produce any crypto finding.
func TestPE_Advapi32RegistryOnly_NoFindings(t *testing.T) {
	syms := matchPEImports([]string{"RegOpenKeyExW:ADVAPI32.dll", "RegCloseKey:ADVAPI32.dll", "ExitProcess:KERNEL32.dll"})
	libs := matchLibraryList([]string{"ADVAPI32.dll", "KERNEL32.dll"})
	fds := findingsFrom(t, syms, libs, []byte("plain data"))
	if len(fds) != 0 {
		t.Errorf("registry-only advapi32 import produced findings: %+v", fds)
	}
}

// CryptoAPI imports from advapi32 are reported as a library dependency, not
// as a specific algorithm.
func TestPE_Advapi32CryptoAPIImports(t *testing.T) {
	syms := matchPEImports([]string{"CryptAcquireContextW:ADVAPI32.dll", "CryptGenKey:ADVAPI32.dll", "RegOpenKeyExW:ADVAPI32.dll"})
	libs := matchLibraryList([]string{"ADVAPI32.dll"})
	fds := findingsFrom(t, syms, libs, nil)
	if algs := algorithmNames(fds); len(algs) != 0 {
		t.Errorf("CryptoAPI imports produced algorithm findings: %v", algs)
	}
	deps := dependencyNames(fds)
	if _, ok := deps["Windows CryptoAPI (advapi32.dll)"]; !ok || len(fds) != 1 {
		t.Errorf("want one CryptoAPI dependency finding, got %+v", fds)
	}
}

// Several symbols of one algorithm collapse into one finding; a dynamic
// symbol anywhere in the group makes the finding medium confidence.
func TestSymbolsToFindings_OnePerAlgorithm(t *testing.T) {
	syms := matchSymbolNames([]string{"RSA_new", "RSA_generate_key_ex", "RSA_public_encrypt", "ECDH_compute_key"}, false)
	syms = append(syms, matchSymbolNames([]string{"RSA_private_decrypt"}, true)...)
	fds := findingsFrom(t, syms, nil, nil)
	if len(fds) != 2 {
		t.Fatalf("got %d findings, want 2 (RSA, ECDH): %+v", len(fds), fds)
	}
	for _, f := range fds {
		switch f.Algorithm.Name {
		case "RSA":
			if f.Confidence != findings.ConfidenceMedium {
				t.Errorf("RSA confidence = %v, want medium (one symbol is dynamic)", f.Confidence)
			}
			if f.RawIdentifier != "rsa_new" {
				t.Errorf("RSA RawIdentifier = %q, want first symbol rsa_new", f.RawIdentifier)
			}
		case "ECDH":
			if f.Confidence != findings.ConfidenceLow {
				t.Errorf("ECDH confidence = %v, want low (static only)", f.Confidence)
			}
		default:
			t.Errorf("unexpected algorithm %q", f.Algorithm.Name)
		}
	}
}

func TestLookupSymbol_AlgorithmSpecific(t *testing.T) {
	tests := []struct {
		name, wantAlg, wantLib string
	}{
		{"RSA_generate_key_ex", "RSA", "openssl"},
		{"RSA_sign", "RSA", "openssl"},
		{"ECDH_compute_key", "ECDH", "openssl"},
		{"EC_KEY_generate_key", "EC", "openssl"},
		{"DH_compute_key", "DH", "openssl"},
		{"SSL_CTX_set1_groups_list", "TLS", "openssl"},
		{"MLKEM768_generate_key", "ML-KEM-768", "boringssl"},
		{"MLKEM768_encap", "ML-KEM-768", "boringssl"},
		{"MLKEM1024_decap", "ML-KEM-1024", "boringssl"},
		{"MLDSA65_sign", "ML-DSA-65", "boringssl"},
		{"mbedtls_rsa_gen_key", "RSA", "mbedtls"},
		{"mbedtls_ecdh_compute_shared", "ECDH", "mbedtls"},
		{"mbedtls_ecdsa_sign", "ECDSA", "mbedtls"},
		{"wc_RsaPublicEncrypt", "RSA", "wolfssl"},
		{"wc_ecc_make_key", "ECC", "wolfssl"},
		{"OQS_KEM_ml_kem_768_new", "ML-KEM-768", "liboqs"},
	}
	for _, tc := range tests {
		sym, ok := lookupSymbol(tc.name)
		if !ok {
			t.Errorf("%s: not found", tc.name)
			continue
		}
		if sym.generic || sym.algorithm != tc.wantAlg || sym.library != tc.wantLib {
			t.Errorf("%s = %+v, want algorithm %q library %q", tc.name, sym, tc.wantAlg, tc.wantLib)
		}
	}
}

func TestLookupSymbol_GenericAndRemoved(t *testing.T) {
	generic := []string{
		"EVP_PKEY_encapsulate_init", "EVP_PKEY_decapsulate", "EVP_KEM_fetch", "EVP_SIGNATURE_fetch",
		"EVP_PKEY_CTX_new", "EVP_PKEY_keygen", "BN_CTX_new", "EVP_CIPHER_CTX_new", "EVP_MD_CTX_new",
		"EVP_DigestUpdate", "EVP_SignInit", "mbedtls_pk_sign", "BCryptEncrypt", "BCryptGenerateKeyPair",
		"gcry_pk_encrypt", "CCCrypt", "SecKeyCreateSignature", "OQS_KEM_new", "OQS_SIG_sign",
	}
	for _, name := range generic {
		sym, ok := lookupSymbol(name)
		if !ok || !sym.generic || sym.algorithm != "" || sym.primitive != "" {
			t.Errorf("%s = %+v (found %v), want generic with no algorithm", name, sym, ok)
		}
	}
	// Names that never existed in the libraries they were attributed to.
	for _, name := range []string{"aws_lc_mlkem_keygen", "aws_lc_mldsa_sign", "ml_kem_768_encap", "ml_kem_1024_keypair"} {
		if _, ok := lookupSymbol(name); ok {
			t.Errorf("%s should not be in symbolDB", name)
		}
	}
	for _, name := range []string{"mbedtls_", "mbedtls_printf", "wc_", "evp_"} {
		if _, ok := lookupSymbol(name); ok {
			t.Errorf("%s should not match", name)
		}
	}
}

func TestMachOSymbolIsImport(t *testing.T) {
	tests := []struct {
		name string
		sym  macho.Symbol
		want bool
	}{
		{"undefined external", macho.Symbol{Name: "_CCCrypt", Type: 0x01, Sect: 0}, true},
		{"defined external", macho.Symbol{Name: "_AES_encrypt", Type: 0x0f, Sect: 1}, false},
		{"defined local", macho.Symbol{Name: "_helper", Type: 0x0e, Sect: 1}, false},
		{"stab entry", macho.Symbol{Name: "_x", Type: 0x64, Sect: 0}, false},
	}
	for _, tc := range tests {
		if got := machoSymbolIsImport(tc.sym); got != tc.want {
			t.Errorf("%s: machoSymbolIsImport = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Library dependencies are reported as dependencies; only protocol libraries
// carry an algorithm.
func TestLibsToFindings_DependencyNotAlgorithm(t *testing.T) {
	libs := matchLibraryList([]string{"libcrypto.so.3", "libssl.so.3", "libnss3.so", "libnspr4.so", "libc.so.6"})
	fds := findingsFrom(t, nil, libs, nil)
	if len(fds) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fds), fds)
	}
	for _, f := range fds {
		if f.Dependency == nil {
			t.Errorf("%s: missing Dependency", f.RawIdentifier)
			continue
		}
		switch f.Dependency.Library {
		case "libssl.so.3":
			if f.Algorithm == nil || f.Algorithm.Name != "TLS" {
				t.Errorf("libssl: Algorithm = %+v, want TLS", f.Algorithm)
			}
		default:
			if f.Algorithm != nil {
				t.Errorf("%s: Algorithm = %+v, want none", f.Dependency.Library, f.Algorithm)
			}
		}
	}
}

// Scanning the system OpenSSL: a release before 3.5 has no ML-KEM, ML-DSA or
// SLH-DSA, so none may be reported, and generic EVP imports must not be
// reported as RSA. Skipped when no system OpenSSL is installed.
func TestScan_SystemOpenSSL_NoPhantomPQC(t *testing.T) {
	const bin = "/usr/bin/openssl"
	if _, err := os.Stat(bin); err != nil {
		t.Skip("no /usr/bin/openssl on this system")
	}
	targets := []string{bin}
	libs, _ := filepath.Glob("/usr/lib/*/libcrypto.so.3")
	more, _ := filepath.Glob("/usr/lib64/libcrypto.so.3")
	targets = append(targets, append(libs, more...)...)

	version := ""
	all := map[string][]findings.UnifiedFinding{}
	for _, p := range targets {
		fds, err := Scan(context.Background(), p)
		if err != nil {
			t.Fatalf("Scan(%s): %v", p, err)
		}
		all[p] = fds
		for _, f := range fds {
			alg, dep := "", ""
			if f.Algorithm != nil {
				alg = f.Algorithm.Name + "/" + f.Algorithm.Primitive
			}
			if f.Dependency != nil {
				dep = f.Dependency.Library + " " + f.Dependency.Version
			}
			t.Logf("%s: alg=%q dep=%q raw=%q conf=%s", filepath.Base(p), alg, dep, f.RawIdentifier, f.Confidence)
		}
		if v, ok := dependencyNames(fds)["OpenSSL"]; ok && version == "" {
			version = v
		}
	}
	if version == "" {
		t.Skip("could not determine the system OpenSSL version from its binaries")
	}
	var major, minor int
	parts := strings.SplitN(version, ".", 3)
	for i, dst := range []*int{&major, &minor} {
		for _, c := range parts[i] {
			*dst = *dst*10 + int(c-'0')
		}
	}
	if opensslHasNativePQC(major, minor) {
		t.Skipf("system OpenSSL %s has native PQC; nothing to assert", version)
	}
	for p, fds := range all {
		for name := range algorithmNames(fds) {
			if strings.HasPrefix(name, "ML-KEM") || strings.HasPrefix(name, "ML-DSA") || strings.HasPrefix(name, "SLH-DSA") {
				t.Errorf("%s (OpenSSL %s): phantom PQC finding %q", p, version, name)
			}
		}
		if len(fds) > 60 {
			t.Errorf("%s: %d findings; expected aggregation to keep this small", p, len(fds))
		}
	}
	// The openssl CLI imports only generic EVP functions for public-key work
	// through libcrypto; whatever it reports as RSA must come from an
	// RSA-specific symbol, never from EVP_PKEY_CTX_new / BN_CTX_new.
	for _, f := range all[bin] {
		if f.Algorithm != nil && (f.RawIdentifier == "evp_pkey_ctx_new" || f.RawIdentifier == "bn_ctx_new" || f.RawIdentifier == "evp_pkey_keygen") {
			t.Errorf("generic symbol %s reported as algorithm %s", f.RawIdentifier, f.Algorithm.Name)
		}
	}
}
