package astgrep

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestNormalize_AlgorithmSource(t *testing.T) {
	mvOf := func(kv ...string) rawMetaVars {
		vars := rawMetaVars{}
		for i := 0; i+1 < len(kv); i += 2 {
			vars[kv[i]] = rawMetaVar{Text: kv[i+1]}
		}
		return vars
	}
	tests := []struct {
		name       string
		m          rawMatch
		wantSource string
		wantAlg    string // "" = no Algorithm
	}{
		{"string literal", rawMatch{RuleID: "crypto-java-cipher", MetaVars: mvOf("ALGO", `"AES/CBC/PKCS5Padding"`)}, findings.AlgSourceHardcoded, "AES/CBC/PKCS5Padding"},
		{"qualified constant", rawMatch{RuleID: "crypto-python-hashlib-new", MetaVars: mvOf("ALGO", "hashes.SHA256")}, findings.AlgSourceHardcoded, "SHA-256"},
		{"algorithm-specific api", rawMatch{RuleID: "crypto-go-rsa-generate-key"}, findings.AlgSourceHardcoded, "RSA"},
		{"plain variable", rawMatch{RuleID: "crypto-java-signature", MetaVars: mvOf("ALGO", "algo")}, findings.AlgSourceVariable, ""},
		{"config lookup expression", rawMatch{RuleID: "crypto-java-cipher", MetaVars: mvOf("ALGO", `config.getProperty("cipher.transformation")`)}, findings.AlgSourceVariable, ""},
		{"no algorithm argument", rawMatch{RuleID: "crypto-openssl-evp-pkey-keygen"}, findings.AlgSourceUnknown, ""},
		{"go tls cap", rawMatch{RuleID: findings.RuleGoTLSMaxVersion, MetaVars: mvOf("VERSION", "tls.VersionTLS12")}, findings.AlgSourceHardcoded, ""},
		{"java ssl context cap", rawMatch{RuleID: findings.RuleJavaSSLContextMaxVersion, MetaVars: mvOf("PROTO", `"TLSv1.2"`)}, findings.AlgSourceHardcoded, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := normalize(tt.m, nil)
			if f.AlgorithmSource != tt.wantSource {
				t.Errorf("AlgorithmSource = %q, want %q", f.AlgorithmSource, tt.wantSource)
			}
			gotAlg := ""
			if f.Algorithm != nil {
				gotAlg = f.Algorithm.Name
			}
			if gotAlg != tt.wantAlg {
				t.Errorf("Algorithm = %q, want %q", gotAlg, tt.wantAlg)
			}
			switch {
			case tt.wantSource == findings.AlgSourceVariable:
				if !strings.Contains(f.Recommendation, "chosen at runtime") {
					t.Errorf("a variable call site needs an explanatory recommendation, got %q", f.Recommendation)
				}
			case PinnedProtocolRules[tt.m.RuleID]:
				if !f.IsCodeTLSPin() || !strings.Contains(f.Recommendation, "TLS 1.3") {
					t.Errorf("TLS cap finding: pin=%v rec=%q", f.IsCodeTLSPin(), f.Recommendation)
				}
			default:
				if f.Recommendation != "" {
					t.Errorf("unexpected recommendation %q", f.Recommendation)
				}
			}
		})
	}
}

func TestAlgorithmSource_VariableTextIsBounded(t *testing.T) {
	long := "lookup(\n  " + strings.Repeat("x", 200) + ")"
	src, text := algorithmSource(rawMatch{MetaVars: rawMetaVars{"ALGO": {Text: long}}}, "")
	if src != findings.AlgSourceVariable || len(text) > 60 || strings.ContainsAny(text, "\n`") {
		t.Errorf("got %q %q", src, text)
	}
}

// The hashlib rules bind $NONSEC to the literal of usedforsecurity=False.
func TestNormalize_NonSecurityUse(t *testing.T) {
	mv := func(text string) rawMetaVars { return rawMetaVars{"NONSEC": {Text: text}} }
	if f := normalize(rawMatch{RuleID: "crypto-python-hashlib-md5", MetaVars: mv("False")}, nil); !f.NonSecurityUse || f.Algorithm == nil || f.Algorithm.Name != "MD5" {
		t.Errorf("usedforsecurity=False: %+v", f)
	}
	for _, m := range []rawMatch{
		{RuleID: "crypto-python-hashlib-md5"},
		{RuleID: "crypto-python-hashlib-md5", MetaVars: mv("True")},
		{RuleID: "crypto-python-hashlib-md5", MetaVars: mv("flag")},
	} {
		if f := normalize(m, nil); f.NonSecurityUse {
			t.Errorf("%+v marked as a non-security use", m.MetaVars)
		}
	}
}
