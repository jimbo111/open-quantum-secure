package cryptoscan

import (
	"regexp"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// cryptoscan reports the algorithm *family* a pattern belongs to and puts the
// text it matched in a separate "match" field: every elliptic-curve use is
// "ECC" (primitive "pke") whether the source says ecdsa, ecdh or ed25519;
// ML-KEM-768 and Kyber768 are both "ML-KEM"; X25519MLKEM768 is "Hybrid-KEM";
// AES-256-GCM is "AES-GCM" with no key size; SHA-256 is "SHA-2".
//
// The classifier needs the specific algorithm: signatures and key exchange
// differ in harvest-now-decrypt-later exposure, AES-128 and AES-256 differ in
// quantum strength, draft Kyber is not final ML-KEM, and "Hybrid-KEM" is not
// a name it knows (it was classified as quantum-vulnerable). The specific name
// is also what ast-grep and semgrep report for the same line, so it is what
// lets the engines corroborate each other.
//
// refine recovers that name from the matched text. Where the match does not
// say more than the family, the family name is kept.

var (
	digitsRE = regexp.MustCompile(`\d+`)
	// tlsv1.2, TLSv1_3, TLS 1.2, SSLv3, tls1.3
	tlsVersionRE = regexp.MustCompile(`(?i)\b(tls|ssl)\s?v?_?(\d)(?:[._](\d))?`)
)

// paramSuffixRE is a parameter set written straight after a match: some
// patterns stop at the family name, so `oqs.KeyEncapsulation("ML-KEM-768")`
// is reported with the match `oqs.KeyEncapsulation("ML-KEM`.
var paramSuffixRE = regexp.MustCompile(`^[-_]?\d+`)

// matchedText returns the lower-cased match, extended by a parameter-set
// suffix when the source line continues with one.
func matchedText(raw rawFinding) string {
	m := raw.Match
	if i := strings.Index(raw.Context, m); i >= 0 && m != "" {
		m += paramSuffixRE.FindString(raw.Context[i+len(m):])
	}
	return strings.ToLower(m)
}

// firstNumberIn returns the first run of digits in s that is one of allowed.
func firstNumberIn(s string, allowed ...string) string {
	for _, n := range digitsRE.FindAllString(s, -1) {
		for _, a := range allowed {
			if n == a {
				return n
			}
		}
	}
	return ""
}

// hybridGroups are the hybrid key-exchange names cryptoscan's HYBRID pattern
// can match, keyed by their lower-case, separator-free spelling.
var hybridGroups = map[string]string{
	"x25519mlkem768":        "X25519MLKEM768",
	"secp256r1mlkem768":     "SecP256r1MLKEM768",
	"secp384r1mlkem1024":    "SecP384r1MLKEM1024",
	"x25519kyber768":        "X25519Kyber768Draft00",
	"x25519kyber768draft00": "X25519Kyber768Draft00",
}

// eccCurves maps curve spellings found in a match to the curve name.
var eccCurves = []struct{ token, curve string }{
	{"secp256k1", "secp256k1"},
	{"p-256", "P-256"}, {"p256", "P-256"}, {"secp256r1", "P-256"}, {"prime256v1", "P-256"}, {"nistp256", "P-256"},
	{"p-384", "P-384"}, {"p384", "P-384"}, {"secp384r1", "P-384"}, {"nistp384", "P-384"},
	{"p-521", "P-521"}, {"p521", "P-521"}, {"secp521r1", "P-521"}, {"nistp521", "P-521"},
}

// refine builds the Algorithm for a cryptoscan finding, replacing the family
// name with the specific algorithm named by the matched text when it can.
func refine(raw rawFinding) findings.Algorithm {
	alg := findings.Algorithm{
		Name:      raw.Algorithm,
		Primitive: mapPrimitive(raw.Primitive),
		KeySize:   raw.KeySize,
	}
	m := matchedText(raw)
	compact := strings.NewReplacer("-", "", "_", "", " ", "").Replace(m)

	switch raw.Algorithm {
	case "ECC":
		switch {
		case strings.Contains(m, "ecdsa"):
			alg.Name, alg.Primitive = "ECDSA", "signature"
		case strings.Contains(m, "ed25519"):
			alg.Name, alg.Primitive = "Ed25519", "signature"
		case strings.Contains(m, "ed448"):
			alg.Name, alg.Primitive = "Ed448", "signature"
		case strings.Contains(m, "eddsa"):
			alg.Name, alg.Primitive = "EdDSA", "signature"
		case strings.Contains(m, "ecdh"):
			alg.Name, alg.Primitive = "ECDH", "key-exchange"
		case strings.Contains(m, "x25519"), strings.Contains(m, "curve25519"):
			alg.Name, alg.Primitive = "X25519", "key-exchange"
		case strings.Contains(m, "x448"):
			alg.Name, alg.Primitive = "X448", "key-exchange"
		}
		for _, c := range eccCurves {
			if strings.Contains(m, c.token) {
				alg.Curve = c.curve
				break
			}
		}

	case "DH":
		// The DH pattern also fires on ECDHE cipher-suite names.
		if strings.Contains(m, "ecdh") {
			alg.Name = "ECDH"
		}

	case "ML-KEM":
		if n := firstNumberIn(m, "512", "768", "1024"); n != "" {
			if strings.Contains(m, "kyber") {
				alg.Name = "Kyber" + n // pre-standard draft, not FIPS 203
			} else {
				alg.Name = "ML-KEM-" + n
			}
		} else if strings.Contains(m, "kyber") {
			alg.Name = "Kyber"
		}

	case "ML-DSA":
		if strings.Contains(m, "dilithium") {
			if n := firstNumberIn(m, "2", "3", "5"); n != "" {
				alg.Name = "Dilithium" + n
			} else {
				alg.Name = "Dilithium"
			}
		} else if n := firstNumberIn(m, "44", "65", "87"); n != "" {
			alg.Name = "ML-DSA-" + n
		}

	case "Hybrid-KEM":
		for token, name := range hybridGroups {
			if strings.Contains(compact, token) {
				alg.Name = name
				break
			}
		}

	case "AES", "AES-GCM", "AES-CBC", "AES-CTR", "AES-ECB", "AES-CCM":
		if alg.KeySize == 0 {
			switch firstNumberIn(m, "128", "192", "256") {
			case "128":
				alg.KeySize = 128
			case "192":
				alg.KeySize = 192
			case "256":
				alg.KeySize = 256
			}
		}
		if _, mode, ok := strings.Cut(raw.Algorithm, "-"); ok {
			alg.Mode = mode
		} else {
			for _, mode := range []string{"gcm", "cbc", "ctr", "ecb", "ccm"} {
				if strings.Contains(m, mode) {
					alg.Mode = strings.ToUpper(mode)
					break
				}
			}
		}

	case "SHA-2":
		if n := firstNumberIn(m, "224", "256", "384", "512"); n != "" {
			alg.Name = "SHA-" + n
		}

	case "SHA-3":
		if n := firstNumberIn(m, "224", "256", "384", "512"); n != "" {
			alg.Name = "SHA3-" + n
		}

	case "SHAKE":
		if n := firstNumberIn(m, "128", "256"); n != "" {
			alg.Name = "SHAKE" + n
		}

	case "HMAC-SHA2":
		if n := firstNumberIn(m, "224", "256", "384", "512"); n != "" {
			alg.Name = "HMAC-SHA" + n
		}

	case "BLAKE2":
		switch {
		case strings.Contains(m, "blake2b"):
			alg.Name = "BLAKE2b"
		case strings.Contains(m, "blake2s"):
			alg.Name = "BLAKE2s"
		}

	case "TLS", "SSL":
		if alg.Primitive == "" {
			alg.Primitive = "protocol"
		}
		if g := tlsVersionRE.FindStringSubmatch(raw.Match); g != nil {
			name := "TLS"
			if strings.EqualFold(g[1], "ssl") {
				name = "SSL"
			}
			name += "v" + g[2]
			if g[3] != "" {
				name += "." + g[3]
			} else if name == "TLSv1" {
				name = "TLSv1.0"
			}
			alg.Name = name
		}
	}

	return alg
}
