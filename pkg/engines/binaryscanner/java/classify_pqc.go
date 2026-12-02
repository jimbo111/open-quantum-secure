package java

import "strings"

// This file recognises post-quantum algorithm names and the classical
// public-key names the base classifier lacked. JDK 24 exposes ML-KEM and
// ML-DSA through KeyPairGenerator/KEM/Signature.getInstance("ML-KEM-768")
// (JEP 496, JEP 497) and BouncyCastle 1.79+ uses the same names, next to
// its older Kyber/Dilithium/SPHINCSPlus/Falcon/LMS/XMSS identifiers.

// onlyParamChars reports whether s consists solely of characters that can
// follow an algorithm family name to select a parameter set: digits and
// the separators '-' and '_'. It keeps "Kyber768" and "FALCON-512" while
// rejecting ordinary words that merely start with a family name.
func onlyParamChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// paramSet returns the first of sets that occurs in s as a whole number.
func paramSet(s string, sets ...string) string {
	for _, p := range sets {
		for off := 0; ; {
			i := strings.Index(s[off:], p)
			if i < 0 {
				break
			}
			start, end := off+i, off+i+len(p)
			before := start > 0 && s[start-1] >= '0' && s[start-1] <= '9'
			after := end < len(s) && s[end] >= '0' && s[end] <= '9'
			if !before && !after {
				return p
			}
			off = start + 1
		}
	}
	return ""
}

// withParam appends "-<set>" to family when set is non-empty.
func withParam(family, set string) string {
	if set == "" {
		return family
	}
	return family + "-" + set
}

// hybridKEMNames are hybrid key-exchange group names (uppercased) and their
// canonical spelling.
var hybridKEMNames = map[string]string{
	"X25519MLKEM768":        "X25519MLKEM768",
	"SECP256R1MLKEM768":     "SecP256r1MLKEM768",
	"SECP384R1MLKEM1024":    "SecP384r1MLKEM1024",
	"X25519KYBER768DRAFT00": "X25519Kyber768Draft00",
}

// classifyPQC recognises post-quantum algorithm identifiers. s is the
// identifier as written and up its uppercased form.
func classifyPQC(s, up string) *ClassifiedAlgorithm {
	if name, ok := hybridKEMNames[up]; ok {
		return &ClassifiedAlgorithm{Name: name, Primitive: "kem"}
	}

	// FIPS 203 ML-KEM: "ML-KEM", "ML-KEM-768", "MLKEM768".
	if rest, ok := strings.CutPrefix(up, "ML-KEM"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: withParam("ML-KEM", paramSet(rest, "512", "768", "1024")), Primitive: "kem"}
	}
	if rest, ok := strings.CutPrefix(up, "MLKEM"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: withParam("ML-KEM", paramSet(rest, "512", "768", "1024")), Primitive: "kem"}
	}

	// FIPS 204 ML-DSA, including the pre-hash variant: "ML-DSA-65",
	// "HASH-ML-DSA", "ML-DSA-65-WITH-SHA512", "MLDSA87".
	if strings.HasPrefix(up, "ML-DSA") || strings.HasPrefix(up, "HASH-ML-DSA") {
		return &ClassifiedAlgorithm{Name: withParam("ML-DSA", paramSet(up, "44", "65", "87")), Primitive: "signature"}
	}
	if rest, ok := strings.CutPrefix(up, "MLDSA"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: withParam("ML-DSA", paramSet(rest, "44", "65", "87")), Primitive: "signature"}
	}

	// FIPS 205 SLH-DSA: "SLH-DSA", "SLH-DSA-SHA2-128s", "HASH-SLH-DSA".
	if strings.HasPrefix(up, "SLH-DSA-") {
		return &ClassifiedAlgorithm{Name: s, Primitive: "signature"}
	}
	if up == "SLH-DSA" || up == "SLHDSA" || strings.HasPrefix(up, "HASH-SLH-DSA") {
		return &ClassifiedAlgorithm{Name: "SLH-DSA", Primitive: "signature"}
	}

	// Pre-standard names still used by BouncyCastle and liboqs bindings.
	// These are also ordinary words and product names ("falcon"), so they
	// must be capitalised the way an algorithm name is.
	if s[0] < 'A' || s[0] > 'Z' {
		return classifyStatefulHashSig(s, up)
	}
	if rest, ok := strings.CutPrefix(up, "KYBER"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: withParam("Kyber", paramSet(rest, "512", "768", "1024")), Primitive: "kem"}
	}
	if rest, ok := strings.CutPrefix(up, "DILITHIUM"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: "Dilithium" + paramSet(rest, "2", "3", "5"), Primitive: "signature"}
	}
	if rest, ok := strings.CutPrefix(up, "SPHINCS"); ok {
		if rest == "" || rest == "+" || rest == "PLUS" || rest == "256" || strings.HasPrefix(rest, "+-") {
			return &ClassifiedAlgorithm{Name: "SPHINCS+", Primitive: "signature"}
		}
	}
	if rest, ok := strings.CutPrefix(up, "FALCON"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: withParam("Falcon", paramSet(rest, "512", "1024")), Primitive: "signature"}
	}
	if rest, ok := strings.CutPrefix(up, "FN-DSA"); ok && onlyParamChars(rest) {
		return &ClassifiedAlgorithm{Name: withParam("FN-DSA", paramSet(rest, "512", "1024")), Primitive: "signature"}
	}

	return classifyStatefulHashSig(s, up)
}

// classifyStatefulHashSig recognises the stateful hash-based signature
// schemes of NIST SP 800-208. LMS and HSS are short enough to demand the
// canonical uppercase spelling.
func classifyStatefulHashSig(s, up string) *ClassifiedAlgorithm {
	switch {
	case s == "LMS" || s == "HSS":
		return &ClassifiedAlgorithm{Name: s, Primitive: "signature"}
	case up == "XMSS" || strings.HasPrefix(up, "XMSS-"):
		return &ClassifiedAlgorithm{Name: "XMSS", Primitive: "signature"}
	case up == "XMSSMT" || up == "XMSS^MT" || strings.HasPrefix(up, "XMSSMT-"):
		return &ClassifiedAlgorithm{Name: "XMSSMT", Primitive: "signature"}
	}

	return nil
}

// namedCurves maps JCA / SEC / ANSI curve names (uppercased) to their size.
var namedCurves = map[string]int{
	"SECP256R1": 256, "PRIME256V1": 256, "SECP384R1": 384, "SECP521R1": 521,
	"SECP256K1": 256,
}

// classifyClassicalAsymmetric recognises quantum-vulnerable public-key
// identifiers that are not plain "RSA"/"EC"/"DH": padding-qualified RSA
// names, the JCA "DiffieHellman" alias, ECIES and named curves.
func classifyClassicalAsymmetric(s, up string) *ClassifiedAlgorithm {
	// RSASSA-PSS in all its spellings, including "SHA256withRSA/PSS" and
	// "SHA256withRSAandMGF1", which would otherwise be routed to the
	// ALG/MODE/PADDING transform parser and dropped.
	if up == "RSASSA-PSS" || up == "RSA-PSS" || up == "RSAPSS" ||
		(strings.Contains(up, "WITHRSA") && (strings.HasSuffix(up, "/PSS") || strings.Contains(up, "ANDMGF1"))) {
		return &ClassifiedAlgorithm{Name: "RSASSA-PSS", Primitive: "signature"}
	}
	if up == "RSA-OAEP" || up == "RSAES-OAEP" || up == "RSA-OAEP-256" {
		return &ClassifiedAlgorithm{Name: "RSA-OAEP", Primitive: "pke"}
	}
	if up == "DIFFIEHELLMAN" {
		return &ClassifiedAlgorithm{Name: "DH", Primitive: "key-exchange"}
	}
	if up == "ECIES" || strings.HasPrefix(up, "ECIESWITH") {
		return &ClassifiedAlgorithm{Name: "ECIES", Primitive: "pke"}
	}
	if up == "ELGAMAL" {
		return &ClassifiedAlgorithm{Name: "ElGamal", Primitive: "pke"}
	}
	if bits, ok := namedCurves[up]; ok {
		return &ClassifiedAlgorithm{Name: s, Primitive: "key-exchange", KeySize: bits}
	}
	return nil
}

// classAlgorithm describes the algorithm a crypto API class implements.
type classAlgorithm struct {
	prefix    string // JVM internal class-name prefix (or exact name)
	algorithm string
	primitive string
}

// classAlgorithms maps BouncyCastle implementation packages and classes to
// the algorithm they implement, so that a reference to one of them carries
// an algorithm and not just "uses BouncyCastle".
var classAlgorithms = []classAlgorithm{
	{"org/bouncycastle/pqc/crypto/mlkem/", "ML-KEM", "kem"},
	{"org/bouncycastle/pqc/crypto/mldsa/", "ML-DSA", "signature"},
	{"org/bouncycastle/pqc/crypto/slhdsa/", "SLH-DSA", "signature"},
	{"org/bouncycastle/pqc/crypto/crystals/kyber/", "Kyber", "kem"},
	{"org/bouncycastle/pqc/crypto/crystals/dilithium/", "Dilithium", "signature"},
	{"org/bouncycastle/pqc/crypto/sphincsplus/", "SPHINCS+", "signature"},
	{"org/bouncycastle/pqc/crypto/falcon/", "Falcon", "signature"},
	{"org/bouncycastle/pqc/crypto/lms/", "LMS", "signature"},
	{"org/bouncycastle/pqc/crypto/xmss/", "XMSS", "signature"},
	{"org/bouncycastle/pqc/crypto/ntru/", "NTRU", "kem"},
	{"org/bouncycastle/pqc/crypto/hqc/", "HQC", "kem"},
	{"org/bouncycastle/pqc/crypto/bike/", "BIKE", "kem"},
	{"org/bouncycastle/pqc/crypto/frodo/", "FrodoKEM", "kem"},
	{"org/bouncycastle/pqc/crypto/cmce/", "Classic-McEliece", "kem"},
	{"org/bouncycastle/crypto/generators/RSAKeyPairGenerator", "RSA", "pke"},
	{"org/bouncycastle/crypto/engines/RSAEngine", "RSA", "pke"},
	{"org/bouncycastle/crypto/generators/ECKeyPairGenerator", "EC", "key-exchange"},
	{"org/bouncycastle/crypto/signers/ECDSASigner", "ECDSA", "signature"},
	{"org/bouncycastle/crypto/agreement/ECDHBasicAgreement", "ECDH", "key-exchange"},
	{"org/bouncycastle/crypto/generators/DHKeyPairGenerator", "DH", "key-exchange"},
	{"org/bouncycastle/crypto/generators/Ed25519KeyPairGenerator", "Ed25519", "signature"},
	{"org/bouncycastle/crypto/generators/X25519KeyPairGenerator", "X25519", "key-exchange"},
}

// parameterSpecAlgorithms maps BouncyCastle *ParameterSpec simple class
// names (in org/bouncycastle/jcajce/spec and org/bouncycastle/pqc/jcajce/spec)
// to their algorithm.
var parameterSpecAlgorithms = map[string]classAlgorithm{
	"MLKEMParameterSpec":       {algorithm: "ML-KEM", primitive: "kem"},
	"MLDSAParameterSpec":       {algorithm: "ML-DSA", primitive: "signature"},
	"SLHDSAParameterSpec":      {algorithm: "SLH-DSA", primitive: "signature"},
	"KyberParameterSpec":       {algorithm: "Kyber", primitive: "kem"},
	"DilithiumParameterSpec":   {algorithm: "Dilithium", primitive: "signature"},
	"SPHINCSPlusParameterSpec": {algorithm: "SPHINCS+", primitive: "signature"},
	"FalconParameterSpec":      {algorithm: "Falcon", primitive: "signature"},
	"LMSParameterSpec":         {algorithm: "LMS", primitive: "signature"},
	"LMSKeyGenParameterSpec":   {algorithm: "LMS", primitive: "signature"},
	"XMSSParameterSpec":        {algorithm: "XMSS", primitive: "signature"},
	"XMSSMTParameterSpec":      {algorithm: "XMSSMT", primitive: "signature"},
	"NTRUParameterSpec":        {algorithm: "NTRU", primitive: "kem"},
	"HQCParameterSpec":         {algorithm: "HQC", primitive: "kem"},
}

// classifyAPIClass returns the algorithm implemented by the crypto API
// class with the given JVM internal name, or nil when the class is not
// algorithm-specific (javax/crypto/Cipher, the BouncyCastle provider, ...).
func classifyAPIClass(className string) *ClassifiedAlgorithm {
	if !strings.HasPrefix(className, "org/bouncycastle/") {
		return nil
	}
	for _, ca := range classAlgorithms {
		if strings.HasPrefix(className, ca.prefix) {
			return &ClassifiedAlgorithm{Name: ca.algorithm, Primitive: ca.primitive}
		}
	}
	if strings.Contains(className, "/jcajce/spec/") {
		simple := className[strings.LastIndexByte(className, '/')+1:]
		if ca, ok := parameterSpecAlgorithms[simple]; ok {
			return &ClassifiedAlgorithm{Name: ca.algorithm, Primitive: ca.primitive}
		}
	}
	return nil
}
