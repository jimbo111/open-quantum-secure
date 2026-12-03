package migration

import (
	"regexp"
	"strings"
)

// snippetCtx carries everything a language generator needs.
type snippetCtx struct {
	lang         string // Snippet.Language to report
	classicalAlg string // detected algorithm as reported, e.g. "RSA-2048"
	primitive    string // primitive hint from the finding (may be empty)
	family       string // "sign" or "kem"
	kind         string // classical usage kind (kindRSASign, kindECDH, ...)
	target       string // PQC target, e.g. "ML-KEM-768"
}

// PQC target families. Each family has a different native API in most
// languages, so generators branch on it instead of substituting the target
// name into one template (which produced nonexistent identifiers such as
// MLDsaAlgorithm.SLHDsaSha2128f).
const (
	targetMLKEM  = "ml-kem"
	targetMLDSA  = "ml-dsa"
	targetSLHDSA = "slh-dsa"
	targetOther  = ""
)

func targetFamily(targetAlg string) string {
	upper := strings.ToUpper(targetAlg)
	switch {
	case strings.HasPrefix(upper, "ML-KEM"), strings.HasPrefix(upper, "MLKEM"):
		return targetMLKEM
	case strings.HasPrefix(upper, "ML-DSA"), strings.HasPrefix(upper, "MLDSA"):
		return targetMLDSA
	case strings.HasPrefix(upper, "SLH-DSA"), strings.HasPrefix(upper, "SLHDSA"):
		return targetSLHDSA
	}
	return targetOther
}

// targetParam returns the trailing parameter-set token of a target:
// "ML-KEM-768" → "768", "SLH-DSA-SHA2-128f" → "128f".
func targetParam(targetAlg string) string {
	if i := strings.LastIndex(targetAlg, "-"); i >= 0 {
		return targetAlg[i+1:]
	}
	return ""
}

// slhHash returns "SHA2" or "SHAKE" for an SLH-DSA target (SHA2 when the
// name does not say).
func slhHash(targetAlg string) string {
	if strings.Contains(strings.ToUpper(targetAlg), "SHAKE") {
		return "SHAKE"
	}
	return "SHA2"
}

// hybridNote is appended to every key-establishment explanation: a pure
// ML-KEM swap is rarely the right first step for protocols.
const hybridNote = "For TLS and other protocol use prefer the hybrid X25519MLKEM768 group; for HPKE-style encryption prefer X-Wing."

// explain builds the one-line migration summary.
func explain(c snippetCtx, via string) string {
	s := "Replace " + classicalLabel(c.classicalAlg, c.kind, c.family) + " with " +
		c.target + pqcStdSuffix(c.target) + " via " + via + "."
	if c.family == "kem" {
		s += " " + hybridNote
	}
	return s
}

func (c snippetCtx) snippet(after, via string) *Snippet {
	return &Snippet{
		Language:    c.lang,
		Before:      beforeFor(c.lang, c.kind, c.classicalAlg, c.family),
		After:       after,
		Explanation: explain(c, via),
	}
}

// liboqsName converts a target to the algorithm identifier liboqs expects.
// ML-KEM and ML-DSA use their FIPS names verbatim. SLH-DSA is exposed as
// SLH_DSA_PURE_<HASH>_<SET> (liboqs 0.14+); the second return value is the
// pre-standard SPHINCS+ name older releases use, for the snippet comment.
func liboqsName(targetAlg string) (name, legacy string) {
	if targetFamily(targetAlg) != targetSLHDSA {
		return targetAlg, ""
	}
	hash, set := slhHash(targetAlg), targetParam(targetAlg)
	return "SLH_DSA_PURE_" + hash + "_" + strings.ToUpper(set),
		"SPHINCS+-" + hash + "-" + set + "-simple"
}

// ---------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------

const goTLSNote = `// crypto/tls (Go 1.24+) negotiates the hybrid X25519MLKEM768 group by default
// when Config.CurvePreferences is nil. If you set CurvePreferences, include
// tls.X25519MLKEM768; no code change is needed otherwise.
`

func goSnippet(c snippetCtx) *Snippet {
	algUpper := strings.ToUpper(extractBaseAlg(c.classicalAlg))
	isTLS := strings.Contains(strings.ToLower(c.primitive), "tls") ||
		algUpper == "ECDHE" || algUpper == "X25519"

	if c.family == "sign" && targetFamily(c.target) == targetMLDSA {
		// crypto/mldsa was added in Go 1.27 (August 2026). Sign with nil
		// opts signs the message directly (pure ML-DSA, empty context).
		params := "mldsa." + pycaClass(c.target) + "()"
		after := `import "crypto/mldsa" // Go 1.27+ standard library (FIPS 204)
// Go 1.24-1.26: use liboqs-go (cgo) instead: oqs.Signature, Init("` + c.target + `", nil).

// Signer: generate a key and publish sk.PublicKey().Bytes().
sk, err := mldsa.GenerateKey(` + params + `)
if err != nil {
	return err
}
signature, err := sk.Sign(nil, message, nil)
if err != nil {
	return err
}
// Verifier: rebuild the public key from its encoding and check the signature.
pk, err := mldsa.NewPublicKey(` + params + `, sk.PublicKey().Bytes())
if err != nil {
	return err
}
if err := mldsa.Verify(pk, message, signature, nil); err != nil {
	return err // invalid signature
}`
		return c.snippet(after, "the standard library crypto/mldsa package (Go 1.27+)")
	}

	if c.family == "sign" {
		name, legacy := liboqsName(c.target)
		note := "// The Go standard library has no " + c.target + " API (crypto/mldsa, Go 1.27+, covers ML-DSA only); liboqs-go (cgo) provides it.\n"
		if legacy != "" {
			note += "// liboqs 0.14+ names this parameter set " + name + " (older releases: " + legacy + ").\n"
		}
		after := note + `import "github.com/open-quantum-safe/liboqs-go/oqs"

signer := oqs.Signature{}
defer signer.Clean()
if err := signer.Init("` + name + `", nil); err != nil {
	return err
}
pub, err := signer.GenerateKeyPair()
if err != nil {
	return err
}
sig, err := signer.Sign(message)
if err != nil {
	return err
}
isValid, err := signer.Verify(message, sig, pub)`
		return c.snippet(after, "liboqs-go")
	}

	var note string
	if isTLS {
		note = goTLSNote
	}

	param := targetParam(c.target)
	if targetFamily(c.target) == targetMLKEM && (param == "768" || param == "1024") {
		after := note + `import "crypto/mlkem" // Go 1.24+ standard library (FIPS 203)

// Recipient: generate a decapsulation key and publish dk.EncapsulationKey().Bytes().
dk, err := mlkem.GenerateKey` + param + `()
if err != nil {
	return err
}
// Sender: encapsulate to the recipient's encapsulation key.
sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
// Recipient: recover the same 32-byte shared key from the ciphertext.
recovered, err := dk.Decapsulate(ciphertext)
if err != nil {
	return err
}`
		return c.snippet(after, "the standard library crypto/mlkem package (Go 1.24+)")
	}

	// ML-KEM-512 and non-ML-KEM targets are not in the standard library.
	name, _ := liboqsName(c.target)
	after := note + `// crypto/mlkem covers ML-KEM-768 and ML-KEM-1024 only; other KEMs need liboqs-go (cgo).
import "github.com/open-quantum-safe/liboqs-go/oqs"

kem := oqs.KeyEncapsulation{}
defer kem.Clean()
if err := kem.Init("` + name + `", nil); err != nil {
	return err
}
pub, err := kem.GenerateKeyPair()
if err != nil {
	return err
}
ciphertext, sharedSecret, err := kem.EncapSecret(pub)
if err != nil {
	return err
}
recovered, err := kem.DecapSecret(ciphertext)`
	return c.snippet(after, "liboqs-go")
}

// ---------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------

// pycaClass builds the pyca/cryptography class-name stem for a target:
// "ML-KEM-768" → "MLKEM768", "ML-DSA-65" → "MLDSA65".
func pycaClass(targetAlg string) string {
	return strings.ReplaceAll(strings.ToUpper(targetAlg), "-", "")
}

func pythonSnippet(c snippetCtx) *Snippet {
	tf, param := targetFamily(c.target), targetParam(c.target)

	// pyca/cryptography >= 48 ships ML-KEM-768/1024 and ML-DSA-44/65/87 in
	// its standard wheels (OpenSSL 3.5+). Class and method names follow the
	// library's other asymmetric modules (<ALG>PrivateKey.generate(),
	// public_key(), sign/verify, encapsulate/decapsulate). Both snippets were
	// run against the PyPI wheels of 48.0.0 and 51.0.0 (2026-12); 47.0.0 ships
	// the modules but its wheels raise UnsupportedAlgorithm for ML-KEM.
	switch {
	case c.family == "kem" && tf == targetMLKEM && (param == "768" || param == "1024"):
		cls := pycaClass(c.target)
		after := `# pip install "cryptography>=48"  (ML-KEM is built in; OpenSSL 3.5+ wheels)
# API reference: cryptography.hazmat.primitives.asymmetric.mlkem
# Other parameter sets: liboqs-python (oqs.KeyEncapsulation).
from cryptography.hazmat.primitives.asymmetric import mlkem

private_key = mlkem.` + cls + `PrivateKey.generate()
public_key = private_key.public_key()
shared_secret, ciphertext = public_key.encapsulate()
recovered = private_key.decapsulate(ciphertext)`
		return c.snippet(after, "pyca/cryptography 48+ (liboqs-python as fallback)")

	case c.family == "sign" && tf == targetMLDSA:
		cls := pycaClass(c.target)
		after := `# pip install "cryptography>=48"  (ML-DSA is built in; OpenSSL 3.5+ wheels)
# API reference: cryptography.hazmat.primitives.asymmetric.mldsa
# Other algorithms (e.g. SLH-DSA): liboqs-python (oqs.Signature).
from cryptography.hazmat.primitives.asymmetric import mldsa

private_key = mldsa.` + cls + `PrivateKey.generate()
signature = private_key.sign(message)
private_key.public_key().verify(signature, message)  # raises InvalidSignature on failure`
		return c.snippet(after, "pyca/cryptography 48+ (liboqs-python as fallback)")
	}

	name, legacy := liboqsName(c.target)
	var note string
	if legacy != "" {
		note = "# liboqs 0.14+ names this parameter set " + name + " (older releases: " + legacy + ").\n"
	}
	if c.family == "sign" {
		after := note + `import oqs  # pip install liboqs-python

with oqs.Signature("` + name + `") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
    valid = signer.verify(message, signature, public_key)`
		return c.snippet(after, "liboqs-python")
	}
	after := note + `import oqs  # pip install liboqs-python

with oqs.KeyEncapsulation("` + name + `") as kem:
    public_key = kem.generate_keypair()
    ciphertext, shared_secret = kem.encap_secret(public_key)
    recovered = kem.decap_secret(ciphertext)`
	return c.snippet(after, "liboqs-python")
}

// ---------------------------------------------------------------------------
// Java / Kotlin / Scala (JCA)
// ---------------------------------------------------------------------------

// javaBCAlgName returns the JCA algorithm family name for a target:
// "ML-DSA-65" → "ML-DSA", "ML-KEM-768" → "ML-KEM",
// "SLH-DSA-SHA2-128f" → "SLH-DSA". Unknown targets only lose a trailing
// all-digit parameter.
func javaBCAlgName(targetAlg string) string {
	switch targetFamily(targetAlg) {
	case targetMLKEM:
		return "ML-KEM"
	case targetMLDSA:
		return "ML-DSA"
	case targetSLHDSA:
		return "SLH-DSA"
	}
	if idx := strings.LastIndex(targetAlg, "-"); idx > 0 {
		suffix := targetAlg[idx+1:]
		allDigits := len(suffix) > 0
		for _, ch := range suffix {
			if ch < '0' || ch > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return targetAlg[:idx]
		}
	}
	return targetAlg
}

// javaParamSpecClass builds the Bouncy Castle org.bouncycastle.jcajce.spec
// parameter-set class simple name from a JCA algorithm name, e.g.
// "ML-DSA" → "MLDSAParameterSpec", "SLH-DSA" → "SLHDSAParameterSpec".
func javaParamSpecClass(bcAlg string) string {
	return strings.ReplaceAll(bcAlg, "-", "") + "ParameterSpec"
}

// javaParamSpecField converts a target ("ML-DSA-65", "SLH-DSA-SHA2-128f")
// into the Bouncy Castle parameter-set static field ("ml_dsa_65",
// "slh_dsa_sha2_128f").
func javaParamSpecField(targetAlg string) string {
	return strings.ReplaceAll(strings.ToLower(targetAlg), "-", "_")
}

// javaNamedParam converts an ML-KEM / ML-DSA target into the JDK 24
// java.security.spec.NamedParameterSpec constant: "ML-DSA-65" → "ML_DSA_65".
func javaNamedParam(targetAlg string) string {
	return strings.ReplaceAll(strings.ToUpper(targetAlg), "-", "_")
}

var (
	// A declaration at the start of a line or of a "//" comment line.
	jvmDeclRE = regexp.MustCompile(`(?m)^(\s*(?://\s*)?)(?:[A-Z][A-Za-z0-9_.<>]*|byte|boolean|int|long)(?:\[\])?\s+([a-z][A-Za-z0-9_]*) = `)
	// A statement-ending semicolon, optionally followed by a trailing comment.
	jvmSemiRE = regexp.MustCompile(`(?m);([ \t]*//.*)?[ \t]*$`)
)

// jvmStyle rewrites a Java snippet into the declaration style shared by
// Kotlin and Scala ("val x = ...", no semicolons). The JCA calls themselves
// are identical on every JVM language. Other languages pass through.
func jvmStyle(lang, code string) string {
	if lang != "kotlin" && lang != "scala" {
		return code
	}
	code = jvmDeclRE.ReplaceAllString(code, "${1}val ${2} = ")
	code = jvmSemiRE.ReplaceAllString(code, "${1}")
	if lang == "kotlin" {
		code = strings.ReplaceAll(code, "new ", "")
	}
	return code
}

func javaSnippet(c snippetCtx) *Snippet {
	bcAlg := javaBCAlgName(c.target)
	specClass := javaParamSpecClass(bcAlg)
	bcSpec := specClass + "." + javaParamSpecField(c.target)
	tf := targetFamily(c.target)

	bcFallback := `
// JDK 21 and earlier: add Bouncy Castle 1.79+ (bcprov-jdk18on) and use its "BC" provider:
//   import org.bouncycastle.jce.provider.BouncyCastleProvider;
//   import org.bouncycastle.jcajce.spec.` + specClass + `;
//   Security.addProvider(new BouncyCastleProvider());
//   KeyPairGenerator kpg = KeyPairGenerator.getInstance("` + bcAlg + `", "BC");
//   kpg.initialize(` + bcSpec + `);`

	var after, via string
	switch {
	case c.family == "sign" && tf == targetMLDSA:
		after = `// JDK 24+ (JEP 497): ML-DSA is in the standard library, no provider needed.
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
kpg.initialize(NamedParameterSpec.` + javaNamedParam(c.target) + `);
KeyPair kp = kpg.generateKeyPair();

Signature signer = Signature.getInstance("ML-DSA");
signer.initSign(kp.getPrivate());
signer.update(message);
byte[] signature = signer.sign();

Signature verifier = Signature.getInstance("ML-DSA");
verifier.initVerify(kp.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
` + bcFallback + `
//   Signature signer = Signature.getInstance("ML-DSA", "BC");`
		via = "the JDK 24+ built-in ML-DSA provider (Bouncy Castle \"BC\" provider on older JDKs)"

	case c.family == "kem" && tf == targetMLKEM:
		after = `// JDK 24+ (JEP 496): ML-KEM is in the standard library, no provider needed.
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM");
kpg.initialize(NamedParameterSpec.` + javaNamedParam(c.target) + `);
KeyPair kp = kpg.generateKeyPair();

// Sender: encapsulate to the recipient's public key.
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey senderKey = enc.key();
byte[] ciphertext = enc.encapsulation();

// Recipient: recover the same shared secret.
SecretKey recipientKey = kem.newDecapsulator(kp.getPrivate()).decapsulate(ciphertext);
` + bcFallback + `
//   KEM kem = KEM.getInstance("ML-KEM", "BC");  // javax.crypto.KEM exists since JDK 21`
		via = "the JDK 24+ built-in ML-KEM provider (Bouncy Castle \"BC\" provider on older JDKs)"

	case c.family == "sign":
		// SLH-DSA (and any other signature target): Bouncy Castle is the
		// primary path because the JDK does not implement it.
		intro := "// " + bcAlg + " is provided by Bouncy Castle 1.79+ (bcprov-jdk18on) through its \"BC\" provider."
		if tf == targetSLHDSA {
			intro = "// SLH-DSA is not in the JDK (as of JDK 27); use Bouncy Castle 1.79+ (bcprov-jdk18on)."
		}
		after = intro + `
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jcajce.spec.` + specClass + `;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;

Security.addProvider(new BouncyCastleProvider());
KeyPairGenerator kpg = KeyPairGenerator.getInstance("` + bcAlg + `", "BC");
kpg.initialize(` + bcSpec + `);
KeyPair kp = kpg.generateKeyPair();

Signature signer = Signature.getInstance("` + bcAlg + `", "BC");
signer.initSign(kp.getPrivate());
signer.update(message);
byte[] signature = signer.sign();`
		via = "Bouncy Castle's standard \"BC\" provider"

	default:
		after = `// ` + bcAlg + ` is provided by Bouncy Castle 1.79+ (bcprov-jdk18on) through its "BC" provider.
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jcajce.spec.` + specClass + `;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import javax.crypto.KEM;

Security.addProvider(new BouncyCastleProvider());
KeyPairGenerator kpg = KeyPairGenerator.getInstance("` + bcAlg + `", "BC");
kpg.initialize(` + bcSpec + `);
KeyPair kp = kpg.generateKeyPair();

KEM kem = KEM.getInstance("` + bcAlg + `", "BC");  // javax.crypto.KEM, JDK 21+
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();`
		via = "Bouncy Castle's standard \"BC\" provider"
	}

	return c.snippet(jvmStyle(c.lang, after), via)
}

// ---------------------------------------------------------------------------
// Rust
// ---------------------------------------------------------------------------

func rustSnippet(c snippetCtx) *Snippet {
	if targetFamily(c.target) == targetSLHDSA {
		// The oqs crate still exposes the pre-standard SPHINCS+ parameter
		// sets, which do not interoperate with FIPS 205. RustCrypto's slh-dsa
		// crate implements the final standard.
		param := slhTitle(c.target) // e.g. Sha2_128f
		// Built and run with slh-dsa 0.2.0-rc.5 + rand 0.10 (2026-12). The
		// only stable release, 0.1.0, no longer compiles: it resolves a newer
		// signature 2.3 pre-release whose Signer trait changed.
		after := `// FIPS 205 SLH-DSA: RustCrypto's slh-dsa crate, 0.2 line
// (cargo add slh-dsa@0.2.0-rc.5 rand@0.10; slh-dsa 0.1.0 no longer builds).
// The oqs crate's Sphincs* variants are the pre-standard scheme and do not interoperate.
use slh_dsa::signature::{Keypair, Signer, Verifier};
use slh_dsa::{` + param + `, SigningKey};

let mut rng = rand::rng();
let sk = SigningKey::<` + param + `>::new(&mut rng);
let signature = sk.sign(message);
sk.verifying_key().verify(message, &signature)?;`
		return c.snippet(after, "the RustCrypto slh-dsa crate")
	}

	// "ML-DSA-44" → "MlDsa44", "ML-KEM-768" → "MlKem768"
	oqsVariant := toOQSVariant(c.target)
	if c.family == "sign" {
		after := `use oqs::sig::{Sig, Algorithm};

let sig = Sig::new(Algorithm::` + oqsVariant + `)?;
let (pk, sk) = sig.keypair()?;
let signature = sig.sign(message, &sk)?;
sig.verify(message, &signature, &pk)?;`
		return c.snippet(after, "the oqs crate")
	}
	after := `use oqs::kem::{Kem, Algorithm};

let kem = Kem::new(Algorithm::` + oqsVariant + `)?;
let (pk, sk) = kem.keypair()?;
let (ciphertext, shared_secret) = kem.encapsulate(&pk)?;
let recovered = kem.decapsulate(&sk, &ciphertext)?;`
	return c.snippet(after, "the oqs crate")
}

// slhTitle renders an SLH-DSA target's parameter set as <Hash>_<set>:
// "SLH-DSA-SHA2-128f" → "Sha2_128f", "SLH-DSA-SHAKE-256s" → "Shake256s".
// The underscore after "Sha2" (and its absence after "Shake") matches both
// the RustCrypto slh-dsa type names and .NET's SlhDsaAlgorithm members.
func slhTitle(targetAlg string) string {
	if slhHash(targetAlg) == "SHAKE" {
		return "Shake" + targetParam(targetAlg)
	}
	return "Sha2_" + targetParam(targetAlg)
}

// toOQSVariant converts a NIST algorithm name to the oqs-rust enum variant
// naming convention (PascalCase, hyphens removed).
// Examples:
//
//	"ML-DSA-44"  → "MlDsa44"
//	"ML-KEM-768" → "MlKem768"
func toOQSVariant(alg string) string {
	parts := strings.Split(alg, "-")
	var b strings.Builder
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		// If first char is a letter, Title-case the part; otherwise keep as-is
		// (handles numeric-only parts like "768").
		if p[0] >= 'A' && p[0] <= 'Z' {
			b.WriteByte(p[0])
			b.WriteString(strings.ToLower(p[1:]))
		} else if p[0] >= 'a' && p[0] <= 'z' {
			b.WriteByte(p[0] - 32) // ASCII upper
			b.WriteString(p[1:])
		} else {
			b.WriteString(p)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// JavaScript / TypeScript
// ---------------------------------------------------------------------------

// nodeKeyType converts a canonical target algorithm ("ML-DSA-65") into the
// node:crypto asymmetricKeyType string ("ml-dsa-65").
func nodeKeyType(targetAlg string) string {
	return strings.ToLower(targetAlg)
}

// jsSnippet returns Node.js migration snippets. c.lang is "javascript" or
// "typescript".
func jsSnippet(c snippetCtx) *Snippet {
	keyType := nodeKeyType(c.target)

	if c.family == "sign" {
		// Minimum versions from the doc/api/crypto.md history entries:
		// ML-DSA keys and sign/verify v24.6.0, SLH-DSA v24.8.0; both need
		// OpenSSL 3.5+ (bundled by official Node.js 24 builds). Not in Node 22.
		minNode := "24.6"
		header := `// Node.js 24.6+: node:crypto has native ML-DSA sign()/verify() (OpenSSL 3.5+).
// Browsers or older Node: use @noble/post-quantum (npm install @noble/post-quantum).`
		if targetFamily(c.target) == targetSLHDSA {
			minNode = "24.8"
			header = `// Node.js 24.8+: node:crypto has native SLH-DSA keys and sign()/verify() (OpenSSL 3.5+).
// If generateKeyPairSync rejects '` + keyType + `' (older Node, or a build linked to an older
// system OpenSSL), use @noble/post-quantum
// (npm install @noble/post-quantum, module '@noble/post-quantum/slh-dsa.js').`
		}
		after := header + `
const { generateKeyPairSync, sign, verify } = require('node:crypto');

const { publicKey, privateKey } = generateKeyPairSync('` + keyType + `');
const signature = sign(null, message, privateKey);
const isValid = verify(null, message, publicKey, signature);`
		return c.snippet(after, "node:crypto (Node.js "+minNode+"+)")
	}

	after := `// Node.js 24.7+: node:crypto has native ML-KEM encapsulate()/decapsulate() (OpenSSL 3.5+).
// Browsers or older Node: use @noble/post-quantum (npm install @noble/post-quantum).
const { generateKeyPairSync, encapsulate, decapsulate } = require('node:crypto');

const { publicKey, privateKey } = generateKeyPairSync('` + keyType + `');
// Sender: encapsulate() returns the shared key and the ciphertext to transmit.
const { sharedKey, ciphertext } = encapsulate(publicKey);
// Recipient: recover the same shared key.
const recovered = decapsulate(privateKey, ciphertext);`
	return c.snippet(after, "node:crypto (Node.js 24.7+)")
}

// ---------------------------------------------------------------------------
// C / C++ / Objective-C (OpenSSL)
// ---------------------------------------------------------------------------

// cSnippet returns OpenSSL-based migration snippets. c.lang is "c", "cpp" or
// "objc" (Objective-C compiles the same OpenSSL C API).
func cSnippet(c snippetCtx) *Snippet {
	if c.family == "sign" {
		after := `/* OpenSSL 3.5+: ML-DSA and SLH-DSA are available natively. */
/* For OpenSSL < 3.5, load oqs-provider: OSSL_PROVIDER_load(NULL, "oqsprovider") */
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "` + c.target + `", NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);`
		return c.snippet(after, "OpenSSL 3.5+ or oqs-provider")
	}

	after := `/* OpenSSL 3.5+: ML-KEM and X25519MLKEM768 hybrid are available natively. */
/* For OpenSSL < 3.5, load oqs-provider: OSSL_PROVIDER_load(NULL, "oqsprovider") */
/* Use "X25519MLKEM768" as the name for the hybrid key exchange variant. */
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "` + c.target + `", NULL);
EVP_PKEY_keygen_init(ctx);
EVP_PKEY *pkey = NULL;
EVP_PKEY_keygen(ctx, &pkey);

/* Sender: encapsulate to the recipient's public key. */
EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
EVP_PKEY_encapsulate_init(ectx, NULL);
size_t ctlen = 0, sslen = 0;
EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &sslen);
unsigned char *ct = OPENSSL_malloc(ctlen), *ss = OPENSSL_malloc(sslen);
EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss, &sslen);`
	return c.snippet(after, "OpenSSL 3.5+ or oqs-provider")
}

// ---------------------------------------------------------------------------
// C# / .NET
// ---------------------------------------------------------------------------

// csharpAlgorithmVariant converts a target into the .NET 10 algorithm member
// name: "ML-DSA-65" → "MLDsa65" (MLDsaAlgorithm), "ML-KEM-768" → "MLKem768"
// (MLKemAlgorithm), "SLH-DSA-SHA2-128f" → "SlhDsaSha2_128f" and
// "SLH-DSA-SHAKE-128f" → "SlhDsaShake128f" (SlhDsaAlgorithm).
func csharpAlgorithmVariant(targetAlg string) string {
	if targetFamily(targetAlg) == targetSLHDSA {
		return "SlhDsa" + slhTitle(targetAlg)
	}
	parts := strings.Split(targetAlg, "-")
	var b strings.Builder
	for i, p := range parts {
		if p == "" {
			continue
		}
		if i == 0 || (p[0] >= '0' && p[0] <= '9') {
			// "ML" prefix and numeric suffixes ("65", "768") pass through
			// unchanged; only the middle family segment gets Title-cased.
			b.WriteString(strings.ToUpper(p[:1]) + p[1:])
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]) + strings.ToLower(p[1:]))
	}
	return b.String()
}

const dotnetNote = "// Shown in C#; the System.Security.Cryptography calls are the same from VB.NET and F#.\n"

func csharpSnippet(c snippetCtx) *Snippet {
	variant := csharpAlgorithmVariant(c.target)
	var prefix string
	if c.lang == "dotnet" {
		prefix = dotnetNote
	}

	if c.family == "sign" {
		// MLDsa and SlhDsa share the same shape: GenerateKey(algorithm),
		// SignData(data) returning the signature, VerifyData(data, signature).
		// The second parameter of SignData is the optional *context* string,
		// not an output buffer.
		// In the .NET 10 GA reference assembly the MLDsa class and the calls
		// below are not [Experimental] (only its PKCS#8/SPKI import-export and
		// SignMu members are); the whole SlhDsa class is.
		typ, algType, bc := "MLDsa", "MLDsaAlgorithm", "Org.BouncyCastle.Crypto.Signers.MLDsaSigner / Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65"
		status := `is built in; GenerateKey/SignData/VerifyData are stable, while its PKCS#8/SPKI
// import-export members are still [Experimental] (diagnostic SYSLIB5006).`
		if targetFamily(c.target) == targetSLHDSA {
			typ, algType, bc = "SlhDsa", "SlhDsaAlgorithm", "Org.BouncyCastle.Crypto.Signers.SlhDsaSigner / Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters"
			status = `is built in but the whole class is marked [Experimental]
// (diagnostic SYSLIB5006): opt in with <NoWarn>$(NoWarn);SYSLIB5006</NoWarn>.`
		}
		after := prefix + `// .NET 10+: System.Security.Cryptography.` + typ + ` ` + status + `
// Requires Linux with OpenSSL 3.5+ or Windows with CNG PQC support; not available on macOS.
// Pre-.NET-10 or macOS: use BouncyCastle.Cryptography instead
// (` + bc + `).
using System.Security.Cryptography;

using ` + typ + ` key = ` + typ + `.GenerateKey(` + algType + `.` + variant + `);
byte[] signature = key.SignData(message);
bool isValid = key.VerifyData(message, signature);`
		return c.snippet(after, ".NET 10's native "+typ+" class")
	}

	after := prefix + `// .NET 10+: System.Security.Cryptography.MLKem is built in and stable
// (Linux+OpenSSL 3.5+ or Windows with CNG PQC support; not macOS yet).
// Pre-.NET-10 or macOS: use BouncyCastle.Cryptography instead
// (Org.BouncyCastle.Crypto.Kems.MLKemEncapsulator / Org.BouncyCastle.Crypto.Parameters.MLKemParameters.ml_kem_768).
using System.Security.Cryptography;

using MLKem privateKey = MLKem.GenerateKey(MLKemAlgorithm.` + variant + `);
using MLKem publicKey = MLKem.ImportEncapsulationKey(MLKemAlgorithm.` + variant + `, privateKey.ExportEncapsulationKey());
publicKey.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
byte[] sharedSecret2 = privateKey.Decapsulate(ciphertext);`
	return c.snippet(after, ".NET 10's native MLKem class")
}

// ---------------------------------------------------------------------------
// Swift
// ---------------------------------------------------------------------------

// pqcStandard returns the FIPS standard label for a target algorithm name.
// Thin alias of fipsStandardFor kept for existing callers and tests.
func pqcStandard(targetAlg string) string {
	return fipsStandardFor(targetAlg)
}

// swiftMLDSAType picks the CryptoKit ML-DSA type for a target algorithm.
// CryptoKit (iOS 26/macOS 26) exposes only MLDSA65 and MLDSA87 — there is no
// MLDSA44 type — so an ML-DSA-44 target renders the nearest available type
// (MLDSA65) with a note explaining the substitution.
func swiftMLDSAType(targetAlg string) (typeName, note string) {
	if strings.Contains(targetAlg, "87") {
		return "MLDSA87", ""
	}
	if strings.Contains(targetAlg, "44") {
		return "MLDSA65", "// CryptoKit has no MLDSA44 type; using MLDSA65 (the nearest available parameter set).\n"
	}
	return "MLDSA65", ""
}

// swiftMLKEMType picks the CryptoKit ML-KEM type for a target algorithm.
// CryptoKit (iOS 26/macOS 26) exposes only MLKEM768 and MLKEM1024 — there is
// no MLKEM512 type — so an ML-KEM-512 target renders the nearest available
// type (MLKEM768) with a note explaining the substitution.
func swiftMLKEMType(targetAlg string) (typeName, note string) {
	if strings.Contains(targetAlg, "1024") {
		return "MLKEM1024", ""
	}
	if strings.Contains(targetAlg, "512") {
		return "MLKEM768", "// CryptoKit has no MLKEM512 type; using MLKEM768 (the nearest available parameter set).\n"
	}
	return "MLKEM768", ""
}

// swiftSnippet returns Apple CryptoKit migration snippets. iOS 26 / macOS 26
// CryptoKit has native ML-KEM and ML-DSA types but no SLH-DSA; older OS
// versions or non-Apple platforms fall back to swift-crypto or liboqs.
func swiftSnippet(c snippetCtx) *Snippet {
	trailer := "\n// Target algorithm: " + c.target + pqcStdSuffix(c.target)

	if c.family == "sign" {
		if targetFamily(c.target) == targetSLHDSA {
			// Do not silently substitute ML-DSA for a hash-based target.
			name, legacy := liboqsName(c.target)
			after := `// CryptoKit (iOS 26 / macOS 26) has ML-KEM and ML-DSA but no SLH-DSA.
// Use liboqs through its C API or a Swift wrapper:
//   OQS_SIG_new("` + name + `")   // liboqs 0.14+; older releases: "` + legacy + `"
//   OQS_SIG_keypair / OQS_SIG_sign / OQS_SIG_verify
// If a hash-based scheme is not a hard requirement, CryptoKit's MLDSA65 is the
// native alternative (a different algorithm, FIPS 204).` + trailer
			return c.snippet(after, "liboqs (CryptoKit has no SLH-DSA)")
		}

		mldsaType, note := swiftMLDSAType(c.target)
		after := `// iOS 26+ / macOS 26+: CryptoKit has native ML-DSA signing.
// Older OS or Linux: use swift-crypto (CryptoKit-API-compatible) or liboqs.
` + note + `import CryptoKit

let signingKey = try ` + mldsaType + `.PrivateKey()
let signature = try signingKey.signature(for: data)
let isValid = signingKey.publicKey.isValidSignature(signature, for: data)` + trailer
		return c.snippet(after, "Apple CryptoKit (iOS 26+/macOS 26+)")
	}

	mlkemType, note := swiftMLKEMType(c.target)
	after := `// iOS 26+ / macOS 26+: CryptoKit has native ML-KEM key encapsulation.
// Older OS or Linux: use swift-crypto (CryptoKit-API-compatible) or liboqs.
` + note + `import CryptoKit

let privateKey = try ` + mlkemType + `.PrivateKey()
// Sender: encapsulate to the recipient's public key.
let result = try privateKey.publicKey.encapsulate()
let senderSecret = result.sharedSecret
// Recipient: recover the same shared secret from result.encapsulated.
let recipientSecret = try privateKey.decapsulate(result.encapsulated)` + trailer
	return c.snippet(after, "Apple CryptoKit (iOS 26+/macOS 26+)")
}

// ---------------------------------------------------------------------------
// PHP / Ruby (OpenSSL bindings)
// ---------------------------------------------------------------------------

// phpSnippet: ext-openssl has no ML-KEM / ML-DSA key-type constants, so the
// only path that does not invent an API is the OpenSSL 3.5+ command line.
func phpSnippet(c snippetCtx) *Snippet {
	if c.family == "sign" {
		after := `// PHP's openssl extension has no ` + c.target + ` key type (openssl_pkey_new only knows
// RSA/DSA/DH/EC and the Curve25519/448 types). Until it does, drive OpenSSL 3.5+ directly
// or terminate signatures in a service written against a PQC-capable library.
$key = '/etc/app/keys/` + strings.ToLower(c.target) + `.key';
exec('openssl genpkey -algorithm ` + c.target + ` -out ' . escapeshellarg($key));
exec('openssl pkeyutl -sign -inkey ' . escapeshellarg($key)
    . ' -in ' . escapeshellarg($messageFile) . ' -out ' . escapeshellarg($signatureFile));`
		return c.snippet(after, "the OpenSSL 3.5+ command line (PHP's openssl extension has no PQC key types)")
	}
	after := `// PHP's openssl extension has no KEM API. For TLS, let the web server or proxy
// negotiate X25519MLKEM768 (OpenSSL 3.5+); for application-level key establishment
// drive OpenSSL 3.5+ directly:
$key = '/etc/app/keys/` + strings.ToLower(c.target) + `.key';
exec('openssl genpkey -algorithm ` + c.target + ` -out ' . escapeshellarg($key));
exec('openssl pkey -in ' . escapeshellarg($key) . ' -pubout -out ' . escapeshellarg($key . '.pub'));
exec('openssl pkeyutl -encap -inkey ' . escapeshellarg($key . '.pub') . ' -pubin'
    . ' -out ' . escapeshellarg($ciphertextFile) . ' -secret ' . escapeshellarg($secretFile));`
	return c.snippet(after, "the OpenSSL 3.5+ command line (PHP's openssl extension has no KEM API)")
}

// rubySnippet: the openssl gem reaches any OpenSSL 3.5 algorithm by name
// through OpenSSL::PKey.generate_key, and the generic PKey#sign / #verify
// take a nil digest for schemes that hash internally (as with Ed25519).
func rubySnippet(c snippetCtx) *Snippet {
	if c.family == "sign" {
		after := `# Requires Ruby's openssl gem linked against OpenSSL 3.5+.
require "openssl"

key = OpenSSL::PKey.generate_key("` + c.target + `")
signature = key.sign(nil, message)
valid = key.verify(nil, signature, message)`
		return c.snippet(after, "Ruby's openssl gem on OpenSSL 3.5+")
	}
	after := `# Requires Ruby's openssl gem linked against OpenSSL 3.5+.
# Key generation works by name; check your openssl gem version for an
# encapsulate/decapsulate API, or use the liboqs Ruby bindings for the KEM step.
# For TLS, prefer letting OpenSSL negotiate X25519MLKEM768 (ctx.ecdh_curves = "X25519MLKEM768:X25519").
require "openssl"

key = OpenSSL::PKey.generate_key("` + c.target + `")
public_pem = key.public_to_pem`
	return c.snippet(after, "Ruby's openssl gem on OpenSSL 3.5+")
}
