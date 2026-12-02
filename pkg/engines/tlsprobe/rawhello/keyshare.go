package rawhello

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"sync"
)

// Key-share generation for probe ClientHellos.
//
// A TLS 1.3 server validates the key_exchange bytes of the share it selects
// before it answers: ML-KEM encapsulation keys go through the FIPS 203 §7.2
// modulus check (every 12-bit coefficient < q) and NIST-curve shares must be
// uncompressed on-curve points. Go crypto/tls, BoringSSL and OpenSSL 3.5 all
// abort with illegal_parameter(47) otherwise — which a prober cannot tell
// apart from "group not supported". The shares produced here are therefore
// real public keys: the server gets as far as sending its ServerHello, which
// is all the probe needs. The private halves are discarded; no handshake is
// ever completed with them.

const (
	mlkemQ = 3329 // FIPS 203 modulus

	x25519Len = 32
	p256Len   = 65
	p384Len   = 97
	p521Len   = 133
	sm2Len    = 65

	mlkem512EKLen  = 800  // 384*2 + 32
	mlkem768EKLen  = 1184 // 384*3 + 32
	mlkem1024EKLen = 1568 // 384*4 + 32
)

// shareGen produces the key_exchange bytes for one group.
type shareGen struct {
	size int
	gen  func() ([]byte, error)
}

// shareGens maps a SupportedGroup codepoint to its generator.
//
// Hybrid concatenation order:
//   - RFC 10024 (ex draft-ietf-tls-ecdhe-mlkem): X25519MLKEM768 is
//     ML-KEM-768 || X25519; SecP256r1MLKEM768 and SecP384r1MLKEM1024 are
//     ECDH || ML-KEM.
//   - draft-yang-tls-hybrid-sm2-mlkem: curveSM2MLKEM768 is SM2 || ML-KEM-768.
//   - draft-tls-westerbaan-xyber768d00 / draft-kwiatkowski-tls-ecdhe-kyber:
//     ECDH || Kyber768 (round 3; same encapsulation-key encoding as ML-KEM-768).
var shareGens = map[uint16]shareGen{
	0x001d: {x25519Len, ecdhShare(ecdh.X25519())},
	0x0017: {p256Len, ecdhShare(ecdh.P256())},
	0x0018: {p384Len, ecdhShare(ecdh.P384())},
	0x0019: {p521Len, ecdhShare(ecdh.P521())},

	0x0200: {mlkem512EKLen, func() ([]byte, error) { return sampledMLKEMKey(2) }},
	0x0201: {mlkem768EKLen, mlkem768Share},
	0x0202: {mlkem1024EKLen, mlkem1024Share},

	0x11eb: {p256Len + mlkem768EKLen, concatShares(ecdhShare(ecdh.P256()), mlkem768Share)},
	0x11ec: {mlkem768EKLen + x25519Len, concatShares(mlkem768Share, ecdhShare(ecdh.X25519()))},
	0x11ed: {p384Len + mlkem1024EKLen, concatShares(ecdhShare(ecdh.P384()), mlkem1024Share)},
	0x11ee: {sm2Len + mlkem768EKLen, concatShares(sm2Share, mlkem768Share)},

	// Pre-standard Kyber768 hybrids, obsoleted by RFC 10024. Still probed so
	// that servers stuck on a 2023-era stack are identified as such.
	0x6399: {x25519Len + mlkem768EKLen, concatShares(ecdhShare(ecdh.X25519()), kyber768Share)}, // X25519Kyber768Draft00
	0x639a: {p256Len + mlkem768EKLen, concatShares(ecdhShare(ecdh.P256()), kyber768Share)},     // SecP256r1Kyber768Draft00
	// TODO: 0x636D is carried over from the original table, where it was
	// labelled an "alternate X25519Kyber768Draft00 codepoint". That label
	// could not be matched to an IANA registration (the registry was not
	// reachable when this was written); the registered pre-standard
	// codepoints are 0x6399 and 0x639A. Kept so that a server which does
	// answer on it is not silently missed.
	0x636d: {x25519Len + mlkem768EKLen, concatShares(ecdhShare(ecdh.X25519()), kyber768Share)},
}

var (
	shareCacheMu sync.Mutex
	shareCache   = map[uint16][]byte{}
)

// ProbeKeyShare returns a KeyShareEntry holding a well-formed public key for
// the given group (see the comment at the top of this file for why random
// bytes are not enough). ML-KEM key generation is not free, so one share per
// group is generated lazily and reused for the life of the process; the
// returned slice is a private copy. Returns an error for groups without a
// generator.
func ProbeKeyShare(groupID uint16) (KeyShareEntry, error) {
	g, ok := shareGens[groupID]
	if !ok {
		return KeyShareEntry{}, fmt.Errorf("rawhello: unknown key share size for group 0x%04x", groupID)
	}
	shareCacheMu.Lock()
	defer shareCacheMu.Unlock()
	pub, ok := shareCache[groupID]
	if !ok {
		var err error
		pub, err = g.gen()
		if err != nil {
			return KeyShareEntry{}, fmt.Errorf("rawhello: ProbeKeyShare group 0x%04x: %w", groupID, err)
		}
		if len(pub) != g.size {
			return KeyShareEntry{}, fmt.Errorf("rawhello: ProbeKeyShare group 0x%04x: generated %d bytes, want %d", groupID, len(pub), g.size)
		}
		shareCache[groupID] = pub
	}
	return KeyShareEntry{GroupID: groupID, PublicKey: append([]byte(nil), pub...)}, nil
}

// probeKeyShareClientSize returns the client-side key_exchange byte length for
// a group, and whether the group can be probed at all.
func probeKeyShareClientSize(groupID uint16) (int, bool) {
	g, ok := shareGens[groupID]
	return g.size, ok
}

func ecdhShare(c ecdh.Curve) func() ([]byte, error) {
	return func() ([]byte, error) {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	}
}

func mlkem768Share() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return dk.EncapsulationKey().Bytes(), nil
}

func mlkem1024Share() ([]byte, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return dk.EncapsulationKey().Bytes(), nil
}

// kyber768Share returns a Kyber768 (round 3) encapsulation key. Its encoding —
// ByteEncode12(t-hat) || rho with k=3 — is identical to ML-KEM-768.
func kyber768Share() ([]byte, error) { return sampledMLKEMKey(3) }

func concatShares(parts ...func() ([]byte, error)) func() ([]byte, error) {
	return func() ([]byte, error) {
		var out []byte
		for _, p := range parts {
			b, err := p()
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
		return out, nil
	}
}

// sampledMLKEMKey builds a syntactically valid ML-KEM / Kyber encapsulation
// key of rank k without running key generation: 256*k coefficients drawn
// uniformly from [0, q) and packed with ByteEncode12 (FIPS 203 Algorithm 5),
// followed by a random 32-byte rho. In a real key t-hat = A*s + e is
// computationally indistinguishable from uniform, so this passes the §7.2
// encapsulation-key check exactly as a generated key does. It is used for
// parameter sets crypto/mlkem does not expose (ML-KEM-512, draft Kyber).
func sampledMLKEMKey(k int) ([]byte, error) {
	n := 256 * k
	coeffs := make([]uint16, 0, n)
	var buf [512]byte
	for len(coeffs) < n {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		// Rejection-sample 12-bit candidates so the result is uniform mod q.
		for i := 0; i+2 <= len(buf) && len(coeffs) < n; i += 2 {
			if c := binary.LittleEndian.Uint16(buf[i:]) & 0x0fff; c < mlkemQ {
				coeffs = append(coeffs, c)
			}
		}
	}
	out := make([]byte, 0, n*12/8+32)
	for i := 0; i < n; i += 2 {
		c0, c1 := coeffs[i], coeffs[i+1]
		out = append(out, byte(c0), byte(c0>>8)|byte(c1<<4), byte(c1>>4))
	}
	var rho [32]byte
	if _, err := rand.Read(rho[:]); err != nil {
		return nil, err
	}
	return append(out, rho[:]...), nil
}

// SM2 (GB/T 32918.5-2017 recommended curve) domain parameters. The curve is
// y^2 = x^3 - 3x + b over GF(p) with cofactor 1, so every point satisfying
// the equation is a valid public key. Go has no SM2 implementation, hence the
// direct construction below; TestSM2Params_GeneratorOnCurve pins the
// constants against the standard base point.
var (
	sm2P, _ = new(big.Int).SetString("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16)
	sm2B, _ = new(big.Int).SetString("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16)
)

// sm2RHS returns x^3 - 3x + b mod p.
func sm2RHS(x *big.Int) *big.Int {
	r := new(big.Int).Mul(x, x)
	r.Mul(r, x)
	r.Sub(r, new(big.Int).Mul(x, big.NewInt(3)))
	r.Add(r, sm2B)
	return r.Mod(r, sm2P)
}

func sm2OnCurve(x, y *big.Int) bool {
	if x.Sign() < 0 || y.Sign() < 0 || x.Cmp(sm2P) >= 0 || y.Cmp(sm2P) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, sm2P)
	return y2.Cmp(sm2RHS(x)) == 0
}

// sm2Share returns an uncompressed SM2 point (0x04 || X || Y): pick a random
// x and solve for y, retrying when the right-hand side is a non-residue
// (about half the time).
func sm2Share() ([]byte, error) {
	for {
		x, err := rand.Int(rand.Reader, sm2P)
		if err != nil {
			return nil, err
		}
		y := new(big.Int).ModSqrt(sm2RHS(x), sm2P)
		if y == nil {
			continue
		}
		out := make([]byte, sm2Len)
		out[0] = 0x04
		x.FillBytes(out[1:33])
		y.FillBytes(out[33:65])
		return out, nil
	}
}
