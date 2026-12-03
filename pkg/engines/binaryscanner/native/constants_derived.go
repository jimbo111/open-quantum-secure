package native

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// This file adds the constants that are derived rather than typed out:
// little-endian layouts of the word-oriented hash constants, the field
// primes of the common elliptic curves, the ML-KEM NTT table and the Keccak
// round constants. They matter most for statically linked and stripped
// binaries (firmware, musl builds), which have no symbols to go by.
//
// x86 and ARM store 32- and 64-bit words least-significant byte first, so a
// table of words appears byte-swapped per word relative to the big-endian
// notation used in the specifications. A multi-word big integer stored as
// little-endian limbs appears fully byte-reversed.

func init() {
	cryptoConstants = append(cryptoConstants, derivedConstants()...)
}

// mustHex decodes a hex literal; the inputs are compile-time constants.
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("native: bad constant " + s + ": " + err.Error())
	}
	return b
}

// reversed returns a byte-reversed copy of b.
func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[len(b)-1-i] = v
	}
	return out
}

// swapWords returns b with every size-byte word byte-swapped.
func swapWords(b []byte, size int) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i+size <= len(b); i += size {
		out = append(out, reversed(b[i:i+size])...)
	}
	return out
}

// mlkemZetas returns the first n entries of the ML-KEM NTT table of FIPS 203
// Appendix A: zeta^BitRev7(i) mod q, with q = 3329 and zeta = 17. When
// montgomery is set the entries are in the signed Montgomery form
// (multiplied by 2^16 mod q, centred around zero) that the pq-crystals
// reference implementation and its descendants store.
func mlkemZetas(n int, montgomery bool) []int16 {
	const q, zeta = 3329, 17
	out := make([]int16, n)
	for i := 0; i < n; i++ {
		// BitRev7(i)
		r := 0
		for b := 0; b < 7; b++ {
			if i&(1<<b) != 0 {
				r |= 1 << (6 - b)
			}
		}
		v := 1
		for j := 0; j < r; j++ {
			v = v * zeta % q
		}
		if montgomery {
			v = v * (1 << 16 % q) % q
			if v > q/2 {
				v -= q
			}
		}
		out[i] = int16(v)
	}
	return out
}

// int16LE encodes vals as little-endian 16-bit words.
func int16LE(vals []int16) []byte {
	out := make([]byte, 2*len(vals))
	for i, v := range vals {
		binary.LittleEndian.PutUint16(out[2*i:], uint16(v))
	}
	return out
}

// uint64LE encodes vals as little-endian 64-bit words.
func uint64LE(vals ...uint64) []byte {
	out := make([]byte, 8*len(vals))
	for i, v := range vals {
		binary.LittleEndian.PutUint64(out[8*i:], v)
	}
	return out
}

func derivedConstants() []cryptoConstant {
	// Big-endian forms as written in the specifications.
	sha1IV := mustHex("67452301" + "efcdab89" + "98badcfe" + "10325476" + "c3d2e1f0")
	md5T := mustHex("d76aa478" + "e8c7b756" + "242070db" + "c1bdceee")
	sha512IV := mustHex("6a09e667f3bcc908" + "bb67ae8584caa73b" + "3c6ef372fe94f82b" + "a54ff53a5f1d36f1")
	blowfishP := mustHex("243f6a88" + "85a308d3" + "13198a2e" + "03707344")

	// Field primes (SEC 2 / FIPS 186-4).
	//   P-256:     2^256 - 2^224 + 2^192 + 2^96 - 1
	//   P-384:     2^384 - 2^128 - 2^96 + 2^32 - 1
	//   secp256k1: 2^256 - 2^32 - 977
	p256 := mustHex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
	p384 := mustHex(strings.Repeat("ff", 28) + "fffffffe" + "ffffffff" + "00000000" + "00000000" + "ffffffff")
	secp256k1 := mustHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")

	return []cryptoConstant{
		{
			name:      "SHA-1 initial H (little-endian)",
			algorithm: "SHA-1",
			primitive: "hash",
			pattern:   swapWords(sha1IV, 4),
		},
		{
			name:      "MD5 T-table (little-endian, first 16 bytes)",
			algorithm: "MD5",
			primitive: "hash",
			pattern:   swapWords(md5T, 4),
		},
		{
			name:      "SHA-512 initial H (little-endian, first 32 bytes)",
			algorithm: "SHA-512",
			primitive: "hash",
			pattern:   swapWords(sha512IV, 8),
		},
		{
			name:      "Blowfish P-array (little-endian, first 16 bytes)",
			algorithm: "Blowfish",
			primitive: "symmetric",
			pattern:   swapWords(blowfishP, 4),
		},
		{
			name:      "NIST P-256 field prime (big-endian)",
			algorithm: "P-256",
			primitive: "key-exchange",
			pattern:   p256,
		},
		{
			name:      "NIST P-256 field prime (little-endian)",
			algorithm: "P-256",
			primitive: "key-exchange",
			pattern:   reversed(p256),
		},
		{
			name:      "NIST P-384 field prime (big-endian)",
			algorithm: "P-384",
			primitive: "key-exchange",
			pattern:   p384,
		},
		{
			name:      "NIST P-384 field prime (little-endian)",
			algorithm: "P-384",
			primitive: "key-exchange",
			pattern:   reversed(p384),
		},
		{
			name:      "secp256k1 field prime (big-endian)",
			algorithm: "secp256k1",
			primitive: "signature",
			pattern:   secp256k1,
		},
		{
			name:      "secp256k1 field prime (little-endian)",
			algorithm: "secp256k1",
			primitive: "signature",
			pattern:   reversed(secp256k1),
		},
		{
			// Plain table as in FIPS 203 Appendix A (Go crypto/mlkem,
			// BoringSSL): 1, 1729, 2580, 3289, ...
			name:      "ML-KEM NTT zetas (int16 little-endian)",
			algorithm: "ML-KEM",
			primitive: "kem",
			pattern:   int16LE(mlkemZetas(16, false)),
		},
		{
			// Montgomery-domain table of the pq-crystals reference code
			// (liboqs, mlkem-native, PQClean): -1044, -758, -359, -1517, ...
			name:      "ML-KEM NTT zetas (Montgomery form, int16 little-endian)",
			algorithm: "ML-KEM",
			primitive: "kem",
			pattern:   int16LE(mlkemZetas(16, true)),
		},
		{
			// Keccak-f[1600] round constants RC[0..3] (FIPS 202 §3.2.5).
			name:      "Keccak round constants (little-endian)",
			algorithm: "SHA-3",
			primitive: "hash",
			pattern: uint64LE(
				0x0000000000000001,
				0x0000000000008082,
				0x800000000000808A,
				0x8000000080008000,
			),
		},
	}
}
