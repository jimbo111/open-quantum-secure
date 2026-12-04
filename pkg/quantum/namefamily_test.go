package quantum

import "testing"

func TestNameFamily(t *testing.T) {
	cases := map[string]string{
		"RSA":                         "RSA",
		"RSA-2048":                    "RSA",
		"RSA-PSS":                     "RSA",
		"RSA-OAEP-SHA256":             "RSA",
		"AES-256-GCM":                 "AES",
		"AES_128_CBC":                 "AES",
		"AES-GCM-SIV":                 "AES",
		"ECDSA-P256":                  "ECDSA",
		"ECDSA-P-384":                 "ECDSA",
		"ECDH-secp256r1":              "ECDH",
		"ChaCha20-Poly1305":           "ChaCha20",
		"HMAC-SHA256":                 "HMAC",
		"HMAC-SHA-256":                "HMAC",
		"ML-KEM-768":                  "ML-KEM",
		"ML-DSA-65":                   "ML-DSA",
		"SHA-1":                       "SHA-1",
		"SHA-256":                     "SHA-256",
		"SHA-512/256":                 "SHA-512",
		"SHA3-256":                    "SHA3-256",
		"SHAKE-128":                   "SHAKE-128",
		"SHA256":                      "SHA256",
		"MD5":                         "MD5",
		"MD5-RSA":                     "MD5-RSA",
		"X25519MLKEM768":              "X25519MLKEM768",
		"X25519-MLKEM768":             "X25519-MLKEM768",
		"ECDSA-MLDSA65":               "ECDSA-MLDSA65",
		"ECDHE-RSA-AES128-GCM-SHA256": "ECDHE-RSA-AES128",
		"TLSv1.2":                     "TLSv1.2",
		"P-256":                       "P-256",
		"2048":                        "2048",
		"":                            "",
		"-":                           "-",
	}
	for in, want := range cases {
		if got := NameFamily(in); got != want {
			t.Errorf("NameFamily(%q) = %q, want %q", in, got, want)
		}
	}
}
