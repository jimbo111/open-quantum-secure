package constraints

import "github.com/jimbo111/open-quantum-secure/pkg/impact"

// Check evaluates whether the given algorithm size profile violates a constraint.
//
// The projected bytes depend on what the constrained location holds
// (ConstraintHit.Artifact): the signature, the public key or the ciphertext.
// When the kind is unknown, or the profile has no artifact of that kind, the
// largest artifact of the algorithm is assumed (see LargestArtifact). Picking
// the signature unconditionally under-reported algorithms whose public key is
// the larger artifact (ML-KEM public keys exceed their ciphertexts).
//
// The projected value is then passed through CalculateEncodedSize with the
// constraint's Encoding field. If the encoded size exceeds the effective limit
// (ConstraintHit.EffectiveMax, or ConstraintHit.MaxBytes when EffectiveMax is
// zero), a non-nil ConstraintViolation is returned. Otherwise nil is returned.
func Check(profile AlgorithmSizeProfile, constraint impact.ConstraintHit) *impact.ConstraintViolation {
	projected := ArtifactSize(profile, constraint.Artifact)

	projected = CalculateEncodedSize(projected, constraint.Encoding)

	effectiveMax := constraint.EffectiveMax
	if effectiveMax == 0 {
		effectiveMax = constraint.MaxBytes
	}

	if projected > effectiveMax {
		return &impact.ConstraintViolation{
			ConstraintHit:  constraint,
			Algorithm:      "",
			ProjectedBytes: projected,
			Overflow:       projected - effectiveMax,
		}
	}
	return nil
}

// ArtifactSize returns the byte size of the named artifact kind
// (impact.ArtifactSignature, ArtifactPublicKey, ArtifactCiphertext). For an
// unknown kind, or one the profile does not have, it returns LargestArtifact.
func ArtifactSize(p AlgorithmSizeProfile, kind string) int {
	var n int
	switch kind {
	case impact.ArtifactSignature:
		n = p.SignatureBytes
	case impact.ArtifactPublicKey:
		n = p.PublicKeyBytes
	case impact.ArtifactCiphertext:
		n = p.CiphertextBytes
	}
	if n > 0 {
		return n
	}
	return LargestArtifact(p)
}

// LargestArtifact returns the largest value an application stores or sends
// for the algorithm: the maximum of public key, signature and ciphertext, or
// the key / digest width for symmetric ciphers and hashes. Private keys and
// shared secrets are excluded because they are not the artifacts that flow
// into buffers, columns and protocol messages.
func LargestArtifact(p AlgorithmSizeProfile) int {
	n := p.PublicKeyBytes
	for _, v := range []int{p.SignatureBytes, p.CiphertextBytes, p.SymmetricKeyBytes, p.DigestBytes} {
		if v > n {
			n = v
		}
	}
	return n
}
