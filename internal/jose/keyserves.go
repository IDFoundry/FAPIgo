package jose

import fapi "go.idfoundry.dev/fapigo"

// KeyServes reports whether a key published or registered for keyAlg
// (a JWK's "alg", the algorithm inferred for a JWK without one, or a
// key source's VerificationKey.Algorithm) is a candidate for verifying
// a token signed with tokenAlg: when the two are the same algorithm, or
// when both are names for pure Ed25519 — fapi.EdDSA (RFC 8037) and
// fapi.Ed25519 (RFC 9864) — since those take the same key type and
// verify the same way. An Ed25519 key published as "EdDSA", or with no
// "alg" (which ParseJWKSet reads as EdDSA), so serves an Ed25519 token
// too, and one published as "Ed25519" an EdDSA token.
//
// It only chooses candidate keys. Whether tokenAlg is permitted at all
// is policy, checked on the token's own algorithm against the caller's
// allow-list before any key is chosen, and there EdDSA and Ed25519 are
// distinct: allowing one doesn't allow the other.
func KeyServes(keyAlg, tokenAlg fapi.SignatureAlgorithm) bool {
	if keyAlg == tokenAlg {
		return true
	}
	return isEd25519Name(keyAlg) && isEd25519Name(tokenAlg)
}

// isEd25519Name reports whether alg is one of the two names for pure
// EdDSA with an Ed25519 key.
func isEd25519Name(alg fapi.SignatureAlgorithm) bool {
	return alg == fapi.EdDSA || alg == fapi.Ed25519
}
