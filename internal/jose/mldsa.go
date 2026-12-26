package jose

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"sync"

	fapi "go.idfoundry.dev/fapigo"
)

// mldsaParams is the FIPS 204 parameter set of each ML-DSA algorithm
// this package implements.
func mldsaParams(alg fapi.SignatureAlgorithm) (mldsa.Parameters, bool) {
	switch alg {
	case fapi.MLDSA65:
		return mldsa.MLDSA65(), true
	case fapi.MLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// signMLDSA signs message, the JWS Signing Input itself, with pure
// ML-DSA under p: RFC 9964 §5 uses FIPS 204's ML-DSA.Sign with an empty
// context string, and no pre-hashing (HashML-DSA isn't defined for
// JOSE). The signature is the FIPS 204 encoding, already the JWS wire
// format.
func signMLDSA(signer crypto.Signer, p mldsa.Parameters, message []byte) ([]byte, error) {
	pub, ok := signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("jose: %s signer must use an ML-DSA key, got %T", p, signer.Public())
	}
	if pub.Parameters() != p {
		return nil, fmt.Errorf("jose: %s signer holds an %s key", p, pub.Parameters())
	}
	// crypto.Hash(0) has the signer sign message itself, with an empty
	// context, as an *mldsa.PrivateKey does for nil options.
	sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("jose: %s sign: %w", p, err)
	}
	// The signer is the embedder's (a KMS, an HSM): refuse what can't be
	// a signature under p rather than issue a token that won't verify.
	if len(sig) != p.SignatureSize() {
		return nil, fmt.Errorf("jose: %s signer returned a %d-byte signature, want %d", p, len(sig), p.SignatureSize())
	}
	return sig, nil
}

// verifyMLDSA checks sig, an ML-DSA signature under p, over message, the
// JWS Signing Input, with an empty context (RFC 9964 §5).
func verifyMLDSA(pubKey crypto.PublicKey, p mldsa.Parameters, message, sig []byte) error {
	pub, ok := pubKey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: %s requires an ML-DSA public key, got %T", ErrInvalidSignature, p, pubKey)
	}
	if pub == nil {
		return fmt.Errorf("%w: %s requires an ML-DSA public key, got an empty one", ErrInvalidSignature, p)
	}
	if pub.Parameters() != p {
		return fmt.Errorf("%w: %s requires an %s key, got %s", ErrInvalidSignature, p, p, pub.Parameters())
	}
	if len(sig) != p.SignatureSize() {
		return fmt.Errorf("%w: malformed %s signature length %d", ErrInvalidSignature, p, len(sig))
	}
	if err := mldsa.Verify(pub, message, sig, nil); err != nil {
		return ErrInvalidSignature
	}
	return nil
}

// CheckAlgorithmAvailable reports whether this build can verify and
// sign alg, by signing and verifying once with a fresh key the first
// time it's asked. Every algorithm but ML-DSA is always available.
// crypto/mldsa refuses every operation when the build selects version
// v1.0.0 of the Go Cryptographic Module (GOFIPS140=v1.0.0), which
// predates ML-DSA, so a role accepting ML-DSA-65 or ML-DSA-87 calls this
// from New and fails at startup rather than on the first token.
func CheckAlgorithmAvailable(alg fapi.SignatureAlgorithm) error {
	switch alg {
	case fapi.MLDSA65:
		return mldsa65Available()
	case fapi.MLDSA87:
		return mldsa87Available()
	default:
		return nil
	}
}

// mldsa65Available and mldsa87Available are checkMLDSA's answers for
// ML-DSA-65 and ML-DSA-87, each worked out once.
var (
	mldsa65Available = sync.OnceValue(func() error { return checkMLDSA(mldsa.MLDSA65()) })
	mldsa87Available = sync.OnceValue(func() error { return checkMLDSA(mldsa.MLDSA87()) })
)

// checkMLDSA signs and verifies once under p with a fresh key.
func checkMLDSA(p mldsa.Parameters) error {
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		return fmt.Errorf("jose: %s is unavailable in this build (the FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA): %w", p, err)
	}
	message := []byte("fapigo ML-DSA availability check")
	sig, err := signMLDSA(key, p, message)
	if err != nil {
		return err
	}
	if err := verifyMLDSA(key.Public(), p, message, sig); err != nil {
		return fmt.Errorf("jose: %s is unavailable in this build: a fresh signature doesn't verify: %w", p, err)
	}
	return nil
}
