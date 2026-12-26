package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"math/big"

	fapi "go.idfoundry.dev/fapigo"
)

// ecdsaParams is what one ECDSA JWS algorithm fixes (RFC 7518 §3.4): its
// curve, the hash its signing input is digested with, and the byte width
// of each of R and S in the signature, which JWS encodes as their
// fixed-width concatenation rather than the ASN.1 DER form a
// crypto.Signer returns.
type ecdsaParams struct {
	alg       fapi.SignatureAlgorithm
	curve     elliptic.Curve
	hash      crypto.Hash
	coordSize int
}

// ecdsaParamsFor returns alg's ecdsaParams, and false for an algorithm
// that isn't ECDSA.
func ecdsaParamsFor(alg fapi.SignatureAlgorithm) (ecdsaParams, bool) {
	switch alg {
	case fapi.ES256:
		return ecdsaParams{alg: alg, curve: elliptic.P256(), hash: crypto.SHA256, coordSize: 32}, true
	case fapi.ES384:
		return ecdsaParams{alg: alg, curve: elliptic.P384(), hash: crypto.SHA384, coordSize: 48}, true
	case fapi.ES512:
		// P-521's 521-bit values take 66 bytes each.
		return ecdsaParams{alg: alg, curve: elliptic.P521(), hash: crypto.SHA512, coordSize: 66}, true
	default:
		return ecdsaParams{}, false
	}
}

// digest returns p's hash of signingInput.
func (p ecdsaParams) digest(signingInput []byte) []byte {
	h := p.hash.New()
	h.Write(signingInput)
	return h.Sum(nil)
}

func signECDSA(signer crypto.Signer, p ecdsaParams, digest []byte) ([]byte, error) {
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("jose: %v signer must use an ECDSA key, got %T", p.alg, signer.Public())
	}
	if pub.Curve != p.curve {
		return nil, fmt.Errorf("jose: %v requires curve %s", p.alg, p.curve.Params().Name)
	}

	// The hash goes in as the signer's options: Go's ecdsa.PrivateKey
	// refuses a digest whose length doesn't match it, and a KMS-backed
	// signer chooses its signing mechanism by it.
	der, err := signer.Sign(rand.Reader, digest, p.hash)
	if err != nil {
		return nil, fmt.Errorf("jose: ecdsa sign: %w", err)
	}
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &parsed)
	if err != nil {
		return nil, fmt.Errorf("jose: decode ecdsa signature: %w", err)
	}
	// The signer is the embedder's (a KMS, an HSM): refuse what no valid
	// ECDSA signature can be, rather than panic in FillBytes on an
	// oversized value or issue a token whose signature can't verify.
	if len(rest) != 0 {
		return nil, fmt.Errorf("jose: decode ecdsa signature: trailing data")
	}
	n := pub.Curve.Params().N
	for _, v := range [...]*big.Int{parsed.R, parsed.S} {
		if v == nil || v.Sign() <= 0 || v.Cmp(n) >= 0 {
			return nil, fmt.Errorf("jose: ecdsa signer returned a signature value out of range")
		}
	}

	out := make([]byte, 2*p.coordSize)
	parsed.R.FillBytes(out[:p.coordSize])
	parsed.S.FillBytes(out[p.coordSize:])
	return out, nil
}

// verifyECDSA checks sig, a fixed-width R||S signature under p, over
// digest. A signature of any other length is refused, a short one
// included: RFC 7518 §3.4 requires each value at the curve's full width.
func verifyECDSA(pubKey crypto.PublicKey, p ecdsaParams, digest, sig []byte) error {
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: %v requires an ECDSA public key, got %T", ErrInvalidSignature, p.alg, pubKey)
	}
	// ecdsa.Verify panics on a key without its coordinates.
	if pub == nil || pub.X == nil || pub.Y == nil {
		return fmt.Errorf("%w: %v requires an ECDSA public key, got an empty one", ErrInvalidSignature, p.alg)
	}
	if pub.Curve != p.curve {
		return fmt.Errorf("%w: %v requires curve %s", ErrInvalidSignature, p.alg, p.curve.Params().Name)
	}
	if len(sig) != 2*p.coordSize {
		return fmt.Errorf("%w: malformed %v signature length %d", ErrInvalidSignature, p.alg, len(sig))
	}
	r := new(big.Int).SetBytes(sig[:p.coordSize])
	s := new(big.Int).SetBytes(sig[p.coordSize:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return ErrInvalidSignature
	}
	return nil
}
