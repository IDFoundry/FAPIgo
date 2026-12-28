package keys

import (
	"context"
	"crypto"

	fapi "go.idfoundry.dev/fapigo"
)

// VerificationPurpose is a closed set of reasons a client's verification
// key might be resolved, so an implementation can return different keys
// (or apply different trust policy) for different uses of the same
// client's key material.
type VerificationPurpose uint8

const (
	_ VerificationPurpose = iota

	// ClientAssertionVerification resolves a key to verify a
	// private_key_jwt client assertion.
	ClientAssertionVerification

	// RequestObjectVerification resolves a key to verify a signed
	// request object.
	RequestObjectVerification

	// BackchannelAuthenticationRequestVerification resolves a key to
	// verify a client's signed CIBA backchannel authentication request
	// (FAPI-CIBA mandates this always be signed, unlike PAR's request
	// object, which is signed only under some profiles).
	BackchannelAuthenticationRequestVerification
)

// ClientKeyRequest describes which of a client's verification keys is
// needed. KeyID and Algorithm come from the unverified header of the
// assertion or request object being checked — see, for example,
// clientassertion.Assertion.KeyID, which is documented as safe to use
// only as a lookup key, never as something to trust.
type ClientKeyRequest struct {
	ClientID  fapi.ClientID
	Purpose   VerificationPurpose
	Algorithm fapi.SignatureAlgorithm
	KeyID     string // "" if the token carried no kid
}

// VerificationKey is one candidate verification key for a client. It
// deliberately holds a crypto.PublicKey rather than any JOSE-specific
// type, so an external implementation of ClientKeySource never needs to
// depend on this module's internal JWK representation.
type VerificationKey struct {
	// KeyID is the key's "kid". A request naming no kid matches any
	// key of its algorithm; one naming a kid matches a key whose KeyID
	// is that kid. A client's key with no KeyID (given to
	// NewStaticClientKeys without one, or with no "kid" in the client's
	// JWK Set) also matches a request naming its RFC 7638 JWK
	// thumbprint, the kid NewKeyManagerFromSigners and SignerSpec derive
	// for a key given without one, and no other kid. Every
	// ClientKeySource this module provides matches that way, and the
	// server applies the same rule to the keys any ClientKeySource
	// returns, so one of your own should return a key with no KeyID for
	// a request naming its thumbprint. An attester's key
	// (AttesterKeySource) matches a kid only by its KeyID.
	KeyID string

	// Algorithm is the algorithm the key verifies. A request's
	// Algorithm is matched by a key for that algorithm, except that
	// fapi.EdDSA and fapi.Ed25519 — two names for pure EdDSA with an
	// Ed25519 key — match each other: a client's Ed25519 key published
	// as "EdDSA", or with no "alg", answers a request for Ed25519, and
	// one published as "Ed25519" a request for EdDSA. Every
	// ClientKeySource this module provides matches that way, and the
	// server chooses among the keys any source returns by the same
	// rule, so one of your own may return either. Which of the two a
	// token may be signed with is still the server's and the client's
	// registration's choice, made before any key is looked up.
	Algorithm fapi.SignatureAlgorithm

	PublicKey crypto.PublicKey
}

// VerificationKeySet is the set of keys ResolveVerificationKeys
// returned. Ordinarily this holds exactly one key (selected by KeyID),
// but an implementation may return more than one when a client is
// mid-rotation.
type VerificationKeySet struct {
	Keys []VerificationKey
}

// ClientKeySource resolves a registered client's verification keys.
// Implementations should prefer administratively pre-resolved or
// registered keys over a live JWKS fetch in the request-handling path;
// see the package doc comment for the protections a live fetch must
// apply if one is unavoidable.
//
// The server verifies a client's assertion or signed request with
// whatever key this returns for the ClientID the token names, so an
// implementation must only ever return that client's own keys: a kid
// is a lookup key within one client's set, never across clients, and
// an unknown client is an error, not a fallback set. StaticClientKeys
// and ClientJWKSSource are this package's production implementations;
// keystest.TestClientKeySourceContract checks another implementation keeps the
// same per-client isolation.
//
// The server answers an error from ResolveVerificationKeys as the
// client's: no usable key. A source that couldn't answer at all, such
// as one reading the server's own database while it's unreachable,
// wraps storage.ErrStoreUnavailable to say so, and the server answers
// 500 server_error instead. A failed jwks_uri fetch doesn't: the
// client keeps that endpoint.
type ClientKeySource interface {
	ResolveVerificationKeys(ctx context.Context, req ClientKeyRequest) (VerificationKeySet, error)
}
