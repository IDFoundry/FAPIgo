package server

import (
	"context"
	"errors"
	"time"
)

// RevocationSink lets this server revoke an access token it already
// issued — used when a reused authorization code is detected (RFC 6749
// §4.1.2: "the authorization server SHOULD revoke (when possible) all
// tokens previously issued based on that authorization code").
// Dependencies.Revocation has no default: pass a real implementation,
// or NoRevocation{} to explicitly decline — see NoRevocation's own doc
// comment for why declining must be a visible choice, not a silent one.
//
// It is read as well as written: this server checks a grant before it
// redeems the grant's code or refresh token, so revoking the grant ends
// everything issued from it, tokens a racing request is issuing at that
// moment included. storage.RevocationStore is the same two methods, and
// memstore's and sqlstore's stores are ones; one shared with the resource
// servers is their resource.RevocationChecker too.
type RevocationSink interface {
	// Revoke marks key as revoked. An access token is revoked under
	// "access-token:", the length of the server's issuer in bytes, ":",
	// the issuer, then the token's own key: a JWT's jti claim when the
	// active AccessTokenIssuer is JWTAccessTokens, an opaque token's own
	// hash when it's OpaqueAccessTokens. Opaque from this interface's
	// point of view. expiresAt is a conservative upper
	// bound on the access token's own expiry (the server no longer has
	// the token's real exp claim at this point in the flow) — a
	// backend with native per-key TTL support (Redis EXPIRE, a
	// DynamoDB TTL attribute, a SQL row swept on a schedule) can use it
	// to self-expire the record: once the token's own expiry would make
	// it invalid anyway, nothing depends on the revocation record
	// still existing. A backend without TTL support can ignore it —
	// storage/memstore.RevocationStore, this module's own reference
	// implementation, does exactly that; see its doc comment for why.
	// A backend that does use a TTL must keep the record until at
	// least expiresAt (a TTL of time.Until(expiresAt), rounded up),
	// never a fixed TTL that could be shorter: see
	// storage.RevocationStore.
	//
	// The same store also records revoked grants, under keys of their
	// own: "grant:", the grant ID, "@" and the server's issuer
	// (RevokeGrant), and "code-grant:", an ID the server derives from an
	// authorization code or CIBA request, "@" and the issuer, when that
	// code is reused, or when a refresh token issued from it is revoked
	// (RevokeToken, RevokeListedGrant, RevokeSubjectGrants). For either
	// kind, expiresAt is at least 400 days on, or when nothing issued
	// from the grant can still be used if that's later, so the store
	// keeps one such record for each revoked grant, reused code and
	// revoked refresh token's code or CIBA grant at least that long
	// (RevokeGrant says why). Keys must be compared exactly, and a key
	// kept revoked until at least its expiresAt: run
	// storage.TestRevocationStoreContract against an implementation.
	Revoke(ctx context.Context, key string, expiresAt time.Time) error

	// IsRevoked reports whether key, exactly as given to Revoke, has been
	// revoked. An error means the answer isn't known: the server refuses
	// the request with server_error rather than redeem a grant that may
	// be revoked.
	IsRevoked(ctx context.Context, key string) (bool, error)
}

// NoRevocation is an explicit no-op RevocationSink for a deployment
// that has decided not to support access-token revocation. There is no
// implicit default here (see Dependencies: "no
// silently-installed in-memory store") — New
// rejects a nil Dependencies.Revocation the same way it rejects a nil
// Grants or Clock. NoRevocation exists so declining is a conscious,
// visible line of code (Revocation: server.NoRevocation{}) instead of
// an easily-forgotten omission — the whole point of making this field
// required rather than silently skippable.
//
// Without revocation, nothing ends an access token before it expires:
// a reused authorization code revokes the refresh token it issued but
// not its access tokens, RevokeGrant refuses, and RevokeToken removes
// the refresh token but leaves the access tokens issued from it
// working. A leaked access token stays usable for its whole lifetime.
// AssuranceProduction accepts NoRevocation only with a
// Limits.AccessTokenLifetime of at most 15 minutes, as
// resource.NoRevocationUntilExpiry holds a resource server to
// (RecommendedLimits' is 10). It doesn't cap Limits.RefreshTokenLifetime,
// nor how long a client attestation may live, so keep those short too.
type NoRevocation struct{}

// Revoke implements RevocationSink by doing nothing.
func (NoRevocation) Revoke(context.Context, string, time.Time) error { return nil }

// IsRevoked implements RevocationSink by failing: nothing records a
// revocation, so none can be ruled out. This server never calls it, since
// it issues nothing that depends on a revocation with NoRevocation. It
// fails for a type that embeds NoRevocation without an IsRevoked of its
// own, and for a resource server given this in place of
// resource.NoRevocationUntilExpiry.
func (NoRevocation) IsRevoked(context.Context, string) (bool, error) {
	return false, errors.New("server: NoRevocation records no revocations, so it can't say whether anything is revoked")
}
