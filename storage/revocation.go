package storage

import (
	"context"
	"time"

	"go.idfoundry.dev/fapigo/internal/grantrevocation"
)

// RevocationStore records what has been revoked: access tokens and
// grants. The authorization server writes to it and reads it
// (server.Dependencies.Revocation): it checks a grant before it redeems
// the grant's code or refresh token, so revoking the grant ends
// everything issued from it, tokens a racing request is issuing at that
// moment included. A resource server reads it (it is a
// resource.RevocationChecker), typically from the one instance they
// share. memstore's and sqlstore's stores are ones.
//
// Revoke records key as revoked until at least expiresAt; IsRevoked
// reports true for it until then. Keys are opaque and compared exactly:
// an access token's key (AccessTokenRevocationKey), a revoked grant's
// ("grant:", the grant ID, "@" and the issuer), and a reused code's grant
// ("code-grant:", its ID, "@" and the issuer) share the store, and each
// must answer only for itself. Revoking a key again is not an error and
// leaves it revoked at least until the later expiresAt. A store may
// forget a key once its expiresAt has passed.
//
// With a backend's own per-key TTL, set the TTL from the record's
// expiry, never a fixed value: for Redis, SET key 1 PXAT with expiresAt
// in Unix milliseconds, or PX with time.Until(expiresAt) rounded up (and
// at least 1); on a key already revoked, keep the later expiry. A fixed
// TTL shorter than some expiresAt — a lifetime limit raised later, say —
// forgets those revocations early, and no contract test can tell: the
// record is gone only after the test has finished checking it.
type RevocationStore interface {
	// Revoke marks key as revoked. An access token is revoked under
	// "access-token:", the length of the server's issuer in bytes, ":",
	// the issuer, then the token's own key: a JWT's jti claim when the
	// server's AccessTokenIssuer is server.JWTAccessTokens, an opaque
	// token's own hash when it's server.OpaqueAccessTokens. Opaque from
	// this interface's point of view. expiresAt is a conservative upper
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
	// never a fixed TTL that could be shorter, as above.
	//
	// The same store also records revoked grants, under keys of their
	// own: "grant:", the grant ID, "@" and the server's issuer
	// (server.Server.RevokeGrant), and "code-grant:", an ID the server
	// derives from an authorization code or CIBA request, "@" and the
	// issuer, when that code is reused, or when a refresh token issued
	// from it is revoked (RevokeToken, RevokeListedGrant,
	// RevokeSubjectGrants). For either kind, expiresAt is at least 400
	// days on, or when nothing issued from the grant can still be used
	// if that's later, so the store keeps one such record for each
	// revoked grant, reused code and revoked refresh token's code or
	// CIBA grant at least that long (RevokeGrant says why). Keys must be
	// compared exactly, and a key kept revoked until at least its
	// expiresAt: run storagetest.TestRevocationStoreContract against an
	// implementation.
	Revoke(ctx context.Context, key string, expiresAt time.Time) error

	// IsRevoked reports whether key, exactly as given to Revoke, has been
	// revoked. An error means the answer isn't known: the server refuses
	// the request with server_error rather than redeem a grant that may
	// be revoked, and a resource server refuses the token.
	IsRevoked(ctx context.Context, key string) (bool, error)
}

// AccessTokenRevocationKey is the key one access token issuer issued is
// revoked under, in the store server.Dependencies.Revocation and
// resource.Dependencies.Revocation share. key is the token's own: what
// server.AccessTokenIssuer returned with it, and what
// resource.AuthorizationContext.Key reports. For JWTAccessTokens it is
// the token's jti claim.
//
// The server revokes a token for you when it should. Use this to revoke
// one yourself, or in a resource.RevocationChecker over a list of your
// own. To end everything issued from a grant, use
// server.Server.RevokeGrant instead.
func AccessTokenRevocationKey(issuer, key string) string {
	return grantrevocation.AccessTokenKey(issuer, key)
}

// RevocationBatchChecker is an optional interface a revocation store
// (the server's Dependencies.Revocation, the resource server's
// resource.RevocationChecker) may implement to answer several IsRevoked
// questions in one round trip. The server and resource.Verifier each
// check up to three keys per request — an access token's own key, its
// grant's key and its code grant's key — and use IsAnyRevoked, when the
// store has it, instead of one IsRevoked call per key. A store without it
// gets exactly those IsRevoked calls.
//
// IsAnyRevoked reports whether any of keys has been revoked: the same
// answer as calling IsRevoked for each key and returning true on the
// first that is. An empty keys is false, nil. Keys are compared exactly,
// as IsRevoked compares them. An error means the answer isn't known, as
// for IsRevoked: the caller fails closed. Callers pass a few keys (at
// most three today); a store may refuse an unreasonably long keys with an
// error. storagetest.TestRevocationStoreContract checks a store that implements it
// against IsRevoked.
//
// The server and resource.Verifier find IsAnyRevoked by type assertion,
// and then don't call IsRevoked at all. A wrapper that embeds a store
// implementing it inherits IsAnyRevoked through Go's method promotion,
// so a wrapper overriding IsRevoked (a cache tier, tenant prefixing, a
// fallback) is bypassed: the server asks the inner store, and a key the
// wrapper's IsRevoked reports revoked is accepted. A wrapper that
// overrides IsRevoked must also override IsAnyRevoked, or hold the
// inner store in a field of the plain RevocationStore (or
// resource.RevocationChecker) type, so nothing is promoted.
// storagetest.TestRevocationStoreContract run against the wrapper catches the
// mismatch whenever IsAnyRevoked's answers disagree with the override's.
type RevocationBatchChecker interface {
	IsAnyRevoked(ctx context.Context, keys []string) (bool, error)
}
