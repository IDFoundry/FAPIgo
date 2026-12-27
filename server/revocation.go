package server

import (
	"context"
	"errors"
	"time"
)

// NoRevocation is an explicit no-op storage.RevocationStore, as
// Dependencies.Revocation, for a deployment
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

// Revoke implements storage.RevocationStore by doing nothing.
func (NoRevocation) Revoke(context.Context, string, time.Time) error { return nil }

// IsRevoked implements storage.RevocationStore by failing: nothing records a
// revocation, so none can be ruled out. This server never calls it, since
// it issues nothing that depends on a revocation with NoRevocation. It
// fails for a type that embeds NoRevocation without an IsRevoked of its
// own, and for a resource server given this in place of
// resource.NoRevocationUntilExpiry.
func (NoRevocation) IsRevoked(context.Context, string) (bool, error) {
	return false, errors.New("server: NoRevocation records no revocations, so it can't say whether anything is revoked")
}
