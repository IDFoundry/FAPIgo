package federation

import (
	"encoding/json"
	"time"
)

// ResolvedEntityFields is what a test's own ResolvedEntity holds: see
// NewResolvedEntityForTest.
type ResolvedEntityFields struct {
	EntityID         string
	TrustAnchor      string
	Chain            []string
	Metadata         map[string]json.RawMessage
	ExpiresAt        time.Time
	JWKS             json.RawMessage
	TrustMarks       []RawTrustMark
	TrustMarkOwners  map[string]TrustMarkOwner
	TrustMarkIssuers map[string][]string
	Tokens           []string
}

// NewResolvedEntityForTest returns a ResolvedEntity holding f, which no
// Resolver verified, for tests in package federation_test of what a
// ResolvedEntity is handed to. Nothing outside this package's tests can
// build one.
func NewResolvedEntityForTest(f ResolvedEntityFields) ResolvedEntity {
	return ResolvedEntity{
		entityID: f.EntityID, trustAnchor: f.TrustAnchor, chain: f.Chain, metadata: f.Metadata,
		expiresAt: f.ExpiresAt, jwks: f.JWKS, trustMarks: f.TrustMarks,
		trustMarkOwners: f.TrustMarkOwners, trustMarkIssuers: f.TrustMarkIssuers, tokens: f.Tokens,
	}
}

// WithMetadataForTest returns e with its Resolved Metadata replaced, for
// tests in package federation_test.
func WithMetadataForTest(e ResolvedEntity, metadata map[string]json.RawMessage) ResolvedEntity {
	e.metadata = metadata
	return e
}
