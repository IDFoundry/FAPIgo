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

// The wire-level primitives (wire_*.go) under the names the tests of
// package federation_test build and read JWTs with: a statement, Trust
// Mark or response no issuer would sign, and one parsed and verified
// without a Resolver.
type (
	CreateHistoricalKeysResponseParams  = createHistoricalKeysResponseParams
	CreateParams                        = createStatementParams
	CreateResolveResponseParams         = createResolveResponseParams
	CreateTrustMarkDelegationParams     = createTrustMarkDelegationParams
	CreateTrustMarkParams               = createTrustMarkParams
	CreateTrustMarkStatusResponseParams = createTrustMarkStatusResponseParams
	HistoricalKeysVerifyPolicy          = historicalKeysVerifyPolicy
	ResolveResponseVerifyPolicy         = resolveResponseVerifyPolicy
	TrustMarkDelegationVerifyPolicy     = trustMarkDelegationVerifyPolicy
	TrustMarkStatusResponseVerifyPolicy = trustMarkStatusResponseVerifyPolicy
	TrustMarkVerifyPolicy               = trustMarkVerifyPolicy
	VerifyPolicy                        = statementVerifyPolicy
)

var (
	Create                        = createStatement
	CreateHistoricalKeysResponse  = createHistoricalKeysResponse
	CreateResolveResponse         = createResolveResponse
	CreateTrustMark               = createTrustMark
	CreateTrustMarkDelegation     = createTrustMarkDelegation
	CreateTrustMarkStatusResponse = createTrustMarkStatusResponse
	CreateUncheckedForTesting     = createStatementUncheckedForTesting
	Parse                         = parseStatement
	ParseHistoricalKeysResponse   = parseHistoricalKeysResponse
	ParseResolveResponse          = parseResolveResponse
	ParseTrustMark                = parseTrustMark
	ParseTrustMarkDelegation      = parseTrustMarkDelegation
	ParseTrustMarkStatusResponse  = parseTrustMarkStatusResponse
	ValidatePolicy                = validateMetadataPolicy
)

var (
	ErrMalformedClaims               = errMalformedClaims
	ErrMissingKeyID                  = errMissingKeyID
	ErrTrustMarkStatusResponseTooOld = errTrustMarkStatusResponseTooOld
)
