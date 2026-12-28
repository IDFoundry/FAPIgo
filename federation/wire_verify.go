package federation

import (
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/timeutil"
)

// parsedStatement is a parsed, but not yet signature-verified, Entity
// Statement. Its accessors are untrusted lookup keys only — exactly
// internal/requestobject.Object's own contract — never a basis for a
// trust decision until Verify succeeds. In particular, ClaimedAuthorityHints
// exists specifically so the Resolver can decide which superior's
// Entity Configuration to fetch
// next before it has any reason yet to trust this statement's claims —
// the superior's own signature on the resulting Subordinate Statement
// is what actually establishes the hint was honest.
type parsedStatement struct {
	compact jose.Compact
	claims  statementClaims
}

// parseStatement parses an Entity Statement without verifying its signature. It
// refuses every statement OpenID Federation 1.0 §3.2's syntactic steps
// reject: besides the required claims, a claim the statement's kind
// may not carry, aud or trust_anchor (Explicit Registration only), an
// empty authority_hints, trust_anchor_hints or metadata_policy_crit,
// metadata that isn't an object of objects or uses null, a
// source_endpoint that isn't an https URL, an object anywhere in its
// claims that repeats a member name, and a trust_chain or
// peer_trust_chain header (§4.3, §4.4). Though §3.2 doesn't require
// it, parseStatement also refuses an object holding two member names that
// differ only in case, which encoding/json would read as one member.
func parseStatement(token string) (parsedStatement, error) {
	compact, err := jose.ParseCompact(token)
	if err != nil {
		return parsedStatement{}, fmt.Errorf("federation: %w", err)
	}
	if !jose.TypeIs(compact.Header.Type, jwtType) {
		return parsedStatement{}, errWrongType
	}
	if compact.Header.KeyID == "" {
		return parsedStatement{}, errMissingKeyID
	}
	if err := refuseForbiddenHeaders(token); err != nil {
		return parsedStatement{}, err
	}
	if err := refuseDuplicateMembers(compact.Payload); err != nil {
		return parsedStatement{}, err
	}
	claims, err := parseClaims(compact.Payload)
	if err != nil {
		return parsedStatement{}, err
	}
	return parsedStatement{compact: compact, claims: claims}, nil
}

// KeyID returns the statement header's "kid" — never empty, since parseStatement
// rejects a statement without one.
// Untrusted until Verify succeeds; use only to select which of the
// issuer's published keys to verify against.
func (s parsedStatement) KeyID() string { return s.compact.Header.KeyID }

// Algorithm returns the algorithm the statement header claims to use.
// Untrusted until Verify succeeds — a caller must still supply the
// algorithm it expects via statementVerifyPolicy rather than trusting this
// value, exactly as jose.Compact.Verify requires.
func (s parsedStatement) Algorithm() fapi.SignatureAlgorithm { return s.compact.Header.Algorithm }

// ClaimedIssuer returns the statement's unverified "iss" claim, for use
// as a lookup key only (e.g. which entity's published keys to resolve
// candidates from).
func (s parsedStatement) ClaimedIssuer() string { return s.claims.Issuer }

// ClaimedSubject returns the statement's unverified "sub" claim, for
// use as a lookup key only.
func (s parsedStatement) ClaimedSubject() string { return s.claims.Subject }

// ClaimedAuthorityHints returns the statement's unverified
// "authority_hints" claim, for use as a lookup key only — see
// parsedStatement's own doc comment for why this is safe to act on before
// Verify succeeds.
func (s parsedStatement) ClaimedAuthorityHints() []string { return s.claims.AuthorityHints }

// ClaimedJWKS returns the statement's unverified "jwks" claim, for use
// as a candidate public key source only. This is what makes
// self-verification possible at all: an Entity Configuration's own
// signature can only ever be checked against a key the statement
// itself claims to hold (OpenID Federation 1.0 §10.2's own "For ES[0],
// verify that its signature validates with a public key in
// ES[0]['jwks']") — there is no other source for that key before
// Verify has run. That's sound only because Verify still performs the
// actual cryptographic check against whichever candidate key a caller
// selects from this; nothing is trusted merely because a statement
// claims to hold it, exactly as DPoP's own embedded "jwk" header
// (internal/dpop) is used the same way, for the same reason. A caller
// resolving trust — a Resolver, most notably — additionally
// cross-checks that this self-claimed key set agrees with what an
// independent source already vouches for (a superior's own Subordinate
// Statement, or a pre-configured Trust Anchor key) before treating the
// statement as trusted.
func (s parsedStatement) ClaimedJWKS() json.RawMessage { return s.claims.JWKS }

// ClaimedMetadataPolicy returns the statement's unverified
// "metadata_policy"/"metadata_policy_crit" claims. Safe to read before
// Verify succeeds for the same reason every other Claimed* accessor
// is: a caller resolving a multi-hop Trust Chain (a Resolver,
// most notably) reads this from a Subordinate Statement whose own
// signature is verified one loop iteration later — by the time the
// value is actually merged and applied, the whole chain (this statement
// included) has already been cryptographically verified; nothing here
// is used, on its own, as a basis for trust before that happens.
func (s parsedStatement) ClaimedMetadataPolicy() (MetadataPolicy, []string) {
	return s.claims.MetadataPolicy, s.claims.MetadataPolicyCritical
}

// ClaimedMetadata returns the statement's unverified "metadata" claim,
// nil if absent. In a Subordinate Statement it is the Immediate
// Superior's own values for its subject's metadata (OpenID Federation
// 1.0 §3.1.1). Safe to read before Verify succeeds for the reason
// ClaimedMetadataPolicy's own doc comment gives.
func (s parsedStatement) ClaimedMetadata() map[string]json.RawMessage {
	return s.claims.Metadata
}

// ClaimedConstraints returns the statement's unverified "constraints"
// claim (OpenID Federation 1.0 §6.2), nil if absent. Safe to read
// before Verify succeeds for the exact reason ClaimedMetadataPolicy's
// own doc comment gives — a caller resolving a multi-hop Trust Chain
// reads this from a Subordinate Statement whose own signature is
// verified one loop iteration later, and only acts on the value once
// the whole chain has already been cryptographically verified.
func (s parsedStatement) ClaimedConstraints() *Constraints {
	return s.claims.Constraints
}

// statementVerifyPolicy is the set of checks Verify enforces against a
// Statement.
type statementVerifyPolicy struct {
	// ExpectedIssuer is the entity the caller is trying to authenticate
	// as having issued this statement — the statement's iss claim must
	// equal it exactly. For an Entity Configuration this is the
	// entity's own identifier; for a Subordinate Statement it's whichever
	// superior's federation_fetch_endpoint (or federation_list_endpoint)
	// this statement was fetched from.
	ExpectedIssuer string

	// ExpectedSubject is the entity this statement is expected to be
	// about — the statement's sub claim must equal it exactly. Equal to
	// ExpectedIssuer for an Entity Configuration.
	ExpectedSubject string

	// Algorithm is the algorithm ExpectedIssuer is registered or
	// discovered to sign with. The statement header's algorithm must
	// equal it exactly — this is what prevents algorithm-confusion
	// attacks, so it must come from the issuer's own published jwks
	// (via its kid), never trusted from the statement itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate iat/exp against.
	Now time.Time

	// MaxLifetime bounds how far in the future (relative to Now) the
	// statement's exp claim may be. Required — there is no implicit
	// default.
	MaxLifetime time.Duration

	// MaxClockSkew bounds how far in the future (relative to Now) an
	// iat claim may be, and extends how long past exp a statement is
	// still accepted. Zero means no tolerance.
	MaxClockSkew time.Duration
}

// Verify checks s's signature against pub and its claims against
// policy, returning the statement's now-trusted statementClaims.
func (s parsedStatement) Verify(pub crypto.PublicKey, policy statementVerifyPolicy) (statementClaims, error) {
	if policy.ExpectedIssuer == "" {
		return statementClaims{}, fmt.Errorf("federation: ExpectedIssuer is empty")
	}
	if policy.ExpectedSubject == "" {
		return statementClaims{}, fmt.Errorf("federation: ExpectedSubject is empty")
	}
	if policy.Now.IsZero() {
		return statementClaims{}, fmt.Errorf("federation: Now is zero")
	}
	if policy.MaxLifetime <= 0 {
		return statementClaims{}, fmt.Errorf("federation: MaxLifetime must be positive")
	}

	if err := s.compact.Verify(pub, policy.Algorithm); err != nil {
		return statementClaims{}, fmt.Errorf("federation: %w", err)
	}
	c := s.claims

	if c.Issuer != policy.ExpectedIssuer {
		return statementClaims{}, errIssuerMismatch
	}
	if c.Subject != policy.ExpectedSubject {
		return statementClaims{}, errSubjectMismatch
	}

	if policy.Now.After(c.ExpiresAt.Add(policy.MaxClockSkew)) {
		return statementClaims{}, errExpired
	}
	if c.ExpiresAt.Sub(policy.Now) > timeutil.SaturatingAdd(policy.MaxLifetime, policy.MaxClockSkew) {
		return statementClaims{}, errLifetimeExceeded
	}
	if policy.Now.Before(c.IssuedAt.Add(-policy.MaxClockSkew)) {
		return statementClaims{}, errNotYetValid
	}

	return c, nil
}
