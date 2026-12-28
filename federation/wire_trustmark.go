package federation

import (
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/numericdate"
)

// trustMarkJWTType is the JWS "typ" header value every Trust Mark JWT
// MUST carry (OpenID Federation 1.0 §7: "Trust Mark JWTs MUST be
// explicitly typed... The typ header parameter value MUST be
// trust-mark+jwt unless the trust framework in use defines a more
// specific media type value"). This package only recognizes the
// generic value: a framework-specific typ is out of scope.
const trustMarkJWTType = "trust-mark+jwt"

// parsedTrustMark is a parsed, but not yet signature-verified, Trust Mark
// JWT — the same "claims safe to read as lookup keys, never as a basis
// for trust until Verify succeeds" contract parsedStatement and
// internal/requestobject.Object already establish.
type parsedTrustMark struct {
	compact jose.Compact
	claims  TrustMarkClaims
}

// parseTrustMark parses token without verifying its signature.
func parseTrustMark(token string) (parsedTrustMark, error) {
	compact, err := jose.ParseCompact(token)
	if err != nil {
		return parsedTrustMark{}, fmt.Errorf("federation: %w", err)
	}
	if !jose.TypeIs(compact.Header.Type, trustMarkJWTType) {
		return parsedTrustMark{}, errTrustMarkWrongType
	}
	if compact.Header.KeyID == "" {
		// OpenID Federation 1.0 §7: Trust Mark JWTs "MUST include the kid
		// (Key ID) header parameter".
		return parsedTrustMark{}, errMissingKeyID
	}
	claims, err := parseTrustMarkClaims(compact.Payload)
	if err != nil {
		return parsedTrustMark{}, err
	}
	return parsedTrustMark{compact: compact, claims: claims}, nil
}

// KeyID returns the Trust Mark header's "kid" — never empty, since parsing refuses a JWT without one.
// Untrusted until Verify succeeds; use only to select which of the
// issuer's published keys to verify against.
func (tm parsedTrustMark) KeyID() string { return tm.compact.Header.KeyID }

// Algorithm returns the algorithm the Trust Mark header claims to use.
// Untrusted until Verify succeeds — a caller must still supply the
// algorithm it expects via trustMarkVerifyPolicy rather than trusting
// this value, exactly as jose.Compact.Verify requires.
func (tm parsedTrustMark) Algorithm() fapi.SignatureAlgorithm { return tm.compact.Header.Algorithm }

// ClaimedIssuer returns the Trust Mark's unverified "iss" claim — the
// Trust Mark Issuer whose own Trust Chain a caller (a Resolver,
// most notably) must independently resolve before this value can be
// used to select a key to verify against (OpenID Federation 1.0 §7's
// own "the trust in the Trust Mark Issuer comes before the trust in
// the trust mark").
func (tm parsedTrustMark) ClaimedIssuer() string { return tm.claims.Issuer }

// ClaimedSubject returns the Trust Mark's unverified "sub" claim, for
// use as a lookup key only.
func (tm parsedTrustMark) ClaimedSubject() string { return tm.claims.Subject }

// ClaimedTrustMarkType returns the Trust Mark's unverified
// "trust_mark_type" claim, for use as a lookup key only.
func (tm parsedTrustMark) ClaimedTrustMarkType() string { return tm.claims.TrustMarkType }

// ClaimedDelegation returns the Trust Mark's unverified "delegation"
// claim, or "" if absent — a Trust Mark Delegation JWT to parse with
// parseTrustMarkDelegation and validate once the caller knows (from the
// Trust Anchor's own "trust_mark_owners" claim) who this Trust Mark
// type's real owner is.
func (tm parsedTrustMark) ClaimedDelegation() string { return tm.claims.Delegation }

// trustMarkVerifyPolicy is the set of checks Verify enforces against a
// parsedTrustMark.
type trustMarkVerifyPolicy struct {
	// ExpectedSubject is the Entity Identifier of the Entity whose
	// Entity Configuration declared this Trust Mark — the Trust Mark's
	// sub claim must equal it exactly (OpenID Federation 1.0 §7.3 step
	// 4: "The Entity Identifier of the Entity whose Entity Configuration
	// contains the instance MUST match the value of the Claim sub").
	ExpectedSubject string

	// ExpectedTrustMarkType is the trust_mark_type the wrapper
	// RawTrustMark declared this instance under — the Trust Mark's own
	// trust_mark_type claim must equal it exactly (OpenID Federation
	// 1.0 §5's own cross-check between the two).
	ExpectedTrustMarkType string

	// Algorithm is the algorithm the Trust Mark Issuer is registered or
	// discovered to sign with. The Trust Mark header's algorithm must
	// equal it exactly — this is what prevents algorithm-confusion
	// attacks, so it must come from the issuer's own published jwks
	// (via its kid), never trusted from the Trust Mark itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate iat/exp against.
	Now time.Time

	// MaxClockSkew bounds how far in the future an iat claim may be, and
	// extends how long past exp a Trust Mark is still accepted. Zero
	// means no tolerance.
	MaxClockSkew time.Duration
}

// Verify checks tm's signature against pub and its claims against
// policy, returning the Trust Mark's now-trusted claims. It does not
// itself validate a "delegation" claim (OpenID Federation 1.0 §7.2) —
// that requires knowing, from the Trust Anchor's own
// "trust_mark_owners" claim, whether one is even required for this
// Trust Mark's own type, which is a caller concern (a
// Resolver, most notably); see ClaimedDelegation and
// TrustMarkDelegation.
func (tm parsedTrustMark) Verify(pub crypto.PublicKey, policy trustMarkVerifyPolicy) (TrustMarkClaims, error) {
	if policy.ExpectedSubject == "" {
		return TrustMarkClaims{}, fmt.Errorf("federation: ExpectedSubject is empty")
	}
	if policy.ExpectedTrustMarkType == "" {
		return TrustMarkClaims{}, fmt.Errorf("federation: ExpectedTrustMarkType is empty")
	}
	if policy.Now.IsZero() {
		return TrustMarkClaims{}, fmt.Errorf("federation: Now is zero")
	}

	if err := tm.compact.Verify(pub, policy.Algorithm); err != nil {
		return TrustMarkClaims{}, fmt.Errorf("federation: %w", err)
	}
	c := tm.claims

	if c.Subject != policy.ExpectedSubject {
		return TrustMarkClaims{}, errSubjectMismatch
	}
	if c.TrustMarkType != policy.ExpectedTrustMarkType {
		return TrustMarkClaims{}, errTrustMarkTypeMismatch
	}
	if policy.Now.Before(c.IssuedAt.Add(-policy.MaxClockSkew)) {
		return TrustMarkClaims{}, errTrustMarkNotYetValid
	}
	if !c.ExpiresAt.IsZero() && policy.Now.After(c.ExpiresAt.Add(policy.MaxClockSkew)) {
		return TrustMarkClaims{}, errTrustMarkExpired
	}

	return c, nil
}

func parseTrustMarkClaims(payload []byte) (TrustMarkClaims, error) {
	raw, err := decodeClaimsObject(payload)
	if err != nil {
		return TrustMarkClaims{}, err
	}

	iss, err := popRequiredString(raw, "iss")
	if err != nil {
		return TrustMarkClaims{}, err
	}
	sub, err := popRequiredString(raw, "sub")
	if err != nil {
		return TrustMarkClaims{}, err
	}
	trustMarkType, err := popRequiredString(raw, "trust_mark_type")
	if err != nil {
		return TrustMarkClaims{}, err
	}
	iat, err := popRequiredInt64(raw, "iat")
	if err != nil {
		return TrustMarkClaims{}, err
	}

	c := TrustMarkClaims{
		Issuer: iss, Subject: sub, TrustMarkType: trustMarkType,
		IssuedAt: time.Unix(iat, 0),
	}
	if expRaw, ok := raw["exp"]; ok {
		exp, err := numericdate.Parse(expRaw)
		if err != nil {
			return TrustMarkClaims{}, fmt.Errorf("%w: %q must be a NumericDate (a JSON number)", errMalformedClaims, "exp")
		}
		c.ExpiresAt = time.Unix(exp, 0)
	}
	if delegationRaw, ok := raw["delegation"]; ok {
		var delegation string
		if err := json.Unmarshal(delegationRaw, &delegation); err != nil || delegation == "" {
			return TrustMarkClaims{}, fmt.Errorf("%w: %q must be a non-empty string", errMalformedClaims, "delegation")
		}
		c.Delegation = delegation
	}
	return c, nil
}

// createTrustMarkParams describes one Trust Mark to create (OpenID
// Federation 1.0 §7.1).
type createTrustMarkParams struct {
	// Signer produces the Trust Mark's signature — the issuing entity's
	// own federation key. This is the type's real owner's own key when
	// Delegation is empty, or a delegate's own key (distinct from the
	// owner's) when Delegation carries a Trust Mark Delegation JWT
	// authorizing Issuer to sign this trust_mark_type.
	Signer crypto.Signer

	// Algorithm Signer signs with.
	Algorithm fapi.SignatureAlgorithm

	// KeyID is recorded in the Trust Mark's "kid" header. Required —
	// OpenID Federation 1.0 §7: "Trust Mark JWTs MUST include the kid
	// header parameter," unlike an Entity Statement's own KeyID
	// (createStatementParams' own field, optional there).
	KeyID string

	// Issuer is the "iss" claim — the Trust Mark Issuer.
	Issuer string

	// Subject is the "sub" claim — the Entity this Trust Mark is about.
	Subject string

	// TrustMarkType is the "trust_mark_type" claim.
	TrustMarkType string

	// Now is the Trust Mark's issuance time ("iat").
	Now time.Time

	// Lifetime bounds how long the Trust Mark is valid for (exp = Now +
	// Lifetime). Zero omits the "exp" claim entirely — OpenID Federation
	// 1.0 §7.1: "If not present, it means that the Trust Mark does not
	// expire," a real, valid choice, unlike createStatementParams.Lifetime (an
	// Entity Statement's own exp is never optional).
	Lifetime time.Duration

	// Delegation is the "delegation" claim (OpenID Federation 1.0 §7.2)
	// — a Trust Mark Delegation JWT (see createTrustMarkDelegation)
	// authorizing Issuer to issue this trust_mark_type, when Issuer is
	// not itself the type's real owner. Optional.
	Delegation string
}

// createTrustMark builds and signs a Trust Mark JWT for p.
func createTrustMark(p createTrustMarkParams) (string, error) {
	return createTrustMarkLikeJWT(trustMarkLikeParams{
		Signer: p.Signer, Algorithm: p.Algorithm, KeyID: p.KeyID,
		Issuer: p.Issuer, Subject: p.Subject, TrustMarkType: p.TrustMarkType,
		Now: p.Now, Lifetime: p.Lifetime, Delegation: p.Delegation,
		typ:            trustMarkJWTType,
		kidRequirement: `OpenID Federation 1.0 §7: "Trust Mark JWTs MUST include the kid header parameter"`,
	})
}

// trustMarkLikeParams is the common shape createTrustMark and
// createTrustMarkDelegation both build and sign — the two JWT types
// differ only in their "typ" header, the wording of their (identical)
// kid requirement, and whether a "delegation" claim is meaningful at
// all (only for a Trust Mark itself, never for a Delegation, which
// createTrustMarkLikeJWT's own caller enforces by simply never setting
// Delegation for the latter).
type trustMarkLikeParams struct {
	Signer         crypto.Signer
	Algorithm      fapi.SignatureAlgorithm
	KeyID          string
	Issuer         string
	Subject        string
	TrustMarkType  string
	Now            time.Time
	Lifetime       time.Duration
	Delegation     string
	typ            string
	kidRequirement string
}

// createTrustMarkLikeJWT builds and signs a Trust Mark or Trust Mark
// Delegation JWT for p — see trustMarkLikeParams' own doc comment for
// what actually varies between the two.
func createTrustMarkLikeJWT(p trustMarkLikeParams) (string, error) {
	if p.Signer == nil {
		return "", fmt.Errorf("federation: signer is nil")
	}
	if !p.Algorithm.IsValid() {
		return "", fmt.Errorf("federation: invalid algorithm %v", p.Algorithm)
	}
	if p.KeyID == "" {
		return "", fmt.Errorf("federation: key id is required (%s)", p.kidRequirement)
	}
	if p.Issuer == "" {
		return "", fmt.Errorf("federation: issuer is empty")
	}
	if p.Subject == "" {
		return "", fmt.Errorf("federation: subject is empty")
	}
	if p.TrustMarkType == "" {
		return "", fmt.Errorf("federation: trust mark type is empty")
	}
	if p.Now.IsZero() {
		return "", fmt.Errorf("federation: now is zero")
	}

	claims := map[string]any{
		"iss": p.Issuer, "sub": p.Subject, "trust_mark_type": p.TrustMarkType, "iat": p.Now.Unix(),
	}
	if p.Lifetime > 0 {
		claims["exp"] = p.Now.Add(p.Lifetime).Unix()
	}
	if p.Delegation != "" {
		claims["delegation"] = p.Delegation
	}

	return signClaims(p.Signer, p.Algorithm, p.KeyID, p.typ, claims)
}

// trustMarkDelegationJWTType is the JWS "typ" header value every Trust
// Mark Delegation JWT MUST carry (OpenID Federation 1.0 §7.2.1: "MUST be
// explicitly typed, by setting the typ header parameter to
// trust-mark-delegation+jwt... Trust Mark delegation JWTs without a typ
// header parameter or with a different typ value MUST be rejected").
const trustMarkDelegationJWTType = "trust-mark-delegation+jwt"

// trustMarkDelegationClaims is a parsed Trust Mark Delegation JWT
// payload (OpenID Federation 1.0 §7.2) — a Trust Mark type's owner
// (Issuer) authorizing another entity (Subject) to issue Trust Marks of
// that type.
type trustMarkDelegationClaims struct {
	Issuer        string
	Subject       string
	TrustMarkType string
	IssuedAt      time.Time

	// ExpiresAt is zero if the "exp" claim was absent — per §7.2.1, "If
	// not present, it means that the delegation does not expire."
	ExpiresAt time.Time
}

// parsedTrustMarkDelegation is a parsed, but not yet signature-verified,
// Trust Mark Delegation JWT — the same "claims safe to read as lookup
// keys, never as a basis for trust until Verify succeeds" contract
// parsedTrustMark itself establishes.
type parsedTrustMarkDelegation struct {
	compact jose.Compact
	claims  trustMarkDelegationClaims
}

// parseTrustMarkDelegation parses token without verifying its
// signature.
func parseTrustMarkDelegation(token string) (parsedTrustMarkDelegation, error) {
	compact, err := jose.ParseCompact(token)
	if err != nil {
		return parsedTrustMarkDelegation{}, fmt.Errorf("federation: %w", err)
	}
	if !jose.TypeIs(compact.Header.Type, trustMarkDelegationJWTType) {
		return parsedTrustMarkDelegation{}, errTrustMarkDelegationWrongType
	}
	if compact.Header.KeyID == "" {
		// OpenID Federation 1.0 §7.2.1: Trust Mark delegation JWTs "MUST include the kid
		// (Key ID) header parameter".
		return parsedTrustMarkDelegation{}, errMissingKeyID
	}
	claims, err := parseTrustMarkDelegationClaims(compact.Payload)
	if err != nil {
		return parsedTrustMarkDelegation{}, err
	}
	return parsedTrustMarkDelegation{compact: compact, claims: claims}, nil
}

// KeyID returns the delegation header's "kid" — never empty, since parsing refuses a JWT without one.
// Untrusted until Verify succeeds; use only to select which of the
// owner's published keys to verify against.
func (d parsedTrustMarkDelegation) KeyID() string { return d.compact.Header.KeyID }

// Algorithm returns the algorithm the delegation header claims to use.
// Untrusted until Verify succeeds — a caller must still supply the
// algorithm it expects via trustMarkDelegationVerifyPolicy rather than
// trusting this value, exactly as jose.Compact.Verify requires.
func (d parsedTrustMarkDelegation) Algorithm() fapi.SignatureAlgorithm {
	return d.compact.Header.Algorithm
}

// ClaimedIssuer returns the delegation's unverified "iss" claim — the
// Trust Mark type's claimed owner. A caller must independently know
// (from the Trust Anchor's own "trust_mark_owners" claim, never from
// this value) the real owner's identity and keys before this can be
// used for anything.
func (d parsedTrustMarkDelegation) ClaimedIssuer() string { return d.claims.Issuer }

// ClaimedSubject returns the delegation's unverified "sub" claim, for
// use as a lookup key only.
func (d parsedTrustMarkDelegation) ClaimedSubject() string { return d.claims.Subject }

// ClaimedTrustMarkType returns the delegation's unverified
// "trust_mark_type" claim, for use as a lookup key only.
func (d parsedTrustMarkDelegation) ClaimedTrustMarkType() string { return d.claims.TrustMarkType }

// trustMarkDelegationVerifyPolicy is the set of checks Verify enforces
// against a TrustMarkDelegation.
type trustMarkDelegationVerifyPolicy struct {
	// ExpectedIssuer is the Trust Mark type's real owner, as named by
	// the Trust Anchor's own "trust_mark_owners" claim — the
	// delegation's iss claim must equal it exactly (OpenID Federation
	// 1.0 §7.2.2's validation step 5: "The Entity Identifier of the
	// Trust Mark Owner MUST match the value of iss in the delegation").
	ExpectedIssuer string

	// ExpectedSubject is the Trust Mark Issuer being delegated to — the
	// delegation's sub claim must equal it exactly (§7.2.2 step 4:
	// "The Entity Identifier of the Trust Mark Issuer MUST match the
	// value of sub in the delegation").
	ExpectedSubject string

	// ExpectedTrustMarkType is the Trust Mark's own trust_mark_type —
	// the delegation's trust_mark_type claim must equal it exactly
	// (§7.2.2 step 8).
	ExpectedTrustMarkType string

	// Algorithm is the algorithm the Trust Mark Owner is registered or
	// discovered to sign with. The delegation header's algorithm must
	// equal it exactly — this is what prevents algorithm-confusion
	// attacks, so it must come from the owner's own published jwks (via
	// its kid), never trusted from the delegation itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate iat/exp against.
	Now time.Time

	// MaxClockSkew bounds how far in the future an iat claim may be, and
	// extends how long past exp a delegation is still accepted. Zero
	// means no tolerance.
	MaxClockSkew time.Duration
}

// Verify checks d's signature against pub and its claims against
// policy, returning the delegation's now-trusted claims.
func (d parsedTrustMarkDelegation) Verify(pub crypto.PublicKey, policy trustMarkDelegationVerifyPolicy) (trustMarkDelegationClaims, error) {
	if policy.ExpectedIssuer == "" {
		return trustMarkDelegationClaims{}, fmt.Errorf("federation: ExpectedIssuer is empty")
	}
	if policy.ExpectedSubject == "" {
		return trustMarkDelegationClaims{}, fmt.Errorf("federation: ExpectedSubject is empty")
	}
	if policy.ExpectedTrustMarkType == "" {
		return trustMarkDelegationClaims{}, fmt.Errorf("federation: ExpectedTrustMarkType is empty")
	}
	if policy.Now.IsZero() {
		return trustMarkDelegationClaims{}, fmt.Errorf("federation: Now is zero")
	}

	if err := d.compact.Verify(pub, policy.Algorithm); err != nil {
		return trustMarkDelegationClaims{}, fmt.Errorf("federation: %w", err)
	}
	c := d.claims

	if c.Issuer != policy.ExpectedIssuer {
		return trustMarkDelegationClaims{}, errIssuerMismatch
	}
	if c.Subject != policy.ExpectedSubject {
		return trustMarkDelegationClaims{}, errSubjectMismatch
	}
	if c.TrustMarkType != policy.ExpectedTrustMarkType {
		return trustMarkDelegationClaims{}, errTrustMarkDelegationTypeMismatch
	}
	if policy.Now.Before(c.IssuedAt.Add(-policy.MaxClockSkew)) {
		return trustMarkDelegationClaims{}, errTrustMarkDelegationNotYetValid
	}
	if !c.ExpiresAt.IsZero() && policy.Now.After(c.ExpiresAt.Add(policy.MaxClockSkew)) {
		return trustMarkDelegationClaims{}, errTrustMarkDelegationExpired
	}

	return c, nil
}

func parseTrustMarkDelegationClaims(payload []byte) (trustMarkDelegationClaims, error) {
	raw, err := decodeClaimsObject(payload)
	if err != nil {
		return trustMarkDelegationClaims{}, err
	}

	iss, err := popRequiredString(raw, "iss")
	if err != nil {
		return trustMarkDelegationClaims{}, err
	}
	sub, err := popRequiredString(raw, "sub")
	if err != nil {
		return trustMarkDelegationClaims{}, err
	}
	trustMarkType, err := popRequiredString(raw, "trust_mark_type")
	if err != nil {
		return trustMarkDelegationClaims{}, err
	}
	iat, err := popRequiredInt64(raw, "iat")
	if err != nil {
		return trustMarkDelegationClaims{}, err
	}

	c := trustMarkDelegationClaims{
		Issuer: iss, Subject: sub, TrustMarkType: trustMarkType,
		IssuedAt: time.Unix(iat, 0),
	}
	if expRaw, ok := raw["exp"]; ok {
		exp, err := numericdate.Parse(expRaw)
		if err != nil {
			return trustMarkDelegationClaims{}, fmt.Errorf("%w: %q must be a NumericDate (a JSON number)", errMalformedClaims, "exp")
		}
		c.ExpiresAt = time.Unix(exp, 0)
	}
	return c, nil
}

// createTrustMarkDelegationParams describes one Trust Mark Delegation
// to create (OpenID Federation 1.0 §7.2).
type createTrustMarkDelegationParams struct {
	// Signer produces the delegation's signature — the Trust Mark
	// type's real owner's own federation key (never the delegate's).
	Signer crypto.Signer

	// Algorithm Signer signs with.
	Algorithm fapi.SignatureAlgorithm

	// KeyID is recorded in the delegation's "kid" header. Required —
	// OpenID Federation 1.0 §7.2.1: "Trust Mark delegation JWTs MUST
	// include the kid header parameter."
	KeyID string

	// Issuer is the "iss" claim — the Trust Mark type's real owner,
	// i.e. this same entity.
	Issuer string

	// Subject is the "sub" claim — the Trust Mark Issuer being
	// delegated to.
	Subject string

	// TrustMarkType is the "trust_mark_type" claim.
	TrustMarkType string

	// Now is the delegation's issuance time ("iat").
	Now time.Time

	// Lifetime bounds how long the delegation is valid for (exp = Now +
	// Lifetime). Zero omits the "exp" claim entirely — OpenID Federation
	// 1.0 §7.2: "If not present, it means that the delegation does not
	// expire."
	Lifetime time.Duration
}

// createTrustMarkDelegation builds and signs a Trust Mark Delegation
// JWT for p.
func createTrustMarkDelegation(p createTrustMarkDelegationParams) (string, error) {
	return createTrustMarkLikeJWT(trustMarkLikeParams{
		Signer: p.Signer, Algorithm: p.Algorithm, KeyID: p.KeyID,
		Issuer: p.Issuer, Subject: p.Subject, TrustMarkType: p.TrustMarkType,
		Now: p.Now, Lifetime: p.Lifetime,
		typ:            trustMarkDelegationJWTType,
		kidRequirement: `OpenID Federation 1.0 §7.2.1: "Trust Mark delegation JWTs MUST include the kid header parameter"`,
	})
}
