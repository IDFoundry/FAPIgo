package federation

import (
	"crypto"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/timeutil"
)

// trustMarkStatusResponseJWTType is the JWS "typ" header value every
// Trust Mark Status Response JWT MUST carry (OpenID Federation 1.0
// §8.4.2: "explicitly typed by setting the typ header parameter to
// trust-mark-status-response+jwt").
const trustMarkStatusResponseJWTType = "trust-mark-status-response+jwt"

// parsedTrustMarkStatusResponse is a parsed, but not yet signature-verified,
// Trust Mark Status Response JWT — the same "claims safe to read as
// lookup keys, never as a basis for trust until Verify succeeds"
// contract parsedTrustMark and parsedTrustMarkDelegation already establish.
type parsedTrustMarkStatusResponse struct {
	compact jose.Compact
	claims  TrustMarkStatusResponseClaims
}

// parseTrustMarkStatusResponse parses token without verifying its
// signature.
func parseTrustMarkStatusResponse(token string) (parsedTrustMarkStatusResponse, error) {
	compact, err := jose.ParseCompact(token)
	if err != nil {
		return parsedTrustMarkStatusResponse{}, fmt.Errorf("federation: %w", err)
	}
	if !jose.TypeIs(compact.Header.Type, trustMarkStatusResponseJWTType) {
		return parsedTrustMarkStatusResponse{}, errTrustMarkStatusResponseWrongType
	}
	if compact.Header.KeyID == "" {
		// OpenID Federation 1.0 §8.4.2: Trust Mark Status Response JWTs "MUST include the kid
		// (Key ID) header parameter".
		return parsedTrustMarkStatusResponse{}, errMissingKeyID
	}
	claims, err := parseTrustMarkStatusResponseClaims(compact.Payload)
	if err != nil {
		return parsedTrustMarkStatusResponse{}, err
	}
	return parsedTrustMarkStatusResponse{compact: compact, claims: claims}, nil
}

// KeyID returns the response header's "kid" — never empty, since parsing refuses a JWT without one.
// Untrusted until Verify succeeds; use only to select which of the
// issuer's published keys to verify against.
func (r parsedTrustMarkStatusResponse) KeyID() string { return r.compact.Header.KeyID }

// Algorithm returns the algorithm the response header claims to use.
// Untrusted until Verify succeeds — a caller must still supply the
// algorithm it expects via trustMarkStatusResponseVerifyPolicy rather
// than trusting this value, exactly as jose.Compact.Verify requires.
func (r parsedTrustMarkStatusResponse) Algorithm() fapi.SignatureAlgorithm {
	return r.compact.Header.Algorithm
}

// ClaimedIssuer returns the response's unverified "iss" claim.
func (r parsedTrustMarkStatusResponse) ClaimedIssuer() string { return r.claims.Issuer }

// ClaimedTrustMark returns the response's unverified "trust_mark"
// claim, for use as a lookup key only.
func (r parsedTrustMarkStatusResponse) ClaimedTrustMark() string { return r.claims.TrustMark }

// trustMarkStatusResponseVerifyPolicy is the set of checks Verify
// enforces against a TrustMarkStatusResponse.
type trustMarkStatusResponseVerifyPolicy struct {
	// ExpectedIssuer is the Trust Mark Issuer the caller queried — the
	// response's iss claim must equal it exactly. §8.4: "The query MUST
	// be sent to the Trust Mark Issuer," so the entity answering is
	// always known before the response is ever parsed.
	ExpectedIssuer string

	// ExpectedTrustMark is the Trust Mark the caller actually queried
	// about — the response's trust_mark claim must equal it exactly
	// (see errTrustMarkStatusResponseTrustMarkMismatch's own doc
	// comment for why).
	ExpectedTrustMark string

	// Algorithm is the algorithm the Trust Mark Issuer is registered or
	// discovered to sign with. The response header's algorithm must
	// equal it exactly — this is what prevents algorithm-confusion
	// attacks, so it must come from the issuer's own published jwks
	// (via its kid), never trusted from the response itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate iat against. There is no exp claim to
	// also check — §8.4.2 defines no expiry for a Trust Mark Status
	// Response itself; it's a point-in-time answer, not a credential
	// with its own validity window.
	Now time.Time

	// MaxClockSkew bounds how far in the future an iat claim may be,
	// and extends MaxAge. Zero means no tolerance.
	MaxClockSkew time.Duration

	// MaxAge bounds how long before Now the response's iat may be. The
	// response has no exp (OpenID Federation 1.0 §8.4.2), so without a
	// bound an old "active" answer stays valid after the Trust Mark is
	// revoked. Required.
	MaxAge time.Duration
}

// Verify checks r's signature against pub and its claims against
// policy, returning the response's now-trusted claims.
func (r parsedTrustMarkStatusResponse) Verify(pub crypto.PublicKey, policy trustMarkStatusResponseVerifyPolicy) (TrustMarkStatusResponseClaims, error) {
	if policy.ExpectedIssuer == "" {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: ExpectedIssuer is empty")
	}
	if policy.ExpectedTrustMark == "" {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: ExpectedTrustMark is empty")
	}
	if policy.Now.IsZero() {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: Now is zero")
	}
	if policy.MaxAge <= 0 {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: MaxAge must be positive")
	}

	if err := r.compact.Verify(pub, policy.Algorithm); err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: %w", err)
	}
	c := r.claims

	if c.Issuer != policy.ExpectedIssuer {
		return TrustMarkStatusResponseClaims{}, errTrustMarkStatusResponseIssuerMismatch
	}
	if c.TrustMark != policy.ExpectedTrustMark {
		return TrustMarkStatusResponseClaims{}, errTrustMarkStatusResponseTrustMarkMismatch
	}
	if policy.Now.Before(c.IssuedAt.Add(-policy.MaxClockSkew)) {
		return TrustMarkStatusResponseClaims{}, errTrustMarkStatusResponseNotYetValid
	}
	if policy.Now.After(c.IssuedAt.Add(timeutil.SaturatingAdd(policy.MaxAge, policy.MaxClockSkew))) {
		return TrustMarkStatusResponseClaims{}, errTrustMarkStatusResponseTooOld
	}

	return c, nil
}

func parseTrustMarkStatusResponseClaims(payload []byte) (TrustMarkStatusResponseClaims, error) {
	raw, err := decodeClaimsObject(payload)
	if err != nil {
		return TrustMarkStatusResponseClaims{}, err
	}

	iss, err := popRequiredString(raw, "iss")
	if err != nil {
		return TrustMarkStatusResponseClaims{}, err
	}
	trustMark, err := popRequiredString(raw, "trust_mark")
	if err != nil {
		return TrustMarkStatusResponseClaims{}, err
	}
	status, err := popRequiredString(raw, "status")
	if err != nil {
		return TrustMarkStatusResponseClaims{}, err
	}
	iat, err := popRequiredInt64(raw, "iat")
	if err != nil {
		return TrustMarkStatusResponseClaims{}, err
	}

	return TrustMarkStatusResponseClaims{
		Issuer: iss, TrustMark: trustMark, Status: TrustMarkStatus(status),
		IssuedAt: time.Unix(iat, 0),
	}, nil
}

// createTrustMarkStatusResponseParams describes one Trust Mark Status
// Response to create (OpenID Federation 1.0 §8.4.2).
type createTrustMarkStatusResponseParams struct {
	// Signer produces the response's signature — the Trust Mark
	// Issuer's own federation key (the same one that signed the Trust
	// Mark itself, or, if it was issued under a delegation, the
	// delegate's own key).
	Signer crypto.Signer

	// Algorithm Signer signs with.
	Algorithm fapi.SignatureAlgorithm

	// KeyID is recorded in the response's "kid" header. Required —
	// OpenID Federation 1.0 §8.4.2: "The Trust Mark Status Response JWT
	// MUST include the kid header parameter."
	KeyID string

	// Issuer is the "iss" claim — the Trust Mark Issuer answering the
	// query, i.e. this same entity.
	Issuer string

	// TrustMark is the "trust_mark" claim — the exact Trust Mark JWT
	// this response is about.
	TrustMark string

	// Status is the "status" claim.
	Status TrustMarkStatus

	// Now is the response's issuance time ("iat").
	Now time.Time
}

// createTrustMarkStatusResponse builds and signs a Trust Mark Status
// Response JWT for p.
func createTrustMarkStatusResponse(p createTrustMarkStatusResponseParams) (string, error) {
	if p.Signer == nil {
		return "", fmt.Errorf("federation: signer is nil")
	}
	if !p.Algorithm.IsValid() {
		return "", fmt.Errorf("federation: invalid algorithm %v", p.Algorithm)
	}
	if p.KeyID == "" {
		return "", fmt.Errorf(`federation: key id is required (OpenID Federation 1.0 §8.4.2: "The Trust Mark Status Response JWT MUST include the kid header parameter")`)
	}
	if p.Issuer == "" {
		return "", fmt.Errorf("federation: issuer is empty")
	}
	if p.TrustMark == "" {
		return "", fmt.Errorf("federation: trust mark is empty")
	}
	if p.Status == "" {
		return "", fmt.Errorf("federation: status is empty")
	}
	if p.Now.IsZero() {
		return "", fmt.Errorf("federation: now is zero")
	}

	claims := map[string]any{
		"iss": p.Issuer, "iat": p.Now.Unix(), "trust_mark": p.TrustMark, "status": string(p.Status),
	}
	return signClaims(p.Signer, p.Algorithm, p.KeyID, trustMarkStatusResponseJWTType, claims)
}
