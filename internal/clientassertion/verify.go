package clientassertion

import (
	"context"
	"crypto"
	"fmt"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/timeutil"
)

// ReplayChecker records that a client assertion's "jti" has been used,
// failing if it has been seen before. As with dpop.ReplayChecker,
// implementations are expected to key storage by a namespaced digest of
// jti, not the raw value — that adaptation is the caller's
// responsibility so this package stays decoupled from a specific storage
// contract.
type ReplayChecker interface {
	UseOnce(ctx context.Context, jti string, expiresAt time.Time) error
}

// Assertion is a parsed, but not yet signature-verified, client
// assertion. KeyID, Algorithm, ClaimedIssuer and ClaimedSubject are
// available before Verify succeeds so a caller can look up which
// registered client and key to verify against — that is a safe use of
// unverified data, since it only selects what to check against, not what
// to trust. Nothing from Assertion should influence an authorization
// decision until Verify returns a VerifiedAssertion.
type Assertion struct {
	compact jose.Compact
	claims  claims
}

// Parse parses a client assertion without verifying its signature.
func Parse(assertion string) (Assertion, error) {
	compact, err := jose.ParseCompact(assertion)
	if err != nil {
		return Assertion{}, fmt.Errorf("clientassertion: %w", err)
	}
	if err := jose.RefuseOtherExplicitType(compact.Header.Type, clientAuthenticationJWTType); err != nil {
		return Assertion{}, fmt.Errorf("clientassertion: %w", err)
	}
	c, err := parseClaims(compact.Payload)
	if err != nil {
		return Assertion{}, err
	}
	return Assertion{compact: compact, claims: c}, nil
}

// KeyID returns the assertion header's "kid", or "" if absent. Untrusted
// until Verify succeeds; use only to select which key to verify against.
func (a Assertion) KeyID() string { return a.compact.Header.KeyID }

// Algorithm returns the algorithm the assertion header claims to use.
// Untrusted until Verify succeeds — callers must still supply the
// algorithm they expect via VerifyPolicy rather than trusting this
// value, exactly as jose.Compact.Verify requires.
func (a Assertion) Algorithm() fapi.SignatureAlgorithm { return a.compact.Header.Algorithm }

// ClaimedIssuer returns the assertion's unverified "iss" claim, for use
// as a client-lookup key only.
func (a Assertion) ClaimedIssuer() string { return a.claims.Issuer }

// ClaimedSubject returns the assertion's unverified "sub" claim, for use
// as a client-lookup key only.
func (a Assertion) ClaimedSubject() string { return a.claims.Subject }

// ExplicitlyTyped reports whether the assertion's header has the "typ"
// RFC 10070 §4 gives a client assertion, client-authentication+jwt,
// compared as RFC 7515 §4.1.9 compares media types. That specification
// introduced the type for a client to signal that it follows its
// audience rule, the issuer identifier as the sole aud, so an assertion
// made under the older rules doesn't carry it: no typ, a generic one
// such as "JWT" or "JOSE", and a value this package doesn't know all
// count as untyped. Parse has already refused another kind's explicit
// type. Untrusted until Verify succeeds, like KeyID: use it only to
// narrow the audiences Verify accepts, never to widen them.
func (a Assertion) ExplicitlyTyped() bool {
	return jose.TypeIs(a.compact.Header.Type, clientAuthenticationJWTType)
}

// VerifyPolicy is the set of checks Verify enforces against an Assertion.
type VerifyPolicy struct {
	// ExpectedClientID is the client the caller is trying to
	// authenticate. Both the assertion's iss and sub claims must equal
	// it exactly.
	ExpectedClientID string

	// ExpectedAudiences is the set of endpoint URLs (or issuer
	// identifiers) the assertion's aud claim may equal — one match is
	// enough. Almost always a single value; a caller that also accepts
	// requests via an RFC 8705 §5 mtls_endpoint_aliases URL passes both
	// that alias and the issuer, since a legitimate client's assertion
	// may target either depending on which endpoint it called.
	ExpectedAudiences []string

	// Algorithm is the algorithm this client is registered to sign
	// assertions with. The assertion header's algorithm must equal it
	// exactly — this is what prevents algorithm-confusion attacks, so
	// it must come from the client's registration, never from the
	// assertion itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate exp/nbf against.
	Now time.Time

	// MaxLifetime bounds how far in the future (relative to Now) the
	// assertion's exp claim may be. Required — there is no implicit
	// default.
	MaxLifetime time.Duration

	// MaxClockSkew bounds how far in the future (relative to Now) an nbf
	// claim may be, and extends how long past exp an assertion is still
	// accepted. Zero means no tolerance.
	MaxClockSkew time.Duration

	// Replay, if non-nil, is used to detect assertion replay by jti. A
	// nil Replay skips replay detection; server authentication must
	// always supply one.
	Replay ReplayChecker
}

// VerifiedAssertion is what remains once a client assertion has been
// verified: the authenticated client ID and when the assertion expires.
type VerifiedAssertion struct {
	ClientID  string
	ExpiresAt time.Time
	// Audience is the assertion's aud, the one of
	// VerifyPolicy.ExpectedAudiences it named, so a caller that accepted
	// several can tell which; empty for a client authenticated without
	// an assertion.
	Audience string
	// InstanceKey, for a client authenticated by Client Attestation, is
	// the base64url RFC 7638 thumbprint of its Client Instance Key;
	// empty for every other method.
	InstanceKey string
	// Algorithm and KeyID are the "alg" and "kid" of the JWT the client
	// authenticated with: its client assertion, or for Client
	// Attestation its PoP, which names no kid. Zero for a client
	// authenticated with a certificate.
	Algorithm fapi.SignatureAlgorithm
	KeyID     string
}

// Verify checks a's signature against pub and its claims against policy.
func (a Assertion) Verify(ctx context.Context, pub crypto.PublicKey, policy VerifyPolicy) (VerifiedAssertion, error) {
	if policy.ExpectedClientID == "" {
		return VerifiedAssertion{}, fmt.Errorf("clientassertion: ExpectedClientID is empty")
	}
	if len(policy.ExpectedAudiences) == 0 {
		return VerifiedAssertion{}, fmt.Errorf("clientassertion: ExpectedAudiences is empty")
	}
	if policy.Now.IsZero() {
		return VerifiedAssertion{}, fmt.Errorf("clientassertion: Now is zero")
	}
	if policy.MaxLifetime <= 0 {
		return VerifiedAssertion{}, fmt.Errorf("clientassertion: MaxLifetime must be positive")
	}

	if err := a.compact.Verify(pub, policy.Algorithm); err != nil {
		return VerifiedAssertion{}, fmt.Errorf("clientassertion: %w", err)
	}
	c := a.claims

	if c.Issuer != policy.ExpectedClientID || c.Subject != policy.ExpectedClientID {
		return VerifiedAssertion{}, ErrIssuerSubjectMismatch
	}
	if !slices.Contains(policy.ExpectedAudiences, c.Audience) {
		return VerifiedAssertion{}, ErrAudienceMismatch
	}

	exp := c.ExpiresAt.Time()
	if policy.Now.After(exp.Add(policy.MaxClockSkew)) {
		return VerifiedAssertion{}, ErrExpired
	}
	if err := checkTimes(c, policy, exp); err != nil {
		return VerifiedAssertion{}, err
	}

	if policy.Replay != nil {
		// The TTL must cover the skew the acceptance check above grants
		// (exp+skew) on any instance sharing the store, whose clock may
		// run up to another MaxClockSkew behind this one's: 2×skew, or
		// a replay there would be accepted after the record lapsed.
		if err := policy.Replay.UseOnce(ctx, c.JTI, exp.Add(timeutil.SaturatingAdd(policy.MaxClockSkew, policy.MaxClockSkew))); err != nil {
			return VerifiedAssertion{}, fmt.Errorf("clientassertion: replay check: %w", err)
		}
	}

	return VerifiedAssertion{ClientID: c.Subject, ExpiresAt: exp, Audience: c.Audience, Algorithm: a.compact.Header.Algorithm, KeyID: a.compact.Header.KeyID}, nil
}

// checkTimes bounds the assertion's exp, iat and nbf against policy.
// exp may sit up to MaxLifetime away, plus MaxClockSkew: the client's
// clock may run that far ahead, and an assertion it issued with the
// longest lifetime still fits. iat and nbf may be no further in the
// future than MaxClockSkew (FAPI 2.0 Security Profile §5.3.2.1 item 13:
// "shall reject JWTs with an iat or nbf timestamp greater than 60
// seconds in the future"; RFC 7519 §4.1.5).
func checkTimes(c claims, policy VerifyPolicy, exp time.Time) error {
	if exp.Sub(policy.Now) > timeutil.SaturatingAdd(policy.MaxLifetime, policy.MaxClockSkew) {
		return ErrLifetimeExceeded
	}
	latest := policy.Now.Add(policy.MaxClockSkew)
	if c.IssuedAt != 0 && c.IssuedAt.Time().After(latest) {
		return ErrIssuedInFuture
	}
	if c.NotBefore != 0 && c.NotBefore.Time().After(latest) {
		return ErrNotYetValid
	}
	return nil
}
