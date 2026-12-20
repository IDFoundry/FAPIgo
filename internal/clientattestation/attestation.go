package clientattestation

import (
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/strictb64"
	"go.idfoundry.dev/fapigo/internal/strictjson"
	"go.idfoundry.dev/fapigo/internal/timeutil"
)

// TypHeader is the required JOSE "typ" header of a Client Attestation
// JWT (draft-12 §4).
const TypHeader = "oauth-client-attestation+jwt"

// Attestation is a parsed, but not yet signature-verified, Client
// Attestation JWT. KeyID, Algorithm, ClaimedIssuer and ClaimedSubject
// are available before Verify succeeds so a caller can look up which
// Attester and key to verify against — a safe use of unverified data,
// since it only selects what to check against, not what to trust.
// Nothing from Attestation should influence an authentication decision
// until Verify returns a VerifiedAttestation.
type Attestation struct {
	compact jose.Compact
	claims  attestationClaims
}

// Parse parses a Client Attestation JWT without verifying its
// signature.
func Parse(attestation string) (Attestation, error) {
	compact, err := jose.ParseCompact(attestation)
	if err != nil {
		return Attestation{}, fmt.Errorf("clientattestation: %w", err)
	}
	c, err := parseAttestationClaims(compact.Payload)
	if err != nil {
		return Attestation{}, err
	}
	return Attestation{compact: compact, claims: c}, nil
}

// KeyID returns the header's "kid", or "" if absent. Untrusted until
// Verify succeeds; use only to select which Attester key to verify
// against.
func (a Attestation) KeyID() string { return a.compact.Header.KeyID }

// Algorithm returns the algorithm the header claims to use. Untrusted
// until Verify succeeds — callers must still supply the algorithm they
// expect via VerifyPolicy rather than trusting this value, exactly as
// jose.Compact.Verify requires.
func (a Attestation) Algorithm() fapi.SignatureAlgorithm { return a.compact.Header.Algorithm }

// MaxCertificateChainLength bounds how many certificates an "x5c"
// header may carry. A Wallet Attestation's chain is the signing
// certificate plus any intermediates, excluding the trust anchor (HAIP
// 1.0 §4.4.1) — a handful at most; the bound only caps how much
// untrusted input certificate parsing and path building will take on.
const MaxCertificateChainLength = 10

// CertificateChain returns the header's "x5c" certificates as DER,
// leaf first (RFC 7515 §4.1.6), and whether the header carried "x5c"
// at all. Untrusted until verified against a trust anchor; a caller
// uses the chain only to establish the key Verify then checks the
// signature with. It fails on an "x5c" that isn't a non-empty JSON
// array of standard-base64 strings, or that exceeds
// MaxCertificateChainLength. The certificates themselves are not
// parsed here.
func (a Attestation) CertificateChain() (ders [][]byte, present bool, err error) {
	raw := a.compact.Header.X5C
	if len(raw) == 0 {
		return nil, false, nil
	}
	var entries []string
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return nil, true, fmt.Errorf("clientattestation: x5c is not an array of strings")
	}
	if len(entries) == 0 {
		return nil, true, fmt.Errorf("clientattestation: x5c is empty")
	}
	if len(entries) > MaxCertificateChainLength {
		return nil, true, fmt.Errorf("clientattestation: x5c has %d certificates, more than %d", len(entries), MaxCertificateChainLength)
	}
	ders = make([][]byte, len(entries))
	for i, e := range entries {
		der, err := strictb64.Std(e)
		if err != nil || len(der) == 0 {
			return nil, true, fmt.Errorf("clientattestation: x5c entry %d is not standard base64 DER", i)
		}
		ders[i] = der
	}
	return ders, true, nil
}

// ClaimedSubject returns the unverified "sub" claim — the OAuth
// client_id — for use as a client-lookup key only.
func (a Attestation) ClaimedSubject() string { return a.claims.Subject }

// VerifyPolicy is the set of checks Verify enforces against an
// Attestation.
type VerifyPolicy struct {
	// ExpectedIssuer is the Attester this client is registered to
	// trust (storage.RegisteredClient.ExpectedAttesterIssuer). An
	// attestation's iss claim, if it has one (draft-07 required it;
	// draft-08 removed it), must equal it exactly. Required.
	ExpectedIssuer string

	// RequireIssuer applies draft-07's mandatory iss claim.
	RequireIssuer bool

	// RequireIssuedAt applies draft-12's mandatory iat claim (§4): an
	// attestation without one fails with ErrMalformedClaims, as one
	// missing any other required claim fails Parse. Without it, iat is
	// optional, as in draft-07, and exp alone bounds the attestation.
	RequireIssuedAt bool

	// ExpectedSubject is the client_id being authenticated. The
	// attestation's sub claim must equal it exactly.
	ExpectedSubject string

	// Algorithm is the algorithm this client is registered to accept
	// Client Attestations signed with. The header's algorithm must
	// equal it exactly — this is what prevents algorithm-confusion
	// attacks, so it must come from the client's registration, never
	// from the attestation itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate exp/nbf against.
	Now time.Time

	// MaxLifetime bounds how far in the future (relative to Now) the
	// attestation's exp claim may be. Required — there is no implicit
	// default.
	MaxLifetime time.Duration

	// MaxClockSkew bounds how far in the future an nbf or iat claim may
	// be, and extends how long past exp an attestation is still
	// accepted. Zero means no tolerance.
	MaxClockSkew time.Duration
}

// VerifiedAttestation is what remains once a Client Attestation has
// been verified.
type VerifiedAttestation struct {
	ClientID  string
	ExpiresAt time.Time

	// IssuedAt is the attestation's iat, or the zero time when it has
	// none (draft-07 attestations may omit it).
	IssuedAt time.Time

	// Claims is every claim of the attestation's payload, each as its
	// raw JSON — including the ones this package doesn't interpret, such
	// as a status claim (draft-ietf-oauth-status-list) — for a caller
	// deciding on what the attester asserted beyond authentication. It
	// is decoded only once the signature has verified, and is a fresh
	// map for every Verify.
	Claims map[string]json.RawMessage

	// ConfirmationJWK is the raw JSON of the attestation's cnf.jwk
	// member — the Client Instance Key the accompanying PoP JWT
	// (PoP.Verify's confirmationJWK parameter) must be verified
	// against. Deliberately left unparsed here: the draft doesn't
	// require cnf.jwk to declare its own algorithm, and it's the PoP
	// JWT's own header alg that determines how to interpret it — see
	// pop.go's own doc comment. PoP.Verify parses it with
	// jose.ParseJWK, which refuses a JWK carrying private key members
	// (jose.ErrPrivateKeyMaterial): that is what satisfies draft-12
	// §7.1 rule 5 ("The key contained in the cnf claim ... is not a
	// private key").
	ConfirmationJWK []byte
}

// VerifySignature checks only a's signature against pub under alg, for
// a caller choosing among candidate keys before Verify checks the rest.
// A key that doesn't verify it returns an error wrapping
// jose.ErrInvalidSignature.
func (a Attestation) VerifySignature(pub crypto.PublicKey, alg fapi.SignatureAlgorithm) error {
	if err := a.compact.Verify(pub, alg); err != nil {
		return fmt.Errorf("clientattestation: %w", err)
	}
	return nil
}

// Verify checks a's signature against pub and its claims against
// policy.
func (a Attestation) Verify(pub crypto.PublicKey, policy VerifyPolicy) (VerifiedAttestation, error) {
	if policy.ExpectedIssuer == "" {
		return VerifiedAttestation{}, fmt.Errorf("clientattestation: ExpectedIssuer is empty")
	}
	if policy.ExpectedSubject == "" {
		return VerifiedAttestation{}, fmt.Errorf("clientattestation: ExpectedSubject is empty")
	}
	if policy.Now.IsZero() {
		return VerifiedAttestation{}, fmt.Errorf("clientattestation: Now is zero")
	}
	if policy.MaxLifetime <= 0 {
		return VerifiedAttestation{}, fmt.Errorf("clientattestation: MaxLifetime must be positive")
	}

	if !jose.TypeIs(a.compact.Header.Type, TypHeader) {
		return VerifiedAttestation{}, fmt.Errorf("%w: got %q, want %q", ErrTypMismatch, a.compact.Header.Type, TypHeader)
	}
	if err := a.compact.Verify(pub, policy.Algorithm); err != nil {
		return VerifiedAttestation{}, fmt.Errorf("clientattestation: %w", err)
	}
	c := a.claims

	// draft-08 removed iss; one that's present must still name the
	// client's Attester. Its absence weakens nothing: the Attester is
	// established by the key that verified the signature, which the
	// caller resolved from the client's registration (or, for an "x5c"
	// chain, bound to it), never from iss.
	if (policy.RequireIssuer || c.Issuer != "") && c.Issuer != policy.ExpectedIssuer {
		return VerifiedAttestation{}, ErrIssuerMismatch
	}
	// Before the times: an attestation missing a required claim is
	// malformed whether or not it has also expired, and a fresh copy
	// from the same attester wouldn't have it either.
	if policy.RequireIssuedAt && c.IssuedAt == 0 {
		return VerifiedAttestation{}, fmt.Errorf("%w: iat is required", ErrMalformedClaims)
	}
	if c.Subject != policy.ExpectedSubject {
		return VerifiedAttestation{}, ErrSubjectMismatch
	}
	if err := checkAttestationTimes(c, policy); err != nil {
		return VerifiedAttestation{}, err
	}
	var all map[string]json.RawMessage
	if err := strictjson.Unmarshal(a.compact.Payload, &all); err != nil {
		return VerifiedAttestation{}, fmt.Errorf("%w: %v", ErrMalformedClaims, err)
	}

	verified := VerifiedAttestation{
		ClientID:        c.Subject,
		ExpiresAt:       c.ExpiresAt.Time(),
		Claims:          all,
		ConfirmationJWK: []byte(c.Confirmation.JWK),
	}
	if c.IssuedAt != 0 {
		verified.IssuedAt = c.IssuedAt.Time()
	}
	return verified, nil
}

// checkAttestationTimes checks c's exp (draft-12 §4: "MUST reject any
// JWT with an expiration time that has passed, subject to allowable
// clock skew"), its distance from now against MaxLifetime, and any nbf
// or iat: neither may be further in the future than MaxClockSkew allows
// (RFC 7519 §4.1.5; an attestation issued in the future is not one this
// server's clock can vouch for).
func checkAttestationTimes(c attestationClaims, policy VerifyPolicy) error {
	exp := c.ExpiresAt.Time()
	if policy.Now.After(exp.Add(policy.MaxClockSkew)) {
		return ErrExpired
	}
	if exp.Sub(policy.Now) > timeutil.SaturatingAdd(policy.MaxLifetime, policy.MaxClockSkew) {
		return ErrLifetimeExceeded
	}
	latest := policy.Now.Add(policy.MaxClockSkew)
	if c.NotBefore != 0 && c.NotBefore.Time().After(latest) {
		return ErrNotYetValid
	}
	if c.IssuedAt != 0 && c.IssuedAt.Time().After(latest) {
		return ErrNotYetValid
	}
	return nil
}
