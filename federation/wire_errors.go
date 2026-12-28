package federation

import "errors"

var (
	// errWrongType indicates the statement's JWS "typ" header was not
	// "entity-statement+jwt" — unlike internal/requestobject's own
	// "typ", OpenID Federation 1.0 §3.1/§3.2 requires this header
	// unconditionally ("The Entity Statement MUST be explicitly
	// typed"), so — unlike a request object — a missing "typ" is
	// rejected too, not merely a present-and-wrong one.
	errWrongType = errors.New("federation: header typ is not entity-statement+jwt")

	// errMalformedClaims indicates the payload was not a JSON object, or
	// was missing a required top-level claim (iss, sub, iat, exp, jwks).
	errMalformedClaims = errors.New("federation: malformed claims")

	// errMalformedJWKS indicates the "jwks" claim was present but not a
	// well-formed JWK Set — including a key with no "kid", or two keys
	// with the same one (OpenID Federation 1.0 §3.1.1: "Every JWK in the
	// JWK Set MUST have a unique kid").
	errMalformedJWKS = errors.New("federation: malformed jwks claim")

	// errForbiddenHeader indicates the statement's JWS header carried
	// trust_chain or peer_trust_chain, which an Entity Configuration or
	// Subordinate Statement MUST NOT contain (OpenID Federation 1.0
	// §4.3, §4.4).
	errForbiddenHeader = errors.New("federation: entity statement header carries a forbidden parameter")

	// errMissingKeyID indicates the JWS header had no "kid": an Entity
	// Statement's (OpenID Federation 1.0 §3.2 step 11: it "MUST be a
	// non-zero length string"), or a Trust Mark's (§7), Trust Mark
	// delegation's (§7.2.1), Resolve Response's (§8.3.2), Trust Mark
	// Status Response's (§8.4.2) or historical keys JWT's (§8.7.2), each
	// of which "MUST include the kid (Key ID) header parameter".
	errMissingKeyID = errors.New("federation: header kid is missing")

	// errUnsupportedCriticalClaim indicates the statement's "crit" claim
	// named an extension claim this package doesn't understand — which
	// is every one, since it implements none (OpenID Federation 1.0
	// §3.1.1, §3.2 step 13) — or wasn't a non-empty array of strings.
	errUnsupportedCriticalClaim = errors.New("federation: critical claim not understood")

	// errSubjectMismatch indicates a parsed statement's "sub" claim did
	// not equal the entity identifier the caller expected it to be
	// about.
	errSubjectMismatch = errors.New("federation: sub does not match expected subject")

	// errIssuerMismatch indicates a parsed statement's "iss" claim did
	// not equal the entity identifier the caller expected to have
	// issued it.
	errIssuerMismatch = errors.New("federation: iss does not match expected issuer")

	// errExpired indicates the statement's exp claim is not after the
	// verification time.
	errExpired = errors.New("federation: statement has expired")

	// errNotYetValid indicates the statement's iat claim is in the
	// future beyond the configured clock-skew tolerance.
	errNotYetValid = errors.New("federation: statement is not yet valid")

	// errLifetimeExceeded indicates the statement's exp claim is further
	// in the future than the configured maximum lifetime allows.
	errLifetimeExceeded = errors.New("federation: exp exceeds maximum allowed lifetime")

	// errTrustMarkWrongType indicates a Trust Mark JWT's "typ" header
	// was not "trust-mark+jwt" (OpenID Federation 1.0 §7's own "Trust
	// Marks without a typ header parameter or an unrecognized typ value
	// MUST be rejected").
	errTrustMarkWrongType = errors.New("federation: trust mark header typ is not trust-mark+jwt")

	// errTrustMarkTypeMismatch indicates a Trust Mark's own
	// "trust_mark_type" claim did not equal the type its wrapper
	// RawTrustMark declared it under.
	errTrustMarkTypeMismatch = errors.New("federation: trust mark's own trust_mark_type does not match its declared type")

	// errTrustMarkExpired indicates the Trust Mark's exp claim (when
	// present at all — an absent exp means it never expires) is not
	// after the verification time.
	errTrustMarkExpired = errors.New("federation: trust mark has expired")

	// errTrustMarkNotYetValid indicates the Trust Mark's iat claim is in
	// the future beyond the configured clock-skew tolerance.
	errTrustMarkNotYetValid = errors.New("federation: trust mark is not yet valid")

	// errTrustMarkDelegationWrongType indicates a Trust Mark Delegation
	// JWT's "typ" header was not "trust-mark-delegation+jwt" (OpenID
	// Federation 1.0 §7.2.1's "Trust Mark delegation JWTs without a
	// typ header parameter or with a different typ value MUST be
	// rejected").
	errTrustMarkDelegationWrongType = errors.New("federation: trust mark delegation header typ is not trust-mark-delegation+jwt")

	// errTrustMarkDelegationTypeMismatch indicates a delegation's own
	// "trust_mark_type" claim did not equal the Trust Mark's own.
	errTrustMarkDelegationTypeMismatch = errors.New("federation: trust mark delegation's own trust_mark_type does not match the trust mark's")

	// errTrustMarkDelegationExpired indicates the delegation's exp claim
	// (when present at all — an absent exp means it never expires) is
	// not after the verification time.
	errTrustMarkDelegationExpired = errors.New("federation: trust mark delegation has expired")

	// errTrustMarkDelegationNotYetValid indicates the delegation's iat
	// claim is in the future beyond the configured clock-skew tolerance.
	errTrustMarkDelegationNotYetValid = errors.New("federation: trust mark delegation is not yet valid")

	// errTrustMarkStatusResponseWrongType indicates a Trust Mark Status
	// Response JWT's "typ" header was not
	// "trust-mark-status-response+jwt" (OpenID Federation 1.0 §8.4.2's own
	// "Trust Mark Status Responses without a typ header parameter or
	// with a different typ value MUST be rejected").
	errTrustMarkStatusResponseWrongType = errors.New("federation: trust mark status response header typ is not trust-mark-status-response+jwt")

	// errTrustMarkStatusResponseIssuerMismatch indicates a Trust Mark
	// Status Response's own "iss" claim did not equal the Trust Mark
	// Issuer the caller queried.
	errTrustMarkStatusResponseIssuerMismatch = errors.New("federation: trust mark status response's iss does not match the queried issuer")

	// errTrustMarkStatusResponseTrustMarkMismatch indicates a Trust Mark
	// Status Response's own "trust_mark" claim did not equal the Trust
	// Mark the caller actually queried about — without this check, a
	// Trust Mark Issuer's response about a different mark it happened
	// to also answer could be replayed as an answer to this query.
	errTrustMarkStatusResponseTrustMarkMismatch = errors.New("federation: trust mark status response's trust_mark does not match the queried trust mark")

	// errTrustMarkStatusResponseNotYetValid indicates the response's iat
	// claim is in the future beyond the configured clock-skew tolerance.
	errTrustMarkStatusResponseNotYetValid = errors.New("federation: trust mark status response is not yet valid")

	// errTrustMarkStatusResponseTooOld indicates the response's iat
	// claim is further in the past than the configured maximum age
	// (trustMarkStatusResponseVerifyPolicy.MaxAge) allows.
	errTrustMarkStatusResponseTooOld = errors.New("federation: trust mark status response is too old")

	// errResolveResponseWrongType indicates a Resolve Response JWT's
	// "typ" header was not "resolve-response+jwt" (OpenID Federation 1.0
	// §8.3.2's own "Resolve responses without a typ header parameter or
	// with a different typ value MUST be rejected").
	errResolveResponseWrongType = errors.New("federation: resolve response header typ is not resolve-response+jwt")

	// errResolveResponseIssuerMismatch indicates a Resolve Response's
	// own "iss" claim did not equal the entity the caller established
	// trust in before checking the response's signature.
	errResolveResponseIssuerMismatch = errors.New("federation: resolve response's iss does not match the trusted issuer")

	// errResolveResponseSubjectMismatch indicates a Resolve Response's
	// own "sub" claim did not equal the entity the caller actually
	// queried about — without this check, a resolve endpoint's response
	// about a different subject it happened to also answer could be
	// replayed as an answer to this query.
	errResolveResponseSubjectMismatch = errors.New("federation: resolve response's sub does not match the queried subject")

	// errResolveResponseExpired indicates the response's exp claim is
	// not after the verification time.
	errResolveResponseExpired = errors.New("federation: resolve response has expired")

	// errResolveResponseNotYetValid indicates the response's iat claim
	// is in the future beyond the configured clock-skew tolerance.
	errResolveResponseNotYetValid = errors.New("federation: resolve response is not yet valid")

	// errHistoricalKeysWrongType indicates a Federation Historical Keys
	// response JWT's "typ" header was not "jwk-set+jwt" (OpenID
	// Federation 1.0 §8.7.2's own "Historical keys JWTs without a typ
	// header parameter or with a different typ value MUST be rejected").
	errHistoricalKeysWrongType = errors.New("federation: historical keys response header typ is not jwk-set+jwt")

	// errHistoricalKeysIssuerMismatch indicates a Federation Historical
	// Keys response's own "iss" claim did not equal the entity the
	// caller established trust in before checking the response's
	// signature.
	errHistoricalKeysIssuerMismatch = errors.New("federation: historical keys response's iss does not match the trusted issuer")

	// errHistoricalKeysNotYetValid indicates the response's iat claim is
	// in the future beyond the configured clock-skew tolerance.
	errHistoricalKeysNotYetValid = errors.New("federation: historical keys response is not yet valid")
)
