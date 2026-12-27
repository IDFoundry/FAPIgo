package federation

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// VerifyTrustMark establishes trust in one of subject's own declared
// Trust Marks (see ResolvedEntity.TrustMarks) and returns its verified
// claims. subject is the subject's own Trust Chain, as Resolve returned
// it from this Resolver: the Trust Mark is judged by the federation the
// subject was trusted through, subject.TrustAnchor.
//
// VerifyTrustMark trusts subject as given and doesn't resolve it again,
// so pass the ResolvedEntity Resolve returned for the subject, never one
// built by hand or deserialized from storage you don't control: a
// subject claiming a Trust Anchor it was never resolved through would
// have its Trust Mark judged by that federation's accreditation instead.
//
// OpenID Federation 1.0 §7.3's "the trust in the Trust Mark Issuer
// comes before the trust in the trust mark" is implemented literally:
// raw.TrustMark's own unverified "iss" claim is resolved as a fresh
// Trust Chain before the Trust Mark's signature is ever checked, using
// the issuer's own ResolvedEntity.JWKS — the key set its immediate
// superior vouches for, not merely what the issuer claims about itself.
// That chain must end at subject.TrustAnchor, the Trust Anchor §7.3 then
// takes "trust_mark_issuers" and "trust_mark_owners" from: an issuer
// trusted only through another of this Resolver's Trust Anchors is
// refused, so a federation that accredits an issuer can't vouch for it
// in another federation that doesn't.
//
// If subject.TrustAnchor names this Trust Mark's own type in its own
// "trust_mark_owners" claim (§7.2), a "delegation" claim proving the
// issuer was actually authorized by that type's real owner is
// additionally required and checked — see checkTrustMarkDelegation.
// VerifyTrustMark checks the mark and its issuer only: it never queries
// the issuer's Trust Mark Status endpoint (§8.4) to learn whether the
// mark is still active — call CheckTrustMarkStatus for that. See the
// package doc for the Trust Mark Status and Trust Marked Entities
// Listing (§8.5) support this package has.
func (r *Resolver) VerifyTrustMark(ctx context.Context, subject ResolvedEntity, raw RawTrustMark, accreditation TrustMarkAccreditation) (TrustMarkClaims, error) {
	if subject.IsZero() {
		return TrustMarkClaims{}, fmt.Errorf("federation: Resolver.VerifyTrustMark: subject is empty: pass the ResolvedEntity Resolve returned for the subject")
	}
	anchor, ok := r.trustAnchorsByID[subject.trustAnchor]
	if !ok {
		return TrustMarkClaims{}, fmt.Errorf("federation: Resolver.VerifyTrustMark: subject's Trust Anchor %q is not one of this Resolver's Config.TrustAnchors", subject.trustAnchor)
	}
	if accreditation != RequireFederationAccreditation && accreditation != AcceptAnyFederationIssuer {
		return TrustMarkClaims{}, fmt.Errorf("federation: Resolver.VerifyTrustMark: accreditation must be RequireFederationAccreditation or AcceptAnyFederationIssuer")
	}
	tm, err := intfed.ParseTrustMark(raw.TrustMark)
	if err != nil {
		return TrustMarkClaims{}, fmt.Errorf("federation: parse trust mark: %w", err)
	}
	// intfed.ParseTrustMark refuses a Trust Mark without the kid of its
	// signing key (OpenID Federation 1.0 §7).

	// Resolved through subject's Trust Anchor alone, so the issuer's
	// chain, and the accreditation read below, are that federation's.
	within := r.withOnlyTrustAnchor(anchor)
	issuer, err := within.Resolve(ctx, tm.ClaimedIssuer())
	if err != nil {
		return TrustMarkClaims{}, fmt.Errorf("federation: resolve trust mark issuer %q through trust anchor %q: %w", tm.ClaimedIssuer(), anchor.EntityID, err)
	}
	claims, err := r.verifyTrustMarkAgainstJWKS(tm, issuer.jwks, subject.entityID, raw.TrustMarkType, tm.Algorithm(), r.deps.Clock.Now())
	if err != nil {
		return TrustMarkClaims{}, fmt.Errorf("federation: trust mark: %w", err)
	}
	trustAnchor, err := within.Resolve(ctx, anchor.EntityID)
	if err != nil {
		return TrustMarkClaims{}, fmt.Errorf("federation: resolve trust anchor %q: %w", anchor.EntityID, err)
	}
	if accreditation == RequireFederationAccreditation {
		if err := checkTrustMarkAccreditation(trustAnchor, claims); err != nil {
			return TrustMarkClaims{}, fmt.Errorf("federation: trust mark: %w", err)
		}
	}
	if err := r.checkTrustMarkDelegation(trustAnchor, tm, claims); err != nil {
		return TrustMarkClaims{}, fmt.Errorf("federation: trust mark: %w", err)
	}
	return claims, nil
}

// withOnlyTrustAnchor returns a copy of r that resolves through anchor
// alone, so a Trust Chain it finds necessarily ends there.
func (r *Resolver) withOnlyTrustAnchor(anchor TrustAnchor) *Resolver {
	within := *r
	within.trustAnchorsByID = map[string]TrustAnchor{anchor.EntityID: anchor}
	return &within
}

// TrustMarkAccreditation is VerifyTrustMark's required choice of whether
// the federation itself must accredit a Trust Mark's issuer. Verifying a
// Trust Mark (OpenID Federation 1.0 §7.3) only establishes that its
// issuer is some member of the federation — any member, including the
// entity the mark is about, can sign one of any type. Whether that
// issuer is recognised for the mark's type is the Trust Anchor's
// "trust_mark_issuers" claim, a federation policy (§17.5) this choice
// decides whether to apply. There is no default.
type TrustMarkAccreditation uint8

const (
	_ TrustMarkAccreditation = iota

	// RequireFederationAccreditation accepts a Trust Mark only if the
	// subject's Trust Anchor, which its issuer must be trusted through
	// too, lists the mark's
	// trust_mark_type in its "trust_mark_issuers" claim, and either that
	// type's list is empty (anyone may issue it) or it names the issuer.
	RequireFederationAccreditation

	// AcceptAnyFederationIssuer accepts a Trust Mark from any issuer
	// with a valid Trust Chain, leaving accreditation to the caller —
	// for a mark whose accreditation authority is established out of
	// band (§17.5). Check TrustMarkClaims.Issuer yourself before
	// relying on it.
	AcceptAnyFederationIssuer
)

// checkTrustMarkAccreditation applies RequireFederationAccreditation
// against trustAnchor's own "trust_mark_issuers" claim.
func checkTrustMarkAccreditation(trustAnchor ResolvedEntity, claims TrustMarkClaims) error {
	issuers, listed := trustAnchor.trustMarkIssuers[claims.TrustMarkType]
	if !listed {
		return fmt.Errorf("trust_mark_type %q is not in trust anchor %q's trust_mark_issuers", claims.TrustMarkType, trustAnchor.entityID)
	}
	if len(issuers) > 0 && !slices.Contains(issuers, claims.Issuer) {
		return fmt.Errorf("trust anchor %q does not accredit %q to issue trust_mark_type %q", trustAnchor.entityID, claims.Issuer, claims.TrustMarkType)
	}
	return nil
}

// checkTrustMarkDelegation requires and validates a "delegation" claim
// when trustAnchor names the mark's type in its "trust_mark_owners"
// claim (OpenID Federation 1.0 §7.3 step 8), and validates one the mark
// carries anyway (step 9): one whose type has no owner there can't be
// validated, since the owner's keys come from that claim (§7.2.2 step
// 9), so the mark is refused rather than its delegation ignored.
func (r *Resolver) checkTrustMarkDelegation(trustAnchor ResolvedEntity, tm intfed.TrustMark, claims TrustMarkClaims) error {
	owner, required := trustAnchor.trustMarkOwners[claims.TrustMarkType]
	if !required {
		if tm.ClaimedDelegation() != "" {
			return fmt.Errorf("the trust mark carries a delegation claim, but trust_mark_type %q has no owner in the trust anchor's trust_mark_owners claim to validate it against", claims.TrustMarkType)
		}
		return nil
	}
	if tm.ClaimedDelegation() == "" {
		return fmt.Errorf("trust_mark_type %q is named in the trust anchor's own trust_mark_owners claim, but the trust mark carries no delegation claim", claims.TrustMarkType)
	}
	delegation, err := intfed.ParseTrustMarkDelegation(tm.ClaimedDelegation())
	if err != nil {
		return fmt.Errorf("parse trust mark delegation: %w", err)
	}
	if _, err := r.verifyTrustMarkDelegationAgainstJWKS(delegation, owner.JWKS, owner.Subject, claims.Issuer, claims.TrustMarkType, delegation.Algorithm(), r.deps.Clock.Now()); err != nil {
		return fmt.Errorf("trust mark delegation: %w", err)
	}
	return nil
}

// verifyAgainstCandidateKeys resolves jwksRaw's own keys matching
// algorithm (once allowed lists it; a key for EdDSA also serves an
// Ed25519 token, and the reverse: jose.KeyServes) and kid — never
// empty, since the parser of each of these
// token types refuses one without (OpenID Federation 1.0 §7, §7.2.1, §8.3.2,
// §8.4.2, §8.7.2) — calling verify with each
// candidate's public key until one succeeds. Shared by every "parsed
// token type + its own Verify(pub, policy) signature" this file checks
// against a resolved JWKS (TrustMark, TrustMarkDelegation,
// TrustMarkStatusResponse) — extracted once a third near-identical copy
// of this exact loop was about to exist (see PR #274's own
// SonarCloud-duplication lesson for why this is done proactively here
// rather than reactively after a gate failure).
func verifyAgainstCandidateKeys[C any](allowed []fapi.SignatureAlgorithm, jwksRaw json.RawMessage, kid string, algorithm fapi.SignatureAlgorithm, verify func(pub crypto.PublicKey) (C, error)) (C, error) {
	var zero C
	if err := checkAlgorithm(allowed, algorithm); err != nil {
		return zero, err
	}
	candidates, skipped, err := jose.ParseJWKSetWithSkips(jwksRaw)
	if err != nil {
		return zero, fmt.Errorf("parse jwks: %w", err)
	}
	var lastErr error
	tried := false
	for _, c := range candidates {
		if !jose.KeyServes(c.Algorithm, algorithm) {
			continue
		}
		if c.KeyID != kid {
			continue
		}
		tried = true
		claims, err := verify(c.PublicKey)
		if err == nil {
			return claims, nil
		}
		lastErr = err
	}
	if !tried {
		return zero, fmt.Errorf("no candidate key found for algorithm %v kid %q among %d keys%s", algorithm, kid, len(candidates), jose.SkippedKeyReason(skipped, kid))
	}
	return zero, fmt.Errorf("signature verification failed against every candidate key: %w", lastErr)
}

// checkAlgorithm refuses algorithm, a signed federation JWT's own
// "alg", unless it's one of allowed (the Resolver's Config.Algorithms).
func checkAlgorithm(allowed []fapi.SignatureAlgorithm, algorithm fapi.SignatureAlgorithm) error {
	if !slices.Contains(allowed, algorithm) {
		return fmt.Errorf("algorithm %v is not in the resolver's Config.Algorithms", algorithm)
	}
	return nil
}

// verifyTrustMarkAgainstJWKS verifies tm against jwksRaw's own
// candidate keys.
func (r *Resolver) verifyTrustMarkAgainstJWKS(tm intfed.TrustMark, jwksRaw json.RawMessage, expectedSubject, expectedTrustMarkType string, algorithm fapi.SignatureAlgorithm, now time.Time) (TrustMarkClaims, error) {
	policy := intfed.TrustMarkVerifyPolicy{
		ExpectedSubject: expectedSubject, ExpectedTrustMarkType: expectedTrustMarkType,
		Algorithm: algorithm, Now: now, MaxClockSkew: r.cfg.Limits.MaxClockSkew,
	}
	return verifyAgainstCandidateKeys(r.algorithms, jwksRaw, tm.KeyID(), algorithm, func(pub crypto.PublicKey) (TrustMarkClaims, error) {
		return tm.Verify(pub, policy)
	})
}

// verifyTrustMarkDelegationAgainstJWKS verifies d against jwksRaw's own
// candidate keys.
func (r *Resolver) verifyTrustMarkDelegationAgainstJWKS(d intfed.TrustMarkDelegation, jwksRaw json.RawMessage, expectedIssuer, expectedSubject, expectedTrustMarkType string, algorithm fapi.SignatureAlgorithm, now time.Time) (intfed.TrustMarkDelegationClaims, error) {
	policy := intfed.TrustMarkDelegationVerifyPolicy{
		ExpectedIssuer: expectedIssuer, ExpectedSubject: expectedSubject, ExpectedTrustMarkType: expectedTrustMarkType,
		Algorithm: algorithm, Now: now, MaxClockSkew: r.cfg.Limits.MaxClockSkew,
	}
	return verifyAgainstCandidateKeys(r.algorithms, jwksRaw, d.KeyID(), algorithm, func(pub crypto.PublicKey) (intfed.TrustMarkDelegationClaims, error) {
		return d.Verify(pub, policy)
	})
}

// CheckTrustMarkStatus queries trustMarkToken's own issuer for its
// current status (OpenID Federation 1.0 §8.4) and returns the verified
// response claims. It says only whether the issuer still considers the
// mark active, not that the mark is valid: call it after VerifyTrustMark
// has accepted the mark, never instead of it. §8.4: "The query MUST be sent to the Trust Mark
// Issuer" — trustMarkToken's own unverified "iss" claim names it, and
// that issuer is resolved as a fresh Trust Chain (the same way
// VerifyTrustMark already establishes trust in a Trust Mark's issuer)
// before its published federation_trust_mark_status_endpoint is ever
// queried or its response ever trusted. That endpoint is read from the
// issuer's own Entity Configuration, which §8.4 says it "MUST be
// published directly in", never from metadata a superior sets. A
// response issued more than Limits.MaxTrustMarkStatusAge before the
// Resolver's clock (DefaultMaxTrustMarkStatusAge when unset) is
// refused: the response carries no exp, and an old "active" answer
// replayed after revocation would otherwise stay valid forever.
//
// A Trust Mark Issuer that answers with HTTP 404 for an unknown Trust
// Mark (§8.4.2's own "MUST respond with an HTTP status code 404") surfaces here as
// fapihttp.ErrUnexpectedStatus wrapping that status code — the same as
// any other unexpected status from a Fetch/Post call, not a dedicated
// typed error in this first version.
func (r *Resolver) CheckTrustMarkStatus(ctx context.Context, trustMarkToken string) (TrustMarkStatusResponseClaims, error) {
	if trustMarkToken == "" {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: Resolver.CheckTrustMarkStatus: trustMarkToken is empty")
	}
	tm, err := intfed.ParseTrustMark(trustMarkToken)
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: parse trust mark: %w", err)
	}

	issuer, err := r.Resolve(ctx, tm.ClaimedIssuer())
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: resolve trust mark issuer %q: %w", tm.ClaimedIssuer(), err)
	}
	// §8.4: the status endpoint "MUST be published directly in Entity
	// Configuration metadata and not in Subordinate Statements", so it
	// is read from the issuer's own Entity Configuration, never from
	// Resolved Metadata a superior's metadata or policy could set.
	issuerMeta, err := parseEntityMetadata(issuer.configurationMetadata)
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: parse trust mark issuer's own federation_entity metadata: %w", err)
	}
	if issuerMeta.TrustMarkStatusEndpoint == "" {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: trust mark issuer %q published no federation_trust_mark_status_endpoint", tm.ClaimedIssuer())
	}
	endpoint, err := url.Parse(issuerMeta.TrustMarkStatusEndpoint)
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: parse trust mark issuer's own status endpoint: %w", err)
	}

	body := url.Values{"trust_mark": {trustMarkToken}}.Encode()
	res, err := r.deps.HTTP.Post(ctx, fapihttp.PostRequest{
		URL: endpoint, Body: []byte(body), ContentType: "application/x-www-form-urlencoded",
		ExpectedContentType: "application/trust-mark-status-response+jwt",
	})
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: query trust mark status: %w", err)
	}

	response, err := intfed.ParseTrustMarkStatusResponse(strings.TrimSpace(string(res.Body)))
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: parse trust mark status response: %w", err)
	}
	claims, err := verifyAgainstCandidateKeys(r.algorithms, issuer.jwks, response.KeyID(), response.Algorithm(), func(pub crypto.PublicKey) (TrustMarkStatusResponseClaims, error) {
		return response.Verify(pub, intfed.TrustMarkStatusResponseVerifyPolicy{
			ExpectedIssuer: tm.ClaimedIssuer(), ExpectedTrustMark: trustMarkToken,
			Algorithm: response.Algorithm(), Now: r.deps.Clock.Now(), MaxClockSkew: r.cfg.Limits.MaxClockSkew,
			MaxAge: r.maxTrustMarkStatusAge(),
		})
	})
	if err != nil {
		return TrustMarkStatusResponseClaims{}, fmt.Errorf("federation: trust mark status response: %w", err)
	}
	return claims, nil
}
