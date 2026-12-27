package federation

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// SelfIssueConfig configures a SelfIssuer's own Entity Identifier and
// Trust Chain routing. It is copied by NewSelfIssuer, the contents of
// its slices and map included; mutating a SelfIssueConfig after passing
// it to NewSelfIssuer has no effect.
type SelfIssueConfig struct {
	// EntityID is this entity's own Entity Identifier (OpenID
	// Federation 1.0 §1.2) — an https URL, conventionally the same
	// origin EntityConfiguration's output is served from (at
	// WellKnownPath). Required.
	EntityID string

	// AuthorityHints is the "authority_hints" claim (OpenID Federation
	// 1.0 §3.1): the Entity Identifier(s) of this entity's Immediate
	// Superior(s) in a federation, whose Subordinate Statement about
	// this entity a Resolver fetches next while walking a Trust Chain
	// rooted at this entity. Nil for an entity with no federation
	// superior of its own (a Trust Anchor, or one establishing trust
	// some other way) — EntityConfiguration then produces a statement
	// with no path onward, exactly as Resolver.Resolve's own "no
	// authority_hints and not a configured trust anchor" error expects
	// unless this entity is itself a pre-configured TrustAnchor for
	// whichever Resolver is asked to resolve it.
	AuthorityHints []string

	// TrustMarkIssuers is the "trust_mark_issuers" claim (OpenID
	// Federation 1.0 §3.1.2) a Trust Anchor publishes: for each Trust
	// Mark type, the Entity Identifiers accredited to issue it, or an
	// empty list if anyone may. Resolver.VerifyTrustMark enforces it
	// under RequireFederationAccreditation. Nil for any entity that
	// isn't a Trust Anchor.
	TrustMarkIssuers map[string][]string

	// Lifetime bounds how far in the future EntityConfiguration's own
	// "exp" claim is set, relative to Dependencies.Clock. Required —
	// there is no implicit default.
	Lifetime time.Duration
}

// SelfIssueDependencies are a SelfIssuer's injected collaborators.
// NewSelfIssuer rejects a nil/zero value for every field — there is no
// implicit default signer, key, or clock.
type SelfIssueDependencies struct {
	// Signer produces this entity's own Entity Configuration signature
	// — its federation signing key, distinct from (and never reused as)
	// whatever key a client or server package's own Config already
	// signs OAuth/OIDC artifacts with, matching this module's existing
	// key-separation precedent for every other signing use
	// (ARCHITECTURE.md).
	//
	// Wrap the key, or the HSM or KMS signer that holds it, with
	// keys.HoldSigner. The dependencies print [REDACTED] for Signer and
	// refuse to be encoded: see ErrIssueDependenciesSerialization.
	Signer keys.SignerHandle

	// Algorithm Signer signs with.
	Algorithm fapi.SignatureAlgorithm

	// KeyID identifies Signer's key within JWKS — recorded in every
	// Entity Configuration's "kid" header so a verifier can select the
	// right key from JWKS without trial and error.
	KeyID string

	// JWKS is this entity's own published federation signing key(s), as
	// a JWK Set (RFC 7517 §5) JSON object — the "jwks" claim every
	// self-signed Entity Configuration carries (OpenID Federation 1.0
	// §3.1), and what a verifier checks EntityConfiguration's own
	// signature against (Resolver.verifySelfSigned's own rule,
	// generalized to any self-signed statement).
	JWKS json.RawMessage

	Clock Clock
}

// SelfIssuer signs this entity's own Entity Configuration — the "thin,
// role-specific glue" doc.go describes client/server as each needing
// over this package, factored here since both need the identical
// capability. Construct one with NewSelfIssuer.
type SelfIssuer struct {
	cfg  SelfIssueConfig
	deps *SelfIssueDependencies
}

// NewSelfIssuer validates cfg and deps and returns a SelfIssuer.
//
// NewSelfIssuer copies cfg.AuthorityHints, cfg.TrustMarkIssuers (each
// list in it too) and deps.JWKS before validating them, and the
// SelfIssuer keeps only those copies, so changing the caller's
// afterwards changes no Entity Configuration it signs.
func NewSelfIssuer(cfg SelfIssueConfig, deps SelfIssueDependencies) (*SelfIssuer, error) {
	// Copied before anything reads them, so what's validated is what's
	// kept.
	cfg, deps = cfg.clone(), deps.clone()
	if cfg.EntityID == "" {
		return nil, fmt.Errorf("federation: SelfIssueConfig.EntityID is required")
	}
	if err := ValidEntityID(cfg.EntityID); err != nil {
		return nil, fmt.Errorf("federation: SelfIssueConfig.EntityID: %w", err)
	}
	if cfg.Lifetime <= 0 {
		return nil, fmt.Errorf("federation: SelfIssueConfig.Lifetime must be positive")
	}
	if deps.Signer == (keys.SignerHandle{}) {
		return nil, fmt.Errorf("federation: SelfIssueDependencies.Signer is required")
	}
	if len(deps.JWKS) == 0 {
		return nil, fmt.Errorf("federation: SelfIssueDependencies.JWKS is required")
	}
	if deps.Clock == nil {
		return nil, fmt.Errorf("federation: SelfIssueDependencies.Clock is required")
	}
	return &SelfIssuer{cfg: cfg, deps: &deps}, nil
}

// clone returns c with a copy of AuthorityHints and of TrustMarkIssuers,
// each of its lists included, nil staying nil.
func (c SelfIssueConfig) clone() SelfIssueConfig {
	c.AuthorityHints = slices.Clone(c.AuthorityHints)
	c.TrustMarkIssuers = maps.Clone(c.TrustMarkIssuers)
	for trustMarkType, issuers := range c.TrustMarkIssuers {
		c.TrustMarkIssuers[trustMarkType] = slices.Clone(issuers)
	}
	return c
}

// clone returns d with a copy of JWKS, nil staying nil. Signer and Clock
// are collaborators, kept as they are.
func (d SelfIssueDependencies) clone() SelfIssueDependencies {
	d.JWKS = slices.Clone(d.JWKS)
	return d
}

// EntityConfigurationParams is what one Entity Configuration carries
// beyond what its issuer was configured with: SelfIssuer's,
// server.Server's and client.Client's EntityConfiguration all take it.
type EntityConfigurationParams struct {
	// Metadata is the "metadata" claim: an object for each Entity Type,
	// e.g. federation_entity plus openid_relying_party or
	// openid_provider, whichever role-specific metadata the caller
	// already builds for its own OAuth/OIDC discovery document.
	Metadata map[string]json.RawMessage

	// TrustMarks become the "trust_marks" claim (OpenID Federation 1.0
	// §3.1.2): Trust Marks other entities have issued about this one,
	// each as its type and signed JWT, published unchanged and
	// unverified. They are given per call, not configured once, because
	// Trust Marks expire and get reissued. Nil leaves the claim out.
	TrustMarks []RawTrustMark
}

// EntityConfiguration signs and returns this entity's own Entity
// Configuration (OpenID Federation 1.0 §3.1: an Entity Statement with
// iss == sub == Config.EntityID) carrying p. The returned token is an
// entity-statement+jwt compact serialization meant to be served
// verbatim, with Content-Type EntityStatementContentType, at
// Config.EntityID+WellKnownPath — this package does not itself serve
// HTTP, matching every other role package's own transport-agnostic
// design (ARCHITECTURE.md design rule 6).
//
// It signs under ctx with a Dependencies.Signer that is a
// keys.ContextSigner, as every issuer in this package does: a signer
// without SignContext can't be interrupted.
func (s *SelfIssuer) EntityConfiguration(ctx context.Context, p EntityConfigurationParams) (string, error) {
	token, err := intfed.Create(intfed.CreateParams{
		Signer: underContext(ctx, s.deps.Signer), Algorithm: s.deps.Algorithm, KeyID: s.deps.KeyID,
		Issuer: s.cfg.EntityID, Subject: s.cfg.EntityID,
		Now: s.deps.Clock.Now(), Lifetime: s.cfg.Lifetime,
		JWKS: s.deps.JWKS, Metadata: p.Metadata, AuthorityHints: s.cfg.AuthorityHints,
		TrustMarkIssuers: s.cfg.TrustMarkIssuers,
		TrustMarks:       p.TrustMarks,
	})
	if err != nil {
		return "", fmt.Errorf("federation: self-issue entity configuration: %w", err)
	}
	return token, nil
}
