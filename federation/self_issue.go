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

	// Algorithm is the algorithm this entity's federation signing key
	// signs with: EntityConfiguration asks Dependencies.Keys for its
	// keys.FederationEntitySigning key of this algorithm, and publishes
	// the manager's keys of it as the "jwks" claim. Required.
	Algorithm fapi.SignatureAlgorithm

	// AdditionalPublishedAlgorithms are further algorithms whose
	// keys.FederationEntitySigning keys the Entity Configuration also
	// publishes, after Algorithm's and in this order, for a change from
	// one algorithm to another: list the algorithm to move to before
	// signing with it, so a superior can vouch for its key first, and
	// the one moved from afterwards, while statements it signed are
	// still in use. The entity signs with Algorithm only. Empty (the
	// default) publishes Algorithm's keys alone.
	//
	// NewSelfIssuer refuses an entry that isn't a defined algorithm, is
	// Algorithm itself, or is listed twice. EntityConfiguration fails
	// when Dependencies.Keys has no key of a listed algorithm: it never
	// publishes a shorter set than this asks for.
	AdditionalPublishedAlgorithms []fapi.SignatureAlgorithm
}

// SelfIssueDependencies are a SelfIssuer's injected collaborators.
// NewSelfIssuer rejects a nil value for either field — there is no
// implicit default key manager or clock.
type SelfIssueDependencies struct {
	// Keys holds this entity's federation signing key, under
	// keys.FederationEntitySigning and Config.Algorithm — distinct from
	// (and never reused as) whatever key a client or server signs
	// OAuth/OIDC artifacts with, matching this module's key separation
	// for every other signing use (ARCHITECTURE.md). The server's and
	// the client's own key manager serves, when it holds that purpose;
	// keys.NewKeyManagerFromSigners makes one from a key, or from the
	// HSM or KMS signer that holds it.
	//
	// EntityConfiguration asks it for the current key each time it
	// signs, so a rotation needs no new SelfIssuer, and publishes every
	// key it reports as currently valid (a keys.RotatingKeyManager's
	// outgoing key included) as the "jwks" claim every self-signed
	// Entity Configuration carries (OpenID Federation 1.0 §3.1) — what
	// a verifier checks EntityConfiguration's own signature against —
	// followed by its keys of each algorithm in
	// Config.AdditionalPublishedAlgorithms.
	//
	// The dependencies print [REDACTED] for Keys and refuse to be
	// encoded: see ErrIssueDependenciesSerialization.
	Keys keys.KeyManager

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
// list in it too) and cfg.AdditionalPublishedAlgorithms before
// validating them, and the SelfIssuer keeps only those copies, so
// changing the caller's afterwards changes no Entity Configuration it
// signs.
func NewSelfIssuer(cfg SelfIssueConfig, deps SelfIssueDependencies) (*SelfIssuer, error) {
	// Copied before anything reads it, so what's validated is what's
	// kept.
	cfg = cfg.clone()
	if cfg.EntityID == "" {
		return nil, fmt.Errorf("federation: SelfIssueConfig.EntityID is required")
	}
	if err := ValidEntityID(cfg.EntityID); err != nil {
		return nil, fmt.Errorf("federation: SelfIssueConfig.EntityID: %w", err)
	}
	if cfg.Lifetime <= 0 {
		return nil, fmt.Errorf("federation: SelfIssueConfig.Lifetime must be positive")
	}
	if err := validateIssuerKeys("Self", cfg.Algorithm, deps.Keys); err != nil {
		return nil, err
	}
	if err := validateAdditionalPublishedAlgorithms("Self", cfg.Algorithm, cfg.AdditionalPublishedAlgorithms); err != nil {
		return nil, err
	}
	if deps.Clock == nil {
		return nil, fmt.Errorf("federation: SelfIssueDependencies.Clock is required")
	}
	return &SelfIssuer{cfg: cfg, deps: &deps}, nil
}

// clone returns c with a copy of AuthorityHints, of TrustMarkIssuers,
// each of its lists included, and of AdditionalPublishedAlgorithms, nil
// staying nil.
func (c SelfIssueConfig) clone() SelfIssueConfig {
	c.AuthorityHints = slices.Clone(c.AuthorityHints)
	c.AdditionalPublishedAlgorithms = slices.Clone(c.AdditionalPublishedAlgorithms)
	c.TrustMarkIssuers = maps.Clone(c.TrustMarkIssuers)
	for trustMarkType, issuers := range c.TrustMarkIssuers {
		c.TrustMarkIssuers[trustMarkType] = slices.Clone(issuers)
	}
	return c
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
// It asks Dependencies.Keys for the entity's current federation signing
// key and for the keys it publishes, and signs under ctx, as every
// issuer in this package does: the context reaches the key manager's
// PublicKey and Sign. It fails when the manager reports a key with no
// kid, signs with a key other than the one it reported, or publishes a
// set that leaves its own signing key out, so an Entity Configuration
// never carries keys its signature doesn't verify against.
func (s *SelfIssuer) EntityConfiguration(ctx context.Context, p EntityConfigurationParams) (string, error) {
	signer, kid, err := signingKey(ctx, s.deps.Keys, s.cfg.Algorithm)
	if err != nil {
		return "", err
	}
	jwks, published, err := publishedKeys(ctx, s.deps.Keys, s.cfg.Algorithm, s.cfg.AdditionalPublishedAlgorithms)
	if err != nil {
		return "", err
	}
	if !publishes(published, kid, signer.Public()) {
		return "", fmt.Errorf("federation: the key manager's published %v keys don't include its signing key %q", keys.FederationEntitySigning, kid)
	}
	token, err := intfed.Create(intfed.CreateParams{
		Signer: signer, Algorithm: s.cfg.Algorithm, KeyID: kid,
		Issuer: s.cfg.EntityID, Subject: s.cfg.EntityID,
		Now: s.deps.Clock.Now(), Lifetime: s.cfg.Lifetime,
		JWKS: jwks, Metadata: p.Metadata, AuthorityHints: s.cfg.AuthorityHints,
		TrustMarkIssuers: s.cfg.TrustMarkIssuers,
		TrustMarks:       p.TrustMarks,
	})
	if err != nil {
		return "", fmt.Errorf("federation: self-issue entity configuration: %w", err)
	}
	return token, nil
}
