package federation

import (
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

// createStatementParams describes one Entity Statement to create — either an
// Entity Configuration (set Subject equal to Issuer) or a Subordinate
// Statement (set Subject to the immediate subordinate this statement is
// about). createStatement does not decide which variant this is; it only
// enforces that the two variants' own claims aren't mixed — see its own
// validation.
type createStatementParams struct {
	// Signer produces the statement's signature — the issuing entity's
	// own federation key, never the subject's.
	Signer crypto.Signer

	// Algorithm the statement is signed with. Signer's key must match
	// it.
	Algorithm fapi.SignatureAlgorithm

	// KeyID is recorded in the statement's "kid" header — required
	// so a verifier can select the right key from Issuer's own
	// published jwks without trial and error.
	KeyID string

	// Issuer is the "iss" claim — the entity issuing this statement.
	Issuer string

	// Subject is the "sub" claim — the entity this statement is about.
	// Equal to Issuer for an Entity Configuration; the immediate
	// subordinate's identifier for a Subordinate Statement.
	Subject string

	// Now is the statement's issuance time ("iat").
	Now time.Time

	// Lifetime bounds how long the statement is valid for (exp = Now +
	// Lifetime).
	Lifetime time.Duration

	// JWKS is the "jwks" claim: Issuer's own published federation
	// signing keys, already encoded as a JWK Set (RFC 7517 §5) JSON
	// object — e.g. the result of marshaling a keys.PublicKeySet. These
	// files build no key material of their own: an issuer takes it
	// from its key manager.
	JWKS json.RawMessage

	// Metadata is the "metadata" claim, if any — entity-type identifier
	// to that type's raw metadata object. Optional.
	Metadata map[string]json.RawMessage

	// AuthorityHints is the "authority_hints" claim — Issuer's own
	// immediate superiors. Only meaningful (and only accepted) when
	// Subject equals Issuer; see createStatementParams' own doc comment.
	AuthorityHints []string

	// MetadataPolicy is the "metadata_policy" claim — the constraints
	// Issuer places on Subject's (and Subject's own subordinates')
	// metadata. Only meaningful (and only accepted) when Subject does
	// not equal Issuer.
	MetadataPolicy MetadataPolicy

	// MetadataPolicyCritical is the "metadata_policy_crit" claim. Only
	// meaningful (and only accepted) when Subject does not equal
	// Issuer.
	MetadataPolicyCritical []string

	// SourceEndpoint is the "source_endpoint" claim — the
	// federation_fetch_endpoint URL this statement is served from. Only
	// meaningful (and only accepted) when Subject does not equal
	// Issuer.
	SourceEndpoint string

	// Constraints is the "constraints" claim (OpenID Federation 1.0
	// §6.2) — restrictions Issuer places on Trust Chains passing
	// through it. Only meaningful (and only accepted) when Subject
	// does not equal Issuer.
	Constraints *Constraints

	// TrustMarks is the "trust_marks" claim (OpenID Federation 1.0 §7)
	// — Trust Marks Issuer holds about itself. Only meaningful (and
	// only accepted) when Subject equals Issuer (an Entity
	// Configuration); parseTrustMark and Resolver.VerifyTrustMark
	// are what read one back.
	TrustMarks []RawTrustMark

	// TrustMarkOwners is the "trust_mark_owners" claim (OpenID
	// Federation 1.0 §7.2), keyed by trust_mark_type — set only by a
	// Trust Anchor, naming each Trust Mark type's real owner and that
	// owner's own keys. Only meaningful (and only accepted) when
	// Subject equals Issuer (an Entity Configuration).
	TrustMarkOwners map[string]TrustMarkOwner

	// TrustMarkIssuers is the "trust_mark_issuers" claim (OpenID
	// Federation 1.0 §3.1.2), keyed by trust_mark_type — set only by a
	// Trust Anchor, naming the Entity Identifiers accredited to issue
	// each type (an empty list: anyone may). Only accepted when Subject
	// equals Issuer (an Entity Configuration).
	TrustMarkIssuers map[string][]string
}

// validateCreateParams checks p's required fields and (via
// validateClaimMixing) its Entity Configuration/Subordinate Statement
// claim-mixing invariant — split
// out of createStatement purely to keep that function's own cognitive
// complexity manageable.
func validateCreateParams(p createStatementParams) error {
	if p.Signer == nil {
		return fmt.Errorf("federation: signer is nil")
	}
	if !p.Algorithm.IsValid() {
		return fmt.Errorf("federation: invalid algorithm %v", p.Algorithm)
	}
	if p.Issuer == "" {
		return fmt.Errorf("federation: issuer is empty")
	}
	if p.Subject == "" {
		return fmt.Errorf("federation: subject is empty")
	}
	if p.Now.IsZero() {
		return fmt.Errorf("federation: now is zero")
	}
	if p.Lifetime <= 0 {
		return fmt.Errorf("federation: lifetime must be positive")
	}
	if len(p.JWKS) == 0 {
		return fmt.Errorf("federation: jwks is empty")
	}
	if p.KeyID == "" {
		return fmt.Errorf("federation: key ID is empty: every Entity Statement's header needs a kid")
	}
	if err := validateKeyIDs(p.JWKS); err != nil {
		return err
	}
	if err := refusePrivateKeyMembers(p.JWKS); err != nil {
		return err
	}
	for trustMarkType, owner := range p.TrustMarkOwners {
		if len(owner.JWKS) == 0 {
			continue
		}
		if err := refusePrivateKeyMembers(owner.JWKS); err != nil {
			return fmt.Errorf("trust_mark_owners %q: %w", trustMarkType, err)
		}
	}
	return validateClaimMixing(p)
}

// validateClaimMixing enforces that p carries only Entity Configuration
// claims when Issuer equals Subject, and only Subordinate Statement
// claims otherwise.
func validateClaimMixing(p createStatementParams) error {
	selfSigned := p.Issuer == p.Subject
	if selfSigned && (p.MetadataPolicy != nil || p.MetadataPolicyCritical != nil || p.SourceEndpoint != "" || p.Constraints != nil) {
		return fmt.Errorf("federation: metadata_policy, metadata_policy_crit, source_endpoint and constraints are Subordinate Statement claims, but issuer equals subject (an Entity Configuration)")
	}
	if !selfSigned && p.AuthorityHints != nil {
		return fmt.Errorf("federation: authority_hints is an Entity Configuration claim, but issuer does not equal subject (a Subordinate Statement)")
	}
	if !selfSigned && p.TrustMarks != nil {
		return fmt.Errorf("federation: trust_marks is an Entity Configuration claim, but issuer does not equal subject (a Subordinate Statement)")
	}
	if !selfSigned && p.TrustMarkIssuers != nil {
		return fmt.Errorf("federation: trust_mark_issuers is an Entity Configuration claim, but issuer does not equal subject (a Subordinate Statement)")
	}
	if !selfSigned && p.TrustMarkOwners != nil {
		return fmt.Errorf("federation: trust_mark_owners is an Entity Configuration claim, but issuer does not equal subject (a Subordinate Statement)")
	}
	return nil
}

// createStatement builds and signs an Entity Statement for p. It refuses to sign
// a statement parseStatement would refuse, and content OpenID Federation 1.0
// forbids that a consumer would act on: a metadata_policy
// validateMetadataPolicy refuses, federation_entity in allowed_entity_types, a
// Trust Mark listed under a type other than its own, and
// openid_provider metadata whose issuer isn't the Entity Identifier.
func createStatement(p createStatementParams) (string, error) {
	return buildStatement(p, true)
}

// createStatementUncheckedForTesting is createStatement without the checks on the
// statement's content (validateStatementContent and the parseStatement round
// trip): only the signer, identifiers, lifetime, keys and claim
// placement are checked. It exists so tests can build the statements a
// non-conformant issuer would publish, to check how a consumer handles
// them; nothing else calls it.
func createStatementUncheckedForTesting(p createStatementParams) (string, error) {
	return buildStatement(p, false)
}

func buildStatement(p createStatementParams, checked bool) (string, error) {
	if err := validateCreateParams(p); err != nil {
		return "", err
	}
	if checked {
		if err := validateStatementContent(p); err != nil {
			return "", err
		}
	}

	claims := statementWireClaims(p)
	if checked {
		if err := checkRoundTrip(claims); err != nil {
			return "", err
		}
	}

	return signClaims(p.Signer, p.Algorithm, p.KeyID, jwtType, claims)
}

// statementWireClaims is the claims of the Entity Statement p describes,
// in their wire shape — split out of buildStatement to keep its cognitive
// complexity manageable.
func statementWireClaims(p createStatementParams) map[string]any {
	claims := map[string]any{
		"iss":  p.Issuer,
		"sub":  p.Subject,
		"iat":  p.Now.Unix(),
		"exp":  p.Now.Add(p.Lifetime).Unix(),
		"jwks": json.RawMessage(p.JWKS),
	}
	if p.Metadata != nil {
		claims["metadata"] = p.Metadata
	}
	if p.AuthorityHints != nil {
		claims["authority_hints"] = p.AuthorityHints
	}
	if p.MetadataPolicy != nil {
		claims["metadata_policy"] = p.MetadataPolicy
	}
	if p.MetadataPolicyCritical != nil {
		claims["metadata_policy_crit"] = p.MetadataPolicyCritical
	}
	if p.SourceEndpoint != "" {
		claims["source_endpoint"] = p.SourceEndpoint
	}
	if p.Constraints != nil {
		claims["constraints"] = constraintsWireValue(*p.Constraints)
	}
	if p.TrustMarks != nil {
		claims["trust_marks"] = trustMarksWireValue(p.TrustMarks)
	}
	if p.TrustMarkOwners != nil {
		claims["trust_mark_owners"] = trustMarkOwnersWireValue(p.TrustMarkOwners)
	}
	if p.TrustMarkIssuers != nil {
		claims["trust_mark_issuers"] = trustMarkIssuersWireValue(p.TrustMarkIssuers)
	}
	return claims
}

// trustMarksWireValue is trust_marks' wire shape.
func trustMarksWireValue(marks []RawTrustMark) []map[string]string {
	out := make([]map[string]string, len(marks))
	for i, tm := range marks {
		out[i] = map[string]string{"trust_mark_type": tm.TrustMarkType, "trust_mark": tm.TrustMark}
	}
	return out
}

// trustMarkOwnersWireValue is trust_mark_owners' wire shape.
func trustMarkOwnersWireValue(owners map[string]TrustMarkOwner) map[string]map[string]any {
	out := make(map[string]map[string]any, len(owners))
	for trustMarkType, o := range owners {
		out[trustMarkType] = map[string]any{"sub": o.Subject, "jwks": json.RawMessage(o.JWKS)}
	}
	return out
}

// trustMarkIssuersWireValue is trust_mark_issuers' wire shape: a type
// with no issuers listed is sent as [], not null.
func trustMarkIssuersWireValue(issuers map[string][]string) map[string][]string {
	out := make(map[string][]string, len(issuers))
	for trustMarkType, ids := range issuers {
		if ids == nil {
			ids = []string{}
		}
		out[trustMarkType] = ids
	}
	return out
}

// constraintsWireValue builds the wire shape parseConstraints expects
// back — a plain map rather than a struct with json tags, so
// max_path_length is omitted entirely when HasMaxPathLength is false
// rather than round-tripping as an explicit 0 (a meaningfully
// different constraint; see Constraints' own doc comment).
func constraintsWireValue(c Constraints) map[string]any {
	out := map[string]any{}
	if c.HasMaxPathLength {
		out["max_path_length"] = c.MaxPathLength
	}
	if c.NamingConstraints != nil {
		nc := map[string]any{}
		if c.NamingConstraints.Permitted != nil {
			nc["permitted"] = c.NamingConstraints.Permitted
		}
		if c.NamingConstraints.Excluded != nil {
			nc["excluded"] = c.NamingConstraints.Excluded
		}
		out["naming_constraints"] = nc
	}
	if c.AllowedEntityTypes != nil {
		out["allowed_entity_types"] = c.AllowedEntityTypes
	}
	return out
}
