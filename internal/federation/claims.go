package federation

import (
	"encoding/json"
	"fmt"
	"time"

	"go.idfoundry.dev/fapigo/internal/numericdate"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// jwtType is the JWS "typ" header value every Entity Statement carries
// (OpenID Federation 1.0 §3.1/§3.2) — unlike internal/requestobject's
// own jwtType, this one is mandatory, not merely recommended; see
// ErrWrongType's own doc comment.
const jwtType = "entity-statement+jwt"

// PolicyOperators is one metadata claim's set of policy operators —
// operator name (e.g. "value", "subset_of") to its raw JSON argument.
// See ApplyPolicy.
type PolicyOperators map[string]json.RawMessage

// MetadataPolicy is a Subordinate Statement's "metadata_policy" claim:
// entity-type identifier (e.g. "openid_provider") to claim name (e.g.
// "id_token_signing_alg_values_supported") to that claim's
// PolicyOperators.
type MetadataPolicy map[string]map[string]PolicyOperators

// Claims is a parsed Entity Statement payload — the claims common to
// both an Entity Configuration (iss == sub, self-issued) and a
// Subordinate Statement (iss != sub, issued by an immediate superior
// about the entity named in sub), plus each variant's own claims. This
// package does not itself decide which variant a given Claims value
// is; a caller distinguishes by comparing Issuer and Subject, or by
// which fields it expects to be populated — the same "the JWT proves
// what it proves, policy decides what that means" split
// internal/requestobject's Claims already draws.
//
// Metadata is entity-type identifier to that type's raw metadata
// object — this package has no opinion on any entity type's own
// metadata schema (openid_provider, openid_relying_party,
// federation_entity, ...), matching the same "typed accessor over raw
// JSON, decided by the caller" precedent extension.Registry already
// uses for custom parameters.
type Claims struct {
	Issuer  string
	Subject string

	IssuedAt  time.Time
	ExpiresAt time.Time

	// JWKS is the statement's raw "jwks" claim (a JWK Set, RFC 7517
	// §5) — the issuer's own published federation signing keys, unless
	// this is an Explicit Registration Response (not modeled by this
	// package yet; see doc.go), the one case OpenID Federation 1.0
	// §3.1.1 lets it be absent (§12.2.3). Use jose.ParseJWKSet to resolve it into
	// usable keys; kept raw here rather than pre-parsed so a malformed
	// or unsupported entry in the set doesn't fail claims parsing
	// itself, mirroring jose.ParseJWKSet's own "one bad entry doesn't
	// invalidate the set" stance.
	JWKS json.RawMessage

	// Metadata is the statement's "metadata" claim, if present — nil
	// means the statement carries none (a Subordinate Statement that
	// only narrows via MetadataPolicy, without asserting metadata of
	// its own, is a normal shape).
	Metadata map[string]json.RawMessage

	// AuthorityHints is an Entity Configuration's own "authority_hints"
	// claim: the entity's immediate superiors, in no particular
	// preference order (OpenID Federation 1.0 §3.1). Empty for a Trust
	// Anchor (which has none) and for any statement that isn't an
	// Entity Configuration.
	AuthorityHints []string

	// TrustAnchorHints is an Entity Configuration's own
	// "trust_anchor_hints" claim: the Trust Anchors the entity trusts
	// (OpenID Federation 1.0 §3.1.2). Nil when absent; never the empty
	// array, which Parse refuses.
	TrustAnchorHints []string

	// MetadataPolicy is a Subordinate Statement's own "metadata_policy"
	// claim — nil for an Entity Configuration, and a normal (not an
	// error) absence for a Subordinate Statement that doesn't
	// constrain its subordinate's metadata at all.
	MetadataPolicy MetadataPolicy

	// MetadataPolicyCritical is a Subordinate Statement's own
	// "metadata_policy_crit" claim (OpenID Federation 1.0 §3.1.3) —
	// non-standard policy operator names that MUST be understood and
	// processed; see ApplyPolicy and MergePolicy.
	MetadataPolicyCritical []string

	// SourceEndpoint is a Subordinate Statement's own "source_endpoint"
	// claim — the federation_fetch_endpoint URL this statement was (or
	// should be) fetched from, echoed back so a resolver can detect a
	// statement served from somewhere other than where it claims to
	// come from.
	SourceEndpoint string

	// Constraints is a Subordinate Statement's own "constraints" claim
	// (OpenID Federation 1.0 §6.2) — nil for an Entity Configuration,
	// and a normal (not an error) absence for a Subordinate Statement
	// that sets none.
	Constraints *Constraints

	// TrustMarks is an Entity Configuration's own "trust_marks" claim
	// (OpenID Federation 1.0 §7) — nil for a Subordinate Statement, and
	// a normal (not an error) absence for an Entity Configuration that
	// declares none. Each entry's own "trust_mark" JWT is retained raw,
	// unparsed and unverified — see doc.go's own "Trust Marks" section
	// for how a caller establishes trust in one.
	TrustMarks []RawTrustMark

	// TrustMarkOwners is an Entity Configuration's own "trust_mark_owners"
	// claim (OpenID Federation 1.0 §7.2), keyed by trust_mark_type — nil
	// for a Subordinate Statement, and a normal (not an error) absence
	// for an Entity Configuration that declares none. A Trust Anchor
	// publishes this to name, for a given Trust Mark type, both the
	// type's real owner and that owner's own keys (published directly
	// here, not resolved via a separate Trust Chain the way a Trust
	// Mark Issuer's keys are) — used to validate a "delegation" claim on
	// a Trust Mark of that type; see doc.go's own "Trust Marks" section.
	TrustMarkOwners map[string]TrustMarkOwner

	// TrustMarkIssuers is an Entity Configuration's own
	// "trust_mark_issuers" claim (OpenID Federation 1.0 §3.1.2), keyed by
	// trust_mark_type, each value the Entity Identifiers accredited to
	// issue Trust Marks of that type — an empty list meaning anyone may
	// (never a nil one: Parse refuses a type whose value is null).
	// Only meaningful for a Trust Anchor; nil when the claim is absent.
	TrustMarkIssuers map[string][]string
}

// RawTrustMark is one entry of an Entity Configuration's own
// "trust_marks" claim — the wrapper object's own "trust_mark_type" and
// "trust_mark" (a signed Trust Mark JWT) members, exactly as published,
// before ParseTrustMark or any trust decision is made about them.
type RawTrustMark struct {
	TrustMarkType string
	TrustMark     string
}

// TrustMarkOwner is one entry of an Entity Configuration's own
// "trust_mark_owners" claim (OpenID Federation 1.0 §7.2) — a Trust
// Mark type's real owner (Subject) and that owner's own JWK Set
// (JWKS), published directly by the Trust Anchor rather than resolved
// via a separate Trust Chain.
type TrustMarkOwner struct {
	Subject string
	JWKS    json.RawMessage
}

// Constraints is a Subordinate Statement's "constraints" claim (OpenID
// Federation 1.0 §6.2) — restrictions a superior places on the Trust
// Chains that may pass through it. A resolver (outside this package;
// see doc.go) is responsible for actually enforcing these while
// walking a chain; this package only parses them.
type Constraints struct {
	// MaxPathLength is the "max_path_length" constraint — the maximum
	// number of Intermediate Entities allowed between the entity
	// setting this constraint and the Trust Chain subject. Zero is a
	// meaningful value ("no Intermediates may appear"), distinct from
	// the constraint being absent — see HasMaxPathLength.
	MaxPathLength    int
	HasMaxPathLength bool

	// NamingConstraints is the "naming_constraints" constraint, if any —
	// restrictions on Subordinate Entity Identifiers' host names, in
	// RFC 5280 §4.2.1.10 domain-name-constraint syntax.
	NamingConstraints *NamingConstraints

	// AllowedEntityTypes is the "allowed_entity_types" constraint, if
	// any — nil means the claim was absent (no constraint; any Entity
	// Type is allowed); a non-nil, empty slice means the claim was
	// present as an empty array (OpenID Federation 1.0 §6.2.3: only the
	// federation_entity Entity Type — which this constraint MUST NOT
	// itself list, and which is always allowed regardless — is
	// permitted).
	AllowedEntityTypes []string
}

// NamingConstraints is Constraints' own "naming_constraints" member.
// A nil Permitted means the member was absent (no restriction); a
// non-nil, empty one means it was present as an empty array, which
// permits no name.
type NamingConstraints struct {
	Permitted []string
	Excluded  []string
}

func parseClaims(payload []byte) (Claims, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrMalformedClaims, err)
	}

	iss, sub, iat, exp, err := popRequiredClaims(raw)
	if err != nil {
		return Claims{}, err
	}
	if err := checkParsedClaimPlacement(raw, iss == sub); err != nil {
		return Claims{}, err
	}
	if err := refuseExplicitRegistrationClaims(raw); err != nil {
		return Claims{}, err
	}
	jwks, hasJWKS := raw["jwks"]
	if !hasJWKS {
		return Claims{}, fmt.Errorf("%w: missing \"jwks\"", ErrMalformedClaims)
	}
	if err := validateKeyIDs(jwks); err != nil {
		return Claims{}, err
	}
	delete(raw, "jwks")
	if err := rejectCriticalClaims(raw); err != nil {
		return Claims{}, err
	}

	c := Claims{
		Issuer:    iss,
		Subject:   sub,
		IssuedAt:  time.Unix(iat, 0),
		ExpiresAt: time.Unix(exp, 0),
		JWKS:      jwks,
	}

	if err := parseEntityConfigurationLists(raw, &c); err != nil {
		return Claims{}, err
	}
	if err := parseSubordinateClaims(raw, &c); err != nil {
		return Claims{}, err
	}
	if constraintsRaw, ok := raw["constraints"]; ok {
		constraints, err := parseConstraints(constraintsRaw)
		if err != nil {
			return Claims{}, fmt.Errorf("%w: constraints: %v", ErrMalformedClaims, err)
		}
		c.Constraints = &constraints
	}
	if err := parseTrustMarks(raw, &c); err != nil {
		return Claims{}, err
	}
	if err := parseTrustMarkOwners(raw, &c); err != nil {
		return Claims{}, err
	}
	if err := parseTrustMarkIssuers(raw, &c); err != nil {
		return Claims{}, err
	}

	return c, nil
}

// popRequiredClaims reads the four claims every Entity Statement must
// carry, "iss", "sub", "iat" and "exp", in that order, and removes each
// from raw — split out of parseClaims to keep its cognitive complexity
// manageable.
func popRequiredClaims(raw map[string]json.RawMessage) (iss, sub string, iat, exp int64, err error) {
	if iss, err = popRequiredString(raw, "iss"); err != nil {
		return "", "", 0, 0, err
	}
	if sub, err = popRequiredString(raw, "sub"); err != nil {
		return "", "", 0, 0, err
	}
	if iat, err = popRequiredInt64(raw, "iat"); err != nil {
		return "", "", 0, 0, err
	}
	if exp, err = popRequiredInt64(raw, "exp"); err != nil {
		return "", "", 0, 0, err
	}
	return iss, sub, iat, exp, nil
}

// parseEntityConfigurationLists parses raw's "metadata",
// "authority_hints" and "trust_anchor_hints" claims into c — split out
// of parseClaims to keep its cognitive complexity manageable.
func parseEntityConfigurationLists(raw map[string]json.RawMessage, c *Claims) error {
	if metadataRaw, ok := raw["metadata"]; ok {
		metadata, err := parseMetadataClaim(metadataRaw)
		if err != nil {
			return err
		}
		c.Metadata = metadata
	}
	if hintsRaw, ok := raw["authority_hints"]; ok {
		hints, err := parseEntityIdentifiers(hintsRaw, "authority_hints")
		if err != nil {
			return err
		}
		c.AuthorityHints = hints
	}
	if hintsRaw, ok := raw["trust_anchor_hints"]; ok {
		hints, err := parseEntityIdentifiers(hintsRaw, "trust_anchor_hints")
		if err != nil {
			return err
		}
		c.TrustAnchorHints = hints
	}
	return nil
}

// parseSubordinateClaims parses raw's "metadata_policy",
// "metadata_policy_crit" and "source_endpoint" claims into c — split
// out of parseClaims to keep its cognitive complexity manageable.
func parseSubordinateClaims(raw map[string]json.RawMessage, c *Claims) error {
	if policyRaw, ok := raw["metadata_policy"]; ok {
		var policy MetadataPolicy
		if err := json.Unmarshal(policyRaw, &policy); err != nil {
			return fmt.Errorf("%w: metadata_policy: %v", ErrMalformedClaims, err)
		}
		c.MetadataPolicy = policy
	}
	if critRaw, ok := raw["metadata_policy_crit"]; ok {
		crit, err := parseNonEmptyStrings(critRaw, "metadata_policy_crit")
		if err != nil {
			return err
		}
		c.MetadataPolicyCritical = crit
	}
	if sourceRaw, ok := raw["source_endpoint"]; ok {
		source, err := parseSourceEndpoint(sourceRaw)
		if err != nil {
			return err
		}
		c.SourceEndpoint = source
	}
	return nil
}

// subordinateOnlyClaims and entityConfigurationOnlyClaims are the
// claims OpenID Federation 1.0 §3.2 (steps 14 to 23) allows in only one
// kind of Entity Statement.
var (
	subordinateOnlyClaims         = []string{"metadata_policy", "metadata_policy_crit", "constraints", "source_endpoint"}
	entityConfigurationOnlyClaims = []string{"authority_hints", "trust_anchor_hints", "trust_marks", "trust_mark_issuers", "trust_mark_owners"}
)

// checkParsedClaimPlacement refuses a statement carrying a claim its
// kind may not: §3.2's validation steps 14 to 23, e.g. "If the
// metadata_policy Claim is present, the Entity Statement MUST be a
// Subordinate Statement". selfSigned is iss == sub, an Entity
// Configuration. Create checks the same when building one
// (validateClaimMixing).
func checkParsedClaimPlacement(raw map[string]json.RawMessage, selfSigned bool) error {
	forbidden, kind := subordinateOnlyClaims, "an Entity Configuration"
	if !selfSigned {
		forbidden, kind = entityConfigurationOnlyClaims, "a Subordinate Statement"
	}
	for _, claim := range forbidden {
		if _, ok := raw[claim]; ok {
			return fmt.Errorf("%w: %q may not appear in %s (OpenID Federation 1.0 §3.2)", ErrMalformedClaims, claim, kind)
		}
	}
	return nil
}

// parseTrustMarks parses raw's "trust_marks" claim into c, if present —
// split out of parseClaims purely to keep that function's own
// cognitive complexity manageable.
func parseTrustMarks(raw map[string]json.RawMessage, c *Claims) error {
	trustMarksRaw, ok := raw["trust_marks"]
	if !ok {
		return nil
	}
	var trustMarks []struct {
		TrustMarkType string `json:"trust_mark_type"`
		TrustMark     string `json:"trust_mark"`
	}
	if err := json.Unmarshal(trustMarksRaw, &trustMarks); err != nil {
		return fmt.Errorf("%w: trust_marks: %v", ErrMalformedClaims, err)
	}
	c.TrustMarks = make([]RawTrustMark, len(trustMarks))
	for i, tm := range trustMarks {
		if tm.TrustMarkType == "" || tm.TrustMark == "" {
			return fmt.Errorf("%w: trust_marks[%d]: trust_mark_type and trust_mark are both required", ErrMalformedClaims, i)
		}
		c.TrustMarks[i] = RawTrustMark{TrustMarkType: tm.TrustMarkType, TrustMark: tm.TrustMark}
	}
	return nil
}

// parseTrustMarkOwners parses raw's "trust_mark_owners" claim into c,
// if present — split out of parseClaims for the same reason
// parseTrustMarks is.
func parseTrustMarkOwners(raw map[string]json.RawMessage, c *Claims) error {
	ownersRaw, ok := raw["trust_mark_owners"]
	if !ok {
		return nil
	}
	var owners map[string]struct {
		Subject string          `json:"sub"`
		JWKS    json.RawMessage `json:"jwks"`
	}
	if err := json.Unmarshal(ownersRaw, &owners); err != nil {
		return fmt.Errorf("%w: trust_mark_owners: %v", ErrMalformedClaims, err)
	}
	c.TrustMarkOwners = make(map[string]TrustMarkOwner, len(owners))
	for trustMarkType, o := range owners {
		if o.Subject == "" || len(o.JWKS) == 0 {
			return fmt.Errorf("%w: trust_mark_owners[%q]: sub and jwks are both required", ErrMalformedClaims, trustMarkType)
		}
		c.TrustMarkOwners[trustMarkType] = TrustMarkOwner{Subject: o.Subject, JWKS: o.JWKS}
	}
	return nil
}

// parseTrustMarkIssuers parses raw's "trust_mark_issuers" claim into c,
// if present. Each type's value is an array, an empty one meaning anyone
// may issue the type (OpenID Federation 1.0 §3.1.2), so a type whose
// value is null is refused: encoding/json decodes it to a nil list,
// which would read as empty, accrediting every issuer of a type the
// Trust Anchor named without naming any.
func parseTrustMarkIssuers(raw map[string]json.RawMessage, c *Claims) error {
	issuersRaw, ok := raw["trust_mark_issuers"]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(issuersRaw, &c.TrustMarkIssuers); err != nil {
		return fmt.Errorf("%w: trust_mark_issuers: %v", ErrMalformedClaims, err)
	}
	for trustMarkType, issuers := range c.TrustMarkIssuers {
		if issuers == nil { // null: [] decodes to an empty list that isn't nil
			return fmt.Errorf("%w: trust_mark_issuers[%q] is null, not an array", ErrMalformedClaims, trustMarkType)
		}
	}
	return nil
}

func parseConstraints(payload json.RawMessage) (Constraints, error) {
	var raw struct {
		MaxPathLength     *int `json:"max_path_length"`
		NamingConstraints *struct {
			Permitted json.RawMessage `json:"permitted"`
			Excluded  []string        `json:"excluded"`
		} `json:"naming_constraints"`
		AllowedEntityTypes json.RawMessage `json:"allowed_entity_types"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Constraints{}, err
	}
	allowed, err := parseRestrictingList(raw.AllowedEntityTypes, "allowed_entity_types")
	if err != nil {
		return Constraints{}, err
	}
	c := Constraints{AllowedEntityTypes: allowed}
	if raw.MaxPathLength != nil {
		if *raw.MaxPathLength < 0 {
			return Constraints{}, fmt.Errorf("max_path_length must not be negative")
		}
		c.MaxPathLength = *raw.MaxPathLength
		c.HasMaxPathLength = true
	}
	if raw.NamingConstraints != nil {
		permitted, err := parseRestrictingList(raw.NamingConstraints.Permitted, "naming_constraints.permitted")
		if err != nil {
			return Constraints{}, err
		}
		c.NamingConstraints = &NamingConstraints{Permitted: permitted, Excluded: raw.NamingConstraints.Excluded}
	}
	return c, nil
}

// parseRestrictingList parses one of the constraints lists that restrict
// even when empty: allowed_entity_types (an empty one allows only
// federation_entity) and naming_constraints' permitted (an empty one
// permits no name). Absent (raw nil), the list restricts nothing and is
// returned nil. A null in its place is refused: encoding/json would read
// it as absent, lifting a restriction the superior may have meant as an
// empty list. A null excluded list needs no such care: read as absent,
// it excludes nothing, as an empty one does.
func parseRestrictingList(raw json.RawMessage, name string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	if list == nil {
		return nil, fmt.Errorf("%s is null, not an array", name)
	}
	return list, nil
}

func popRequiredString(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", fmt.Errorf("%w: missing %q", ErrMalformedClaims, key)
	}
	delete(m, key)
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || s == "" {
		return "", fmt.Errorf("%w: %q must be a non-empty string", ErrMalformedClaims, key)
	}
	return s, nil
}

func popRequiredInt64(m map[string]json.RawMessage, key string) (int64, error) {
	raw, ok := m[key]
	if !ok {
		return 0, fmt.Errorf("%w: missing %q", ErrMalformedClaims, key)
	}
	delete(m, key)
	n, err := numericdate.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("%w: %q must be a NumericDate (a JSON number)", ErrMalformedClaims, key)
	}
	return n, nil
}

// validateKeyIDs checks every key in a JWK Set has a "kid", and no two
// share one (OpenID Federation 1.0 §3.1.1) — so the statement's own
// header kid selects exactly one key.
func validateKeyIDs(jwks json.RawMessage) error {
	var set struct {
		Keys []struct {
			KeyID *string `json:"kid"`
		} `json:"keys"`
	}
	if err := strictjson.Unmarshal(jwks, &set); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedJWKS, err)
	}
	seen := make(map[string]bool, len(set.Keys))
	for i, key := range set.Keys {
		if key.KeyID == nil || *key.KeyID == "" {
			return fmt.Errorf("%w: key %d has no kid", ErrMalformedJWKS, i)
		}
		if seen[*key.KeyID] {
			return fmt.Errorf("%w: kid %q appears more than once", ErrMalformedJWKS, *key.KeyID)
		}
		seen[*key.KeyID] = true
	}
	return nil
}

// privateKeyMembers are the JWK members that carry private or secret key
// material (RFC 7518 §6.2.2, §6.3.2, §6.4.1; RFC 8037 §2): never part of
// a published key.
var privateKeyMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// refusePrivateKeyMembers refuses a JWK Set any of whose keys carries
// private or secret key material, so a statement this package signs
// never publishes a key handed to it as a private JWK. Member names
// match case-insensitively, as encoding/json matches them: a consumer
// built on it reads "D" as "d".
func refusePrivateKeyMembers(jwks json.RawMessage) error {
	var set struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := strictjson.Unmarshal(jwks, &set); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedJWKS, err)
	}
	private := make(map[string]bool, len(privateKeyMembers))
	for _, member := range privateKeyMembers {
		private[strictjson.FoldKey(member)] = true
	}
	for i, key := range set.Keys {
		for member := range key {
			if private[strictjson.FoldKey(member)] {
				return fmt.Errorf("%w: key %d has the private member %q: publish only public keys", ErrMalformedJWKS, i, member)
			}
		}
	}
	return nil
}

// rejectCriticalClaims rejects a statement whose "crit" claim names any
// claim: OpenID Federation 1.0 §3.2 step 13 requires each named extension
// claim to be understood and processed, and this package implements
// none. A "crit" that isn't a non-empty array of strings is rejected too.
func rejectCriticalClaims(raw map[string]json.RawMessage) error {
	critRaw, ok := raw["crit"]
	if !ok {
		return nil
	}
	var crit []string
	if err := json.Unmarshal(critRaw, &crit); err != nil || len(crit) == 0 {
		return fmt.Errorf("%w: crit must be a non-empty array of claim names", ErrUnsupportedCriticalClaim)
	}
	return fmt.Errorf("%w: %q", ErrUnsupportedCriticalClaim, crit[0])
}
