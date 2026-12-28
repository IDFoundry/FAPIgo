package federation

import (
	"crypto"
	"encoding/json"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

// The types in this file are the content of OpenID Federation 1.0's own
// JWTs that this package's API takes and returns: what a Trust Anchor
// or Intermediate sets in a Subordinate Statement (a metadata policy,
// constraints), what an Entity Configuration publishes (Trust Marks,
// Trust Mark owners), the retired keys a Federation Historical Keys
// response lists, and the verified claims of the JWTs a Resolver reads
// (a Trust Mark, a Trust Mark Status response, a Resolve Response, a
// Federation Historical Keys response).

// PolicyOperators is the metadata policy operators on one metadata
// parameter (OpenID Federation 1.0 §6.1.3): each operator's name
// ("value", "add", "default", "one_of", "subset_of", "superset_of" or
// "essential") to its JSON-encoded operand.
type PolicyOperators map[string]json.RawMessage

// MetadataPolicy is a Subordinate Statement's "metadata_policy" claim
// (OpenID Federation 1.0 §6.1): Entity Type Identifier (such as
// "openid_provider") to metadata parameter name (such as
// "id_token_signing_alg_values_supported") to that parameter's
// PolicyOperators. A Trust Anchor or Intermediate sets one in
// SubordinateStatementParams.MetadataPolicy.
type MetadataPolicy map[string]map[string]PolicyOperators

// RawTrustMark is one entry of an Entity Configuration's "trust_marks"
// claim (OpenID Federation 1.0 §3.1.2): the entry's "trust_mark_type"
// and "trust_mark" members exactly as published, before any trust
// decision is made about them. Resolver.VerifyTrustMark verifies one.
type RawTrustMark struct {
	// TrustMarkType is the Trust Mark's type identifier, the entry's
	// "trust_mark_type".
	TrustMarkType string

	// TrustMark is the signed Trust Mark JWT, the entry's "trust_mark".
	TrustMark string
}

// TrustMarkOwner is one entry of a Trust Anchor's "trust_mark_owners"
// claim (OpenID Federation 1.0 §7.2): the entity that owns a Trust Mark
// type, and so may delegate issuing it, with that owner's keys. The
// Trust Anchor publishes them itself, so they are not resolved through
// a Trust Chain of the owner's.
type TrustMarkOwner struct {
	// Subject is the owner's Entity Identifier, the entry's "sub".
	Subject string

	// JWKS is the owner's JWK Set, the entry's "jwks": the keys a Trust
	// Mark Delegation for the type must be signed with.
	JWKS json.RawMessage
}

// Constraints is a Subordinate Statement's "constraints" claim (OpenID
// Federation 1.0 §6.2): the restrictions a superior places on the
// Trust Chains that pass through it. A superior sets one in
// SubordinateStatementParams.Constraints, and a Resolver enforces
// every one it meets while walking a chain.
type Constraints struct {
	// MaxPathLength is the "max_path_length" constraint (§6.2.1): the
	// most Intermediate Entities allowed between the entity that sets
	// it and the Trust Chain's subject. Zero is a value, "no
	// Intermediates may appear", and not the constraint being absent:
	// see HasMaxPathLength.
	MaxPathLength int

	// HasMaxPathLength is whether the constraint is set at all.
	// MaxPathLength is read only when it is true.
	HasMaxPathLength bool

	// NamingConstraints is the "naming_constraints" constraint
	// (§6.2.2), if any: restrictions on the host names of the
	// subordinates' Entity Identifiers, in the domain name constraint
	// syntax of RFC 5280 §4.2.1.10.
	NamingConstraints *NamingConstraints

	// AllowedEntityTypes is the "allowed_entity_types" constraint
	// (§6.2.3), if any. Nil means the claim is absent, so any Entity
	// Type is allowed. A non-nil, empty list means the claim is present
	// as an empty array, which allows only the federation_entity Entity
	// Type: that one is always allowed and must not be listed.
	AllowedEntityTypes []string
}

// NamingConstraints is the "naming_constraints" member of Constraints
// (OpenID Federation 1.0 §6.2.2).
type NamingConstraints struct {
	// Permitted is the "permitted" member: the names subordinates'
	// Entity Identifiers may have. Nil means the member is absent, so
	// there is no restriction. A non-nil, empty list means it is
	// present as an empty array, which permits no name.
	Permitted []string

	// Excluded is the "excluded" member: the names subordinates' Entity
	// Identifiers must not have.
	Excluded []string
}

// TrustMarkClaims is a verified Trust Mark's claims (OpenID Federation
// 1.0 §7.1), as Resolver.VerifyTrustMark returns them.
type TrustMarkClaims struct {
	// Issuer is the Trust Mark Issuer's Entity Identifier, the "iss"
	// claim.
	Issuer string

	// Subject is the Entity Identifier of the entity the Trust Mark is
	// about, the "sub" claim.
	Subject string

	// TrustMarkType is the Trust Mark's type identifier, the
	// "trust_mark_type" claim.
	TrustMarkType string

	// IssuedAt is when the Trust Mark was issued, the "iat" claim.
	IssuedAt time.Time

	// ExpiresAt is when the Trust Mark expires, the "exp" claim. It is
	// zero when the claim is absent, which §7.1 defines as a Trust Mark
	// that does not expire: a normal absence, where an Entity
	// Statement's "exp" is always required.
	ExpiresAt time.Time

	// Delegation is the Trust Mark's "delegation" claim (§7.2), a Trust
	// Mark Delegation JWT, exactly as the Trust Mark carries it. It is
	// "" when absent, as for a Trust Mark whose issuer owns its type.
	Delegation string
}

// TrustMarkStatus is the "status" claim of a Trust Mark Status response
// (OpenID Federation 1.0 §8.4.2). It is a string type and not a closed
// set, since "additional status values MAY be defined and used in
// addition to those above".
type TrustMarkStatus string

// The Trust Mark statuses OpenID Federation 1.0 §8.4.2 defines.
const (
	// TrustMarkStatusActive is a Trust Mark that is active.
	TrustMarkStatusActive TrustMarkStatus = "active"

	// TrustMarkStatusExpired is a Trust Mark that has expired.
	TrustMarkStatusExpired TrustMarkStatus = "expired"

	// TrustMarkStatusRevoked is a Trust Mark that was revoked.
	TrustMarkStatusRevoked TrustMarkStatus = "revoked"

	// TrustMarkStatusInvalid is a Trust Mark whose signature didn't
	// validate, or in which another error was detected.
	TrustMarkStatusInvalid TrustMarkStatus = "invalid"
)

// TrustMarkStatusResponseClaims is a verified Trust Mark Status
// response's claims (OpenID Federation 1.0 §8.4.2), as
// Resolver.CheckTrustMarkStatus returns them.
type TrustMarkStatusResponseClaims struct {
	// Issuer is the Entity Identifier of the entity that answered, the
	// "iss" claim: the Trust Mark's issuer.
	Issuer string

	// IssuedAt is when the response was issued, the "iat" claim.
	IssuedAt time.Time

	// TrustMark is the Trust Mark JWT the status is about, the
	// "trust_mark" claim.
	TrustMark string

	// Status is the Trust Mark's status, the "status" claim.
	Status TrustMarkStatus
}

// ResolveResponseClaims is a verified Resolve Response's claims (OpenID
// Federation 1.0 §8.3.2), as Resolver.ResolveViaEndpoint returns them.
type ResolveResponseClaims struct {
	// Issuer is the Entity Identifier of the resolver that answered,
	// the "iss" claim.
	Issuer string

	// Subject is the Entity Identifier of the entity that was resolved,
	// the "sub" claim.
	Subject string

	// IssuedAt and ExpiresAt are the "iat" and "exp" claims.
	IssuedAt  time.Time
	ExpiresAt time.Time

	// Metadata is the "metadata" claim: the subject's Resolved
	// Metadata, by Entity Type, for the Entity Types that were asked
	// for.
	Metadata map[string]json.RawMessage

	// TrustChain is the "trust_chain" claim: the compact Entity
	// Statement JWTs of the Trust Chain from the subject to the Trust
	// Anchor, in that order, exactly as received. Its entries are not
	// verified again: trust in the response rests on its own signature,
	// checked against a key established independently of anything the
	// response claims. Resolver.ResolveViaEndpoint refuses an empty
	// chain, and one whose last entry isn't issued by the Trust Anchor
	// that was asked for, which it reports as TrustAnchor. It reads no
	// other entry. A caller wanting a deeper audit parses and verifies
	// the entries with its own JWT handling.
	TrustChain []string

	// TrustAnchor is the Entity Identifier of the Trust Anchor the
	// subject's metadata was resolved under: the issuer of TrustChain's
	// last entry, which is that Trust Anchor's Entity Configuration, or
	// its Subordinate Statement where the chain leaves the Entity
	// Configuration out (§4). It is not a claim of the response:
	// Resolver.ResolveViaEndpoint sets it once it has checked it is the
	// Trust Anchor the request named, the counterpart of
	// ResolvedEntity.TrustAnchor.
	TrustAnchor string

	// TrustMarks is the "trust_marks" claim, if present: Trust Marks
	// the resolver verified and found issued by an issuer the Trust
	// Anchor trusts for their type (§8.3: "The response set MUST
	// include only verified Trust Marks"). They are vouched for by the
	// resolver that answered, where an Entity Configuration's own
	// "trust_marks" are only what the entity says of itself, and are
	// not verified again here.
	TrustMarks []RawTrustMark
}

// KeyRevocationReason is a historical key's "revoked.reason" (OpenID
// Federation 1.0 §8.7.3). It is a string type and not a closed set,
// since "a federation MAY specify and utilize additional reasons": see
// HistoricalKeysIssueConfig.AdditionalRevocationReasons.
type KeyRevocationReason string

// The key revocation reasons OpenID Federation 1.0 §8.7.3 defines.
const (
	// KeyRevocationReasonUnspecified is a general or unspecified reason
	// for the key's change of status. §8.7.3: "The reason MAY be
	// omitted instead of using the unspecified value", so a reason left
	// out and this one are both legitimate, and neither stands for the
	// other.
	KeyRevocationReasonUnspecified KeyRevocationReason = "unspecified"

	// KeyRevocationReasonCompromised is a private key believed to have
	// been compromised.
	KeyRevocationReasonCompromised KeyRevocationReason = "compromised"

	// KeyRevocationReasonSuperseded is a key that is no longer active.
	KeyRevocationReasonSuperseded KeyRevocationReason = "superseded"
)

// KeyRevocation is a historical key's "revoked" member (OpenID
// Federation 1.0 §8.7.2), when present. A historical key without one
// expired normally and was never revoked.
type KeyRevocation struct {
	// RevokedAt is when the key was revoked, the "revoked_at" member.
	// Required when the object is present.
	RevokedAt time.Time

	// Reason is why, the "reason" member. Optional.
	Reason KeyRevocationReason
}

// HistoricalKey is one verified entry of a Federation Historical Keys
// response's "keys" claim (OpenID Federation 1.0 §8.7.2), as
// Resolver.FetchHistoricalKeys returns it in HistoricalKeysClaims: a
// retired key, with the lifetime and revocation that say which older
// statements it can still verify.
type HistoricalKey struct {
	// KeyID is the key's "kid".
	KeyID string

	// Algorithm is the signature algorithm the key signed with.
	Algorithm fapi.SignatureAlgorithm

	// PublicKey is the key itself.
	PublicKey crypto.PublicKey

	// IssuedAt is the key's "iat" member, if present. Optional.
	IssuedAt time.Time

	// ExpiresAt is the key's "exp" member. Required: §8.7.2, "After
	// this time the key MUST NOT be considered valid."
	ExpiresAt time.Time

	// NotBefore is the key's "nbf" member, if present. Optional, and
	// by §8.7.2 "typically superfluous" here, since "iat" and "exp"
	// already give the key's lifetime. It is for a profile whose keys
	// aren't valid from the moment they are issued.
	NotBefore time.Time

	// Revoked is the key's "revoked" member, if present. Nil means the
	// key expired normally, not that it was revoked.
	Revoked *KeyRevocation
}

// HistoricalKeysClaims is a verified Federation Historical Keys
// response's claims (OpenID Federation 1.0 §8.7.2), as
// Resolver.FetchHistoricalKeys returns them.
type HistoricalKeysClaims struct {
	// Issuer is the Entity Identifier of the entity whose retired keys
	// these are, the "iss" claim.
	Issuer string

	// IssuedAt is when the response was issued, the "iat" claim.
	IssuedAt time.Time

	// Keys is the "keys" claim. An entry that is malformed, that this
	// module can't use, or that lacks its required "exp" is left out
	// and doesn't fail the whole response, as one bad key doesn't fail
	// an ordinary JWK Set.
	Keys []HistoricalKey
}

// HistoricalKeyParams is one retired key to publish through
// HistoricalKeysIssuer.Response (OpenID Federation 1.0 §8.7.2).
type HistoricalKeyParams struct {
	// KeyID is the key's "kid". Required.
	KeyID string

	// Algorithm is the signature algorithm the key signed with.
	// Required.
	Algorithm fapi.SignatureAlgorithm

	// PublicKey is the key itself. Required, and never a private key.
	PublicKey crypto.PublicKey

	// IssuedAt sets the key's "iat" member when non-zero. Optional.
	IssuedAt time.Time

	// ExpiresAt sets the key's "exp" member. Required: §8.7.2, "After
	// this time the key MUST NOT be considered valid."
	ExpiresAt time.Time

	// NotBefore sets the key's "nbf" member when non-zero. Optional.
	NotBefore time.Time

	// Revoked sets the key's "revoked" member when non-nil. Optional.
	Revoked *KeyRevocation
}
