package federation

import (
	"context"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// TrustMarkIssueConfig configures a TrustMarkIssuer's own Entity
// Identifier. It is copied by NewTrustMarkIssuer; mutating a
// TrustMarkIssueConfig afterwards has no effect.
type TrustMarkIssueConfig struct {
	// EntityID is this entity's own Entity Identifier — the "iss" every
	// Trust Mark or Trust Mark Delegation it signs carries. Depending on
	// which method is called, this entity is acting either as a Trust
	// Mark Issuer (TrustMark) or as a Trust Mark type's real owner
	// delegating to someone else (Delegation) — OpenID Federation 1.0
	// §7 doesn't require these to be the same entity across an entire
	// federation, but a single TrustMarkIssuer always signs as one
	// fixed identity, matching SelfIssuer/SubordinateIssuer's own
	// shape. Required.
	EntityID string
}

// TrustMarkIssueDependencies are a TrustMarkIssuer's injected
// collaborators. NewTrustMarkIssuer rejects a nil/zero value for every
// field — there is no implicit default signer or clock.
type TrustMarkIssueDependencies struct {
	// Signer produces every Trust Mark/Delegation's signature — this
	// entity's own federation signing key.
	//
	// Wrap the key, or the HSM or KMS signer that holds it, with
	// keys.HoldSigner. The dependencies print [REDACTED] for Signer and
	// refuse to be encoded: see ErrIssueDependenciesSerialization.
	Signer keys.SignerHandle

	// Algorithm Signer signs with.
	Algorithm fapi.SignatureAlgorithm

	// KeyID identifies Signer's key within this entity's own published
	// jwks — recorded in every Trust Mark/Delegation's "kid" header.
	// Required (unlike SelfIssueDependencies/SubordinateIssueDependencies'
	// own KeyID, which are optional there): OpenID Federation 1.0
	// §7.1/§7.2 both say a Trust Mark/Delegation JWT "MUST include the
	// kid header parameter."
	KeyID string

	Clock Clock
}

// TrustMarkContentType is the Content-Type an embedder's own
// federation_trust_mark_endpoint (§8.6) serves a TrustMark result
// under (§8.6.2: "A successful response MUST use... the content type
// application/trust-mark+jwt").
const TrustMarkContentType = "application/trust-mark+jwt"

// TrustMarkIssuer signs Trust Marks (OpenID Federation 1.0 §7.1), Trust
// Mark Delegations (§7.2), and Trust Mark Status Responses (§8.4.2).
// Construct one with NewTrustMarkIssuer.
//
// Like every other type in this package, TrustMarkIssuer is
// transport-agnostic — it signs and returns a token, never serving
// HTTP itself. TrustMark and Delegation answer to no federation-defined
// HTTP endpoint at all: issuance is an out-of-band administrative act
// (an entity applies for certification, an operator decides to grant
// it). StatusResponse is different — the Status endpoint (§8.4) IS a
// real, request-driven endpoint — but the request-shape validation for
// it (TrustMarkStatusRequestFromHTTP) is still a separate, small net/http
// helper, the same division SubordinateIssuer/SubordinateStatementRequestFromHTTP
// already establish for Fetch. Every method here returns a plain
// error, not a federation.Error: whether a status query is even
// answerable (is TrustMark actually one this issuer issued?) is a
// caller lookup this package has no way to validate itself, so there's
// no wire-shaped failure this type could produce on its own to attach
// an HTTPStatus to.
type TrustMarkIssuer struct {
	cfg  TrustMarkIssueConfig
	deps *TrustMarkIssueDependencies
}

// NewTrustMarkIssuer validates cfg and deps and returns a
// TrustMarkIssuer.
func NewTrustMarkIssuer(cfg TrustMarkIssueConfig, deps TrustMarkIssueDependencies) (*TrustMarkIssuer, error) {
	if cfg.EntityID == "" {
		return nil, fmt.Errorf("federation: TrustMarkIssueConfig.EntityID is required")
	}
	if err := ValidEntityID(cfg.EntityID); err != nil {
		return nil, fmt.Errorf("federation: TrustMarkIssueConfig.EntityID: %w", err)
	}
	if deps.Signer == (keys.SignerHandle{}) {
		return nil, fmt.Errorf("federation: TrustMarkIssueDependencies.Signer is required")
	}
	if deps.KeyID == "" {
		return nil, fmt.Errorf("federation: TrustMarkIssueDependencies.KeyID is required")
	}
	if deps.Clock == nil {
		return nil, fmt.Errorf("federation: TrustMarkIssueDependencies.Clock is required")
	}
	return &TrustMarkIssuer{cfg: cfg, deps: &deps}, nil
}

// TrustMarkParams describes one Trust Mark to issue.
type TrustMarkParams struct {
	// Subject is the Entity this Trust Mark is about — the "sub" claim.
	// Required.
	Subject string

	// TrustMarkType is the "trust_mark_type" claim. Required.
	TrustMarkType string

	// Lifetime bounds how long the Trust Mark is valid for. Zero omits
	// the "exp" claim entirely — OpenID Federation 1.0 §7.1: "If not
	// present, it means that the Trust Mark does not expire," a real,
	// valid choice for a Trust Mark, unlike SelfIssueConfig/
	// SubordinateIssueConfig's own Lifetime (an Entity Statement's own
	// exp is never optional).
	Lifetime time.Duration

	// Delegation is a Trust Mark Delegation JWT (see TrustMarkIssuer.Delegation)
	// authorizing Config.EntityID to issue TrustMarkType — set this when
	// Config.EntityID is not itself the type's real owner (OpenID
	// Federation 1.0 §7.2). Leave empty when it is.
	Delegation string
}

// TrustMark signs and returns a Trust Mark (OpenID Federation 1.0 §7.1:
// iss == Config.EntityID) for p. The returned token is a
// trust-mark+jwt compact serialization, meant to be embedded verbatim
// in the subject's own Entity Configuration "trust_marks" claim (see
// SelfIssuer.EntityConfiguration's own metadata parameter), handed to
// it out of band to embed itself, or served verbatim (Content-Type
// TrustMarkContentType) from this entity's own
// federation_trust_mark_endpoint (§8.6) in response to a request
// TrustMarkRequestFromHTTP already validated — the same token whichever
// way it reaches a caller. It signs under ctx, as
// SelfIssuer.EntityConfiguration describes.
func (i *TrustMarkIssuer) TrustMark(ctx context.Context, p TrustMarkParams) (string, error) {
	if p.Subject == "" {
		return "", fmt.Errorf("federation: TrustMarkParams.Subject is required")
	}
	if err := ValidEntityID(p.Subject); err != nil {
		return "", fmt.Errorf("federation: TrustMarkParams.Subject: %w", err)
	}
	if p.TrustMarkType == "" {
		return "", fmt.Errorf("federation: TrustMarkParams.TrustMarkType is required")
	}

	token, err := intfed.CreateTrustMark(intfed.CreateTrustMarkParams{
		Signer: underContext(ctx, i.deps.Signer), Algorithm: i.deps.Algorithm, KeyID: i.deps.KeyID,
		Issuer: i.cfg.EntityID, Subject: p.Subject, TrustMarkType: p.TrustMarkType,
		Now: i.deps.Clock.Now(), Lifetime: p.Lifetime, Delegation: p.Delegation,
	})
	if err != nil {
		return "", fmt.Errorf("federation: issue trust mark for %q: %w", p.Subject, err)
	}
	return token, nil
}

// DelegationParams describes one Trust Mark Delegation to issue.
type DelegationParams struct {
	// Subject is the Trust Mark Issuer being delegated to — the "sub"
	// claim. Required; must not equal Config.EntityID (an owner has no
	// need to delegate to itself — it can just call TrustMark directly
	// with no Delegation).
	Subject string

	// TrustMarkType is the "trust_mark_type" claim. Required.
	TrustMarkType string

	// Lifetime bounds how long the delegation is valid for. Zero omits
	// the "exp" claim entirely — OpenID Federation 1.0 §7.2.1: "If not
	// present, it means that the delegation does not expire."
	Lifetime time.Duration
}

// Delegation signs and returns a Trust Mark Delegation (OpenID
// Federation 1.0 §7.2: iss == Config.EntityID, the Trust Mark type's
// real owner) for p, authorizing p.Subject to issue Trust Marks of
// p.TrustMarkType on the owner's behalf. The returned token is a
// trust-mark-delegation+jwt compact serialization — hand it to
// p.Subject out of band so it can pass it as TrustMarkParams.Delegation
// on every Trust Mark it subsequently issues under this type. It signs
// under ctx, as SelfIssuer.EntityConfiguration describes.
func (i *TrustMarkIssuer) Delegation(ctx context.Context, p DelegationParams) (string, error) {
	if p.Subject == "" {
		return "", fmt.Errorf("federation: DelegationParams.Subject is required")
	}
	if err := ValidEntityID(p.Subject); err != nil {
		return "", fmt.Errorf("federation: DelegationParams.Subject: %w", err)
	}
	if p.Subject == i.cfg.EntityID {
		return "", fmt.Errorf("federation: DelegationParams.Subject must not equal TrustMarkIssueConfig.EntityID, the owner's own identifier")
	}
	if p.TrustMarkType == "" {
		return "", fmt.Errorf("federation: DelegationParams.TrustMarkType is required")
	}

	token, err := intfed.CreateTrustMarkDelegation(intfed.CreateTrustMarkDelegationParams{
		Signer: underContext(ctx, i.deps.Signer), Algorithm: i.deps.Algorithm, KeyID: i.deps.KeyID,
		Issuer: i.cfg.EntityID, Subject: p.Subject, TrustMarkType: p.TrustMarkType,
		Now: i.deps.Clock.Now(), Lifetime: p.Lifetime,
	})
	if err != nil {
		return "", fmt.Errorf("federation: issue trust mark delegation for %q: %w", p.Subject, err)
	}
	return token, nil
}

// StatusResponseParams describes one Trust Mark Status Response to
// issue.
type StatusResponseParams struct {
	// TrustMark is the "trust_mark" claim — the exact Trust Mark JWT
	// (as received in a Trust Mark Status request, see
	// TrustMarkStatusRequestFromHTTP) this response is about. Required.
	TrustMark string

	// Status is the "status" claim — whatever this Trust Mark Issuer's
	// own storage says about TrustMark's current standing. This package
	// tracks no revocation/expiry state of its own; the caller's own
	// lookup (matching TrustMark's own claims — subject, type, issuance
	// time — against however it records issued marks) decides this
	// value. Required.
	Status TrustMarkStatus
}

// StatusResponse signs and returns a Trust Mark Status Response
// (OpenID Federation 1.0 §8.4.2: iss == Config.EntityID) for p. The
// returned token is a trust-mark-status-response+jwt compact
// serialization, meant to be served verbatim, with Content-Type
// "application/trust-mark-status-response+jwt", from this entity's own
// federation_trust_mark_status_endpoint in response to a request
// TrustMarkStatusRequestFromHTTP already validated. It signs under ctx, as
// SelfIssuer.EntityConfiguration describes.
func (i *TrustMarkIssuer) StatusResponse(ctx context.Context, p StatusResponseParams) (string, error) {
	if p.TrustMark == "" {
		return "", fmt.Errorf("federation: StatusResponseParams.TrustMark is required")
	}
	if p.Status == "" {
		return "", fmt.Errorf("federation: StatusResponseParams.Status is required")
	}

	token, err := intfed.CreateTrustMarkStatusResponse(intfed.CreateTrustMarkStatusResponseParams{
		Signer: underContext(ctx, i.deps.Signer), Algorithm: i.deps.Algorithm, KeyID: i.deps.KeyID,
		Issuer: i.cfg.EntityID, TrustMark: p.TrustMark, Status: p.Status,
		Now: i.deps.Clock.Now(),
	})
	if err != nil {
		return "", fmt.Errorf("federation: issue trust mark status response: %w", err)
	}
	return token, nil
}
