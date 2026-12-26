package server

import (
	"context"
	"encoding/json"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// IssueRefreshTokenRequest is a grant the embedder served itself, for
// IssueRefreshToken to issue a refresh token for.
type IssueRefreshTokenRequest struct {
	// GrantType is the grant the embedder served: one of
	// Config.AdditionalGrantTypes, such as OpenID4VCI's
	// urn:ietf:params:oauth:grant-type:pre-authorized_code. It's
	// recorded with the grant: RefreshAccessToken refuses the refresh
	// token with unauthorized_client once GrantType is no longer one of
	// Config.AdditionalGrantTypes.
	GrantType string

	// Client is the client the token request authenticated as, exactly
	// as AuthenticateAttestedClient returned it for this request. The
	// grant is checked against, and the refresh token issued for, the
	// client as it authenticated, whatever AttestedClient.Client holds
	// since: one whose Client names another client is refused, and so
	// is one whose attestation expired more than Limits.MaxClockSkew
	// ago, kept from an earlier request. The refresh token is bound to
	// its Client Instance Key
	// (draft-ietf-oauth-attestation-based-client-auth-12 §10.3):
	// RefreshAccessToken redeems it only with an attestation for that
	// same key.
	Client AttestedClient

	// Binding is the token request's sender-constraining credential,
	// from VerifyTokenRequestBinding for Client. It must name a
	// credential of the client's registered kind; its thumbprint is
	// recorded with the grant for reference only, since a refresh binds
	// its access token to whichever key that request presents. (Unlike
	// IssueAccessToken, which binds the token to it, this accepts a
	// binding VerifyTokenRequestBinding didn't return.)
	Binding TokenBinding

	// Subject is the sub of every access token a refresh issues.
	Subject SubjectID

	// Scope and AuthorizationDetails are what every refresh grants, at
	// most: a refresh may narrow the scope, never widen it, and carries
	// the authorization details unchanged. At least one is required.
	// Scope must be among the client's AllowedScopes, and may not
	// include "openid": no user authenticated, so a refresh issues no
	// ID token. AuthorizationDetails must parse under Config.RAR, in
	// types the client is registered for; no RARPolicy is consulted,
	// since the embedder decided what to grant.
	// They're parsed with RARRegistry.Parse, not ParseRequest, so no
	// RARDefinition.ValidateRequest runs: an embedder forwarding a
	// client's own authorization_details should run
	// Config.RAR.ParseRequest on them first.
	Scope                []string
	AuthorizationDetails []json.RawMessage

	// Resources are the RFC 8707 resource indicators the grant is for,
	// checked as at PAR (absolute URIs without a fragment, within the
	// client's AllowedResources, and accepted by Config.Resources or
	// Dependencies.ResourcePolicy; otherwise invalid_target): every
	// access token a refresh issues is restricted to them, or to the
	// subset the refresh request names. Typically the "resource"
	// parameters of the token request the embedder served (see
	// TokenEndpointRequest.Resources). Empty, the audience is the
	// issuer, unless the client is confined by AllowedResources: then
	// it's the client's single allowed resource, or, when it has
	// several, invalid_target (see
	// storage.RegisteredClientConfig.AllowedResources).
	Resources []string

	// GrantID, if set, names the grant so RevokeGrant can revoke it, as
	// GrantedAuthorization.GrantID does — and, like it, must name this
	// grant only. RevokeToken's TokenRevocationResult names it when the
	// client ends the grant. A GrantID already revoked is invalid_grant.
	GrantID string
}

// IssueRefreshToken issues a refresh token for a grant the embedder
// served itself (Config.AdditionalGrantTypes), which RefreshAccessToken
// then redeems exactly as it does this server's own: reissuing an access
// token for the grant's subject, scope and authorization details, bound
// to whichever key the refresh request presents. The token isn't
// rotated, and lasts Limits.RefreshTokenLifetime.
//
// Whether to issue one is the embedder's decision: unlike the
// authorization code flow, the scope needn't include "offline_access".
// The embedder writes the token response itself, with the returned
// token as refresh_token. Errors are *Error, as at this server's token
// endpoint. Every call records an AuditEventIssueRefreshToken.
func (s *Server) IssueRefreshToken(ctx context.Context, req IssueRefreshTokenRequest) (fapi.Secret, error) {
	client := req.Client.client
	about := s.auditedDecision(req.Subject.String(), req.GrantID)
	grant, err := s.embedderGrant(ctx, embedderGrantRequest(req))
	if err != nil {
		s.auditFailure(ctx, AuditEventIssueRefreshToken, client.ID(), about, err)
		return fapi.Secret{}, err
	}
	raw, issueErr := s.issueRefreshToken(ctx, client.ID(), grant, refreshBinding{Thumbprint: req.Binding.Thumbprint, InstanceKey: req.Client.instanceKey})
	if issueErr != nil {
		err := refreshTokenIssueFailure(issueErr)
		s.auditFailure(ctx, AuditEventIssueRefreshToken, client.ID(), about, err)
		return fapi.Secret{}, err
	}
	// Only the refresh token is revoked: req.GrantID may name an access
	// token IssueAccessToken issued for the same grant.
	if auditErr := s.auditRequired(ctx, AuditEventIssueRefreshToken, client.ID(), AuditOutcomeSuccess, "", auditDetails{grant: about}); auditErr != nil {
		return fapi.Secret{}, s.failIssued(ctx, AuditEventIssueRefreshToken, client.ID(), about, issuedTokens{refreshToken: raw}, auditErr)
	}
	return fapi.NewSecret(raw), nil
}

// embedderGrantRequest is the grant an embedder served itself, as
// IssueRefreshTokenRequest and IssueAccessTokenRequest both describe it.
type embedderGrantRequest struct {
	GrantType            string
	Client               AttestedClient
	Binding              TokenBinding
	Subject              SubjectID
	Scope                []string
	AuthorizationDetails []json.RawMessage
	Resources            []string
	GrantID              string
}

// embedderGrant validates req and returns the grant tokens for it carry:
// a refresh token's stored grant, and the claims of every access token
// issued for it, the first one included. It checks and builds the grant
// from the client as AuthenticateAttestedClient authenticated it, never
// from req.Client.Client, which the embedder can replace.
func (s *Server) embedderGrant(ctx context.Context, req embedderGrantRequest) (grantRecord, *Error) {
	client := req.Client.client
	switch {
	case !slices.Contains(s.cfg.AdditionalGrantTypes, req.GrantType):
		return grantRecord{}, newError(ErrorServerError, 500, "GrantType is not one of Config.AdditionalGrantTypes", nil)
	case req.Client.instanceKey == "" || req.Client.Client.ID() != client.ID() || !req.Client.AttestationExpiresAt.Equal(req.Client.verifiedExpiresAt):
		return grantRecord{}, newError(ErrorServerError, 500, "Client must be as AuthenticateAttestedClient returned it", nil)
	case s.deps.Clock.Now().After(req.Client.verifiedExpiresAt.Add(s.cfg.Limits.MaxClockSkew)):
		// AuthenticateAttestedClient accepted the attestation up to
		// MaxClockSkew past its exp; past that, Client was kept from an
		// earlier request rather than authenticated for this one.
		return grantRecord{}, newError(ErrorServerError, 500, "Client's attestation has expired: authenticate the client for each request", nil)
	case req.Binding.Thumbprint == "" || req.Binding.SenderConstrain != client.SenderConstrain():
		return grantRecord{}, newError(ErrorServerError, 500, "Binding must name a credential of the client's registered sender constraint", nil)
	case req.Subject.String() == "":
		return grantRecord{}, newError(ErrorServerError, 500, "Subject is required", nil)
	case len(req.Scope) == 0 && len(req.AuthorizationDetails) == 0:
		return grantRecord{}, newError(ErrorServerError, 500, "Scope or AuthorizationDetails is required", nil)
	}
	for _, scope := range req.Scope {
		if scope == "openid" {
			return grantRecord{}, newError(ErrorInvalidScope, 400, "openid can't be granted without an authenticated user", nil)
		}
		if !s.clientAllowsScope(client, scope) {
			return grantRecord{}, newError(ErrorInvalidScope, 400, "scope is not valid for this client", nil)
		}
	}
	details, detailsErr := s.embedderAuthorizationDetails(req)
	if detailsErr != nil {
		return grantRecord{}, detailsErr
	}
	resources, resourceErr := s.checkRequestedResources(ctx, client, req.Resources)
	if resourceErr != nil {
		return grantRecord{}, resourceErr
	}
	if err := s.validateGrantID(req.GrantID); err != nil {
		return grantRecord{}, newError(ErrorServerError, 500, "GrantID is invalid", err)
	}
	// The client's sub for the user, derived as at this server's own
	// completions, so the embedder's grant and its refreshes carry the
	// same sub as the client's other grants for that user.
	clientSub, sector, subErr := s.clientSubjectFor(ctx, client, req.Subject.String())
	if subErr != nil {
		return grantRecord{}, subErr
	}
	grant := grantRecord{
		Subject:              req.Subject.String(),
		ClientSubject:        distinctClientSubject(clientSub, req.Subject.String()),
		PairwiseSector:       sector,
		PairwisePrefix:       pairwisePrefixOf(s.cfg, sector),
		Scope:                slices.Clone(req.Scope),
		AuthorizationDetails: details,
		Resources:            resources,
		GrantID:              req.GrantID,
		GrantType:            req.GrantType,
	}
	// A grant already revoked issues nothing more, as a refresh of it
	// wouldn't: invalid_grant.
	if revokedErr := s.checkGrantNotRevoked(ctx, grant); revokedErr != nil {
		return grantRecord{}, revokedErr
	}
	return grant, nil
}

// embedderAuthorizationDetails validates req's authorization details
// under Config.RAR and the client's registered types, returning them as
// one JSON array, or nil when there are none.
func (s *Server) embedderAuthorizationDetails(req embedderGrantRequest) (json.RawMessage, *Error) {
	if len(req.AuthorizationDetails) == 0 {
		return nil, nil
	}
	if s.cfg.RAR == nil {
		return nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is not supported by this server", nil)
	}
	// Unescaped, as grantedAuthorizationDetails encodes a grant: the
	// details are checked, stored and issued as the embedder gave them.
	raw, _ := strictjson.MarshalUnescaped(req.AuthorizationDetails) // marshaling a []json.RawMessage cannot fail
	if _, err := s.cfg.RAR.Parse(raw); err != nil {
		return nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is invalid", err)
	}
	if err := checkAuthorizationDetailsTypes(req.Client.client, req.AuthorizationDetails); err != nil {
		return nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is not permitted for this client", err)
	}
	return raw, nil
}
