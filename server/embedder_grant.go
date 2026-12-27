package server

import (
	"context"
	"encoding/json"
	"slices"

	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// embedderGrant validates req and returns the grant tokens for it carry:
// a refresh token's stored grant, and the claims of every access token
// issued for it, the first one included.
func (s *Server) embedderGrant(ctx context.Context, req IssueAccessTokenRequest) (grantRecord, *Error) {
	client := req.Client.client
	switch {
	case !slices.Contains(s.cfg.AdditionalGrantTypes, req.GrantType):
		return grantRecord{}, newError(ErrorServerError, 500, "GrantType is not one of Config.AdditionalGrantTypes", nil)
	case req.Client.instanceKey == "":
		return grantRecord{}, newError(ErrorServerError, 500, "Client must be from AuthenticateAttestedClient", nil)
	case s.deps.Clock.Now().After(req.Client.expiresAt.Add(s.cfg.Limits.MaxClockSkew)):
		// AuthenticateAttestedClient accepted the attestation up to
		// MaxClockSkew past its exp; past that, Client was kept from an
		// earlier request rather than authenticated for this one.
		return grantRecord{}, newError(ErrorServerError, 500, "Client's attestation has expired: authenticate the client for each request", nil)
	case req.Binding.client != client.ID():
		return grantRecord{}, newError(ErrorServerError, 500, "Binding must be from VerifyTokenRequestBinding, for Client", nil)
	case req.Binding.senderConstrain != client.SenderConstrain():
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
func (s *Server) embedderAuthorizationDetails(req IssueAccessTokenRequest) (json.RawMessage, *Error) {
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
