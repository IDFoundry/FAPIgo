package server

import (
	"context"
	"encoding/json"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
)

// IssueAccessTokenRequest is a grant the embedder served itself, for
// IssueAccessToken to issue tokens for.
type IssueAccessTokenRequest struct {
	// GrantType is the grant the embedder served: one of
	// Config.AdditionalGrantTypes, such as OpenID4VCI's
	// urn:ietf:params:oauth:grant-type:pre-authorized_code. It's
	// recorded with a refresh token's grant: RefreshAccessToken refuses
	// the refresh token with unauthorized_client once GrantType is no
	// longer one of Config.AdditionalGrantTypes.
	GrantType string

	// Client is the client the token request authenticated as, from
	// AuthenticateAttestedClient for this request: the grant is checked
	// against it, and the tokens issued for it. One whose attestation
	// expired more than Limits.MaxClockSkew ago, kept from an earlier
	// request, is refused. A refresh token is bound to its Client
	// Instance Key (draft-ietf-oauth-attestation-based-client-auth-12
	// §10.3): RefreshAccessToken redeems it only with an attestation for
	// that same key.
	Client AuthenticatedClient

	// Binding is the token request's sender-constraining credential,
	// from VerifyTokenRequestBinding for Client: the access token is
	// bound to it (its "cnf" claim). Its thumbprint is recorded with a
	// refresh token's grant for reference only, since a refresh binds
	// its access token to whichever key that request presents.
	Binding TokenBinding

	// Subject is the sub of the access token, and of every access token
	// a refresh issues.
	Subject SubjectID

	// Scope and AuthorizationDetails are what the access token grants,
	// and what every refresh grants, at most: a refresh may narrow the
	// scope, never widen it, and carries the authorization details
	// unchanged. At least one is required. Scope must be among the
	// client's AllowedScopes, and may not include "openid": no user
	// authenticated, so no ID token is issued, by this call or by a
	// refresh. AuthorizationDetails must parse under Config.RAR, in
	// types the client is registered for; no RARPolicy is consulted,
	// since the embedder decided what to grant. They're parsed with
	// RARRegistry.Parse, not ParseRequest, so no
	// RARDefinition.ValidateRequest runs: an embedder forwarding a
	// client's own authorization_details should run
	// Config.RAR.ParseRequest on them first.
	Scope                []string
	AuthorizationDetails []json.RawMessage

	// Resources are the RFC 8707 resource indicators the grant is for,
	// checked as at PAR (absolute URIs without a fragment, within the
	// client's AllowedResources, and accepted by Config.Resources or
	// Dependencies.ResourcePolicy; otherwise invalid_target): the access
	// token is restricted to them (its "aud" is them instead of the
	// issuer), and so is every access token a refresh issues, or to the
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
	// grant only. The access token carries it (GrantIDClaim), so
	// RevokeGrant ends this token too, not only the ones a refresh
	// issues later, and RevokeToken's TokenRevocationResult names it
	// when the client ends the grant. A GrantID already revoked is
	// invalid_grant.
	GrantID string

	// IssueRefreshToken also issues a refresh token for the grant, which
	// RefreshAccessToken then redeems exactly as it does this server's
	// own: reissuing an access token for the grant's subject, scope and
	// authorization details, bound to whichever key the refresh request
	// presents. The token isn't rotated, and lasts
	// Limits.RefreshTokenLifetime. Whether to issue one is the
	// embedder's decision: unlike the authorization code flow, the scope
	// needn't include "offline_access".
	IssueRefreshToken bool
}

// IssueAccessToken issues an access token, and with
// req.IssueRefreshToken a refresh token, for a grant the embedder
// served itself (Config.AdditionalGrantTypes), as this server's own
// token endpoint would: through Dependencies.AccessTokens, with this
// server's issuer, its audience (req.Resources, or their default) and
// Limits.AccessTokenLifetime, bound to
// req.Binding, and carrying the same claims as the access tokens a
// refresh of the grant later issues. Use it
// rather than calling Dependencies.AccessTokens directly: the claims
// that make the token revocable (GrantID) are the server's to set, and
// it keeps the token within Limits.MaxAccessTokenClaimsBytes and
// MaxAccessTokenBytes. It issues only to a client
// AuthenticateAttestedClient authenticated: for a grant served without
// client authentication, whose DPoP proof VerifyTokenRequestDPoP
// checks, the embedder calls Dependencies.AccessTokens itself and takes
// over these checks, as AccessTokenIssuer describes.
//
// The result is the whole token response, for TokenResult.WriteJSON:
// with a refresh token when req.IssueRefreshToken asked for one, and
// never one without the other. With a GrantID, RevokeGrant, or
// RevokeToken on that refresh token, ends both. NextDPoPNonce is
// req.Binding's.
//
// Errors are *Error, as at this server's token endpoint. Every call
// records an AuditEventIssueAccessToken, and one that got as far as
// issuing a refresh token an AuditEventIssueRefreshToken after it. A
// refresh token that couldn't be issued, or whose event a
// FailClosedAuditSink couldn't record, fails the call: the access token
// already issued for it is revoked.
//
// An embedder that would rather answer without a refresh token than
// fail the request, because what it redeemed to serve the grant (a
// single-use code, say) is already spent, calls IssueAccessToken again
// with IssueRefreshToken unset and the same Client and Binding.
func (s *Server) IssueAccessToken(ctx context.Context, req IssueAccessTokenRequest) (TokenResult, error) {
	client := req.Client.client
	about := s.auditedDecision(req.Subject.String(), req.GrantID)
	grant, err := s.embedderGrant(ctx, req)
	if err != nil {
		s.auditFailure(ctx, AuditEventIssueAccessToken, client.ID(), about, err)
		return TokenResult{}, err
	}
	claims, claimsErr := grant.accessTokenClaims()
	if claimsErr != nil {
		err := newError(ErrorServerError, 500, "failed to encode access token claims", claimsErr)
		s.auditFailure(ctx, AuditEventIssueAccessToken, client.ID(), about, err)
		return TokenResult{}, err
	}
	sub, internal := grant.accessTokenSubjects()
	audience, audiences := s.accessTokenAudience(grant.Resources)
	accessToken, accessKey, err := s.issueAccessToken(ctx, AccessTokenParams{
		ClientID: client.ID(), Subject: sub, InternalSubject: internal, Scope: grant.Scope,
		Thumbprint: req.Binding.thumbprint, SenderConstrain: client.SenderConstrain(), Claims: claims,
		Issuer: s.cfg.Issuer.String(), Audience: audience, Audiences: audiences,
		Now: s.deps.Clock.Now(), Lifetime: s.cfg.Limits.AccessTokenLifetime, Random: s.deps.Random,
	})
	if err != nil {
		s.auditFailure(ctx, AuditEventIssueAccessToken, client.ID(), about, err)
		return TokenResult{}, err
	}
	if auditErr := s.auditRequired(ctx, AuditEventIssueAccessToken, client.ID(), AuditOutcomeSuccess, "", auditDetails{grant: about}); auditErr != nil {
		return TokenResult{}, s.failIssued(ctx, AuditEventIssueAccessToken, client.ID(), about, issuedTokens{accessTokenKey: accessKey}, auditErr)
	}
	result := TokenResult{
		AccessToken:          fapi.NewSecret(accessToken),
		TokenType:            tokenTypeFor(client.SenderConstrain()),
		ExpiresIn:            s.cfg.Limits.AccessTokenLifetime,
		Scope:                strings.Join(grant.Scope, " "),
		AuthorizationDetails: grant.AuthorizationDetails,
		NextDPoPNonce:        req.Binding.nextDPoPNonce,
	}
	if !req.IssueRefreshToken {
		return result, nil
	}
	refreshToken, refreshErr := s.issueEmbedderRefreshToken(ctx, req, grant, accessKey)
	if refreshErr != nil {
		return TokenResult{}, refreshErr
	}
	result.RefreshToken = fapi.NewSecret(refreshToken)
	result.HasRefreshToken = true
	return result, nil
}

// issueEmbedderRefreshToken issues the refresh token req asked for
// beside the access token stored under accessKey, already issued and
// recorded for grant, and records its AuditEventIssueRefreshToken. When
// the token can't be issued, or a FailClosedAuditSink can't record its
// event, the response the access token was issued for is refused, so
// the access token is revoked with whatever else was issued
// (failIssued).
func (s *Server) issueEmbedderRefreshToken(ctx context.Context, req IssueAccessTokenRequest, grant grantRecord, accessKey string) (string, *Error) {
	client := req.Client.client
	about := s.auditedDecision(req.Subject.String(), req.GrantID)
	raw, issueErr := s.issueRefreshToken(ctx, client.ID(), grant, refreshBinding{Thumbprint: req.Binding.thumbprint, InstanceKey: req.Client.instanceKey})
	if issueErr != nil {
		return "", s.failIssued(ctx, AuditEventIssueRefreshToken, client.ID(), about, issuedTokens{accessTokenKey: accessKey}, refreshTokenIssueFailure(issueErr))
	}
	if auditErr := s.auditRequired(ctx, AuditEventIssueRefreshToken, client.ID(), AuditOutcomeSuccess, "", auditDetails{grant: about}); auditErr != nil {
		return "", s.failIssued(ctx, AuditEventIssueRefreshToken, client.ID(), about, issuedTokens{accessTokenKey: accessKey, refreshToken: raw}, auditErr)
	}
	return raw, nil
}
