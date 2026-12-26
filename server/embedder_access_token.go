package server

import (
	"context"
	"encoding/json"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
)

// IssueAccessTokenRequest is a grant the embedder served itself, for
// IssueAccessToken to issue an access token for. Its fields mean exactly
// what IssueRefreshTokenRequest's do, and are checked the same way.
type IssueAccessTokenRequest struct {
	// GrantType is the grant the embedder served: one of
	// Config.AdditionalGrantTypes, such as OpenID4VCI's
	// urn:ietf:params:oauth:grant-type:pre-authorized_code.
	GrantType string

	// Client is the client the token request authenticated as, exactly
	// as AuthenticateAttestedClient returned it for this request. The
	// grant is checked against, and the access token issued for, the
	// client as it authenticated, whatever AttestedClient.Client holds
	// since: one whose Client names another client is refused, and so
	// is one whose attestation expired more than Limits.MaxClockSkew
	// ago, kept from an earlier request.
	Client AttestedClient

	// Binding is the token request's sender-constraining credential,
	// exactly as VerifyTokenRequestBinding returned it for Client: the
	// access token is bound to it (its "cnf" claim), so one built by
	// hand, verified for another client, or whose Thumbprint was
	// changed since, is refused.
	Binding TokenBinding

	// Subject is the access token's sub.
	Subject SubjectID

	// Scope and AuthorizationDetails are what the access token grants.
	// At least one is required. Scope must be among the client's
	// AllowedScopes, and may not include "openid": no user
	// authenticated, so no ID token is issued. AuthorizationDetails must
	// parse under Config.RAR, in types the client is registered for; no
	// RARPolicy is consulted, since the embedder decided what to grant.
	// They're parsed with RARRegistry.Parse, not ParseRequest, so no
	// RARDefinition.ValidateRequest runs: an embedder forwarding a
	// client's own authorization_details should run
	// Config.RAR.ParseRequest on them first.
	Scope                []string
	AuthorizationDetails []json.RawMessage

	// Resources are the RFC 8707 resource indicators the access token is
	// restricted to, checked, and defaulted when empty, as
	// IssueRefreshTokenRequest.Resources are: its "aud" is them instead
	// of the issuer. Give a refresh token issued for the same grant the
	// same Resources.
	Resources []string

	// GrantID, if set, names the grant, as IssueRefreshTokenRequest's
	// GrantID does: the access token carries it (GrantIDClaim), so
	// RevokeGrant ends this token too, not only the ones a refresh
	// issues later. Give a refresh token issued for the same grant the
	// same GrantID. A GrantID already revoked is invalid_grant.
	GrantID string
}

// IssueAccessToken issues an access token for a grant the embedder
// served itself (Config.AdditionalGrantTypes), as this server's own
// token endpoint would: through Dependencies.AccessTokens, with this
// server's issuer, its audience (req.Resources, or their default) and
// Limits.AccessTokenLifetime, bound to
// req.Binding, and carrying the same claims as the access tokens a
// refresh token for the grant (IssueRefreshToken) later issues. Use it
// rather than calling Dependencies.AccessTokens directly: the claims
// that make the token revocable (GrantID) are the server's to set, and
// it keeps the token within Limits.MaxAccessTokenClaimsBytes and
// MaxAccessTokenBytes. It issues only to a client
// AuthenticateAttestedClient authenticated: for a grant served without
// client authentication, whose DPoP proof VerifyTokenRequestDPoP
// checks, the embedder calls Dependencies.AccessTokens itself and takes
// over these checks, as AccessTokenIssuer describes.
//
// The result is the token response, without a refresh token: to issue
// one too, call IssueRefreshToken with the same request and GrantID,
// then set the result's RefreshToken and HasRefreshToken before
// TokenResult.WriteJSON. With a GrantID, RevokeGrant, or RevokeToken on
// that refresh token, ends both. NextDPoPNonce is req.Binding's.
//
// Errors are *Error, as at this server's token endpoint. Every call
// records an AuditEventIssueAccessToken.
func (s *Server) IssueAccessToken(ctx context.Context, req IssueAccessTokenRequest) (TokenResult, error) {
	client := req.Client.client
	about := s.auditedDecision(req.Subject.String(), req.GrantID)
	grant, err := s.embedderGrant(ctx, embedderGrantRequest(req))
	if err == nil && (req.Binding.verifiedFor != client.ID() || req.Binding.Thumbprint != req.Binding.verifiedThumbprint) {
		err = newError(ErrorServerError, 500, "Binding must be as VerifyTokenRequestBinding returned it for Client", nil)
	}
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
		Thumbprint: req.Binding.Thumbprint, SenderConstrain: client.SenderConstrain(), Claims: claims,
		Issuer: s.cfg.Issuer.String(), Audience: audience, Audiences: audiences,
		Now: s.deps.Clock.Now(), Lifetime: s.cfg.Limits.AccessTokenLifetime, Random: s.deps.Random,
	})
	if err != nil {
		s.auditFailure(ctx, AuditEventIssueAccessToken, client.ID(), about, err)
		return TokenResult{}, err
	}
	// Only the access token is revoked: req.GrantID may name a refresh
	// token IssueRefreshToken issued for the same grant.
	if auditErr := s.auditRequired(ctx, AuditEventIssueAccessToken, client.ID(), AuditOutcomeSuccess, "", auditDetails{grant: about}); auditErr != nil {
		return TokenResult{}, s.failIssued(ctx, AuditEventIssueAccessToken, client.ID(), about, issuedTokens{accessTokenKey: accessKey}, auditErr)
	}
	return TokenResult{
		AccessToken:          fapi.NewSecret(accessToken),
		TokenType:            tokenTypeFor(client.SenderConstrain()),
		ExpiresIn:            s.cfg.Limits.AccessTokenLifetime,
		Scope:                strings.Join(grant.Scope, " "),
		AuthorizationDetails: grant.AuthorizationDetails,
		NextDPoPNonce:        req.Binding.NextDPoPNonce,
	}, nil
}
