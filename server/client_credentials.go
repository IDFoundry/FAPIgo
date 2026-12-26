package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/storage"
)

// ClientCredentialsTokenRequest is the input to
// Server.RequestClientCredentialsToken.
type ClientCredentialsTokenRequest struct {
	HTTP FormRequest

	// DPoPProofs is every "DPoP" header value the request carried, in
	// receipt order — required (exactly one value) when the
	// authenticated client's storage.RegisteredClient.SenderConstrain()
	// is SenderConstrainDPoP (the default). Same shape as
	// AuthorizationCodeExchangeRequest.DPoPProofs.
	DPoPProofs []string

	// ClientAttestations/ClientAttestationPoPs mirror
	// AuthorizationCodeExchangeRequest's own fields — see its doc
	// comment.
	ClientAttestations    []string
	ClientAttestationPoPs []string

	// PeerCertificate is the TLS client certificate presented on the
	// connection this request arrived on, if any — required instead of
	// a DPoP proof when the authenticated client's SenderConstrain() is
	// SenderConstrainMTLS (RFC 8705 §3). Same shape as
	// AuthorizationCodeExchangeRequest.PeerCertificate.
	PeerCertificate *x509.Certificate
}

// RequestClientCredentialsToken implements the RFC 6749 §4.4
// client_credentials grant: authenticates the client, verifies its
// sender-constraining binding, and issues an access token scoped to
// whatever subset of the client's own registered scopes it explicitly
// requests. There is no authorization code to redeem and no end user —
// no ID token, no refresh token (RFC 6749 §4.4.3 says a refresh token
// "SHOULD NOT" be included), no PAR/redirect_uri/PKCE at all; a request
// for the "openid" or "offline_access" scope is refused with
// ErrorInvalidScope, even from a client registered for them. Disabled
// entirely unless both Config.ClientCredentialsGrant is set and the
// authenticated client's own AllowsClientCredentialsGrant() is true —
// see both fields' own doc comments for why this needs two separate
// opt-ins, not one.
//
// Also accepts an "authorization_details" (RFC 9396 §6) token request
// parameter when Config.RAR is configured — structurally validated
// against Config.RAR, then checked against Dependencies.ClientCredentialsRARPolicy
// (RFC 9396 §6's "client's policy"), since this grant has no resource
// owner of its own to make that decision interactively the way PAR/CIBA
// do. See RARPolicy's own doc comment for the exact contract, including
// what an unconfigured policy means.
func (s *Server) RequestClientCredentialsToken(ctx context.Context, req ClientCredentialsTokenRequest) (_ TokenResult, retErr error) {
	if !s.cfg.ClientCredentialsGrant {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, "", newError(ErrorUnsupportedGrantType, 400, "the client_credentials grant is not enabled on this server", nil))
	}

	formParams, requestedResources := s.takeResourceParameters(req.HTTP.Parameters)
	params, err := formParametersToMap(formParams)
	if err != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, "", newError(ErrorInvalidRequest, 400, "the request's parameters are duplicated, too many, or too large", err))
	}
	if params["grant_type"] != "client_credentials" {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, "", newError(ErrorUnsupportedGrantType, 400, "grant_type must be client_credentials", nil))
	}

	// A FAPI 2.0 grant: the issuer is the only client assertion
	// audience, even for a client also registered for CIBA (nil
	// endpoints — see acceptableClientAssertionAudiences).
	client, dpopProof, authn, authErr := s.authenticateRequest(ctx, params, requestCredentials{
		PeerCertificate: req.PeerCertificate, DPoPProofs: req.DPoPProofs, ClientAttestations: req.ClientAttestations, ClientAttestationPoPs: req.ClientAttestationPoPs,
	}, nil, nil)
	if authErr != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, "", authErr)
	}
	if !client.AllowsClientCredentialsGrant() {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, client.ID(), newError(ErrorUnauthorizedClient, 400, "this client is not registered for the client_credentials grant", nil))
	}

	scopeTokens, scopeErr := s.clientCredentialsScope(client, params["scope"])
	if scopeErr != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, client.ID(), scopeErr)
	}

	authorizationDetails, audience, audiences, grantErr := s.clientCredentialsGrant(ctx, client, params, requestedResources)
	if grantErr != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, client.ID(), grantErr)
	}

	thumbprint, bindingErr := s.verifyTokenRequestBinding(ctx, client, dpopProof, req.PeerCertificate, req.HTTP.EndpointRoute)
	if bindingErr != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, client.ID(), bindingErr)
	}
	// The proof's nonce, if any, is spent from here: see
	// attachNextDPoPNonceOnFailure.
	defer s.attachNextDPoPNonceOnFailure(ctx, client, &retErr)

	now := s.deps.Clock.Now()
	// The client is its own subject: RFC 9068 §2.2 requires a "sub"
	// claim, and there is no end user for this grant to name instead —
	// the client_id is the only identity a client_credentials token can
	// meaningfully assert, the same convention RFC 6749 §4.4's own
	// "resource owner" concept collapses into "the client" for this
	// grant.
	// The returned revocation-lookup key isn't recorded:
	// storage.GrantStore.RecordIssuedAccessToken exists specifically to
	// associate an issuance with the authorization code it came from,
	// so a *second* redemption of that same code can revoke the first
	// issuance (RFC 6749 §4.1.2). There is no code (or any other
	// redeemable grant) here to ever be replayed against. It's kept
	// only to revoke the token if this response is refused after all
	// (failIssued).
	// grant_type marks the token as the client's own, not an end user's,
	// so a resource server can tell a client_credentials token for a
	// client from a user token whose subject happens to equal that
	// client_id (RFC 9068 §5): a client registered automatically through
	// OpenID Federation chooses its own client_id.
	accessTokenClaims := withAuthorizationDetails(authorizationDetails, map[string]json.RawMessage{
		token.GrantTypeClaim: json.RawMessage(`"` + token.ClientCredentialsGrantType + `"`),
	})
	result := TokenResult{
		TokenType:            tokenTypeFor(client.SenderConstrain()),
		ExpiresIn:            s.cfg.Limits.AccessTokenLifetime,
		Scope:                strings.Join(scopeTokens, " "),
		AuthorizationDetails: authorizationDetails,
	}
	// Before any token is issued: see addNextDPoPNonce.
	if nonceErr := s.addNextDPoPNonce(ctx, client, now, &result); nonceErr != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, client.ID(), nonceErr)
	}
	accessToken, accessKey, issueErr := s.issueAccessToken(ctx, AccessTokenParams{
		ClientID: client.ID(), Subject: client.ID().String(), Scope: scopeTokens,
		Thumbprint: thumbprint, SenderConstrain: client.SenderConstrain(), Claims: accessTokenClaims,
		Issuer: s.cfg.Issuer.String(), Audience: audience, Audiences: audiences,
		Now: now, Lifetime: s.cfg.Limits.AccessTokenLifetime, Random: s.deps.Random,
	})
	if issueErr != nil {
		return s.tokenFail(ctx, AuditEventRequestClientCredentialsToken, client.ID(), issueErr)
	}
	result.AccessToken = fapi.NewSecret(accessToken)

	if auditErr := s.auditRequired(ctx, AuditEventRequestClientCredentialsToken, client.ID(), AuditOutcomeSuccess, "", auditDetails{keys: auditKeys{client: clientKey(authn)}}); auditErr != nil {
		return TokenResult{}, s.failIssued(ctx, AuditEventRequestClientCredentialsToken, client.ID(), auditedGrant{}, issuedTokens{accessTokenKey: accessKey}, auditErr)
	}
	return result, nil
}

// clientCredentialsGrant decides what a client_credentials request
// gets beyond its scope: the authorization_details its RARPolicy allows,
// and the access token's audience for the resources it named.
//
// RFC 9396 §6: for client_credentials, "the AS checks whether ... the
// client's policy ... allows the issuance of an access token with the
// requested authorization details." Structural validation (registered
// type, bounds, shape) happens first, exactly like PAR/CIBA's own
// parseRequestedAuthorizationDetails call; the actual entitlement
// decision then comes from Dependencies.ClientCredentialsRARPolicy,
// since this grant has no resource owner to make it interactively the
// way PAR/CIBA's own validateGrantedAuthorizationDetails step does. No
// grant precedes the request, so its resources are checked as a pushed
// authorization request's are.
func (s *Server) clientCredentialsGrant(ctx context.Context, client storage.RegisteredClient, params map[string]string, requestedResources []string) (json.RawMessage, string, []string, *Error) {
	requested, err := s.parseRequestedAuthorizationDetails(plainParamsToJSON(params))
	if err != nil {
		return nil, "", nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is invalid", err)
	}
	authorizationDetails, err := s.applyRARPolicy(ctx, client, s.deps.ClientCredentialsRARPolicy, requested)
	if err != nil {
		return nil, "", nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is not permitted for this client", err)
	}
	resources, resourceErr := s.checkRequestedResources(ctx, client, requestedResources)
	if resourceErr != nil {
		return nil, "", nil, resourceErr
	}
	audience, audiences := s.accessTokenAudience(resources)
	return authorizationDetails, audience, audiences, nil
}

// clientCredentialsScope is the scope values a client_credentials
// request from client asks for: at least one, each among its allowed
// scopes, and in all no longer than scopeBound(client), since an opaque
// access token's record keeps the scope as requested, repeats and all.
func (s *Server) clientCredentialsScope(client storage.RegisteredClient, scope string) ([]string, *Error) {
	if err := checkScopeLength(len(scope), client); err != nil {
		return nil, requestError(ErrorInvalidRequest, err)
	}
	scopeTokens := strings.Fields(scope)
	if len(scopeTokens) == 0 {
		return nil, newError(ErrorInvalidScope, 400, "scope is required", nil)
	}
	for _, tok := range scopeTokens {
		// No end user takes part, so there is no identity to request
		// (an access token scoped to openid would carry the client's
		// own ID as its subject, which a UserInfo endpoint would serve
		// as a user's) and no refresh token to ask for: refuse both
		// rather than issue a token whose scope claims either.
		if tok == "openid" || tok == "offline_access" {
			return nil, newError(ErrorInvalidScope, 400, "the client_credentials grant has no end user: "+tok+" cannot be requested", nil)
		}
		if !s.clientAllowsScope(client, tok) {
			return nil, newError(ErrorInvalidScope, 400, "scope is not valid for this client", nil)
		}
	}
	return scopeTokens, nil
}
