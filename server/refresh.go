package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/storage"
)

// RefreshTokenRequest is the input to Server.RefreshAccessToken.
type RefreshTokenRequest struct {
	HTTP FormRequest

	// DPoPProofs is every "DPoP" header value the request carried, in
	// receipt order — see AuthorizationCodeExchangeRequest.DPoPProofs'
	// own doc comment for why this is a slice, not a single string.
	// Required (exactly one value) when the authenticated client's
	// SenderConstrain() is SenderConstrainDPoP (the default). It must
	// be a valid, fresh proof, but — since every client this server
	// accepts is confidential (private_key_jwt client authentication is
	// always required; there is no public-client path) — it need not
	// be bound to the same key the refresh token was originally issued
	// to. RFC 9449 §5: "Refresh tokens issued to confidential
	// clients... are not bound to the DPoP proof public key because
	// they are already sender-constrained with a different existing
	// mechanism [client authentication]." The newly issued access token
	// is bound to whichever key this request presents, so a client
	// rotating its DPoP key at refresh time is expected and correctly
	// handled, not an error.
	DPoPProofs []string

	// ClientAttestations/ClientAttestationPoPs mirror
	// AuthorizationCodeExchangeRequest's own fields — see its doc
	// comment. draft-ietf-oauth-attestation-based-client-auth-12 §10.3
	// binds a refresh token issued to a client authenticated this way
	// to its Client Instance Key: a refresh must present an attestation
	// whose cnf key is the one presented when the token was issued, or
	// it fails with invalid_grant. Every installation of a wallet app
	// shares one client_id, so this is what stops one installation
	// redeeming another's refresh token.
	ClientAttestations    []string
	ClientAttestationPoPs []string

	// PeerCertificate is the TLS client certificate presented on the
	// connection this request arrived on, if any — required instead of
	// a DPoP proof when the authenticated client's SenderConstrain() is
	// SenderConstrainMTLS. Mirrors DPoPProofs' own "whichever credential
	// shows up wins" reasoning: an mTLS-bound client rotating its
	// certificate at refresh time is expected and correctly handled the
	// same way.
	PeerCertificate *x509.Certificate
}

// RefreshAccessToken authenticates the client, verifies its
// sender-constraining binding (a DPoP proof or its mTLS certificate),
// and redeems the refresh token to issue a new access token (and ID
// token, if the granted scope includes openid). It does not rotate the
// refresh token: FAPI2-SP-FINAL requirement 5.3.2.1-11 says an
// authorization server "shall not use refresh token rotation except in
// extraordinary circumstances", so the presented token is returned
// unchanged in the response and remains valid for the caller's next
// refresh too — see storage.GrantStore.RedeemRefreshToken's doc
// comment. A requested scope, authorization_details (RFC 9396 §6) or
// resource may narrow, but never widen, the token's original grant; the
// narrowing applies to the access token issued, never to the refresh
// token, which keeps the whole grant.
//
// The grant is checked against the client's current registration, not
// only the one it was issued under: a scope the client may no longer use
// (removed from AllowedScopes, or openid under Config.OAuthOnly) is
// refused with invalid_scope, and the client can still refresh by
// requesting a narrower scope without it; authorization_details of a
// type the client or Config.RAR no longer allows are refused with
// invalid_grant, and the client must authorize again. A client no
// longer registered for the grant the refresh token came from — the
// authorization code grant, or CIBA — is refused with
// ErrorUnauthorizedClient, and so is a refresh token from
// IssueAccessToken once its grant type is no longer one of
// Config.AdditionalGrantTypes. A refresh token whose grant type was
// never recorded (see checkGrantTypeStillAllowed) is refused with
// invalid_grant.
//
// offline_access is the exception to narrowing: once it is removed from
// the client's AllowedScopes, a refresh token from a grant that
// included it is refused with invalid_grant whatever scope the request
// asks for, so withdrawing offline_access stops the client's
// refreshes. The token itself is left as it is: allowed offline_access
// again, the client can refresh it again, as it can once registered
// again for a grant type. To end a grant's refresh tokens for good,
// revoke the grant (RevokeGrant, RevokeListedGrant or
// RevokeSubjectGrants). A grant without offline_access (one from
// IssueAccessToken needn't include it) is unaffected.
//
// The client assertion's aud must be the issuer identifier. Only under
// Config.CIBAEndpointURLAudiences may a CIBA client name the token
// endpoint URL instead, and only to refresh a grant CIBA issued: for
// any other grant that assertion is refused with invalid_client, once
// the refresh token shows which grant it is.
func (s *Server) RefreshAccessToken(ctx context.Context, req RefreshTokenRequest) (_ TokenResult, retErr error) {
	formParams, requestedResources := s.takeResourceParameters(req.HTTP.Parameters)
	params, err := formParametersToMap(formParams)
	if err != nil {
		return s.tokenFail(ctx, AuditEventRefreshAccessToken, "", newError(ErrorInvalidRequest, 400, "the request's parameters are duplicated, too many, or too large", err))
	}
	if params["grant_type"] != "refresh_token" {
		return s.tokenFail(ctx, AuditEventRefreshAccessToken, "", newError(ErrorUnsupportedGrantType, 400, "grant_type must be refresh_token", nil))
	}

	// The token endpoint URL is a candidate for a CIBA grant's refresh
	// only: redeemRefreshGrantFor refuses it for any other grant, once
	// the refresh token tells which it is (see
	// acceptableClientAssertionAudiences).
	client, dpopProof, authn, authErr := s.authenticateRequest(ctx, params, requestCredentials{
		PeerCertificate: req.PeerCertificate, DPoPProofs: req.DPoPProofs, ClientAttestations: req.ClientAttestations, ClientAttestationPoPs: req.ClientAttestationPoPs,
	}, []fapi.URL{s.cfg.Endpoints.Token}, []fapi.URL{s.cfg.MTLSEndpoints.Token})
	if authErr != nil {
		return s.tokenFail(ctx, AuditEventRefreshAccessToken, "", authErr)
	}

	rawToken, details, paramErr := s.refreshParameters(params)
	if paramErr != nil {
		return s.tokenFail(ctx, AuditEventRefreshAccessToken, client.ID(), paramErr)
	}

	thumbprint, bindingErr := s.verifyTokenRequestBinding(ctx, client, dpopProof, req.PeerCertificate, req.HTTP.EndpointRoute)
	if bindingErr != nil {
		return s.tokenFail(ctx, AuditEventRefreshAccessToken, client.ID(), bindingErr)
	}
	// The proof's nonce, if any, is spent from here: see
	// attachNextDPoPNonceOnFailure.
	defer s.attachNextDPoPNonceOnFailure(ctx, client, &retErr)

	grant, now, grantErr := s.redeemRefreshGrantFor(ctx, client, authn, rawToken)
	about := auditedGrantOf(grant)
	if grantErr != nil {
		return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, grantErr)
	}
	// No DPoP-key match check against grant.Thumbprint here — see
	// RefreshTokenRequest.DPoPProofs' doc comment. client.ID() above is
	// only ever reached via successful client_assertion verification
	// (authenticateClient), so every caller here is confidential; RFC
	// 9449 §5 does not bind a confidential client's refresh token to a
	// specific DPoP key at all.

	scope, scopeErr := refreshScope(params, grant, client)
	if scopeErr != nil {
		return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, scopeErr)
	}
	// The refresh token stays bound to all of the grant's resources and
	// authorization_details, whatever this access token is narrowed to
	// (RFC 8707 §2.2, RFC 9396 §6.1).
	accessGrant, audience, audiences, allowedErr := s.allowedGrantAudience(ctx, client, grant, scope, details, requestedResources)
	if allowedErr != nil {
		return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, allowedErr)
	}

	accessTokenClaims, err := accessGrant.accessTokenClaims()
	if err != nil {
		return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, newError(ErrorServerError, 500, "failed to encode requested userinfo claims", err))
	}
	result := TokenResult{
		TokenType:            tokenTypeFor(client.SenderConstrain()),
		ExpiresIn:            s.cfg.Limits.AccessTokenLifetime,
		Scope:                strings.Join(scope, " "),
		AuthorizationDetails: accessGrant.AuthorizationDetails,
	}
	// Before any token is issued: see addNextDPoPNonce.
	if nonceErr := s.addNextDPoPNonce(ctx, client, now, &result); nonceErr != nil {
		return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, nonceErr)
	}
	// The revocation-lookup key isn't recorded: refresh-token
	// redemption is deliberately not single-use (FAPI2-SP-FINAL
	// 5.3.2.1-11), so there's no "reuse" event on this path to revoke an
	// access token against; that tracking is specific to
	// authorization-code reuse (see ExchangeAuthorizationCode). It's
	// kept only to revoke the token if this response is refused after
	// all (failIssued).
	sub, internal := grant.accessTokenSubjects()
	accessToken, accessKey, issueErr := s.issueAccessToken(ctx, AccessTokenParams{
		ClientID: client.ID(), Subject: sub, InternalSubject: internal, Scope: scope,
		Thumbprint: thumbprint, SenderConstrain: client.SenderConstrain(), Claims: accessTokenClaims,
		Issuer: s.cfg.Issuer.String(), Audience: audience, Audiences: audiences,
		Now: now, Lifetime: s.cfg.Limits.AccessTokenLifetime, Random: s.deps.Random,
	})
	if issueErr != nil {
		return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, issueErr)
	}
	result.AccessToken = fapi.NewSecret(accessToken)

	var idTokenKey signedKey
	if containsScope(scope, "openid") {
		// A refreshed ID token omits nonce — it was only ever meant to
		// bind the *original* ID token to the authorization request that
		// requested it, not to every subsequent refresh.
		idToken, signed, idErr := s.issueIDTokenForGrant(ctx, client, grant, "", accessToken)
		if idErr != nil {
			return s.tokenFailFor(ctx, AuditEventRefreshAccessToken, client.ID(), about, idErr)
		}
		result.IDToken = fapi.NewSecret(idToken)
		result.HasIDToken = true
		idTokenKey = signed
	}

	// The refresh token is not rotated — see this function's doc
	// comment — so the response simply echoes back the same value the
	// client presented, rather than minting and persisting a new one.
	result.RefreshToken = fapi.NewSecret(rawToken)
	result.HasRefreshToken = true

	// Only the access token is revoked: the refresh token is the one
	// the client presented, and its grant goes on.
	auditing := auditDetails{grant: about, keys: auditKeys{issued: idTokenKey, client: clientKey(authn)}}
	if auditErr := s.auditRequired(ctx, AuditEventRefreshAccessToken, client.ID(), AuditOutcomeSuccess, "", auditing); auditErr != nil {
		return TokenResult{}, s.failIssued(ctx, AuditEventRefreshAccessToken, client.ID(), about, issuedTokens{accessTokenKey: accessKey}, auditErr)
	}
	return result, nil
}

// redeemRefreshGrantFor is redeemRefreshGrant for a refresh by client,
// authenticated as authn, which also refuses an assertion aud the grant
// doesn't accept (checkRefreshAssertionAudience), a grant from a grant
// type client is no longer registered for (checkGrantTypeStillAllowed),
// and a grant made with offline_access once client may no longer use it
// (checkOfflineAccessStillAllowed). RevokeToken redeems without them:
// its assertion names the issuer alone, and a client may still revoke
// what it can no longer refresh.
func (s *Server) redeemRefreshGrantFor(ctx context.Context, client storage.RegisteredClient, authn clientassertion.VerifiedAssertion, rawToken string) (grantRecord, time.Time, *Error) {
	grant, now, err := s.redeemRefreshGrant(ctx, client.ID(), authn.InstanceKey, rawToken)
	if err != nil {
		return grant, time.Time{}, err
	}
	if audErr := s.checkRefreshAssertionAudience(grant, authn.Audience); audErr != nil {
		return grant, time.Time{}, audErr
	}
	if typeErr := s.checkGrantTypeStillAllowed(client, grant); typeErr != nil {
		return grant, time.Time{}, typeErr
	}
	if offlineErr := s.checkOfflineAccessStillAllowed(client, grant); offlineErr != nil {
		return grant, time.Time{}, offlineErr
	}
	return grant, now, nil
}

// checkOfflineAccessStillAllowed refuses, with invalid_grant, a refresh
// of a grant made with offline_access once the client's current
// registration no longer allows that scope (removed from AllowedScopes,
// or narrowed away by a federation policy). offline_access is what let
// the client hold a refresh token for the grant (OpenID Connect Core
// §11), so withdrawing it withdraws the client's refreshes, whatever
// scope the request narrows to: unlike any other scope the client may
// no longer use, which a narrower refresh leaves out (see
// checkGrantStillAllowed).
//
// Like checkGrantTypeStillAllowed, it refuses without writing to the
// store: allowed offline_access again, the client can refresh again, so
// a transient registration or policy change doesn't destroy refresh
// tokens; revoking the grant ends them for good. A grant whose scope
// has no offline_access (one from IssueAccessToken needn't include it)
// isn't checked.
func (s *Server) checkOfflineAccessStillAllowed(client storage.RegisteredClient, grant grantRecord) *Error {
	if containsScope(grant.Scope, "offline_access") && !s.clientAllowsScope(client, "offline_access") {
		return newError(ErrorInvalidGrant, 400, "the client is no longer registered for offline_access: authorize again", nil)
	}
	return nil
}

// checkRefreshAssertionAudience refuses, with invalid_client, a refresh
// of grant whose client assertion named aud, an endpoint URL, rather
// than the issuer identifier, unless grant is a CIBA one. Client
// authentication accepted the token endpoint URL only as a candidate
// (acceptableClientAssertionAudiences): Config.CIBAEndpointURLAudiences
// widens CIBA's audiences alone, so every other grant's assertion names
// the issuer alone (RFC 10070 §4), whether it is an authorization code
// grant (FAPI 2.0 Security Profile §5.3.2.1), one the embedder served
// (IssueAccessToken), or one whose grant type was never recorded,
// which may be either kind. aud is empty for a client authenticated
// without an assertion.
func (s *Server) checkRefreshAssertionAudience(grant grantRecord, aud string) *Error {
	if aud == "" || aud == s.cfg.Issuer.String() || grant.GrantType == CIBAGrantType {
		return nil
	}
	return newError(ErrorInvalidClient, 401, issuerAudienceDescription, nil)
}

// checkGrantTypeStillAllowed refuses a refresh of a grant made under a
// grant type the client's current registration, or the server's
// configuration, no longer allows: an authorization code grant once the
// client has no redirect URI, a CIBA grant once it may no longer use
// CIBA — the same checks the authorization code exchange and the CIBA
// token exchange make — or a grant the embedder served
// (IssueAccessToken) once its grant type is no longer one of
// Config.AdditionalGrantTypes.
//
// A grant without GrantType was recorded before it was: one with a
// CodeGrantID is an authorization code or CIBA grant and isn't checked,
// as before; one without is an embedder's (or a code grant from before
// CodeGrantID existed), whose grant type can't be known, so it's
// refused rather than refreshed past a grant type's removal.
func (s *Server) checkGrantTypeStillAllowed(client storage.RegisteredClient, grant grantRecord) *Error {
	switch grant.GrantType {
	case "authorization_code":
		if !client.AllowsAuthorizationCodeGrant() {
			return newError(ErrorUnauthorizedClient, 400, "the client is no longer registered for the authorization code grant", nil)
		}
	case CIBAGrantType:
		if _, permitted := client.BackchannelAuthenticationRequestAlgorithm(); !permitted {
			return newError(ErrorUnauthorizedClient, 400, "the client is no longer registered for CIBA", nil)
		}
	case "":
		if grant.CodeGrantID == "" {
			return newError(ErrorInvalidGrant, 400, "refresh_token was issued for a grant of unknown type: authorize again", nil)
		}
	default:
		if !slices.Contains(s.cfg.AdditionalGrantTypes, grant.GrantType) {
			return newError(ErrorUnauthorizedClient, 400, "the grant type is no longer served", nil)
		}
	}
	return nil
}

// refreshTokenUnknownDescription is the error_description of the
// invalid_grant for a refresh token this server doesn't know, doesn't
// own (Server.ownsRecord), or whose record isn't a refresh token's.
const refreshTokenUnknownDescription = "refresh_token is invalid, expired, or already used"

// redeemRefreshGrant looks up the grant rawToken, a refresh token
// presented by clientID, was issued from, refusing one that has expired,
// was issued to another client or another client instance, or whose
// grant was revoked (see checkRefreshGrantNotRevoked). It also returns
// the time it judged expiry at. Beside an error it returns the grant it
// refuses, for the audit event alone, once it has read one of this
// server's, issued to clientID.
//
// instanceKey is the presenting client's Client Instance Key thumbprint
// (empty unless it authenticated by Client Attestation); see
// checkRefreshInstance for how it must match the grant's.
func (s *Server) redeemRefreshGrant(ctx context.Context, clientID fapi.ClientID, instanceKey, rawToken string) (grantRecord, time.Time, *Error) {
	tokenHash := refreshTokenHash(s.cfg.Issuer.String(), rawToken)
	redeemed, err := s.deps.Grants.RedeemRefreshToken(ctx, storage.RefreshTokenRedemption{
		TokenHash: tokenHash,
	})
	if err != nil {
		return grantRecord{}, time.Time{}, storeFailure(ctx, err, "failed to look up the refresh token", newError(ErrorInvalidGrant, 400, refreshTokenUnknownDescription, err))
	}

	// Another client's refresh token is as unknown as no token, and
	// checked before expiry: telling the presenting client it "was not
	// issued to this client", or "has expired", would tell it that the
	// token exists, as revocation (RevokeToken) deliberately doesn't.
	if redeemed.ClientID != clientID {
		return grantRecord{}, time.Time{}, newError(ErrorInvalidGrant, 400, refreshTokenUnknownDescription, errors.New("the refresh token was issued to another client"))
	}
	now := s.deps.Clock.Now()
	if !now.Before(redeemed.ExpiresAt) {
		return grantRecord{}, time.Time{}, newError(ErrorInvalidGrant, 400, "refresh_token has expired", nil)
	}
	grant, err := s.decodeOwnGrantRecord(redeemed.Grant)
	if err != nil {
		return grantRecord{}, time.Time{}, recordFailure(err, newError(ErrorInvalidGrant, 400, refreshTokenUnknownDescription, nil), "refresh token grant")
	}
	if !grant.isKind(grantKindRefreshToken) {
		// Another artefact's record — an authorization code's, from a
		// store keeping both in one table — is as unknown as no record.
		return grantRecord{}, time.Time{}, newError(ErrorInvalidGrant, 400, refreshTokenUnknownDescription, nil)
	}
	if !issuedWithin(grant.IssuedAt, s.cfg.Limits.RefreshTokenLifetime, now) {
		return grant, time.Time{}, newError(ErrorInvalidGrant, 400, "refresh_token has expired", nil)
	}
	if instanceErr := checkRefreshInstance(grant, instanceKey); instanceErr != nil {
		return grant, time.Time{}, instanceErr
	}
	if revErr := s.checkRefreshGrantNotRevoked(ctx, grant, tokenHash); revErr != nil {
		return grant, time.Time{}, revErr
	}
	return grant, now, nil
}

// checkRefreshGrantNotRevoked is checkGrantNotRevoked for grant, the
// grant of the refresh token stored under tokenHash. A token whose grant
// is revoked is also revoked itself, best effort, and removed from
// Dependencies.GrantRegistry: it's refused all the same (a later request
// presenting it finds it unknown), but no longer by the grant's
// revocation record alone, which can lapse before the token expires once
// a longer Limits.RefreshTokenLifetime applies (see RevokeGrant). Only
// the client, and client instance, the token was issued to get here.
func (s *Server) checkRefreshGrantNotRevoked(ctx context.Context, grant grantRecord, tokenHash [32]byte) *Error {
	revErr := s.checkGrantNotRevoked(ctx, grant)
	if revErr != nil && revErr.Code() == ErrorInvalidGrant {
		if s.deps.Grants.RevokeRefreshToken(ctx, storage.RefreshTokenRevocation{TokenHash: tokenHash}) == nil {
			_ = s.forgetRevokedRefreshToken(ctx, tokenHash)
		}
	}
	return revErr
}

// checkRefreshInstance refuses a refresh token presented by a Client
// Instance other than the one it was issued to. A grant bound to an
// instance key is redeemed only with that key (draft-12 §10.3): every
// installation of a wallet app shares one client_id, so client_id alone
// would let one installation use another's refresh token.
//
// The binding holds the other way too. A client registered for several
// authentication methods — a backend using private_key_jwt beside its
// app's installations using Client Attestation — has refresh tokens
// issued under its other methods with no instance key, and an attested
// installation mustn't redeem those: a backend's refresh token, if it
// leaked, would otherwise work for any genuine installation. (A grant
// written before instance keys were recorded, v0.47.0, never reaches
// here: it predates the issuer every record has carried since v0.58.0,
// so decodeOwnGrantRecord refuses it as unknown.)
func checkRefreshInstance(grant grantRecord, instanceKey string) *Error {
	switch {
	case grant.ClientInstanceKey != "" && grant.ClientInstanceKey != instanceKey:
		return newError(ErrorInvalidGrant, 400, "refresh_token was issued to another client instance", nil)
	case grant.ClientInstanceKey == "" && instanceKey != "":
		return newError(ErrorInvalidGrant, 400, "refresh_token was not issued to a client instance", nil)
	}
	return nil
}

// checkGrantStillAllowed refuses to issue tokens for scope and
// authorizationDetails that the client's current registration no longer
// allows. A grant was checked when it was made, but a registration can
// change afterwards: a scope removed from AllowedScopes, Config.OAuthOnly
// turned on, a Rich Authorization Request type removed from
// AuthorizationDetailsTypes or from Config.RAR, or a federation policy
// narrowing an automatically registered client.
//
// It refuses rather than narrowing silently. A scope fails with
// invalid_scope, and the client can still refresh by asking for a
// narrower scope that leaves it out, except offline_access, whose
// removal a refresh can't narrow around (checkOfflineAccessStillAllowed
// refuses it first). Authorization details have no
// refresh-time narrowing, so a type the client may no longer request
// fails with invalid_grant, and the client must authorize again. So
// does a grant issued with a public sub at a server that now issues only
// pairwise ones (see checkGrantSubjectStillIssued). scope is what the
// request asks for: the grant's own, or a narrower one at refresh. A
// grant's RFC 8707 resources are checked the same way scopes are, once
// the request has narrowed them (see narrowedAudience).
func (s *Server) checkGrantStillAllowed(client storage.RegisteredClient, grant grantRecord, scope []string) *Error {
	if subjectErr := s.checkGrantSubjectStillIssued(grant); subjectErr != nil {
		return subjectErr
	}
	authorizationDetails := grant.AuthorizationDetails
	for _, sc := range scope {
		if !s.clientAllowsScope(client, sc) {
			return newError(ErrorInvalidScope, 400, "the grant includes a scope this client may no longer use", nil)
		}
	}
	if len(authorizationDetails) == 0 {
		return nil
	}
	if s.cfg.RAR == nil {
		return newError(ErrorInvalidGrant, 400, "the grant has authorization_details, which this server no longer supports", nil)
	}
	// Parse refuses a type Config.RAR no longer registers, and checks each
	// detail against the current definitions.
	if _, err := s.cfg.RAR.Parse(authorizationDetails); err != nil {
		return newError(ErrorInvalidGrant, 400, "the grant's authorization_details are no longer valid on this server", err)
	}
	var details []json.RawMessage
	if err := json.Unmarshal(authorizationDetails, &details); err != nil {
		return newError(ErrorServerError, 500, "failed to decode the grant's authorization_details", err)
	}
	if err := checkAuthorizationDetailsTypes(client, details); err != nil {
		return newError(ErrorInvalidGrant, 400, "the grant's authorization_details include a type this client may no longer request", err)
	}
	return nil
}

// checkGrantSubjectStillIssued refuses a grant whose sub this server can
// no longer stand behind. One made while its client got public subs,
// now that this server issues only pairwise ones
// (SubjectTypesPairwiseOnly, which promises every client pairwise subs):
// its tokens would otherwise keep carrying the user's internal subject.
// And one whose pairwise sub was issued under another Config.Subjects
// Prefix: a resource server strips the current prefix to look a sub up,
// so its tokens would no longer resolve. A grant keeps the sub it was
// issued with (OpenID Connect Core §12.2), so neither can be moved to a
// new sub; the client authorizes again instead. Under
// SubjectTypesPerClient a grant otherwise keeps its sub whatever the
// client's type or sector has since become.
func (s *Server) checkGrantSubjectStillIssued(grant grantRecord) *Error {
	subjects := effectiveSubjects(s.cfg)
	if grant.ClientSubject == "" {
		if subjects.Enforcement == SubjectTypesPairwiseOnly {
			return newError(ErrorInvalidGrant, 400, "the grant was issued with a public sub, and this server now issues only pairwise subs", nil)
		}
		return nil
	}
	if subjects.Prefix.IsSet() && grant.PairwisePrefix != subjects.Prefix.String() {
		return newError(ErrorInvalidGrant, 400, "the grant's pairwise sub was issued under another Config.Subjects.Prefix, so its tokens would no longer resolve", nil)
	}
	return nil
}

// pairwisePrefixOf is the Prefix a grant whose pairwise sub was derived
// for sector records: cfg's, or "" for a public client (no sector).
func pairwisePrefixOf(cfg Config, sector string) string {
	if sector == "" {
		return ""
	}
	return effectiveSubjects(cfg).Prefix.String()
}

// checkGrantUsable is checkGrantNotRevoked and checkGrantStillAllowed
// together, for a grant issued in full (the CIBA token exchange), after
// refusing a decision older than the current
// Limits.BackchannelAuthenticationRequestLifetime (see
// grantRecord.IssuedAt).
func (s *Server) checkGrantUsable(ctx context.Context, client storage.RegisteredClient, grant grantRecord) *Error {
	if !issuedWithin(grant.IssuedAt, s.cfg.Limits.BackchannelAuthenticationRequestLifetime, s.deps.Clock.Now()) {
		return newError(ErrorExpiredToken, 400, "auth_req_id has expired", nil)
	}
	if revErr := s.checkGrantNotRevoked(ctx, grant); revErr != nil {
		return revErr
	}
	return s.checkGrantStillAllowed(client, grant, grant.Scope)
}

// refreshParameters returns the refresh_token a refresh request must
// carry and the authorization_details it may
// (tokenRequestAuthorizationDetails).
func (s *Server) refreshParameters(params map[string]string) (string, requestedAuthorizationDetails, *Error) {
	rawToken := params["refresh_token"]
	if rawToken == "" {
		return "", requestedAuthorizationDetails{}, newError(ErrorInvalidRequest, 400, "refresh_token is required", nil)
	}
	details, err := s.tokenRequestAuthorizationDetails(params)
	if err != nil {
		return "", requestedAuthorizationDetails{}, err
	}
	return rawToken, details, nil
}

// refreshScope is the scope a refresh request from client asks for:
// the grant's, or a narrower one named by its scope parameter, never a
// wider one. A scope parameter longer than scopeBound(client) is
// refused, since an opaque access token's record keeps the scope as
// requested, repeats and all.
func refreshScope(params map[string]string, grant grantRecord, client storage.RegisteredClient) ([]string, *Error) {
	requestedScope, ok := params["scope"]
	if !ok || requestedScope == "" {
		return grant.Scope, nil
	}
	if err := checkScopeLength(len(requestedScope), client); err != nil {
		return nil, requestError(ErrorInvalidRequest, err)
	}
	narrowed := strings.Fields(requestedScope)
	if err := validateGrantedScopeSubset(narrowed, strings.Join(grant.Scope, " ")); err != nil {
		return nil, newError(ErrorInvalidScope, 400, "requested scope exceeds the original grant", err)
	}
	return narrowed, nil
}
