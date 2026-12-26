package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/claimvalues"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/grantrevocation"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/pkce"
	"go.idfoundry.dev/fapigo/internal/timeutil"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/storage"
)

// AuthorizationCodeExchangeRequest is the input to
// Server.ExchangeAuthorizationCode.
type AuthorizationCodeExchangeRequest struct {
	HTTP FormRequest

	// DPoPProofs is every "DPoP" header value the request carried, in
	// receipt order — pass net/http's own Header.Values("DPoP")
	// directly, not Header.Get, which silently discards every value but
	// the first instead of preserving them for this package to reject
	// (RFC 9449 §4.3 check 1: a request must never carry more than one). Empty
	// is a valid "no proof presented" when the authenticated client's
	// storage.RegisteredClient.SenderConstrain() isn't SenderConstrainDPoP
	// (the default); a required proof is otherwise exactly one value. A
	// single proof from a client registered SenderConstrainMTLS is
	// ignored, not verified: its tokens are bound to PeerCertificate, and
	// its codes are never bound to a DPoP key, as
	// PushAuthorizationRequest.DPoPProofs describes.
	DPoPProofs []string

	// ClientAttestations/ClientAttestationPoPs are every
	// "OAuth-Client-Attestation"/"OAuth-Client-Attestation-PoP" header
	// value the request carried, in receipt order — pass net/http's own
	// Header.Values(...) directly, not Header.Get, for the same
	// "preserve duplicates for this package to reject" reason
	// DPoPProofs does (draft-ietf-oauth-attestation-based-client-auth-12
	// §7.1 rule 1, §7.2 rule 1: exactly one of each is required). Both
	// empty is a
	// valid "didn't authenticate via ClientAuthMethodAttestation" —
	// meaningless unless Config.AttestationBasedClientAuthentication is
	// enabled, in which case a client actually registered with that
	// method must supply exactly one of each.
	ClientAttestations    []string
	ClientAttestationPoPs []string

	// PeerCertificate is the TLS client certificate presented on the
	// connection this request arrived on, if any — required instead of
	// a DPoP proof when the authenticated client's SenderConstrain() is
	// SenderConstrainMTLS (RFC 8705 §3). An HTTP adapter reads this
	// straight from the connection's own TLS state (e.g. Go's
	// *http.Request.TLS.PeerCertificates[0]); this package never
	// terminates TLS itself.
	PeerCertificate *x509.Certificate
}

// TokenResult is returned by a successful ExchangeAuthorizationCode or
// RefreshAccessToken.
type TokenResult struct {
	AccessToken fapi.Secret

	// TokenType is "DPoP" for a DPoP-sender-constrained client
	// (storage.SenderConstrainDPoP, the default) or "Bearer" for an
	// mTLS-bound one (storage.SenderConstrainMTLS) — see tokenTypeFor's
	// own doc comment.
	TokenType string
	ExpiresIn time.Duration
	Scope     string

	// AuthorizationDetails is the Rich Authorization Requests (RFC 9396)
	// detail array assigned to the issued access token — RFC 9396 §7's
	// token response echo, exactly what the access token's own
	// "authorization_details" claim carries: the resource owner's whole
	// grant, or the part of it the token request's own
	// "authorization_details" parameter asked for (RFC 9396 §6). Nil if
	// the authorization carried no authorization_details, none of it was
	// granted, or the token request asked for none (an empty array).
	AuthorizationDetails json.RawMessage

	// IDToken is set only when the granted scope included "openid".
	IDToken    fapi.Secret
	HasIDToken bool

	// RefreshToken is set only when the granted scope included
	// "offline_access" (ExchangeAuthorizationCode), and on every
	// successful RefreshAccessToken call, which returns the presented
	// refresh token unchanged: under FAPI 2.0 it isn't rotated (see
	// RefreshAccessToken).
	RefreshToken    fapi.Secret
	HasRefreshToken bool

	// NextDPoPNonce is the DPoP nonce this server currently hands out
	// (replaced before half its lifetime has passed), which the caller
	// should set as this response's own DPoP-Nonce header, so its next
	// PAR or token request already carries a valid one instead of
	// needing its own challenge/retry round trip (RFC 9449 §8's own
	// proactive-refresh recommendation). Always "" when
	// nonce challenges are declined (Dependencies.Nonces nil or
	// NoDPoPNonces{});
	// otherwise always populated on success.
	NextDPoPNonce string
}

// WriteJSON writes t as a complete RFC 6749 §5.1 token response to w:
// the DPoP-Nonce header when NextDPoPNonce is non-empty (RFC 9449 §8),
// the Cache-Control: no-store and Pragma: no-cache headers §5.1 itself
// requires on every token response, the "application/json"
// Content-Type, and a body of
// access_token/token_type/expires_in plus scope (when not empty), id_token,
// refresh_token and authorization_details wherever HasIDToken,
// HasRefreshToken or AuthorizationDetails say to include them.
//
// Must be called before anything else writes to w — like every
// http.ResponseWriter header/status call, it has no effect once a
// prior write has already sent the response's status line.
func (t TokenResult) WriteJSON(w http.ResponseWriter) {
	body := struct {
		AccessToken          string          `json:"access_token"`
		TokenType            string          `json:"token_type"`
		ExpiresIn            int64           `json:"expires_in"`
		Scope                string          `json:"scope,omitempty"`
		IDToken              string          `json:"id_token,omitempty"`
		RefreshToken         string          `json:"refresh_token,omitempty"`
		AuthorizationDetails json.RawMessage `json:"authorization_details,omitempty"`
	}{
		AccessToken: t.AccessToken.Reveal(),
		TokenType:   t.TokenType,
		ExpiresIn:   int64(t.ExpiresIn / time.Second),
		Scope:       t.Scope,
	}
	if t.HasIDToken {
		body.IDToken = t.IDToken.Reveal()
	}
	if t.HasRefreshToken {
		body.RefreshToken = t.RefreshToken.Reveal()
	}
	if len(t.AuthorizationDetails) > 0 {
		body.AuthorizationDetails = t.AuthorizationDetails
	}

	if t.NextDPoPNonce != "" {
		w.Header().Set("DPoP-Nonce", t.NextDPoPNonce)
	}
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json")
	// Encoding this shape cannot fail: every field is a plain string,
	// int64, or the already-valid json.RawMessage AuthorizationDetails
	// was built from.
	_ = json.NewEncoder(w).Encode(body) // #nosec G117 -- deliberately serializing the already-revealed access/refresh/ID token strings into the RFC 6749 §5.1 response body; that's WriteJSON's entire job, not a leak
}

// validateRedeemedAuthorizationCode checks a freshly-redeemed
// authorization code's own stored state against the token request that
// redeemed it — split out of ExchangeAuthorizationCode purely to keep
// that method's own cognitive complexity manageable.
func validateRedeemedAuthorizationCode(redeemed storage.RedeemedAuthorizationCode, grant grantRecord, clientID fapi.ClientID, redirectURI, thumbprint, codeVerifier string, now time.Time) *Error {
	if !now.Before(redeemed.ExpiresAt) {
		return newError(ErrorInvalidGrant, 400, "code has expired", nil)
	}
	if redeemed.ClientID != clientID {
		return newError(ErrorInvalidGrant, 400, "code was not issued to this client", nil)
	}
	if !fapi.RegisteredRedirectURI(grant.RedirectURI).Equal(redirectURI) {
		return newError(ErrorInvalidGrant, 400, "redirect_uri does not match the authorization request", nil)
	}
	if grant.DPoPJKT != "" && grant.DPoPJKT != thumbprint {
		return newError(ErrorInvalidGrant, 400, "DPoP proof key does not match the dpop_jkt bound to this authorization code", nil)
	}
	if err := pkce.Verify(grant.CodeChallenge, pkce.S256, codeVerifier); err != nil {
		return newError(ErrorInvalidGrant, 400, codeVerifierMismatchDescription, err)
	}
	return nil
}

// ExchangeAuthorizationCode authenticates the client, verifies its DPoP
// proof, redeems the authorization code (single-use — a second exchange
// with the same code fails), checks PKCE and redirect_uri, and issues an
// access token bound to the client's DPoP key or mTLS certificate (its
// registered SenderConstrain), plus an ID token when the granted
// scope included "openid" and a refresh token when it included
// "offline_access".
//
// A code is found only with the code_verifier of its PKCE challenge,
// its redirect_uri, the DPoP key its dpop_jkt names, if any, and, for a
// client authenticated by Client Attestation, from the client instance
// (Client Instance Key) that pushed its authorization request. To a
// token request presenting anything else the code is unknown, neither
// spent nor treated as reused, so a reuse revokes what the code issued
// (RFC 6749 §4.1.2) only when it comes from the code's own client
// presenting all of them.
//
// Everything that doesn't depend on the code's record is checked before
// the code is redeemed: the client's authentication and DPoP proof or
// certificate, the request's parameters, its authorization_details'
// shape, whether its redirect_uri is still registered, and the
// resources it names (checkCodeExchangeRequest). A request refused for
// any of them leaves the code redeemable.
func (s *Server) ExchangeAuthorizationCode(ctx context.Context, req AuthorizationCodeExchangeRequest) (_ TokenResult, retErr error) {
	formParams, requestedResources := s.takeResourceParameters(req.HTTP.Parameters)
	params, err := formParametersToMap(formParams)
	if err != nil {
		return s.tokenFail(ctx, AuditEventExchangeAuthorizationCode, "", newError(ErrorInvalidRequest, 400, "the request's parameters are duplicated, too many, or too large", err))
	}
	if params["grant_type"] != "authorization_code" {
		return s.tokenFail(ctx, AuditEventExchangeAuthorizationCode, "", newError(ErrorUnsupportedGrantType, 400, "grant_type must be authorization_code", nil))
	}

	// A FAPI 2.0 grant: the issuer is the only client assertion
	// audience, even for a client also registered for CIBA (nil
	// endpoints — see acceptableClientAssertionAudiences).
	client, dpopProof, authn, authErr := s.authenticateRequest(ctx, params, requestCredentials{
		PeerCertificate: req.PeerCertificate, DPoPProofs: req.DPoPProofs, ClientAttestations: req.ClientAttestations, ClientAttestationPoPs: req.ClientAttestationPoPs,
	}, nil, nil)
	if authErr != nil {
		return s.tokenFail(ctx, AuditEventExchangeAuthorizationCode, "", authErr)
	}

	code, presented, details, paramErr := s.codeExchangeParameters(params)
	if paramErr != nil {
		return s.tokenFail(ctx, AuditEventExchangeAuthorizationCode, client.ID(), paramErr)
	}

	thumbprint, bindingErr := s.verifyTokenRequestBinding(ctx, client, dpopProof, req.PeerCertificate, req.HTTP.EndpointRoute)
	if bindingErr != nil {
		return s.tokenFail(ctx, AuditEventExchangeAuthorizationCode, client.ID(), bindingErr)
	}
	// The proof's nonce, if any, is spent from here: see
	// attachNextDPoPNonceOnFailure.
	defer s.attachNextDPoPNonceOnFailure(ctx, client, &retErr)
	presented.thumbprint, presented.instanceKey = thumbprint, authn.InstanceKey
	if preErr := s.checkCodeExchangeRequest(ctx, client, presented.redirectURI, requestedResources); preErr != nil {
		return s.tokenFail(ctx, AuditEventExchangeAuthorizationCode, client.ID(), preErr)
	}

	redeemed, codeHash, err := s.redeemAuthorizationCode(ctx, client, code, presented)
	if err != nil {
		return s.codeRedemptionFailed(ctx, client.ID(), err, codeHash)
	}

	now := s.deps.Clock.Now()
	grant, grantErr := s.redeemedCodeGrant(ctx, client, redeemed, codeHash, presented, now)
	about := auditedGrantOf(grant)
	if grantErr != nil {
		return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, client.ID(), about, grantErr)
	}
	// The refresh token keeps all of grant: only the access token is
	// narrowed to the authorization_details and resources requested.
	accessGrant, audience, audiences, allowedErr := s.codeExchangeAudience(ctx, client, grant, details, requestedResources)
	if allowedErr != nil {
		return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, client.ID(), about, allowedErr)
	}

	accessTokenClaims, err := accessGrant.accessTokenClaims()
	if err != nil {
		return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, client.ID(), about, newError(ErrorServerError, 500, "failed to encode requested userinfo claims", err))
	}
	sub, internal := grant.accessTokenSubjects()
	result := TokenResult{
		TokenType:            tokenTypeFor(client.SenderConstrain()),
		ExpiresIn:            s.cfg.Limits.AccessTokenLifetime,
		Scope:                strings.Join(grant.Scope, " "),
		AuthorizationDetails: accessGrant.AuthorizationDetails,
	}
	// Before any token is issued: see addNextDPoPNonce.
	if nonceErr := s.addNextDPoPNonce(ctx, client, now, &result); nonceErr != nil {
		return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, client.ID(), about, nonceErr)
	}
	issuing := issuingResult{TokenResult: &result}
	idTokenKey, issueErr := s.issueCodeExchangeTokens(ctx, client, grant, AccessTokenParams{
		ClientID: client.ID(), Subject: sub, InternalSubject: internal, Scope: grant.Scope,
		Thumbprint: thumbprint, SenderConstrain: client.SenderConstrain(), Claims: accessTokenClaims,
		Issuer: s.cfg.Issuer.String(), Audience: audience, Audiences: audiences,
		Now: now, Lifetime: s.cfg.Limits.AccessTokenLifetime, Random: s.deps.Random,
	}, refreshBinding{Thumbprint: thumbprint, InstanceKey: authn.InstanceKey}, codeHash, &issuing)
	if issueErr != nil {
		return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, client.ID(), about, issueErr)
	}

	auditing := auditDetails{grant: about, keys: auditKeys{issued: idTokenKey, client: clientKey(authn)}}
	if auditErr := s.auditRequired(ctx, AuditEventExchangeAuthorizationCode, client.ID(), AuditOutcomeSuccess, "", auditing); auditErr != nil {
		return TokenResult{}, s.failIssued(ctx, AuditEventExchangeAuthorizationCode, client.ID(), about, issuedTokens{
			accessTokenKey: issuing.accessTokenKey, refreshToken: result.RefreshToken.Reveal(), codeGrantID: grant.CodeGrantID,
		}, auditErr)
	}
	return result, nil
}

// codeUnknownDescription is the error_description of the invalid_grant
// for an authorization code this server doesn't know, doesn't own
// (Server.ownsRecord), or whose record isn't a code's.
const codeUnknownDescription = "code is invalid, expired, or already used"

// codeExchange is what the token request presented with an
// authorization code: its redirect_uri, its code_verifier and that
// verifier's S256 challenge, the thumbprint of its DPoP key or mTLS
// certificate, and the presenting client's Client Instance Key
// thumbprint (instanceKey), empty unless it authenticated by Client
// Attestation. The code is looked for under the digest these bind it to
// (binding), and redeemedCodeGrant checks the record against them.
type codeExchange struct {
	redirectURI, codeVerifier, codeChallenge, thumbprint, instanceKey string
}

// binding is what a code presented as e is looked for under, with
// dpopJKT the DPoP key thumbprint the code would be bound to: the
// presented proof's, or "" for a code bound to none.
func (e codeExchange) binding(dpopJKT string) codeBinding {
	return codeBinding{instanceKey: e.instanceKey, codeChallenge: e.codeChallenge, redirectURI: e.redirectURI, dpopJKT: dpopJKT}
}

// codeBinding is what an authorization code's digest binds the code to
// (authorizationCodeHash): what a token request must present with the
// code for the store to find it at all.
type codeBinding struct {
	// instanceKey is the thumbprint of the Client Instance Key that
	// pushed the code's authorization request, for a client
	// authenticated by Client Attestation; empty for any other.
	instanceKey string

	// codeChallenge is the code's PKCE challenge: the authorization
	// request's code_challenge when the code is issued, the S256
	// challenge of the code_verifier when it is presented.
	codeChallenge string

	// redirectURI is the authorization request's redirect_uri, which the
	// token request repeats exactly (RFC 6749 §4.1.3).
	redirectURI string

	// dpopJKT is the thumbprint of the DPoP key the code is bound to
	// (RFC 9449 §10: the authorization request's dpop_jkt, or the key of
	// the DPoP proof sent to PAR), empty for a code bound to none.
	dpopJKT string
}

// codeHashPrefix starts the string an authorization code's digest is
// taken over (authorizationCodeHash), separating that digest from a
// refresh token's (refreshTokenHash) and an auth_req_id's
// (backchannelAuthReqIDHash) of the same value. The "v2" marks the
// digests that cover the issuer: no code a server before v0.85.0
// stored, under a digest without it, shares one with any code stored
// since.
const codeHashPrefix = "fapigo authorization code v2\x00"

// authorizationCodeHash is the digest an authorization code is stored
// and redeemed under (storage.NewAuthorizationCode.CodeHash): the
// SHA-256 of codeHashPrefix, issuer and each part of binding, each
// length-prefixed, and the code. The prefix keeps it from being a
// refresh token's digest of the same value, so a store keeping codes
// and refresh tokens in one table keyed by digest can't return one for
// the other; the record's own grantRecord.Kind refuses it as well. The
// length prefixes keep any two bindings apart, whatever their parts
// hold: a code_challenge or redirect_uri is the client's to choose.
//
// The issuer keeps servers of different issuers sharing one store
// apart: a code one issued, presented to the other, is unknown to the
// store, so it is neither spent nor treated as reused there. Without
// it, the other server's store would spend the code (or report it
// reused, revoking what it issued) before ownsRecord could refuse the
// record as another issuer's.
//
// The store spends a code, or reports it reused, before the exchange
// can check what the token request presented with it, and a reuse by
// the code's own client revokes everything issued from it (RFC 6749
// §4.1.2). Bound to its PKCE challenge, redirect URI and DPoP key, and
// to the client instance for a client authenticated by Client
// Attestation, a code presented with another code_verifier,
// redirect_uri or DPoP key, or by another instance, is simply unknown
// to the store: it isn't consumed, so the user's own exchange still
// succeeds, and isn't treated as reused, so the tokens already issued
// from it aren't revoked.
//
// PKCE is what matters most here. A web client authenticates, sends its
// redirect URI and signs DPoP proofs alike for all of its users, so a
// code read from a leaked authorization response and delivered to the
// client in a sign-in of the attacker's own reaches the token endpoint
// as the user's own exchange would: only that sign-in's code_verifier
// is different. And every installation of a wallet app shares one
// client_id, so client_id alone can't keep one installation from
// presenting a code another's user authorized.
func authorizationCodeHash(issuer, code string, binding codeBinding) [32]byte {
	return sha256.Sum256([]byte(codeHashPrefix + lengthPrefixed(issuer) +
		lengthPrefixed(binding.instanceKey) + lengthPrefixed(binding.codeChallenge) +
		lengthPrefixed(binding.redirectURI) + lengthPrefixed(binding.dpopJKT) + code))
}

// refreshHashPrefix starts the string a refresh token's digest is
// taken over (refreshTokenHash), separating it from an authorization
// code's (authorizationCodeHash) and an auth_req_id's
// (backchannelAuthReqIDHash).
const refreshHashPrefix = "fapigo refresh token\x00"

// refreshTokenHash is the digest a refresh token is stored and redeemed
// under (storage.NewRefreshToken.TokenHash): the SHA-256 of
// refreshHashPrefix, the length-prefixed issuer and the token. The
// issuer keeps servers of different issuers sharing one store apart, as
// it does for a code (authorizationCodeHash): another issuer's refresh
// token is unknown to this server's lookup, so it is never redeemed,
// rotated or revoked here. A server before v0.85.0 stored each refresh
// token under the plain SHA-256 of the token, which this digest never
// equals, so those tokens are unknown after the upgrade.
func refreshTokenHash(issuer, token string) [32]byte {
	return sha256.Sum256([]byte(refreshHashPrefix + lengthPrefixed(issuer) + token))
}

// lengthPrefixed is part after its length in bytes and a colon: a
// sequence of such strings splits into its parts one way only.
func lengthPrefixed(part string) string {
	return strconv.Itoa(len(part)) + ":" + part
}

// redeemAuthorizationCode redeems the authorization code code for
// client, presented as presented describes, and returns it and the
// digest it is stored under. A code with a dpop_jkt is stored under
// that DPoP key (authorizationCodeHash), so for a DPoP-bound client it
// is looked for under the presented proof's key first, then under none,
// without the dpop_jkt it may not have. A miss leaves the store
// unchanged, so the second lookup redeems as if it were the only one.
// The first lookup's answer stands when it found the code, redeemed or
// already redeemed, or when the store couldn't answer: had it
// recovered, the second would miss a code stored under the DPoP key,
// and answer it as unknown.
func (s *Server) redeemAuthorizationCode(ctx context.Context, client storage.RegisteredClient, code string, presented codeExchange) (storage.RedeemedAuthorizationCode, [32]byte, error) {
	redeem := func(dpopJKT string) (storage.RedeemedAuthorizationCode, [32]byte, error) {
		hash := authorizationCodeHash(s.cfg.Issuer.String(), code, presented.binding(dpopJKT))
		redeemed, err := s.deps.Grants.RedeemAuthorizationCode(ctx, storage.AuthorizationCodeRedemption{
			CodeHash: hash,
			ClientID: client.ID(),
		})
		return redeemed, hash, err
	}
	if client.SenderConstrain() != storage.SenderConstrainMTLS {
		redeemed, hash, err := redeem(presented.thumbprint)
		if err == nil || isCodeAlreadyRedeemed(err) || storeOutage(ctx, err) {
			return redeemed, hash, err
		}
	}
	return redeem("")
}

// isCodeAlreadyRedeemed reports whether err is the
// storage.AuthorizationCodeAlreadyRedeemedError RedeemAuthorizationCode
// returns for a code it found already redeemed.
func isCodeAlreadyRedeemed(err error) bool {
	var alreadyRedeemed *storage.AuthorizationCodeAlreadyRedeemedError
	return errors.As(err, &alreadyRedeemed)
}

// codeRedemptionFailed answers an exchange whose code the store
// couldn't redeem (err, for the code stored under codeHash), presented
// by clientID. RFC 6749 §4.1.2: "If an authorization code is used more
// than once, the authorization server MUST deny the request and SHOULD
// revoke (when possible) all tokens previously issued based on that
// authorization code." The request is always denied: invalid_grant, or
// server_error when the store couldn't answer (storeFailure). The
// revocation (revokeTokensForReusedCode) only has something to act on
// if RecordIssuedAccessToken/RecordIssuedRefreshToken were actually
// called for the original redemption — see
// AuthorizationCodeAlreadyRedeemedError's own doc comment for when
// that's the case. Only the client the code was issued to triggers it:
// another client holding a leaked code must not be able to end its
// tokens, nor anyone without the code's code_verifier, redirect_uri and
// DPoP key, or, for an attested client, another instance of it: none
// of them finds the code (authorizationCodeHash).
func (s *Server) codeRedemptionFailed(ctx context.Context, clientID fapi.ClientID, err error, codeHash [32]byte) (TokenResult, error) {
	invalidErr := newError(ErrorInvalidGrant, 400, codeUnknownDescription, err)
	var about auditedGrant
	if isCodeAlreadyRedeemed(err) {
		about.codeGrantID = s.codeGrantID(codeHash)
	}
	crossClient, auditErr := s.revokeTokensForReusedCode(ctx, err, clientID, codeHash)
	if crossClient {
		s.auditDetailed(ctx, AuditEventExchangeAuthorizationCode, clientID, AuditOutcomeFailure, "code reused by another client", auditDetails{grant: about, cause: auditCause(invalidErr.Error())})
		return TokenResult{}, invalidErr
	}
	if auditErr != nil {
		return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, clientID, about, auditErr)
	}
	return s.tokenFailFor(ctx, AuditEventExchangeAuthorizationCode, clientID, about, storeFailure(ctx, err, "failed to redeem the authorization code", invalidErr))
}

// codeGrantID names the grant of the authorization code stored under
// codeHash, so a reuse of it can revoke whatever its exchange issued,
// refresh tokens included, which carry the grant forward, without the
// store remembering the name. "" when grants can't be revoked: no
// revocation store resource servers can read.
func (s *Server) codeGrantID(codeHash [32]byte) string {
	if _, ok := s.grantRevocationReader(); !ok {
		return ""
	}
	return grantrevocation.CodeGrantID(codeHash)
}

// redeemedCodeGrant decodes the grant of redeemed, the authorization
// code hashing to codeHash, and checks it may still be exchanged as
// presented: written by this server (ownsRecord), unexpired, matching
// the request's redirect_uri, binding, PKCE verifier and client
// instance, and not revoked. What doesn't depend on the record was
// checked before the code was redeemed (checkCodeExchangeRequest).
// Beside an error it returns the grant it refuses, for the audit event
// alone, once it has read one of this server's.
func (s *Server) redeemedCodeGrant(ctx context.Context, client storage.RegisteredClient, redeemed storage.RedeemedAuthorizationCode, codeHash [32]byte, presented codeExchange, now time.Time) (grantRecord, *Error) {
	grant, err := s.decodeOwnGrantRecord(redeemed.Grant)
	if err != nil {
		return grantRecord{}, recordFailure(err, newError(ErrorInvalidGrant, 400, codeUnknownDescription, nil), "authorization code grant")
	}
	if !grant.isKind(grantKindAuthorizationCode) {
		// Another artefact's record — a refresh token's, from a store
		// keeping both in one table — is as unknown as no record.
		return grantRecord{}, newError(ErrorInvalidGrant, 400, codeUnknownDescription, nil)
	}
	grant.CodeGrantID = s.codeGrantID(codeHash)
	if !issuedWithin(grant.IssuedAt, s.cfg.Limits.AuthorizationCodeLifetime, now) {
		return grant, newError(ErrorInvalidGrant, 400, "code has expired", nil)
	}
	if valErr := validateRedeemedAuthorizationCode(redeemed, grant, client.ID(), presented.redirectURI, presented.thumbprint, presented.codeVerifier, now); valErr != nil {
		return grant, valErr
	}
	if instanceErr := checkCodeInstance(grant, presented.instanceKey); instanceErr != nil {
		return grant, instanceErr
	}
	if revErr := s.checkGrantNotRevoked(ctx, grant); revErr != nil {
		return grant, revErr
	}
	return grant, nil
}

// checkCodeExchangeRequest refuses an authorization code token request
// that the code's record couldn't make acceptable, before the code is
// redeemed (redeemAuthorizationCode), so a request refused anyway
// doesn't spend the code: the client's own exchange can still succeed.
// The registration may have changed since the code was issued, as at
// refresh and the CIBA token exchange: a client whose redirect URIs
// were all removed is no longer registered for the authorization code
// grant, and one since removed is refused as at completion. The
// redirect_uri presented must equal the code's own
// (validateRedeemedAuthorizationCode, and the code's digest), so one
// not registered now can't be the code's and still be accepted. The
// resources the request names, if any, are checked as
// checkRequestedResources checks them: the access token would be
// restricted to exactly those, and codeExchangeAudience then only
// checks they were granted.
//
// A request refused here doesn't reach the store, so it isn't taken as
// a reuse of a code already redeemed either: a reuse revokes what the
// code issued (codeRedemptionFailed) only when it's otherwise a request
// this server could accept.
func (s *Server) checkCodeExchangeRequest(ctx context.Context, client storage.RegisteredClient, redirectURI string, requestedResources []string) *Error {
	if !client.AllowsAuthorizationCodeGrant() {
		return newError(ErrorUnauthorizedClient, 400, "the client is not registered for the authorization code grant", nil)
	}
	if !client.HasRedirectURI(redirectURI) {
		return newError(ErrorInvalidGrant, 400, "redirect_uri is not registered for this client", nil)
	}
	if len(requestedResources) > 0 {
		if _, err := s.checkRequestedResources(ctx, client, requestedResources); err != nil {
			return err
		}
	}
	return nil
}

// codeExchangeAudience is allowedGrantAudience for the authorization
// code exchange of grant. checkCodeExchangeRequest has already checked
// the resources the request names, if any, before the code was
// redeemed, so they're only checked against the grant here
// (narrowResources), and ResourcePolicy isn't asked about them again.
func (s *Server) codeExchangeAudience(ctx context.Context, client storage.RegisteredClient, grant grantRecord, details requestedAuthorizationDetails, requested []string) (grantRecord, string, []string, *Error) {
	if len(requested) == 0 {
		return s.allowedGrantAudience(ctx, client, grant, grant.Scope, details, nil)
	}
	if err := s.checkGrantStillAllowed(client, grant, grant.Scope); err != nil {
		return grantRecord{}, "", nil, err
	}
	accessGrant, err := s.accessTokenGrant(grant, grant.Scope, details)
	if err != nil {
		return grantRecord{}, "", nil, err
	}
	resources, err := narrowResources(grant.Resources, requested)
	if err != nil {
		return grantRecord{}, "", nil, err
	}
	audience, audiences := s.accessTokenAudience(resources)
	return accessGrant, audience, audiences, nil
}

// checkCodeInstance refuses an authorization code grant presented by a
// client instance other than the one whose authorization request it was
// issued for (grantRecord.ClientInstanceKey; instanceKey is empty unless
// the presenter authenticated by Client Attestation).
// authorizationCodeHash already keeps another instance from finding the
// code at all; the record says the same.
func checkCodeInstance(grant grantRecord, instanceKey string) *Error {
	if grant.ClientInstanceKey != instanceKey {
		return newError(ErrorInvalidGrant, 400, "code was issued to another client instance", nil)
	}
	return nil
}

// codeExchangeParameters returns the code an authorization code token
// request must carry, what it presented with it (its redirect_uri, and
// its code_verifier with that verifier's S256 challenge), and the
// authorization_details it may (tokenRequestAuthorizationDetails) —
// checked here, before the code is redeemed, so a malformed one doesn't
// spend it.
func (s *Server) codeExchangeParameters(params map[string]string) (code string, presented codeExchange, details requestedAuthorizationDetails, err *Error) {
	code = params["code"]
	if code == "" {
		return "", codeExchange{}, details, newError(ErrorInvalidRequest, 400, "code is required", nil)
	}
	presented.redirectURI = params["redirect_uri"]
	if presented.redirectURI == "" {
		return "", codeExchange{}, details, newError(ErrorInvalidRequest, 400, "redirect_uri is required", nil)
	}
	presented.codeVerifier = params["code_verifier"]
	if presented.codeVerifier == "" {
		// invalid_grant, not invalid_request: RFC 7636 §4.6 treats a
		// code_verifier problem as a grant-validity failure, not a
		// malformed-request one — a missing verifier is judged the same
		// way as a mismatched one (in validateRedeemedAuthorizationCode),
		// covering the case where PKCE was required for the
		// authorization but the token request omits the verifier
		// entirely.
		return "", codeExchange{}, details, newError(ErrorInvalidGrant, 400, "code_verifier is required", nil)
	}
	// The code is stored under its challenge (authorizationCodeHash), so
	// a verifier RFC 7636 §4.1 doesn't allow, which has none, matches no
	// code: refused as one that doesn't match, without asking the store.
	challenge, pkceErr := pkce.Challenge(presented.codeVerifier, pkce.S256)
	if pkceErr != nil {
		return "", codeExchange{}, details, newError(ErrorInvalidGrant, 400, codeVerifierMismatchDescription, pkceErr)
	}
	presented.codeChallenge = challenge
	details, err = s.tokenRequestAuthorizationDetails(params)
	if err != nil {
		return "", codeExchange{}, details, err
	}
	return code, presented, details, nil
}

// codeVerifierMismatchDescription is the error_description of the
// invalid_grant for a code_verifier that doesn't match the code's
// challenge, or can't match any (RFC 7636 §4.6).
const codeVerifierMismatchDescription = "code_verifier does not match code_challenge"

// revokeTokensForReusedCode best-effort revokes whatever was already
// issued for a reused authorization code — RFC 6749 §4.1.2's "SHOULD
// revoke (when possible) all tokens previously issued based on that
// authorization code" — when err is a
// storage.AuthorizationCodeAlreadyRedeemedError; a no-op for any other
// error. Split out of ExchangeAuthorizationCode purely to keep that
// method's own cognitive complexity manageable.
//
// It revokes only when presentedBy is the client the code was issued to,
// or the store didn't say which client that was (an empty ClientID),
// and reports true when it declined because another client presented
// the code. A revocation is audited on its own, as
// AuditEventRevokeReusedAuthorizationCode: a failure when one of its
// writes failed (revokeReusedCodeTokens), so something issued from the
// code may still be accepted. auditErr is the server_error to answer
// with when a FailClosedAuditSink couldn't record that event.
func (s *Server) revokeTokensForReusedCode(ctx context.Context, err error, presentedBy fapi.ClientID, codeHash [32]byte) (crossClient bool, auditErr *Error) {
	var alreadyRedeemed *storage.AuthorizationCodeAlreadyRedeemedError
	if !errors.As(err, &alreadyRedeemed) {
		return false, nil
	}
	if alreadyRedeemed.ClientID != "" && alreadyRedeemed.ClientID != presentedBy {
		return true, nil
	}
	outcome, description := AuditOutcomeSuccess, ""
	details := auditDetails{grant: auditedGrant{codeGrantID: s.codeGrantID(codeHash)}}
	if revokeErr := s.revokeReusedCodeTokens(ctx, alreadyRedeemed, codeHash); revokeErr != nil {
		outcome, description = AuditOutcomeFailure, "the tokens issued from the code could not all be revoked"
		details.cause = auditCause(revokeErr.Error())
	}
	return false, s.auditRequired(ctx, AuditEventRevokeReusedAuthorizationCode, presentedBy, outcome, description, details)
}

// revokeReusedCodeTokens revokes what reused, the reuse of the code
// stored under codeHash, says the code's first redemption issued, and
// returns the failures of the revocations it wrote, joined.
//
// Besides the first access token and refresh token the store recorded,
// it revokes the code's grant (grantrevocation.CodeGrantID of codeHash),
// which every access token issued from the code or its refresh token
// carries, when grants can be revoked: an access token the client
// already minted from the refresh token is refused too. The grant's
// record lasts as long as RevokeGrant's (grantRevocationRecordLifetime),
// and a GrantStore that can find the code's refresh token by its grant
// (storage.GrantRefreshTokenRevoker) then revokes it, even when the
// store didn't record it against the code. A revoked refresh token's
// GrantRegistry entry is removed as well; failing to remove it isn't a
// failed revocation, since the token stays revoked.
func (s *Server) revokeReusedCodeTokens(ctx context.Context, reused *storage.AuthorizationCodeAlreadyRedeemedError, codeHash [32]byte) error {
	var failures []error
	if reused.IssuedAccessTokenKey != "" {
		// The store recorded the token's own key; it is revoked under
		// that key namespaced by this server's issuer and, for resource
		// servers and checkers that look only for it, the key itself
		// (grantrevocation.AccessTokenKeys).
		until := s.deps.Clock.Now().Add(s.accessTokenRevocationRecordLifetime())
		for _, key := range grantrevocation.AccessTokenKeys(s.cfg.Issuer.String(), reused.IssuedAccessTokenKey) {
			failures = append(failures, s.deps.Revocation.Revoke(ctx, key, until))
		}
	}
	if reused.IssuedRefreshTokenHash != nil {
		revokeErr := s.deps.Grants.RevokeRefreshToken(ctx, *reused.IssuedRefreshTokenHash)
		if revokeErr == nil {
			_ = s.forgetRevokedRefreshToken(ctx, *reused.IssuedRefreshTokenHash)
		}
		failures = append(failures, revokeErr)
	}
	if _, ok := s.grantRevocationReader(); ok {
		key := grantrevocation.CodeKey(s.cfg.Issuer.String(), grantrevocation.CodeGrantID(codeHash))
		failures = append(failures, s.deps.Revocation.Revoke(ctx, key, s.deps.Clock.Now().Add(s.grantRevocationRecordLifetime())))
		revokeErr, _ := s.revokeGrantRefreshTokens(ctx, key)
		failures = append(failures, revokeErr)
	}
	return errors.Join(failures...)
}

// accessTokenRevocationRecordLifetime is how long the record revoking one
// access token by its own key lasts. A resource server accepts the token
// until its exp plus its own MaxClockSkew, by its own clock, which may
// lag this server's by as much again, and the record must outlast both.
// This server doesn't know a resource server's MaxClockSkew, which may
// be longer than its own: it allows for the 60 seconds production
// assurance lets one have, or its own when that is longer.
func (s *Server) accessTokenRevocationRecordLifetime() time.Duration {
	skew := max(s.cfg.Limits.MaxClockSkew, fapiMaxClockSkew)
	return timeutil.SaturatingAdd(s.cfg.Limits.AccessTokenLifetime, skew, skew)
}

// issueCodeExchangeTokens issues the code exchange's access token, ID
// token (with "openid") and refresh token (with "offline_access") onto
// result, and records the access and refresh tokens against codeHash, so
// a reuse of the code can revoke them (RFC 6749 §4.1.2). The records are
// best-effort, discarded like every other side-record here (see
// s.audit's own "_ = ..." pattern): a no-op GrantStore implementation is
// valid for a deployment that doesn't want revocation support.
//
// With a refresh token, a storage.IssuedTokensRecorder Grants and a
// readable Dependencies.Revocation (so grant.CodeGrantID is set), the
// refresh token is issued first, then the access token, and both are
// recorded in one RecordIssuedTokens write straight after: nothing runs
// between issuing the access token and recording it, as in the two-call
// form, and the refresh token is recorded before the ID token is signed
// rather than after. A reuse that reads the code before the record
// can't revoke these tokens by their own keys, but each token carries
// the code grant ID, which the reuse revokes whenever it comes, so both
// are refused regardless. If the access token or the ID token then
// fails to issue, the stored refresh token, which won't be delivered,
// is withdrawn (withdrawRefreshToken), so the failed exchange leaves no
// refresh token behind in the store or the GrantRegistry; one the store
// fails to revoke still carries the code grant ID, which a retry of the
// code revokes as a reuse. Signing the ID token before the refresh
// token is stored instead would put the signing, and an encrypted ID
// token's key resolution, between issuing the access token and
// recording it.
//
// Otherwise the access token is issued and recorded with
// RecordIssuedAccessToken first, then the ID token and the refresh
// token, recorded with RecordIssuedRefreshToken. Without a code grant
// ID — a write-only Revocation — the token keys are all a reuse can
// revoke, so the access token is recorded before the refresh token's
// store write: a reuse landing during CreateRefreshToken still revokes
// the access token, and only the refresh token, recorded after the ID
// token is signed, can escape a reuse that comes before its record.
//
// It returns the key the ID token was signed with, zero without one,
// and sets result's accessTokenKey to the access token's own revocation
// key, for failIssued.
func (s *Server) issueCodeExchangeTokens(ctx context.Context, client storage.RegisteredClient, grant grantRecord, params AccessTokenParams, binding refreshBinding, codeHash [32]byte, result *issuingResult) (signedKey, *Error) {
	recorder, ok := s.deps.Grants.(storage.IssuedTokensRecorder)
	if !ok || grant.CodeGrantID == "" || !containsScope(grant.Scope, "offline_access") {
		accessToken, accessKey, issueErr := s.issueAccessToken(ctx, params)
		if issueErr != nil {
			return signedKey{}, issueErr
		}
		_ = s.deps.Grants.RecordIssuedAccessToken(ctx, codeHash, accessKey, params.Now.Add(s.cfg.Limits.AccessTokenLifetime))
		result.AccessToken, result.accessTokenKey = fapi.NewSecret(accessToken), accessKey
		signed, idErr := s.issueOptionalIDToken(ctx, client, grant, accessToken, result.TokenResult)
		if idErr != nil {
			return signedKey{}, idErr
		}
		return signed, s.issueOptionalRefreshToken(ctx, client, grant, binding, codeHash, params.Now, result.TokenResult)
	}
	refreshToken, err := s.issueRefreshToken(ctx, client.ID(), grant, binding)
	if err != nil {
		return signedKey{}, refreshTokenIssueFailure(err)
	}
	accessToken, accessKey, issueErr := s.issueAccessToken(ctx, params)
	refreshHash := refreshTokenHash(s.cfg.Issuer.String(), refreshToken)
	if issueErr != nil {
		_ = s.withdrawRefreshToken(ctx, refreshHash, nil)
		return signedKey{}, issueErr
	}
	_ = recorder.RecordIssuedTokens(ctx, codeHash, accessKey, params.Now.Add(s.cfg.Limits.AccessTokenLifetime),
		refreshHash, params.Now.Add(s.cfg.Limits.RefreshTokenLifetime))
	result.AccessToken, result.accessTokenKey = fapi.NewSecret(accessToken), accessKey
	result.RefreshToken = fapi.NewSecret(refreshToken)
	result.HasRefreshToken = true
	signed, idErr := s.issueOptionalIDToken(ctx, client, grant, accessToken, result.TokenResult)
	if idErr != nil {
		_ = s.withdrawRefreshToken(ctx, refreshHash, nil)
	}
	return signed, idErr
}

// issuingResult is a code exchange's token response as
// issueCodeExchangeTokens builds it, and the revocation key of the
// access token it issued onto it: what failIssued revokes if the
// response is refused after all.
type issuingResult struct {
	*TokenResult
	accessTokenKey string
}

// issueOptionalIDToken issues an ID token and records it onto result
// when redeemed's granted scope includes "openid" — a no-op otherwise —
// returning the key it was signed with (zero without one). Split out of
// ExchangeAuthorizationCode purely to keep that method's own cognitive
// complexity manageable.
func (s *Server) issueOptionalIDToken(ctx context.Context, client storage.RegisteredClient, grant grantRecord, accessToken string, result *TokenResult) (signedKey, *Error) {
	if !containsScope(grant.Scope, "openid") {
		return signedKey{}, nil
	}
	idToken, signed, err := s.issueIDTokenForGrant(ctx, client, grant, grant.Nonce, accessToken)
	if err != nil {
		return signedKey{}, err
	}
	result.IDToken = fapi.NewSecret(idToken)
	result.HasIDToken = true
	return signed, nil
}

// issueOptionalRefreshToken issues a refresh token and records it onto
// result when redeemed's granted scope includes "offline_access" — a
// no-op otherwise. Split out of ExchangeAuthorizationCode for the same
// reason issueOptionalIDToken is.
func (s *Server) issueOptionalRefreshToken(ctx context.Context, client storage.RegisteredClient, grant grantRecord, binding refreshBinding, codeHash [32]byte, now time.Time, result *TokenResult) *Error {
	if !containsScope(grant.Scope, "offline_access") {
		return nil
	}
	refreshToken, err := s.issueRefreshToken(ctx, client.ID(), grant, binding)
	if err != nil {
		return refreshTokenIssueFailure(err)
	}
	// Recomputed rather than threaded through issueRefreshToken's
	// return: the caller already gets the raw value back, and this
	// is the exact same hash CreateRefreshToken itself used to key
	// the stored record — see RecordIssuedRefreshToken's own doc
	// comment for why this association is recorded at all.
	tokenHash := refreshTokenHash(s.cfg.Issuer.String(), refreshToken)
	_ = s.deps.Grants.RecordIssuedRefreshToken(ctx, codeHash, tokenHash, now.Add(s.cfg.Limits.RefreshTokenLifetime))
	result.RefreshToken = fapi.NewSecret(refreshToken)
	result.HasRefreshToken = true
	return nil
}

// addNextDPoPNonce issues the DPoP-Nonce a DPoP-bound client should use
// next and records it onto result, when the server issues nonces — a
// no-op otherwise.
//
// Each grant calls it just before issuing its first token, so a nonce
// the store can't issue fails the request with nothing issued. Called
// once the tokens were issued, it would leave them behind a response
// never delivered: an authorization code's or CIBA request's refresh
// token stored, live and listed in the GrantRegistry, and an
// OpaqueAccessTokens access token's record. The nonce is the server's
// current one (dpopNonces.current), whatever the request issues, so
// issuing it first changes nothing in the response.
func (s *Server) addNextDPoPNonce(ctx context.Context, client storage.RegisteredClient, now time.Time, result *TokenResult) *Error {
	nextNonce, err := s.nextDPoPNonce(ctx, client, now)
	if err != nil {
		return err
	}
	result.NextDPoPNonce = nextNonce
	return nil
}

// nextDPoPNonce is the DPoP-Nonce a DPoP-bound client should use next,
// or "" when the server doesn't issue nonces or client isn't DPoP-bound.
func (s *Server) nextDPoPNonce(ctx context.Context, client storage.RegisteredClient, now time.Time) (string, *Error) {
	if client.SenderConstrain() != storage.SenderConstrainDPoP {
		return "", nil
	}
	return s.dpop.nextNonce(ctx, now)
}

// resolveDPoPProof reduces proofs — a request's own DPoPProofs field —
// down to the single proof value the rest of this package's DPoP
// verification expects, via internal/dpop.ResolveHeaderValues; see that
// function's own doc comment for why more than one is always rejected
// (RFC 9449 §4.3 check 1) regardless of whether any individual value would
// otherwise have verified. Every public method whose request type
// carries a DPoPProofs field calls this first, before doing anything
// else with the request — the same "check malformed structural things
// first" position formParametersToMap's own duplicate-parameter check
// already takes.
func resolveDPoPProof(proofs []string) (string, *Error) {
	proof, ok := dpop.ResolveHeaderValues(proofs)
	if !ok {
		// RFC 9449 §4.3 check 1: a proof is valid only as the one DPoP
		// header field.
		return "", newError(ErrorInvalidDPoPProof, 400, "multiple DPoP proofs are not permitted", nil)
	}
	return proof, nil
}

// verifyTokenRequestBinding verifies whichever sender-constraining
// credential client.SenderConstrain() expects the token endpoint to
// see — a DPoP proof, or the connection's own peer certificate — and
// returns the resulting thumbprint, ready to feed into
// AccessTokenParams.Thumbprint (and, for a DPoP-bound client, the same
// value stored authorization-code/backchannel-request bindings are
// checked against).
func (s *Server) verifyTokenRequestBinding(ctx context.Context, client storage.RegisteredClient, dpopProof string, peerCert *x509.Certificate, route EndpointRoute) (string, *Error) {
	if client.SenderConstrain() == storage.SenderConstrainMTLS {
		if peerCert == nil {
			return "", newError(ErrorInvalidRequest, 400, "a client certificate is required", nil)
		}
		if err := checkCertificateEncoding(peerCert); err != nil {
			return "", err
		}
		if err := s.checkCertificateKey(peerCert, ErrorInvalidRequest, 400); err != nil {
			return "", err
		}
		return mtls.Thumbprint(peerCert), nil
	}
	verified, err := s.tokenRequestDPoP.verifyProof(ctx, dpopProof, route)
	if err != nil {
		return "", err
	}
	return verified.Thumbprint.String(), nil
}

// tokenTypeFor returns the token_type value (RFC 6749 §7.1) this
// server's own issued tokens declare — "DPoP" for a
// DPoP-sender-constrained client, or "Bearer" for an mTLS-bound one.
// RFC 8705 defines no token type of its own: a certificate-bound token
// is used as RFC 6750 describes (§3: "as described in [RFC6750]"), over
// a mutually authenticated TLS connection, so it is a Bearer token in
// form even though the certificate binding still constrains it.
func tokenTypeFor(senderConstrain storage.SenderConstrain) string {
	if senderConstrain == storage.SenderConstrainMTLS {
		return "Bearer"
	}
	return "DPoP"
}

// withIdentityClaims merges whatever Dependencies.IdentityClaims
// resolves for subject on top of base (identity claims win on collision
// — they are authoritative, server-resolved values, and must not be
// overridable by a client-influenced protocol-extension claim of the
// same name in base). A nil IdentityClaims is not an error; it just
// means no identity claims are added.
//
// Only names are added, whatever the source returns — the same rule
// serverresource.UserInfoClaims applies — so a source that ignores
// IdentityClaimsSource's contract can't put a claim nobody requested
// and approved into the ID token. A name the server sets in the ID
// token itself (isServerManagedIDTokenClaim: "sub", "acr", "auth_time"
// and the like, which a client may ask for through the "claims"
// parameter, OIDC Core §5.5.1.1) keeps the server's value: the source's
// is dropped rather than failing issuance or overriding it. So is a value
// values doesn't allow — one other than the "value" or "values" the
// request asked the claim to have (OIDC Core §5.5.1: "When the Claim
// value does not match the requested value, the Claim is not included in
// the response").
func (s *Server) withIdentityClaims(ctx context.Context, subject string, names []string, values claimvalues.Acceptable, base map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	if s.deps.IdentityClaims == nil || len(names) == 0 {
		return base, nil
	}
	identity, err := s.deps.IdentityClaims.ResolveIdentityClaims(ctx, subject, names)
	if err != nil {
		return nil, err
	}
	if len(identity) == 0 {
		return base, nil
	}
	merged := make(map[string]json.RawMessage, len(base))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range identity {
		if slices.Contains(names, k) && !isServerManagedIDTokenClaim(k) && values.Allows(k, v) {
			merged[k] = v
		}
	}
	return merged, nil
}

// withRequestedUserinfoClaims embeds names under
// RequestedUserinfoClaimsKey into base, for the access token only — an
// embedder's own UserInfo endpoint has no other way to learn which
// claims the original authorization request asked for (see
// RequestedUserinfoClaimsKey's doc comment) — and values, the values
// requested of them, under RequestedUserinfoClaimValuesKey when there
// are any. A nil/empty names leaves base untouched: no claims were
// requested, so there is nothing to record.
func withRequestedUserinfoClaims(names []string, values claimvalues.Acceptable, base map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	if len(names) == 0 {
		return base, nil
	}
	encoded, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]json.RawMessage, len(base)+2)
	for k, v := range base {
		merged[k] = v
	}
	merged[RequestedUserinfoClaimsKey] = encoded
	if len(values) > 0 {
		encodedValues, err := json.Marshal(values)
		if err != nil {
			return nil, err
		}
		merged[RequestedUserinfoClaimValuesKey] = encodedValues
	}
	return merged, nil
}

// issueIDTokenForGrant issues the ID token for grant: its extension
// claims, then whatever identity claims its "claims" parameter requested
// (see withIdentityClaims), then the application's own
// GrantedAuthorization.IDTokenClaims — each layer overriding the one
// before (see that field for why). The merged claims must fit
// Limits.MaxIDTokenClaimsBytes; identity claims are only known here, so
// this — not CompleteAuthorization — is where the whole budget is
// checked, failing as server_error rather than issuing a token a relying
// party would reject. So, in token.IssueIDToken, is an identity claim
// whose value repeats a member with differing copies, or as a case
// variant, or whose name differs only in case from another claim's.
// nonce is grant.Nonce for the first ID token issued
// from an authorization code, "" otherwise. The token is signed with the
// algorithm chosen for client (signingAlgorithm), chosen afresh here
// whatever was chosen when the grant was requested, as the client's
// registration may have changed since; none to choose is server_error,
// before anything else is resolved.
func (s *Server) issueIDTokenForGrant(ctx context.Context, client storage.RegisteredClient, grant grantRecord, nonce, accessToken string) (string, signedKey, *Error) {
	alg, algErr := s.signingAlgorithm(idTokenSigning, client)
	if algErr != nil {
		return "", signedKey{}, algErr
	}
	claims, err := s.withIdentityClaims(ctx, grant.Subject, grant.RequestedIDTokenClaims, grant.RequestedIDTokenClaimValues, grant.TokenClaims)
	if err != nil {
		return "", signedKey{}, newError(ErrorServerError, 500, "failed to resolve identity claims", err)
	}
	if len(grant.IDTokenClaims) > 0 {
		merged := make(map[string]json.RawMessage, len(claims))
		for k, v := range claims {
			merged[k] = v
		}
		for k, v := range grant.IDTokenClaims {
			merged[k] = v
		}
		claims = merged
	}
	if size := claimsSize(claims); size > s.cfg.Limits.MaxIDTokenClaimsBytes {
		return "", signedKey{}, newError(ErrorServerError, 500, fmt.Sprintf("ID token claims total %d bytes, over Config.Limits.MaxIDTokenClaimsBytes (%d)", size, s.cfg.Limits.MaxIDTokenClaimsBytes), nil)
	}
	idToken, signed, err := s.issueIDToken(ctx, client, alg, grant, claims, nonce, accessToken)
	if err != nil {
		return "", signedKey{}, newError(ErrorServerError, 500, "failed to issue ID token", err)
	}
	return idToken, signed, nil
}

// issueIDToken signs an ID token for client under alg, the algorithm
// chosen for it, and encrypts it when the client registered for that.
// A key or signer failure is an error, never a retry under another
// algorithm.
func (s *Server) issueIDToken(ctx context.Context, client storage.RegisteredClient, alg fapi.SignatureAlgorithm, grant grantRecord, claims map[string]json.RawMessage, nonce, accessToken string) (string, signedKey, error) {
	signer, kid, err := s.newSigner(ctx, idTokenSigning.purpose, alg)
	if err != nil {
		return "", signedKey{}, err
	}
	signed := signedKey{algorithm: alg, keyID: kid}
	signedJWT, err := token.IssueIDToken(token.IDTokenParams{
		Signer: signer, Algorithm: alg, KeyID: kid,
		Issuer: s.cfg.Issuer.String(), Subject: grant.clientSubject(), Audience: client.ID().String(),
		Nonce: nonce, AuthTime: grant.AuthTime, ACR: grant.ACR, AMR: grant.AMR,
		AccessToken: accessToken,
		Now:         s.deps.Clock.Now(), Lifetime: s.cfg.Limits.IDTokenLifetime,
		Parameters: claims,
	})
	if err != nil {
		return "", signedKey{}, err
	}

	keyManagement, contentEncryption, encrypted := client.IDTokenEncryption()
	if !encrypted {
		return signedJWT, signed, nil
	}
	encryptedJWT, err := s.encryptIDToken(ctx, client.ID(), keyManagement, contentEncryption, signedJWT)
	if err != nil {
		return "", signedKey{}, err
	}
	return encryptedJWT, signed, nil
}

// issueRefreshToken generates and persists a new refresh token carrying
// grant forward (see grantRecord.forRefreshToken), returning its raw
// value. The grant's AuthorizationDetails carry forward in full, whatever
// the access token issued alongside was narrowed to: a refresh request
// may again ask for any of them (RFC 9396 §6, §6.1), as it may for any
// of the grant's scopes (RFC 6749 §6). binding is what the token is
// issued against — see refreshBinding. The token is stored with its
// grant's keys (refreshTokenGrantKeys), so a GrantStore that indexes
// them can revoke it with its grant, and issued only once its grant is
// confirmed still recorded (confirmGrantRecorded) and still not revoked
// (confirmGrantNotRevoked) after it's stored.
func (s *Server) issueRefreshToken(ctx context.Context, clientID fapi.ClientID, grant grantRecord, binding refreshBinding) (string, error) {
	raw, err := generateRefreshToken(s.deps.Random)
	if err != nil {
		return "", err
	}
	now := s.deps.Clock.Now()
	encoded, err := s.encodeGrantRecord(grant.forRefreshToken(binding, now))
	if err != nil {
		return "", err
	}
	hash := refreshTokenHash(s.cfg.Issuer.String(), raw)
	expiresAt := now.Add(s.cfg.Limits.RefreshTokenLifetime)
	if err := s.recordGrant(ctx, clientID, grant, hash, now, expiresAt); err != nil {
		return "", fmt.Errorf("record the grant: %w", err)
	}
	if err := s.deps.Grants.CreateRefreshToken(ctx, storage.NewRefreshToken{
		TokenHash: hash,
		ClientID:  clientID,
		Grant:     encoded,
		ExpiresAt: expiresAt,
		GrantKeys: s.refreshTokenGrantKeys(grant),
	}); err != nil {
		return "", s.withdrawUnstoredRefreshToken(ctx, hash, err)
	}
	if err := s.confirmGrantRecorded(ctx, grant.Subject, hash); err != nil {
		return "", err
	}
	if err := s.confirmGrantNotRevoked(ctx, grant, hash); err != nil {
		return "", err
	}
	return raw, nil
}

func containsScope(scopes []string, target string) bool {
	for _, s := range scopes {
		if s == target {
			return true
		}
	}
	return false
}

// attachNextDPoPNonceOnFailure gives *retErr, when it's an *Error, a
// fresh DPoP nonce (see attachNextDPoPNonce). A grant defers it once its
// request is past verifyTokenRequestBinding, whose DPoP nonce, when
// Dependencies.Nonces is set, is then spent: the error carries the next
// one (RFC 9449 §8), so the client's next request isn't challenged
// first. Only an authenticated client with a verified proof gets that
// far, so this writes no nonce record for an unauthenticated caller.
func (s *Server) attachNextDPoPNonceOnFailure(ctx context.Context, client storage.RegisteredClient, retErr *error) {
	var e *Error
	if *retErr != nil && errors.As(*retErr, &e) {
		s.attachNextDPoPNonce(ctx, client, e)
	}
}

// attachNextDPoPNonce gives err a fresh DPoP nonce for a DPoP-bound
// client when Dependencies.Nonces is set and err has none. A nonce that
// can't be issued is left out: the client is then challenged on its
// next request, as before.
func (s *Server) attachNextDPoPNonce(ctx context.Context, client storage.RegisteredClient, err *Error) {
	if err.nonce != "" {
		return
	}
	if nonce, nonceErr := s.nextDPoPNonce(ctx, client, s.deps.Clock.Now()); nonceErr == nil {
		err.nonce = nonce
	}
}

// tokenFail audits a token request refused with err before it is known
// which grant it concerns, and returns err.
func (s *Server) tokenFail(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, err *Error) (TokenResult, error) {
	return s.tokenFailFor(ctx, eventType, clientID, auditedGrant{}, err)
}

// tokenFailFor is tokenFail for a request concerning grant.
func (s *Server) tokenFailFor(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, grant auditedGrant, err *Error) (TokenResult, error) {
	s.auditFailure(ctx, eventType, clientID, grant, err)
	return TokenResult{}, err
}
