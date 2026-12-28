package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/grantrevocation"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// TokenRevocationRequest is a request to this server's token revocation
// endpoint (RFC 7009), for RevokeToken. Build it from an *http.Request
// with TokenRevocationRequestFromHTTP.
type TokenRevocationRequest struct {
	// HTTP is the request's form: "token", an optional
	// "token_type_hint", and the client's authentication parameters.
	HTTP FormRequest

	// ClientAttestations/ClientAttestationPoPs and PeerCertificate
	// authenticate the client exactly as at the token endpoint — see
	// AuthorizationCodeExchangeRequest. No DPoP proof is involved:
	// revocation isn't sender-constrained (RFC 9449 doesn't cover it).
	ClientAttestations    []string
	ClientAttestationPoPs []string
	PeerCertificate       *x509.Certificate
}

// TokenRevocationRequestFromHTTP reads a TokenRevocationRequest from r:
// its form, held to FormRequestFromHTTP's bounds as
// PushAuthorizationRequestFromHTTP's is, its client attestation headers
// and its TLS client certificate. An error is an *Error to write as the
// response.
func TokenRevocationRequestFromHTTP(r *http.Request) (TokenRevocationRequest, error) {
	parts, err := readHTTPRequestParts(r)
	return TokenRevocationRequest{
		HTTP:                  parts.HTTP,
		ClientAttestations:    parts.ClientAttestations,
		ClientAttestationPoPs: parts.ClientAttestationPoPs,
		PeerCertificate:       parts.PeerCertificate,
	}, err
}

// TokenRevocationResult is what a RevokeToken call revoked, for the
// embedder only: the endpoint's response is the same empty 200 whatever
// it says (RFC 7009 §2.2), and must stay so.
type TokenRevocationResult struct {
	// Revoked reports that this call revoked a live refresh token.
	Revoked bool

	// GrantID is that token's grant ID (GrantedAuthorization.GrantID,
	// IssueAccessTokenRequest.GrantID), when it had one: the grant this
	// call ended, so the embedder can delete data it kept for it. Empty
	// unless Revoked. Two concurrent revocations of the same token can
	// both report it, so act on it idempotently.
	GrantID string
}

// RevokeToken serves the token revocation endpoint (RFC 7009,
// Config.Endpoints.Revocation). A nil error means the endpoint answers
// 200 with an empty body, whatever the result says; otherwise write the
// *Error as the response. The result tells the embedder what was
// revoked, and is never for the client.
//
// It authenticates the client by its registered method, as the token
// endpoint does, except that a client assertion's aud must be the issuer
// identifier even under Config.CIBAEndpointURLAudiences (RFC 10070 §4):
// CIBA Core 1.0 §7.1 names no revocation endpoint. It then revokes the
// refresh token in "token" if this client may: one issued to it and, for
// a client authenticated by Client Attestation, bound to the same Client
// Instance Key (as RefreshAccessToken requires —
// draft-ietf-oauth-attestation-based-client-auth-12
// §10.3; see checkRefreshInstance). Revoking a refresh token also revokes the authorization grant
// it came from, so the access tokens issued under it stop working too
// (RFC 7009 §2.1): the grant's GrantID if it has one (RevokeGrant) —
// which is why a GrantID must name one grant only
// (GrantedAuthorization.GrantID) — and, unless Dependencies.Revocation
// is NoRevocation, the authorization code or CIBA request it was issued
// from (as code reuse revokes a code's). A grant the embedder served
// (IssueAccessToken) is revoked only through its GrantID.
//
// A token that is unknown, expired, already revoked, or another
// client's or client instance's is answered 200 and left as it is: RFC
// 7009 §2.2 answers an invalid token that way, and a response that told
// these apart would confirm the token exists to whoever presented it.
// For another client's token this deliberately departs from RFC 7009
// §2.1, which has the server refuse a token not issued to the
// requesting client with an error: that error too would tell the
// requester the token is live. The audit record (below) says only
// whether the call revoked anything: it records every one of these
// cases alike, as "not revoked".
//
// Only refresh tokens can be revoked. A live access token this server
// issued to the client (a JWT one it signed, or an opaque one in its
// store), one not yet expired (allowing Limits.MaxClockSkew), is refused
// with unsupported_token_type (RFC 7009 §2.2.1, "the client tried to
// revoke an access token on a server not supporting this feature"):
// access tokens are short-lived, and revoking one would need every
// resource server to check a per-token record. Revoke the grant instead
// (RevokeGrant). Any other token is an invalid token and answered 200,
// as §2.2 says: an expired access token of the client's, in either
// format; one in JWT form this server didn't sign for the client; or one
// sent with token_type_hint "access_token" that's no token of the
// client's, since the hint "does not influence the revocation response".
// RFC 7009 leaves open whether an expired access token is §2.2's invalid
// token or §2.2.1's unsupported one; this server reads it as invalid,
// with nothing left to revoke, and answers JWT and opaque tokens alike.
// The hint is only a hint (§2.1): a refresh token sent as
// "access_token" is still revoked.
//
// A grant is revoked before its refresh token is deleted, so a failure
// part way (answered server_error) never leaves the grant's access
// tokens working with the refresh token gone: a retry finds the token
// and finishes, or the grant is already revoked and the token with it.
//
// Every call records an AuditEventRevokeToken.
func (s *Server) RevokeToken(ctx context.Context, req TokenRevocationRequest) (TokenRevocationResult, error) {
	if s.cfg.Endpoints.Revocation.IsZero() {
		return TokenRevocationResult{}, s.revocationFail(ctx, "", newError(ErrorServerError, 500, "token revocation is not enabled (Config.Endpoints.Revocation)", nil))
	}
	params, err := formParametersToMap(req.HTTP.Parameters)
	if err != nil {
		return TokenRevocationResult{}, s.revocationFail(ctx, "", newError(ErrorInvalidRequest, 400, "the request's parameters are duplicated, too many, or too large", err))
	}
	// The issuer is the only client assertion audience (nil endpoints):
	// see this method's doc comment.
	client, _, authn, authErr := s.authenticateRequest(ctx, params, requestCredentials{
		PeerCertificate: req.PeerCertificate, ClientAttestations: req.ClientAttestations, ClientAttestationPoPs: req.ClientAttestationPoPs,
	}, nil, nil)
	if authErr != nil {
		return TokenRevocationResult{}, s.revocationFail(ctx, "", authErr)
	}
	token := params["token"]
	if token == "" {
		return TokenRevocationResult{}, s.revocationFail(ctx, client.ID(), newError(ErrorInvalidRequest, 400, "token is required", nil))
	}
	// A refresh token never contains a ".", so a token that does isn't
	// one; it's looked up as nothing but an access token.
	var result TokenRevocationResult
	var about auditedGrant
	if !strings.Contains(token, ".") {
		var revokeErr *Error
		result, about, revokeErr = s.revokeRefreshToken(ctx, client.ID(), authn.InstanceKey, token)
		if revokeErr != nil {
			return TokenRevocationResult{}, s.revocationFailFor(ctx, client.ID(), about, revokeErr)
		}
	}
	// RFC 7009 §2.2.1: unsupported_token_type is for "the client tried to
	// revoke an access token on a server not supporting this feature",
	// so it answers only a live access token this server issued to the
	// client. Anything else — the client's own access token once expired,
	// JWT or opaque; a JWT-shaped string that isn't one; a token sent
	// with token_type_hint "access_token" that's neither — is an invalid
	// token, answered 200 (§2.2): the hint "does not influence the
	// revocation response", and only orders the search (§2.1), so a
	// refresh token sent as "access_token" is still revoked above.
	if !result.Revoked {
		own, ownErr := s.isOwnAccessToken(ctx, client.ID(), token)
		if ownErr != nil {
			return TokenRevocationResult{}, s.revocationFail(ctx, client.ID(), ownErr)
		}
		if own {
			return TokenRevocationResult{}, s.revocationFail(ctx, client.ID(), newError(ErrorUnsupportedTokenType, 400, "only refresh tokens can be revoked", nil))
		}
	}
	// The client gets the same 200 either way; the audit record says
	// whether anything was revoked, so an operator can see the requests
	// that revoked nothing, though not why: a token that is unknown,
	// expired, already revoked or not the client's is "not revoked"
	// alike.
	description := ""
	if !result.Revoked {
		description = "not revoked"
	}
	if auditErr := s.auditRequired(ctx, AuditEventRevokeToken, client.ID(), AuditOutcomeSuccess, description, auditDetails{grant: about, keys: auditKeys{client: clientKey(authn)}}); auditErr != nil {
		return TokenRevocationResult{}, s.revocationUnrecorded(ctx, client.ID(), about, result, auditErr)
	}
	return result, nil
}

// revocationUnrecorded is RevokeToken's answer when auditErr, the
// failure to record its AuditEventRevokeToken under a
// FailClosedAuditSink, refuses a call that settled on result, for a token
// of grant. A revocation made stands, so the failure event it records
// says what the call did: "server_error: revoked", or "server_error: not
// revoked". It records it on a detachedContext, so a Record that failed
// because the request's context ended doesn't lose this event too.
func (s *Server) revocationUnrecorded(ctx context.Context, clientID fapi.ClientID, grant auditedGrant, result TokenRevocationResult, auditErr *Error) error {
	description := string(ErrorServerError) + ": not revoked"
	if result.Revoked {
		description = string(ErrorServerError) + ": revoked"
	}
	detached, cancel := detachedContext(ctx)
	defer cancel()
	s.auditDetailed(detached, AuditEventRevokeToken, clientID, AuditOutcomeFailure, description, auditDetails{grant: grant, cause: auditCause(auditErr.Error())})
	return auditErr
}

// isOwnAccessToken reports whether rawToken is a live access token this
// server issued to clientID, one not expired (allowing
// Limits.MaxClockSkew): an opaque one (isOwnOpaqueAccessToken) or a JWT
// one (isOwnJWTAccessToken).
func (s *Server) isOwnAccessToken(ctx context.Context, clientID fapi.ClientID, rawToken string) (bool, *Error) {
	if strings.Contains(rawToken, ".") {
		return s.isOwnJWTAccessToken(ctx, clientID, rawToken)
	}
	return s.isOwnOpaqueAccessToken(ctx, clientID, rawToken)
}

// isOwnJWTAccessToken reports whether rawToken is a JWT access token
// Dependencies.AccessTokens signed with one of its current keys — a
// JWTAccessTokens', or those an AccessTokenKeyPublisher names — for this
// server's issuer and clientID, and not expired (allowing
// Limits.MaxClockSkew). Only the client's own tokens are reported, as
// isOwnOpaqueAccessToken reports only the client's own. Keys that can't
// be read are a 500 server_error, not a no: New has already read every
// one (checkSigningKeys), so now it's the key manager failing (a KMS
// outage), and RevokeToken's 200 would tell the client the token was
// revoked.
func (s *Server) isOwnJWTAccessToken(ctx context.Context, clientID fapi.ClientID, rawToken string) (bool, *Error) {
	signing, ok := accessTokenSigningKeys(s.deps.AccessTokens)
	if !ok {
		return false, nil
	}
	// Parsed within Limits.MaxAccessTokenBytes, the largest token this
	// server issues, not ParseAccessToken's 16 KiB: with
	// MaxAccessTokenClaimsBytes raised, the client's own token can be
	// longer, and a parse refusing it would answer 200, as though it were
	// no token of the client's.
	parsed, err := token.ParseAccessTokenMax(rawToken, s.cfg.Limits.MaxAccessTokenBytes())
	if err != nil || parsed.Algorithm() != signing.Algorithm {
		return false, nil
	}
	verificationKeys, err := accessTokenVerificationKeys(ctx, signing)
	if err != nil {
		return false, newError(ErrorServerError, 500, "failed to read the access token signing keys", err)
	}
	for _, key := range verificationKeys {
		claims, err := parsed.SignedClaims(key.PublicKey, signing.Algorithm)
		if err != nil {
			continue
		}
		return claims.Issuer == s.cfg.Issuer.String() && claims.ClientID == clientID.String() &&
			s.deps.Clock.Now().Before(claims.ExpiresAt.Add(s.cfg.Limits.MaxClockSkew)), nil
	}
	return false, nil
}

// accessTokenVerificationKeys is every key signing currently publishes:
// all of a keys.RotatingKeyManager's, or the one keys.KeyManager.PublicKey
// returns.
func accessTokenVerificationKeys(ctx context.Context, signing keys.SigningKeyUse) ([]keys.PublicKeyInfo, error) {
	if rotating, ok := signing.Manager.(keys.RotatingKeyManager); ok {
		set, err := rotating.PublicKeys(ctx, signing.Purpose, signing.Algorithm)
		if err != nil {
			return nil, err
		}
		return set.Keys, nil
	}
	info, err := signing.Manager.PublicKey(ctx, signing.Purpose, signing.Algorithm)
	if err != nil {
		return nil, err
	}
	return []keys.PublicKeyInfo{info}, nil
}

// isOwnOpaqueAccessToken reports whether rawToken is an opaque access
// token this server (not another issuer sharing its store; see
// ownsRecord) issued to clientID, and not expired (allowing
// Limits.MaxClockSkew), as isOwnJWTAccessToken requires of a JWT one.
// RFC 7009 §2.2.1 has a server that can't revoke a token's type answer
// unsupported_token_type, rather than the 200 that says it was revoked.
// An expired token gets that 200 in either format, as RevokeToken
// documents: the store can still hold its record (LookupAccessToken
// leaves expiry to its caller), but there's nothing left to revoke. Only
// the client's own tokens are reported, so the answer reveals nothing
// about another's. A store that couldn't answer (storeUnavailable) is a
// 500 server_error, not a no: that 200 would tell the client the token
// was revoked.
func (s *Server) isOwnOpaqueAccessToken(ctx context.Context, clientID fapi.ClientID, rawToken string) (bool, *Error) {
	var store storage.AccessTokenStore
	switch t := s.deps.AccessTokens.(type) {
	case OpaqueAccessTokens:
		store = t.Store
	case *OpaqueAccessTokens:
		if t != nil {
			store = t.Store
		}
	}
	if store == nil {
		return false, nil
	}
	looked, err := store.LookupAccessToken(ctx, storage.AccessTokenLookup{TokenHash: sha256.Sum256([]byte(rawToken))})
	if err != nil {
		return false, storeFailure(ctx, err, "failed to look up the access token", nil)
	}
	return looked.ClientID == clientID && s.ownsAccessTokenRecord(looked.Claims) &&
		s.deps.Clock.Now().Before(looked.ExpiresAt.Add(s.cfg.Limits.MaxClockSkew)), nil
}

// revokeRefreshToken revokes rawToken if it is a live refresh token
// clientID (and, when set, the client instance holding instanceKey) may
// revoke, and does nothing otherwise — see RevokeToken. It reports
// what it revoked, and the grant of the token it revoked, or failed to,
// for the audit event.
func (s *Server) revokeRefreshToken(ctx context.Context, clientID fapi.ClientID, instanceKey, rawToken string) (TokenRevocationResult, auditedGrant, *Error) {
	grant, _, grantErr := s.redeemRefreshGrant(ctx, clientID, instanceKey, rawToken)
	about := auditedGrantOf(grant)
	if grantErr != nil {
		if grantErr.Code() == ErrorServerError {
			// A stored grant that won't decode, or a revocation check
			// that failed: a fault, not a token this client can't revoke.
			return TokenRevocationResult{}, about, grantErr
		}
		// Unknown, expired, revoked, another client's or instance's, or
		// its grant already revoked: nothing this client may revoke.
		return TokenRevocationResult{}, auditedGrant{}, nil
	}
	// The grant goes first: if that fails, the refresh token is still
	// there for the client to revoke again, and once it succeeds the
	// token is refused with its grant even if deleting it then fails.
	// The other order could leave the token deleted but the grant's
	// access tokens working, with a retry answered "not revoked".
	if grant.GrantID != "" {
		if err := s.RevokeGrant(ctx, grant.GrantID); err != nil {
			return TokenRevocationResult{}, about, newError(ErrorServerError, 500, "failed to revoke the refresh token's grant", err)
		}
	}
	if revokeErr := s.revokeCodeGrant(ctx, grant.CodeGrantID); revokeErr != nil {
		return TokenRevocationResult{}, about, revokeErr
	}
	hash := refreshTokenHash(s.cfg.Issuer.String(), rawToken)
	if err := s.deps.Grants.RevokeRefreshToken(ctx, storage.RefreshTokenRevocation{TokenHash: hash}); err != nil {
		return TokenRevocationResult{}, about, newError(ErrorServerError, 500, "failed to revoke the refresh token", err)
	}
	if err := s.forgetRevokedRefreshToken(ctx, hash); err != nil {
		return TokenRevocationResult{}, about, newError(ErrorServerError, 500, "failed to remove the refresh token's grant from the grant registry", err)
	}
	return TokenRevocationResult{Revoked: true, GrantID: grant.GrantID}, about, nil
}

// revokeCodeGrant revokes the code or CIBA grant codeGrantID
// (grantRecord.CodeGrantID), as code reuse does, so every access token
// issued from that code or CIBA request, or later from its refresh
// tokens, is refused even when the application set no GrantID. A code grant ID is only
// set with a revocation store resource servers can read, and a grant
// carrying one never gets here without it: redeemRefreshGrant's
// checkGrantNotRevoked fails closed first.
//
// The record lasts as long as RevokeGrant's
// (grantRevocationRecordLifetime). The callers revoke the grant's
// refresh token once it's written, and a token that revocation fails to
// end is refused by the record alone, which must then outlast the token
// under any longer Limits.RefreshTokenLifetime that applies later, as
// RevokeGrant's must.
func (s *Server) revokeCodeGrant(ctx context.Context, codeGrantID string) *Error {
	if codeGrantID == "" {
		return nil
	}
	until := s.deps.Clock.Now().Add(s.grantRevocationRecordLifetime())
	if err := s.deps.Revocation.Revoke(ctx, grantrevocation.CodeKey(s.cfg.Issuer.String(), codeGrantID), until); err != nil {
		return newError(ErrorServerError, 500, "failed to revoke the refresh token's grant", err)
	}
	return nil
}

func (s *Server) revocationFail(ctx context.Context, clientID fapi.ClientID, err *Error) error {
	return s.revocationFailFor(ctx, clientID, auditedGrant{}, err)
}

// revocationFailFor is revocationFail for a refresh token of grant.
func (s *Server) revocationFailFor(ctx context.Context, clientID fapi.ClientID, grant auditedGrant, err *Error) error {
	s.auditFailure(ctx, AuditEventRevokeToken, clientID, grant, err)
	return err
}
