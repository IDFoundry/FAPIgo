package server

import (
	"context"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
)

// AuditEventType is a closed set of security-significant events the
// server can record.
type AuditEventType uint8

const (
	_ AuditEventType = iota

	// AuditEventPushAuthorizationRequest records the outcome of a
	// PushAuthorizationRequest call.
	AuditEventPushAuthorizationRequest

	// AuditEventBeginAuthorization records the outcome of a
	// BeginAuthorization call.
	AuditEventBeginAuthorization

	// AuditEventCompleteAuthorization records the outcome of a
	// CompleteAuthorization call.
	AuditEventCompleteAuthorization

	// AuditEventExchangeAuthorizationCode records the outcome of an
	// ExchangeAuthorizationCode call.
	AuditEventExchangeAuthorizationCode

	// AuditEventRefreshAccessToken records the outcome of a
	// RefreshAccessToken call.
	AuditEventRefreshAccessToken

	// AuditEventBeginBackchannelAuthentication records the outcome of a
	// BeginBackchannelAuthentication call.
	AuditEventBeginBackchannelAuthentication

	// AuditEventCompleteBackchannelAuthentication records the outcome of
	// a CompleteBackchannelAuthentication call.
	AuditEventCompleteBackchannelAuthentication

	// AuditEventExchangeBackchannelAuthentication records the outcome of
	// an ExchangeBackchannelAuthentication call.
	AuditEventExchangeBackchannelAuthentication

	// AuditEventRequestClientCredentialsToken records the outcome of a
	// RequestClientCredentialsToken call.
	AuditEventRequestClientCredentialsToken

	// AuditEventAuthenticateAttestedClient records the outcome of an
	// AuthenticateAttestedClient call.
	AuditEventAuthenticateAttestedClient

	// AuditEventVerifyTokenRequestBinding records the outcome of a
	// VerifyTokenRequestBinding call.
	AuditEventVerifyTokenRequestBinding

	// AuditEventIssueRefreshToken records the outcome of an
	// IssueRefreshToken call.
	AuditEventIssueRefreshToken

	// AuditEventRevokeToken records the outcome of a RevokeToken call.
	AuditEventRevokeToken

	// AuditEventIssueAccessToken records the outcome of an
	// IssueAccessToken call.
	AuditEventIssueAccessToken

	// AuditEventVerifyTokenRequestDPoP records the outcome of a
	// VerifyTokenRequestDPoP call, or of a TokenRequestDPoPVerifier's
	// Verify. Its ClientID is always "": the request has no
	// authenticated client. Its Algorithm, KeyID, ClientAlgorithm and
	// ClientKeyID are zero: a DPoP proof neither carries a response this
	// server signed nor authenticates a client.
	AuditEventVerifyTokenRequestDPoP

	// AuditEventRevokeReusedAuthorizationCode records the revocation of
	// what an authorization code issued, when the client it was issued
	// to presents it again, with the code_verifier, redirect_uri and
	// DPoP key it was issued for, after redeeming it (RFC 6749 §4.1.2).
	// The ExchangeAuthorizationCode call presenting it still records its
	// own failed AuditEventExchangeAuthorizationCode. Outcome is
	// AuditOutcomeFailure when a revocation couldn't be written, so
	// something issued from the code may still be accepted.
	AuditEventRevokeReusedAuthorizationCode
)

// AuditOutcome is a closed set of outcomes for an AuditEvent.
type AuditOutcome uint8

const (
	_ AuditOutcome = iota
	AuditOutcomeSuccess
	AuditOutcomeFailure
)

// AuditEvent is a structured, security-significant event. Description is
// a short, safe summary (e.g. an ErrorCode) — never a raw internal error
// or anything that could carry a token, key or assertion value. The
// failure event recorded in place of a success a FailClosedAuditSink
// couldn't record is described "server_error" followed by the outcome,
// such as "server_error: issued and revoked" (see FailClosedAuditSink).
//
// The two key fields show which algorithm and key each signature behind
// the event used, which is what a migration from one algorithm to
// another watches: Algorithm and KeyID for what this server signed for
// the client, ClientAlgorithm and ClientKeyID for what the client
// authenticated with. A key ID names a key, and carries none of it.
type AuditEvent struct {
	Type        AuditEventType
	Time        time.Time
	ClientID    fapi.ClientID // "" if the client could not be identified
	Outcome     AuditOutcome
	Description string

	// Algorithm and KeyID are the algorithm and key ID this server
	// signed the event's response for the client with: the ID token a
	// successful AuditEventExchangeAuthorizationCode,
	// AuditEventRefreshAccessToken or
	// AuditEventExchangeBackchannelAuthentication issued, or, under
	// ProfileFAPISecurityWithMessageSigning, the JARM authorization
	// response an AuditEventCompleteAuthorization (or the
	// AuditEventBeginAuthorization of BuildAuthorizationErrorRedirect)
	// redirects with. Zero when the event's response carries neither.
	Algorithm fapi.SignatureAlgorithm
	KeyID     string

	// ClientAlgorithm and ClientKeyID are the "alg" and "kid" of the JWT
	// the client authenticated with, on a successful event of an
	// endpoint that authenticates it (AuditEventPushAuthorizationRequest,
	// the token exchanges, AuditEventRequestClientCredentialsToken,
	// AuditEventBeginBackchannelAuthentication, AuditEventRevokeToken,
	// AuditEventAuthenticateAttestedClient): its private_key_jwt client
	// assertion, or for attestation-based client authentication its
	// Client Attestation PoP, which names no kid. Zero for a client
	// authenticated with a certificate, and on a failure.
	ClientAlgorithm fapi.SignatureAlgorithm
	ClientKeyID     string
}

// AuditSink records AuditEvents. Under AssuranceProduction, New requires
// one to be configured.
//
// By default auditing is best-effort: an error from Record is discarded
// and the operation it describes carries on as if the event had been
// recorded. A sink that also implements FailClosedAuditSink, with
// AuditFailsClosed returning true, makes the events listed there fail
// the operation instead.
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent) error
}

// FailClosedAuditSink is an AuditSink that requires certain events to be
// recorded before the operation they describe reports success. New asks
// AuditFailsClosed once; when it returns true, an error from Record for
// one of these events makes the operation answer server_error (HTTP 500)
// instead, its cause being Record's error:
//
//   - a successful AuditEventExchangeAuthorizationCode,
//     AuditEventRefreshAccessToken,
//     AuditEventExchangeBackchannelAuthentication,
//     AuditEventRequestClientCredentialsToken, AuditEventIssueAccessToken
//     or AuditEventIssueRefreshToken: a token was issued;
//   - a successful AuditEventRevokeToken: a token revocation request
//     was answered;
//   - any AuditEventRevokeReusedAuthorizationCode: a reused
//     authorization code was presented, and what it issued revoked (or
//     not all of it). That request is refused either way; failing closed
//     turns its invalid_grant into server_error, so the deployment's own
//     error handling sees an unrecorded code reuse.
//
// Every other event, and every failure outcome of the events above, stays
// best-effort: the request is already refused, or (PAR, authorization,
// CIBA approval, client and binding checks) nothing usable has been
// issued yet — the token exchange that would issue it fails closed.
//
// The event is recorded after the state change it describes, just before
// the result is returned, so failing closed guarantees that no token
// reaches the client, and no revocation is acknowledged, without its
// event having been accepted by Record. What the refused request issued
// is then revoked before it answers:
//
//   - The access token, under its own revocation key, and a new refresh
//     token, whose Dependencies.GrantRegistry entry is deleted with it,
//     so ListGrants doesn't list a grant the client never received. An
//     authorization code or CIBA exchange also revokes the grant of its
//     code or CIBA request, as a reused code does, when
//     Dependencies.Revocation can be read. An ID token can't be revoked.
//     None of them is returned, and the stores keep only digests, so
//     nobody holds them; under NoRevocation, the access token can't be
//     revoked, and lasts until it expires.
//   - Nothing else is: not a GrantID the application named, which
//     IssueAccessToken and IssueRefreshToken share for one grant, nor
//     the refresh token presented to RefreshAccessToken, which stays
//     usable, since it isn't rotated.
//   - The state change itself stands. An authorization code or CIBA
//     approval is spent, so the client must start over (presenting the
//     code again is a reuse, and revokes what it issued); for
//     IssueAccessToken and IssueRefreshToken, whatever the embedder
//     itself spent before calling stays spent. A revocation RevokeToken
//     wrote stays written: the client retries, and finds nothing left
//     to revoke.
//
// A failed success event is followed by a best-effort failure event for
// the same operation (outcome AuditOutcomeFailure), as every other
// failure is. Its description begins "server_error", followed by what
// the operation did. For a token response that is "server_error: issued
// and revoked", followed, when a revocation failed, by "except" and what
// wasn't revoked ("code grant", "refresh token", "grant registry entry",
// "access token"): the returned error's cause then carries each failure,
// and a refresh token that wasn't revoked stays listed, for
// RevokeListedGrant or RevokeSubjectGrants. For RevokeToken it is
// "server_error: revoked" or "server_error: not revoked". A store
// answers a revoked refresh token as it does an unknown one, so a
// retried revocation can't tell it was made before: its event, like that
// of every RevokeToken call that revoked nothing, is described "not
// revoked".
//
// The revocations and the failure event go on once the request's
// context has ended (a Record that failed on the request's deadline has
// ended it), for a bounded time: Record gets a context with the
// request's values but not its cancellation. Record returning an error
// for an event it did in fact persist (a timeout after a write, say)
// fails the request all the same: the log then holds a success the
// client never saw.
//
// A declaration describes the declaring type's own behaviour. A sink
// embedding one that declares it inherits the declaration through Go's
// method promotion; a wrapper whose own Record can't promise the same
// must override AuditFailsClosed.
type FailClosedAuditSink interface {
	AuditSink
	AuditFailsClosed() bool
}

// auditFailsClosed reports whether sink declares, through
// FailClosedAuditSink, that the events it lists must be recorded.
func auditFailsClosed(sink AuditSink) bool {
	failClosed, ok := sink.(FailClosedAuditSink)
	return ok && failClosed.AuditFailsClosed()
}

// signedKey is the algorithm and key ID a JWS was signed with.
type signedKey struct {
	algorithm fapi.SignatureAlgorithm
	keyID     string
}

// clientKey is the algorithm and key ID of the JWT authn's client
// authenticated with (clientassertion.VerifiedAssertion).
func clientKey(authn clientassertion.VerifiedAssertion) signedKey {
	return signedKey{algorithm: authn.Algorithm, keyID: authn.KeyID}
}

// auditKeys are the signatures an AuditEvent records: issued, what this
// server signed for the client (AuditEvent.Algorithm and KeyID), and
// client, what the client authenticated with (ClientAlgorithm and
// ClientKeyID).
type auditKeys struct {
	issued, client signedKey
}

// audit records an event best-effort: see AuditSink.
func (s *Server) audit(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string) {
	s.auditKeyed(ctx, eventType, clientID, outcome, description, auditKeys{})
}

// auditKeyed is audit for an event with the signatures keys.
func (s *Server) auditKeyed(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string, keys auditKeys) {
	_ = s.recordAudit(ctx, eventType, clientID, outcome, description, keys)
}

// auditRequired records an event FailClosedAuditSink lists, and returns
// the server_error to answer with instead of the operation's result when
// the sink fails closed and couldn't record it; nil otherwise.
func (s *Server) auditRequired(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string) *Error {
	return s.auditRequiredKeyed(ctx, eventType, clientID, outcome, description, auditKeys{})
}

// auditRequiredKeyed is auditRequired for an event with the signatures
// keys.
func (s *Server) auditRequiredKeyed(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string, keys auditKeys) *Error {
	err := s.recordAudit(ctx, eventType, clientID, outcome, description, keys)
	if err == nil || !s.auditFailsClosed {
		return nil
	}
	return newError(ErrorServerError, 500, "failed to record an audit event", err)
}

func (s *Server) recordAudit(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string, keys auditKeys) error {
	if s.deps.Audit == nil {
		return nil
	}
	return s.deps.Audit.Record(ctx, AuditEvent{
		Type:            eventType,
		Time:            s.deps.Clock.Now(),
		ClientID:        clientID,
		Outcome:         outcome,
		Description:     description,
		Algorithm:       keys.issued.algorithm,
		KeyID:           keys.issued.keyID,
		ClientAlgorithm: keys.client.algorithm,
		ClientKeyID:     keys.client.keyID,
	})
}
