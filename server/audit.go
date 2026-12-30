package server

import (
	"context"
	"strings"
	"time"
	"unicode"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
)

// AuditEventType is a closed set of security-significant events the
// server can record. Text, JSON and log/slog's output have its name
// (String), never its number.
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

	// AuditEventIssueRefreshToken records the outcome of issuing the
	// refresh token an IssueAccessToken call asked for
	// (IssueAccessTokenRequest.IssueRefreshToken), after that call's
	// AuditEventIssueAccessToken. A call refused before it issued a
	// token records only the latter.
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

// AuditOutcome is a closed set of outcomes for an AuditEvent. As an
// AuditEventType, it is written by name.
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
// Cause says more about a failure, in text meant for people.
//
// Subject, GrantID and CodeGrantID say whom an event concerns and which
// grant, once the server knows. Subject identifies a person: keep the
// events that carry it as you keep other personal data, or clear the
// field in your AuditSink if they mustn't.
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
	// AuditEventBeginAuthorization of an error the conformance binary
	// redirects) redirects with. Zero when the event's response carries neither.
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

	// Subject is the end user the event concerns: your application's own
	// identifier for them (the SubjectID it authorized with), whatever
	// pairwise sub the client gets. It is set, on a failure too, once the
	// server knows it:
	//
	//   - AuditEventCompleteAuthorization and
	//     AuditEventCompleteBackchannelAuthentication: the user of an
	//     Authorize result. For any other result of a backchannel request,
	//     the user Dependencies.BackchannelSubjects bound it to;
	//   - AuditEventBeginBackchannelAuthentication: the user
	//     Dependencies.BackchannelSubjects bound the request to;
	//   - AuditEventExchangeAuthorizationCode, AuditEventRefreshAccessToken
	//     and AuditEventExchangeBackchannelAuthentication: the user of the
	//     grant presented, once its record is read;
	//   - AuditEventIssueAccessToken and AuditEventIssueRefreshToken: the
	//     request's Subject;
	//   - AuditEventRevokeToken: the user of the grant revoked.
	//
	// Empty for every other event, for a client_credentials token, whose
	// subject is the client, and for
	// AuditEventRevokeReusedAuthorizationCode (see CodeGrantID).
	Subject string

	// GrantID is the ID your application gave the grant
	// (GrantedAuthorization.GrantID or IssueAccessTokenRequest.GrantID),
	// if it gave one: what RevokeGrant
	// takes. Set wherever Subject is, when it is valid.
	GrantID string

	// CodeGrantID is the server's own name for the grant an authorization
	// code or a CIBA request led to, the same on every event about it:
	// the AuditEventCompleteAuthorization that issued the code, the
	// exchange, each refresh, and the revocation. An
	// AuditEventRevokeReusedAuthorizationCode, and the refused exchange of
	// a code or auth_req_id already used, carry nothing else that names
	// the grant, so look CodeGrantID up in the earlier events for the
	// user. It isn't a secret: the grant's access tokens carry it as
	// code_grant_id.
	//
	// It is empty when Dependencies.Revocation is NoRevocation, for a grant
	// from IssueAccessToken, and on an
	// AuditEventCompleteBackchannelAuthentication, whose request hasn't
	// been redeemed yet.
	CodeGrantID string

	// Cause is why a failure happened: the text of the *Error the method
	// returned, its internal cause included (Error.Error), or, when the
	// client was redirected with an error, the reason: your application's
	// own (Deny, AuthenticationFailed, InteractionNeeded), or the
	// server's. Empty on a success, or when there is no more to say.
	//
	// It is for people investigating, not for code to match: the wording
	// changes between releases. Like Error's text, it can carry a store's
	// or key source's own message and quote what a client sent, so never
	// show it to a client. It is at most 1 KiB, on one line, and holds
	// only printable characters: a character that isn't is replaced with
	// U+FFFD, so nothing a client sends can forge a log line, or make a
	// database refuse the event.
	Cause string
}

// AuditSink records AuditEvents. Under AssuranceProduction, New requires
// one to be configured.
//
// The server records revocation endpoint events here. For [Server.RevokeGrant],
// [Server.RevokeListedGrant] and [Server.RevokeSubjectGrants], the application
// owns the audit record. It knows the authenticated actor, the authorized
// target and the result, including the count returned with a bulk error.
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
//     code or CIBA request, as a reused code does, unless
//     Dependencies.Revocation is NoRevocation. An ID token can't be revoked.
//     None of them is returned, and the stores keep only digests, so
//     nobody holds them; under NoRevocation, the access token can't be
//     revoked, and lasts until it expires.
//   - Nothing else is: not a GrantID the application named, which
//     another IssueAccessToken call may have issued tokens under, nor
//     the refresh token presented to RefreshAccessToken, which stays
//     usable, since it isn't rotated.
//   - The state change itself stands. An authorization code or CIBA
//     approval is spent, so the client must start over (presenting the
//     code again is a reuse, and revokes what it issued); for
//     IssueAccessToken, whatever the embedder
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
// revoked". The event's Cause is the returned error's text, with why each
// of them failed.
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

// auditedGrant is whom an AuditEvent concerns, and which grant
// (AuditEvent.Subject, GrantID and CodeGrantID): zero until the server
// knows.
type auditedGrant struct {
	subject, grantID, codeGrantID string
}

// auditedGrantOf is grant as an AuditEvent records it, the zero
// auditedGrant for a zero grant.
func auditedGrantOf(grant grantRecord) auditedGrant {
	return auditedGrant{subject: grant.Subject, grantID: grant.GrantID, codeGrantID: grant.CodeGrantID}
}

// auditedDecision is what an application's decision about subject, for a
// grant it names grantID, records before there is a grantRecord. An
// invalid grantID, which the decision is refused for, is left out: it
// names no grant, and can hold anything.
func (s *Server) auditedDecision(subject, grantID string) auditedGrant {
	if s.validateGrantID(grantID) != nil {
		grantID = ""
	}
	return auditedGrant{subject: subject, grantID: grantID}
}

// auditDetails is what an AuditEvent records besides its type, client
// and outcome, where there is any: the signatures behind it, the grant it
// concerns, and a failure's cause (auditCause).
type auditDetails struct {
	keys  auditKeys
	grant auditedGrant
	cause string
}

// maxAuditCauseBytes bounds AuditEvent.Cause. A request within the
// server's limits can put far more than that in an error's text, on every
// refused request.
const maxAuditCauseBytes = 1 << 10

// auditCauseTruncated ends an AuditEvent.Cause cut to
// maxAuditCauseBytes.
const auditCauseTruncated = " ... (truncated)"

// auditCause is text, an error's or a reason, as AuditEvent.Cause records
// it: one line of printable UTF-8 of at most maxAuditCauseBytes. The
// lines of a joined error are separated by "; ".
func auditCause(text string) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsGraphic(r) {
			return unicode.ReplacementChar
		}
		return r
	}, strings.ReplaceAll(text, "\n", "; "))
	if len(text) <= maxAuditCauseBytes {
		return text
	}
	return strings.ToValidUTF8(text[:maxAuditCauseBytes-len(auditCauseTruncated)], "") + auditCauseTruncated
}

// audit records an event best-effort: see AuditSink.
func (s *Server) audit(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string) {
	s.auditDetailed(ctx, eventType, clientID, outcome, description, auditDetails{})
}

// auditDetailed is audit for an event with details.
func (s *Server) auditDetailed(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string, details auditDetails) {
	_ = s.recordAudit(ctx, eventType, clientID, outcome, description, details)
}

// auditFailure records, best-effort, that an operation concerning grant
// (zero when none is known) was refused with err: err's code as the
// event's description, and its text as the cause.
func (s *Server) auditFailure(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, grant auditedGrant, err *Error) {
	s.auditDetailed(ctx, eventType, clientID, AuditOutcomeFailure, string(err.Code()), auditDetails{grant: grant, cause: auditCause(err.Error())})
}

// auditRequired records an event FailClosedAuditSink lists, and returns
// the server_error to answer with instead of the operation's result when
// the sink fails closed and couldn't record it; nil otherwise.
func (s *Server) auditRequired(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string, details auditDetails) *Error {
	err := s.recordAudit(ctx, eventType, clientID, outcome, description, details)
	if err == nil || !s.auditFailsClosed {
		return nil
	}
	return newError(ErrorServerError, 500, "failed to record an audit event", err)
}

func (s *Server) recordAudit(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, outcome AuditOutcome, description string, details auditDetails) error {
	if s.deps.Audit == nil {
		return nil
	}
	keys := details.keys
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
		Subject:         details.grant.subject,
		GrantID:         details.grant.grantID,
		CodeGrantID:     details.grant.codeGrantID,
		Cause:           details.cause,
	})
}
