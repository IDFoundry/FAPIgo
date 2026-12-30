package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/grantrevocation"
	"go.idfoundry.dev/fapigo/storage"
)

// issuedTokens is what a token request issued before the event a
// FailClosedAuditSink requires of it couldn't be recorded: what
// failIssued revokes, since the response carrying it is never returned.
// Each is the request's own. A code or CIBA grant is redeemed once, so
// everything issued from it came from this request, and a token's key
// and digest are its alone. Nothing another request issued is: not the
// application's GrantID, which another IssueAccessToken call may have
// issued tokens under, nor the grant of the refresh token a
// RefreshAccessToken call presents.
type issuedTokens struct {
	// accessTokenKey is the access token's own revocation key, as
	// AccessTokenIssuer.IssueAccessToken returned it; "" for none.
	accessTokenKey string

	// refreshToken is the refresh token issued, "" for none: never one
	// the request presented.
	refreshToken string

	// codeGrantID is the code or CIBA grant the request redeemed
	// (grantRecord.CodeGrantID): "" when it redeemed none, or grants
	// can't be revoked.
	codeGrantID string
}

// unrevoked is a part of issuedTokens failIssued couldn't revoke: part
// names it in the failure event's description, and err, the store's
// failure, is joined to the cause of the error returned.
type unrevoked struct {
	part string
	err  error
}

// issuedRevoked follows the error code in the description of a token
// request's failure event when the response was refused once it had
// issued tokens, which failIssued then revoked: "server_error: issued
// and revoked" when the event a FailClosedAuditSink requires couldn't be
// recorded. A part it couldn't revoke follows "except".
const issuedRevoked = ": issued and revoked"

// revokeIssuedTimeout bounds what a request does once a
// FailClosedAuditSink couldn't record its event (detachedContext): a
// Record that failed on the request's deadline, or on its client hanging
// up, has ended the request's context, and revocations, or a failure
// event, sent on it would fail as well, leaving what was issued live and
// the failure unrecorded. As long as inboxWriteTimeout, for the same
// reasons.
const revokeIssuedTimeout = 30 * time.Second

// detachedContext is ctx's values without its cancellation, ending
// after revokeIssuedTimeout instead: what failIssued revokes on, and the
// failure events failIssued and revocationUnrecorded record on.
func detachedContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), revokeIssuedTimeout)
}

// failIssued is a token request's answer when refused refuses a
// response for which issued was already issued from grant: the failure
// to record the event a FailClosedAuditSink requires, or, for
// IssueAccessToken, to issue the refresh token asked for beside the
// access token. It revokes issued (revokeIssued), records the request's
// failure, described as unrevokedDescription describes it, and returns
// refused with each revocation's failure joined to its cause. Both the
// revocations and the failure event run on a detachedContext.
func (s *Server) failIssued(ctx context.Context, eventType AuditEventType, clientID fapi.ClientID, grant auditedGrant, issued issuedTokens, refused *Error) *Error {
	detached, cancel := detachedContext(ctx)
	defer cancel()
	failed := s.revokeIssued(detached, issued)
	for _, f := range failed {
		refused.cause = errors.Join(refused.cause, fmt.Errorf("revoke the issued %s: %w", f.part, f.err))
	}
	s.auditDetailed(detached, eventType, clientID, AuditOutcomeFailure, unrevokedDescription(refused.Code(), failed), auditDetails{grant: grant, cause: auditCause(refused.Error())})
	return refused
}

// unrevokedDescription is code followed by issuedRevoked, with the parts
// of failed, if any, listed after "except".
func unrevokedDescription(code ErrorCode, failed []unrevoked) string {
	description := string(code) + issuedRevoked
	if len(failed) == 0 {
		return description
	}
	parts := make([]string, len(failed))
	for i, f := range failed {
		parts[i] = f.part
	}
	return description + " except " + strings.Join(parts, ", ")
}

// revokeIssued revokes issued and returns what it couldn't. The code or
// CIBA grant goes first: once it's revoked, every token issued from it
// is refused, and its GrantRegistry entry is no longer listed, whatever
// fails next. A refresh token's entry is deleted only once the token is
// revoked, so one that couldn't be stays recorded for
// RevokeSubjectGrants to revoke, or RevokeListedGrant given the entry's
// ID, as withdrawRefreshToken leaves it.
func (s *Server) revokeIssued(ctx context.Context, issued issuedTokens) []unrevoked {
	var failed []unrevoked
	if issued.codeGrantID != "" {
		if err := s.revokeCodeGrant(ctx, issued.codeGrantID); err != nil {
			failed = append(failed, unrevoked{part: "code grant", err: err})
		}
	}
	if issued.refreshToken != "" {
		if part, err := s.revokeIssuedRefreshToken(ctx, refreshTokenHash(s.cfg.Issuer.String(), issued.refreshToken)); err != nil {
			failed = append(failed, unrevoked{part: part, err: err})
		}
	}
	if issued.accessTokenKey != "" {
		if err := s.revokeIssuedAccessToken(ctx, issued.accessTokenKey); err != nil {
			failed = append(failed, unrevoked{part: "access token", err: err})
		}
	}
	return failed
}

// revokeIssuedRefreshToken revokes the refresh token stored under hash,
// then deletes its GrantRegistry entry, and returns the part it
// couldn't, with its failure.
func (s *Server) revokeIssuedRefreshToken(ctx context.Context, hash [32]byte) (string, error) {
	if err := s.deps.Grants.RevokeRefreshToken(ctx, storage.RefreshTokenRevocation{TokenHash: hash}); err != nil {
		return "refresh token", err
	}
	if err := s.forgetRevokedRefreshToken(ctx, hash); err != nil {
		return "grant registry entry", err
	}
	return "", nil
}

// revokeIssuedAccessToken revokes the access token whose own revocation
// key is key, under that key namespaced by the issuer
// (grantrevocation.AccessTokenKey), until resource servers would refuse
// the token as expired.
func (s *Server) revokeIssuedAccessToken(ctx context.Context, key string) error {
	until := s.deps.Clock.Now().Add(s.accessTokenRevocationRecordLifetime())
	return s.deps.Revocation.Revoke(ctx, grantrevocation.AccessTokenKey(s.cfg.Issuer.String(), key), until)
}
