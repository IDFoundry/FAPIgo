package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/internal/grantrevocation"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

var errAuditDown = errors.New("audit log unavailable")

// erroringAuditSink is a fakeAuditSink whose Record fails, recording
// nothing, for the events fails picks. It declares nothing, as every
// sink written before FailClosedAuditSink.
type erroringAuditSink struct {
	*fakeAuditSink
	fails func(server.AuditEvent) bool
}

func (s *erroringAuditSink) Record(ctx context.Context, event server.AuditEvent) error {
	if s.fails(event) {
		return errAuditDown
	}
	return s.fakeAuditSink.Record(ctx, event)
}

// failClosedAuditSink is an erroringAuditSink declaring failsClosed
// through server.FailClosedAuditSink.
type failClosedAuditSink struct {
	*erroringAuditSink
	failsClosed bool
}

func (s *failClosedAuditSink) AuditFailsClosed() bool { return s.failsClosed }

// auditSinkKind is how a test's erroring sink declares itself.
type auditSinkKind int

const (
	sinkUndeclared auditSinkKind = iota
	sinkDeclaresBestEffort
	sinkFailsClosed
)

// withErroringAudit is h with its server rebuilt over the same stores
// and an audit sink of kind failing the events fails picks. h.audit is
// the sink's record of the events it did record.
func withErroringAudit(t *testing.T, h harness, kind auditSinkKind, fails func(server.AuditEvent) bool) harness {
	t.Helper()
	if h.audit == nil {
		h.audit = &fakeAuditSink{}
	}
	erroring := &erroringAuditSink{fakeAuditSink: h.audit, fails: fails}
	var sink server.AuditSink = erroring
	if kind != sinkUndeclared {
		sink = &failClosedAuditSink{erroringAuditSink: erroring, failsClosed: kind == sinkFailsClosed}
	}
	return withDependencies(t, h, func(d *server.Dependencies) { d.Audit = sink })
}

// successOf picks eventType's successful events.
func successOf(eventType server.AuditEventType) func(server.AuditEvent) bool {
	return func(e server.AuditEvent) bool { return e.Type == eventType && e.Outcome == server.AuditOutcomeSuccess }
}

// failClosedFlow is an operation whose successful event a
// FailClosedAuditSink must record: run prepares a harness, has
// rebuild swap in the sink just before the operation, and reports the
// operation's error and whether it returned anything. failure is the
// description of the failure event recorded in place of that event, and
// revokes, for a token response, what is then revoked of what it issued.
type failClosedFlow struct {
	event   server.AuditEventType
	run     func(t *testing.T, rebuild func(harness) harness) (returned bool, err error)
	failure string
	revokes *revokedIssued
}

// revokedIssued is what a token response refused by a
// FailClosedAuditSink revokes of what it issued: its access token, the
// refresh tokens it created, and the grant of the code or CIBA request
// it redeemed.
type revokedIssued struct{ accessToken, refreshTokens, codeGrant bool }

// issuedAndRevoked is the failure event's description once everything a
// refused token response issued is revoked.
const issuedAndRevoked = "server_error: issued and revoked"

func failClosedFlows() map[string]failClosedFlow {
	all := &revokedIssued{accessToken: true, refreshTokens: true, codeGrant: true}
	accessToken := &revokedIssued{accessToken: true}
	return map[string]failClosedFlow{
		"authorization code exchange":                       {server.AuditEventExchangeAuthorizationCode, runCodeExchange, issuedAndRevoked, all},
		"authorization code exchange recording both tokens": {server.AuditEventExchangeAuthorizationCode, runRecordingCodeExchange, issuedAndRevoked, all},
		"refresh":                {server.AuditEventRefreshAccessToken, runRefresh, issuedAndRevoked, accessToken},
		"client credentials":     {server.AuditEventRequestClientCredentialsToken, runClientCredentials, issuedAndRevoked, accessToken},
		"CIBA exchange":          {server.AuditEventExchangeBackchannelAuthentication, runBackchannelExchange, issuedAndRevoked, all},
		"embedder access token":  {server.AuditEventIssueAccessToken, runIssueAccessToken, issuedAndRevoked, accessToken},
		"embedder refresh token": {server.AuditEventIssueRefreshToken, runIssueRefreshToken, issuedAndRevoked, &revokedIssued{accessToken: true, refreshTokens: true}},
		"token revocation":       {server.AuditEventRevokeToken, runRevokeToken, "server_error: revoked", nil},
	}
}

func runCodeExchange(t *testing.T, rebuild func(harness) harness) (bool, error) {
	return exchangeOfflineCode(t, newHarness(t, server.ProfileFAPISecurity, true), rebuild)
}

// runRecordingCodeExchange is runCodeExchange with a GrantStore that
// records the exchange's tokens together (storage.IssuedTokensRecorder),
// so the refresh token is issued first.
func runRecordingCodeExchange(t *testing.T, rebuild func(harness) harness) (bool, error) {
	h, _ := newRecordingHarness(t)
	return exchangeOfflineCode(t, h, rebuild)
}

func exchangeOfflineCode(t *testing.T, h harness, rebuild func(harness) harness) (bool, error) {
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	result, err := exchangeCode(t, rebuild(h), code, generateKey(t))
	return result.AccessToken.Reveal() != "" || result.HasRefreshToken || result.HasIDToken, err
}

func runRefresh(t *testing.T, rebuild func(harness) harness) (bool, error) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	first, dpopKey := exchangeForTokensWithOfflineAccess(t, h)
	h = rebuild(h)
	result, err := h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), first.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	return result.AccessToken.Reveal() != "" || result.HasRefreshToken, err
}

func runClientCredentials(t *testing.T, rebuild func(harness) harness) (bool, error) {
	h := rebuild(newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true))
	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	return result.AccessToken.Reveal() != "", err
}

// runBackchannelExchange approves a CIBA request for offline_access,
// with a revocation store the server can read, so the exchange issues a
// refresh token and names the CIBA request's grant.
func runBackchannelExchange(t *testing.T, rebuild func(harness) harness) (bool, error) {
	grants, revocation := &fakeGrantStore{}, &fakeRevocationSink{}
	h := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), nil, func(d *server.Dependencies) {
		d.Grants, d.Revocation = grants, revocation
	})
	h.grants, h.revocation = grants, revocation
	params := standardBackchannelParams(t)
	params["scope"] = json.RawMessage(`"openid accounts offline_access"`)
	required := beginBackchannel(t, h, params)
	subject, _ := server.NewAuthenticatedSubject(mustSubjectID(t, "user-1"))
	authCtx, _ := server.NewAuthenticationContext(h.now, "", nil)
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts", "offline_access"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}
	h = rebuild(h)
	return false, exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), generateKey(t))
}

// runIssueAccessToken names the grant, so revoking its GrantID would
// show.
func runIssueAccessToken(t *testing.T, rebuild func(harness) harness) (bool, error) {
	attesterKey := generateKey(t)
	h := rebuild(newEmbedderRefreshHarness(t, attesterKey))
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	req := embedderAccessTokenRequest(t, instance, generateKey(t))
	req.GrantID = "grant-1"
	result, err := h.server.IssueAccessToken(context.Background(), req)
	return result.AccessToken.Reveal() != "", err
}

// runIssueRefreshToken is runIssueAccessToken asking for a refresh token
// too: the event that can't be recorded is the refresh token's, once the
// access token's has been.
func runIssueRefreshToken(t *testing.T, rebuild func(harness) harness) (bool, error) {
	attesterKey := generateKey(t)
	h := rebuild(newEmbedderRefreshHarness(t, attesterKey))
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, instance)
	refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: "grant-1",
	})
	return refreshToken.Reveal() != "", err
}

func runRevokeToken(t *testing.T, rebuild func(harness) harness) (bool, error) {
	_, owner, refreshToken := issueGrantOneRefreshToken(t)
	owner.h = rebuild(owner.h)
	result, err := owner.revokeResult(formParam("token", refreshToken))
	return result.Revoked, err
}

// TestFailClosedAuditFailsIssuance: a FailClosedAuditSink that can't
// record an issuing operation's success fails it with server_error,
// returning nothing, and records the failure in its place, described
// with what the operation did.
func TestFailClosedAuditFailsIssuance(t *testing.T) {
	for name, flow := range failClosedFlows() {
		t.Run(name, func(t *testing.T) {
			var audit *fakeAuditSink
			returned, err := flow.run(t, func(h harness) harness {
				h = withErroringAudit(t, h, sinkFailsClosed, successOf(flow.event))
				audit = h.audit
				return h
			})
			requireServerErrorCode(t, err, server.ErrorServerError)
			if !errors.Is(err, errAuditDown) {
				t.Errorf("error = %v, want the sink's error as its cause", err)
			}
			if returned {
				t.Error("the failed operation still returned what it issued")
			}
			requireFailureAuditedLast(t, audit.all(), flow.event, flow.failure)
		})
	}
}

// requireFailureAuditedLast fails unless events end with eventType's
// failure described as description.
func requireFailureAuditedLast(t *testing.T, events []server.AuditEvent, eventType server.AuditEventType, description string) {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no audit events recorded")
	}
	last := events[len(events)-1]
	if last.Type != eventType || last.Outcome != server.AuditOutcomeFailure || last.Description != description {
		t.Errorf("last audit event = %+v, want a failure of type %v described %q", last, eventType, description)
	}
}

// TestBestEffortAuditKeepsIssuing: a sink that doesn't declare
// FailClosedAuditSink, or declares it false, failing the same events
// leaves every operation succeeding, as before.
func TestBestEffortAuditKeepsIssuing(t *testing.T) {
	for kindName, kind := range map[string]auditSinkKind{"undeclared": sinkUndeclared, "declared off": sinkDeclaresBestEffort} {
		for name, flow := range failClosedFlows() {
			t.Run(kindName+"/"+name, func(t *testing.T) {
				_, err := flow.run(t, func(h harness) harness {
					return withErroringAudit(t, h, kind, successOf(flow.event))
				})
				if err != nil {
					t.Fatalf("operation failed: %v", err)
				}
			})
		}
	}
}

// TestFailClosedAuditLeavesOtherEventsBestEffort: a FailClosedAuditSink
// failing every event leaves PAR, authorization and its completion
// succeeding, and an exchange refused for its own reason refused as
// before rather than with server_error.
func TestFailClosedAuditLeavesOtherEventsBestEffort(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h = withErroringAudit(t, h, sinkFailsClosed, func(server.AuditEvent) bool { return true })
	completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
	_, err := exchangeCode(t, h, "not-a-code", generateKey(t))
	requireInvalidGrant(t, err)
}

// TestFailClosedAuditOnCodeReuse: a FailClosedAuditSink that can't
// record a revoking reuse turns the reuse's invalid_grant into
// server_error; a best-effort sink leaves it invalid_grant.
func TestFailClosedAuditOnCodeReuse(t *testing.T) {
	for name, tc := range map[string]struct {
		kind auditSinkKind
		want server.ErrorCode
	}{
		"fails closed": {sinkFailsClosed, server.ErrorServerError},
		"undeclared":   {sinkUndeclared, server.ErrorInvalidGrant},
		"declared off": {sinkDeclaresBestEffort, server.ErrorInvalidGrant},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			dpopKey := generateKey(t)
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
			if _, err := exchangeCode(t, h, code, dpopKey); err != nil {
				t.Fatalf("ExchangeAuthorizationCode: %v", err)
			}
			h = withErroringAudit(t, h, tc.kind, func(e server.AuditEvent) bool {
				return e.Type == server.AuditEventRevokeReusedAuthorizationCode
			})
			_, err := exchangeCode(t, h, code, dpopKey)
			requireServerErrorCode(t, err, tc.want)
			if len(h.revocation.all()) == 0 {
				t.Error("the reuse revoked nothing")
			}
		})
	}
}

// storeSnapshot is how far a harness's fake stores had got before an
// operation: the revocation keys written and the refresh tokens created.
type storeSnapshot struct{ revoked, refreshTokens int }

func snapshotStores(h harness) storeSnapshot {
	revoked := len(h.revocation.all())
	h.grants.mu.Lock()
	defer h.grants.mu.Unlock()
	return storeSnapshot{revoked: revoked, refreshTokens: len(h.grants.refreshTokens)}
}

// requireRevokedSince fails unless what h's stores revoked since before
// is exactly want of what the operation issued, and every refresh token
// created before it is still live.
func requireRevokedSince(t *testing.T, h harness, before storeSnapshot, want revokedIssued) {
	t.Helper()
	requireRevocationKeys(t, h.revocation.all()[before.revoked:], want)
	h.grants.mu.Lock()
	created := slices.Clone(h.grants.refreshTokens)
	revoked := maps.Clone(h.grants.refreshRevoked)
	h.grants.mu.Unlock()
	for i, tok := range created {
		if issued := i >= before.refreshTokens; revoked[tok.TokenHash] != issued {
			t.Errorf("refresh token %d (created by the operation: %v) revoked = %v", i, issued, revoked[tok.TokenHash])
		}
	}
	if issued := len(created) > before.refreshTokens; issued != want.refreshTokens {
		t.Errorf("the operation created a refresh token: %v, want %v", issued, want.refreshTokens)
	}
}

// requireRevocationKeys fails unless keys, the revocation keys an
// operation wrote, are those of what want says it issued, and nothing
// else: an access token's key namespaced by the issuer, and a code or
// CIBA grant's key. A GrantID the application named never
// is.
func requireRevocationKeys(t *testing.T, keys []string, want revokedIssued) {
	t.Helper()
	wantKeys := 0
	if want.accessToken {
		wantKeys++
		prefix := grantrevocation.AccessTokenKey(testIssuer, "")
		if !slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, prefix) }) {
			t.Errorf("revoked keys %q, want an access token's", keys)
		}
	}
	if want.codeGrant {
		wantKeys++
		if !slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, "code-grant:") }) {
			t.Errorf("revoked keys %q, want the code or CIBA request's grant", keys)
		}
	}
	if len(keys) != wantKeys {
		t.Errorf("revoked keys %q, want %d", keys, wantKeys)
	}
}

// TestFailClosedAuditRevokesWhatWasIssued: a token response a
// FailClosedAuditSink refused has what it issued revoked (its access
// token, its refresh token, the grant of the code or CIBA request it
// redeemed) and nothing else: not a GrantID the application named, nor
// a refresh token issued before it, such as the one a refresh presents.
func TestFailClosedAuditRevokesWhatWasIssued(t *testing.T) {
	for name, flow := range failClosedFlows() {
		if flow.revokes == nil {
			continue
		}
		t.Run(name, func(t *testing.T) {
			var h harness
			var before storeSnapshot
			_, err := flow.run(t, func(prepared harness) harness {
				before = snapshotStores(prepared)
				h = withErroringAudit(t, prepared, sinkFailsClosed, successOf(flow.event))
				return h
			})
			requireServerErrorCode(t, err, server.ErrorServerError)
			requireRevokedSince(t, h, before, *flow.revokes)
		})
	}
}

func requireListed(t *testing.T, h harness, subject string, want int) {
	t.Helper()
	if grants := listGrants(t, h, subject); len(grants) != want {
		t.Errorf("ListGrants(%s) = %+v, want %d", subject, grants, want)
	}
}

// TestFailClosedAuditLeavesNoOrphanGrantListed: a grant whose refresh
// token was issued for a response a FailClosedAuditSink refused isn't
// listed, so the grant the client gets when it starts over is listed
// alone, beside a grant issued before, which stays as it was.
func TestFailClosedAuditLeavesNoOrphanGrantListed(t *testing.T) {
	t.Run("authorization code exchange", func(t *testing.T) {
		h, owner := registryHarness(t, memstore.NewGrantRegistry())
		earlier := owner.issueRefreshToken()
		code := owner.attestedCode()
		owner.h = withErroringAudit(t, h, sinkFailsClosed, successOf(server.AuditEventExchangeAuthorizationCode))
		_, err := owner.exchangeCode(code, testCodeVerifier)
		requireServerErrorCode(t, err, server.ErrorServerError)
		requireListed(t, h, "user-1", 1)

		owner.h = h
		if _, err := owner.refresh(earlier); err != nil {
			t.Errorf("refresh with the grant issued before: %v", err)
		}
		if _, err := owner.exchangeCode(owner.attestedCode(), testCodeVerifier); err != nil {
			t.Fatalf("the exchange of the client starting over: %v", err)
		}
		requireListed(t, h, "user-1", 2)
	})
	t.Run("embedder refresh token", func(t *testing.T) {
		h, owner := registryHarness(t, memstore.NewGrantRegistry())
		owner.h = withErroringAudit(t, h, sinkFailsClosed, successOf(server.AuditEventIssueRefreshToken))
		attested, binding := embedderTokenRequest(t, owner)
		_, err := issueRefreshToken(context.Background(), owner.h.server, server.IssueAccessTokenRequest{
			GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
			Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: "grant-1",
		})
		requireServerErrorCode(t, err, server.ErrorServerError)
		requireListed(t, h, "holder-1", 0)
	})
}

// TestFailClosedAuditKeepsThePresentedRefreshToken: a refresh a
// FailClosedAuditSink refused revokes the access token it issued, never
// the refresh token presented or its grant: the client refreshes again,
// and the grant is still listed.
func TestFailClosedAuditKeepsThePresentedRefreshToken(t *testing.T) {
	h, owner := registryHarness(t, memstore.NewGrantRegistry())
	refreshToken := owner.issueRefreshToken()
	owner.h = withErroringAudit(t, h, sinkFailsClosed, successOf(server.AuditEventRefreshAccessToken))
	_, err := owner.refresh(refreshToken)
	requireServerErrorCode(t, err, server.ErrorServerError)

	owner.h = h
	if _, err := owner.refresh(refreshToken); err != nil {
		t.Errorf("refresh after the refused one: %v", err)
	}
	requireListed(t, h, "user-1", 1)
}

var (
	errGrantsDown     = errors.New("grant store unavailable")
	errRevocationDown = errors.New("revocation store unavailable")
)

// setRevocationsDown makes h's GrantStore fail to revoke refresh tokens
// and its revocation store fail to revoke anything, or, with down
// false, work again.
func setRevocationsDown(h harness, down bool) {
	var grantsErr, revocationErr error
	if down {
		grantsErr, revocationErr = errGrantsDown, errRevocationDown
	}
	h.grants.mu.Lock()
	h.grants.failRevokeRefresh = grantsErr
	h.grants.mu.Unlock()
	h.revocation.mu.Lock()
	h.revocation.fail = revocationErr
	h.revocation.mu.Unlock()
}

// deleteFailingRegistry is a GrantRegistry whose DeleteGrant fails.
type deleteFailingRegistry struct{ *memstore.GrantRegistry }

func (deleteFailingRegistry) DeleteGrant(context.Context, string) error {
	return errors.New("registry unavailable")
}

// TestFailClosedAuditNamesWhatItCouldntRevoke: when revoking what a
// refused code exchange issued fails, its failure event names what
// wasn't revoked, and the error returned carries each failure. A refresh
// token that wasn't revoked stays listed, for RevokeListedGrant to
// revoke; one whose registry entry alone couldn't be deleted is revoked,
// and isn't listed either, since its code grant is revoked too.
func TestFailClosedAuditNamesWhatItCouldntRevoke(t *testing.T) {
	t.Run("revocations down", func(t *testing.T) {
		h, owner := registryHarness(t, memstore.NewGrantRegistry())
		code := owner.attestedCode()
		owner.h = withErroringAudit(t, h, sinkFailsClosed, func(e server.AuditEvent) bool {
			fails := e.Type == server.AuditEventExchangeAuthorizationCode && e.Outcome == server.AuditOutcomeSuccess
			if fails {
				setRevocationsDown(h, true)
			}
			return fails
		})
		_, err := owner.exchangeCode(code, testCodeVerifier)
		requireServerErrorCode(t, err, server.ErrorServerError)
		for _, cause := range []error{errAuditDown, errGrantsDown, errRevocationDown} {
			if !errors.Is(err, cause) {
				t.Errorf("error = %v, want %v among its causes", err, cause)
			}
		}
		requireFailureAuditedLast(t, h.audit.all(), server.AuditEventExchangeAuthorizationCode, issuedAndRevoked+" except code grant, refresh token, access token")

		setRevocationsDown(h, false)
		grants := listGrants(t, h, "user-1")
		if len(grants) != 1 {
			t.Fatalf("ListGrants = %+v, want the grant whose refresh token wasn't revoked", grants)
		}
		if err := h.server.RevokeListedGrant(context.Background(), mustSubjectID(t, "user-1"), grants[0].ID); err != nil {
			t.Fatalf("RevokeListedGrant: %v", err)
		}
		requireListed(t, h, "user-1", 0)
	})
	t.Run("registry down", func(t *testing.T) {
		h, owner := registryHarness(t, deleteFailingRegistry{memstore.NewGrantRegistry()})
		code := owner.attestedCode()
		before := snapshotStores(h)
		owner.h = withErroringAudit(t, h, sinkFailsClosed, successOf(server.AuditEventExchangeAuthorizationCode))
		_, err := owner.exchangeCode(code, testCodeVerifier)
		requireServerErrorCode(t, err, server.ErrorServerError)
		requireFailureAuditedLast(t, h.audit.all(), server.AuditEventExchangeAuthorizationCode, issuedAndRevoked+" except grant registry entry")
		requireRevokedSince(t, h, before, revokedIssued{accessToken: true, refreshTokens: true, codeGrant: true})
		requireListed(t, h, "user-1", 0)
	})
}

// ctxGrants is a GrantStore whose RevokeRefreshToken fails once its
// context has ended, as a database client's does.
type ctxGrants struct{ *fakeGrantStore }

func (g ctxGrants) RevokeRefreshToken(ctx context.Context, tokenHash [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return g.fakeGrantStore.RevokeRefreshToken(ctx, tokenHash)
}

// TestFailClosedAuditRevokesOnceTheRequestHasEnded: a Record that fails
// because the request's context ended (its deadline, or its client
// hanging up) doesn't keep what was issued from being revoked: the
// revocations don't end with that context.
func TestFailClosedAuditRevokesOnceTheRequestHasEnded(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	h = withDependencies(t, h, func(d *server.Dependencies) { d.Grants = ctxGrants{h.grants} })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h = withErroringAudit(t, h, sinkFailsClosed, func(e server.AuditEvent) bool {
		fails := e.Type == server.AuditEventIssueRefreshToken && e.Outcome == server.AuditOutcomeSuccess
		if fails {
			cancel()
		}
		return fails
	})
	before := snapshotStores(h)
	attested, binding := embedderTokenRequest(t, &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)})
	_, err := issueRefreshToken(ctx, h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
	})
	requireServerErrorCode(t, err, server.ErrorServerError)
	requireFailureAuditedLast(t, h.audit.all(), server.AuditEventIssueRefreshToken, issuedAndRevoked)
	requireRevokedSince(t, h, before, revokedIssued{accessToken: true, refreshTokens: true})
}

// TestFailClosedAuditKeepsAnUnrecordedRevocation: a revocation a
// FailClosedAuditSink couldn't record stands, and its failure event says
// it was made, as one that revoked nothing says so. The client's retry
// finds nothing left to revoke and is recorded "not revoked", as any
// call that revokes nothing is: the failure event is what records the
// revocation.
func TestFailClosedAuditKeepsAnUnrecordedRevocation(t *testing.T) {
	h, owner, refreshToken := issueGrantOneRefreshToken(t)
	owner.h = withErroringAudit(t, h, sinkFailsClosed, successOf(server.AuditEventRevokeToken))
	_, err := owner.revokeResult(formParam("token", refreshToken))
	requireServerErrorCode(t, err, server.ErrorServerError)
	requireFailureAuditedLast(t, h.audit.all(), server.AuditEventRevokeToken, "server_error: revoked")
	_, err = owner.revokeResult(formParam("token", "unknown-token"))
	requireServerErrorCode(t, err, server.ErrorServerError)
	requireFailureAuditedLast(t, h.audit.all(), server.AuditEventRevokeToken, "server_error: not revoked")

	owner.h = h
	if _, err := owner.refresh(refreshToken); serverErrorCode(t, err) != server.ErrorInvalidGrant {
		t.Errorf("refresh after the unrecorded revocation = %v, want invalid_grant", err)
	}
	result, err := owner.revokeResult(formParam("token", refreshToken))
	if err != nil || result.Revoked {
		t.Fatalf("retried RevokeToken = (%+v, %v), want nothing revoked", result, err)
	}
	if last := lastAudit(t, h); last.Outcome != server.AuditOutcomeSuccess || last.Description != "not revoked" {
		t.Errorf("the retry's audit event = %+v, want a success described as not revoked", last)
	}
}

// ctxAuditSink is a FailClosedAuditSink recording into a fakeAuditSink
// whose Record fails once its context has ended, as a sink writing to a
// database does. Recording the event endsRequest picks ends the
// request's context first (cancel), as a deadline expiring mid-write
// would.
type ctxAuditSink struct {
	*fakeAuditSink
	endsRequest func(server.AuditEvent) bool
	cancel      context.CancelFunc
}

func (s *ctxAuditSink) Record(ctx context.Context, event server.AuditEvent) error {
	if s.endsRequest(event) {
		s.cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.fakeAuditSink.Record(ctx, event)
}

func (*ctxAuditSink) AuditFailsClosed() bool { return true }

// withCtxAudit is h with its server rebuilt over a ctxAuditSink, and the
// request context that recording eventType's success ends.
func withCtxAudit(t *testing.T, h harness, eventType server.AuditEventType) (harness, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if h.audit == nil {
		h.audit = &fakeAuditSink{}
	}
	sink := &ctxAuditSink{fakeAuditSink: h.audit, endsRequest: successOf(eventType), cancel: cancel}
	return withDependencies(t, h, func(d *server.Dependencies) { d.Audit = sink }), ctx
}

// TestFailClosedAuditRecordsTheFailureOnceTheRequestHasEnded: when the
// required event couldn't be recorded because the request's context
// ended, the failure event recorded in its place, on a context of its
// own, is still recorded.
func TestFailClosedAuditRecordsTheFailureOnceTheRequestHasEnded(t *testing.T) {
	t.Run("embedder refresh token", func(t *testing.T) {
		attesterKey := generateKey(t)
		h, ctx := withCtxAudit(t, newEmbedderRefreshHarness(t, attesterKey), server.AuditEventIssueRefreshToken)
		attested, binding := embedderTokenRequest(t, &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)})
		_, err := issueRefreshToken(ctx, h.server, server.IssueAccessTokenRequest{
			GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
			Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
		})
		requireServerErrorCode(t, err, server.ErrorServerError)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want the ended request context's error as its cause", err)
		}
		requireFailureAuditedLast(t, h.audit.all(), server.AuditEventIssueRefreshToken, issuedAndRevoked)
	})
	t.Run("token revocation", func(t *testing.T) {
		h, owner, refreshToken := issueGrantOneRefreshToken(t)
		h, ctx := withCtxAudit(t, h, server.AuditEventRevokeToken)
		attestations, pops := owner.headers()
		_, err := h.server.RevokeToken(ctx, server.TokenRevocationRequest{
			HTTP:               server.FormRequest{Parameters: []server.FormParameter{formParam("client_id", testClientID.String()), formParam("token", refreshToken)}},
			ClientAttestations: attestations, ClientAttestationPoPs: pops,
		})
		requireServerErrorCode(t, err, server.ErrorServerError)
		requireFailureAuditedLast(t, h.audit.all(), server.AuditEventRevokeToken, "server_error: revoked")
	})
}
