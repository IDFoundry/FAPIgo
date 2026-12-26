package server_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// auditGrantWant is whom an event names, and which grant. codeGrant is
// whether it names a code grant ID; the value is the server's own.
type auditGrantWant struct {
	subject, grantID string
	codeGrant        bool
}

// checkAuditGrant fails t unless event names want.
func checkAuditGrant(t *testing.T, event server.AuditEvent, want auditGrantWant) {
	t.Helper()
	if event.Subject != want.subject || event.GrantID != want.grantID || (event.CodeGrantID != "") != want.codeGrant {
		t.Errorf("event %d: Subject, GrantID, CodeGrantID = %q, %q, %q; want %q, %q and a code grant ID: %v",
			event.Type, event.Subject, event.GrantID, event.CodeGrantID, want.subject, want.grantID, want.codeGrant)
	}
}

// checkAuditCause fails t unless event's Cause is err's text, on one
// line.
func checkAuditCause(t *testing.T, event server.AuditEvent, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the operation succeeded, want it refused")
	}
	if want := strings.ReplaceAll(err.Error(), "\n", "; "); event.Cause != want {
		t.Errorf("event %d: Cause = %q, want %q", event.Type, event.Cause, want)
	}
}

// lastFailure is the last event audit recorded, which must be a failure
// of eventType.
func lastFailure(t *testing.T, audit *fakeAuditSink, eventType server.AuditEventType) server.AuditEvent {
	t.Helper()
	events := audit.all()
	if len(events) == 0 {
		t.Fatal("no audit events recorded")
	}
	last := events[len(events)-1]
	if last.Type != eventType || last.Outcome != server.AuditOutcomeFailure {
		t.Fatalf("last audit event = %+v, want a failure of type %d", last, eventType)
	}
	return last
}

// tokenEventGrants is whom, and which grant, the event of each of
// failClosedFlows names. A client_credentials token has no end user.
func tokenEventGrants() map[string]auditGrantWant {
	return map[string]auditGrantWant{
		"authorization code exchange":                       {subject: "user-1", codeGrant: true},
		"authorization code exchange recording both tokens": {subject: "user-1", codeGrant: true},
		"refresh":                {subject: "user-1", codeGrant: true},
		"client credentials":     {},
		"CIBA exchange":          {subject: "user-1", codeGrant: true},
		"embedder access token":  {subject: "holder-1", grantID: "grant-1"},
		"embedder refresh token": {subject: "holder-1", grantID: "grant-1"},
		"token revocation":       {subject: "holder-1", grantID: "grant-1"},
	}
}

// TestTokenEventsNameTheUserAndGrant: the event of every operation that
// issues or revokes a token names the end user, and the grant by the ID
// the application gave it and by the server's own name for it, and has
// no Cause when it succeeds. The failure recorded in place of a success a
// FailClosedAuditSink couldn't record names the same, and its Cause is
// the error returned, the sink's own failure included.
func TestTokenEventsNameTheUserAndGrant(t *testing.T) {
	wants := tokenEventGrants()
	for name, flow := range failClosedFlows() {
		want, ok := wants[name]
		if !ok {
			t.Fatalf("no expectation for flow %q", name)
		}
		t.Run(name, func(t *testing.T) {
			sink := &fakeAuditSink{}
			if _, err := flow.run(t, func(h harness) harness {
				return withDependencies(t, h, func(d *server.Dependencies) { d.Audit = sink })
			}); err != nil {
				t.Fatalf("%v: %v", flow.event, err)
			}
			event := onlyEvent(t, sink.all(), successOf(flow.event))
			checkAuditGrant(t, event, want)
			if event.Cause != "" {
				t.Errorf("Cause of a success = %q, want none", event.Cause)
			}
		})
		t.Run(name+", unrecorded", func(t *testing.T) {
			var audit *fakeAuditSink
			_, err := flow.run(t, func(h harness) harness {
				h = withErroringAudit(t, h, sinkFailsClosed, successOf(flow.event))
				audit = h.audit
				return h
			})
			event := lastFailure(t, audit, flow.event)
			checkAuditGrant(t, event, want)
			checkAuditCause(t, event, err)
			if !strings.Contains(event.Cause, errAuditDown.Error()) {
				t.Errorf("Cause = %q, want the sink's error in it", event.Cause)
			}
		})
	}
}

// TestUnrevokedTokensAreNamedInTheCause: when a FailClosedAuditSink fails
// and what was issued can't be revoked, the failure event's Cause carries
// each store's error, as the error returned does.
func TestUnrevokedTokensAreNamedInTheCause(t *testing.T) {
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
	event := lastFailure(t, h.audit, server.AuditEventExchangeAuthorizationCode)
	checkAuditCause(t, event, err)
	for _, cause := range []error{errAuditDown, errGrantsDown, errRevocationDown} {
		if !strings.Contains(event.Cause, cause.Error()) {
			t.Errorf("Cause = %q, want %q in it", event.Cause, cause)
		}
	}
}

// TestCodeGrantIDLinksAGrantsEvents: the authorization that issued a
// code, its exchange and each refresh name the grant by one code grant
// ID, and a reuse of the code, whose record names no user, is recorded
// under it too, on both of its events. Another code's grant has another.
func TestCodeGrantIDLinksAGrantsEvents(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	authorize := func() (string, server.TokenResult) {
		code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
		tokens, err := exchangeCode(t, h, code, dpopKey)
		if err != nil {
			t.Fatalf("ExchangeAuthorizationCode: %v", err)
		}
		return code, tokens
	}
	code, tokens := authorize()
	if _, err := h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), tokens.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	}); err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	events := h.audit.all()
	grant := onlyEvent(t, events, successOf(server.AuditEventExchangeAuthorizationCode)).CodeGrantID
	if grant == "" {
		t.Fatal("the exchange names no code grant ID")
	}
	for _, eventType := range []server.AuditEventType{server.AuditEventCompleteAuthorization, server.AuditEventRefreshAccessToken} {
		if got := onlyEvent(t, events, successOf(eventType)).CodeGrantID; got != grant {
			t.Errorf("event %d: CodeGrantID = %q, want the exchange's %q", eventType, got, grant)
		}
	}

	_, err := exchangeCode(t, h, code, dpopKey)
	requireInvalidGrant(t, err)
	reuse := h.audit.all()[len(events):]
	if len(reuse) != 2 {
		t.Fatalf("the reuse recorded %+v, want its revocation and the exchange's failure", reuse)
	}
	for _, event := range reuse {
		if event.CodeGrantID != grant || event.Subject != "" || event.GrantID != "" {
			t.Errorf("reuse event = %+v, want only CodeGrantID %q naming the grant", event, grant)
		}
	}
	checkAuditCause(t, reuse[1], err)

	seen := len(h.audit.all())
	authorize()
	if other := onlyEvent(t, h.audit.all()[seen:], successOf(server.AuditEventExchangeAuthorizationCode)).CodeGrantID; other == grant || other == "" {
		t.Errorf("another code's CodeGrantID = %q, want one of its own, not %q", other, grant)
	}
}

// TestReusedAuthReqIDNamesTheGrant: a CIBA request's exchange names its
// grant, and so does the refused exchange of the same auth_req_id again.
func TestReusedAuthReqIDNamesTheGrant(t *testing.T) {
	h, audit := newHarnessWithBackchannelAudit(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle, Result: authorizeWithGrantID(t, h.now, "grant-1"),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}
	key := generateKey(t)
	if err := exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), key); err != nil {
		t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
	}
	grant := onlyEvent(t, audit.all(), successOf(server.AuditEventExchangeBackchannelAuthentication)).CodeGrantID
	requireInvalidGrant(t, exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), key))
	if reuse := lastFailure(t, audit, server.AuditEventExchangeBackchannelAuthentication); grant == "" || reuse.CodeGrantID != grant || reuse.Subject != "" {
		t.Errorf("the reuse's event = %+v, want only CodeGrantID %q naming the grant", reuse, grant)
	}
}

// TestReuseByAnotherClientNamesTheGrant: a code reused by a client it
// wasn't issued to is recorded under the code's grant, with the refusal
// as its Cause.
func TestReuseByAnotherClientNamesTheGrant(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	issueAndReuse(t, h)
	events := h.audit.all()
	exchange := onlyEvent(t, events, successOf(server.AuditEventExchangeAuthorizationCode))
	reuse := onlyEvent(t, events, func(e server.AuditEvent) bool { return e.Description == "code reused by another client" })
	if reuse.CodeGrantID == "" || reuse.CodeGrantID != exchange.CodeGrantID {
		t.Errorf("CodeGrantID = %q, want the exchange's %q", reuse.CodeGrantID, exchange.CodeGrantID)
	}
	if !strings.Contains(reuse.Cause, "invalid_grant") {
		t.Errorf("Cause = %q, want the refusal", reuse.Cause)
	}
}

// TestFailedReuseRevocationSaysWhy: a reuse whose revocations fail
// records the store's error as its Cause.
func TestFailedReuseRevocationSaysWhy(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	if _, err := exchangeCode(t, h, code, dpopKey); err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	h.revocation.fail = errStoreDown
	_, _ = exchangeCode(t, h, code, dpopKey)
	event := onlyEvent(t, h.audit.all(), func(e server.AuditEvent) bool { return e.Type == server.AuditEventRevokeReusedAuthorizationCode })
	if !strings.Contains(event.Cause, errStoreDown.Error()) {
		t.Errorf("Cause = %q, want %q in it", event.Cause, errStoreDown)
	}
}

// TestWithoutARevocationReaderEventsNameNoCodeGrant: a server whose
// revocation store can't be read names no code grant, on the exchange or
// on a reuse.
func TestWithoutARevocationReaderEventsNameNoCodeGrant(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h = withDependencies(t, h, func(d *server.Dependencies) { d.Revocation = writeOnlyRevocationSink{} })
	dpopKey := generateKey(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	if _, err := exchangeCode(t, h, code, dpopKey); err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	_, _ = exchangeCode(t, h, code, dpopKey)
	for _, event := range h.audit.all() {
		if event.CodeGrantID != "" {
			t.Errorf("event %d: CodeGrantID = %q, want none", event.Type, event.CodeGrantID)
		}
	}
}

// refusedOperation is an operation refused once the server knows whom it
// concerns: run returns the harness it ran on and its error, and want is
// whom its failure event names.
type refusedOperation struct {
	event server.AuditEventType
	run   func(t *testing.T) (harness, error)
	want  auditGrantWant
}

func refusedOperations() map[string]refusedOperation {
	named := auditGrantWant{subject: "user-1", grantID: "grant-1", codeGrant: true}
	embedder := auditGrantWant{subject: "holder-1", grantID: "grant-1"}
	return map[string]refusedOperation{
		"exchange of a revoked grant's code": {server.AuditEventExchangeAuthorizationCode, exchangeRevokedGrantsCode, named},
		"refresh of a revoked grant":         {server.AuditEventRefreshAccessToken, refreshRevokedGrant, named},
		"refresh for a wider scope":          {server.AuditEventRefreshAccessToken, refreshForAWiderScope, auditGrantWant{subject: "user-1", codeGrant: true}},
		"CIBA exchange of a revoked grant":   {server.AuditEventExchangeBackchannelAuthentication, exchangeRevokedBackchannelGrant, named},
		"access token for a revoked grant":   {server.AuditEventIssueAccessToken, issueForGrant("grant-1", true), embedder},
		"access token for an invalid GrantID": {server.AuditEventIssueAccessToken, issueForGrant("grant 1\x00", false),
			auditGrantWant{subject: "holder-1"}},
		"revocation with the store down": {server.AuditEventRevokeToken, revokeWithTheStoreDown, embedder},
	}
}

// grantedCode is a code for a grant the application named grant-1.
func grantedCode(t *testing.T, h harness) string {
	t.Helper()
	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: beginInteractionRequestingScope(t, h, "openid accounts offline_access"),
		Result: authorizeWithGrantID(t, h.now, "grant-1", "openid", "accounts", "offline_access"),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	destination := redirect.Destination().URL()
	return destination.Query().Get("code")
}

func revokeGrantOne(t *testing.T, h harness) {
	t.Helper()
	if err := h.server.RevokeGrant(context.Background(), "grant-1"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
}

func exchangeRevokedGrantsCode(t *testing.T) (harness, error) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	code := grantedCode(t, h)
	revokeGrantOne(t, h)
	_, err := exchangeCode(t, h, code, generateKey(t))
	return h, err
}

func refreshRevokedGrant(t *testing.T) (harness, error) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	tokens, err := exchangeCode(t, h, grantedCode(t, h), generateKey(t))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	// Revoked at the store alone, so the refresh token is still there.
	if err := h.revocation.Revoke(context.Background(), "grant:grant-1@"+testIssuer, h.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err = refreshWith(t, h, tokens.RefreshToken.Reveal(), "")
	return h, err
}

func refreshForAWiderScope(t *testing.T) (harness, error) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	tokens, _ := exchangeForTokensWithOfflineAccess(t, h)
	_, err := refreshWith(t, h, tokens.RefreshToken.Reveal(), "openid payments")
	return h, err
}

func exchangeRevokedBackchannelGrant(t *testing.T) (harness, error) {
	h, audit := newHarnessWithBackchannelAudit(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle, Result: authorizeWithGrantID(t, h.now, "grant-1"),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}
	revokeGrantOne(t, h)
	h.audit = audit
	return h, exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), generateKey(t))
}

// newHarnessWithBackchannelAudit is a CIBA harness whose revocation store
// can be read and whose hints name user-1, with its audit sink.
func newHarnessWithBackchannelAudit(t *testing.T) (harness, *fakeAuditSink) {
	t.Helper()
	audit, revocation := &fakeAuditSink{}, &fakeRevocationSink{}
	h := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), nil, func(d *server.Dependencies) {
		d.Audit, d.Revocation = audit, revocation
		d.BackchannelSubjects = hintSubjects{known: map[string]bool{"user-1": true}}
		d.BackchannelInbox = memstore.NewBackchannelInbox()
	})
	h.audit, h.revocation = audit, revocation
	return h, audit
}

// issueForGrant has the embedder's own grant issue an access token for
// grantID, revoked first when revoked is set.
func issueForGrant(grantID string, revoked bool) func(*testing.T) (harness, error) {
	return func(t *testing.T) (harness, error) {
		attesterKey := generateKey(t)
		h := newRevocationHarness(t, attesterKey)
		if revoked {
			revokeGrantOne(t, h)
		}
		instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
		req := embedderAccessTokenRequest(t, instance, generateKey(t))
		req.GrantID = grantID
		_, err := h.server.IssueAccessToken(context.Background(), req)
		return h, err
	}
}

func revokeWithTheStoreDown(t *testing.T) (harness, error) {
	h, owner, refreshToken := issueGrantOneRefreshToken(t)
	setRevocationsDown(h, true)
	_, err := owner.revokeResult(formParam("token", refreshToken))
	return h, err
}

// TestRefusedOperationsNameTheUserAndSayWhy: an operation refused after
// the server learned whom it concerns records them, and the grant, on
// its failure event, with the error returned as the Cause. A GrantID
// that isn't valid is left out.
func TestRefusedOperationsNameTheUserAndSayWhy(t *testing.T) {
	for name, op := range refusedOperations() {
		t.Run(name, func(t *testing.T) {
			h, err := op.run(t)
			event := lastFailure(t, h.audit, op.event)
			checkAuditGrant(t, event, op.want)
			checkAuditCause(t, event, err)
			if want := string(serverErrorCode(t, err)); event.Description != want {
				t.Errorf("Description = %q, want %q", event.Description, want)
			}
		})
	}
}

// TestCompletedAuthorizationEventsNameTheUser: completing an
// authorization records the user of an Authorize result, whether it's
// accepted, refused, or not enough for the request, and the GrantID
// unless it isn't valid. Any other result names nobody. A refusal's Cause
// is why, the application's own reason included.
func TestCompletedAuthorizationEventsNameTheUser(t *testing.T) {
	for name, tc := range map[string]struct {
		result    func(*testing.T, harness) server.InteractionResult
		succeeds  bool
		want      auditGrantWant
		wantCause string
	}{
		"authorized": {
			result: func(t *testing.T, h harness) server.InteractionResult {
				return authorizeWithGrantID(t, h.now, "grant-1")
			},
			succeeds: true, want: auditGrantWant{subject: "user-1", grantID: "grant-1", codeGrant: true},
		},
		"granted a scope not requested": {
			result: func(t *testing.T, h harness) server.InteractionResult {
				return authorizeWithGrantID(t, h.now, "grant-1", "payments")
			},
			want: auditGrantWant{subject: "user-1", grantID: "grant-1"}, wantCause: `scope "payments" was not requested`,
		},
		"an invalid GrantID": {
			result: func(t *testing.T, h harness) server.InteractionResult {
				return authorizeWithGrantID(t, h.now, "grant 1")
			},
			want: auditGrantWant{subject: "user-1"}, wantCause: "the grant ID is not valid",
		},
		"denied": {
			result:    func(*testing.T, harness) server.InteractionResult { return server.Deny("the user pressed cancel") },
			wantCause: "the user pressed cancel",
		},
		"denied locally": {
			result: func(*testing.T, harness) server.InteractionResult {
				return server.DenyLocally("the user closed the page")
			},
			wantCause: "the user closed the page",
		},
		"denied locally, with a reason no error_description can hold": {
			result:    func(*testing.T, harness) server.InteractionResult { return server.DenyLocally("la página se cerró") },
			wantCause: "la página se cerró",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			handle := beginInteraction(t, h)
			if _, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{Handle: handle, Result: tc.result(t, h)}); err != nil {
				t.Fatalf("CompleteAuthorization: %v", err)
			}
			event := onlyEvent(t, h.audit.all(), func(e server.AuditEvent) bool { return e.Type == server.AuditEventCompleteAuthorization })
			if (event.Outcome == server.AuditOutcomeSuccess) != tc.succeeds {
				t.Fatalf("event = %+v, want a success: %v", event, tc.succeeds)
			}
			checkAuditGrant(t, event, tc.want)
			if tc.wantCause == "" && event.Cause != "" || !strings.Contains(event.Cause, tc.wantCause) {
				t.Errorf("Cause = %q, want %q in it", event.Cause, tc.wantCause)
			}
		})
	}
}

// TestLoginRequiredEventNamesTheUser: an authentication too old for the
// request's max_age redirects with login_required, and is recorded with
// the user who authenticated and why it wasn't enough.
func TestLoginRequiredEventNamesTheUser(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := standardAuthParams(t)
	params["max_age"] = json.RawMessage(`60`)
	handle := beginInteractionViaRequestObjectWith(t, h, params)
	if _, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeWithGrantID(t, h.now.Add(-time.Hour), "grant-1"),
	}); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	event := lastFailure(t, h.audit, server.AuditEventCompleteAuthorization)
	checkAuditGrant(t, event, auditGrantWant{subject: "user-1", grantID: "grant-1"})
	if event.Description != "login_required" || event.Cause == "" {
		t.Errorf("Description, Cause = %q, %q; want login_required and why", event.Description, event.Cause)
	}
}

// TestBackchannelEventsNameTheUser: a CIBA request bound to a user by its
// hint names them from its first event on, whatever is then decided, and
// an approval names the grant. A decision refused is recorded with its
// client, the user and why.
func TestBackchannelEventsNameTheUser(t *testing.T) {
	user := auditGrantWant{subject: "user-1"}
	decide := func(t *testing.T, result func(harness) server.InteractionResult) (server.AuditEvent, error) {
		t.Helper()
		h, audit := newHarnessWithBackchannelAudit(t)
		required := beginBackchannel(t, h, standardBackchannelParams(t))
		checkAuditGrant(t, onlyEvent(t, audit.all(), successOf(server.AuditEventBeginBackchannelAuthentication)), user)
		err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{Handle: required.Handle, Result: result(h)})
		event := onlyEvent(t, audit.all(), func(e server.AuditEvent) bool { return e.Type == server.AuditEventCompleteBackchannelAuthentication })
		if event.ClientID != testClientID {
			t.Errorf("ClientID = %q, want %q", event.ClientID, testClientID)
		}
		return event, err
	}
	t.Run("approved", func(t *testing.T) {
		event, err := decide(t, func(h harness) server.InteractionResult { return authorizeWithGrantID(t, h.now, "grant-1") })
		if err != nil {
			t.Fatal(err)
		}
		checkAuditGrant(t, event, auditGrantWant{subject: "user-1", grantID: "grant-1"})
	})
	t.Run("denied", func(t *testing.T) {
		event, err := decide(t, func(harness) server.InteractionResult { return server.Deny("") })
		if err != nil {
			t.Fatal(err)
		}
		checkAuditGrant(t, event, user)
	})
	for name, result := range map[string]func(harness) server.InteractionResult{
		"granted a scope not requested": func(h harness) server.InteractionResult { return authorizeWithGrantID(t, h.now, "", "payments") },
		"no authentication time": func(harness) server.InteractionResult {
			subject, err := server.NewAuthenticatedSubject(mustSubjectID(t, "user-1"))
			if err != nil {
				t.Fatal(err)
			}
			return server.Authorize(subject, server.AuthenticationContext{}, server.GrantedAuthorization{Scope: []string{"openid"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			event, err := decide(t, result)
			checkAuditGrant(t, event, user)
			checkAuditCause(t, event, err)
		})
	}
}

// TestRequestsWithoutAUserSayWhy: a request refused before any user is
// known records why, and names nobody.
func TestRequestsWithoutAUserSayWhy(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, "not-an-assertion", nil)},
	})
	event := lastFailure(t, h.audit, server.AuditEventPushAuthorizationRequest)
	checkAuditGrant(t, event, auditGrantWant{})
	checkAuditCause(t, event, err)

	action, err := h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{RequestURI: "urn:example:unknown", ClientID: testClientID})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	local, ok := action.(server.LocalErrorResponse)
	if !ok {
		t.Fatalf("action = %T, want server.LocalErrorResponse", action)
	}
	checkAuditCause(t, lastFailure(t, h.audit, server.AuditEventBeginAuthorization), local.Error)
}

// TestAuditEventsHoldNoCredentials: no event of a flow whose every step
// is first refused, then succeeds, holds a code, token, code_verifier,
// client assertion, DPoP proof or interaction handle, in Cause or in any
// other field.
func TestAuditEventsHoldNoCredentials(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	secrets := map[string]string{"code_verifier": testCodeVerifier}

	handle := beginInteractionRequestingScope(t, h, "openid accounts offline_access")
	secrets["interaction handle"] = handle.String()
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	secrets["code"] = code

	exchange := func(verifier, redirectURI string) (server.TokenResult, error) {
		assertion, proof := h.clientAssertion(t), createDPoPProof(t, dpopKey, h.now)
		secrets["client assertion "+verifier+redirectURI], secrets["DPoP proof "+verifier+redirectURI] = assertion, proof
		return h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
			HTTP:       server.FormRequest{Parameters: exchangeFormParams(assertion, code, redirectURI, verifier)},
			DPoPProofs: []string{proof},
		})
	}
	wrongVerifier := strings.Repeat("wrong-verifier-", 4)
	secrets["wrong code_verifier"] = wrongVerifier
	_, wrongVerifierErr := exchange(wrongVerifier, testRedirectURI)
	_, wrongRedirectErr := exchange(testCodeVerifier, "https://elsewhere.example/cb")
	tokens, err := exchange(testCodeVerifier, testRedirectURI)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	secrets["access token"], secrets["refresh token"], secrets["ID token"] = tokens.AccessToken.Reveal(), tokens.RefreshToken.Reveal(), tokens.IDToken.Reveal()
	_, widerErr := refreshWith(t, h, tokens.RefreshToken.Reveal(), "openid payments")
	_, reuseErr := exchange(testCodeVerifier, testRedirectURI)
	if refused := []error{wrongVerifierErr, wrongRedirectErr, widerErr, reuseErr}; slices.Contains(refused, nil) {
		t.Fatalf("a request that must be refused wasn't: %v", refused)
	}

	log, err := json.Marshal(h.audit.all())
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range secrets {
		if secret == "" || strings.Contains(string(log), secret) {
			t.Errorf("the audit log holds the %s (%q)", name, secret)
		}
	}
}
