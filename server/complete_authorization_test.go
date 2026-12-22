package server_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/server"
)

func beginInteraction(t *testing.T, h harness) server.InteractionHandle {
	t.Helper()
	action := pushAndBegin(t, h, nil)
	required, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.InteractionRequired", action)
	}
	return required.Handle
}

// beginInteractionViaRequestObject pushes and begins an authorization
// using a signed request object, for profiles that require one.
func beginInteractionViaRequestObject(t *testing.T, h harness) server.InteractionHandle {
	t.Helper()
	return beginInteractionViaRequestObjectWith(t, h, standardAuthParams(t))
}

// beginInteractionViaRequestObjectWith is beginInteractionViaRequestObject
// with the request object's parameters given.
func beginInteractionViaRequestObjectWith(t *testing.T, h harness, params map[string]json.RawMessage) server.InteractionHandle {
	t.Helper()
	requestObj := h.requestObject(t, params)
	pushResult, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
		}},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	action, err := h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{
		RequestURI: pushResult.RequestURI.String(),
		ClientID:   testClientID,
	})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	required, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.InteractionRequired", action)
	}
	return required.Handle
}

func authorizeResult(t *testing.T) server.InteractionResult {
	t.Helper()
	subjectID, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(time.Now(), "urn:mace:incommon:iap:silver", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	return server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}})
}

func TestCompleteAuthorizationSuccessPlainProfile(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}

	dest := redirect.Destination().URL()
	if dest.Scheme != "https" || dest.Host != "rp.example" || dest.Path != "/callback" {
		t.Fatalf("Destination = %q, want to start with %q", dest.String(), testRedirectURI)
	}
	q := dest.Query()
	if q.Get("code") == "" {
		t.Fatalf("Destination missing code parameter: %q", dest.String())
	}
	if q.Get("state") != "opaque-state" {
		t.Fatalf("Destination state = %q, want %q", q.Get("state"), "opaque-state")
	}
	if q.Get("iss") != testIssuer {
		t.Fatalf("Destination iss = %q, want %q (RFC 9207)", q.Get("iss"), testIssuer)
	}

	codes := h.grants.all()
	if len(codes) != 1 {
		t.Fatalf("len(codes) = %d, want 1", len(codes))
	}
	if got := storedGrantSubject(t, codes[0].Grant); got != "user-1" {
		t.Fatalf("stored grant subject = %q, want %q", got, "user-1")
	}
	if codes[0].ClientID != testClientID {
		t.Fatalf("codes[0].ClientID = %q, want %q", codes[0].ClientID, testClientID)
	}
}

// TestCompleteAuthorizationRejectsGrantedScopeExceedingRequested covers
// validateGrantedScopeSubset's rejection path directly — the request
// only ever asks for "openid accounts" (standardAuthParams/
// plainFormParameters), so granting "offline_access" alongside them must
// be rejected, not silently widened into the issued authorization code.
func TestCompleteAuthorizationRejectsGrantedScopeExceedingRequested(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	subjectID, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(time.Now(), "", nil)
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts", "offline_access"}}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	localErr, ok := result.(server.AuthorizationLocalError)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationLocalError", result)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Error.Code() = %v, want %v", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestCompleteAuthorizationSuccessMessageSigningProfile(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	handle := beginInteractionViaRequestObject(t, h)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		if localErr, ok2 := result.(server.AuthorizationLocalError); ok2 {
			t.Fatalf("result = AuthorizationLocalError: code=%s desc=%s underlying=%v", localErr.Error.Code(), localErr.Error.PublicDescription(), localErr.Error)
		}
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}

	dest := redirect.Destination().URL()
	responseJWT := dest.Query().Get("response")
	if responseJWT == "" {
		t.Fatalf("Destination missing response parameter: %q", dest.String())
	}

	parsed, err := jarm.Parse(responseJWT)
	if err != nil {
		t.Fatalf("jarm.Parse: %v", err)
	}
	verified, err := parsed.Verify(&h.serverKey.PublicKey, jarm.VerifyPolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testClientID.String(),
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: time.Minute,
	})
	if err != nil {
		t.Fatalf("jarm Verify: %v", err)
	}
	var code, state string
	if err := json.Unmarshal(verified.Parameters["code"], &code); err != nil {
		t.Fatalf("unmarshal code: %v", err)
	}
	if err := json.Unmarshal(verified.Parameters["state"], &state); err != nil {
		t.Fatalf("unmarshal state: %v", err)
	}
	if code == "" {
		t.Fatalf("JARM response missing code claim")
	}
	if state != "opaque-state" {
		t.Fatalf("JARM response state = %q, want %q", state, "opaque-state")
	}
}

// TestCompleteAuthorizationMessageSigningOmitsEmptyParameters: a JARM
// response for a request without state carries no "state" claim at all,
// rather than an empty one.
func TestCompleteAuthorizationMessageSigningOmitsEmptyParameters(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	params := standardAuthParams(t)
	delete(params, "state")
	handle := beginInteractionViaRequestObjectWith(t, h, params)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	dest := redirect.Destination().URL()
	parsed, err := jarm.Parse(dest.Query().Get("response"))
	if err != nil {
		t.Fatalf("jarm.Parse: %v", err)
	}
	verified, err := parsed.Verify(&h.serverKey.PublicKey, jarm.VerifyPolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testClientID.String(),
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: time.Minute,
	})
	if err != nil {
		t.Fatalf("jarm Verify: %v", err)
	}
	if raw, present := verified.Parameters["state"]; present {
		t.Fatalf("JARM response state = %s, want no state claim", raw)
	}
	if _, present := verified.Parameters["code"]; !present {
		t.Fatalf("JARM response missing code claim")
	}
}

func TestCompleteAuthorizationDeny(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: server.Deny("user declined consent"),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	denyDest := redirect.Destination().URL()
	q := denyDest.Query()
	if q.Get("error") != "access_denied" {
		t.Fatalf("error = %q, want %q", q.Get("error"), "access_denied")
	}
	if q.Get("error_description") != "user declined consent" {
		t.Fatalf("error_description = %q, want %q", q.Get("error_description"), "user declined consent")
	}
	if q.Get("iss") != testIssuer {
		t.Fatalf("iss = %q, want %q (RFC 9207)", q.Get("iss"), testIssuer)
	}
	if len(h.grants.all()) != 0 {
		t.Fatalf("len(codes) = %d, want 0 (no code should be issued on denial)", len(h.grants.all()))
	}
}

// TestCompleteAuthorizationDenyMessageSigning: under Message Signing a
// denial is a signed authorization response too (JARM §4.1, FAPI 2.0
// Message Signing §5.4.1). The redirect carries "response" alone, never
// an error, state or iss in the clear beside it, and the response, for
// this client from this issuer, carries the error, its description and
// the request's state, and no code.
func TestCompleteAuthorizationDenyMessageSigning(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	handle := beginInteractionViaRequestObject(t, h)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: server.Deny("user declined consent"),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	dest := redirect.Destination().URL()
	q := dest.Query()
	if len(q) != 1 || q.Get("response") == "" {
		t.Fatalf("redirect query = %v, want the response parameter alone", q)
	}
	parsed, err := jarm.Parse(q.Get("response"))
	if err != nil {
		t.Fatalf("jarm.Parse: %v", err)
	}
	verified, err := parsed.Verify(&h.serverKey.PublicKey, jarm.VerifyPolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testClientID.String(),
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: time.Minute,
	})
	if err != nil {
		t.Fatalf("jarm Verify: %v", err)
	}
	want := map[string]string{"error": "access_denied", "error_description": "user declined consent", "state": "opaque-state"}
	if len(verified.Parameters) != len(want) {
		t.Fatalf("JARM response parameters = %v, want exactly %v", verified.Parameters, want)
	}
	for name, value := range want {
		var got string
		if err := json.Unmarshal(verified.Parameters[name], &got); err != nil || got != value {
			t.Fatalf("JARM response %s = %s, want %q", name, verified.Parameters[name], value)
		}
	}
	if len(h.grants.all()) != 0 {
		t.Fatalf("len(codes) = %d, want 0 (no code should be issued on denial)", len(h.grants.all()))
	}
}

func TestCompleteAuthorizationAuthenticationFailed(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: server.AuthenticationFailed("mfa timeout"),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	authFailedDest := redirect.Destination().URL()
	if got := authFailedDest.Query().Get("error"); got != "login_required" {
		t.Fatalf("error = %q, want %q", got, "login_required")
	}
	if got := authFailedDest.Query().Get("iss"); got != testIssuer {
		t.Fatalf("iss = %q, want %q (RFC 9207)", got, testIssuer)
	}
}

func TestCompleteAuthorizationRejectsInvalidHandle(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: server.InteractionHandle{}, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	localErr, ok := result.(server.AuthorizationLocalError)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationLocalError", result)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Error.Code() = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

// completeAfterInteractionLifetime begins an interaction on h, then
// completes it on a server over the same stores whose clock reads
// InteractionLifetime plus after past h.now.
func completeAfterInteractionLifetime(t *testing.T, h harness, after time.Duration) server.AuthorizationResult {
	t.Helper()
	handle := beginInteraction(t, h)
	deps := h.deps
	deps.Clock = fixedClock{now: h.now.Add(h.cfg.Limits.InteractionLifetime + after)}
	later, err := server.New(h.cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	result, err := later.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	return result
}

// TestCompleteAuthorizationRejectsHandleExpiredByServerClock guards the
// server's own expiry check on a completed interaction: the test store
// returns a handle regardless of age, so completing it at or after
// InteractionLifetime by the server's clock must still be refused, while
// just before it succeeds.
func TestCompleteAuthorizationRejectsHandleExpiredByServerClock(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	if result := completeAfterInteractionLifetime(t, h, -time.Second); !isAuthorizationRedirect(result) {
		t.Fatalf("just before expiry: result = %T, want server.AuthorizationRedirect", result)
	}

	for name, after := range map[string]time.Duration{"at expiry": 0, "after expiry": time.Minute} {
		h := newHarness(t, server.ProfileFAPISecurity, true)
		result := completeAfterInteractionLifetime(t, h, after)
		localErr, ok := result.(server.AuthorizationLocalError)
		if !ok {
			t.Fatalf("%s: result = %T, want server.AuthorizationLocalError", name, result)
		}
		if localErr.Error.Code() != server.ErrorInvalidRequest {
			t.Fatalf("%s: Error.Code() = %q, want %q", name, localErr.Error.Code(), server.ErrorInvalidRequest)
		}
		if n := len(h.grants.all()); n != 0 {
			t.Fatalf("%s: issued %d authorization codes, want 0", name, n)
		}
	}
}

func isAuthorizationRedirect(result server.AuthorizationResult) bool {
	_, ok := result.(server.AuthorizationRedirect)
	return ok
}

func TestCompleteAuthorizationHandleIsSingleUse(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	first, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("first CompleteAuthorization: %v", err)
	}
	if _, ok := first.(server.AuthorizationRedirect); !ok {
		t.Fatalf("first result = %T, want AuthorizationRedirect", first)
	}

	second, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	})
	if err != nil {
		t.Fatalf("second CompleteAuthorization: %v", err)
	}
	localErr, ok := second.(server.AuthorizationLocalError)
	if !ok {
		t.Fatalf("second result = %T, want AuthorizationLocalError", second)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Error.Code() = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestCompleteAuthorizationRejectsScopeExceedingRequest(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	subjectID, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(time.Now(), "", nil)
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	overGrant := server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "payments"}})

	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: overGrant,
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	localErr, ok := result.(server.AuthorizationLocalError)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationLocalError", result)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Error.Code() = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestCompleteAuthorizationRejectsZeroValueSubject(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	authCtx, err := server.NewAuthenticationContext(time.Now(), "", nil)
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	// A zero-value AuthenticatedSubject bypasses NewAuthenticatedSubject.
	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle,
		Result: server.Authorize(server.AuthenticatedSubject{}, authCtx, server.GrantedAuthorization{}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	localErr, ok := result.(server.AuthorizationLocalError)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationLocalError", result)
	}
	if localErr.Error.Code() != server.ErrorServerError {
		t.Fatalf("Error.Code() = %q, want %q", localErr.Error.Code(), server.ErrorServerError)
	}
}

func TestCompleteAuthorizationAuditsOutcomes(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	handle := beginInteraction(t, h)

	if _, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: handle, Result: authorizeResult(t),
	}); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}

	var success, failure int
	for _, e := range h.audit.all() {
		if e.Type != server.AuditEventCompleteAuthorization {
			continue
		}
		if e.Outcome == server.AuditOutcomeSuccess {
			success++
		} else {
			failure++
		}
	}
	if success != 1 || failure != 0 {
		t.Fatalf("CompleteAuthorization audit events: success=%d failure=%d, want success=1 failure=0", success, failure)
	}
}

func TestNewSubjectIDRejectsEmpty(t *testing.T) {
	if _, err := server.NewSubjectID(""); err == nil || err.Error() != "server: NewSubjectID: value is empty" {
		t.Fatalf("NewSubjectID(\"\") = %v, want value named", err)
	}
}

// Found by FuzzGrantRecordRoundTrip: an invalid-UTF-8 subject can't be
// carried in a token's "sub" (a JSON string) without being altered.
func TestNewSubjectIDRejectsInvalidUTF8(t *testing.T) {
	if _, err := server.NewSubjectID("user\xff"); err == nil {
		t.Fatalf("NewSubjectID(invalid UTF-8) = nil error, want error")
	}
}

// TestNewSubjectIDLimits: OIDC Core §2 limits "sub" to 255 ASCII
// characters; control characters are refused as well.
func TestNewSubjectIDLimits(t *testing.T) {
	for name, tc := range map[string]struct {
		value string
		ok    bool
	}{
		"255 characters":  {strings.Repeat("a", 255), true},
		"256 characters":  {strings.Repeat("a", 256), false},
		"printable ASCII": {"user-1 @example.com ~!{}", true},
		"space and tilde": {" ~", true},
		"non-ASCII":       {"jos\u00e9", false},
		"newline":         {"alice\nadmin", false},
		"NUL":             {"alice\x00", false},
		"DEL":             {"alice\x7f", false},
		"tab":             {"alice\tbob", false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := server.NewSubjectID(tc.value)
			if (err == nil) != tc.ok {
				t.Fatalf("NewSubjectID(%q) error = %v, want ok = %v", tc.value, err, tc.ok)
			}
		})
	}
}

func TestNewAuthenticationContextRejectsInvalidUTF8(t *testing.T) {
	if _, err := server.NewAuthenticationContext(time.Now(), "acr\xff", nil); err == nil || err.Error() != "server: NewAuthenticationContext: acr is not valid UTF-8" {
		t.Fatalf("NewAuthenticationContext(invalid UTF-8 acr) = %v, want acr named", err)
	}
	if _, err := server.NewAuthenticationContext(time.Now(), "", []string{"pwd", "otp\xff"}); err == nil || err.Error() != "server: NewAuthenticationContext: amr[1] is not valid UTF-8" {
		t.Fatalf("NewAuthenticationContext(invalid UTF-8 amr) = %v, want amr[1] named", err)
	}
}

func TestNewAuthenticatedSubjectRejectsZeroValueID(t *testing.T) {
	if _, err := server.NewAuthenticatedSubject(server.SubjectID{}); err == nil || err.Error() != "server: NewAuthenticatedSubject: id is the zero SubjectID" {
		t.Fatalf("NewAuthenticatedSubject(zero SubjectID) = %v, want id named", err)
	}
}

func TestNewAuthenticationContextRejectsZeroAuthTime(t *testing.T) {
	if _, err := server.NewAuthenticationContext(time.Time{}, "", nil); err == nil || err.Error() != "server: NewAuthenticationContext: authTime is zero" {
		t.Fatalf("NewAuthenticationContext(zero authTime) = %v, want authTime named", err)
	}
}
