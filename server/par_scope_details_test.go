package server_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/server"
)

// TestIgnoredPARScopeWithAuthorizationDetails pushes a scope the client
// isn't registered for beside an authorization detail, as plain
// parameters and in a request object, to a server ignoring unregistered
// scopes. The request goes on as one without a scope, and a scope with
// nothing registered in it is still refused wherever it was before.
func TestIgnoredPARScopeWithAuthorizationDetails(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signed=%t", signed), func(t *testing.T) {
			policy := fakeRARPolicy{allow: map[string]bool{"payment": true}}
			strict := newHarnessWithRAR(t, server.ProfileFAPISecurity, newTestRARRegistry(t), policy, policy)
			ignoring := rebuild(t, strict, func(cfg *server.Config) { cfg.IgnoreUnregisteredPARScopes = true }, strict.deps)
			testIgnoredPARScopeGoesOn(t, ignoring, signed)
			testUnpermittedPARScopeStillRefused(t, strict, ignoring, signed)
		})
	}
}

// onePaymentDetail is the authorization_details these tests push.
const onePaymentDetail = `[{"type":"payment","actions":["approve"],"amount":"SGD 10.00"}]`

// pushScopeAndDetails pushes a request for scope and details, in a
// request object if signed. An empty details sends none.
func pushScopeAndDetails(t *testing.T, h harness, signed bool, scope, details string) (server.PushAuthorizationResult, error) {
	t.Helper()
	params := plainFormParametersWith(t, h.clientAssertion(t), map[string]string{"scope": scope})
	if details != "" {
		params = append(params, formParam("authorization_details", details))
	}
	if signed {
		claims := standardAuthParams(t)
		claims["scope"] = jsonRaw(t, scope)
		if details != "" {
			claims["authorization_details"] = json.RawMessage(details)
		}
		params = []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", h.requestObject(t, claims)),
		}
	}
	return h.server.PushAuthorizationRequest(t.Context(), server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: params}})
}

// consentFor begins the authorization pushed and returns what the end
// user is asked.
func consentFor(t *testing.T, h harness, pushed server.PushAuthorizationResult) server.InteractionRequired {
	t.Helper()
	action, err := h.server.BeginAuthorization(t.Context(), server.BeginAuthorizationRequest{ClientID: testClientID, RequestURI: pushed.RequestURI.String()})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	interaction, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.InteractionRequired", action)
	}
	return interaction
}

// testIgnoredPARScopeGoesOn: a scope with nothing registered in it,
// beside a detail, leaves a request without a scope: none at consent,
// none in the access token or the token response, the detail granted.
// A registered value beside an unregistered one is kept, as it is
// without a detail.
func testIgnoredPARScopeGoesOn(t *testing.T, h harness, signed bool) {
	pushed, err := pushScopeAndDetails(t, h, signed, "unknown-scope", onePaymentDetail)
	if err != nil {
		t.Fatalf("a scope with nothing registered in it, beside a detail: %v", err)
	}
	interaction := consentFor(t, h, pushed)
	if len(interaction.Interaction.Scope) != 0 {
		t.Fatalf("consent scope = %q, want none", interaction.Interaction.Scope)
	}
	tokens := grantRequestedDetails(t, h, interaction)
	if tokens.Scope != "" || tokens.HasIDToken || tokens.HasRefreshToken {
		t.Errorf("token scope = %q, ID token = %t, refresh token = %t, want none of them", tokens.Scope, tokens.HasIDToken, tokens.HasRefreshToken)
	}
	if scope := accessTokenClaim(t, tokens.AccessToken.Reveal(), "scope"); scope != nil && string(scope) != `""` {
		t.Errorf("access token scope = %s, want none", scope)
	}
	body := tokenResponseBody(t, tokens)
	if scope, present := body["scope"]; present {
		t.Errorf("token response scope = %s, want no member", scope)
	}
	var granted []testPaymentDetail
	if err := json.Unmarshal(body["authorization_details"], &granted); err != nil || len(granted) != 1 || granted[0].Amount != "SGD 10.00" {
		t.Errorf("token response authorization_details = %s, error = %v, want the one payment", body["authorization_details"], err)
	}

	pushed, err = pushScopeAndDetails(t, h, signed, "accounts unknown-scope", onePaymentDetail)
	if err != nil {
		t.Fatalf("a registered and an unregistered scope, beside a detail: %v", err)
	}
	if got := strings.Join(consentFor(t, h, pushed).Interaction.Scope, " "); got != "accounts" {
		t.Errorf("consent scope = %q, want accounts", got)
	}
}

// grantRequestedDetails grants interaction's one authorization detail,
// and no scope, and exchanges the code.
func grantRequestedDetails(t *testing.T, h harness, interaction server.InteractionRequired) server.TokenResult {
	t.Helper()
	requested, err := extension.RARGet(interaction.Interaction.AuthorizationDetails, paymentRARDef)
	if err != nil || len(requested) != 1 {
		t.Fatalf("consent details = %+v, error = %v, want the one payment", requested, err)
	}
	subject, authCtx := rarSubjectAndAuthCtx(t, h.now)
	result, err := h.server.CompleteAuthorization(t.Context(), server.CompleteAuthorizationRequest{
		Handle: interaction.Handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{
			AuthorizationDetails: []json.RawMessage{mustMarshal(t, requested[0].Fields)},
		}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	dest := redirect.Destination().URL()
	tokens, err := exchangeCode(t, h, dest.Query().Get("code"), generateKey(t))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	return tokens
}

// tokenResponseBody is the members of the token response tokens writes.
func tokenResponseBody(t *testing.T, tokens server.TokenResult) map[string]json.RawMessage {
	t.Helper()
	response := httptest.NewRecorder()
	tokens.WriteJSON(response)
	var body map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("token response: %v", err)
	}
	return body
}

// testUnpermittedPARScopeStillRefused: a scope with nothing registered
// in it is refused without a detail, with an empty array of them, with
// a malformed value, and by strict, which ignores no unregistered scope.
func testUnpermittedPARScopeStillRefused(t *testing.T, strict, ignoring harness, signed bool) {
	for name, refused := range map[string]struct {
		by             harness
		scope, details string
		want           server.ErrorCode
	}{
		"no detail":                               {ignoring, "unknown-scope", "", server.ErrorInvalidScope},
		"an empty array of details":               {ignoring, "unknown-scope", "[]", server.ErrorInvalidAuthorizationDetails},
		"a malformed scope value":                 {ignoring, "unknown-scope invalid\tvalue", onePaymentDetail, server.ErrorInvalidScope},
		"a server ignoring no unregistered scope": {strict, "unknown-scope", onePaymentDetail, server.ErrorInvalidScope},
	} {
		_, err := pushScopeAndDetails(t, refused.by, signed, refused.scope, refused.details)
		if err == nil {
			t.Errorf("%s: the request was accepted", name)
			continue
		}
		if code := serverErrorCode(t, err); code != refused.want {
			t.Errorf("%s: %s, want %s", name, code, refused.want)
		}
	}
}

// accessTokenClaim is the claim name of the JWT access token raw, read
// without verifying it, or nil when it has none.
func accessTokenClaim(t *testing.T, raw, name string) json.RawMessage {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("access token payload: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("access token claims: %v", err)
	}
	return claims[name]
}
