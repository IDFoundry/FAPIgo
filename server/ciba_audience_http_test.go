package server_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
)

// suiteStyleAssertion is a client assertion for testClientID naming
// aud, untyped and built by another implementation (externalJWS), as
// the OIDF FAPI-CIBA suite's private_key_jwt modules sign one.
func suiteStyleAssertion(t *testing.T, h harness, aud string) string {
	t.Helper()
	return externalJWS(t, h.key, map[string]any{"alg": "ES256"}, map[string]any{
		"iss": testClientID.String(), "sub": testClientID.String(), "aud": aud, "jti": rand.Text(),
		"iat": h.now.Unix(), "exp": h.now.Add(30 * time.Second).Unix(),
	})
}

// withClientAssertion is form with testClientID's client authentication by
// assertion.
func withClientAssertion(assertion string, form url.Values) url.Values {
	form.Set("client_assertion", assertion)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	return form
}

// tokenRequestOverHTTP posts form, authenticated by assertion, to the
// token endpoint with a fresh DPoP proof.
func tokenRequestOverHTTP(t *testing.T, h harness, ts *httptest.Server, assertion string, form url.Values) wireResponse {
	t.Helper()
	return postWireForm(t, ts, "/token", withClientAssertion(assertion, form),
		http.Header{"DPoP": {externalDPoPProof(t, generateKey(t), "ES256", http.MethodPost, testTokenEndpoint, h.now.Unix(), nil)}})
}

// requireRefused401 checks r is invalid_client with no challenge: the
// client authenticated with a client assertion, not the Authorization
// header (server.Error.Challenge).
func requireRefused401(t *testing.T, what string, r wireResponse) {
	t.Helper()
	t.Run(what, func(t *testing.T) {
		r.requireError(t, http.StatusUnauthorized, server.ErrorInvalidClient)
		if got := r.header.Values("WWW-Authenticate"); len(got) != 0 {
			t.Errorf("WWW-Authenticate = %q, want none", got)
		}
	})
}

// TestCIBAEndpointURLAudiencesOverHTTP plays a CIBA client signing its
// client assertions the way the OIDF FAPI-CIBA suite does (untyped,
// naming an endpoint URL) through the whole CIBA flow over HTTP, and
// then refreshing an authorization code grant of the same client, with
// Config.CIBAEndpointURLAudiences off and on. Off, the server accepts
// only its issuer identifier (RFC 10070 §4): every endpoint URL is 401
// invalid_client, and the flow completes only with the issuer. On, CIBA
// Core 1.0 §7.1's endpoint URLs are accepted at the backchannel
// authentication endpoint, the CIBA token request and the CIBA grant's
// refresh, but the authorization code grant's refresh still needs the
// issuer: the token endpoint URL is refused there, without spending the
// refresh token, which then refreshes with the issuer.
func TestCIBAEndpointURLAudiencesOverHTTP(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		name := "default"
		if optIn {
			name = "CIBAEndpointURLAudiences"
		}
		t.Run(name, func(t *testing.T) {
			h := newCIBAAudienceHarness(t, optIn)
			started := &backchannelRequests{}
			ts := serveOverHTTPWith(t, h.server, started.record)
			// endpointAudience is what the suite-style client sends,
			// accepted only under the opt-in; anything refused is
			// retried with the issuer, so the flow goes on.
			endpointAudience := func(what string, send func(aud string) wireResponse, endpointURL string, accepted func(wireResponse)) {
				t.Helper()
				res := send(endpointURL)
				if optIn {
					accepted(res)
					return
				}
				requireRefused401(t, what+" naming "+endpointURL, res)
				accepted(send(testIssuer))
			}

			params := standardBackchannelParams(t)
			params["scope"] = jsonRaw(t, "openid accounts offline_access")
			requestObject := h.backchannelRequestObject(t, params)
			var authReqID string
			endpointAudience("backchannel authentication", func(aud string) wireResponse {
				return postWireForm(t, ts, "/backchannel-authenticate", withClientAssertion(suiteStyleAssertion(t, h, aud), url.Values{"request": {requestObject}}), nil)
			}, testBackchannelAuthenticationEndpoint, func(res wireResponse) {
				t.Helper()
				authReqID = acknowledgedAuthReqID(t, res)
			})
			approveBackchannelRequest(t, h, started.handle(t, authReqID))

			var cibaRefreshToken string
			endpointAudience("CIBA token request", func(aud string) wireResponse {
				return tokenRequestOverHTTP(t, h, ts, suiteStyleAssertion(t, h, aud), url.Values{"grant_type": {server.CIBAGrantType}, "auth_req_id": {authReqID}})
			}, testTokenEndpoint, func(res wireResponse) {
				t.Helper()
				cibaRefreshToken = res.requireRefreshToken(t, "CIBA token response")
			})

			endpointAudience("CIBA grant refresh", func(aud string) wireResponse {
				return tokenRequestOverHTTP(t, h, ts, suiteStyleAssertion(t, h, aud), url.Values{"grant_type": {"refresh_token"}, "refresh_token": {cibaRefreshToken}})
			}, testTokenEndpoint, func(res wireResponse) { t.Helper(); res.requireTokens(t) })

			// Not a CIBA grant: the issuer alone, under either setting.
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
			codeRefreshToken := tokenRequestOverHTTP(t, h, ts, suiteStyleAssertion(t, h, testIssuer), url.Values{
				"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirectURI}, "code_verifier": {testCodeVerifier},
			}).requireRefreshToken(t, "authorization code grant")
			for _, aud := range []string{testTokenEndpoint, testBackchannelAuthenticationEndpoint} {
				requireRefused401(t, "authorization code grant refresh naming "+aud, tokenRequestOverHTTP(t, h, ts, suiteStyleAssertion(t, h, aud),
					url.Values{"grant_type": {"refresh_token"}, "refresh_token": {codeRefreshToken}}))
			}
			tokenRequestOverHTTP(t, h, ts, suiteStyleAssertion(t, h, testIssuer),
				url.Values{"grant_type": {"refresh_token"}, "refresh_token": {codeRefreshToken}}).requireTokens(t)
		})
	}
}

// requireRefreshToken checks r, named what in the failure, is a
// successful token response with a refresh token, and returns that.
func (r wireResponse) requireRefreshToken(t *testing.T, what string) string {
	t.Helper()
	refreshToken, _ := r.requireTokens(t)["refresh_token"].(string)
	if refreshToken == "" {
		t.Fatalf("%s without a refresh token: %s", what, r.body)
	}
	return refreshToken
}

// acknowledgedAuthReqID checks res is CIBA §7.3's acknowledgement and
// returns its auth_req_id.
func acknowledgedAuthReqID(t *testing.T, res wireResponse) string {
	t.Helper()
	if res.status != http.StatusOK {
		t.Fatalf("backchannel authentication: status %d, body %s", res.status, res.body)
	}
	res.requireNoStoreJSON(t)
	var ack struct {
		AuthReqID string `json:"auth_req_id"`
		ExpiresIn int64  `json:"expires_in"`
		Interval  int64  `json:"interval"`
	}
	if err := json.Unmarshal(res.body, &ack); err != nil || ack.AuthReqID == "" || ack.ExpiresIn <= 0 || ack.Interval <= 0 {
		t.Fatalf("backchannel authentication response %s: %v", res.body, err)
	}
	return ack.AuthReqID
}

// backchannelRequests keeps the handle of each CIBA request the
// backchannel authentication endpoint accepted, by auth_req_id, as an
// embedder keeps it while the end user authenticates.
type backchannelRequests struct {
	mu      sync.Mutex
	handles map[string]server.BackchannelAuthenticationHandle
}

func (b *backchannelRequests) record(a server.BackchannelInteractionRequired) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.handles == nil {
		b.handles = map[string]server.BackchannelAuthenticationHandle{}
	}
	b.handles[a.AuthReqID.String()] = a.Handle
}

func (b *backchannelRequests) handle(t *testing.T, authReqID string) server.BackchannelAuthenticationHandle {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	handle, ok := b.handles[authReqID]
	if !ok {
		t.Fatalf("no CIBA request accepted for auth_req_id %q", authReqID)
	}
	return handle
}

// approveBackchannelRequest approves the CIBA request handle names for
// user-1, as the embedder's authentication device would, granting what
// it asked for.
func approveBackchannelRequest(t *testing.T, h harness, handle server.BackchannelAuthenticationHandle) {
	t.Helper()
	subject, err := server.NewAuthenticatedSubject(mustSubjectID(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "", []string{"pwd"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts", "offline_access"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}
}
