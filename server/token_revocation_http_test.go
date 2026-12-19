package server_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// otherRevocationClientID is a second private_key_jwt client of the
// server, whose own tokens are foreign to testClientID and the reverse.
const otherRevocationClientID = fapi.ClientID("client-456")

// externalClient is a private_key_jwt client of the server built on
// another implementation, speaking only HTTP: its client assertions and
// DPoP proofs are built by externalJWS.
type externalClient struct {
	id  fapi.ClientID
	key *ecdsa.PrivateKey
	now time.Time
}

// authenticated is form with this client's private_key_jwt
// authentication (RFC 7523 §2.2): an assertion naming the issuer as its
// audience, as RFC 10070 §4 has it.
func (c externalClient) authenticated(t *testing.T, form url.Values) url.Values {
	t.Helper()
	assertion := externalJWS(t, c.key, map[string]any{"alg": "ES256"}, map[string]any{
		"iss": c.id.String(), "sub": c.id.String(), "aud": testIssuer, "jti": rand.Text(),
		"iat": c.now.Unix(), "exp": c.now.Add(30 * time.Second).Unix(),
	})
	out := url.Values{
		"client_assertion":      {assertion},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
	}
	for name, v := range form {
		out[name] = v
	}
	return out
}

// newExternalRevocationHarness is the baseline harness with the
// revocation endpoint and a revocation store resource servers read, and
// a second client registered beside testClientID: two external clients
// of the server.
func newExternalRevocationHarness(t *testing.T) (harness, externalClient, externalClient) {
	t.Helper()
	revocation, err := fapi.ParseEndpointURL(testRevocationEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, server.ProfileFAPISecurity, true)
	other, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       otherRevocationClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatal(err)
	}
	otherKey := generateKey(t)
	h.clients.clients[otherRevocationClientID] = other
	h.deps.ClientKeys.(*fakeClientKeySource).keysByClient[otherRevocationClientID] = []keys.VerificationKey{{Algorithm: fapi.ES256, PublicKey: &otherKey.PublicKey}}
	h = rebuilt(t, h, func(cfg *server.Config) { cfg.Endpoints.Revocation = revocation }, func(deps *server.Dependencies) {
		deps.Revocation = memstore.NewRevocationStore()
	})
	return h, externalClient{id: testClientID, key: h.key, now: h.now}, externalClient{id: otherRevocationClientID, key: otherKey, now: h.now}
}

// exchangeOverHTTP authorizes testClientID for "openid accounts
// offline_access" and redeems the code over HTTP as owner, its token
// request bound to dpopKey, returning the token response.
func exchangeOverHTTP(t *testing.T, h harness, ts *httptest.Server, owner externalClient, dpopKey *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	res := postWireForm(t, ts, "/token", owner.authenticated(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirectURI}, "code_verifier": {testCodeVerifier},
	}), http.Header{"DPoP": {externalDPoPProof(t, dpopKey, "ES256", http.MethodPost, testTokenEndpoint, h.now.Unix(), nil)}})
	tokens := res.requireTokens(t)
	if _, ok := tokens["refresh_token"].(string); !ok {
		t.Fatalf("token response without a refresh token: %s", res.body)
	}
	return tokens
}

// refreshOverHTTP redeems refreshToken over HTTP as c.
func refreshOverHTTP(t *testing.T, h harness, ts *httptest.Server, c externalClient, refreshToken string) wireResponse {
	t.Helper()
	return postWireForm(t, ts, "/token", c.authenticated(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}),
		http.Header{"DPoP": {externalDPoPProof(t, generateKey(t), "ES256", http.MethodPost, testTokenEndpoint, h.now.Unix(), nil)}})
}

// TestRevocationInteropOverHTTP runs RFC 7009 against the revocation
// endpoint, served with TokenRevocationRequestFromHTTP and RevokeToken,
// from clients built on another implementation (private_key_jwt and
// DPoP built with the standard library alone), checking the answers on
// the wire as RevokeToken documents them. 200 with an empty body
// (§2.2) for an unknown token, whatever its token_type_hint, another
// issuer's token, and another client's refresh or access token — a
// deliberate departure from §2.1, so the answer confirms nothing — and
// another client's refresh token still refreshes for its own client. 400
// unsupported_token_type (§2.2.1) for the client's own live access
// token, hinted or not. For its own refresh token, even hinted as an
// access token (§2.1: the hint is only a hint), 200, the refresh token
// is gone, and a repeat is 200 again. A request without a token, or with
// a repeated parameter, is invalid_request, and one without valid
// client authentication invalid_client, with a Basic challenge for a
// client that tried the Authorization header (RFC 6749 §5.2); none of
// them revokes anything. Every error is JSON, marked no-store.
func TestRevocationInteropOverHTTP(t *testing.T) {
	h, owner, other := newExternalRevocationHarness(t)
	ts := serveOverHTTP(t, h.server)
	tokens := exchangeOverHTTP(t, h, ts, owner, generateKey(t))
	accessToken, refreshToken := tokens["access_token"].(string), tokens["refresh_token"].(string)
	foreignJWT := externalJWS(t, generateKey(t), map[string]any{"alg": "ES256", "typ": "at+jwt"}, map[string]any{
		"iss": "https://other-as.example", "sub": "user-1", "aud": testIssuer, "client_id": testClientID.String(),
		"jti": rand.Text(), "iat": h.now.Unix(), "exp": h.now.Add(time.Minute).Unix(),
	})
	revoke := func(c externalClient, form url.Values) wireResponse {
		t.Helper()
		return postWireForm(t, ts, "/revoke", c.authenticated(t, form), nil)
	}

	t.Run("200 for tokens that aren't the client's", func(t *testing.T) {
		for name, tc := range map[string]struct {
			by   externalClient
			form url.Values
		}{
			"an unknown token":                         {owner, url.Values{"token": {"no-such-token"}}},
			"an unknown token hinted as a refresh":     {owner, url.Values{"token": {"no-such-token"}, "token_type_hint": {"refresh_token"}}},
			"an unknown token with an unknown hint":    {owner, url.Values{"token": {"no-such-token"}, "token_type_hint": {"id_token"}}},
			"another issuer's access token":            {owner, url.Values{"token": {foreignJWT}}},
			"another issuer's token hinted as access":  {owner, url.Values{"token": {foreignJWT}, "token_type_hint": {"access_token"}}},
			"another client's refresh token":           {other, url.Values{"token": {refreshToken}}},
			"another client's refresh token, hinted":   {other, url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}}},
			"another client's access token":            {other, url.Values{"token": {accessToken}}},
			"another client's access token, hinted":    {other, url.Values{"token": {accessToken}, "token_type_hint": {"access_token"}}},
			"the client's own access token, truncated": {owner, url.Values{"token": {accessToken[:len(accessToken)-8]}}},
		} {
			t.Run(name, func(t *testing.T) { revoke(tc.by, tc.form).requireEmpty200(t) })
		}
		// The owner's refresh token survived another client's request.
		refreshOverHTTP(t, h, ts, owner, refreshToken).requireTokens(t)
	})

	t.Run("unsupported_token_type for the client's own access token", func(t *testing.T) {
		for _, hint := range []string{"", "access_token", "refresh_token"} {
			form := url.Values{"token": {accessToken}}
			if hint != "" {
				form.Set("token_type_hint", hint)
			}
			revoke(owner, form).requireError(t, http.StatusBadRequest, server.ErrorUnsupportedTokenType)
		}
	})

	t.Run("refused requests", func(t *testing.T) {
		revoke(owner, url.Values{"token_type_hint": {"refresh_token"}}).requireError(t, http.StatusBadRequest, server.ErrorInvalidRequest)
		revoke(owner, url.Values{"token": {"a"}, "token_type_hint": {"refresh_token", "access_token"}}).requireError(t, http.StatusBadRequest, server.ErrorInvalidRequest)

		unauthenticated := postWireForm(t, ts, "/revoke", url.Values{"token": {refreshToken}, "client_id": {testClientID.String()}}, nil)
		unauthenticated.requireError(t, http.StatusUnauthorized, server.ErrorInvalidClient)

		basic := postWireForm(t, ts, "/revoke", url.Values{"token": {refreshToken}}, http.Header{"Authorization": {"Basic Y2xpZW50LTEyMzpzZWNyZXQ="}})
		basic.requireError(t, http.StatusUnauthorized, server.ErrorInvalidClient)
		if got := basic.header.Get("WWW-Authenticate"); got != `Basic realm="oauth", error="invalid_client"` {
			t.Errorf("WWW-Authenticate = %q, want a Basic challenge", got)
		}

		expired := externalClient{id: owner.id, key: owner.key, now: h.now.Add(-time.Hour)}
		revoke(expired, url.Values{"token": {refreshToken}}).requireError(t, http.StatusUnauthorized, server.ErrorInvalidClient)
		// None of these revoked anything.
		refreshOverHTTP(t, h, ts, owner, refreshToken).requireTokens(t)
	})

	t.Run("the client's own refresh token", func(t *testing.T) {
		revoke(owner, url.Values{"token": {refreshToken}, "token_type_hint": {"access_token"}}).requireEmpty200(t)
		refreshOverHTTP(t, h, ts, owner, refreshToken).requireError(t, http.StatusBadRequest, server.ErrorInvalidGrant)
		revoke(owner, url.Values{"token": {refreshToken}}).requireEmpty200(t)
	})
}
