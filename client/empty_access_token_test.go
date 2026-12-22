package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/storage"
)

// TestResourceClientRefusesAnEmptyAccessToken: with no access token to
// present, as from a zero TokenSet, Do fails with ErrorInvalidRequest and
// sends nothing, whichever client made the ResourceClient and whichever
// scheme it presents a token under. FetchUserInfo fails the same way.
// UseDPoPNonce caches nothing, as for any ResourceClient whose every Do
// fails.
func TestResourceClientRefusesAnEmptyAccessToken(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer ts.Close()

	nonces := client.NewInMemoryDPoPNonceCache()
	c := newUserInfoTestClient(t, ts, nil, nil, func(deps *client.Dependencies) { deps.DPoPNonceCache = nonces })
	mtls := newResourceTestClient(t, ts, func(cfg *client.Config) {
		cfg.SenderConstrain = storage.SenderConstrainMTLS
		cfg.Algorithms.DPoP = 0
	})
	cfg, deps := publicClientSetup(t, ts)
	cfg.BearerTokens, deps.DPoPNonceCache = client.BearerTokensAccepted, nonces
	public, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}

	ctx := context.Background()
	for name, rc := range map[string]*client.ResourceClient{
		"Client, DPoP":               c.ProtectedResource(client.TokenSet{}),
		"Client, its issuer's set":   c.ProtectedResource(client.TokenSet{Issuer: testIssuer}),
		"Client, client credentials": c.ClientCredentialsResource(client.ClientCredentialsTokenResult{}),
		"Client, mTLS":               mtls.ProtectedResource(client.TokenSet{}),
		"PublicClient, DPoP":         public.ProtectedResource(client.TokenSet{}),
		"PublicClient, Bearer":       public.ProtectedResource(client.TokenSet{TokenType: "Bearer"}),
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/resource", strings.NewReader("body"))
			if err != nil {
				t.Fatal(err)
			}
			rc.UseDPoPNonce(ctx, req.URL, "planted")
			res, err := rc.Do(ctx, req)
			if res != nil {
				_ = res.Body.Close()
			}
			requireNoAccessToken(t, "Do", err)
		})
	}

	tokens := userInfoTestTokens()
	tokens.AccessToken = client.TokenSet{}.AccessToken
	_, err = c.FetchUserInfo(ctx, tokens)
	requireNoAccessToken(t, "FetchUserInfo", err)

	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests were sent, want none", n)
	}
	if nonce, ok := nonces.Get(ctx, ts.URL); ok {
		t.Errorf("UseDPoPNonce cached %q for a ResourceClient whose every Do fails", nonce)
	}
}

// requireNoAccessToken fails unless err, what's, is the
// ErrorInvalidRequest saying there is no access token to present.
func requireNoAccessToken(t *testing.T, what string, err error) {
	t.Helper()
	const want = "client: invalid_request: there is no access token to present"
	if err == nil || err.Error() != want || clientErrorCode(t, err) != client.ErrorInvalidRequest {
		t.Fatalf("%s = %v, want %q", what, err, want)
	}
}
