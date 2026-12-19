package fapitest

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/server"
)

// TestRefreshAfterARefusedOneTakesOneRequest: against a server requiring
// DPoP nonces, a refresh refused with invalid_grant carries the server's
// current nonce, and the client's next refresh presents it, as RFC 9449
// §8.2 has a client use the nonce the server last supplied: one token
// request, not a use_dpop_nonce challenge and a retry.
func TestRefreshAfterARefusedOneTakesOneRequest(t *testing.T) {
	h := New(t, Config{Profile: server.ProfileFAPISecurity, DPoPNonces: true})
	var (
		mu       sync.Mutex
		requests int
		nonce    string // the last token response's DPoP-Nonce
	)
	harnessMux := h.authServer.ts.Config.Handler
	h.authServer.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		harnessMux.ServeHTTP(w, r)
		if r.URL.Path == "/token" {
			mu.Lock()
			requests++
			nonce = w.Header().Get("DPoP-Nonce")
			mu.Unlock()
		}
	})
	ctx := context.Background()
	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts", "offline_access"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}

	unknown := tokens
	unknown.RefreshToken = fapi.NewSecret("not-a-refresh-token")
	_, err = h.Client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: unknown})
	var clientErr *client.Error
	if !errors.As(err, &clientErr) {
		t.Fatalf("refresh with an unknown refresh token: %v, want the server's invalid_grant", err)
	}
	if resp, ok := clientErr.ServerResponse(); !ok || resp.Code != "invalid_grant" {
		t.Fatalf("refresh with an unknown refresh token: %v, want the server's invalid_grant", err)
	}
	mu.Lock()
	if nonce == "" {
		t.Fatal("the invalid_grant response carries no DPoP-Nonce")
	}
	before := requests
	mu.Unlock()

	if _, err := h.Client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens}); err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := requests - before; got != 1 {
		t.Fatalf("the refresh took %d token requests, want 1", got)
	}
}
