package client_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
)

// runScript makes call until as has answered every step of its script,
// ignoring the errors the script's error steps cause.
func (a *challengingAS) runScript(t *testing.T, call func() error) {
	t.Helper()
	left := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return len(a.script)
	}
	for calls := left(); left() > 0; calls-- {
		if calls == 0 {
			t.Fatalf("%d script steps left unanswered", left())
		}
		_ = call()
	}
}

// TestDPoPNonceKeptUntilTheServerSuppliesAnother: the client presents the
// nonce the authorization server last supplied, on a success or on any
// error (RFC 9449 §8 lets a server supply one on an error), and keeps it
// across an error unrelated to it, attestation challenge included, as
// §8.2 has it do "until the authorization server supplies a new nonce".
// Only an error refusing the proof (invalid_dpop_proof) or the request
// as too large (431), supplying no nonce of its own, forgets it.
func TestDPoPNonceKeptUntilTheServerSuppliesAnother(t *testing.T) {
	for _, tc := range []struct {
		name       string
		script     []string
		wantNonces []string
	}{
		{"kept across an unrelated 400", []string{"ok+nonce", "error:invalid_grant", "ok"}, []string{"", "nonce-1", "nonce-1"}},
		{"adopted from a 400", []string{"error:invalid_grant+nonce", "ok"}, []string{"", "nonce-1"}},
		{"kept after an attestation challenge", []string{"nonce", "challenge", "ok", "ok"}, []string{"", "nonce-1", "nonce-1", "nonce-1"}},
		{"forgotten after invalid_dpop_proof", []string{"ok+nonce", "error:invalid_dpop_proof", "ok"}, []string{"", "nonce-1", ""}},
		{"adopted from invalid_dpop_proof", []string{"ok+nonce", "error:invalid_dpop_proof+nonce", "ok"}, []string{"", "nonce-1", "nonce-2"}},
		{"forgotten after a 431", []string{"ok+nonce", "431", "ok"}, []string{"", "nonce-1", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as := &challengingAS{t: t, script: tc.script}
			c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
			as.runScript(t, func() error { return requestToken(c) })
			if fmt.Sprint(as.dpopNonces) != fmt.Sprint(tc.wantNonces) {
				t.Fatalf("DPoP proof nonces = %q, want %q", as.dpopNonces, tc.wantNonces)
			}
		})
	}
}

// TestDPoPNonceFromAnErrorAtEveryEndpoint: every DPoP-proofed request to
// the authorization server adopts the nonce an error supplies and keeps
// it across an error that supplies none: the token request of each
// grant, PAR, CIBA's request, and CIBA's poll, whose
// authorization_pending is such an error.
func TestDPoPNonceFromAnErrorAtEveryEndpoint(t *testing.T) {
	ctx := context.Background()
	adoptThenKeep := []string{"error:invalid_request+nonce", "error:invalid_request", "ok"}
	for name, tc := range map[string]struct {
		script      []string
		wantNonces  []string
		pollPending bool
		call        func(*client.Client) error
	}{
		"client credentials": {call: requestToken},
		"refresh": {call: func(c *client.Client) error {
			_, err := c.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: refreshTokenSet("refresh-token")})
			return err
		}},
		"pre-authorized code": {call: func(c *client.Client) error {
			_, err := c.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{PreAuthorizedCode: fapi.NewSecret("code")})
			return err
		}},
		"PAR": {call: func(c *client.Client) error {
			_, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"accounts"}})
			return err
		}},
		"CIBA request": {call: beginBackchannel},
		// "ok" at the token endpoint is authorization_pending: the begin,
		// a poll pending with nonce-1, and two more polls pending.
		"CIBA poll": {
			script: []string{"ok", "ok+nonce", "ok", "ok"}, wantNonces: []string{"", "", "nonce-1", "nonce-1"},
			pollPending: true, call: beginThenPoll(ctx),
		},
	} {
		t.Run(name, func(t *testing.T) {
			script, wantNonces := tc.script, tc.wantNonces
			if script == nil {
				script, wantNonces = adoptThenKeep, []string{"", "nonce-1", "nonce-1"}
			}
			as := &challengingAS{t: t, script: append([]string{}, script...), pollPending: tc.pollPending}
			c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
			as.runScript(t, func() error { return tc.call(c) })
			if fmt.Sprint(as.dpopNonces) != fmt.Sprint(wantNonces) {
				t.Fatalf("DPoP proof nonces = %q, want %q", as.dpopNonces, wantNonces)
			}
		})
	}
}

// beginThenPoll is a call that begins a CIBA request the first time and
// polls it every time after.
func beginThenPoll(ctx context.Context) func(*client.Client) error {
	var (
		session client.BackchannelAuthenticationSession
		begun   bool
	)
	return func(c *client.Client) error {
		if begun {
			_, err := c.PollBackchannelAuthentication(ctx, session)
			return err
		}
		var err error
		session, err = c.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
			Scope: []string{"openid", "accounts"}, LoginHint: "user@example.com",
		})
		begun = err == nil
		return err
	}
}

// TestPublicClientAdoptsAndKeepsDPoPNonces: a PublicClient's token
// requests follow the same rule, adopting the nonce an error supplies
// and keeping it across an error that supplies none.
func TestPublicClientAdoptsAndKeepsDPoPNonces(t *testing.T) {
	var (
		mu     sync.Mutex
		nonces []string
	)
	invalidGrant := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
	}
	steps := []func(http.ResponseWriter){
		func(w http.ResponseWriter) { w.Header().Set("DPoP-Nonce", "nonce-1"); invalidGrant(w) },
		invalidGrant,
		writeTokenResponse,
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		nonces = append(nonces, proofNonce(t, r.Header.Get("DPoP")))
		if len(steps) == 0 {
			t.Error("a request after the last step")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		steps[0](w)
		steps = steps[1:]
	}))
	t.Cleanup(ts.Close)
	cfg, deps := publicClientSetup(t, ts)
	c, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	for range 2 {
		if _, err := c.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest()); err == nil {
			t.Fatal("a redemption answered invalid_grant succeeded")
		}
	}
	if _, err := c.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest()); err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"", "nonce-1", "nonce-1"}; fmt.Sprint(nonces) != fmt.Sprint(want) {
		t.Fatalf("DPoP proof nonces = %q, want %q", nonces, want)
	}
}

// TestProtectedResourceAdoptsAndKeepsDPoPNonces: a resource server's
// nonce (RFC 9449 §9) is cached from its challenge and from any other
// response carrying one, a 403 insufficient_scope included; an error
// that supplies none keeps the nonce held, unless it's a DPoP challenge
// refusing the proof (invalid_dpop_proof) or the nonce (use_dpop_nonce),
// which forgets it.
func TestProtectedResourceAdoptsAndKeepsDPoPNonces(t *testing.T) {
	challenge := func(status int, code, nonce string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("WWW-Authenticate", `DPoP error="`+code+`", algs="ES256"`)
			if nonce != "" {
				w.Header().Set("DPoP-Nonce", nonce)
			}
			w.WriteHeader(status)
		}
	}
	ok := func(nonce string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			if nonce != "" {
				w.Header().Set("DPoP-Nonce", nonce)
			}
			w.WriteHeader(http.StatusOK)
		}
	}
	var (
		mu     sync.Mutex
		nonces []string
	)
	steps := []func(http.ResponseWriter){
		challenge(http.StatusUnauthorized, "use_dpop_nonce", "rs-n1"), ok(""), // a challenge and its retry
		challenge(http.StatusForbidden, "insufficient_scope", "rs-n2"),
		challenge(http.StatusUnauthorized, "invalid_token", ""),
		challenge(http.StatusUnauthorized, "invalid_dpop_proof", ""),
		ok("rs-n3"),
		challenge(http.StatusUnauthorized, "use_dpop_nonce", ""), // no nonce to retry with
		ok(""),
	}
	want := []string{"", "rs-n1", "rs-n1", "rs-n2", "rs-n2", "", "rs-n3", ""}
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		nonces = append(nonces, nonceClaim(t, r))
		if len(steps) == 0 {
			t.Error("a request after the last step")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		steps[0](w)
		steps = steps[1:]
	}))
	t.Cleanup(rs.Close)
	rc := newResourceTestClient(t, rs, nil).ClientCredentialsResource(client.ClientCredentialsTokenResult{AccessToken: fapi.NewSecret("at")})
	for range len(want) - 1 { // the first Do makes two requests
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rs.URL+"/api", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := rc.Do(context.Background(), req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = res.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(nonces) != fmt.Sprint(want) {
		t.Fatalf("DPoP proof nonces = %q, want %q", nonces, want)
	}
}
