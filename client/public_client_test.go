package client_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// publicAS is a stub authorization server for a PublicClient: it keeps
// each request's form and headers, and answers each with respond.
type publicAS struct {
	mu      sync.Mutex
	forms   []url.Values
	headers []http.Header
	respond func(w http.ResponseWriter, n int)
}

func (a *publicAS) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		a.forms = append(a.forms, r.PostForm)
		a.headers = append(a.headers, r.Header.Clone())
		w.Header().Set("Content-Type", "application/json")
		a.respond(w, len(a.forms))
	}
}

func writePublicTokens(tokenType string) func(w http.ResponseWriter, n int) {
	return func(w http.ResponseWriter, n int) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("access-%d", n), "token_type": tokenType, "expires_in": 300,
			"refresh_token": fmt.Sprintf("refresh-%d", n),
		})
	}
}

// newPublicClient is a PublicClient for as's token and revocation
// endpoints, with cfg adjusted by tweak, if given.
func newPublicClient(t *testing.T, as *publicAS, tweak func(*client.PublicClientConfig, *client.PublicClientDependencies)) *client.PublicClient {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", as.handler(t))
	mux.HandleFunc("/revoke", as.handler(t))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	cfg, deps := publicClientSetup(t, ts)
	if tweak != nil {
		tweak(&cfg, &deps)
	}
	c, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	return c
}

func publicClientSetup(t *testing.T, ts *httptest.Server) (client.PublicClientConfig, client.PublicClientDependencies) {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(path string) fapi.URL {
		u, err := fapi.ParseEndpointURL(ts.URL+path, fapi.AllowLoopbackHTTP())
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	return client.PublicClientConfig{
		Issuer: issuer, Endpoints: client.Endpoints{Token: endpoint("/token"), Revocation: endpoint("/revoke")},
		Algorithms: client.Algorithms{DPoP: fapi.ES256}, BearerTokens: client.BearerTokensRefused,
		Limits: client.RecommendedLimits(), Assurance: client.AssuranceDevelopment,
	}, client.PublicClientDependencies{
		Keys: newFakeKeyManager(t, keys.DPoPProofSigning), HTTP: ts.Client(), Clock: client.SystemClock{}, Random: rand.Reader,
	}
}

func preAuthorizedRequest() client.PreAuthorizedCodeRequest {
	return client.PreAuthorizedCodeRequest{
		PreAuthorizedCode: fapi.NewSecret("offer-code"), HasTxCode: true, TxCode: fapi.NewSecret("493536"),
		Resource: []string{"https://issuer.example"},
	}
}

// TestPublicClientExchangePreAuthorizedCode: the request carries the
// grant, the code, the transaction code, the resource and a DPoP proof,
// and no client authentication at all (OpenID4VCI 1.0 §6.1); the result
// refreshes and revokes with the same, the refresh naming the resource
// again (RFC 8707 §2.2).
func TestPublicClientExchangePreAuthorizedCode(t *testing.T) {
	as := &publicAS{respond: writePublicTokens("DPoP")}
	c := newPublicClient(t, as, nil)
	tokens, err := c.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	if tokens.TokenType != "DPoP" || tokens.AccessToken.Reveal() != "access-1" || tokens.RefreshToken.Reveal() != "refresh-1" ||
		tokens.Issuer != testIssuer || !slices.Equal(tokens.Resource, []string{"https://issuer.example"}) {
		t.Fatalf("tokens = %+v", tokens)
	}
	refreshed, err := c.RefreshTokens(context.Background(), client.RefreshTokenRequest{Tokens: tokens})
	if err != nil || refreshed.AccessToken.Reveal() != "access-2" {
		t.Fatalf("RefreshTokens = %+v, %v", refreshed, err)
	}
	if err := c.RevokeToken(context.Background(), refreshed); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	for i, want := range []map[string]string{
		{"grant_type": client.PreAuthorizedCodeGrantType, "pre-authorized_code": "offer-code", "tx_code": "493536", "resource": "https://issuer.example"},
		{"grant_type": "refresh_token", "refresh_token": "refresh-1", "resource": "https://issuer.example"},
		{"token": "refresh-2", "token_type_hint": "refresh_token"},
	} {
		as.checkUnauthenticatedRequest(t, i, want, i < 2)
	}
}

// checkUnauthenticatedRequest checks request i, by order received,
// carried want's parameters, a DPoP proof exactly when wantProof, and
// no client authentication of any kind.
func (a *publicAS) checkUnauthenticatedRequest(t *testing.T, i int, want map[string]string, wantProof bool) {
	t.Helper()
	form, header := a.forms[i], a.headers[i]
	for name, value := range want {
		if form.Get(name) != value {
			t.Errorf("request %d: %s = %q, want %q", i, name, form.Get(name), value)
		}
	}
	for _, auth := range []string{"client_id", "client_assertion", "client_assertion_type"} {
		if _, ok := form[auth]; ok {
			t.Errorf("request %d carries %s", i, auth)
		}
	}
	if header.Get("OAuth-Client-Attestation") != "" || header.Get("Authorization") != "" {
		t.Errorf("request %d carries client authentication: %v", i, header)
	}
	if (header.Get("DPoP") != "") != wantProof {
		t.Errorf("request %d: DPoP proof sent = %v, want %v", i, header.Get("DPoP") != "", wantProof)
	}
}

// TestPublicClientBearerTokens: a Bearer access token is taken only
// under BearerTokensAccepted, which the result's TokenType reports; and
// an ID token, which nothing here can check, is refused either way.
func TestPublicClientBearerTokens(t *testing.T) {
	for _, tc := range []struct {
		bearer   client.BearerTokens
		response string
		wantType string // "" for refused
	}{
		{client.BearerTokensRefused, "Bearer", ""},
		{client.BearerTokensAccepted, "Bearer", "Bearer"},
		{client.BearerTokensAccepted, "dpop", "DPoP"},
		{client.BearerTokensAccepted, "mac", ""},
	} {
		t.Run(fmt.Sprint(tc.bearer, tc.response), func(t *testing.T) {
			as := &publicAS{respond: writePublicTokens(tc.response)}
			c := newPublicClient(t, as, func(cfg *client.PublicClientConfig, _ *client.PublicClientDependencies) { cfg.BearerTokens = tc.bearer })
			tokens, err := c.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest())
			if tc.wantType == "" {
				var clientErr *client.Error
				if !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidResponse {
					t.Fatalf("err = %v, want ErrorInvalidResponse", err)
				}
				return
			}
			if err != nil || tokens.TokenType != tc.wantType {
				t.Fatalf("tokens = %+v, %v; want TokenType %s", tokens, err, tc.wantType)
			}
		})
	}

	as := &publicAS{respond: func(w http.ResponseWriter, _ int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "token_type": "DPoP", "id_token": "x.y.z"})
	}}
	c := newPublicClient(t, as, nil)
	var clientErr *client.Error
	if _, err := c.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest()); !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidResponse {
		t.Fatalf("a response with an ID token: %v, want ErrorInvalidResponse", err)
	}
}

// TestPublicClientRefusesAnotherIssuersTokens: a TokenSet from another
// issuer, or without a refresh token, is refused before anything is
// sent; and RevokeToken without a revocation endpoint reports it.
func TestPublicClientRefusesAnotherIssuersTokens(t *testing.T) {
	as := &publicAS{respond: writePublicTokens("DPoP")}
	c := newPublicClient(t, as, func(cfg *client.PublicClientConfig, _ *client.PublicClientDependencies) {
		cfg.Endpoints.Revocation = fapi.URL{}
	})
	other := client.TokenSet{RefreshToken: fapi.NewSecret("r"), HasRefreshToken: true, Issuer: "https://other.example"}
	none := client.TokenSet{Issuer: testIssuer}
	for name, call := range map[string]func() error{
		"refresh another issuer's": func() error {
			_, err := c.RefreshTokens(context.Background(), client.RefreshTokenRequest{Tokens: other})
			return err
		},
		"refresh without a refresh token": func() error {
			_, err := c.RefreshTokens(context.Background(), client.RefreshTokenRequest{Tokens: none})
			return err
		},
	} {
		var clientErr *client.Error
		if err := call(); !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidRequest {
			t.Errorf("%s: %v, want ErrorInvalidRequest", name, err)
		}
	}
	var clientErr *client.Error
	if err := c.RevokeToken(context.Background(), other); !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorRevocationNotSupported {
		t.Errorf("RevokeToken with no endpoint: %v, want ErrorRevocationNotSupported", err)
	}
	if len(as.forms) != 0 {
		t.Errorf("%d requests sent", len(as.forms))
	}
}

// TestPublicClientChallenges: a DPoP nonce challenge is retried once
// with the nonce; an attestation challenge, which a client that
// authenticates no one can't answer, isn't retried.
func TestPublicClientChallenges(t *testing.T) {
	for _, tc := range []struct {
		challenge    string
		wantRequests int
		wantOK       bool
	}{{"use_dpop_nonce", 2, true}, {"use_attestation_challenge", 1, false}} {
		t.Run(tc.challenge, func(t *testing.T) {
			as := &publicAS{respond: func(w http.ResponseWriter, n int) {
				if n == 1 {
					w.Header().Set("DPoP-Nonce", "server-nonce")
					w.Header().Set("OAuth-Client-Attestation-Challenge", "challenge")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": tc.challenge})
					return
				}
				writePublicTokens("DPoP")(w, n)
			}}
			c := newPublicClient(t, as, nil)
			_, err := c.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest())
			if (err == nil) != tc.wantOK || len(as.forms) != tc.wantRequests {
				t.Fatalf("err = %v after %d requests; want ok %v after %d", err, len(as.forms), tc.wantOK, tc.wantRequests)
			}
			if tc.wantOK && proofNonce(t, as.headers[1].Get("DPoP")) != "server-nonce" {
				t.Errorf("the retry's proof doesn't carry the server's nonce")
			}
		})
	}
}

// TestNewPublicClientRefusesIncompleteConfigs: each required choice is
// required, and an algorithm a DPoP proof mustn't use is refused.
func TestNewPublicClientRefusesIncompleteConfigs(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	for name, tc := range map[string]struct {
		tweak func(*client.PublicClientConfig, *client.PublicClientDependencies)
		want  string
	}{
		"no issuer":         {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.Issuer = fapi.URL{} }, "PublicClientConfig.Issuer"},
		"no token endpoint": {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.Endpoints.Token = fapi.URL{} }, "PublicClientConfig.Endpoints.Token"},
		"no DPoP algorithm": {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.Algorithms.DPoP = 0 }, "PublicClientConfig.Algorithms.DPoP"},
		"no Bearer choice":  {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.BearerTokens = 0 }, "PublicClientConfig.BearerTokens"},
		"no HTTP timeout":   {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.Limits.HTTPTimeout = 0 }, "PublicClientConfig.Limits.HTTPTimeout"},
		"no assurance":      {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.Assurance = 0 }, "PublicClientConfig.Assurance"},
		"an extension alg":  {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) { c.Algorithms.DPoP = fapi.ES384 }, "PublicClientConfig.Algorithms.DPoP is ES384, which FAPI 2.0 Security Profile §5.4.1 doesn't list"},
		"ML-DSA": {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) {
			c.Algorithms.DPoP, c.ExtensionAlgorithms = fapi.MLDSA65, true
		}, "PublicClientConfig.Algorithms.DPoP is ML-DSA-65, which this module accepts for client assertions, request objects and ID tokens only"},
		"no keys":     {func(_ *client.PublicClientConfig, d *client.PublicClientDependencies) { d.Keys = nil }, "PublicClientDependencies.Keys"},
		"no DPoP key": {func(_ *client.PublicClientConfig, d *client.PublicClientDependencies) { d.Keys = newFakeKeyManager(t) }, "PublicClientDependencies.Keys"},
		"no clock":    {func(_ *client.PublicClientConfig, d *client.PublicClientDependencies) { d.Clock = nil }, "PublicClientDependencies.Clock"},
		"a typed-nil cache": {func(_ *client.PublicClientConfig, d *client.PublicClientDependencies) {
			d.DPoPNonceCache = (*client.InMemoryDPoPNonceCache)(nil)
		}, "PublicClientDependencies.DPoPNonceCache"},
		"production, no hardening": {func(c *client.PublicClientConfig, _ *client.PublicClientDependencies) {
			c.Assurance = client.AssuranceProduction
			c.Endpoints.Token, c.Endpoints.Revocation = mustParseEndpointURL(t, testIssuer+"/token"), fapi.URL{}
		}, "PublicClientDependencies.HTTP"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, deps := publicClientSetup(t, ts)
			tc.tweak(&cfg, &deps)
			if _, err := client.NewPublicClient(cfg, deps); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewPublicClient = %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

// productionPublicClientSetup is a PublicClient configuration
// AssuranceProduction accepts: https URLs, RecommendedLimits, durable
// key custody, fapihttp.NewHTTPClient's transport, SystemClock and
// crypto/rand.Reader.
func productionPublicClientSetup(t *testing.T) (client.PublicClientConfig, client.PublicClientDependencies) {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	cfg := client.PublicClientConfig{
		Issuer: issuer,
		Endpoints: client.Endpoints{
			Token:      mustParseEndpointURL(t, testIssuer+"/token"),
			Revocation: mustParseEndpointURL(t, testIssuer+"/revoke"),
		},
		Algorithms:   client.Algorithms{DPoP: fapi.ES256},
		BearerTokens: client.BearerTokensRefused,
		Limits:       client.RecommendedLimits(),
		Assurance:    client.AssuranceProduction,
	}
	deps := client.PublicClientDependencies{
		Keys:   newFakeKeyManager(t, keys.DPoPProofSigning),
		HTTP:   hardenedHTTPClient(t, fapihttp.RecommendedTransportConfig()),
		Clock:  client.SystemClock{},
		Random: rand.Reader,
	}
	return cfg, deps
}

// TestNewPublicClientReadsOnlyItsOwnEndpointsAndAlgorithms: the config
// takes the same Endpoints and Algorithms a Client does, and reads the
// token and revocation endpoints and the DPoP algorithm. Whatever else
// they hold is ignored, even under production, so a discovered server's
// Endpoints can be passed whole: an authorization endpoint production
// would refuse, and a client authentication algorithm that would need
// ExtensionAlgorithms, change nothing.
func TestNewPublicClientReadsOnlyItsOwnEndpointsAndAlgorithms(t *testing.T) {
	cfg, deps := productionPublicClientSetup(t)
	loopback, err := fapi.ParseEndpointURL("http://localhost:8080/authorize", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Endpoints.Authorization, cfg.Endpoints.PushedAuthorizationRequest, cfg.Endpoints.UserInfo = loopback, loopback, loopback
	cfg.Algorithms.ClientAuthentication, cfg.Algorithms.RequestObject = fapi.ES384, fapi.MLDSA65
	if _, err := client.NewPublicClient(cfg, deps); err != nil {
		t.Fatalf("NewPublicClient with endpoints and algorithms it doesn't use: %v", err)
	}
	// Its own are still checked.
	cfg.Endpoints.Token = loopback
	if _, err := client.NewPublicClient(cfg, deps); err == nil || !strings.Contains(err.Error(), "PublicClientConfig.Endpoints.Token") {
		t.Errorf("NewPublicClient with a loopback token endpoint under production = %v, want it refused by name", err)
	}
}

// TestNewPublicClientRefusesLoopbackHTTPUnderProduction: under
// AssuranceProduction an issuer, token endpoint or revocation endpoint
// parsed with fapi.AllowLoopbackHTTP is refused by name, as New refuses
// a Client's, rather than failing at the first request, where the
// hardened transport won't dial it. AssuranceDevelopment accepts them.
func TestNewPublicClientRefusesLoopbackHTTPUnderProduction(t *testing.T) {
	issuer, err := fapi.ParseIssuerURL("http://127.0.0.1:9999", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatal(err)
	}
	endpoint := mustLoopbackEndpoint(t, "http://127.0.0.1:9999/ep")
	for name, mutate := range map[string]func(*client.PublicClientConfig){
		"PublicClientConfig.Issuer":               func(c *client.PublicClientConfig) { c.Issuer = issuer },
		"PublicClientConfig.Endpoints.Token":      func(c *client.PublicClientConfig) { c.Endpoints.Token = endpoint },
		"PublicClientConfig.Endpoints.Revocation": func(c *client.PublicClientConfig) { c.Endpoints.Revocation = endpoint },
	} {
		t.Run(name, func(t *testing.T) {
			cfg, deps := productionPublicClientSetup(t)
			mutate(&cfg)
			_, err := client.NewPublicClient(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), "client: "+name+" was parsed with fapi.AllowLoopbackHTTP") {
				t.Fatalf("NewPublicClient(production, loopback %s) = %v, want it refused by name", name, err)
			}
		})
	}
	t.Run("development accepts loopback", func(t *testing.T) {
		cfg, deps := productionPublicClientSetup(t)
		cfg.Assurance = client.AssuranceDevelopment
		cfg.Issuer, cfg.Endpoints.Token, cfg.Endpoints.Revocation = issuer, endpoint, endpoint
		if _, err := client.NewPublicClient(cfg, deps); err != nil {
			t.Fatalf("NewPublicClient(development, loopback): %v", err)
		}
	})
}

// TestNewPublicClientRefusesAnIssuerWithAQuery: RFC 8414 §2 gives an
// issuer no query, and fapi.ParseIssuerURL and New refuse one. A
// PublicClient's, parsed as an endpoint, is refused under either
// assurance level, rather than becoming the TokenSet.Issuer its tokens
// are checked against.
func TestNewPublicClientRefusesAnIssuerWithAQuery(t *testing.T) {
	for name, level := range map[string]client.AssuranceLevel{
		"development": client.AssuranceDevelopment, "production": client.AssuranceProduction,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, deps := productionPublicClientSetup(t)
			cfg.Assurance = level
			cfg.Issuer = mustParseEndpointURL(t, testIssuer+"/?tenant=1")
			_, err := client.NewPublicClient(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), "PublicClientConfig.Issuer must not contain a query (RFC 8414 §2)") {
				t.Fatalf("NewPublicClient(%s, issuer with a query) = %v, want it refused", name, err)
			}
		})
	}
}

// TestNewPublicClientChecksMaxClockSkew: Limits.MaxClockSkew keeps to
// New's bounds: never negative, and from 10 to 60 seconds under
// AssuranceProduction (FAPI 2.0 §5.3.2.1), refused as a limit before
// the clock is compared with it.
func TestNewPublicClientChecksMaxClockSkew(t *testing.T) {
	const (
		negative = "PublicClientConfig.Limits.MaxClockSkew must not be negative"
		window   = "PublicClientConfig.Limits.MaxClockSkew must be between 10s and 1m0s under AssuranceProduction"
	)
	for _, tc := range []struct {
		name      string
		assurance client.AssuranceLevel
		skew      time.Duration
		want      string // empty when accepted
	}{
		{"production 10s", client.AssuranceProduction, 10 * time.Second, ""},
		{"production 60s", client.AssuranceProduction, time.Minute, ""},
		{"production 0", client.AssuranceProduction, 0, window},
		{"production 9s", client.AssuranceProduction, 9 * time.Second, window},
		{"production 61s", client.AssuranceProduction, 61 * time.Second, window},
		{"production 10m", client.AssuranceProduction, 10 * time.Minute, window},
		{"production -1s", client.AssuranceProduction, -time.Second, negative},
		{"development 0", client.AssuranceDevelopment, 0, ""},
		{"development 10m", client.AssuranceDevelopment, 10 * time.Minute, ""},
		{"development -1s", client.AssuranceDevelopment, -time.Second, negative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, deps := productionPublicClientSetup(t)
			cfg.Assurance, cfg.Limits.MaxClockSkew = tc.assurance, tc.skew
			_, err := client.NewPublicClient(cfg, deps)
			if tc.want == "" && err != nil {
				t.Fatalf("NewPublicClient = %v, want it accepted", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("NewPublicClient = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestNewPublicClientAcceptsAWalletConfiguration: the configuration a
// wallet builds from the authorization server metadata it discovered,
// an https issuer and token endpoint, with only the limits a
// PublicClient uses, is accepted at either assurance level.
func TestNewPublicClientAcceptsAWalletConfiguration(t *testing.T) {
	for name, level := range map[string]client.AssuranceLevel{
		"development": client.AssuranceDevelopment, "production": client.AssuranceProduction,
	} {
		t.Run(name, func(t *testing.T) {
			issuer, err := fapi.ParseIssuerURL(testIssuer)
			if err != nil {
				t.Fatal(err)
			}
			_, deps := productionPublicClientSetup(t)
			cfg := client.PublicClientConfig{
				Issuer:       issuer,
				Endpoints:    client.Endpoints{Token: mustParseEndpointURL(t, testIssuer+"/token")},
				Algorithms:   client.Algorithms{DPoP: fapi.ES256},
				BearerTokens: client.BearerTokensRefused,
				Limits: client.Limits{
					MaxClockSkew: 10 * time.Second, HTTPTimeout: 30 * time.Second, MaxHTTPResponseBytes: 1 << 20,
				},
				Assurance: level,
			}
			if _, err := client.NewPublicClient(cfg, deps); err != nil {
				t.Fatalf("NewPublicClient(%s): %v", name, err)
			}
		})
	}
}

// preAuthorizedCodeAS serves only the pre-authorized code grant, its
// refresh and revocation, each token request's DPoP proof checked by
// verifier, and records what it bound, challenged and revoked.
type preAuthorizedCodeAS struct {
	t        *testing.T
	verifier *server.TokenRequestDPoPVerifier

	mu              sync.Mutex
	bound           map[string]string // refresh token → the DPoP key's thumbprint
	revoked         []string
	nonceChallenges int
	issued          int
}

// newPreAuthorizedCodeAS is a preAuthorizedCodeAS requiring DPoP nonces,
// and a PublicClient's configuration for it.
func newPreAuthorizedCodeAS(t *testing.T) (*preAuthorizedCodeAS, client.PublicClientConfig, client.PublicClientDependencies) {
	t.Helper()
	as := &preAuthorizedCodeAS{t: t, bound: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", as.token)
	mux.HandleFunc("/revoke", as.revoke)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	cfg, deps := publicClientSetup(t, ts)
	var err error
	as.verifier, err = server.NewTokenRequestDPoPVerifier(server.TokenRequestDPoPConfig{
		Limits:        server.TokenRequestDPoPLimits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second, DPoPNonceLifetime: 5 * time.Minute},
		TokenEndpoint: cfg.Endpoints.Token, Assurance: server.AssuranceDevelopment,
	}, server.TokenRequestDPoPDependencies{
		Replay: memstore.NewReplayStore(), Nonces: memstore.NewNonceStore(), Clock: server.SystemClock{}, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("NewTokenRequestDPoPVerifier: %v", err)
	}
	return as, cfg, deps
}

func (a *preAuthorizedCodeAS) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		writeTokenError(w, "invalid_request")
		return
	}
	binding, err := a.verifier.Verify(r.Context(), req)
	if err != nil {
		a.refuseProof(w, err)
		return
	}
	params, err := req.Parameters()
	if err != nil {
		writeTokenError(w, "invalid_request")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch req.GrantType() {
	case client.PreAuthorizedCodeGrantType:
		if params["pre-authorized_code"] != "offer-code" || params["tx_code"] != "493536" {
			writeTokenError(w, "invalid_grant")
			return
		}
	case "refresh_token":
		if a.bound[params["refresh_token"]] != binding.Thumbprint {
			writeTokenError(w, "invalid_grant")
			return
		}
	default:
		writeTokenError(w, "unsupported_grant_type")
		return
	}
	a.issued++
	refresh := fmt.Sprintf("refresh-%d", a.issued)
	a.bound[refresh] = binding.Thumbprint
	w.Header().Set("DPoP-Nonce", binding.NextDPoPNonce)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": fmt.Sprintf("access-%d", a.issued), "token_type": "DPoP", "expires_in": 300, "refresh_token": refresh,
	})
}

// refuseProof answers a token request whose proof the verifier refused
// with err, counting the nonce challenges.
func (a *preAuthorizedCodeAS) refuseProof(w http.ResponseWriter, err error) {
	var srvErr *server.Error
	if !errors.As(err, &srvErr) {
		a.t.Errorf("Verify: %v", err)
		return
	}
	if srvErr.Code() == server.ErrorUseDPoPNonce {
		a.mu.Lock()
		a.nonceChallenges++
		a.mu.Unlock()
	}
	srvErr.WriteJSON(w)
}

func (a *preAuthorizedCodeAS) revoke(_ http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Error(err)
	}
	a.mu.Lock()
	a.revoked = append(a.revoked, r.PostForm.Get("token"))
	a.mu.Unlock()
}

// writeTokenError answers a token request with a 400 of the OAuth error
// code.
func writeTokenError(w http.ResponseWriter, code string) {
	server.NewError(server.ErrorCode(code), http.StatusBadRequest, "").WriteJSON(w)
}

// TestPublicClientAgainstATokenRequestDPoPVerifier runs a PublicClient
// against a token endpoint serving only the pre-authorized code grant,
// as a Credential Issuer that is its own authorization server for it
// does: server.TokenRequestDPoPVerifier checks each proof, with DPoP
// nonces required (RFC 9449 §8), and the refresh token is bound to the
// proof's key (§5). A wrong transaction code is refused, the code is
// redeemed after the nonce challenge, the tokens refresh with the same
// key and not with another, and the refresh token is revoked.
func TestPublicClientAgainstATokenRequestDPoPVerifier(t *testing.T) {
	as, cfg, deps := newPreAuthorizedCodeAS(t)
	c, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	ctx := context.Background()

	wrong := preAuthorizedRequest()
	wrong.TxCode = fapi.NewSecret("000000")
	var clientErr *client.Error
	_, err = c.ExchangePreAuthorizedCode(ctx, wrong)
	if resp, ok := serverResponse(err, &clientErr); !ok || resp.Code != "invalid_grant" || resp.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("a wrong transaction code: %v, want invalid_grant", err)
	}

	tokens, err := c.ExchangePreAuthorizedCode(ctx, preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	refreshed, err := c.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	if err != nil || refreshed.RefreshToken.Reveal() == tokens.RefreshToken.Reveal() {
		t.Fatalf("RefreshTokens = %+v, %v", refreshed, err)
	}

	// Another key can't refresh them: the refresh token is bound to the
	// one that obtained it.
	otherDeps := deps
	otherDeps.Keys = newFakeKeyManager(t, keys.DPoPProofSigning)
	other, err := client.NewPublicClient(cfg, otherDeps)
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: refreshed})
	if resp, ok := serverResponse(err, &clientErr); !ok || resp.Code != "invalid_grant" {
		t.Fatalf("refreshing with another DPoP key: %v, want invalid_grant", err)
	}

	if err := c.RevokeToken(ctx, refreshed); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if !slices.Equal(as.revoked, []string{refreshed.RefreshToken.Reveal()}) {
		t.Fatalf("revoked = %q", as.revoked)
	}
	// Challenged: the first redemption, and the other client's refresh,
	// from a cache of its own; not the second redemption, which keeps
	// the nonce across the first's invalid_grant (RFC 9449 §8.2), nor
	// the refresh, which presents the nonce the redemption's response
	// carried.
	if as.nonceChallenges != 2 {
		t.Fatalf("nonce challenges = %d, want 2", as.nonceChallenges)
	}
}

func serverResponse(err error, target **client.Error) (client.ServerErrorResponse, bool) {
	if !errors.As(err, target) {
		return client.ServerErrorResponse{}, false
	}
	return (*target).ServerResponse()
}
