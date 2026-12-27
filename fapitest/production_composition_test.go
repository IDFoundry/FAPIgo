package fapitest_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/fapitest"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
)

// TestProductionComposition runs the authorization server, client and
// resource server all under AssuranceProduction over real HTTPS, on
// declared stores and keys: PAR answered with a DPoP nonce challenge,
// the code exchange, a protected resource call the production
// serverresource verifier challenges for a nonce of its own and then
// accepts, a refresh, a revocation, and the resource server refusing
// the revoked grant's access tokens.
func TestProductionComposition(t *testing.T) {
	audit := &recordingAudit{}
	serverNonces, resourceNonces := newCountingNonces(), newCountingNonces()
	h := fapitest.New(t, fapitest.Config{
		Profile:        server.ProfileFAPISecurity,
		PrivateNetwork: true,
		DPoPNonces:     true,
		GrantID:        "grant-1",
		Server:         productionServer(audit, serverNonces),
		Client:         productionClient,
		ResourceVerifier: func(opts *serverresource.Options) {
			opts.Nonces = resourceNonces
		},
	})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, offlineScope)
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	// The client held no nonce, so its first PAR was challenged for one
	// and the retry presented it.
	if serverNonces.issued.Load() == 0 || serverNonces.found.Load() == 0 {
		t.Errorf("the server's nonce store issued %d and found %d nonces, want PAR's challenge issuing one and the retry presenting it", serverNonces.issued.Load(), serverNonces.found.Load())
	}
	if !tokens.HasRefreshToken {
		t.Fatal("the code exchange issued no refresh token")
	}

	checkResourceNonceChallenge(ctx, t, h, tokens)
	resourceStatus(ctx, t, h, tokens, http.StatusOK)
	if resourceNonces.issued.Load() == 0 || resourceNonces.found.Load() == 0 {
		t.Errorf("the resource verifier's nonce store issued %d and found %d nonces, want its challenge issuing one and the retry presenting it", resourceNonces.issued.Load(), resourceNonces.found.Load())
	}

	refreshed, err := h.Client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	if err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}
	resourceStatus(ctx, t, h, refreshed, http.StatusOK)

	if err := h.Client.RevokeToken(ctx, refreshed); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	resourceStatus(ctx, t, h, refreshed, http.StatusUnauthorized)
	resourceStatus(ctx, t, h, tokens, http.StatusUnauthorized)
	_, err = h.Client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: refreshed})
	var cerr *client.Error
	if !errors.As(err, &cerr) {
		t.Fatalf("RefreshTokens after revocation: %v, want a *client.Error", err)
	}
	if resp, ok := cerr.ServerResponse(); !ok || resp.Code != "invalid_grant" {
		t.Errorf("RefreshTokens after revocation: ServerResponse() = %+v, %v; want invalid_grant", resp, ok)
	}

	for _, typ := range []server.AuditEventType{server.AuditEventExchangeAuthorizationCode, server.AuditEventRefreshAccessToken, server.AuditEventRevokeToken} {
		if !audit.succeeded(typ) {
			t.Errorf("no successful %v audit event", typ)
		}
	}
}

// resourceStatus calls the harness's UserInfo endpoint with tokens'
// access token through the client's ResourceClient, which answers a
// nonce challenge, and checks it answers want: with the token's subject
// on success, and a DPoP invalid_token challenge on a refusal.
func resourceStatus(ctx context.Context, t *testing.T, h *fapitest.Harness, tokens client.TokenSet, want int) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ServerURL()+"/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.Client.ProtectedResource(tokens).Do(ctx, req)
	if err != nil {
		t.Fatalf("ProtectedResource Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Fatalf("UserInfo: %d %s (WWW-Authenticate %q), want %d", res.StatusCode, body, res.Header.Get("WWW-Authenticate"), want)
	}
	if want != http.StatusOK {
		if challenge := res.Header.Get("WWW-Authenticate"); !strings.HasPrefix(challenge, "DPoP ") || !strings.Contains(challenge, `error="invalid_token"`) {
			t.Errorf("UserInfo refusal: WWW-Authenticate %q, want a DPoP invalid_token challenge", challenge)
		}
		return
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(body, &claims); err != nil || claims.Sub != fapitest.Subject {
		t.Errorf("UserInfo body %s (%v), want sub %q", body, err, fapitest.Subject)
	}
}

// checkResourceNonceChallenge sends the harness's UserInfo endpoint a
// valid access token and DPoP proof without a nonce: the production
// verifier answers 401 use_dpop_nonce, with a nonce in DPoP-Nonce.
func checkResourceNonceChallenge(ctx context.Context, t *testing.T, h *fapitest.Harness, tokens client.TokenSet) {
	t.Helper()
	target, err := url.Parse(h.ServerURL() + "/userinfo")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := h.NewResourceRequestDPoPProof(ctx, http.MethodGet, target, tokens.AccessToken.Reveal())
	if err != nil {
		t.Fatalf("NewResourceRequestDPoPProof: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+tokens.AccessToken.Reveal())
	req.Header.Set("DPoP", proof)
	res, err := trustingClient(t, h).Do(req)
	if err != nil {
		t.Fatalf("GET /userinfo: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), `error="use_dpop_nonce"`) || res.Header.Get("DPoP-Nonce") == "" {
		t.Errorf("UserInfo without a nonce: %d, WWW-Authenticate %q, DPoP-Nonce %q; want 401 use_dpop_nonce with a nonce", res.StatusCode, res.Header.Get("WWW-Authenticate"), res.Header.Get("DPoP-Nonce"))
	}
}

// trustingClient is a plain HTTP client trusting the harness's
// certificate, for requests made outside the client.
func trustingClient(t *testing.T, h *fapitest.Harness) *http.Client {
	t.Helper()
	tc := fapihttp.RecommendedTransportConfig()
	tc.RootCAs = h.RootCAs()
	tc.AllowedPrivateHosts = []string{harnessHost(t, h)}
	c, err := fapihttp.NewHTTPClient(tc)
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	return c
}

// harnessHost is the address the harness serves at.
func harnessHost(t *testing.T, h *fapitest.Harness) string {
	t.Helper()
	u, err := url.Parse(h.ServerURL())
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

// TestProductionJWKSIssuerKeySource covers a production client
// verifying ID tokens against keys a keys.JWKSIssuerKeySource fetches
// from the harness's private address, and what each fapihttp layer's
// AllowedPrivateHosts does. With the address on both the transport
// (TransportConfig) and the fetcher (Config), the source declares
// LiveFetchHardened, client.New accepts it under AssuranceProduction and
// the flow verifies its ID token. With it on only one layer the fetcher
// is still HardenedForProduction, as documented (AllowedPrivateHosts on
// either doesn't count against it), but the fetch is refused: by the
// fetcher's own check before any request when only the transport lists
// it, and by the transport's dialer when only the fetcher does.
func TestProductionJWKSIssuerKeySource(t *testing.T) {
	var (
		jwksURL fapi.URL
		fetcher *fapihttp.Fetcher
		source  *keys.JWKSIssuerKeySource
		// transport is the harness client's HTTP client:
		// fapihttp.NewHTTPClient's, its TransportConfig listing the address.
		transport *http.Client
	)
	serverHook := productionServer(&recordingAudit{}, nil)
	h := fapitest.New(t, fapitest.Config{
		Profile:        server.ProfileFAPISecurity,
		PrivateNetwork: true,
		Server: func(cfg *server.Config, deps *server.Dependencies) {
			serverHook(cfg, deps)
			jwksURL = cfg.Endpoints.JWKS
		},
		Client: func(cfg *client.Config, deps *client.Dependencies) {
			productionClient(cfg, deps)
			transport = deps.HTTP.(*http.Client)
			u := jwksURL.URL()
			fetcher, source = jwksSource(t, transport, []string{u.Hostname()}, jwksURL, cfg.Issuer)
			deps.IssuerKeys = source
		},
	})
	ctx := context.Background()
	host := harnessHost(t, h)

	if !fetcher.HardenedForProduction() || !source.KeySourceCapabilities().LiveFetchHardened {
		t.Fatalf("both layers listing the address: HardenedForProduction %v, LiveFetchHardened %v; want both true", fetcher.HardenedForProduction(), source.KeySourceCapabilities().LiveFetchHardened)
	}
	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow with fetched issuer keys: %v", err)
	}
	if tokens.Subject != fapitest.Subject {
		t.Errorf("ID token subject %q, want %q", tokens.Subject, fapitest.Subject)
	}

	issuer, err := fapi.ParseIssuerURL(fapitest.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	keyRequest := keys.IssuerKeyRequest{Issuer: fapitest.Issuer, Purpose: keys.IDTokenVerification, Algorithm: fapi.ES256}

	// Only the transport lists the address: the fetcher refuses it before
	// making any request, so no *url.Error wraps the refusal.
	transportOnly, transportOnlySource := jwksSource(t, transport, nil, jwksURL, issuer)
	_, err = transportOnlySource.ResolveIssuerKeys(ctx, keyRequest)
	var urlErr *url.Error
	if !errors.Is(err, fapihttp.ErrSSRFBlocked) || errors.As(err, &urlErr) {
		t.Errorf("only the transport listing the address: %v, want fapihttp.ErrSSRFBlocked before any request", err)
	}
	if !transportOnly.HardenedForProduction() || !transportOnlySource.KeySourceCapabilities().LiveFetchHardened {
		t.Error("only the transport listing the address: the fetcher isn't HardenedForProduction, or its source not LiveFetchHardened")
	}

	// Only the fetcher lists the address: its check passes, and the
	// transport's dialer refuses the address.
	tc := fapihttp.RecommendedTransportConfig()
	tc.RootCAs = h.RootCAs()
	unlisted, err := fapihttp.NewHTTPClient(tc)
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	fetcherOnly, fetcherOnlySource := jwksSource(t, unlisted, []string{host}, jwksURL, issuer)
	_, err = fetcherOnlySource.ResolveIssuerKeys(ctx, keyRequest)
	if !errors.Is(err, fapihttp.ErrSSRFBlocked) || !errors.As(err, &urlErr) {
		t.Errorf("only the fetcher listing the address: %v, want fapihttp.ErrSSRFBlocked from the transport's dial", err)
	}
	if !fetcherOnly.HardenedForProduction() || !fetcherOnlySource.KeySourceCapabilities().LiveFetchHardened {
		t.Error("only the fetcher listing the address: the fetcher isn't HardenedForProduction, or its source not LiveFetchHardened")
	}

	// Both layers list it: the keys are fetched.
	tc.AllowedPrivateHosts = []string{host}
	listed, err := fapihttp.NewHTTPClient(tc)
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	_, bothSource := jwksSource(t, listed, []string{host}, jwksURL, issuer)
	set, err := bothSource.ResolveIssuerKeys(ctx, keyRequest)
	if err != nil || len(set.Keys) == 0 {
		t.Errorf("both layers listing the address: %d keys, %v; want the ID token key", len(set.Keys), err)
	}
}

// jwksSource builds a fetcher over transport, its Config listing
// allowed as AllowedPrivateHosts, and a JWKSIssuerKeySource for issuer
// over it fetching jwksURL.
func jwksSource(t *testing.T, transport *http.Client, allowed []string, jwksURL, issuer fapi.URL) (*fapihttp.Fetcher, *keys.JWKSIssuerKeySource) {
	t.Helper()
	fc := fapihttp.RecommendedFetcherConfig()
	fc.AllowedPrivateHosts = allowed
	fetcher, err := fapihttp.NewFetcher(transport, fc)
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	source, err := keys.NewJWKSIssuerKeySource(fetcher, issuer, jwksURL, time.Minute)
	if err != nil {
		t.Fatalf("keys.NewJWKSIssuerKeySource: %v", err)
	}
	return fetcher, source
}
