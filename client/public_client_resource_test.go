package client_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// credentialIssuer is a Credential Endpoint behind a resource.Verifier
// that requires DPoP nonces (RFC 9449 §9), recording each request's
// Authorization header and proof and counting its nonce challenges.
type credentialIssuer struct {
	ts             *httptest.Server
	mu             sync.Mutex
	authorizations []string
	proofs         []string
	challenges     int
}

func newCredentialIssuer(t *testing.T, issuerKey *ecdsa.PrivateKey) *credentialIssuer {
	t.Helper()
	ci := &credentialIssuer{}
	var verifier *resource.Verifier
	ci.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz, err := verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
		ci.mu.Lock()
		defer ci.mu.Unlock()
		ci.authorizations = append(ci.authorizations, r.Header.Get("Authorization"))
		ci.proofs = append(ci.proofs, r.Header.Get("DPoP"))
		var resErr *resource.Error
		if errors.As(err, &resErr) && resErr.Code() == resource.ErrorUseDPoPNonce {
			ci.challenges++
		}
		if err != nil {
			resource.WriteError(w, err)
			return
		}
		authz.SetDPoPNonce(w.Header())
		_, _ = io.WriteString(w, "credential")
	}))
	t.Cleanup(ci.ts.Close)

	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := fapi.ParseEndpointURL(ci.ts.URL, fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatal(err)
	}
	accessTokens, err := resource.NewJWTAccessTokens(&fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.AccessTokenVerification: issuerKey.Public(),
	}}, issuer, testIssuer, fapi.ES256, 5*time.Minute, 8)
	if err != nil {
		t.Fatalf("NewJWTAccessTokens: %v", err)
	}
	verifier, err = resource.NewVerifier(resource.Config{
		Limits:       resource.Limits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second, DPoPNonceLifetime: 5 * time.Minute},
		ResourceURLs: []fapi.URL{origin},
		Assurance:    resource.AssuranceDevelopment,
	}, resource.Dependencies{
		AccessTokens: accessTokens, Replay: memstore.NewReplayStore(), Revocation: resource.NoRevocation{},
		Clock: resource.SystemClock{}, Nonces: memstore.NewNonceStore(), Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return ci
}

// boundTokenAS is a token endpoint that checks each proof with a
// server.TokenRequestDPoPVerifier and issues a JWT access token bound to
// its key, recording each key's thumbprint.
func boundTokenAS(t *testing.T, issuerKey *ecdsa.PrivateKey, thumbprints *[]string) (client.PublicClientConfig, client.PublicClientDependencies) {
	t.Helper()
	var verifier *server.TokenRequestDPoPVerifier
	var mu sync.Mutex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := server.TokenEndpointRequestFromHTTP(r)
		if err != nil {
			t.Errorf("TokenEndpointRequestFromHTTP: %v", err)
			return
		}
		binding, err := verifier.Verify(r.Context(), req)
		if err != nil {
			t.Errorf("Verify: %v", err)
			return
		}
		mu.Lock()
		*thumbprints = append(*thumbprints, binding.Thumbprint)
		mu.Unlock()
		accessToken, _, err := token.IssueAccessToken(token.AccessTokenParams{
			Signer: issuerKey, Algorithm: fapi.ES256, KeyID: "as-kid",
			Issuer: testIssuer, Subject: "holder", Audience: testIssuer, ClientID: "anonymous-wallet",
			Confirmation: &token.Confirmation{JKT: binding.Thumbprint},
			Now:          time.Now(), Lifetime: 5 * time.Minute, Random: rand.Reader,
		})
		if err != nil {
			t.Errorf("IssueAccessToken: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": accessToken, "token_type": "DPoP", "expires_in": 300})
	}))
	t.Cleanup(ts.Close)
	cfg, deps := publicClientSetup(t, ts)
	var err error
	verifier, err = server.NewTokenRequestDPoPVerifier(server.TokenRequestDPoPConfig{
		Limits:        server.TokenRequestDPoPLimits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second},
		TokenEndpoint: cfg.Endpoints.Token, Assurance: server.AssuranceDevelopment,
	}, server.TokenRequestDPoPDependencies{Replay: memstore.NewReplayStore(), Clock: server.SystemClock{}})
	if err != nil {
		t.Fatalf("NewTokenRequestDPoPVerifier: %v", err)
	}
	return cfg, deps
}

// TestPublicClientProtectedResource: a PublicClient's DPoP-bound access
// token, presented with ProtectedResource, passes a resource.Verifier
// requiring nonces. Do answers the 401 use_dpop_nonce challenge once,
// each proof carries "ath" for the token and the key the token request's
// proof was made with, and a second Do presents the cached nonce with no
// challenge. Another issuer's token set is refused before anything is
// sent.
func TestPublicClientProtectedResource(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ci := newCredentialIssuer(t, issuerKey)
	var tokenThumbprints []string
	cfg, deps := boundTokenAS(t, issuerKey, &tokenThumbprints)
	c, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	ctx := context.Background()
	tokens, err := c.ExchangePreAuthorizedCode(ctx, preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}

	rc := c.ProtectedResource(tokens)
	for i := range 2 {
		ci.requireCredential(t, rc, i)
	}
	// The first Do: a challenge and its retry; the second: one request,
	// with the nonce the challenge carried.
	if ci.challenges != 1 || len(ci.proofs) != 3 {
		t.Fatalf("%d requests with %d nonce challenges, want 3 with 1", len(ci.proofs), ci.challenges)
	}
	if proofNonce(t, ci.proofs[0]) != "" || proofNonce(t, ci.proofs[1]) == "" || proofNonce(t, ci.proofs[2]) != proofNonce(t, ci.proofs[1]) {
		t.Errorf("proof nonces = %q, %q, %q; want none, then the challenge's twice",
			proofNonce(t, ci.proofs[0]), proofNonce(t, ci.proofs[1]), proofNonce(t, ci.proofs[2]))
	}
	ci.checkTokenPresented(t, tokens.AccessToken.Reveal(), tokenThumbprints)

	other := tokens
	other.Issuer = "https://other.example"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ci.ts.URL+"/credential", nil)
	if err != nil {
		t.Fatal(err)
	}
	var clientErr *client.Error
	if _, err := c.ProtectedResource(other).Do(ctx, req); !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidRequest {
		t.Fatalf("another issuer's token set: %v, want ErrorInvalidRequest", err)
	}
	if len(ci.proofs) != 3 {
		t.Fatalf("another issuer's token set was sent")
	}
}

// requireCredential requests a credential from ci with rc and fails
// unless it is issued; i numbers the request in failure messages.
func (ci *credentialIssuer) requireCredential(t *testing.T, rc *client.ResourceClient, i int) {
	t.Helper()
	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ci.ts.URL+"/credential", strings.NewReader(`{"credential_configuration_id":"pid"}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := rc.Do(ctx, req)
	if err != nil {
		t.Fatalf("Do %d: %v", i, err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "credential" {
		t.Fatalf("Do %d: %d %q, want 200 credential", i, res.StatusCode, body)
	}
}

// checkTokenPresented checks every request ci saw presented accessToken
// under the DPoP scheme, with a proof carrying its hash and made with the
// key of the token request's one proof, whose thumbprint
// tokenThumbprints holds.
func (ci *credentialIssuer) checkTokenPresented(t *testing.T, accessToken string, tokenThumbprints []string) {
	t.Helper()
	for i, proof := range ci.proofs {
		if want := "DPoP " + accessToken; ci.authorizations[i] != want {
			t.Errorf("request %d: Authorization = %q, want %q", i, ci.authorizations[i], want)
		}
		if ath := dpopProofClaims(t, proof)["ath"]; ath != expectedATH(accessToken) {
			t.Errorf("proof %d: ath = %v, want the access token's hash", i, ath)
		}
		if got := proofThumbprint(t, proof); len(tokenThumbprints) != 1 || got != tokenThumbprints[0] {
			t.Errorf("proof %d: key thumbprint %s, want the token request's %v", i, got, tokenThumbprints)
		}
	}
}

// proofThumbprint is the RFC 7638 thumbprint of a DPoP proof's jwk.
func proofThumbprint(t *testing.T, proof string) string {
	t.Helper()
	compact, err := jose.ParseCompact(proof)
	if err != nil || compact.Header.JWK == nil {
		t.Fatalf("parse DPoP proof: %v", err)
	}
	thumbprint, err := compact.Header.JWK.Thumbprint()
	if err != nil {
		t.Fatalf("DPoP proof jwk thumbprint: %v", err)
	}
	return thumbprint.String()
}

// TestPublicClientProtectedResourceBearer: under BearerTokensAccepted a
// Bearer token set is sent as "Authorization: Bearer" with no DPoP
// proof, to any path; a nonce challenge isn't answered, and UseDPoPNonce
// does nothing. A token set with no TokenType goes with a DPoP proof.
// Under BearerTokensRefused a Bearer token set, in any casing, is
// refused before anything is sent.
func TestPublicClientProtectedResourceBearer(t *testing.T) {
	var (
		mu      sync.Mutex
		headers []http.Header
		paths   []string
	)
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers = append(headers, r.Header.Clone())
		paths = append(paths, r.URL.EscapedPath())
		mu.Unlock()
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		w.Header().Set("DPoP-Nonce", "rs-nonce")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(rs.Close)
	ctx := context.Background()
	newRequest := func(path string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rs.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}

	as := &publicAS{respond: writePublicTokens("Bearer")}
	c := newPublicClient(t, as, func(cfg *client.PublicClientConfig, _ *client.PublicClientDependencies) {
		cfg.BearerTokens = client.BearerTokensAccepted
	})
	tokens, err := c.ExchangePreAuthorizedCode(ctx, preAuthorizedRequest())
	if err != nil || tokens.TokenType != "Bearer" {
		t.Fatalf("ExchangePreAuthorizedCode = %+v, %v; want a Bearer token set", tokens, err)
	}
	bearer := c.ProtectedResource(tokens)
	bearer.UseDPoPNonce(ctx, newRequest("/").URL, "planted")
	res, err := bearer.Do(ctx, newRequest("/a/../credential"))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || len(headers) != 1 {
		t.Fatalf("status %d after %d requests, want the challenge itself after 1", res.StatusCode, len(headers))
	}
	if got := headers[0].Get("Authorization"); got != "Bearer access-1" {
		t.Errorf("Authorization = %q, want Bearer access-1", got)
	}
	if headers[0].Get("DPoP") != "" {
		t.Errorf("a Bearer request carries a DPoP proof")
	}
	if paths[0] != "/a/../credential" {
		t.Errorf("path sent = %q, want it as written", paths[0])
	}

	// A token set built by hand, with no TokenType or Issuer, goes with
	// a DPoP proof; and UseDPoPNonce above cached nothing, so its first
	// proof to the same origin carries no nonce.
	handBuilt := client.TokenSet{AccessToken: tokens.AccessToken}
	res, err = c.ProtectedResource(handBuilt).Do(ctx, newRequest("/credential"))
	if err != nil {
		t.Fatalf("Do with a hand-built token set: %v", err)
	}
	_ = res.Body.Close()
	if len(headers) != 3 || headers[1].Get("Authorization") != "DPoP access-1" {
		t.Fatalf("a hand-built token set: %d requests, Authorization %q; want a challenge and retry with DPoP", len(headers), headers[1].Get("Authorization"))
	}
	if nonce := proofNonce(t, headers[1].Get("DPoP")); nonce != "" {
		t.Errorf("first DPoP proof nonce = %q, want none: UseDPoPNonce on a Bearer ResourceClient cached it", nonce)
	}

	refusing := newPublicClient(t, &publicAS{respond: writePublicTokens("DPoP")}, nil)
	for _, tokenType := range []string{"Bearer", "bearer"} {
		refused := tokens
		refused.TokenType = tokenType
		var clientErr *client.Error
		if _, err := refusing.ProtectedResource(refused).Do(ctx, newRequest("/credential")); !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidRequest {
			t.Errorf("TokenType %q under BearerTokensRefused: %v, want ErrorInvalidRequest", tokenType, err)
		}
	}
	if len(headers) != 3 {
		t.Errorf("a refused Bearer token set was sent")
	}
}
