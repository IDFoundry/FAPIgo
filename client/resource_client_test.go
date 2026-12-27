package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

type (
	resourceConfig = client.ResourceClientConfig
	resourceDeps   = client.ResourceClientDependencies
)

// resourceClientSetup is what NewResourceClient takes to present a stored
// DPoP-bound token under AssuranceDevelopment.
func resourceClientSetup(t *testing.T) (resourceConfig, resourceDeps) {
	t.Helper()
	return resourceConfig{
		Algorithms: client.Algorithms{DPoP: fapi.ES256}, BearerTokens: client.BearerTokensRefused,
		Limits: client.RecommendedLimits(), Assurance: client.AssuranceDevelopment,
	}, resourceDeps{
		Keys: newFakeKeyManager(t, keys.DPoPProofSigning), HTTP: &http.Client{}, Clock: client.SystemClock{}, Random: rand.Reader,
	}
}

// productionResourceClientSetup is resourceClientSetup as
// AssuranceProduction accepts it.
func productionResourceClientSetup(t *testing.T) (resourceConfig, resourceDeps) {
	t.Helper()
	cfg, deps := resourceClientSetup(t)
	cfg.Assurance = client.AssuranceProduction
	deps.HTTP = hardenedHTTPClient(t, fapihttp.RecommendedTransportConfig())
	return cfg, deps
}

// storedToken is the token set of an application that kept only an access
// token and its type.
func storedToken(tokenType string) client.TokenSet {
	return client.TokenSet{AccessToken: fapi.NewSecret("stored-token"), TokenType: tokenType}
}

// signerKeys is a KeyManager signing DPoP proofs with key under alg.
func signerKeys(t *testing.T, alg fapi.SignatureAlgorithm, key keys.SignerHandle) keys.KeyManager {
	t.Helper()
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.DPoPProofSigning, Algorithm: alg, Signer: key}})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return manager
}

// TestNewResourceClientPresentsAStoredToken: a DPoP-bound access token,
// kept with nothing but its type and its DPoP key, passes a
// resource.Verifier that requires nonces. Each proof carries "ath" for the
// token and is made with the key its token request's proof was, a
// use_dpop_nonce challenge is answered once, and the next request presents
// the nonce it carried. The authorization server hears nothing more:
// NewResourceClient isn't told of one.
func TestNewResourceClientPresentsAStoredToken(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ci := newCredentialIssuer(t, issuerKey)
	var tokenThumbprints []string // one per request the authorization server gets
	publicCfg, publicDeps := boundTokenAS(t, issuerKey, &tokenThumbprints)
	p, err := client.NewPublicClient(publicCfg, publicDeps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	obtained, err := p.ExchangePreAuthorizedCode(context.Background(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}

	cfg, deps := resourceClientSetup(t)
	deps.Keys = publicDeps.Keys
	rc, err := client.NewResourceClient(cfg, deps, client.TokenSet{AccessToken: obtained.AccessToken, TokenType: obtained.TokenType})
	if err != nil {
		t.Fatalf("NewResourceClient: %v", err)
	}
	for i := range 2 {
		ci.requireCredential(t, rc, i)
	}
	if ci.challenges != 1 || len(ci.proofs) != 3 {
		t.Fatalf("%d requests with %d nonce challenges, want 3 with 1", len(ci.proofs), ci.challenges)
	}
	first, second, third := proofNonce(t, ci.proofs[0]), proofNonce(t, ci.proofs[1]), proofNonce(t, ci.proofs[2])
	if first != "" || second == "" || third != second {
		t.Errorf("proof nonces = %q, %q, %q; want none, then the challenge's twice", first, second, third)
	}
	ci.checkTokenPresented(t, obtained.AccessToken.Reveal(), tokenThumbprints)
}

// challengingResource is a resource server that answers every request
// with a DPoP nonce challenge, recording what it was sent.
type challengingResource struct {
	ts *httptest.Server

	mu      sync.Mutex
	headers []http.Header
	paths   []string
}

func newChallengingResource(t *testing.T) *challengingResource {
	t.Helper()
	rs := &challengingResource{}
	rs.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		rs.headers = append(rs.headers, r.Header.Clone())
		rs.paths = append(rs.paths, r.URL.EscapedPath())
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		w.Header().Set("DPoP-Nonce", "rs-nonce")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(rs.ts.Close)
	return rs
}

// take sends a GET to path through rc, and returns the headers of each
// request that made.
func (rs *challengingResource) take(t *testing.T, rc *client.ResourceClient, path string) []http.Header {
	t.Helper()
	rs.mu.Lock()
	before := len(rs.headers)
	rs.mu.Unlock()
	if err := doResourceRequest(t, rc, rs.ts.URL+path); err != nil {
		t.Fatalf("Do(%s): %v", path, err)
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.headers[before:]
}

// TestNewResourceClientPresentsABearerTokenWithoutAKey: a stored Bearer
// token needs no key and no DPoP algorithm. It's sent as "Authorization:
// Bearer" with no proof, to any path; a nonce challenge isn't answered,
// and UseDPoPNonce caches nothing.
func TestNewResourceClientPresentsABearerTokenWithoutAKey(t *testing.T) {
	rs := newChallengingResource(t)
	nonces := client.NewInMemoryDPoPNonceCache()
	cfg, deps := resourceClientSetup(t)
	cfg.Algorithms.DPoP, cfg.BearerTokens = 0, client.BearerTokensAccepted
	deps.Keys, deps.DPoPNonceCache = nil, nonces
	origin, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rs.ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tokenType := range []string{"Bearer", "bearer"} {
		rc, err := client.NewResourceClient(cfg, deps, storedToken(tokenType))
		if err != nil {
			t.Fatalf("NewResourceClient(TokenType %q, no key): %v", tokenType, err)
		}
		rc.UseDPoPNonce(context.Background(), origin.URL, "planted")
		sent := rs.take(t, rc, "/a/../deferred")
		if len(sent) != 1 || sent[0].Get("Authorization") != "Bearer stored-token" || sent[0].Get("DPoP") != "" {
			t.Errorf("TokenType %q: sent %v, want one Bearer request with no proof", tokenType, sent)
		}
	}
	if rs.paths[0] != "/a/../deferred" {
		t.Errorf("path sent = %q, want it as written", rs.paths[0])
	}
	if nonce, ok := nonces.Get(context.Background(), rs.ts.URL); ok {
		t.Errorf("a nonce was cached for a Bearer token: %q", nonce)
	}
}

// TestNewResourceClientPresentsADPoPToken: a TokenType of "DPoP", in any
// casing, or none, as PublicClient.ProtectedResource takes it, is
// presented with a proof, even where a Bearer token would be accepted.
func TestNewResourceClientPresentsADPoPToken(t *testing.T) {
	rs := newChallengingResource(t)
	for _, choice := range []client.BearerTokens{client.BearerTokensRefused, client.BearerTokensAccepted} {
		for _, tokenType := range []string{"DPoP", "dpop", ""} {
			cfg, deps := resourceClientSetup(t)
			cfg.BearerTokens = choice
			rc, err := client.NewResourceClient(cfg, deps, storedToken(tokenType))
			if err != nil {
				t.Fatalf("NewResourceClient(TokenType %q): %v", tokenType, err)
			}
			sent := rs.take(t, rc, "/deferred")
			if len(sent) != 2 || sent[0].Get("Authorization") != "DPoP stored-token" || proofNonce(t, sent[1].Get("DPoP")) != "rs-nonce" {
				t.Errorf("TokenType %q: sent %v, want a DPoP request and its retry with the nonce", tokenType, sent)
			}
		}
	}
}

// TestNewResourceClientRefusesATokenSet: a set with no access token, one
// of a type that is neither DPoP nor Bearer, and a Bearer one under
// BearerTokensRefused give no ResourceClient at all.
func TestNewResourceClientRefusesATokenSet(t *testing.T) {
	const bearerRefused = "client: TokenSet.TokenType is Bearer, which ResourceClientConfig.BearerTokens refuses (BearerTokensRefused)"
	for _, tc := range []struct {
		name   string
		choice client.BearerTokens
		tokens client.TokenSet
		want   string
	}{
		{"zero", client.BearerTokensAccepted, client.TokenSet{}, "client: TokenSet.AccessToken is required"},
		{"a type alone", client.BearerTokensAccepted, client.TokenSet{TokenType: "Bearer"}, "client: TokenSet.AccessToken is required"},
		{"another type", client.BearerTokensAccepted, storedToken("MAC"), `client: TokenSet.TokenType is "MAC", neither DPoP nor Bearer`},
		{"Bearer", client.BearerTokensRefused, storedToken("Bearer"), bearerRefused},
		{"bearer", client.BearerTokensRefused, storedToken("bearer"), bearerRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, deps := resourceClientSetup(t)
			cfg.BearerTokens = tc.choice
			rc, err := client.NewResourceClient(cfg, deps, tc.tokens)
			if rc != nil || err == nil || err.Error() != tc.want {
				t.Fatalf("NewResourceClient = %v, %v; want %q", rc, err, tc.want)
			}
		})
	}
}

// TestNewResourceClientSharesANonceCache: ResourceClients given one
// DPoPNonceCache share a resource server's nonce, so the second's first
// request presents what the first's learned. Given none, each has its
// own.
func TestNewResourceClientSharesANonceCache(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cache client.DPoPNonceCache
		want  string
	}{
		{"shared", client.NewInMemoryDPoPNonceCache(), "rs-nonce"},
		{"none given", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := newChallengingResource(t)
			cfg, deps := resourceClientSetup(t)
			deps.DPoPNonceCache = tc.cache
			var firstProof string
			for range 2 {
				rc, err := client.NewResourceClient(cfg, deps, storedToken("DPoP"))
				if err != nil {
					t.Fatalf("NewResourceClient: %v", err)
				}
				firstProof = rs.take(t, rc, "/deferred")[0].Get("DPoP")
			}
			if got := proofNonce(t, firstProof); got != tc.want {
				t.Errorf("the second ResourceClient's first proof carries nonce %q, want %q", got, tc.want)
			}
		})
	}
}

// TestNewResourceClientDoesNotFollowRedirect: Do returns a redirect as
// the response, though the *http.Client it's given follows them, so
// neither the token nor a proof reaches its target.
func TestNewResourceClientDoesNotFollowRedirect(t *testing.T) {
	for _, tokenType := range []string{"DPoP", "Bearer"} {
		t.Run(tokenType, func(t *testing.T) {
			rr := &redirectingResource{}
			ts := httptest.NewServer(rr.handler())
			defer ts.Close()
			cfg, deps := resourceClientSetup(t)
			cfg.BearerTokens, deps.HTTP = client.BearerTokensAccepted, ts.Client()
			rc, err := client.NewResourceClient(cfg, deps, storedToken(tokenType))
			if err != nil {
				t.Fatalf("NewResourceClient: %v", err)
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/deferred", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := rc.Do(context.Background(), req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusTemporaryRedirect || rr.hits.Load() != 0 {
				t.Fatalf("status = %d, redirect target reached %d times (%v); want the 307 itself", res.StatusCode, rr.hits.Load(), rr.leakedTok.Load())
			}
		})
	}
}

// TestNewResourceClientRefusesBadSettings: each refusal names the field at
// fault, at either assurance level.
func TestNewResourceClientRefusesBadSettings(t *testing.T) {
	const proof = " is required: TokenSet.TokenType isn't Bearer, so each request carries a DPoP proof"
	for _, tc := range []struct {
		tweak func(*resourceConfig, *resourceDeps)
		want  string
	}{
		{func(c *resourceConfig, _ *resourceDeps) { c.BearerTokens = 0 }, "ResourceClientConfig.BearerTokens must be BearerTokensRefused or BearerTokensAccepted"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Assurance = 0 }, "ResourceClientConfig.Assurance must be AssuranceDevelopment or AssuranceProduction"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Limits.HTTPTimeout = 0 }, "ResourceClientConfig.Limits.HTTPTimeout must be positive"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Limits.MaxHTTPResponseBytes = 0 }, "ResourceClientConfig.Limits.MaxHTTPResponseBytes must be positive"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Limits.MaxClockSkew = -1 }, "ResourceClientConfig.Limits.MaxClockSkew must not be negative"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Limits.MinRSAModulusBits = 1024 }, "ResourceClientConfig.Limits.MinRSAModulusBits must be zero (2048 bits) or from 2048 to 4096 bits, got 1024"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Algorithms.DPoP = 0 }, "ResourceClientConfig.Algorithms.DPoP" + proof},
		{func(c *resourceConfig, _ *resourceDeps) { c.Algorithms.DPoP = 99 }, "ResourceClientConfig.Algorithms.DPoP is 99, not a fapi.SignatureAlgorithm"},
		{func(c *resourceConfig, _ *resourceDeps) { c.Algorithms.DPoP = fapi.ES384 }, "ResourceClientConfig.Algorithms.DPoP is ES384, which FAPI 2.0 Security Profile §5.4.1 doesn't list: set ResourceClientConfig.ExtensionAlgorithms to allow it"},
		{func(c *resourceConfig, _ *resourceDeps) {
			c.Algorithms.DPoP, c.ExtensionAlgorithms = fapi.MLDSA65, true
		}, "ResourceClientConfig.Algorithms.DPoP is ML-DSA-65, which this module accepts for client assertions, request objects and ID tokens only"},
		{func(_ *resourceConfig, d *resourceDeps) { d.Keys = nil }, "ResourceClientDependencies.Keys" + proof},
		{func(_ *resourceConfig, d *resourceDeps) { d.Keys = (*fakeKeyManager)(nil) }, "ResourceClientDependencies.Keys is a nil *client_test.fakeKeyManager"},
		{func(_ *resourceConfig, d *resourceDeps) { d.Keys = newFakeKeyManager(t) }, "ResourceClientDependencies.Keys has no usable dpop_proof_signing key for ES256: "},
		{func(_ *resourceConfig, d *resourceDeps) { d.HTTP = nil }, "ResourceClientDependencies.HTTP is required"},
		{func(_ *resourceConfig, d *resourceDeps) { d.Clock = nil }, "ResourceClientDependencies.Clock is required"},
		{func(_ *resourceConfig, d *resourceDeps) { d.Random = nil }, "ResourceClientDependencies.Random is required"},
		{func(_ *resourceConfig, d *resourceDeps) { d.DPoPNonceCache = (*client.InMemoryDPoPNonceCache)(nil) }, "ResourceClientDependencies.DPoPNonceCache is a nil *InMemoryDPoPNonceCache"},
	} {
		for level, setup := range map[string]func(*testing.T) (resourceConfig, resourceDeps){
			"development": resourceClientSetup, "production": productionResourceClientSetup,
		} {
			t.Run(level+"/"+tc.want, func(t *testing.T) {
				cfg, deps := setup(t)
				tc.tweak(&cfg, &deps)
				_, err := client.NewResourceClient(cfg, deps, storedToken("DPoP"))
				requireErrorLines(t, err, "client: "+tc.want)
			})
		}
	}
}

// requireErrorLines fails unless err has one line for each of want, in
// order, starting with it; or, with none wanted, unless err is nil.
func requireErrorLines(t *testing.T, err error, want ...string) {
	t.Helper()
	if len(want) == 0 {
		if err != nil {
			t.Fatalf("err = %v, want none", err)
		}
		return
	}
	lines := strings.Split(fmt.Sprint(err), "\n")
	if len(lines) != len(want) {
		t.Fatalf("err = %v, want %d lines", err, len(want))
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, want[i]) {
			t.Errorf("line %d = %q, want %q", i+1, line, want[i])
		}
	}
}

// TestNewResourceClientUnderProduction: AssuranceProduction holds what a
// ResourceClient uses to the rules it holds a Client to, each refusal
// naming the field, and reports every dependency that breaks one at once.
// AssuranceDevelopment accepts them all.
func TestNewResourceClientUnderProduction(t *testing.T) {
	allowsLoopback := fapihttp.RecommendedTransportConfig()
	allowsLoopback.AllowLoopbackHosts = true
	const (
		skew      = "client: ResourceClientConfig.Limits.MaxClockSkew must be between 10s and 1m0s under AssuranceProduction"
		random    = "client: ResourceClientDependencies.Random must be crypto/rand.Reader itself under AssuranceProduction"
		clock     = "client: ResourceClientDependencies.Clock must be SystemClock, or declare client.ClockAssurance, under AssuranceProduction"
		clockTime = "client: ResourceClientDependencies.Clock reads 1h0m0s away from the system's time, more than ResourceClientConfig.Limits.MaxClockSkew (10s)"
		custody   = "client: ResourceClientDependencies.Keys must implement keys.KeyCustodyAssurance under AssuranceProduction"
		durable   = "client: ResourceClientDependencies.Keys must declare Durable key custody under AssuranceProduction"
		transport = "client: ResourceClientDependencies.HTTP must be an *http.Client from fapihttp.NewHTTPClient under AssuranceProduction"
		loopback  = "client: ResourceClientDependencies.HTTP's transport allows loopback addresses"
	)
	for _, tc := range []struct {
		name  string
		tweak func(*resourceConfig, *resourceDeps)
		want  []string // none when accepted
	}{
		{"as recommended", func(*resourceConfig, *resourceDeps) {}, nil},
		{"skew of 60s", func(c *resourceConfig, _ *resourceDeps) { c.Limits.MaxClockSkew = time.Minute }, nil},
		{"skew of 9s", func(c *resourceConfig, _ *resourceDeps) { c.Limits.MaxClockSkew = 9 * time.Second }, []string{skew}},
		{"skew of 61s", func(c *resourceConfig, _ *resourceDeps) { c.Limits.MaxClockSkew = 61 * time.Second }, []string{skew}},
		{"another Random", func(_ *resourceConfig, d *resourceDeps) { d.Random = strings.NewReader("x") }, []string{random}},
		{"undeclared clock", func(_ *resourceConfig, d *resourceDeps) { d.Clock = undeclaredClock{time.Now()} }, []string{clock}},
		{"clock an hour ahead", func(_ *resourceConfig, d *resourceDeps) { d.Clock = declaredClock{time.Now().Add(time.Hour)} }, []string{clockTime}},
		{"undeclared custody", func(_ *resourceConfig, d *resourceDeps) { d.Keys = undeclaredClientKeys{d.Keys} }, []string{custody}},
		{"custody that isn't durable", func(_ *resourceConfig, d *resourceDeps) { d.Keys = nonDurableClientKeys{d.Keys} }, []string{durable}},
		{"plain transport", func(_ *resourceConfig, d *resourceDeps) { d.HTTP = &http.Client{} }, []string{transport}},
		{"transport allowing loopback", func(_ *resourceConfig, d *resourceDeps) { d.HTTP = hardenedHTTPClient(t, allowsLoopback) }, []string{loopback}},
		{"four at once", func(_ *resourceConfig, d *resourceDeps) {
			d.Random, d.Clock, d.Keys, d.HTTP = strings.NewReader("x"), undeclaredClock{time.Now()}, undeclaredClientKeys{d.Keys}, &http.Client{}
		}, []string{random, clock, custody, transport}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, deps := productionResourceClientSetup(t)
			tc.tweak(&cfg, &deps)
			_, err := client.NewResourceClient(cfg, deps, storedToken("DPoP"))
			requireErrorLines(t, err, tc.want...)

			cfg.Assurance = client.AssuranceDevelopment
			if _, err := client.NewResourceClient(cfg, deps, storedToken("DPoP")); err != nil {
				t.Errorf("NewResourceClient(development) = %v, want it accepted", err)
			}
		})
	}
}

// TestNewResourceClientChecksNoKeyForABearerToken: a Bearer token is bound
// to no key, so under AssuranceProduction Keys may be nil, or one refused
// for a DPoP-bound token. The other dependencies are held to the same
// rules.
func TestNewResourceClientChecksNoKeyForABearerToken(t *testing.T) {
	cfg, deps := productionResourceClientSetup(t)
	cfg.BearerTokens = client.BearerTokensAccepted
	for name, manager := range map[string]keys.KeyManager{
		"none": nil, "undeclared custody": undeclaredClientKeys{deps.Keys}, "no DPoP key": newFakeKeyManager(t),
	} {
		withKeys := deps
		withKeys.Keys = manager
		if _, err := client.NewResourceClient(cfg, withKeys, storedToken("Bearer")); err != nil {
			t.Errorf("NewResourceClient(Bearer, Keys: %s) = %v, want it accepted", name, err)
		}
	}
	deps.Random, deps.Clock, deps.HTTP = strings.NewReader("x"), undeclaredClock{time.Now()}, &http.Client{}
	_, err := client.NewResourceClient(cfg, deps, storedToken("Bearer"))
	requireErrorLines(t, err, "client: ResourceClientDependencies.Random must", "client: ResourceClientDependencies.Clock must", "client: ResourceClientDependencies.HTTP must")
}

// TestNewResourceClientHoldsAnRSAKeyToTheFloor: a PS256 DPoP key shorter
// than Limits.MinRSAModulusBits is refused.
func TestNewResourceClientHoldsAnRSAKeyToTheFloor(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg, deps := resourceClientSetup(t)
	cfg.Algorithms.DPoP, deps.Keys = fapi.PS256, signerKeys(t, fapi.PS256, keys.HoldSigner(key))
	for _, floor := range []int{0, 2048} {
		cfg.Limits.MinRSAModulusBits = floor
		_, err := client.NewResourceClient(cfg, deps, storedToken("DPoP"))
		requireErrorLines(t, err)
	}
	cfg.Limits.MinRSAModulusBits = 3072
	_, err = client.NewResourceClient(cfg, deps, storedToken("DPoP"))
	requireErrorLines(t, err, "client: ResourceClientDependencies.Keys has no usable dpop_proof_signing key for PS256: jose: rsa key too small: 2048 bits, at least 3072 required")
}

// TestNewResourceClientSignsWithAnExtensionAlgorithm: ES384 signs the
// proofs once ExtensionAlgorithms allows it.
func TestNewResourceClientSignsWithAnExtensionAlgorithm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg, deps := resourceClientSetup(t)
	cfg.Algorithms.DPoP, cfg.ExtensionAlgorithms = fapi.ES384, true
	deps.Keys = signerKeys(t, fapi.ES384, keys.HoldSigner(key))
	rc, err := client.NewResourceClient(cfg, deps, storedToken("DPoP"))
	if err != nil {
		t.Fatalf("NewResourceClient: %v", err)
	}
	proof, err := jose.ParseCompact(newChallengingResource(t).take(t, rc, "/deferred")[0].Get("DPoP"))
	if err != nil {
		t.Fatalf("parse the DPoP proof: %v", err)
	}
	if err := proof.Verify(key.Public(), fapi.ES384); err != nil {
		t.Errorf("the proof doesn't verify under ES384 with the key given: %v", err)
	}
}
