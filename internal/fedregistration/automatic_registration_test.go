package fedregistration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// automaticRegistrationFixture is a two-level federation (TA -> RP)
// purpose-built for AutomaticClientRepository/AutomaticClientKeySource
// tests — chain-walking itself is already covered by resolver_test.go,
// so this stays as shallow as the feature under test allows. rpFedKey
// signs RP's own Entity Configuration (its federation identity); rpOIDCKey
// is a deliberately different key, published only inside RP's own
// openid_relying_party metadata "jwks" — the two are never the same key
// (federation/doc.go), and AutomaticClientKeySource must resolve the
// latter, not the former.
type automaticRegistrationFixture struct {
	taID, rpID          string
	taKey               *ecdsa.PrivateKey
	taJWKS              json.RawMessage
	rpFedKey, rpOIDCKey *ecdsa.PrivateKey
	fetcher             *fapihttp.Fetcher
	now                 time.Time
	rpConfigCalls       *int32
	rpMux               *http.ServeMux

	// pool trusts both servers' certificates, for a test building a
	// fetcher of its own over them.
	pool *x509.CertPool

	// setTAPolicy, set by setupAutomaticRegistrationFixtureUnderIntermediate
	// only, has the Trust Anchor sign and serve its Subordinate Statement
	// about the Intermediate with another metadata policy from then on.
	setTAPolicy func(intfed.MetadataPolicy)
}

// setupAutomaticRegistrationFixture builds the fixture. metadataFn, if
// non-nil, is called with the RP's own entity ID and its (freshly
// generated) OIDC-level key to build RP's own openid_relying_party
// metadata — a callback rather than a precomputed value, since both
// only exist once setup is already underway. nil means RP publishes no
// openid_relying_party metadata at all.
func setupAutomaticRegistrationFixture(t *testing.T, metadataFn func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage) *automaticRegistrationFixture {
	t.Helper()
	return setupAutomaticRegistrationFixtureWithPolicy(t, metadataFn, nil)
}

// setupAutomaticRegistrationFixtureWithPolicy is setupAutomaticRegistrationFixture
// with the Trust Anchor's Subordinate Statement about the RP carrying policy.
func setupAutomaticRegistrationFixtureWithPolicy(t *testing.T, metadataFn func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage, policy intfed.MetadataPolicy) *automaticRegistrationFixture {
	t.Helper()
	now := time.Now()

	taKey, rpFedKey, rpOIDCKey := generateKey(t), generateKey(t), generateKey(t)
	taJWKS := jwksFor(t, "ta", taKey)

	taMux := http.NewServeMux()
	taServer := httptest.NewTLSServer(taMux)
	t.Cleanup(taServer.Close)
	rpMux := http.NewServeMux()
	rpServer := httptest.NewTLSServer(rpMux)
	t.Cleanup(rpServer.Close)

	taID, rpID := taServer.URL, rpServer.URL

	sign := func(p intfed.CreateParams) string {
		t.Helper()
		token, err := intfed.Create(p)
		if err != nil {
			t.Fatalf("intfed.Create: %v", err)
		}
		return token
	}

	taConfig := sign(intfed.CreateParams{
		Signer: taKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: taID, Subject: taID, Now: now, Lifetime: time.Hour, JWKS: taJWKS,
		Metadata: federationEntityMetadata(t, taID+"/fetch"),
	})
	rpFedJWKS := jwksFor(t, "rp-fed", rpFedKey)
	taAboutRP := sign(intfed.CreateParams{
		Signer: taKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: taID, Subject: rpID, Now: now, Lifetime: time.Hour, JWKS: rpFedJWKS,
		MetadataPolicy: policy,
	})
	var metadata map[string]json.RawMessage
	if metadataFn != nil {
		metadata = map[string]json.RawMessage{"openid_relying_party": metadataFn(rpID, rpOIDCKey)}
	}
	// The RP is the peer under test, so its Entity Configuration is
	// signed without Create's content checks: tests publish metadata a
	// non-conformant RP would, such as member names differing only in
	// case, which Create refuses to sign.
	rpConfig, err := intfed.CreateUncheckedForTesting(intfed.CreateParams{
		Signer: rpFedKey, Algorithm: fapi.ES256, KeyID: "rp-fed",
		Issuer: rpID, Subject: rpID, Now: now, Lifetime: time.Hour, JWKS: rpFedJWKS,
		AuthorityHints: []string{taID}, Metadata: metadata,
	})
	if err != nil {
		t.Fatalf("intfed.CreateUncheckedForTesting: %v", err)
	}

	taMux.HandleFunc("/.well-known/openid-federation", serveStatement(taConfig))
	taMux.HandleFunc("/fetch", serveFetch(map[string]string{rpID: taAboutRP}))
	var calls int32
	rpMux.HandleFunc("/.well-known/openid-federation", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		serveStatement(rpConfig)(w, r)
	})

	pool := x509.NewCertPool()
	pool.AddCert(taServer.Certificate())
	pool.AddCert(rpServer.Certificate())
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: 5 * time.Second, MaxRedirects: 1,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}

	return &automaticRegistrationFixture{
		taID: taID, rpID: rpID, taKey: taKey, taJWKS: taJWKS,
		rpFedKey: rpFedKey, rpOIDCKey: rpOIDCKey,
		fetcher: fetcher, now: now, rpConfigCalls: &calls,
		rpMux: rpMux, pool: pool,
	}
}

func (f *automaticRegistrationFixture) newResolver(t *testing.T) *federation.Resolver {
	t.Helper()
	r, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return r
}

// rpMetadataBuilder returns a metadataFn (see setupAutomaticRegistrationFixture)
// building a minimal but complete openid_relying_party metadata object:
// redirect_uris, private_key_jwt authentication with rpOIDCKey (kid
// "rp-oidc") as its published jwks. A closure over t, rather than
// taking t as a direct parameter, so it matches metadataFn's own
// signature exactly and can be passed as a plain function value.
func rpMetadataBuilder(t *testing.T) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks":                            json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

// rpMetadataBuilderWithJWKSURI mirrors rpMetadataBuilder, but declares a
// "jwks_uri" instead of publishing rpOIDCKey's jwks inline — the caller
// is responsible for registering a handler on the fixture's own rpMux
// at "/jwks.json" (via f.rpMux) once the fixture returns, since the
// server isn't listening at a fixed URL until httptest.NewTLSServer
// runs.
func rpMetadataBuilderWithJWKSURI(t *testing.T) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks_uri":                        rpID + "/jwks.json",
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

// cibaGrantType is the grant_types value an RP lists to register for
// CIBA (CIBA Core 1.0 §4).
const cibaGrantType = "urn:openid:params:grant-type:ciba"

// rpMetadataBuilderWithCIBA mirrors rpMetadataBuilder, but additionally
// lists the CIBA grant in grant_types and declares
// backchannel_authentication_request_signing_alg/
// backchannel_token_delivery_mode/backchannel_client_notification_endpoint —
// exercised only when the fixture's AutomaticRegistrationConfig also
// sets AllowsCIBA (see registeredClientConfigFromMetadata's own "ignore
// unless allowed" behavior).
func rpMetadataBuilderWithCIBA(t *testing.T) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"grant_types":                     []string{"authorization_code", cibaGrantType},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks":                            json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
			"backchannel_authentication_request_signing_alg": "ES256",
			"backchannel_token_delivery_mode":                "ping",
			"backchannel_client_notification_endpoint":       rpID + "/notify",
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

// alwaysFailsRepository is a storage.ClientRepository that always
// fails — for tests wanting AutomaticClientRepository's federation
// fallback exercised unconditionally.
type alwaysFailsRepository struct{}

func (alwaysFailsRepository) ResolveClient(context.Context, fapi.ClientID) (storage.RegisteredClient, error) {
	return storage.RegisteredClient{}, fmt.Errorf("alwaysFailsRepository: no such client")
}

// alwaysFailsKeySource mirrors alwaysFailsRepository for keys.ClientKeySource.
type alwaysFailsKeySource struct{}

func (alwaysFailsKeySource) ResolveVerificationKeys(context.Context, keys.ClientKeyRequest) (keys.VerificationKeySet, error) {
	return keys.VerificationKeySet{}, fmt.Errorf("alwaysFailsKeySource: no such client")
}

// staticRepository resolves exactly one client ID to a fixed
// storage.RegisteredClient, failing for every other ID — a minimal
// storage.ClientRepository test double representing "statically
// registered" clients.
type staticRepository struct {
	id     fapi.ClientID
	client storage.RegisteredClient
}

func (s staticRepository) ResolveClient(_ context.Context, id fapi.ClientID) (storage.RegisteredClient, error) {
	if id == s.id {
		return s.client, nil
	}
	return storage.RegisteredClient{}, fmt.Errorf("staticRepository: no such client %q", id)
}

// staticKeySource resolves exactly one client ID to a fixed
// keys.VerificationKeySet, failing for every other ID.
type staticKeySource struct {
	id     fapi.ClientID
	keySet keys.VerificationKeySet
}

func (s staticKeySource) ResolveVerificationKeys(_ context.Context, req keys.ClientKeyRequest) (keys.VerificationKeySet, error) {
	if req.ClientID == s.id {
		return s.keySet, nil
	}
	return keys.VerificationKeySet{}, fmt.Errorf("staticKeySource: no such client %q", req.ClientID)
}

func validAutomaticRegistrationConfig() fedregistration.AutomaticRegistrationConfig {
	return fedregistration.AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}, MaxCacheAge: time.Hour}
}

func TestNewAutomaticClientRepositoryRejectsInvalidConfig(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	resolver := f.newResolver(t)

	cases := map[string]func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock){
		"nil underlying": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			return nil, resolver, f.fetcher, validAutomaticRegistrationConfig(), fixedClock{now: f.now}
		},
		"nil resolver": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			return alwaysFailsRepository{}, nil, f.fetcher, validAutomaticRegistrationConfig(), fixedClock{now: f.now}
		},
		"nil fetcher": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			return alwaysFailsRepository{}, resolver, nil, validAutomaticRegistrationConfig(), fixedClock{now: f.now}
		},
		"empty allowed scopes": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.AllowedScopes = nil
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		"zero max cache age": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.MaxCacheAge = 0
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		"negative failure cache age": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.FailureCacheAge = -time.Second
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		// attest_jwt_client_auth binds a client to an attester only an
		// operator can name: no RP metadata could ever register it.
		"attestation allowed": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT, storage.ClientAuthMethodAttestation}
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		"relative allowed resource": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.AllowedResources = []string{"/api"}
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		"repeated allowed resource": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.AllowedResources = []string{"https://rs.example", "https://rs.example"}
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		"invalid allowed client auth method": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			cfg := validAutomaticRegistrationConfig()
			cfg.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethod(255)}
			return alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now}
		},
		"nil clock": func() (storage.ClientRepository, *federation.Resolver, *fapihttp.Fetcher, fedregistration.AutomaticRegistrationConfig, federation.Clock) {
			return alwaysFailsRepository{}, resolver, f.fetcher, validAutomaticRegistrationConfig(), nil
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			underlying, resolver, fetcher, cfg, clock := build()
			if _, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: underlying, Resolver: resolver, HTTP: fetcher, Clock: clock}); err == nil {
				t.Fatalf("NewAutomaticClientRepository(%s) = nil error, want error", name)
			}
		})
	}
}

func TestAutomaticClientRepositoryResolveClientPrefersUnderlying(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)

	staticClient, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: fapi.ClientID(f.rpID), RedirectURIs: []fapi.RegisteredRedirectURI{fapi.RegisteredRedirectURI(f.rpID + "/static-cb")},
		ClientAuthMethod: storage.ClientAuthMethodPrivateKeyJWT, ClientAssertionAlgorithm: fapi.ES256,
		SenderConstrain: storage.SenderConstrainDPoP, AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("storage.NewRegisteredClient: %v", err)
	}

	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: staticRepository{id: fapi.ClientID(f.rpID), client: staticClient}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if !got.HasRedirectURI(f.rpID + "/static-cb") {
		t.Errorf("ResolveClient returned a client without the statically registered redirect URI — federation resolution must not have shadowed it")
	}
	if atomic.LoadInt32(f.rpConfigCalls) != 0 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 0 — underlying should have short-circuited federation resolution entirely", atomic.LoadInt32(f.rpConfigCalls))
	}
}

func TestAutomaticClientRepositoryResolveClientFallsBackToFederation(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)

	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	// The registration is cached against where it sits in its Trust
	// Chain: directly under the Trust Anchor, so the Trust Anchor is its
	// superior and it has no branch.
	if sup, branch, ok := fedregistration.CachedChainPosition(repo, fapi.ClientID(f.rpID)); !ok || sup != f.taID || branch != "" {
		t.Errorf("cached chain position = %q, %q (cached %v), want %q, \"\"", sup, branch, ok, f.taID)
	}
	if got.ID() != fapi.ClientID(f.rpID) {
		t.Errorf("ID() = %q, want %q", got.ID(), f.rpID)
	}
	if !got.HasRedirectURI(f.rpID + "/cb") {
		t.Errorf("ResolveClient returned a client missing the resolved redirect_uris")
	}
	if got := got.ClientAuthMethods(); !slices.Equal(got, []storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT}) {
		t.Errorf("ClientAuthMethods() = %v, want only ClientAuthMethodPrivateKeyJWT", got)
	}
	if !got.AllowsScope("openid") {
		t.Errorf("AllowsScope(openid) = false, want true (from AutomaticRegistrationConfig.AllowedScopes)")
	}
	if got.AllowsAuthorizationDetailsType("payment") {
		t.Error("AllowsAuthorizationDetailsType(payment) = true with no AutomaticRegistrationConfig.AuthorizationDetailsTypes")
	}
	if got.AllowedResources() != nil {
		t.Errorf("AllowedResources() = %q with no AutomaticRegistrationConfig.AllowedResources", got.AllowedResources())
	}
}

// unavailableRepository is a storage.ClientRepository whose backend
// can't answer.
type unavailableRepository struct{}

func (unavailableRepository) ResolveClient(context.Context, fapi.ClientID) (storage.RegisteredClient, error) {
	return storage.RegisteredClient{}, fmt.Errorf("db down: %w", storage.ErrStoreUnavailable)
}

// TestAutomaticClientRepositoryDoesNotMaskAnUnavailableStore: an
// underlying store that couldn't answer isn't read as "not registered
// here", so the repository returns its error instead of resolving the
// client through federation — which would turn an outage into an
// unknown client, or register a statically registered client's ID
// automatically.
func TestAutomaticClientRepositoryDoesNotMaskAnUnavailableStore(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: unavailableRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	_, err = repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Fatalf("ResolveClient = %v, want the store's ErrStoreUnavailable", err)
	}
	if calls := atomic.LoadInt32(f.rpConfigCalls); calls != 0 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 0", calls)
	}
}

// TestAutomaticClientRepositoryAuthorizationDetailsTypesComeFromConfig
// covers an automatically registered client's RAR types coming from the
// operator's config, never the RP's own metadata.
func TestAutomaticClientRepositoryAuthorizationDetailsTypesComeFromConfig(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	cfg := validAutomaticRegistrationConfig()
	cfg.AuthorizationDetailsTypes = []string{"payment"}
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if !got.AllowsAuthorizationDetailsType("payment") {
		t.Error("AllowsAuthorizationDetailsType(payment) = false, want true from the config")
	}
}

// TestAutomaticClientRepositoryAllowedResourcesComeFromConfig covers an
// automatically registered client being confined to the operator's
// resources, never ones from the RP's own metadata, and the config's
// slice being copied.
func TestAutomaticClientRepositoryAllowedResourcesComeFromConfig(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	cfg := validAutomaticRegistrationConfig()
	cfg.AllowedResources = []string{"https://rs.example", "https://other.example"}
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	cfg.AllowedResources[0] = "https://changed.example"
	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if want := []string{"https://other.example", "https://rs.example"}; !slices.Equal(got.AllowedResources(), want) {
		t.Errorf("AllowedResources() = %q, want %q", got.AllowedResources(), want)
	}
	if got.AllowsResource("https://changed.example") {
		t.Error("a change to the config's slice after construction reached the client")
	}
}

// rpListingClientCredentials is rpMetadataBuilder's RP listing the
// client_credentials grant in grant_types, as it must to be registered
// for it.
func rpListingClientCredentials(t *testing.T) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return rpMetadataWith(t, map[string]any{"grant_types": []string{"authorization_code", "client_credentials"}})
}

func TestAutomaticClientRepositoryResolveClientDoesNotAllowClientCredentialsByDefault(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpListingClientCredentials(t))
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if got.AllowsClientCredentialsGrant() {
		t.Errorf("AllowsClientCredentialsGrant() = true, want false (AutomaticRegistrationConfig.AllowsClientCredentialsGrant not set)")
	}
}

func TestAutomaticClientRepositoryResolveClientAllowsClientCredentialsWhenConfigured(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpListingClientCredentials(t))
	resolver := f.newResolver(t)
	cfg := validAutomaticRegistrationConfig()
	cfg.AllowsClientCredentialsGrant = true
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if !got.AllowsClientCredentialsGrant() {
		t.Errorf("AllowsClientCredentialsGrant() = false, want true (AutomaticRegistrationConfig.AllowsClientCredentialsGrant is set)")
	}
}

func TestAutomaticClientRepositoryResolveClientIgnoresCIBAMetadataByDefault(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilderWithCIBA(t))
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if _, permitted := got.BackchannelAuthenticationRequestAlgorithm(); permitted {
		t.Errorf("BackchannelAuthenticationRequestAlgorithm permitted = true, want false (AutomaticRegistrationConfig.AllowsCIBA not set)")
	}
}

func TestAutomaticClientRepositoryResolveClientAllowsCIBAWhenConfigured(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilderWithCIBA(t))
	resolver := f.newResolver(t)
	cfg := validAutomaticRegistrationConfig()
	cfg.AllowsCIBA = true
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	alg, permitted := got.BackchannelAuthenticationRequestAlgorithm()
	if !permitted || alg != fapi.ES256 {
		t.Errorf("BackchannelAuthenticationRequestAlgorithm() = (%v, %v), want (ES256, true)", alg, permitted)
	}
	if got.BackchannelTokenDeliveryMode() != storage.BackchannelTokenDeliveryModePing {
		t.Errorf("BackchannelTokenDeliveryMode() = %v, want ping", got.BackchannelTokenDeliveryMode())
	}
	if got.BackchannelClientNotificationEndpoint().String() != f.rpID+"/notify" {
		t.Errorf("BackchannelClientNotificationEndpoint() = %q, want %q", got.BackchannelClientNotificationEndpoint().String(), f.rpID+"/notify")
	}
}

func TestAutomaticClientRepositoryResolveClientAllowedClientAuthMethods(t *testing.T) {
	// rpMetadataBuilder's RP declares private_key_jwt.
	cases := map[string]struct {
		allowed []storage.ClientAuthMethod
		wantErr bool
	}{
		"empty permits every method": {allowed: nil},
		"listed method permitted": {allowed: []storage.ClientAuthMethod{
			storage.ClientAuthMethodSelfSignedTLSClientAuth, storage.ClientAuthMethodPrivateKeyJWT,
		}},
		"unlisted method rejected": {allowed: []storage.ClientAuthMethod{storage.ClientAuthMethodTLSClientAuth}, wantErr: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			checkAllowedClientAuthMethods(t, tc.allowed, tc.wantErr)
		})
	}
}

// checkAllowedClientAuthMethods registers rpMetadataBuilder's RP, which
// declares private_key_jwt, with AllowedClientAuthMethods allowed, and
// checks that it is registered with that method, or refused when
// wantErr is set.
func checkAllowedClientAuthMethods(t *testing.T, allowed []storage.ClientAuthMethod, wantErr bool) {
	t.Helper()
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	cfg := validAutomaticRegistrationConfig()
	cfg.AllowedClientAuthMethods = allowed
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	got, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if wantErr {
		if err == nil {
			t.Fatalf("ResolveClient = nil error, want error (private_key_jwt not in AllowedClientAuthMethods)")
		}
		return
	}
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if got := got.ClientAuthMethods(); !slices.Equal(got, []storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT}) {
		t.Errorf("ClientAuthMethods() = %v, want only ClientAuthMethodPrivateKeyJWT", got)
	}
}

func TestAutomaticClientRepositoryResolveClientRejectsNonEntityID(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := repo.ResolveClient(context.Background(), "not-a-url"); err == nil {
		t.Fatalf("ResolveClient(\"not-a-url\") = nil error, want error")
	}
}

func TestAutomaticClientRepositoryResolveClientRejectsMissingRelyingPartyMetadata(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil) // RP publishes no openid_relying_party metadata at all
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
		t.Fatalf("ResolveClient(no openid_relying_party metadata) = nil error, want error")
	}
}

func TestAutomaticClientRepositoryCachesAcrossCalls(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err != nil {
		t.Fatalf("ResolveClient (1st): %v", err)
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err != nil {
		t.Fatalf("ResolveClient (2nd): %v", err)
	}
	if calls := atomic.LoadInt32(f.rpConfigCalls); calls != 1 {
		t.Errorf("RP's own well-known endpoint was fetched %d times across two ResolveClient calls within the cache window, want 1", calls)
	}
}

func TestAutomaticClientKeySourceResolvesFromRelyingPartyMetadataJWKS(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}

	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification,
		Algorithm: fapi.ES256, KeyID: "rp-oidc",
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("ResolveVerificationKeys returned %d keys, want 1", len(set.Keys))
	}
	pub, ok := set.Keys[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&f.rpOIDCKey.PublicKey) {
		t.Errorf("resolved key does not match the RP's own openid_relying_party jwks key (rpOIDCKey) — got a different key, possibly the federation entity key (rpFedKey) by mistake")
	}
}

func TestAutomaticClientKeySourceResolvesFromRelyingPartyJWKSURI(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilderWithJWKSURI(t))
	f.rpMux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jwksFor(t, "rp-oidc", f.rpOIDCKey))
	})
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}

	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification,
		Algorithm: fapi.ES256, KeyID: "rp-oidc",
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("ResolveVerificationKeys returned %d keys, want 1", len(set.Keys))
	}
	pub, ok := set.Keys[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&f.rpOIDCKey.PublicKey) {
		t.Errorf("resolved key does not match the RP's own jwks_uri-published key (rpOIDCKey)")
	}
}

func TestAutomaticClientRepositoryResolveClientFailsOnJWKSURIFetchError(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilderWithJWKSURI(t))
	f.rpMux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
		t.Fatalf("ResolveClient(jwks_uri fetch fails) = nil error, want error")
	}
}

// TestAutomaticClientKeySourceStaticClientUsesUnderlyingOnly: a client
// the underlying repository registers statically gets its keys from the
// underlying key source alone, even when its client_id is also an Entity
// Identifier resolving under a configured Trust Anchor. An empty set or
// an error from the underlying source is the answer, not a cue to try
// the key its federation metadata publishes (rp-oidc), which a superior
// in its Trust Chain can set; and federation isn't consulted at all.
func TestAutomaticClientKeySourceStaticClientUsesUnderlyingOnly(t *testing.T) {
	staticKey := generateKey(t)
	staticKeys := keys.VerificationKeySet{Keys: []keys.VerificationKey{
		{KeyID: "static-kid", Algorithm: fapi.ES256, PublicKey: &staticKey.PublicKey},
	}}
	for _, tc := range []struct {
		name       string
		underlying keys.ClientKeySource
		kid        string
		wantKID    string
		wantErr    bool
	}{
		{name: "static key", kid: "static-kid", wantKID: "static-kid"},
		{name: "any key", wantKID: "static-kid"},
		{name: "federation-published key", kid: "rp-oidc"},
		{name: "underlying error", underlying: alwaysFailsKeySource{}, kid: "rp-oidc", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
			underlying := tc.underlying
			if underlying == nil {
				underlying = staticKeySource{id: fapi.ClientID(f.rpID), keySet: staticKeys}
			}
			src := newStaticClientKeySource(t, f, underlying)

			set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
				ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification, Algorithm: fapi.ES256, KeyID: tc.kid,
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("ResolveVerificationKeys error = %v, want error %v", err, tc.wantErr)
			}
			checkOnlyStaticKeys(t, set, tc.wantKID)
			if n := atomic.LoadInt32(f.rpConfigCalls); n != 0 {
				t.Errorf("RP's own well-known endpoint was fetched %d times, want 0 for a statically registered client", n)
			}
		})
	}
}

// newStaticClientKeySource returns an AutomaticClientKeySource over
// underlying, whose client repository registers the fixture RP's
// Entity Identifier statically.
func newStaticClientKeySource(t *testing.T, f *automaticRegistrationFixture, underlying keys.ClientKeySource) *fedregistration.AutomaticClientKeySource {
	t.Helper()
	staticClient, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: fapi.ClientID(f.rpID), RedirectURIs: []fapi.RegisteredRedirectURI{fapi.RegisteredRedirectURI(f.rpID + "/static-cb")},
		ClientAuthMethod: storage.ClientAuthMethodPrivateKeyJWT, ClientAssertionAlgorithm: fapi.ES256,
		SenderConstrain: storage.SenderConstrainDPoP, AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("storage.NewRegisteredClient: %v", err)
	}
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: staticRepository{id: fapi.ClientID(f.rpID), client: staticClient}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(underlying, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	return src
}

// checkOnlyStaticKeys fails t if set holds any key but the static
// client's own ("static-kid"), or, when wantKID is set, doesn't start
// with that key. staticKeySource returns its whole set whatever kid is
// asked for; what matters is that no federation-published key is in it.
func checkOnlyStaticKeys(t *testing.T, set keys.VerificationKeySet, wantKID string) {
	t.Helper()
	for _, k := range set.Keys {
		if k.KeyID != "static-kid" {
			t.Errorf("ResolveVerificationKeys returned key %q, want only the static client's own keys", k.KeyID)
		}
	}
	if wantKID != "" && (len(set.Keys) == 0 || set.Keys[0].KeyID != wantKID) {
		t.Errorf("ResolveVerificationKeys = %+v, want %q", set, wantKID)
	}
}

// TestAutomaticClientKeySourceFederationClientUsesFederationKeysOnly: a
// client the underlying repository doesn't register is an automatically
// registered one, and its keys come from its federation metadata — not
// from the underlying key source, even one that answers for its
// client_id.
func TestAutomaticClientKeySourceFederationClientUsesFederationKeysOnly(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	otherKey := generateKey(t)
	underlying := staticKeySource{
		id: fapi.ClientID(f.rpID),
		keySet: keys.VerificationKeySet{Keys: []keys.VerificationKey{
			{KeyID: "static-kid", Algorithm: fapi.ES256, PublicKey: &otherKey.PublicKey},
		}},
	}
	src, err := fedregistration.NewAutomaticClientKeySource(underlying, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification, Algorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "rp-oidc" {
		t.Errorf("ResolveVerificationKeys = %+v, want only the federation-published rp-oidc key", set)
	}
}

// TestAutomaticClientKeySourceDoesNotMaskAnUnavailableStore: when the
// client repository can't answer, whether the client is statically
// registered is unknown, so its error is returned rather than either
// source's keys.
func TestAutomaticClientKeySourceDoesNotMaskAnUnavailableStore(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: unavailableRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	_, err = src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification, Algorithm: fapi.ES256,
	})
	if !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Errorf("ResolveVerificationKeys error = %v, want storage.ErrStoreUnavailable", err)
	}
	if n := atomic.LoadInt32(f.rpConfigCalls); n != 0 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 0", n)
	}
}

// capStaticKeySource wraps staticKeySource with an explicit
// keys.KeySourceAssurance declaration.
type capStaticKeySource struct {
	staticKeySource
	caps keys.KeySourceCapabilities
}

func (s capStaticKeySource) KeySourceCapabilities() keys.KeySourceCapabilities { return s.caps }

// TestAutomaticClientKeySourceCapabilitiesForwardsUnderlying covers
// AutomaticClientKeySource's own keys.KeySourceAssurance implementation:
// it must forward Underlying's own declaration rather than assert
// anything on its own, since Underlying is tried first (see this
// type's own doc comment) and this type's own federation-derived
// fallback path being hardened doesn't make an unhardened Underlying
// safe.
func TestAutomaticClientKeySourceCapabilitiesForwardsUnderlying(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	declaring := capStaticKeySource{caps: keys.KeySourceCapabilities{LiveFetchHardened: true}}
	src, err := fedregistration.NewAutomaticClientKeySource(declaring, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	if got := src.KeySourceCapabilities(); !got.LiveFetchHardened {
		t.Errorf("Capabilities() = %+v, want LiveFetchHardened forwarded from Underlying", got)
	}

	notDeclaring := staticKeySource{} // does not implement keys.KeySourceAssurance at all
	src, err = fedregistration.NewAutomaticClientKeySource(notDeclaring, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	if got := src.KeySourceCapabilities(); got.LiveFetchHardened {
		t.Errorf("Capabilities() = %+v, want the zero value when Underlying doesn't implement keys.KeySourceAssurance", got)
	}
}

func TestAutomaticClientRepositoryResolveClientRejectsUnreachableFederationEntity(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	// A well-formed https Entity Identifier, but not one Resolve can
	// ever reach (unresolvable host) — exercises Resolver.Resolve's own
	// error path, distinct from the "not a valid Entity ID at all" case.
	if _, err := repo.ResolveClient(context.Background(), "https://nonexistent-rp-host.example.invalid"); err == nil {
		t.Fatalf("ResolveClient(unreachable federation entity) = nil error, want error")
	}
}

func TestAutomaticClientRepositoryResolveClientRejectsInvalidRelyingPartyMetadata(t *testing.T) {
	// RP publishes openid_relying_party metadata missing redirect_uris
	// — resolves successfully at the federation layer, but
	// registeredClientConfigFromMetadata itself must reject it.
	f := setupAutomaticRegistrationFixture(t, func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks":                            json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	})
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
		t.Fatalf("ResolveClient(openid_relying_party metadata missing redirect_uris) = nil error, want error")
	}
}

func TestAutomaticClientRepositoryResolveClientRejectsInvalidAllowedScope(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)
	cfg := validAutomaticRegistrationConfig()
	cfg.AllowedScopes = []string{""} // passes NewAutomaticClientRepository's own len()>0 check, but storage.NewRegisteredClient rejects an empty scope entry
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
		t.Fatalf("ResolveClient(empty allowed scope entry) = nil error, want error")
	}
}

func TestAutomaticClientKeySourceRejectsUnresolvableClient(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	if _, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{ClientID: "not-a-url", Algorithm: fapi.ES256}); err == nil {
		t.Fatalf("ResolveVerificationKeys(unresolvable client) = nil error, want error")
	}
}

func TestAutomaticClientKeySourceRejectsMalformedResolvedJWKS(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks":                            "not-a-jwk-set-object",
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	})
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	if _, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{ClientID: fapi.ClientID(f.rpID), Algorithm: fapi.ES256}); err == nil {
		t.Fatalf("ResolveVerificationKeys(malformed resolved jwks) = nil error, want error")
	}
}

func TestAutomaticClientKeySourceSkipsCandidatesWithWrongAlgorithmOrKeyID(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}

	// Wrong algorithm: the resolved key is ES256, requesting PS256
	// must match nothing.
	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Algorithm: fapi.PS256,
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys(wrong algorithm): %v", err)
	}
	if len(set.Keys) != 0 {
		t.Errorf("ResolveVerificationKeys(wrong algorithm) = %d keys, want 0", len(set.Keys))
	}

	// Wrong kid: the resolved key's kid is "rp-oidc".
	set, err = src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Algorithm: fapi.ES256, KeyID: "not-the-real-kid",
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys(wrong kid): %v", err)
	}
	if len(set.Keys) != 0 {
		t.Errorf("ResolveVerificationKeys(wrong kid) = %d keys, want 0", len(set.Keys))
	}
}

func TestNewAutomaticClientKeySourceRejectsInvalidArguments(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	resolver := f.newResolver(t)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := fedregistration.NewAutomaticClientKeySource(nil, repo); err == nil || err.Error() != "federation: NewAutomaticClientKeySource: underlying is required" {
		t.Fatalf("NewAutomaticClientKeySource(nil underlying) = %v, want underlying named", err)
	}
	if _, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, nil); err == nil || err.Error() != "federation: NewAutomaticClientKeySource: repo is required" {
		t.Fatalf("NewAutomaticClientKeySource(nil repo) = %v, want repo named", err)
	}
}

// TestNewAutomaticClientRepositoryNamesItsDependencies: a missing
// collaborator is refused, and named by its field.
func TestNewAutomaticClientRepositoryNamesItsDependencies(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	valid := fedregistration.AutomaticRegistrationDependencies{
		Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now},
	}
	if _, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), valid); err != nil {
		t.Fatalf("NewAutomaticClientRepository(every dependency) = %v, want it built", err)
	}
	for field, without := range map[string]func(*fedregistration.AutomaticRegistrationDependencies){
		"Clients":  func(d *fedregistration.AutomaticRegistrationDependencies) { d.Clients = nil },
		"Resolver": func(d *fedregistration.AutomaticRegistrationDependencies) { d.Resolver = nil },
		"HTTP":     func(d *fedregistration.AutomaticRegistrationDependencies) { d.HTTP = nil },
		"Clock":    func(d *fedregistration.AutomaticRegistrationDependencies) { d.Clock = nil },
	} {
		deps := valid
		without(&deps)
		want := "federation: AutomaticRegistrationDependencies." + field + " is required"
		if _, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), deps); err == nil || err.Error() != want {
			t.Errorf("NewAutomaticClientRepository without %s = %v, want %q", field, err, want)
		}
	}
}

// resolutionFailures records every AutomaticRegistrationConfig.OnResolutionFailure call.
type resolutionFailures struct {
	mu   sync.Mutex
	ids  []fapi.ClientID
	errs []error
}

func (r *resolutionFailures) record(_ context.Context, id fapi.ClientID, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, id)
	r.errs = append(r.errs, err)
}

func TestAutomaticClientRepositoryReportsResolutionFailure(t *testing.T) {
	// private_key_jwt with no token_endpoint_auth_signing_alg: the
	// Trust Chain resolves, but the metadata can't become a client.
	f := setupAutomaticRegistrationFixture(t, func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":              []string{rpID + "/cb"},
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks":                       json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	})
	var failures resolutionFailures
	cfg := validAutomaticRegistrationConfig()
	cfg.OnResolutionFailure = failures.record
	clock := &steppingClock{now: f.now}
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: clock})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	_, err1 := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	_, err2 := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err1 == nil || err2 == nil {
		t.Fatalf("ResolveClient = %v, %v, want errors", err1, err2)
	}
	// The failure is remembered: the second request gets the same
	// message (the cache keeps a bounded copy, not the error itself)
	// without a second resolution or report.
	if err2.Error() != err1.Error() {
		t.Errorf("second ResolveClient error = %v, want the remembered %v", err2, err1)
	}
	if len(failures.ids) != 1 {
		t.Fatalf("OnResolutionFailure called %d times, want 1", len(failures.ids))
	}
	if calls := atomic.LoadInt32(f.rpConfigCalls); calls != 1 {
		t.Errorf("RP's own well-known endpoint was fetched %d times within FailureCacheAge, want 1", calls)
	}
	// Once it lapses, the next request resolves (and reports) again.
	clock.now = clock.now.Add(fedregistration.DefaultFailureCacheAge)
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
		t.Fatalf("ResolveClient after FailureCacheAge = nil error, want error")
	}
	if len(failures.ids) != 2 {
		t.Fatalf("OnResolutionFailure called %d times after FailureCacheAge, want 2", len(failures.ids))
	}
	if failures.ids[0] != fapi.ClientID(f.rpID) {
		t.Errorf("OnResolutionFailure clientID = %q, want %q", failures.ids[0], f.rpID)
	}
	if failures.errs[0] != err1 {
		t.Errorf("OnResolutionFailure err = %v, want ResolveClient's own error %v", failures.errs[0], err1)
	}
	if !strings.Contains(failures.errs[0].Error(), "token_endpoint_auth_signing_alg") {
		t.Errorf("OnResolutionFailure err = %v, want it to name token_endpoint_auth_signing_alg", failures.errs[0])
	}
}

func TestAutomaticClientRepositoryReportsUnresolvableTrustChain(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	var failures resolutionFailures
	cfg := validAutomaticRegistrationConfig()
	cfg.OnResolutionFailure = failures.record
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	const id = "https://nonexistent-rp-host.example.invalid"
	if _, err := repo.ResolveClient(context.Background(), id); err == nil {
		t.Fatalf("ResolveClient(unreachable federation entity) = nil error, want error")
	}
	if len(failures.ids) != 1 || failures.ids[0] != id {
		t.Errorf("OnResolutionFailure calls = %q, want exactly [%q]", failures.ids, id)
	}
}

func TestAutomaticClientRepositoryDoesNotReportNonFederationFailures(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	var failures resolutionFailures
	cfg := validAutomaticRegistrationConfig()
	cfg.OnResolutionFailure = failures.record
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	// An ordinary unknown client_id, not an Entity Identifier.
	if _, err := repo.ResolveClient(context.Background(), "not-a-url"); err == nil {
		t.Fatalf("ResolveClient(\"not-a-url\") = nil error, want error")
	}
	// A federation client that registers fine.
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if len(failures.ids) != 0 {
		t.Errorf("OnResolutionFailure called for %q, want no calls", failures.ids)
	}
}

// rpMetadataWith is rpMetadataBuilder's metadata with extra members.
func rpMetadataWith(t *testing.T, extra map[string]any) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		md := map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks":                            json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
		}
		for k, v := range extra {
			if v == nil {
				delete(md, k)
				continue
			}
			md[k] = v
		}
		raw, err := json.Marshal(md)
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

func TestAutomaticClientRepositoryReadsClientDisplay(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataWith(t, map[string]any{
		"client_name": "Federated RP",
		"logo_uri":    "https://rp.example/logo.png",
		"policy_uri":  "https://rp.example/privacy",
		"tos_uri":     "https://rp.example/terms",
	}))
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	client, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	d := client.Display()
	if d.Name != "Federated RP" || d.LogoURI.String() != "https://rp.example/logo.png" ||
		d.PolicyURI.String() != "https://rp.example/privacy" || d.TermsOfServiceURI.String() != "https://rp.example/terms" {
		t.Errorf("Display() = %+v, want the RP's published client_name, logo_uri, policy_uri and tos_uri", d)
	}
}

func TestAutomaticClientRepositoryRejectsUnsafeClientDisplay(t *testing.T) {
	for label, extra := range map[string]map[string]any{
		"javascript logo":   {"logo_uri": "javascript:alert(1)"},
		"http policy":       {"policy_uri": "http://rp.example/privacy"},
		"data terms":        {"tos_uri": "data:text/html,hi"},
		"bidi-spoofed name": {"client_name": "Bank \u202egnp.exe"},
		"multi-line name":   {"client_name": "Bank\nApproved by your government"},
	} {
		t.Run(label, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, rpMetadataWith(t, extra))
			repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if err != nil {
				t.Fatalf("NewAutomaticClientRepository: %v", err)
			}
			if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
				t.Fatalf("ResolveClient(%s) = nil error, want error", label)
			}
		})
	}
}

// resolveWithMetadata registers the fixture RP with its metadata changed
// by extra (a nil value removes a member), under cfg.
func resolveWithMetadata(t *testing.T, cfg fedregistration.AutomaticRegistrationConfig, extra map[string]any) (storage.RegisteredClient, error) {
	t.Helper()
	f := setupAutomaticRegistrationFixture(t, rpMetadataWith(t, extra))
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	return repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
}

// TestAutomaticRegistrationReadsMethodChoices covers OpenID Federation
// 1.0 §12.1.4 with RP Metadata Choices 1.0: an RP may declare its methods
// as a list, and the OP accepts any mutually supported one.
func TestAutomaticRegistrationReadsMethodChoices(t *testing.T) {
	client, err := resolveWithMetadata(t, validAutomaticRegistrationConfig(), map[string]any{
		"token_endpoint_auth_method": nil,
		// client_secret_basic isn't implemented: skipped. self_signed_tls_client_auth
		// needs an x5c the fixture's jwks lacks: dropped, since only listed.
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "private_key_jwt", "self_signed_tls_client_auth"},
	})
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if !client.AllowsClientAuthMethod(storage.ClientAuthMethodPrivateKeyJWT) || client.AllowsClientAuthMethod(storage.ClientAuthMethodSelfSignedTLSClientAuth) {
		t.Errorf("ClientAuthMethods() = %v, want only private_key_jwt", client.ClientAuthMethods())
	}
}

// TestAutomaticRegistrationAssertionAlgorithms covers where a
// private_key_jwt RP's algorithms come from.
func TestAutomaticRegistrationAssertionAlgorithms(t *testing.T) {
	withDefaults := validAutomaticRegistrationConfig()
	withDefaults.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}

	for _, tc := range []struct {
		name  string
		cfg   fedregistration.AutomaticRegistrationConfig
		extra map[string]any
		want  []fapi.SignatureAlgorithm
	}{
		{"declared algorithm", withDefaults, nil, []fapi.SignatureAlgorithm{fapi.ES256}},
		{"declared list", withDefaults, map[string]any{"token_endpoint_auth_signing_alg": nil, "token_endpoint_auth_signing_alg_values_supported": []string{"PS256", "HS256"}}, []fapi.SignatureAlgorithm{fapi.PS256}},
		// Dynamic Client Registration: omitted means any the OP supports.
		{"none declared", withDefaults, map[string]any{"token_endpoint_auth_signing_alg": nil}, []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := resolveWithMetadata(t, tc.cfg, tc.extra)
			if err != nil {
				t.Fatalf("ResolveClient: %v", err)
			}
			if got := client.ClientAssertionAlgorithms(); !slices.Equal(got, tc.want) {
				t.Errorf("ClientAssertionAlgorithms() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAutomaticRegistrationRejectsUnusableMethodChoices(t *testing.T) {
	withDefaults := validAutomaticRegistrationConfig()
	withDefaults.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256}
	for _, tc := range []struct {
		name  string
		cfg   fedregistration.AutomaticRegistrationConfig
		extra map[string]any
	}{
		{"no method declared", withDefaults, map[string]any{"token_endpoint_auth_method": nil}},
		{"method not in its own list", withDefaults, map[string]any{"token_endpoint_auth_methods_supported": []string{"self_signed_tls_client_auth"}}},
		{"no listed method implemented", withDefaults, map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"}}},
		{"no listed method usable", withDefaults, map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"self_signed_tls_client_auth"}}},
		{"explicit method unusable", withDefaults, map[string]any{"token_endpoint_auth_method": "tls_client_auth"}},
		{"algorithm not in its own list", withDefaults, map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"PS256"}}},
		{"no listed algorithm implemented", withDefaults, map[string]any{"token_endpoint_auth_signing_alg": nil, "token_endpoint_auth_signing_alg_values_supported": []string{"HS256"}}},
		{"no algorithm and no default", validAutomaticRegistrationConfig(), map[string]any{"token_endpoint_auth_signing_alg": nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := resolveWithMetadata(t, tc.cfg, tc.extra); err == nil {
				t.Fatal("ResolveClient = nil error, want error")
			}
		})
	}
}

func TestNewAutomaticClientRepositoryRejectsInvalidDefaultAlgorithm(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	cfg := validAutomaticRegistrationConfig()
	cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, 0}
	if _, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}}); err == nil {
		t.Fatal("NewAutomaticClientRepository(invalid client_assertion_algorithms) = nil error, want error")
	}
}

// rpMetadataMembers returns a metadataFn publishing exactly members, plus
// the fixture RP's jwks.
func rpMetadataMembers(t *testing.T, members map[string]any) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(_ string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		md := map[string]any{"jwks": json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey))}
		for k, v := range members {
			md[k] = v
		}
		raw, err := json.Marshal(md)
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

// TestAutomaticRegistrationRejectsCaseVariantMemberNames covers metadata
// member names differing from a registered parameter only in case.
// Metadata policy applies to exact names (OpenID Federation 1.0 §6.1),
// so if such a member were read as the parameter, an RP could publish a
// value its superiors' policy never saw. It must be refused, not read.
func TestAutomaticRegistrationRejectsCaseVariantMemberNames(t *testing.T) {
	policy := intfed.MetadataPolicy{"openid_relying_party": {
		"token_endpoint_auth_method": {"one_of": json.RawMessage(`["private_key_jwt"]`)},
	}}
	const cb = "https://rp.example/cb"
	for name, members := range map[string]map[string]any{
		// Absent under its exact name, so the one_of above never applies.
		"auth method only in another case": {
			"redirect_uris":              []string{cb},
			"Token_Endpoint_Auth_Method": "tls_client_auth",
			"tls_client_auth_subject_dn": "CN=rp.example",
		},
		"auth method in both cases": {
			"redirect_uris":                   []string{cb},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"TOKEN_ENDPOINT_AUTH_METHOD":      "tls_client_auth",
		},
		"redirect_uris in another case": {
			"redirect_uris":                   []string{cb},
			"Redirect_URIs":                   []string{"https://attacker.example/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
		},
		"authorization_details_types in another case": {
			"redirect_uris":                   []string{cb},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"Authorization_Details_Types":     []string{"payment"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixtureWithPolicy(t, rpMetadataMembers(t, members), policy)
			repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if err != nil {
				t.Fatalf("NewAutomaticClientRepository: %v", err)
			}
			if client, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
				t.Fatalf("ResolveClient = %v, nil error; want the case-variant member refused", client.ClientAuthMethods())
			}
		})
	}
}

// steppingClock is a federation.Clock a test can move forward.
type steppingClock struct{ now time.Time }

func (c *steppingClock) Now() time.Time { return c.now }

// TestAutomaticClientRepositoryHonoursFailureCacheAge: a configured
// FailureCacheAge, not the default, decides how long a failure is
// remembered.
func TestAutomaticClientRepositoryHonoursFailureCacheAge(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	cfg := validAutomaticRegistrationConfig()
	cfg.FailureCacheAge = time.Minute
	clock := &steppingClock{now: f.now}
	var failures resolutionFailures
	cfg.OnResolutionFailure = failures.record
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: clock})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	const id = "https://nonexistent-rp-host.example.invalid"
	for _, after := range []time.Duration{0, fedregistration.DefaultFailureCacheAge, time.Minute - time.Nanosecond} {
		clock.now = f.now.Add(after)
		if _, err := repo.ResolveClient(context.Background(), id); err == nil {
			t.Fatalf("ResolveClient at +%v = nil error, want error", after)
		}
	}
	if len(failures.ids) != 1 {
		t.Fatalf("OnResolutionFailure called %d times within a one-minute FailureCacheAge, want 1", len(failures.ids))
	}
	clock.now = f.now.Add(time.Minute)
	if _, err := repo.ResolveClient(context.Background(), id); err == nil {
		t.Fatal("ResolveClient after FailureCacheAge = nil error, want error")
	}
	if len(failures.ids) != 2 {
		t.Fatalf("OnResolutionFailure called %d times after FailureCacheAge, want 2", len(failures.ids))
	}
}

// TestAutomaticClientRepositoryDoesNotRememberCancelledResolution: a
// resolution its caller cancelled says nothing about the client_id, so
// the next request resolves it afresh.
func TestAutomaticClientRepositoryDoesNotRememberCancelledResolution(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repo.ResolveClient(cancelled, fapi.ClientID(f.rpID)); err == nil {
		t.Fatal("ResolveClient(cancelled) = nil error, want error")
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err != nil {
		t.Fatalf("ResolveClient after a cancelled attempt: %v, want the client resolved afresh", err)
	}
}

// jumpClock answers start to its first Now and start+jump to every later
// one: the time a slow resolution has taken by the time its outcome is
// known, with resolve's own lookup at the start.
type jumpClock struct {
	mu    sync.Mutex
	start time.Time
	jump  time.Duration
	calls int
}

func (c *jumpClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls == 1 {
		return c.start
	}
	return c.start.Add(c.jump)
}

// TestAutomaticClientRepositoryRemembersASlowFailure: a failure is
// remembered for FailureCacheAge from when it failed, not when its
// resolution started — an RP whose statements answer slowly mustn't be
// able to fail outside the cache.
func TestAutomaticClientRepositoryRemembersASlowFailure(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":              []string{rpID + "/cb"},
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks":                       json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	})
	clock := &jumpClock{start: f.now, jump: fedregistration.DefaultFailureCacheAge + 5*time.Second}
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: clock})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	for range 3 {
		if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil {
			t.Fatal("ResolveClient = nil error, want the registration failure")
		}
	}
	if calls := atomic.LoadInt32(f.rpConfigCalls); calls != 1 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 1 — a failure slower than FailureCacheAge wasn't remembered", calls)
	}
}

// TestAutomaticClientRepositoryCachesASlowRegistration: likewise, a
// registration is cached for MaxCacheAge from when it was built, so a
// resolution slower than MaxCacheAge isn't repeated by the next request.
func TestAutomaticClientRepositoryCachesASlowRegistration(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilder(t))
	cfg := validAutomaticRegistrationConfig()
	cfg.MaxCacheAge = time.Minute
	clock := &jumpClock{start: f.now, jump: 2 * time.Minute}
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: clock})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	for range 2 {
		if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err != nil {
			t.Fatalf("ResolveClient: %v", err)
		}
	}
	if calls := atomic.LoadInt32(f.rpConfigCalls); calls != 1 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 1 — a registration slower than MaxCacheAge wasn't cached", calls)
	}
}
