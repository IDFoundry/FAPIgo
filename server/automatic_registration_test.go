package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// automaticRegistrationFixture is a two-level federation (TA -> RP)
// standing in for a Relying Party this server has never statically
// registered — mirrors the fixture federation's own
// automatic_registration_test.go builds, adapted to this package since
// federation_test's own helpers aren't reachable from here.
type automaticRegistrationFixture struct {
	taID, rpID string
	taKey      *ecdsa.PrivateKey
	taJWKS     json.RawMessage
	rpOIDCKey  *ecdsa.PrivateKey
	fetcher    *fapihttp.Fetcher
	now        time.Time
}

func fedJWKS(t *testing.T, kid string, key *ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewJWK(&key.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("jose.NewJWK: %v", err)
	}
	jwkJSON, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	set, err := json.Marshal(map[string][]json.RawMessage{"keys": {jwkJSON}})
	if err != nil {
		t.Fatalf("marshal jwk set: %v", err)
	}
	return set
}

// withJWKs is the JWK Set set with jwks appended to its keys.
func withJWKs(t *testing.T, set json.RawMessage, jwks []json.RawMessage) json.RawMessage {
	t.Helper()
	if len(jwks) == 0 {
		return set
	}
	var parsed struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(set, &parsed); err != nil {
		t.Fatalf("unmarshal jwk set: %v", err)
	}
	out, err := json.Marshal(map[string][]json.RawMessage{"keys": append(parsed.Keys, jwks...)})
	if err != nil {
		t.Fatalf("marshal jwk set: %v", err)
	}
	return out
}

// setupAutomaticRegistrationFixture builds a real TA -> RP federation
// over HTTPS test servers, with RP's own openid_relying_party metadata
// declaring redirectURI/private_key_jwt/rpOIDCKey — the same shape
// federation.AutomaticClientRepository already extensively tests on its
// own; this fixture exists only to prove server.New actually wires that
// mechanism in, not to re-prove the mechanism itself.
// setupAutomaticRegistrationFixture builds a Trust Anchor and an RP
// whose openid_relying_party metadata registers redirectURI (or, when
// it's "", one on the RP's own Entity Identifier host, as a pairwise RP
// needs), plus any extra members. The RP lists every grant the server
// can register it for, and names poll delivery for CIBA, so the
// operator's switches alone decide which it gets.
func setupAutomaticRegistrationFixture(t *testing.T, redirectURI string, extra ...map[string]any) *automaticRegistrationFixture {
	t.Helper()
	return setupAutomaticRegistrationFixtureWithKeys(t, redirectURI, nil, extra...)
}

// setupAutomaticRegistrationFixtureWithKeys is setupAutomaticRegistrationFixture
// with jwks, more JWKs (keys to encrypt to, say), published in the RP's
// jwks after its signing key.
func setupAutomaticRegistrationFixtureWithKeys(t *testing.T, redirectURI string, jwks []json.RawMessage, extra ...map[string]any) *automaticRegistrationFixture {
	t.Helper()
	now := time.Now()

	taKey, rpFedKey, rpOIDCKey := generateKey(t), generateKey(t), generateKey(t)
	taJWKS := fedJWKS(t, "ta", taKey)

	taMux := http.NewServeMux()
	taServer := httptest.NewTLSServer(taMux)
	t.Cleanup(taServer.Close)
	rpMux := http.NewServeMux()
	rpServer := httptest.NewTLSServer(rpMux)
	t.Cleanup(rpServer.Close)

	taID, rpID := taServer.URL, rpServer.URL
	if redirectURI == "" {
		redirectURI = rpID + "/callback"
	}

	sign := func(p intfed.CreateParams) string {
		t.Helper()
		token, err := intfed.Create(p)
		if err != nil {
			t.Fatalf("intfed.Create: %v", err)
		}
		return token
	}

	fetchMeta, err := json.Marshal(map[string]string{"federation_fetch_endpoint": taID + "/fetch"})
	if err != nil {
		t.Fatalf("marshal federation_entity metadata: %v", err)
	}
	taConfig := sign(intfed.CreateParams{
		Signer: taKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: taID, Subject: taID, Now: now, Lifetime: time.Hour, JWKS: taJWKS,
		Metadata: map[string]json.RawMessage{"federation_entity": fetchMeta},
	})
	rpFedJWKS := fedJWKS(t, "rp-fed", rpFedKey)
	taAboutRP := sign(intfed.CreateParams{
		Signer: taKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: taID, Subject: rpID, Now: now, Lifetime: time.Hour, JWKS: rpFedJWKS,
	})
	rpMetadata := map[string]any{
		"redirect_uris":                                  []string{redirectURI},
		"grant_types":                                    []string{"authorization_code", "client_credentials", server.CIBAGrantType},
		"token_endpoint_auth_method":                     "private_key_jwt",
		"token_endpoint_auth_signing_alg":                "ES256",
		"request_object_signing_alg":                     "ES256",
		"backchannel_token_delivery_mode":                "poll",
		"backchannel_authentication_request_signing_alg": "ES256",
		"jwks":        json.RawMessage(withJWKs(t, fedJWKS(t, "rp-oidc", rpOIDCKey), jwks)),
		"client_name": testFederatedClientName,
		"logo_uri":    testFederatedClientLogo,
	}
	for _, members := range extra {
		for k, v := range members {
			rpMetadata[k] = v
		}
	}
	rpMetadataJSON, err := json.Marshal(rpMetadata)
	if err != nil {
		t.Fatalf("marshal openid_relying_party metadata: %v", err)
	}
	rpConfig := sign(intfed.CreateParams{
		Signer: rpFedKey, Algorithm: fapi.ES256, KeyID: "rp-fed",
		Issuer: rpID, Subject: rpID, Now: now, Lifetime: time.Hour, JWKS: rpFedJWKS,
		AuthorityHints: []string{taID},
		Metadata:       map[string]json.RawMessage{"openid_relying_party": rpMetadataJSON},
	})

	serveToken := func(token string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/entity-statement+jwt")
			w.Write([]byte(token))
		}
	}
	taMux.HandleFunc("/.well-known/openid-federation", serveToken(taConfig))
	taMux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sub") != rpID {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		serveToken(taAboutRP)(w, r)
	})
	rpMux.HandleFunc("/.well-known/openid-federation", serveToken(rpConfig))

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
		rpOIDCKey: rpOIDCKey, fetcher: fetcher, now: now,
	}
}

func validAutomaticRegistrationServerConfig(f *automaticRegistrationFixture) server.AutomaticRegistrationConfig {
	return server.AutomaticRegistrationConfig{
		TrustAnchors:         []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		AllowedScopes:        []string{"openid", "accounts"},
		MaxPathLength:        5,
		MaxAuthorityHints:    5,
		MaxStatementLifetime: 2 * time.Hour,
		MaxClockSkew:         5 * time.Second,
		MaxCacheAge:          time.Hour,
	}
}

func TestNewAcceptsZeroValueAutomaticRegistrationConfig(t *testing.T) {
	cfg := validConfig(t)
	if len(cfg.AutomaticRegistration.TrustAnchors) != 0 {
		t.Fatalf("validConfig's zero-value AutomaticRegistration.TrustAnchors is non-empty")
	}
	if _, err := server.New(cfg, validDependencies()); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewRejectsInvalidAutomaticRegistrationConfig(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)

	validCfg := validConfig(t)
	validCfg.AutomaticRegistration = validAutomaticRegistrationServerConfig(f)
	validDeps := validDependencies()
	validDeps.FederationHTTP = f.fetcher
	validDeps.Clock = fixedClock{now: f.now}

	cases := map[string]func(*server.Config, *server.Dependencies){
		"empty allowed scopes": func(c *server.Config, d *server.Dependencies) { c.AutomaticRegistration.AllowedScopes = nil },
		"zero max cache age":   func(c *server.Config, d *server.Dependencies) { c.AutomaticRegistration.MaxCacheAge = 0 },
		"negative failure cache age": func(c *server.Config, d *server.Dependencies) {
			c.AutomaticRegistration.FailureCacheAge = -time.Second
		},
		"negative max resolution duration": func(c *server.Config, d *server.Dependencies) {
			c.AutomaticRegistration.MaxResolutionDuration = -time.Second
		},
		"zero max path length":     func(c *server.Config, d *server.Dependencies) { c.AutomaticRegistration.MaxPathLength = 0 },
		"zero max authority hints": func(c *server.Config, d *server.Dependencies) { c.AutomaticRegistration.MaxAuthorityHints = 0 },
		"nil federation http":      func(c *server.Config, d *server.Dependencies) { d.FederationHTTP = nil },
		"invalid federation algorithm": func(c *server.Config, d *server.Dependencies) {
			c.AutomaticRegistration.FederationAlgorithms = server.AlgorithmSet{fapi.SignatureAlgorithm(200)}
		},
		// Confinement without resource indicators would be silently
		// lifted: every token addressed to the issuer.
		"allowed resources without resource indicators": func(c *server.Config, d *server.Dependencies) {
			c.AutomaticRegistration.AllowedResources = []string{resourceA}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validCfg
			deps := validDeps
			mutate(&cfg, &deps)
			if _, err := server.New(cfg, deps); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

func TestNewRejectsMalformedTrustAnchorEntry(t *testing.T) {
	// TrustAnchors itself is non-empty (so AutomaticRegistration is
	// "on"), but the one entry in it is malformed — validateConfig
	// only checks the fields it owns (AllowedScopes, MaxCacheAge);
	// federation.NewResolver validates TrustAnchors/Limits itself when
	// New actually constructs a Resolver from them.
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	cfg := validConfig(t)
	cfg.AutomaticRegistration = validAutomaticRegistrationServerConfig(f)
	cfg.AutomaticRegistration.TrustAnchors = []federation.TrustAnchor{{EntityID: "", JWKS: nil}}
	deps := validDependencies()
	deps.FederationHTTP = f.fetcher
	if _, err := server.New(cfg, deps); err == nil {
		t.Fatalf("New(malformed trust anchor entry) = nil error, want error")
	}
}

// newAutomaticRegistrationTestServer builds a server.Server wired to f's
// TA -> RP federation, with Dependencies.Clients/ClientKeys deliberately
// empty (no statically registered client would ever resolve) — so any
// successful request against the returned server for f.rpID can only be
// explained by AutomaticRegistration having kicked in. Each configure
// func, if any, is applied (in order) after the base cfg/deps are built
// and before server.New is called — for a test that needs an additional
// capability (e.g. AllowsClientCredentialsGrant, CIBA endpoints/deps)
// beyond this shared baseline.
func newAutomaticRegistrationTestServer(t *testing.T, f *automaticRegistrationFixture, configure ...func(*server.Config, *server.Dependencies)) *server.Server {
	t.Helper()
	cfg, deps := automaticRegistrationTestConfig(t, f, configure...)
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv
}

// automaticRegistrationTestConfig is newAutomaticRegistrationTestServer's
// Config and Dependencies, for a test that builds the server itself.
func automaticRegistrationTestConfig(t *testing.T, f *automaticRegistrationFixture, configure ...func(*server.Config, *server.Dependencies)) (server.Config, server.Dependencies) {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: testEndpoints(t),
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256},
			RequestObject:   server.AlgorithmSet{fapi.ES256},
			JARM:            server.AlgorithmSet{fapi.ES256},
			IDToken:         server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			JARMResponseLifetime:       time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			IDTokenLifetime:            5 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		Assurance:             server.AssuranceDevelopment,
		AutomaticRegistration: validAutomaticRegistrationServerConfig(f),
	}
	serverKey := generateKey(t)
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	deps := server.Dependencies{
		Clients:                &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{}},
		Transactions:           &fakeTransactionStore{},
		Grants:                 &fakeGrantStore{},
		Replay:                 &fakeReplayStore{},
		ClientKeys:             &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             &fakeRevocationSink{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  &fakeAuditSink{},
		Clock:                  fixedClock{now: f.now},
		Random:                 rand.Reader,
		FederationHTTP:         f.fetcher,
	}
	for _, c := range configure {
		c(&cfg, &deps)
	}
	return cfg, deps
}

func TestNewWiresAutomaticRegistrationIntoPushAuthorizationRequest(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	srv := newAutomaticRegistrationTestServer(t, f)

	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	pushed, err := srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest (automatically-registered client): %v", err)
	}

	// The consent screen sees what the RP published about itself.
	action, err := srv.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{
		RequestURI: pushed.RequestURI.String(), ClientID: fapi.ClientID(f.rpID),
	})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	required, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.InteractionRequired", action)
	}
	display := required.Interaction.ClientDisplay
	if display.Name != testFederatedClientName || display.LogoURI.String() != testFederatedClientLogo {
		t.Errorf("ClientDisplay = %+v, want the RP's client_name and logo_uri", display)
	}
}

const (
	testFederatedClientName = "Federated RP"
	testFederatedClientLogo = "https://rp.example/logo.png"
)

// TestNewWiresAutomaticRegistrationAllowedClientAuthMethods proves
// server.New passes AutomaticRegistrationConfig.AllowedClientAuthMethods
// through to the federation repository: the fixture RP declares
// private_key_jwt, so an allowlist excluding it makes the RP
// unresolvable and its PAR request fails client authentication.
func TestNewWiresAutomaticRegistrationAllowedClientAuthMethods(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
		cfg.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodTLSClientAuth}
	})

	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

// TestNewWiresAutomaticRegistrationAllowedResources proves server.New
// passes AutomaticRegistrationConfig.AllowedResources through: the RP
// may name only those, and, confined to several, must name one.
func TestNewWiresAutomaticRegistrationAllowedResources(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
		cfg.Resources = []string{resourceA, resourceB, resourceC}
		cfg.AutomaticRegistration.AllowedResources = []string{resourceA, resourceB}
	})
	for name, tc := range map[string]struct {
		extra map[string]string
		want  server.ErrorCode
	}{
		"allowed":     {extra: map[string]string{"resource": resourceB}},
		"not allowed": {extra: map[string]string{"resource": resourceC}, want: server.ErrorInvalidTarget},
		"none named":  {want: server.ErrorInvalidTarget},
	} {
		t.Run(name, func(t *testing.T) {
			assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
				Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
				ClientID: f.rpID, Audience: testIssuer,
				Now: f.now, Lifetime: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("CreateAssertion: %v", err)
			}
			_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, tc.extra)},
			})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("PushAuthorizationRequest: %v", err)
				}
				return
			}
			if code := serverErrorCode(t, err); code != tc.want {
				t.Fatalf("error code = %q, want %q", code, tc.want)
			}
		})
	}
}

// TestNewWiresAutomaticRegistrationOnResolutionFailure proves server.New
// passes AutomaticRegistrationConfig.OnResolutionFailure through: the
// operator's hook hears why the RP was refused, while the RP itself
// still only gets invalid_client.
func TestNewWiresAutomaticRegistrationOnResolutionFailure(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	var gotID fapi.ClientID
	var gotErr error
	srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
		cfg.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodTLSClientAuth}
		cfg.AutomaticRegistration.OnResolutionFailure = func(_ context.Context, id fapi.ClientID, err error) {
			gotID, gotErr = id, err
		}
	})

	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
	if gotID != fapi.ClientID(f.rpID) {
		t.Errorf("OnResolutionFailure clientID = %q, want %q", gotID, f.rpID)
	}
	const reason = "allowed_client_auth_methods"
	if gotErr == nil || !strings.Contains(gotErr.Error(), reason) {
		t.Errorf("OnResolutionFailure err = %v, want it to name %s", gotErr, reason)
	}
	var serverErr *server.Error
	if errors.As(err, &serverErr) && strings.Contains(serverErr.PublicDescription(), reason) {
		t.Errorf("client-facing error_description %q exposes the resolution failure", serverErr.PublicDescription())
	}
}

// TestNewWiresAutomaticRegistrationRequestObjectFederationRules proves
// server.New applies OpenID Federation 1.0 §12.1.1's stricter Request
// Object rules (via
// storage.RegisteredClient.AutomaticFederationRegistration) to an
// automatically-registered client's real PAR request, not just the
// generic RFC 9101 ones a statically registered client gets — see
// internal/requestobject's own tests for exhaustive claim-combination
// coverage; this proves the wiring reaches this real end-to-end path.
func TestNewWiresAutomaticRegistrationRequestObjectFederationRules(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	srv := newAutomaticRegistrationTestServer(t, f)

	pushObject := func(t *testing.T, requestObj string) error {
		t.Helper()
		// A fresh assertion each call: one is single-use, so a reused
		// one would be refused as a replay before the request object
		// is looked at.
		assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
			Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
			ClientID: f.rpID, Audience: testIssuer,
			Now: f.now, Lifetime: 30 * time.Second,
		})
		if err != nil {
			t.Fatalf("CreateAssertion: %v", err)
		}
		_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP: server.FormRequest{Parameters: []server.FormParameter{
				formParam("client_assertion", assertion),
				formParam("client_assertion_type", clientassertion.AssertionType),
				formParam("request", requestObj),
			}},
		})
		return err
	}
	push := func(t *testing.T, params map[string]json.RawMessage) error {
		t.Helper()
		requestObj, err := requestobject.Create(requestobject.CreateParams{
			Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
			ClientID: f.rpID, Audience: testIssuer,
			Now: f.now, Lifetime: 30 * time.Second, Parameters: params,
		})
		if err != nil {
			t.Fatalf("requestobject.Create: %v", err)
		}
		return pushObject(t, requestObj)
	}

	// OpenID Federation 1.0 §12.1.1.1: the request object carries
	// client_id.
	compliant := func(t *testing.T) map[string]json.RawMessage {
		params := standardAuthParams(t)
		params["client_id"] = jsonRaw(t, f.rpID)
		return params
	}

	t.Run("compliant request object succeeds", func(t *testing.T) {
		if err := push(t, compliant(t)); err != nil {
			t.Fatalf("PushAuthorizationRequest (compliant) = %v, want nil error", err)
		}
	})

	t.Run("rejects a request object without client_id", func(t *testing.T) {
		if err := push(t, standardAuthParams(t)); err == nil || !strings.Contains(err.Error(), "client_id") {
			t.Fatalf("PushAuthorizationRequest (no client_id) = %v, want a client_id error", err)
		}
	})

	t.Run("rejects a sub claim", func(t *testing.T) {
		// Signed by hand: requestobject.Create refuses a sub parameter.
		claims := map[string]any{
			"iss": f.rpID, "aud": testIssuer, "sub": f.rpID, "jti": "with-sub",
			"exp": f.now.Add(30 * time.Second).Unix(), "nbf": f.now.Unix(), "iat": f.now.Unix(),
		}
		for name, value := range compliant(t) {
			claims[name] = value
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		requestObj, err := jose.Sign(f.rpOIDCKey, jose.Header{Algorithm: fapi.ES256, Type: "oauth-authz-req+jwt", KeyID: "rp-oidc"}, payload)
		if err != nil {
			t.Fatalf("jose.Sign: %v", err)
		}
		if err := pushObject(t, requestObj); err == nil || !strings.Contains(err.Error(), "invalid_request_object") {
			t.Fatalf("PushAuthorizationRequest (sub present) = %v, want invalid_request_object", err)
		}
	})
}

// TestNewWiresAutomaticRegistrationIntoClientCredentialsGrant proves
// that once both Config.ClientCredentialsGrant (server-wide) and
// AutomaticRegistration.AllowsClientCredentialsGrant (the automatic-
// registration-specific capability grant) are set, an automatically-
// registered client can use the client_credentials grant — with
// neither switch alone being sufficient.
func TestNewWiresAutomaticRegistrationIntoClientCredentialsGrant(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)

	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	params := []server.FormParameter{
		formParam("grant_type", "client_credentials"),
		formParam("client_assertion", assertion),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("scope", "accounts"),
	}
	// The RP's metadata never sets tls_client_certificate_bound_access_tokens,
	// so the resolved client defaults to DPoP sender-constraining — a DPoP
	// proof is required, exactly as it would be for any statically
	// registered DPoP client.
	dpopProofs := []string{createDPoPProof(t, generateKey(t), f.now)}

	t.Run("disabled by default", func(t *testing.T) {
		srv := newAutomaticRegistrationTestServer(t, f)
		if _, err := srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP: server.FormRequest{Parameters: params}, DPoPProofs: dpopProofs,
		}); err == nil {
			t.Fatalf("RequestClientCredentialsToken (neither switch set) = nil error, want error")
		}
	})

	t.Run("still disabled with only the automatic-registration switch set", func(t *testing.T) {
		srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
			cfg.AutomaticRegistration.AllowsClientCredentialsGrant = true
		})
		if _, err := srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP: server.FormRequest{Parameters: params}, DPoPProofs: dpopProofs,
		}); err == nil {
			t.Fatalf("RequestClientCredentialsToken (server-wide switch not set) = nil error, want error")
		}
	})

	t.Run("succeeds with both switches set", func(t *testing.T) {
		srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
			cfg.ClientCredentialsGrant = true
			cfg.AutomaticRegistration.AllowsClientCredentialsGrant = true
		})
		if _, err := srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP: server.FormRequest{Parameters: params}, DPoPProofs: dpopProofs,
		}); err != nil {
			t.Fatalf("RequestClientCredentialsToken (both switches set) = %v, want nil error", err)
		}
	})

	t.Run("rejected when the RP's auth method is not in AllowedClientAuthMethods", func(t *testing.T) {
		srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
			cfg.ClientCredentialsGrant = true
			cfg.AutomaticRegistration.AllowsClientCredentialsGrant = true
			cfg.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodTLSClientAuth}
		})
		_, err := srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP: server.FormRequest{Parameters: params}, DPoPProofs: dpopProofs,
		})
		if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
			t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
		}
	})
}

// TestNewWiresAutomaticRegistrationIntoBeginBackchannelAuthentication
// proves that once AutomaticRegistration.AllowsCIBA is set, an
// automatically-registered client's own
// backchannel_authentication_request_signing_alg metadata (always
// published by this fixture's RP, but otherwise ignored per
// federation's own tests) takes effect and CIBA succeeds; it stays
// disabled without that switch even though the RP publishes the same
// metadata.
func TestNewWiresAutomaticRegistrationIntoBeginBackchannelAuthentication(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	configureCIBA := func(cfg *server.Config, deps *server.Dependencies) {
		cfg.Endpoints.BackchannelAuthentication = backchannelEndpoint
		cfg.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
		cfg.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
		cfg.Limits.MaxBackchannelAuthenticationRequestLifetime = time.Minute
		cfg.Limits.BackchannelAuthenticationPollInterval = time.Second
		deps.Backchannel = memstore.NewBackchannelAuthenticationStore()
		deps.BackchannelNotifier = server.NoBackchannelNotifications{}
	}

	requestObj, err := requestobject.Create(requestobject.CreateParams{
		Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second, Parameters: standardBackchannelParams(t),
	})
	if err != nil {
		t.Fatalf("requestobject.Create: %v", err)
	}
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	beginParams := backchannelFormParams(assertion, requestObj)

	t.Run("disabled without AllowsCIBA", func(t *testing.T) {
		srv := newAutomaticRegistrationTestServer(t, f, configureCIBA)
		// BeginBackchannelAuthentication reports a rejection via its own
		// BackchannelAuthenticationAction sum type, not a Go error — see
		// its own doc comment / backchannelBeginFail.
		action, err := srv.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
			HTTP: server.FormRequest{Parameters: beginParams},
		})
		if err != nil {
			t.Fatalf("BeginBackchannelAuthentication: %v", err)
		}
		localErr, ok := action.(server.BackchannelAuthenticationLocalError)
		if !ok {
			t.Fatalf("action = %T, want server.BackchannelAuthenticationLocalError (AllowsCIBA not set)", action)
		}
		if localErr.Error.Code() != server.ErrorUnauthorizedClient {
			t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorUnauthorizedClient)
		}
	})

	t.Run("succeeds with AllowsCIBA", func(t *testing.T) {
		srv := newAutomaticRegistrationTestServer(t, f, configureCIBA, func(cfg *server.Config, deps *server.Dependencies) {
			cfg.AutomaticRegistration.AllowsCIBA = true
		})
		action, err := srv.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
			HTTP: server.FormRequest{Parameters: beginParams},
		})
		if err != nil {
			t.Fatalf("BeginBackchannelAuthentication (AllowsCIBA set) = %v, want nil error", err)
		}
		required, ok := action.(server.BackchannelInteractionRequired)
		if !ok {
			t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
		}
		if got := required.Interaction.ClientDisplay.Name; got != testFederatedClientName {
			t.Errorf("ClientDisplay.Name = %q, want %q", got, testFederatedClientName)
		}
	})
}
