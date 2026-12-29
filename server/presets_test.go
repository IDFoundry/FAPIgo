package server_test

import (
	"context"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestRecommendedPresetsProduceAWorkingServer is the real end-to-end
// check that RecommendedLimits/RecommendedAlgorithms aren't just
// individually-plausible values: combined with each other and with the
// real memstore/ephemeral reference implementations (not hand-rolled
// test fakes), server.New must actually accept the result.
func TestRecommendedPresetsProduceAWorkingServer(t *testing.T) {
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	cfg := server.Config{
		Subjects:   server.PublicSubjects(),
		Issuer:     issuer,
		Endpoints:  testEndpoints(t),
		Profile:    server.ProfileFAPISecurity,
		Algorithms: server.RecommendedAlgorithms(),
		Limits:     server.RecommendedLimits(),
		Assurance:  server.AssuranceDevelopment,
	}

	keyManager, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256,
		keys.IDTokenSigning:     fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ephemeral.NewKeyManager: %v", err)
	}
	clientKeys, err := ephemeral.NewClientKeySource(nil, nil)
	if err != nil {
		t.Fatalf("ephemeral.NewClientKeySource: %v", err)
	}

	deps := server.Dependencies{
		Clients:                memstore.NewClientRepository(nil),
		Transactions:           memstore.NewTransactionStore(),
		Grants:                 memstore.NewGrantStore(),
		Replay:                 memstore.NewReplayStore(),
		ClientKeys:             clientKeys,
		Keys:                   keyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: keyManager, Algorithm: fapi.ES256},
		Revocation:             memstore.NewRevocationStore(),
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
	}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New(RecommendedLimits, RecommendedAlgorithms): %v", err)
	}

	// RecommendedLimits carries a DPoPNonceLifetime, so adding a nonce
	// store needs no other limit.
	deps.Nonces = memstore.NewNonceStore()
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(RecommendedLimits) with a nonce store: %v", err)
	}

	md := srv.Metadata(context.Background())
	assertContains(t, md.TokenEndpointAuthSigningAlgValuesSupported, "ES256", "PS256")
	assertContains(t, md.RequestObjectSigningAlgValuesSupported, "ES256", "PS256")
	assertContains(t, md.IDTokenSigningAlgValuesSupported, "ES256")
}

// TestRecommendedAlgorithmsWorksUnderMessageSigning confirms
// RecommendedAlgorithms' unconditionally-set JARM field satisfies
// New's stricter validation under ProfileFAPISecurityWithMessageSigning
// too, not just the baseline profile.
func TestRecommendedAlgorithmsWorksUnderMessageSigning(t *testing.T) {
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	cfg := server.Config{
		Subjects:   server.PublicSubjects(),
		Issuer:     issuer,
		Endpoints:  testEndpoints(t),
		Profile:    server.ProfileFAPISecurityWithMessageSigning,
		Algorithms: server.RecommendedAlgorithms(),
		Limits:     server.RecommendedLimits(),
		Assurance:  server.AssuranceDevelopment,
	}

	keyManager, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256,
		keys.IDTokenSigning:     fapi.ES256,
		keys.JARMSigning:        fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ephemeral.NewKeyManager: %v", err)
	}
	clientKeys, err := ephemeral.NewClientKeySource(nil, nil)
	if err != nil {
		t.Fatalf("ephemeral.NewClientKeySource: %v", err)
	}

	deps := server.Dependencies{
		Clients:                memstore.NewClientRepository(nil),
		Transactions:           memstore.NewTransactionStore(),
		Grants:                 memstore.NewGrantStore(),
		Replay:                 memstore.NewReplayStore(),
		ClientKeys:             clientKeys,
		Keys:                   keyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: keyManager, Algorithm: fapi.ES256},
		Revocation:             memstore.NewRevocationStore(),
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
	}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New under ProfileFAPISecurityWithMessageSigning: %v", err)
	}
}

// TestRecommendedAlgorithmSetListsFAPI2sAlgorithms: the set is the three
// algorithms FAPI 2.0 §5.4.1 lists, EdDSA under both of its names (RFC
// 9864's Ed25519 too), and RecommendedAlgorithms takes it for client
// assertions and request objects. It leaves DPoPProof to its default,
// which a resource server's own list has to match.
func TestRecommendedAlgorithmSetListsFAPI2sAlgorithms(t *testing.T) {
	want := server.AlgorithmSet{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.Ed25519}
	if set := server.RecommendedAlgorithmSet(); !slices.Equal(set, want) {
		t.Fatalf("RecommendedAlgorithmSet() = %v, want %v", set, want)
	}
	policy := server.RecommendedAlgorithms()
	if !slices.Equal(policy.ClientAssertion, want) || !slices.Equal(policy.RequestObject, want) {
		t.Fatalf("RecommendedAlgorithms() = %+v, want %v for client assertions and request objects", policy, want)
	}
	if len(policy.DPoPProof) != 0 {
		t.Fatalf("RecommendedAlgorithms().DPoPProof = %v, want it left empty for the default", policy.DPoPProof)
	}
}

func assertContains(t *testing.T, got []string, want ...string) {
	t.Helper()
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%v does not contain %q", got, w)
		}
	}
}

// TestRecommendedLimitsAcceptMessageSigningRequestObjectWindows checks
// that a server on RecommendedLimits accepts request objects signed with
// a window of a few minutes, as Message Signing clients commonly do (the
// OIDF conformance suite uses exp - nbf = 300s; Message Signing §5.3.1
// allows up to 60 minutes), while still refusing one past its own limit.
func TestRecommendedLimitsAcceptMessageSigningRequestObjectWindows(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	cfg := h.cfg
	cfg.Limits = server.RecommendedLimits()
	srv, err := server.New(cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New with RecommendedLimits: %v", err)
	}
	h.server = srv

	cases := []struct {
		lifetime time.Duration
		wantErr  bool
	}{
		{lifetime: 300 * time.Second, wantErr: false},
		{lifetime: 10 * time.Minute, wantErr: false},
		{lifetime: 11 * time.Minute, wantErr: true},
	}
	for _, c := range cases {
		obj, err := requestobject.Create(requestobject.CreateParams{
			Signer: h.key, Algorithm: fapi.ES256,
			ClientID: testClientID.String(), Audience: testIssuer,
			Now: h.now, Lifetime: c.lifetime, Parameters: withClientID(t, standardAuthParams(t)),
		})
		if err != nil {
			t.Fatalf("requestobject.Create: %v", err)
		}
		_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP: server.FormRequest{Parameters: []server.FormParameter{
				formParam("client_assertion", h.clientAssertion(t)),
				formParam("client_assertion_type", clientassertion.AssertionType),
				formParam("request", obj),
			}},
		})
		if (err != nil) != c.wantErr {
			t.Errorf("request object with exp - nbf = %v: err = %v, want error %v", c.lifetime, err, c.wantErr)
		}
	}
}

// TestRecommendedLimitsDPoPNonceLifetimeFitsProduction checks
// RecommendedLimits' DPoPNonceLifetime is set and within
// AssuranceProduction's 15-minute ceiling.
func TestRecommendedLimitsDPoPNonceLifetimeFitsProduction(t *testing.T) {
	got := server.RecommendedLimits().DPoPNonceLifetime
	if got <= 0 || got > 15*time.Minute {
		t.Fatalf("RecommendedLimits().DPoPNonceLifetime = %v, want within (0, 15m]", got)
	}
}

// TestRecommendedPresetsStayInFAPIProfile: the presets, and so every
// server built from them (cmd/conformance-as among them), name only
// algorithms FAPI 2.0 permits, so they never need ExtensionAlgorithms.
func TestRecommendedPresetsStayInFAPIProfile(t *testing.T) {
	for name, preset := range map[string]any{
		"RecommendedAlgorithms":   server.RecommendedAlgorithms(),
		"RecommendedAlgorithmSet": server.RecommendedAlgorithmSet(),
		"FAPICIBAAlgorithmSet":    server.FAPICIBAAlgorithmSet(),
	} {
		if path, alg, found := extalg.Find(preset); found {
			t.Errorf("%s: %s is %v, outside FAPI 2.0", name, path, alg)
		}
	}
}

// TestFAPICIBAAlgorithmSetIsFAPICIBAsTwoNames: the set is exactly the
// two algorithms FAPI-CIBA §7.10 allows, PS256 then ES256, with neither
// EdDSA nor Ed25519, and a caller changing one copy leaves the next
// alone.
func TestFAPICIBAAlgorithmSetIsFAPICIBAsTwoNames(t *testing.T) {
	set := server.FAPICIBAAlgorithmSet()
	if want := (server.AlgorithmSet{fapi.PS256, fapi.ES256}); !slices.Equal(set, want) {
		t.Fatalf("FAPICIBAAlgorithmSet() = %v, want exactly %v", set, want)
	}
	set[0] = fapi.EdDSA
	if again := server.FAPICIBAAlgorithmSet(); again.Contains(fapi.EdDSA) {
		t.Fatalf("FAPICIBAAlgorithmSet() = %v after a caller changed an earlier copy", again)
	}
}

// TestFAPICIBAAlgorithmSetHoldsCIBARequestsToIt covers the set as
// Algorithms.BackchannelAuthenticationRequest: metadata advertises only
// PS256 and ES256 for CIBA's signed requests, a request from a client
// registered for ES256 is accepted, and one from a client registered for
// EdDSA is refused.
func TestFAPICIBAAlgorithmSetHoldsCIBARequestsToIt(t *testing.T) {
	useSet := func(cfg *server.Config) {
		cfg.Algorithms.BackchannelAuthenticationRequest = server.FAPICIBAAlgorithmSet()
	}
	begin := func(t *testing.T, h harness) backchannelAction {
		t.Helper()
		action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
			HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, standardBackchannelParams(t)))},
		})
		if err != nil {
			t.Fatalf("BeginBackchannelAuthentication: %v", err)
		}
		return action
	}

	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), useSet)
	if got, want := h.server.Metadata(context.Background()).BackchannelAuthenticationRequestSigningAlgValuesSupported, []string{"PS256", "ES256"}; !slices.Equal(got, want) {
		t.Fatalf("BackchannelAuthenticationRequestSigningAlgValuesSupported = %v, want %v", got, want)
	}
	if action := begin(t, h); !isBackchannelInteractionRequired(action) {
		t.Fatalf("client registered for ES256: action = %#v, want server.BackchannelInteractionRequired", action)
	}

	eddsa := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), useSet, func(deps *server.Dependencies) {
		client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
			ID:                       testClientID,
			RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
			ClientAssertionAlgorithm: fapi.ES256,
			AllowedScopes:            []string{"openid", "accounts"},
			BackchannelAuthenticationRequestAlgorithm: fapi.EdDSA,
		})
		if err != nil {
			t.Fatalf("NewRegisteredClient: %v", err)
		}
		deps.Clients = &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}}
	})
	local, ok := begin(t, eddsa).(backchannelLocalError)
	if !ok {
		t.Fatal("client registered for EdDSA: action isn't backchannelLocalError")
	}
	const want = "backchannel authentication request algorithm is not permitted"
	if local.Error.Code() != server.ErrorInvalidRequest || local.Error.PublicDescription() != want {
		t.Fatalf("client registered for EdDSA: %v, want invalid_request %q", local.Error, want)
	}
}
