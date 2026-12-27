package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// clientlessTokenRequest is a pre-authorized code token request without
// client authentication, carrying proofs as its DPoP header.
func clientlessTokenRequest(t *testing.T, proofs ...string) server.TokenEndpointRequest {
	t.Helper()
	return extensionTokenRequest(t, preAuthorizedForm(), dpopHeader(proofs...), nil)
}

func wantAuditedDPoPVerification(t *testing.T, h harness, outcome server.AuditOutcome) {
	t.Helper()
	last := lastAudit(t, h)
	if last.Type != server.AuditEventVerifyTokenRequestDPoP || last.Outcome != outcome || last.ClientID != "" {
		t.Errorf("last audit event = %+v, want a VerifyTokenRequestDPoP event with outcome %v and no client ID", last, outcome)
	}
}

func TestVerifyTokenRequestDPoP(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	binding, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", h.now)))
	if err != nil {
		t.Fatalf("VerifyTokenRequestDPoP: %v", err)
	}
	want, err := jwkThumbprintFor(dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	if binding.Thumbprint != want.String() || binding.NextDPoPNonce != "" {
		t.Errorf("binding = %+v, want the DPoP key's thumbprint %s and no nonce", binding, want)
	}
	wantAuditedDPoPVerification(t, h, server.AuditOutcomeSuccess)
}

func TestVerifyTokenRequestDPoPRefusesBadProofs(t *testing.T) {
	dpopKey := generateKey(t)
	for name, proofs := range map[string]func(now time.Time) []string{
		"no proof": func(time.Time) []string { return nil },
		"two proofs": func(now time.Time) []string {
			return []string{dpopProofAt(t, dpopKey, testTokenEndpoint, "", now), dpopProofAt(t, dpopKey, testTokenEndpoint, "", now)}
		},
		"another endpoint": func(now time.Time) []string {
			return []string{dpopProofAt(t, dpopKey, "https://as.example/par", "", now)}
		},
		"another method": func(now time.Time) []string {
			return []string{dpopProofForMethod(t, dpopKey, "GET", now)}
		},
		"stale proof": func(now time.Time) []string {
			return []string{dpopProofAt(t, dpopKey, testTokenEndpoint, "", now.Add(-time.Hour))}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			_, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, proofs(h.now)...))
			var serr *server.Error
			if !errors.As(err, &serr) || serr.HTTPStatus() != 400 {
				t.Fatalf("VerifyTokenRequestDPoP = %v, want a 400 refusal", err)
			}
			wantAuditedDPoPVerification(t, h, server.AuditOutcomeFailure)
			checkAuditCause(t, lastFailure(t, h.audit, server.AuditEventVerifyTokenRequestDPoP), err)
		})
	}
}

func dpopProofForMethod(t *testing.T, key *ecdsa.PrivateKey, method string, now time.Time) string {
	t.Helper()
	u, err := url.Parse(testTokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{Signer: key, Algorithm: fapi.ES256, Method: method, URL: u, Now: now})
	if err != nil {
		t.Fatalf("dpop.CreateProof: %v", err)
	}
	return proof
}

func TestVerifyTokenRequestDPoPRefusesReplay(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	proof := dpopProofAt(t, generateKey(t), testTokenEndpoint, "", h.now)
	if _, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, proof)); err != nil {
		t.Fatalf("VerifyTokenRequestDPoP: %v", err)
	}
	if _, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, proof)); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("VerifyTokenRequestDPoP(the same proof again) = %v, want invalid_dpop_proof", err)
	}
}

// TestVerifyTokenRequestDPoPSharesReplayWithAuthorizationCode covers one
// replay record for the token endpoint: a proof the server's own
// authorization code grant accepted is refused without a client, and the
// other way round.
func TestVerifyTokenRequestDPoPSharesReplayWithAuthorizationCode(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	ctx := context.Background()
	exchange := func(proof string) error {
		code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
		_, err := h.server.ExchangeAuthorizationCode(ctx, server.AuthorizationCodeExchangeRequest{
			HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
			DPoPProofs: []string{proof},
		})
		return err
	}

	proof := createDPoPProof(t, generateKey(t), h.now)
	if err := exchange(proof); err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if _, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, proof)); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("VerifyTokenRequestDPoP(proof the authorization code grant used) = %v, want invalid_dpop_proof", err)
	}

	second := createDPoPProof(t, generateKey(t), h.now)
	if _, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, second)); err != nil {
		t.Fatalf("VerifyTokenRequestDPoP: %v", err)
	}
	if err := exchange(second); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("ExchangeAuthorizationCode(proof used without a client) = %v, want invalid_dpop_proof", err)
	}
}

// TestVerifyTokenRequestDPoPSharesReplayWithBinding covers the same for
// an embedder's grant with an authenticated client.
func TestVerifyTokenRequestDPoPSharesReplayWithBinding(t *testing.T) {
	h := newHarnessWithAttestationClientCredentials(t, generateKey(t))
	ctx := context.Background()
	dpopKey := generateKey(t)

	proof := dpopProofAt(t, dpopKey, testTokenEndpoint, "", h.now)
	if _, err := h.server.VerifyTokenRequestBinding(ctx, registeredClient(t, h), clientlessTokenRequest(t, proof)); err != nil {
		t.Fatalf("VerifyTokenRequestBinding: %v", err)
	}
	if _, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, proof)); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("VerifyTokenRequestDPoP(proof VerifyTokenRequestBinding accepted) = %v, want invalid_dpop_proof", err)
	}

	second := dpopProofAt(t, dpopKey, testTokenEndpoint, "", h.now)
	if _, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, second)); err != nil {
		t.Fatalf("VerifyTokenRequestDPoP: %v", err)
	}
	if _, err := h.server.VerifyTokenRequestBinding(ctx, registeredClient(t, h), clientlessTokenRequest(t, second)); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("VerifyTokenRequestBinding(proof VerifyTokenRequestDPoP accepted) = %v, want invalid_dpop_proof", err)
	}
}

func TestVerifyTokenRequestDPoPNonces(t *testing.T) {
	h, _ := newHarnessWithNonces(t)
	dpopKey := generateKey(t)

	_, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", h.now)))
	var challenge *server.Error
	if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.NextDPoPNonce() == "" {
		t.Fatalf("VerifyTokenRequestDPoP(no nonce) = %v, want use_dpop_nonce carrying a nonce", err)
	}

	binding, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, challenge.NextDPoPNonce(), h.now)))
	if err != nil {
		t.Fatalf("VerifyTokenRequestDPoP(with the nonce): %v", err)
	}
	if binding.NextDPoPNonce == "" {
		t.Error("NextDPoPNonce is empty, want the nonce to use next")
	}
}

// newTokenRequestDPoPVerifier is a development TokenRequestDPoPVerifier
// for testTokenEndpoint over replay, with cfg and deps adjusted by
// mutate, if given.
func newTokenRequestDPoPVerifier(t *testing.T, replay storage.ReplayStore, now time.Time, mutate func(*server.TokenRequestDPoPConfig, *server.TokenRequestDPoPDependencies)) (*server.TokenRequestDPoPVerifier, *fakeAuditSink) {
	t.Helper()
	tokenEndpoint, err := fapi.ParseEndpointURL(testTokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	audit := &fakeAuditSink{}
	cfg := server.TokenRequestDPoPConfig{
		Limits:        server.TokenRequestDPoPLimits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second},
		TokenEndpoint: tokenEndpoint,
		Assurance:     server.AssuranceDevelopment,
	}
	deps := server.TokenRequestDPoPDependencies{Replay: replay, Clock: fixedClock{now: now}, Audit: audit}
	if mutate != nil {
		mutate(&cfg, &deps)
	}
	v, err := server.NewTokenRequestDPoPVerifier(cfg, deps)
	if err != nil {
		t.Fatalf("NewTokenRequestDPoPVerifier: %v", err)
	}
	return v, audit
}

func TestTokenRequestDPoPVerifier(t *testing.T) {
	now := time.Now()
	v, audit := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, nil)
	dpopKey := generateKey(t)
	binding, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", now)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want, err := jwkThumbprintFor(dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	if binding.Thumbprint != want.String() || binding.NextDPoPNonce != "" {
		t.Errorf("binding = %+v, want the DPoP key's thumbprint %s and no nonce", binding, want)
	}
	events := audit.all()
	if len(events) != 1 || events[0].Type != server.AuditEventVerifyTokenRequestDPoP || events[0].Outcome != server.AuditOutcomeSuccess || events[0].ClientID != "" {
		t.Errorf("audit events = %+v, want one successful VerifyTokenRequestDPoP event with no client ID", events)
	}
}

// TestTokenRequestDPoPVerifierAtTheMTLSAlias: the verifier has no mTLS
// alias, so a request routed to one is the deployment's mistake (500),
// as at a Server configuring none.
func TestTokenRequestDPoPVerifierAtTheMTLSAlias(t *testing.T) {
	now := time.Now()
	v, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, nil)
	req := clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenAlias, "", now))
	req.SetEndpointRoute(server.MTLSEndpointAlias)
	_, err := v.Verify(context.Background(), req)
	wantRouteError(t, "alias route", err, server.ErrorServerError, 500, "cannot determine DPoP request target", routeSetterNames...)
}

// TestTokenRequestDPoPVerifierRecordsProofsAsAServerDoes: a verifier
// records a proof under the same replay key a Server's own token
// endpoint does, so over one store a Server refuses a proof the
// verifier accepted. It shows the two share one proof check, not that a
// deployment should run both at one endpoint.
func TestTokenRequestDPoPVerifierRecordsProofsAsAServerDoes(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	ctx := context.Background()
	v, _ := newTokenRequestDPoPVerifier(t, h.deps.Replay, h.now, nil)

	proof := createDPoPProof(t, generateKey(t), h.now)
	if _, err := v.Verify(ctx, clientlessTokenRequest(t, proof)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, proof)); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("VerifyTokenRequestDPoP(proof the verifier accepted) = %v, want invalid_dpop_proof", err)
	}
}

// TestTokenRequestDPoPVerifierAlgorithmsAndRSAFloor: the verifier holds
// proofs to its own DPoPProofAlgorithms, ExtensionAlgorithms and
// MinRSAModulusBits, as a Server holds them to its Config's.
func TestTokenRequestDPoPVerifierAlgorithmsAndRSAFloor(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name   string
		mutate func(*server.TokenRequestDPoPConfig)
		proof  func() string
		want   error // nil: accepted
	}{
		{"unlisted ES256", func(c *server.TokenRequestDPoPConfig) { c.DPoPProofAlgorithms = server.AlgorithmSet{fapi.EdDSA} },
			func() string { return dpopProofSignedWith(t, fapi.ES256, testTokenEndpoint, now) }, dpop.ErrAlgorithmNotAllowed},
		{"listed extension ES384", func(c *server.TokenRequestDPoPConfig) {
			c.DPoPProofAlgorithms, c.ExtensionAlgorithms = server.AlgorithmSet{fapi.ES384}, true
		}, func() string { return dpopProofSignedWith(t, fapi.ES384, testTokenEndpoint, now) }, nil},
		{"RSA key under the floor", func(c *server.TokenRequestDPoPConfig) { c.Limits.MinRSAModulusBits = floorTestFloor },
			func() string { return expensiveRSADPoPProof(2048, 65537, now, testTokenEndpoint) }, jose.ErrRSAKeyTooSmall},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, func(cfg *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) { tc.mutate(cfg) })
			_, err := v.Verify(context.Background(), clientlessTokenRequest(t, tc.proof()))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if serverErrorCode(t, err) != server.ErrorInvalidDPoPProof || !errors.Is(err, tc.want) {
				t.Fatalf("Verify = %v, want invalid_dpop_proof caused by %v", err, tc.want)
			}
		})
	}
}

func TestTokenRequestDPoPVerifierNonces(t *testing.T) {
	now := time.Now()
	v, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, func(cfg *server.TokenRequestDPoPConfig, deps *server.TokenRequestDPoPDependencies) {
		cfg.Limits.DPoPNonceLifetime = time.Minute
		deps.Nonces = memstore.NewNonceStore()
		deps.Random = rand.Reader
	})
	dpopKey := generateKey(t)

	_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", now)))
	var challenge *server.Error
	if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.HTTPStatus() != 400 || challenge.NextDPoPNonce() == "" {
		t.Fatalf("Verify(no nonce) = %v, want a 400 use_dpop_nonce carrying a nonce", err)
	}

	binding, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, challenge.NextDPoPNonce(), now)))
	if err != nil {
		t.Fatalf("Verify(with the nonce): %v", err)
	}
	if binding.NextDPoPNonce == "" {
		t.Error("NextDPoPNonce is empty, want the nonce to use next")
	}
}

// TestTokenRequestDPoPVerifierDeclinedNonces: with NoDPoPNonces{}, a
// proof without a nonce is accepted, and no nonce is handed out.
func TestTokenRequestDPoPVerifierDeclinedNonces(t *testing.T) {
	now := time.Now()
	v, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, func(_ *server.TokenRequestDPoPConfig, deps *server.TokenRequestDPoPDependencies) {
		deps.Nonces = server.NoDPoPNonces{}
	})
	binding, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, "", now)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if binding.NextDPoPNonce != "" {
		t.Errorf("NextDPoPNonce = %q, want none", binding.NextDPoPNonce)
	}
}

// validTokenRequestDPoPSetup is a production TokenRequestDPoPConfig and
// TokenRequestDPoPDependencies NewTokenRequestDPoPVerifier accepts,
// declining nonces: nothing beyond the verifier's own settings.
func validTokenRequestDPoPSetup(t *testing.T) (server.TokenRequestDPoPConfig, server.TokenRequestDPoPDependencies) {
	t.Helper()
	tokenEndpoint, err := fapi.ParseEndpointURL(testTokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	return server.TokenRequestDPoPConfig{
		Limits:        server.TokenRequestDPoPLimits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 10 * time.Second},
		TokenEndpoint: tokenEndpoint,
		Assurance:     server.AssuranceProduction,
		Deployment:    server.DeploymentSingleInstance,
	}, server.TokenRequestDPoPDependencies{
		Replay: &fakeReplayStore{},
		Nonces: server.NoDPoPNonces{},
		Clock:  server.SystemClock{},
		Audit:  &fakeAuditSink{},
	}
}

// TestNewTokenRequestDPoPVerifier covers each refusal of
// NewTokenRequestDPoPVerifier once, from a valid production setup: the
// checks every level makes, then AssuranceProduction's own. Each case's
// error must name what was refused.
func TestNewTokenRequestDPoPVerifier(t *testing.T) {
	if _, err := server.NewTokenRequestDPoPVerifier(validTokenRequestDPoPSetup(t)); err != nil {
		t.Fatalf("NewTokenRequestDPoPVerifier(valid production setup): %v", err)
	}
	loopback, err := fapi.ParseEndpointURL("http://localhost:8080/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatal(err)
	}
	withNonces := func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
		c.Limits.DPoPNonceLifetime, d.Nonces, d.Random = time.Minute, capNonceStore{caps: storage.Capabilities{Durable: true}}, rand.Reader
	}
	development := func(c *server.TokenRequestDPoPConfig) { c.Assurance = server.AssuranceDevelopment }
	for name, tc := range map[string]struct {
		mutate func(*server.TokenRequestDPoPConfig, *server.TokenRequestDPoPDependencies)
		want   string
	}{
		"invalid assurance": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) { c.Assurance = 0 }, "TokenRequestDPoPConfig.Assurance is invalid"},
		"no token endpoint": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.TokenEndpoint = fapi.URL{}
		}, "TokenRequestDPoPConfig.TokenEndpoint is required"},
		"no proof age": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.Limits.MaxDPoPProofAge = 0
		}, "TokenRequestDPoPConfig.Limits.MaxDPoPProofAge must be positive"},
		"negative clock skew": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.Limits.MaxClockSkew = -time.Second
		}, "TokenRequestDPoPConfig.Limits.MaxClockSkew must not be negative"},
		"RSA floor out of range": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.Limits.MinRSAModulusBits = 1024
		}, "TokenRequestDPoPConfig.Limits.MinRSAModulusBits"},
		"invalid algorithm": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.DPoPProofAlgorithms = server.AlgorithmSet{0}
		}, "TokenRequestDPoPConfig.DPoPProofAlgorithms contains an invalid algorithm"},
		"ML-DSA-65 without the opt-in": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.DPoPProofAlgorithms = server.AlgorithmSet{fapi.MLDSA65}
		}, "set TokenRequestDPoPConfig.ExtensionAlgorithms"},
		"ML-DSA-65": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.DPoPProofAlgorithms, c.ExtensionAlgorithms = server.AlgorithmSet{fapi.MLDSA65}, true
		}, "client assertions, request objects and ID tokens only"},
		"ML-DSA-87": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			development(c)
			c.DPoPProofAlgorithms, c.ExtensionAlgorithms = server.AlgorithmSet{fapi.MLDSA87}, true
		}, "client assertions, request objects and ID tokens only"},
		"typed nil": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			development(c)
			d.Replay = (*fakeReplayStore)(nil)
		}, "TokenRequestDPoPDependencies.Replay is a nil"},
		"no replay": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			development(c)
			d.Replay = nil
		}, "TokenRequestDPoPDependencies.Replay is required"},
		"no clock": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			development(c)
			d.Clock = nil
		}, "TokenRequestDPoPDependencies.Clock is required"},
		"nonces without a lifetime": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			development(c)
			withNonces(c, d)
			c.Limits.DPoPNonceLifetime = 0
		}, "TokenRequestDPoPConfig.Limits.DPoPNonceLifetime must be positive"},
		"nonces without random": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			development(c)
			withNonces(c, d)
			d.Random = nil
		}, "TokenRequestDPoPDependencies.Random is required when TokenRequestDPoPDependencies.Nonces is set"},

		"production: no deployment": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) { c.Deployment = 0 }, "TokenRequestDPoPConfig.Deployment is required"},
		"production: clock skew under 10s": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			c.Limits.MaxClockSkew = 5 * time.Second
		}, "TokenRequestDPoPConfig.Limits.MaxClockSkew must be between"},
		"production: proof age over 5m": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			c.Limits.MaxDPoPProofAge = 6 * time.Minute
		}, "TokenRequestDPoPConfig.Limits.MaxDPoPProofAge must be at most"},
		"production: nonce lifetime over 15m": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			c.Limits.DPoPNonceLifetime = 16 * time.Minute
		}, "TokenRequestDPoPConfig.Limits.DPoPNonceLifetime must be at most"},
		"production: loopback token endpoint": {func(c *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
			c.TokenEndpoint = loopback
		}, "TokenRequestDPoPConfig.TokenEndpoint was parsed with fapi.AllowLoopbackHTTP"},
		"production: replay store not atomic": {func(_ *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			d.Replay = capReplayStore{caps: storage.Capabilities{Durable: true}}
		}, "TokenRequestDPoPDependencies.Replay must declare AtomicConsume"},
		"production: replay store not cross-instance when scaled": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			c.Deployment = server.DeploymentHorizontallyScaled
			d.Replay = capReplayStore{caps: storage.Capabilities{Durable: true, AtomicConsume: true}}
		}, "TokenRequestDPoPDependencies.Replay must declare CrossInstanceConsistent"},
		"production: no nonces": {func(_ *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) { d.Nonces = nil }, "TokenRequestDPoPDependencies.Nonces is required under AssuranceProduction"},
		"production: nonce store not cross-instance when scaled": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			withNonces(c, d)
			c.Deployment = server.DeploymentHorizontallyScaled
			d.Replay = capReplayStore{caps: storage.Capabilities{Durable: true, AtomicConsume: true, CrossInstanceConsistent: true}}
		}, "TokenRequestDPoPDependencies.Nonces must declare CrossInstanceConsistent"},
		"production: no audit": {func(_ *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) { d.Audit = nil }, "TokenRequestDPoPDependencies.Audit is required under AssuranceProduction"},
		"production: undeclared clock": {func(_ *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			d.Clock = undeclaredClock{now: time.Now()}
		}, "TokenRequestDPoPDependencies.Clock must be SystemClock"},
		"production: random not crypto/rand": {func(c *server.TokenRequestDPoPConfig, d *server.TokenRequestDPoPDependencies) {
			withNonces(c, d)
			d.Random = strings.NewReader("not random")
		}, "TokenRequestDPoPDependencies.Random must be crypto/rand.Reader"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, deps := validTokenRequestDPoPSetup(t)
			tc.mutate(&cfg, &deps)
			_, err := server.NewTokenRequestDPoPVerifier(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewTokenRequestDPoPVerifier = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
