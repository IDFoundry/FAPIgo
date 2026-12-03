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

	fapi "github.com/idfoundry/fapigo"
	"github.com/idfoundry/fapigo/internal/dpop"
	"github.com/idfoundry/fapigo/server"
	"github.com/idfoundry/fapigo/storage"
	"github.com/idfoundry/fapigo/storage/memstore"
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
	if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.Nonce() == "" {
		t.Fatalf("VerifyTokenRequestDPoP(no nonce) = %v, want use_dpop_nonce carrying a nonce", err)
	}

	binding, err := h.server.VerifyTokenRequestDPoP(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, challenge.Nonce(), h.now)))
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
		Assurance:       server.AssuranceDevelopment,
		TokenEndpoint:   tokenEndpoint,
		MaxDPoPProofAge: time.Minute,
		MaxClockSkew:    5 * time.Second,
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

// TestTokenRequestDPoPVerifierAtTheMTLSAlias: a request routed to the
// alias is checked against MTLSTokenEndpoint, and is the deployment's
// mistake (500) when none is configured.
func TestTokenRequestDPoPVerifierAtTheMTLSAlias(t *testing.T) {
	now := time.Now()
	verifyAtAlias := func(v *server.TokenRequestDPoPVerifier) error {
		req := clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenAlias, "", now))
		req.SetEndpointRoute(server.MTLSEndpointAlias)
		_, err := v.Verify(context.Background(), req)
		return err
	}

	withAlias, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, func(cfg *server.TokenRequestDPoPConfig, _ *server.TokenRequestDPoPDependencies) {
		alias, err := fapi.ParseEndpointURL(testTokenAlias)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MTLSTokenEndpoint = alias
	})
	if err := verifyAtAlias(withAlias); err != nil {
		t.Errorf("Verify(proof for the alias, at the alias): %v", err)
	}

	withoutAlias, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, nil)
	wantRouteError(t, "alias route, no alias", verifyAtAlias(withoutAlias), server.ErrorServerError, 500, "cannot determine DPoP request target", routeSetterNames...)
}

// TestTokenRequestDPoPVerifierSharesReplayWithServer: a verifier and a
// server over the same replay store accept a proof only once between
// them, whichever sees it first.
func TestTokenRequestDPoPVerifierSharesReplayWithServer(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	ctx := context.Background()
	v, _ := newTokenRequestDPoPVerifier(t, h.deps.Replay, h.now, nil)
	exchange := func(proof string) error {
		code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
		_, err := h.server.ExchangeAuthorizationCode(ctx, server.AuthorizationCodeExchangeRequest{
			HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
			DPoPProofs: []string{proof},
		})
		return err
	}

	proof := createDPoPProof(t, generateKey(t), h.now)
	if _, err := v.Verify(ctx, clientlessTokenRequest(t, proof)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := exchange(proof); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("ExchangeAuthorizationCode(proof the verifier accepted) = %v, want invalid_dpop_proof", err)
	}

	second := createDPoPProof(t, generateKey(t), h.now)
	if err := exchange(second); err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if _, err := v.Verify(ctx, clientlessTokenRequest(t, second)); serverErrorCode(t, err) != server.ErrorInvalidDPoPProof {
		t.Fatalf("Verify(proof the server accepted) = %v, want invalid_dpop_proof", err)
	}
}

func TestTokenRequestDPoPVerifierNonces(t *testing.T) {
	now := time.Now()
	v, _ := newTokenRequestDPoPVerifier(t, &fakeReplayStore{}, now, func(cfg *server.TokenRequestDPoPConfig, deps *server.TokenRequestDPoPDependencies) {
		cfg.DPoPNonceLifetime = time.Minute
		deps.Nonces = memstore.NewNonceStore()
		deps.Random = rand.Reader
	})
	dpopKey := generateKey(t)

	_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", now)))
	var challenge *server.Error
	if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.HTTPStatus() != 400 || challenge.Nonce() == "" {
		t.Fatalf("Verify(no nonce) = %v, want a 400 use_dpop_nonce carrying a nonce", err)
	}

	binding, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, challenge.Nonce(), now)))
	if err != nil {
		t.Fatalf("Verify(with the nonce): %v", err)
	}
	if binding.NextDPoPNonce == "" {
		t.Error("NextDPoPNonce is empty, want the nonce to use next")
	}
}

// TestNewTokenRequestDPoPVerifierUnderProduction: production needs
// nothing beyond the verifier's own dependencies, and refuses a replay
// store that doesn't declare what production depends on.
func TestNewTokenRequestDPoPVerifierUnderProduction(t *testing.T) {
	tokenEndpoint, err := fapi.ParseEndpointURL(testTokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		replay  storage.ReplayStore
		wantErr string
	}{
		"declared durable":      {&fakeReplayStore{}, ""},
		"undeclared (memstore)": {memstore.NewReplayStore(), "replay must implement storage.StoreAssurance"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := server.NewTokenRequestDPoPVerifier(server.TokenRequestDPoPConfig{
				Assurance:       server.AssuranceProduction,
				Deployment:      server.DeploymentSingleInstance,
				TokenEndpoint:   tokenEndpoint,
				MaxDPoPProofAge: time.Minute,
				MaxClockSkew:    10 * time.Second,
			}, server.TokenRequestDPoPDependencies{
				Replay: tc.replay,
				Nonces: server.NoDPoPNonces{},
				Clock:  server.SystemClock{},
				Audit:  &fakeAuditSink{},
			})
			if tc.wantErr == "" && err != nil {
				t.Fatalf("NewTokenRequestDPoPVerifier: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("NewTokenRequestDPoPVerifier = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}
