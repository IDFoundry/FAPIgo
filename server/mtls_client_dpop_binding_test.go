package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// The tests in this file cover what the PAR and backchannel
// authentication endpoints do with DPoP from a client registered
// storage.SenderConstrainMTLS. Its tokens are bound to its certificate,
// and the token endpoint ignores its DPoP proofs and looks its codes and
// auth_req_ids up under no DPoP key, so both endpoints ignore a DPoP
// header from it, as the token endpoint does, and refuse its dpop_jkt:
// a code or auth_req_id bound to a DPoP key could never be redeemed.

// mtlsClientDPoPJKTRefusal is the error_description of the
// invalid_request refusing an mTLS client's dpop_jkt.
const mtlsClientDPoPJKTRefusal = "dpop_jkt is not accepted from a client whose tokens are bound to its TLS client certificate"

// testOtherDPoPURL is a URL that is none of this server's endpoints: a
// proof naming it fails verification at any of them.
const testOtherDPoPURL = "https://other.example/endpoint"

// senderConstrainMTLS is a newHarnessWithNonces client mutation
// registering testClientID storage.SenderConstrainMTLS.
func senderConstrainMTLS(cfg *storage.RegisteredClientConfig) {
	cfg.SenderConstrain = storage.SenderConstrainMTLS
}

// registerMTLSBound re-registers testClientID in h as
// newHarnessWithSenderConstrainMTLS registers it: request objects
// allowed, tokens bound to its certificate.
func registerMTLSBound(t *testing.T, h harness) {
	t.Helper()
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   fapi.ES256,
		SenderConstrain:          storage.SenderConstrainMTLS,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	h.clients.clients[testClientID] = client
}

// pushedRequestParams is a plain pushed authorization request from
// testClientID asking for what codeForPushed grants, plus extra.
func pushedRequestParams(t *testing.T, h harness, extra ...server.FormParameter) []server.FormParameter {
	t.Helper()
	params := []server.FormParameter{
		formParam("client_assertion", h.clientAssertion(t)),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("response_type", "code"),
		formParam("redirect_uri", testRedirectURI),
		formParam("scope", "openid accounts offline_access"),
		formParam("code_challenge", testCodeChallenge),
		formParam("code_challenge_method", "S256"),
		formParam("state", "opaque-state"),
	}
	return append(params, extra...)
}

// exchangeOverMTLS exchanges code over a connection presenting cert,
// with proofs as the request's DPoP header values.
func exchangeOverMTLS(t *testing.T, h harness, code string, cert *x509.Certificate, proofs []string) (server.TokenResult, error) {
	t.Helper()
	return h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:            server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs:      proofs,
		PeerCertificate: cert,
	})
}

// pollBackchannelOverMTLS polls for authReqID over a connection
// presenting cert, with proofs as the request's DPoP header values.
func pollBackchannelOverMTLS(t *testing.T, h harness, authReqID string, cert *x509.Certificate, proofs []string) (server.TokenResult, error) {
	t.Helper()
	return h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", authReqID),
		}},
		DPoPProofs:      proofs,
		PeerCertificate: cert,
	})
}

// requireCertificateBound fails unless result is a Bearer access token
// bound to cert and to no DPoP key.
func requireCertificateBound(t *testing.T, h harness, result server.TokenResult, cert *x509.Certificate) {
	t.Helper()
	if result.TokenType != "Bearer" {
		t.Fatalf("TokenType = %q, want Bearer", result.TokenType)
	}
	parsed, err := token.ParseAccessToken(result.AccessToken.Reveal())
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	validated, err := parsed.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer,
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	if validated.X5TS256 != mtls.Thumbprint(cert) || validated.JKT != "" {
		t.Fatalf("access token cnf = {x5t#S256: %q, jkt: %q}, want {x5t#S256: %q} alone", validated.X5TS256, validated.JKT, mtls.Thumbprint(cert))
	}
}

// errorCodeOf is err's error code, or "" for nil.
func errorCodeOf(t *testing.T, err error) server.ErrorCode {
	t.Helper()
	if err == nil {
		return ""
	}
	return serverErrorCode(t, err)
}

// requireNoStoredDPoPJKT fails unless h stored exactly one pushed
// request, with no dpop_jkt.
func requireNoStoredDPoPJKT(t *testing.T, h harness) {
	t.Helper()
	if len(h.transactions.records) != 1 {
		t.Fatalf("stored pushed requests = %d, want 1", len(h.transactions.records))
	}
	if jkt, bound := storedParameters(t, h.transactions.records[0])["dpop_jkt"]; bound {
		t.Fatalf("stored dpop_jkt = %s, want none for an mTLS-bound client", jkt)
	}
}

// requirePARRefusedDPoPJKT fails unless err refuses an mTLS client's
// dpop_jkt, nothing was stored, and the refusal was audited.
func requirePARRefusedDPoPJKT(t *testing.T, h harness, err error) {
	t.Helper()
	if code := errorCodeOf(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("PushAuthorizationRequest error = %v, want invalid_request", err)
	}
	if got := serverErrorDescription(t, err); got != mtlsClientDPoPJKTRefusal {
		t.Fatalf("error_description = %q, want %q", got, mtlsClientDPoPJKTRefusal)
	}
	if n := len(h.transactions.records); n != 0 {
		t.Fatalf("stored pushed requests = %d, want none", n)
	}
	failures := 0
	for _, e := range h.audit.all() {
		if e.Type == server.AuditEventPushAuthorizationRequest && e.Outcome == server.AuditOutcomeFailure && e.Description == string(server.ErrorInvalidRequest) {
			failures++
		}
	}
	if failures != 1 {
		t.Fatalf("audited PAR invalid_request failures = %d, want 1", failures)
	}
}

// TestMTLSClientDPoPHeaderPolicyMatchesTokenEndpoint pins the policy the
// PAR endpoint applies to an mTLS-bound client's DPoP header to the
// token endpoint's for the same client: whatever a single header holds,
// even a proof without the server's nonce, for another URL, or not a
// proof at all, both ignore it; both refuse more than one, for any
// client.
func TestMTLSClientDPoPHeaderPolicyMatchesTokenEndpoint(t *testing.T) {
	for name, tc := range map[string]struct {
		proofs func(t *testing.T, key *ecdsa.PrivateKey, endpoint string, now time.Time) []string
		want   server.ErrorCode
	}{
		"no DPoP header": {func(*testing.T, *ecdsa.PrivateKey, string, time.Time) []string { return nil }, ""},
		"a proof without the server's nonce": {func(t *testing.T, key *ecdsa.PrivateKey, endpoint string, now time.Time) []string {
			return []string{dpopProofForURL(t, key, endpoint, now)}
		}, ""},
		"a proof for another URL": {func(t *testing.T, key *ecdsa.PrivateKey, _ string, now time.Time) []string {
			return []string{dpopProofForURL(t, key, testOtherDPoPURL, now)}
		}, ""},
		"not a proof": {func(*testing.T, *ecdsa.PrivateKey, string, time.Time) []string { return []string{"not-a-dpop-proof"} }, ""},
		"two proofs": {func(t *testing.T, key *ecdsa.PrivateKey, endpoint string, now time.Time) []string {
			return []string{dpopProofForURL(t, key, endpoint, now), dpopProofForURL(t, key, endpoint, now)}
		}, server.ErrorInvalidDPoPProof},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHarnessWithNonces(t, senderConstrainMTLS)
			key := generateKey(t)

			_, parErr := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP:       server.FormRequest{Parameters: pushedRequestParams(t, h)},
				DPoPProofs: tc.proofs(t, key, testPAREndpoint, h.now),
			})
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
			_, tokenErr := exchangeOverMTLS(t, h, code, selfSignedTestClientCert(t), tc.proofs(t, key, testTokenEndpoint, h.now))

			if got := errorCodeOf(t, parErr); got != tc.want {
				t.Errorf("PAR: error = %v, want %q", parErr, tc.want)
			}
			if got := errorCodeOf(t, tokenErr); got != tc.want {
				t.Errorf("token endpoint: error = %v, want %q", tokenErr, tc.want)
			}
		})
	}
}

// TestPushAuthorizationRequestIgnoresMTLSClientDPoPProof: a DPoP proof
// sent to PAR by an mTLS-bound client doesn't bind the authorization
// code to its key, so the code redeems over mTLS, with or without a
// proof at the token endpoint, for a certificate-bound token. Before,
// the code was stored under the proof's key, which the token endpoint
// never looks under for such a client: every exchange answered
// invalid_grant, after the user had consented.
func TestPushAuthorizationRequestIgnoresMTLSClientDPoPProof(t *testing.T) {
	for name, tc := range map[string]struct {
		harness         func(t *testing.T) harness
		proof           func(t *testing.T, key *ecdsa.PrivateKey, now time.Time) string
		proofAtExchange bool
	}{
		"a proof for the PAR endpoint": {
			harness: newHarnessWithSenderConstrainMTLS,
			proof:   createDPoPProofForPAR,
		},
		"a proof for the PAR endpoint, and one for its key at the token endpoint": {
			harness:         newHarnessWithSenderConstrainMTLS,
			proof:           createDPoPProofForPAR,
			proofAtExchange: true,
		},
		"a proof for another URL": {
			harness: newHarnessWithSenderConstrainMTLS,
			proof: func(t *testing.T, key *ecdsa.PrivateKey, now time.Time) string {
				return dpopProofForURL(t, key, testOtherDPoPURL, now)
			},
		},
		"under AssuranceProduction": {
			harness: func(t *testing.T) harness {
				h := newHarnessWithRedirectURI(t, server.ProfileFAPISecurity, true, testRedirectURI, server.AssuranceProduction)
				registerMTLSBound(t, h)
				return h
			},
			proof:           createDPoPProofForPAR,
			proofAtExchange: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := tc.harness(t)
			key := generateKey(t)
			pushed, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP:       server.FormRequest{Parameters: pushedRequestParams(t, h)},
				DPoPProofs: []string{tc.proof(t, key, h.now)},
			})
			if err != nil {
				t.Fatalf("PushAuthorizationRequest: %v", err)
			}
			requireNoStoredDPoPJKT(t, h)

			code := codeForPushed(t, h, pushed)
			var proofs []string
			if tc.proofAtExchange {
				proofs = []string{createDPoPProof(t, key, h.now)}
			}
			cert := selfSignedTestClientCert(t)
			result, err := exchangeOverMTLS(t, h, code, cert, proofs)
			if err != nil {
				t.Fatalf("ExchangeAuthorizationCode: %v", err)
			}
			requireCertificateBound(t, h, result, cert)
		})
	}
}

// TestPushAuthorizationRequestRefusesMTLSClientDPoPJKT: an mTLS-bound
// client's dpop_jkt, as a plain parameter, inside its request object,
// or beside a proof for the key it names, is refused with
// invalid_request before anything is stored, instead of binding a code
// its token request could never redeem.
func TestPushAuthorizationRequestRefusesMTLSClientDPoPJKT(t *testing.T) {
	key := generateKey(t)
	jkt := dpopThumbprint(t, key)
	for name, tc := range map[string]struct {
		harness func(t *testing.T) harness
		request func(t *testing.T, h harness) server.PushAuthorizationRequest
	}{
		"plain parameter": {
			harness: newHarnessWithSenderConstrainMTLS,
			request: func(t *testing.T, h harness) server.PushAuthorizationRequest {
				return server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: pushedRequestParams(t, h, formParam("dpop_jkt", jkt))}}
			},
		},
		"inside the request object": {
			harness: newHarnessWithSenderConstrainMTLS,
			request: func(t *testing.T, h harness) server.PushAuthorizationRequest {
				params := standardAuthParams(t)
				params["dpop_jkt"] = jsonRaw(t, jkt)
				return server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: []server.FormParameter{
					formParam("client_assertion", h.clientAssertion(t)),
					formParam("client_assertion_type", clientassertion.AssertionType),
					formParam("request", h.requestObject(t, params)),
				}}}
			},
		},
		"beside a proof for the key it names": {
			harness: newHarnessWithSenderConstrainMTLS,
			request: func(t *testing.T, h harness) server.PushAuthorizationRequest {
				return server.PushAuthorizationRequest{
					HTTP:       server.FormRequest{Parameters: pushedRequestParams(t, h, formParam("dpop_jkt", jkt))},
					DPoPProofs: []string{createDPoPProofForPAR(t, key, h.now)},
				}
			},
		},
		"under AssuranceProduction": {
			harness: func(t *testing.T) harness {
				h := newHarnessWithRedirectURI(t, server.ProfileFAPISecurity, true, testRedirectURI, server.AssuranceProduction)
				registerMTLSBound(t, h)
				return h
			},
			request: func(t *testing.T, h harness) server.PushAuthorizationRequest {
				return server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: pushedRequestParams(t, h, formParam("dpop_jkt", jkt))}}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := tc.harness(t)
			_, err := h.server.PushAuthorizationRequest(context.Background(), tc.request(t, h))
			requirePARRefusedDPoPJKT(t, h, err)
		})
	}
}

// TestPushAuthorizationRequestBindsDPoPClientCode is the contrast for a
// DPoP-bound client: its dpop_jkt, or the key of the proof it sends to
// PAR, binds the code, which only a proof from that key redeems; a
// proof that doesn't verify is refused.
func TestPushAuthorizationRequestBindsDPoPClientCode(t *testing.T) {
	for name, bind := range map[string]func(t *testing.T, h harness, key *ecdsa.PrivateKey) server.PushAuthorizationRequest{
		"dpop_jkt": func(t *testing.T, h harness, key *ecdsa.PrivateKey) server.PushAuthorizationRequest {
			return server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: pushedRequestParams(t, h, formParam("dpop_jkt", dpopThumbprint(t, key)))}}
		},
		"a proof for the PAR endpoint": func(t *testing.T, h harness, key *ecdsa.PrivateKey) server.PushAuthorizationRequest {
			return server.PushAuthorizationRequest{
				HTTP:       server.FormRequest{Parameters: pushedRequestParams(t, h)},
				DPoPProofs: []string{createDPoPProofForPAR(t, key, h.now)},
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			key := generateKey(t)
			pushed, err := h.server.PushAuthorizationRequest(context.Background(), bind(t, h, key))
			if err != nil {
				t.Fatalf("PushAuthorizationRequest: %v", err)
			}
			var stored string
			if err := json.Unmarshal(storedParameters(t, h.transactions.records[0])["dpop_jkt"], &stored); err != nil || stored != dpopThumbprint(t, key) {
				t.Fatalf("stored dpop_jkt = %q (%v), want the key's thumbprint", stored, err)
			}

			code := codeForPushed(t, h, pushed)
			if _, err := exchangeOverMTLS(t, h, code, nil, []string{createDPoPProof(t, generateKey(t), h.now)}); errorCodeOf(t, err) != server.ErrorInvalidGrant {
				t.Fatalf("exchange with another key: %v, want invalid_grant", err)
			}
			result, err := exchangeOverMTLS(t, h, code, nil, []string{createDPoPProof(t, key, h.now)})
			if err != nil {
				t.Fatalf("exchange with the bound key: %v", err)
			}
			if result.TokenType != "DPoP" {
				t.Fatalf("TokenType = %q, want DPoP", result.TokenType)
			}
		})
	}

	t.Run("a proof for another URL is refused", func(t *testing.T) {
		h := newHarness(t, server.ProfileFAPISecurity, true)
		_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP:       server.FormRequest{Parameters: pushedRequestParams(t, h)},
			DPoPProofs: []string{dpopProofForURL(t, generateKey(t), testOtherDPoPURL, h.now)},
		})
		if code := errorCodeOf(t, err); code != server.ErrorInvalidDPoPProof {
			t.Fatalf("PushAuthorizationRequest error = %v, want invalid_dpop_proof", err)
		}
	})
}

// TestBackchannelAuthenticationIgnoresMTLSClientDPoPProof: a DPoP proof
// sent to the backchannel authentication endpoint by an mTLS-bound
// client, on the primary route or the mTLS alias, doesn't bind the
// auth_req_id to its key, so the client's poll over mTLS, with or
// without a proof, gets a certificate-bound token. Before, the request
// was stored under the proof's key, and every poll answered invalid_grant
// once the user had approved. With Dependencies.Nonces set, a proof
// without the server's nonce isn't challenged either.
func TestBackchannelAuthenticationIgnoresMTLSClientDPoPProof(t *testing.T) {
	for name, tc := range map[string]struct {
		harness        func(t *testing.T) harness
		route          server.EndpointRoute
		proofURL       string
		proofAtPolling bool
	}{
		"primary route, a proof for the endpoint": {
			harness: newHarnessWithBackchannelMTLS, proofURL: testBackchannelAuthenticationEndpoint,
		},
		"primary route, a proof for the endpoint, and one for its key when polling": {
			harness: newHarnessWithBackchannelMTLS, proofURL: testBackchannelAuthenticationEndpoint, proofAtPolling: true,
		},
		"alias route, a proof for the alias": {
			harness: newHarnessWithBackchannelMTLS, route: server.MTLSEndpointAlias, proofURL: testMTLSBackchannelAuthenticationEndpoint,
		},
		"alias route, a proof for the primary URL": {
			harness: newHarnessWithBackchannelMTLS, route: server.MTLSEndpointAlias, proofURL: testBackchannelAuthenticationEndpoint,
		},
		"a proof for another URL": {
			harness: newHarnessWithBackchannelMTLS, proofURL: testOtherDPoPURL,
		},
		"a proof without the server's nonce": {
			harness: func(t *testing.T) harness {
				h := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(),
					func(cfg *server.Config) { cfg.Limits.DPoPNonceLifetime = time.Minute },
					func(deps *server.Dependencies) { deps.Nonces = memstore.NewNonceStore() },
				)
				client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
					ID:                       testClientID,
					RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
					ClientAssertionAlgorithm: fapi.ES256,
					SenderConstrain:          storage.SenderConstrainMTLS,
					AllowedScopes:            []string{"openid", "accounts", "offline_access"},
					BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
				})
				if err != nil {
					t.Fatalf("NewRegisteredClient: %v", err)
				}
				h.clients.clients[testClientID] = client
				return h
			},
			proofURL: testBackchannelAuthenticationEndpoint,
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := tc.harness(t)
			key := generateKey(t)
			action, err := h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
				HTTP:       server.FormRequest{EndpointRoute: tc.route, Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, standardBackchannelParams(t)))},
				DPoPProofs: []string{dpopProofForURL(t, key, tc.proofURL, h.now)},
			})
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			required, ok := action.(server.BackchannelInteractionRequired)
			if !ok {
				t.Fatalf("action = %#v, want BackchannelInteractionRequired", action)
			}
			approveBackchannel(t, h, required.Handle)

			var proofs []string
			if tc.proofAtPolling {
				proofs = []string{createDPoPProof(t, key, h.now)}
			}
			cert := selfSignedTestClientCert(t)
			result, err := pollBackchannelOverMTLS(t, h, required.AuthReqID.String(), cert, proofs)
			if err != nil {
				t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
			}
			requireCertificateBound(t, h, result, cert)
		})
	}
}

// TestBackchannelAuthenticationRefusesMTLSClientDPoPJKT: an mTLS-bound
// client's dpop_jkt in its signed authentication request, alone or
// beside a proof for the key it names, on either route, is refused with
// invalid_request instead of binding an auth_req_id its poll could never
// redeem. A DPoP-bound client's is still accepted.
func TestBackchannelAuthenticationRefusesMTLSClientDPoPJKT(t *testing.T) {
	key := generateKey(t)
	for name, tc := range map[string]struct {
		route    server.EndpointRoute
		proofURL string
	}{
		"primary route":                 {},
		"primary route, beside a proof": {proofURL: testBackchannelAuthenticationEndpoint},
		"alias route":                   {route: server.MTLSEndpointAlias},
		"alias route, beside a proof":   {route: server.MTLSEndpointAlias, proofURL: testMTLSBackchannelAuthenticationEndpoint},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWithBackchannelMTLS(t)
			params := standardBackchannelParams(t)
			params["dpop_jkt"] = jsonRaw(t, dpopThumbprint(t, key))
			req := server.BeginBackchannelAuthenticationRequest{
				HTTP: server.FormRequest{EndpointRoute: tc.route, Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, params))},
			}
			if tc.proofURL != "" {
				req.DPoPProofs = []string{dpopProofForURL(t, key, tc.proofURL, h.now)}
			}
			action, err := h.server.BeginBackchannelAuthentication(context.Background(), req)
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			localErr, ok := action.(server.BackchannelAuthenticationLocalError)
			if !ok {
				t.Fatalf("action = %T, want BackchannelAuthenticationLocalError", action)
			}
			if localErr.Error.Code() != server.ErrorInvalidRequest || localErr.Error.PublicDescription() != mtlsClientDPoPJKTRefusal {
				t.Fatalf("error = %v, want invalid_request %q", localErr.Error, mtlsClientDPoPJKTRefusal)
			}
		})
	}

	t.Run("a DPoP-bound client's dpop_jkt is accepted", func(t *testing.T) {
		h, _ := newHarnessWithBackchannel(t)
		params := standardBackchannelParams(t)
		params["dpop_jkt"] = jsonRaw(t, dpopThumbprint(t, key))
		required := beginBackchannel(t, h, params)
		approveBackchannel(t, h, required.Handle)
		if err := exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), key); err != nil {
			t.Fatalf("exchange with the declared key: %v", err)
		}
	})
}

// TestBackchannelAuthenticationBindsDPoPClientRequest is the contrast
// for a DPoP-bound client: the key of the proof it sends to the
// backchannel authentication endpoint binds the auth_req_id, which only
// a proof from that key redeems.
func TestBackchannelAuthenticationBindsDPoPClientRequest(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	key := generateKey(t)
	action, err := h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
		HTTP:       server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, standardBackchannelParams(t)))},
		DPoPProofs: []string{dpopProofForURL(t, key, testBackchannelAuthenticationEndpoint, h.now)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	required, ok := action.(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("action = %#v, want BackchannelInteractionRequired", action)
	}
	approveBackchannel(t, h, required.Handle)
	if err := exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), generateKey(t)); errorCodeOf(t, err) != server.ErrorInvalidGrant {
		t.Fatalf("exchange with another key: %v, want invalid_grant", err)
	}
	if err := exchangeBackchannelWithKey(t, h, required.AuthReqID.String(), key); err != nil {
		t.Fatalf("exchange with the bound key: %v", err)
	}
}
