package server_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// TestNewWiresAutomaticRegistrationAlgorithmHooks proves server.New
// passes AutomaticRegistrationConfig.EntityRequirements and
// OnRegistered, and its signing sets, through to the federation
// repository: with ES256 and PS256 offered for ID tokens, an RP listing
// both and held to PS256 is registered with PS256; one held to an
// algorithm it doesn't list isn't registered (invalid_client); and an
// outage of the requirements store is answered server_error.
func TestNewWiresAutomaticRegistrationAlgorithmHooks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		required fapi.SignatureAlgorithm
		hookErr  error
		wantCode server.ErrorCode // "" for a registered client
	}{
		{"held to PS256", fapi.PS256, nil, ""},
		{"held to an algorithm it doesn't list", fapi.EdDSA, nil, server.ErrorInvalidClient},
		{"requirements store down", 0, fmt.Errorf("requirements: %w", storage.ErrStoreUnavailable), server.ErrorServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, testRedirectURI, map[string]any{
				"id_token_signing_alg_values_supported": []string{"ES256", "PS256"},
			})
			var asked []string
			var registered []federation.RegisteredAlgorithms
			srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
				cfg.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256, fapi.PS256, fapi.EdDSA}
				deps.Keys = newRSKeyManager(t, fapi.ES256, fapi.PS256, fapi.EdDSA)
				cfg.AutomaticRegistration.EntityRequirements = func(_ context.Context, entityID string) (federation.EntityRequirements, error) {
					asked = append(asked, entityID)
					return federation.EntityRequirements{IDToken: []fapi.SignatureAlgorithm{tc.required}}, tc.hookErr
				}
				cfg.AutomaticRegistration.OnRegistered = func(_ context.Context, algs federation.RegisteredAlgorithms) {
					registered = append(registered, algs)
				}
			})

			err := pushAsFederatedClient(t, srv, f, f.rpOIDCKey, fapi.ES256)

			if !slices.Equal(asked, []string{f.rpID}) {
				t.Errorf("EntityRequirements asked about %q, want the RP's Entity Identifier once", asked)
			}
			if tc.wantCode != "" {
				requireRegistrationRefused(t, err, tc.wantCode, registered)
				return
			}
			if err != nil {
				t.Fatalf("PushAuthorizationRequest: %v", err)
			}
			if len(registered) != 1 || !slices.Equal(registered[0].IDToken.Registered, []fapi.SignatureAlgorithm{fapi.PS256}) {
				t.Errorf("OnRegistered = %+v, want one registration with PS256 ID tokens", registered)
			}
		})
	}
}

// pushAsFederatedClient pushes an authorization request to srv as f's
// Relying Party, authenticated by a client assertion signer signs with
// alg, and returns the error it is answered with.
func pushAsFederatedClient(t *testing.T, srv *server.Server, f *automaticRegistrationFixture, signer crypto.Signer, alg fapi.SignatureAlgorithm) error {
	t.Helper()
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: signer, Algorithm: alg, KeyID: "rp-oidc",
		ClientID: f.rpID, Audience: testIssuer,
		Now: f.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion(%v): %v", alg, err)
	}
	_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	return err
}

// requireRegistrationRefused fails unless err, a pushed authorization
// request's, has code, and OnRegistered was told of no registration.
func requireRegistrationRefused(t *testing.T, err error, code server.ErrorCode, registered []federation.RegisteredAlgorithms) {
	t.Helper()
	if got := serverErrorCode(t, err); got != code {
		t.Fatalf("PushAuthorizationRequest error code = %q, want %q", got, code)
	}
	if len(registered) != 0 {
		t.Errorf("OnRegistered called for a refused registration: %+v", registered)
	}
}

// TestNewPassesAutomaticRegistrationSigningSets: the federation
// repository chooses each purpose's algorithm from the server's own set
// for it: request objects and UserInfo always, JARM only under
// ProfileFAPISecurityWithMessageSigning (the only profile signing
// authorization responses), and ID tokens unless OAuthOnly, where an
// RP's id_token_signed_response_alg goes unread.
func TestNewPassesAutomaticRegistrationSigningSets(t *testing.T) {
	type want struct{ requestObject, idToken, jarm, userInfo []fapi.SignatureAlgorithm }
	es, ps := []fapi.SignatureAlgorithm{fapi.ES256}, []fapi.SignatureAlgorithm{fapi.PS256}
	for _, tc := range []struct {
		name      string
		idToken   string // the RP's id_token_signed_response_alg
		configure func(*server.Config)
		want      want
	}{
		{"security profile", "ES256", func(*server.Config) {}, want{requestObject: es, idToken: es, userInfo: ps}},
		{"message signing", "ES256", func(c *server.Config) { c.Profile = server.ProfileFAPISecurityWithMessageSigning },
			want{requestObject: es, idToken: es, jarm: ps, userInfo: ps}},
		// No set holds RS256: registering proves the parameter unread.
		{"OAuth only", "RS256", func(c *server.Config) {
			c.OAuthOnly = true
			c.AutomaticRegistration.AllowedScopes = []string{"accounts"}
		}, want{requestObject: es, userInfo: ps}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, testRedirectURI, map[string]any{
				"id_token_signed_response_alg":               tc.idToken,
				"authorization_signing_alg_values_supported": []string{"PS256"},
				"userinfo_signed_response_alg":               "PS256",
			})
			var registered []federation.RegisteredAlgorithms
			var failure error
			srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
				cfg.Algorithms.JARM = server.AlgorithmSet{fapi.ES256, fapi.PS256}
				cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256, fapi.PS256}
				deps.Keys = newRSKeyManager(t, fapi.ES256, fapi.PS256)
				cfg.AutomaticRegistration.OnRegistered = func(_ context.Context, algs federation.RegisteredAlgorithms) {
					registered = append(registered, algs)
				}
				cfg.AutomaticRegistration.OnResolutionFailure = func(_ context.Context, _ fapi.ClientID, err error) { failure = err }
				tc.configure(cfg)
			})

			// The client is registered as it is authenticated, whatever
			// becomes of the rest of the request.
			assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
				Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
				ClientID: f.rpID, Audience: testIssuer,
				Now: f.now, Lifetime: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("CreateAssertion: %v", err)
			}
			_, _ = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
			})

			if len(registered) != 1 {
				t.Fatalf("OnRegistered called %d times (resolution failure: %v), want once", len(registered), failure)
			}
			got := registered[0]
			for _, c := range []struct {
				name      string
				got, want []fapi.SignatureAlgorithm
			}{
				{"RequestObject", got.RequestObject.Registered, tc.want.requestObject},
				{"IDToken", got.IDToken.Registered, tc.want.idToken},
				{"JARM", got.JARM.Registered, tc.want.jarm},
				{"UserInfo", got.UserInfo.Registered, tc.want.userInfo},
			} {
				if !slices.Equal(c.got, c.want) {
					t.Errorf("%s registered %v, want %v", c.name, c.got, c.want)
				}
			}
		})
	}
}

// TestAutomaticRegistrationRefusesAssertionAlgorithmNotOffered: New
// passes the server's Algorithms.ClientAssertion to automatic
// registration, so a federated Relying Party declaring a
// token_endpoint_auth_signing_alg outside it (ES512 or ML-DSA-87 here,
// which the server can't offer without ExtensionAlgorithms) fails to
// register: its pushed authorization request is answered
// invalid_client, OnResolutionFailure names the parameter, and the
// failure is remembered, so a retry is refused without another report.
// It used to be registered, with OnRegistered reporting success, and
// then have every assertion it signed refused. One declaring ES256
// registers and is served.
func TestAutomaticRegistrationRefusesAssertionAlgorithmNotOffered(t *testing.T) {
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES512, fapi.MLDSA87, fapi.ES256} {
		t.Run(alg.String(), func(t *testing.T) {
			signer, jwks := assertionKey(t, alg)
			f := setupAutomaticRegistrationFixture(t, testRedirectURI, map[string]any{
				"token_endpoint_auth_signing_alg": alg.String(),
				"jwks":                            jwks,
			})
			var registered []federation.RegisteredAlgorithms
			var failures []error
			srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, _ *server.Dependencies) {
				cfg.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256}
				cfg.AutomaticRegistration.OnRegistered = func(_ context.Context, algs federation.RegisteredAlgorithms) {
					registered = append(registered, algs)
				}
				cfg.AutomaticRegistration.OnResolutionFailure = func(_ context.Context, _ fapi.ClientID, err error) {
					failures = append(failures, err)
				}
			})

			err := pushAsFederatedClient(t, srv, f, signer, alg)
			if alg == fapi.ES256 {
				requireES256AssertionsRegistered(t, err, registered, failures)
				return
			}
			requireRegistrationRefused(t, err, server.ErrorInvalidClient, registered)
			want := `token_endpoint_auth_signing_alg "` + alg.String() + `" is not one this OP accepts`
			if len(failures) != 1 || !strings.Contains(failures[0].Error(), want) {
				t.Fatalf("OnResolutionFailure = %v, want one error containing %q", failures, want)
			}
			if code := serverErrorCode(t, pushAsFederatedClient(t, srv, f, signer, alg)); code != server.ErrorInvalidClient {
				t.Fatalf("retried PushAuthorizationRequest = %q, want invalid_client", code)
			}
			if len(failures) != 1 {
				t.Errorf("OnResolutionFailure called %d times, want once: the failure is remembered for FailureCacheAge", len(failures))
			}
		})
	}
}

// requireES256AssertionsRegistered fails unless err, a pushed
// authorization request's, is nil, and OnRegistered was told of one
// registration, with ES256 client assertions. failures are the
// resolution failures reported, for the message.
func requireES256AssertionsRegistered(t *testing.T, err error, registered []federation.RegisteredAlgorithms, failures []error) {
	t.Helper()
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v (resolution failures: %v)", err, failures)
	}
	if len(registered) != 1 || !slices.Equal(registered[0].ClientAssertion.Registered, []fapi.SignatureAlgorithm{fapi.ES256}) {
		t.Errorf("OnRegistered = %+v, want one registration with ES256 client assertions", registered)
	}
}

// assertionKey returns a new key for alg, and a JWK Set publishing it
// for alg as "rp-oidc", the fixture Relying Party's assertion key ID.
func assertionKey(t *testing.T, alg fapi.SignatureAlgorithm) (crypto.Signer, json.RawMessage) {
	t.Helper()
	var signer crypto.Signer
	var err error
	switch alg {
	case fapi.ES256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case fapi.ES512:
		signer, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case fapi.MLDSA87:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("assertionKey: no key for %v", alg)
	}
	if err != nil {
		t.Fatalf("generate %v key: %v", alg, err)
	}
	jwk, err := jose.NewJWK(signer.Public(), alg)
	if err != nil {
		t.Fatalf("jose.NewJWK(%v): %v", alg, err)
	}
	set, err := json.Marshal(map[string]any{"keys": []any{jwk.WithKeyID("rp-oidc")}})
	if err != nil {
		t.Fatalf("marshal JWK Set: %v", err)
	}
	return signer, set
}
