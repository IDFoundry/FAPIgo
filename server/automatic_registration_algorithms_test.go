package server_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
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

			if !slices.Equal(asked, []string{f.rpID}) {
				t.Errorf("EntityRequirements asked about %q, want the RP's Entity Identifier once", asked)
			}
			if tc.wantCode != "" {
				if code := serverErrorCode(t, err); code != tc.wantCode {
					t.Fatalf("error code = %q, want %q", code, tc.wantCode)
				}
				if len(registered) != 0 {
					t.Errorf("OnRegistered called for a failed registration: %+v", registered)
				}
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
