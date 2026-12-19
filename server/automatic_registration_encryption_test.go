package server_test

import (
	"context"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/server"
)

// TestAutomaticRegistrationRefusesEncryptionNotOffered: New passes the
// server's ID token and UserInfo encryption sets to automatic
// registration, so a federated Relying Party asking for either response
// encrypted with a pair outside them fails to register — its pushed
// authorization request is answered invalid_client, and
// OnResolutionFailure names the parameter — before any end user is
// asked anything, rather than registering and failing at every token
// request once its code is spent. With the pair in the sets it
// registers.
func TestAutomaticRegistrationRefusesEncryptionNotOffered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		param   string
		offered bool
	}{
		{"ID token, not offered", "id_token", false},
		{"ID token, offered", "id_token", true},
		{"UserInfo, not offered", "userinfo", false},
		{"UserInfo, offered", "userinfo", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, testRedirectURI, map[string]any{
				tc.param + "_encrypted_response_alg": "ECDH-ES+A256KW",
				tc.param + "_encrypted_response_enc": "A256GCM",
			})
			var failure error
			srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
				cfg.AutomaticRegistration.OnResolutionFailure = func(_ context.Context, _ fapi.ClientID, err error) { failure = err }
				if tc.offered {
					km, ce := server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
					cfg.Algorithms.IDTokenEncryptionKeyManagement, cfg.Algorithms.IDTokenEncryptionContentEncryption = km, ce
					cfg.Algorithms.UserInfoEncryptionKeyManagement, cfg.Algorithms.UserInfoEncryptionContentEncryption = km, ce
					deps.ClientEncryptionKeys = &fakeClientEncryptionKeys{}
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
			if tc.offered {
				if err != nil {
					t.Fatalf("PushAuthorizationRequest: %v (resolution failure: %v)", err, failure)
				}
				return
			}
			if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
				t.Fatalf("PushAuthorizationRequest = %q, want invalid_client", code)
			}
			want := tc.param + "_encrypted_response_alg ECDH-ES+A256KW is not one this OP encrypts"
			if failure == nil || !strings.Contains(failure.Error(), want) {
				t.Fatalf("OnResolutionFailure = %v, want an error containing %q", failure, want)
			}
		})
	}
}
