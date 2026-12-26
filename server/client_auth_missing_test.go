package server_test

import (
	"context"
	"errors"
	"testing"

	"go.idfoundry.dev/fapigo/server"
)

// TestClientIDAloneAsksForTheRightCredential covers a request carrying
// only a client_id. For a client registered for private_key_jwt that is
// simply no client authentication — not a request for a client
// certificate it was never meant to have. A client registered for
// certificate authentication is still told it needs one, and a client_id
// nobody registered that it is unknown: the three are told apart on
// purpose (server.ErrorInvalidClient).
func TestClientIDAloneAsksForTheRightCredential(t *testing.T) {
	mtlsHarness, _ := newHarnessWithClientAuthSelfSignedTLS(t)
	for name, tc := range map[string]struct {
		h        harness
		clientID string
		want     string
	}{
		"private_key_jwt client": {newHarness(t, server.ProfileFAPISecurity, true), testClientID.String(), "client authentication is required"},
		"self_signed_tls_client_auth client": {mtlsHarness, testClientID.String(),
			"a client certificate is required for client authentication"},
		"unknown client": {newHarness(t, server.ProfileFAPISecurity, true), "nobody", "unknown client"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tc.h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: append(certFormParameters(nil)[1:], formParam("client_id", tc.clientID))},
			})
			var serr *server.Error
			if !errors.As(err, &serr) || serr.Code() != server.ErrorInvalidClient {
				t.Fatalf("PushAuthorizationRequest(client_id only) = %v, want invalid_client", err)
			}
			if got := serr.PublicDescription(); got != tc.want {
				t.Errorf("description = %q, want %q", got, tc.want)
			}
		})
	}
}
