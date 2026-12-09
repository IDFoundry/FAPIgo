package serverresource_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
)

// TestNewVerifierTakesTheServersDPoPProofAlgorithms: the verifier
// accepts DPoP proofs signed with the algorithms the server's
// AlgorithmPolicy.DPoPProof lists, as its challenges' algs parameter
// shows — the default three when the server's list is empty, and
// Ed25519, which no default includes, once the server lists it.
func TestNewVerifierTakesTheServersDPoPProofAlgorithms(t *testing.T) {
	for name, tc := range map[string]struct {
		policy server.AlgorithmSet
		want   string
	}{
		"default": {nil, `DPoP error="invalid_request", algs="ES256 PS256 EdDSA"`},
		"listed":  {server.AlgorithmSet{fapi.Ed25519, fapi.ES256}, `DPoP error="invalid_request", algs="Ed25519 ES256"`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := serverConfig(t)
			cfg.Algorithms.DPoPProof = tc.policy
			verifier, err := serverresource.NewVerifier(cfg, serverDependencies(t, jwtAccessTokens(t), time.Now()), withURLs(t, serverresource.Options{}))
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			target, err := url.Parse("https://as.example.com/userinfo")
			if err != nil {
				t.Fatal(err)
			}
			_, err = verifier.Verify(context.Background(), resource.VerifyRequest{Method: "GET", URL: target, Authorization: "DPoP token-without-a-proof"})
			var rerr *resource.Error
			if !errors.As(err, &rerr) {
				t.Fatalf("Verify = %v, want a *resource.Error", err)
			}
			rec := httptest.NewRecorder()
			rerr.WriteJSON(rec)
			if got := rec.Header().Get("WWW-Authenticate"); got != tc.want {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.want)
			}
		})
	}
}
