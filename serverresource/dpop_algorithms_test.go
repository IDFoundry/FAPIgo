package serverresource_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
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
// shows: the default when the server's list is empty, and the server's
// own choice once it lists one.
func TestNewVerifierTakesTheServersDPoPProofAlgorithms(t *testing.T) {
	for name, tc := range map[string]struct {
		policy server.AlgorithmSet
		want   string
	}{
		"default": {nil, `DPoP error="invalid_request", algs="ES256 PS256 EdDSA Ed25519"`},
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

// TestDPoPProofDefaultsAgree: with both lists left empty, a resource
// verifier accepts DPoP proofs under exactly the algorithms a server
// advertises and accepts at its own endpoints. A name only one of the
// two defaults listed would leave a client with a token it can't use.
func TestDPoPProofDefaultsAgree(t *testing.T) {
	srv, _ := userInfoServer(t)
	advertised := srv.Metadata(context.Background()).DPoPSigningAlgValuesSupported
	if len(advertised) == 0 {
		t.Fatal("the server advertises no DPoP proof algorithms")
	}

	verifier, err := serverresource.NewVerifier(serverConfig(t), serverDependencies(t, jwtAccessTokens(t), time.Now()), withURLs(t, serverresource.Options{}))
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
	want := `DPoP error="invalid_request", algs="` + strings.Join(advertised, " ") + `"`
	if got := rec.Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("the resource verifier's challenge is %q, want the server's advertised algorithms: %q", got, want)
	}
}
