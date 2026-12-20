package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
)

// TestDiscoverReportsEd25519: an issuer advertising "Ed25519" (RFC
// 9864) beside "EdDSA" is reported as supporting both, which are two
// algorithms to this module, so NewFromDiscovery leaves the ID token
// algorithm to the caller rather than picking one, and a client
// configured for Ed25519 is accepted.
func TestDiscoverReportsEd25519(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(discoveryDoc{
			Issuer:                             ts.URL,
			AuthorizationEndpoint:              ts.URL + "/authorize",
			TokenEndpoint:                      ts.URL + "/token",
			PushedAuthorizationRequestEndpoint: ts.URL + "/par",
			JWKSURI:                            ts.URL + "/jwks",
			IDTokenSigningAlgValuesSupported:   []string{"RS256", "EdDSA", "Ed25519"},
		})
	}))
	defer ts.Close()
	issuer, err := fapi.ParseIssuerURL(ts.URL, fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	md, err := client.Discover(context.Background(), newDiscoveryFetcher(t, ts), issuer, fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if want := []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.Ed25519}; !slices.Equal(md.IDTokenAlgorithms, want) {
		t.Fatalf("IDTokenAlgorithms = %v, want %v", md.IDTokenAlgorithms, want)
	}
	if err := md.SupportsAlgorithms(client.Algorithms{IDToken: fapi.Ed25519}); err != nil {
		t.Fatalf("SupportsAlgorithms(IDToken Ed25519): %v", err)
	}

	cfg := validConfig(t)
	cfg.Algorithms.IDToken = 0
	discovered := client.DiscoveredMetadata{Endpoints: cfg.Endpoints, IDTokenAlgorithms: md.IDTokenAlgorithms}
	if _, err := client.NewFromDiscovery(discovered, cfg, validDependencies(t)); err == nil || !strings.Contains(err.Error(), "Config.Algorithms.IDToken ") {
		t.Fatalf("NewFromDiscovery(EdDSA and Ed25519 advertised, IDToken zero) = %v, want an error naming Config.Algorithms.IDToken", err)
	}
}
