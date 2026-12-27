package client_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
)

// TestNewProductionRefusesLoopbackJWKSIssuerKeys: a
// keys.JWKSIssuerKeySource fetching through a fapihttp client with a
// loopback exception, or over a plain http.Client rather than
// fapihttp.NewHTTPClient's, doesn't declare LiveFetchHardened, so a
// production client refuses it; one over NewClient's client without an
// exception is accepted.
func TestNewProductionRefusesLoopbackJWKSIssuerKeys(t *testing.T) {
	hardened, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	for name, tc := range map[string]struct {
		transport fapihttp.HTTPClient
		cfg       fapihttp.FetcherConfig
		refused   bool
	}{
		"no exceptions":        {hardened, fapihttp.FetcherConfig{}, false},
		"allow loopback hosts": {hardened, fapihttp.FetcherConfig{AllowLoopbackHosts: true}, true},
		"plain http.Client":    {&http.Client{}, fapihttp.FetcherConfig{}, true},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cfg.MaxResponseBytes, tc.cfg.RequestTimeout = 1<<16, time.Second
			fetcher, err := fapihttp.NewFetcher(tc.transport, tc.cfg)
			if err != nil {
				t.Fatalf("fapihttp.NewFetcher: %v", err)
			}
			jwksURI, err := fapi.ParseEndpointURL("https://issuer.example.com/jwks")
			if err != nil {
				t.Fatalf("ParseEndpointURL: %v", err)
			}
			cfg := validConfig(t)
			source, err := keys.NewJWKSIssuerKeySource(fetcher, cfg.Issuer, jwksURI, time.Minute)
			if err != nil {
				t.Fatalf("NewJWKSIssuerKeySource: %v", err)
			}
			asProduction(&cfg)
			cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
			deps := productionDeps(t)
			deps.IssuerKeys = source
			_, err = client.New(cfg, deps)
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "Dependencies.IssuerKeys") {
					t.Fatalf("New(production, JWKS source with %s) error = %v, want it refused", name, err)
				}
			} else if err != nil {
				t.Fatalf("New(production, JWKS source with %s): %v", name, err)
			}
		})
	}
}
