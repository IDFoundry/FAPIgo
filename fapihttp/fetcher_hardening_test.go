package fapihttp_test

import (
	"net/http"
	"net/url"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
)

func fetcher(t *testing.T, transport fapihttp.HTTPClient, cfg fapihttp.FetcherConfig) *fapihttp.Fetcher {
	t.Helper()
	f, err := fapihttp.NewFetcher(transport, cfg)
	if err != nil {
		t.Fatalf("NewFetcher: %v", err)
	}
	return f
}

// TestClientHardeningFollowsItsTransport: a fetcher over NewHTTPClient's
// client is hardened, with the transport's exceptions; one over any
// other HTTPClient isn't; and HardenedForProduction also refuses a
// loopback exception on either the transport or the fetcher's FetcherConfig,
// but not an allowed private host.
func TestClientHardeningFollowsItsTransport(t *testing.T) {
	loopbackTransport := fapihttp.RecommendedTransportConfig()
	loopbackTransport.AllowLoopbackHosts = true
	privateTransport := fapihttp.RecommendedTransportConfig()
	privateTransport.AllowedPrivateHosts = []string{"as.internal"}
	loopbackConfig := fapihttp.RecommendedFetcherConfig()
	loopbackConfig.AllowLoopbackHosts = true

	tests := map[string]struct {
		transport      fapihttp.HTTPClient
		cfg            fapihttp.FetcherConfig
		wantHardened   bool
		wantProduction bool
	}{
		"NewHTTPClient":                     {hardenedClient(t, fapihttp.RecommendedTransportConfig()), fapihttp.RecommendedFetcherConfig(), true, true},
		"NewHTTPClient, private host":       {hardenedClient(t, privateTransport), fapihttp.RecommendedFetcherConfig(), true, true},
		"NewHTTPClient, loopback transport": {hardenedClient(t, loopbackTransport), fapihttp.RecommendedFetcherConfig(), true, false},
		"NewHTTPClient, loopback config":    {hardenedClient(t, fapihttp.RecommendedTransportConfig()), loopbackConfig, true, false},
		"http.DefaultClient":                {http.DefaultClient, fapihttp.RecommendedFetcherConfig(), false, false},
		"plain client":                      {&http.Client{}, fapihttp.RecommendedFetcherConfig(), false, false},
		"wrapper":                           {doerFunc(http.DefaultClient.Do), fapihttp.RecommendedFetcherConfig(), false, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			f := fetcher(t, tc.transport, tc.cfg)
			if _, ok := f.Hardening(); ok != tc.wantHardened {
				t.Errorf("Hardening ok = %v, want %v", ok, tc.wantHardened)
			}
			if got := f.HardenedForProduction(); got != tc.wantProduction {
				t.Errorf("HardenedForProduction = %v, want %v", got, tc.wantProduction)
			}
		})
	}
}

// TestClientHardeningRechecksItsTransport: a transport weakened after
// NewFetcher stops counting as hardened from then on.
func TestClientHardeningRechecksItsTransport(t *testing.T) {
	transport := hardenedClient(t, fapihttp.RecommendedTransportConfig())
	f := fetcher(t, transport, fapihttp.RecommendedFetcherConfig())
	if !f.HardenedForProduction() {
		t.Fatal("HardenedForProduction before tampering = false, want true")
	}
	transport.Transport.(*http.Transport).Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	if _, ok := f.Hardening(); ok {
		t.Error("Hardening after a Proxy was set = true, want false")
	}
	if f.HardenedForProduction() {
		t.Error("HardenedForProduction after a Proxy was set = true, want false")
	}
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }
