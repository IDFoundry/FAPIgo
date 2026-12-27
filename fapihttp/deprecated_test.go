package fapihttp_test

import (
	"net/http"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
)

// TestEarlierNamesStillWork: Client, Config, New, NewClient and
// RecommendedConfig are the names Fetcher, FetcherConfig, NewFetcher,
// NewHTTPClient and RecommendedFetcherConfig had. Until they are
// removed, code written with them builds and gets the same values: the
// types are aliases, so a value made under one name is usable under the
// other.
func TestEarlierNamesStillWork(t *testing.T) {
	transport, err := fapihttp.NewClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, hardened := fapihttp.HardeningOf(transport); !hardened {
		t.Error("NewClient's client isn't the hardened one NewHTTPClient builds")
	}
	// A FetcherConfig goes where a Config is taken, and New's *Client
	// where a *Fetcher is: each pair is one type.
	cfg := fapihttp.RecommendedFetcherConfig()
	if cfg.MaxResponseBytes != fapihttp.RecommendedConfig().MaxResponseBytes {
		t.Errorf("RecommendedConfig differs from RecommendedFetcherConfig: %+v", cfg)
	}
	client, err := fapihttp.New(transport, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hardened := func(f *fapihttp.Fetcher) bool { return f.HardenedForProduction() }
	if !hardened(client) {
		t.Error("New over NewClient's client isn't hardened for production")
	}
	if _, err := fapihttp.New(http.DefaultClient, fapihttp.Config{}); err == nil {
		t.Error("New with a zero Config succeeded, where NewFetcher refuses one")
	}
}
