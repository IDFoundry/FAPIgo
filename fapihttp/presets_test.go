package fapihttp_test

import (
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
)

// TestRecommendedPresetsAreAccepted: the presets set every limit NewFetcher
// and NewHTTPClient require, and grant no loopback exception, so a
// transport built from them counts as hardened.
func TestRecommendedPresetsAreAccepted(t *testing.T) {
	transportCfg := fapihttp.RecommendedTransportConfig()
	if transportCfg.AllowsLoopback() {
		t.Fatal("RecommendedTransportConfig grants a loopback exception")
	}
	transport, err := fapihttp.NewHTTPClient(transportCfg)
	if err != nil {
		t.Fatalf("NewHTTPClient(RecommendedTransportConfig()): %v", err)
	}
	cfg := fapihttp.RecommendedFetcherConfig()
	if cfg.AllowsLoopback() {
		t.Fatal("RecommendedFetcherConfig grants a loopback exception")
	}
	fetcher, err := fapihttp.NewFetcher(transport, cfg)
	if err != nil {
		t.Fatalf("NewFetcher(transport, RecommendedFetcherConfig()): %v", err)
	}
	if fetcher.AllowsLoopback() {
		t.Fatal("a fetcher built from the presets allows loopback")
	}
}
