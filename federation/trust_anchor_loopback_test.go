package federation_test

import (
	"fmt"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
)

// trustAnchorFetcher is fapihttp.NewFetcher over fapihttp.NewHTTPClient's client,
// with a loopback exception on the transport, the fetcher, both or
// neither.
func trustAnchorFetcher(t *testing.T, transportLoopback, fetcherLoopback bool) *fapihttp.Fetcher {
	t.Helper()
	transportCfg := fapihttp.RecommendedTransportConfig()
	transportCfg.AllowLoopbackHosts = transportLoopback
	transport, err := fapihttp.NewHTTPClient(transportCfg)
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	cfg := fapihttp.RecommendedFetcherConfig()
	cfg.AllowLoopbackHosts = fetcherLoopback
	fetcher, err := fapihttp.NewFetcher(transport, cfg)
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}

// loopbackTrustAnchors are Entity Identifiers on a loopback host, with
// the host the refusal names.
var loopbackTrustAnchors = []struct{ id, host string }{
	{"https://127.0.0.1:8443", "127.0.0.1"},
	{"https://127.0.0.2/ta", "127.0.0.2"},
	{"https://[::1]:8443", "::1"},
	{"https://localhost", "localhost"},
	{"https://LocalHost:8443/ta", "LocalHost"},
	{"https://ta.localhost", "ta.localhost"},
}

// TestNewResolverRefusesLoopbackTrustAnchorOverHardenedFetcher: a
// fetcher that is HardenedForProduction, the only kind server.New
// accepts under AssuranceProduction, never fetches from a loopback host,
// so NewResolver refuses a Trust Anchor there, by its index and host,
// rather than build a Resolver that can't resolve through it.
func TestNewResolverRefusesLoopbackTrustAnchorOverHardenedFetcher(t *testing.T) {
	hardened := trustAnchorFetcher(t, false, false)
	if !hardened.HardenedForProduction() {
		t.Fatal("fetcher over NewClient's client with no exception isn't HardenedForProduction")
	}
	for _, lo := range loopbackTrustAnchors {
		t.Run(lo.id, func(t *testing.T) {
			err := newResolverTrusting(hardened, "https://ta.example.com", lo.id)
			want := fmt.Sprintf("federation: Config.TrustAnchors[1].EntityID's host %q is loopback, which Dependencies.HTTP never fetches from", lo.host)
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("NewResolver = %v, want an error starting %q", err, want)
			}
		})
	}
}

// TestNewResolverAcceptsLoopbackTrustAnchorWithAnException: a fetcher
// with a loopback exception, on itself or its transport, is for local
// development and isn't HardenedForProduction, so NewResolver accepts a
// Trust Anchor on a loopback host over it.
func TestNewResolverAcceptsLoopbackTrustAnchorWithAnException(t *testing.T) {
	for name, fetcher := range map[string]*fapihttp.Fetcher{
		"both":      trustAnchorFetcher(t, true, true),
		"transport": trustAnchorFetcher(t, true, false),
		"fetcher":   trustAnchorFetcher(t, false, true),
	} {
		for _, lo := range loopbackTrustAnchors {
			t.Run(name+"/"+lo.id, func(t *testing.T) {
				if err := newResolverTrusting(fetcher, lo.id); err != nil {
					t.Fatalf("NewResolver = %v, want nil", err)
				}
			})
		}
	}
}

// TestNewResolverAcceptsNonLoopbackTrustAnchorOverHardenedFetcher: a
// private address, which a hardened fetcher reaches once it's listed in
// AllowedPrivateHosts, and a name that merely resembles localhost aren't
// loopback.
func TestNewResolverAcceptsNonLoopbackTrustAnchorOverHardenedFetcher(t *testing.T) {
	hardened := trustAnchorFetcher(t, false, false)
	for _, id := range []string{
		"https://ta.example.com",
		"https://10.30.1.126:8443",
		"https://[fd00::20]",
		"https://mylocalhost",
		"https://localhost.example.com",
	} {
		t.Run(id, func(t *testing.T) {
			if err := newResolverTrusting(hardened, id); err != nil {
				t.Fatalf("NewResolver = %v, want nil", err)
			}
		})
	}
}
