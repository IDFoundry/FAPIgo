package keys_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
)

// fetcherOver is fapihttp.NewFetcher over transport with cfg's exceptions and
// test bounds.
func fetcherOver(t *testing.T, transport fapihttp.HTTPClient, cfg fapihttp.FetcherConfig) *fapihttp.Fetcher {
	t.Helper()
	cfg.MaxResponseBytes, cfg.RequestTimeout = 1<<16, time.Second
	fetcher, err := fapihttp.NewFetcher(transport, cfg)
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}

// newClientFor is fapihttp.NewHTTPClient's client for cfg.
func newClientFor(t *testing.T, cfg fapihttp.TransportConfig) *http.Client {
	t.Helper()
	c, err := fapihttp.NewHTTPClient(cfg)
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	return c
}

// parseJWKSURI parses rawURL as an endpoint, loopback http included.
func parseJWKSURI(t *testing.T, rawURL string) fapi.URL {
	t.Helper()
	u, err := fapi.ParseEndpointURL(rawURL, fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(%q): %v", rawURL, err)
	}
	return u
}

// loopbackJWKSURIs are JWKS URIs on a loopback host, with the host the
// refusal names: 127.0.0.0/8 and ::1 as written, IPv4-mapped and zoned,
// "localhost" and the names under it (RFC 6761 §6.3) with a trailing dot
// or not, and loopback http.
var loopbackJWKSURIs = []struct{ uri, host string }{
	{"https://127.0.0.1:9443/jwks", "127.0.0.1"},
	{"https://127.0.0.2/jwks", "127.0.0.2"},
	{"https://[::1]:9443/jwks", "::1"},
	{"https://[::ffff:127.0.0.1]/jwks", "::ffff:127.0.0.1"},
	{"https://[::1%25lo0]:9443/jwks", "::1%lo0"},
	{"https://localhost/jwks", "localhost"},
	{"https://LocalHost:9443/jwks", "localhost"},
	{"https://localhost./jwks", "localhost."},
	{"https://a.localhost/jwks", "a.localhost"},
	{"https://as.localhost.:9443/jwks", "as.localhost."},
	{"http://127.0.0.1:9999/jwks", "127.0.0.1"},
}

// TestNewJWKSIssuerKeySourceRefusesLoopbackOverHardenedFetcher: a
// fetcher that is HardenedForProduction, the only kind production
// accepts, grants no loopback exception on itself or its transport, so
// it could never fetch from a loopback host. NewJWKSIssuerKeySource
// refuses that URI, naming its host, rather than build a source whose
// every verification fails.
func TestNewJWKSIssuerKeySourceRefusesLoopbackOverHardenedFetcher(t *testing.T) {
	hardened := fetcherOver(t, newClientFor(t, fapihttp.RecommendedTransportConfig()), fapihttp.FetcherConfig{})
	if !hardened.HardenedForProduction() {
		t.Fatal("fetcher over NewClient's client with no exception isn't HardenedForProduction")
	}
	for _, lo := range loopbackJWKSURIs {
		t.Run(lo.uri, func(t *testing.T) {
			_, err := keys.NewJWKSIssuerKeySource(hardened, jwksIssuer(t), parseJWKSURI(t, lo.uri), time.Minute)
			want := fmt.Sprintf("keys: NewJWKSIssuerKeySource: jwksURI's host %q is loopback, which fetcher never fetches from", lo.host)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("NewJWKSIssuerKeySource(hardened, %s) = %v, want %q", lo.uri, err, want)
			}
		})
	}
}

// TestNewJWKSIssuerKeySourceAcceptsLoopbackWithAnException: a fetcher
// with a loopback exception, on itself or its transport, is for local
// development, isn't HardenedForProduction, and may fetch from a
// loopback host; production refuses the source by its
// LiveFetchHardened declaration instead.
func TestNewJWKSIssuerKeySourceAcceptsLoopbackWithAnException(t *testing.T) {
	hardenedTransport := newClientFor(t, fapihttp.RecommendedTransportConfig())
	loopbackTransportConfig := fapihttp.RecommendedTransportConfig()
	loopbackTransportConfig.AllowLoopbackHosts = true
	fetchers := map[string]*fapihttp.Fetcher{
		"fetcher allows loopback hosts":   fetcherOver(t, hardenedTransport, fapihttp.FetcherConfig{AllowLoopbackHosts: true}),
		"fetcher allows loopback http":    fetcherOver(t, hardenedTransport, fapihttp.FetcherConfig{AllowLoopbackHTTP: true}),
		"fetcher lists a loopback host":   fetcherOver(t, hardenedTransport, fapihttp.FetcherConfig{AllowedLoopbackHosts: []string{"localhost"}}),
		"transport allows loopback hosts": fetcherOver(t, newClientFor(t, loopbackTransportConfig), fapihttp.FetcherConfig{}),
	}
	for name, fetcher := range fetchers {
		for _, lo := range loopbackJWKSURIs {
			t.Run(name+"/"+lo.uri, func(t *testing.T) {
				src, err := keys.NewJWKSIssuerKeySource(fetcher, jwksIssuer(t), parseJWKSURI(t, lo.uri), time.Minute)
				if err != nil {
					t.Fatalf("NewJWKSIssuerKeySource(%s, %s): %v", name, lo.uri, err)
				}
				if src.KeySourceCapabilities().LiveFetchHardened {
					t.Fatalf("a source over a fetcher whose %s declares LiveFetchHardened", name)
				}
			})
		}
	}
}

// TestNewJWKSIssuerKeySourceAcceptsNonLoopbackOverHardenedFetcher: a
// private address, which a hardened fetcher reaches once it's listed in
// AllowedPrivateHosts on both layers, and a name that merely resembles
// localhost aren't loopback, and a hardened fetcher accepts them.
func TestNewJWKSIssuerKeySourceAcceptsNonLoopbackOverHardenedFetcher(t *testing.T) {
	hardened := fetcherOver(t, newClientFor(t, fapihttp.RecommendedTransportConfig()), fapihttp.FetcherConfig{})
	for _, uri := range []string{
		"https://10.30.1.126:9443/jwks",
		"https://192.168.1.20/jwks",
		"https://[fd00::20]/jwks",
		"https://[::ffff:10.0.0.1]/jwks",
		"https://128.0.0.1/jwks",
		"https://mylocalhost/jwks",
		"https://localhost.example.com/jwks",
	} {
		t.Run(uri, func(t *testing.T) {
			src, err := keys.NewJWKSIssuerKeySource(hardened, jwksIssuer(t), parseJWKSURI(t, uri), time.Minute)
			if err != nil {
				t.Fatalf("NewJWKSIssuerKeySource(hardened, %s): %v", uri, err)
			}
			if !src.KeySourceCapabilities().LiveFetchHardened {
				t.Fatalf("a source over a hardened fetcher doesn't declare LiveFetchHardened")
			}
		})
	}
}
