package fapihttp_test

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/resource"
)

// NewHTTPClient builds the transport, an *http.Client that refuses private,
// loopback and link-local addresses when it dials; NewFetcher wraps it into the
// fetcher that discovery, JWKS and federation fetches take. The presets
// set every required limit.
func ExampleNew() {
	transport, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		fmt.Println(err)
		return
	}
	fetcher, err := fapihttp.NewFetcher(transport, fapihttp.RecommendedFetcherConfig())
	if err != nil {
		fmt.Println(err)
		return
	}
	// client.Dependencies.HTTP takes transport; client.Discover and
	// keys.NewJWKSIssuerKeySource take fetcher.
	fmt.Println("loopback allowed:", fetcher.AllowsLoopback())
	// Output:
	// loopback allowed: false
}

// Behind a TLS-terminating proxy at 10.0.0.5, a resource server takes
// the client certificate from the proxy's RFC 9440 Client-Cert header,
// and refuses a request that didn't come from the proxy.
func ExampleForwardedClientCertificate() {
	fromProxy := fapihttp.RemoteAddrIn(netip.MustParsePrefix("10.0.0.5/32"))
	handler := func(w http.ResponseWriter, r *http.Request) {
		cert, err := fapihttp.ForwardedClientCertificate(r, fapihttp.ClientCertHeader, fromProxy)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		req := resource.VerifyRequestFromHTTP(r)
		req.PeerCertificate = cert
		// authz, err := verifier.Verify(r.Context(), req) ...
	}
	r := httptest.NewRequest(http.MethodGet, "https://api.example.com/accounts", nil)
	r.RemoteAddr = "203.0.113.9:4711" // a client, not the proxy
	r.Header.Set("Client-Cert", ":MIIB...:")
	rec := httptest.NewRecorder()
	handler(rec, r)
	fmt.Println(rec.Code)
	// Output:
	// 403
}

// Requiring a hybrid post-quantum key exchange on every outbound
// connection, and on a listener of your own. HardeningOf reports the
// requirement, so a production check can insist on it.
func ExampleTransportConfig_requireHybridKeyExchange() {
	cfg := fapihttp.RecommendedTransportConfig()
	cfg.RequireHybridKeyExchange = true
	transport, err := fapihttp.NewHTTPClient(cfg)
	if err != nil {
		fmt.Println(err)
		return
	}
	hardening, ok := fapihttp.HardeningOf(transport)
	fmt.Println("hardened:", ok, "requires hybrid:", hardening.RequiresHybridKeyExchange())

	// For a listener (an authorization server, a resource server, a
	// mutual TLS terminator), offer the same groups.
	listener := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: fapihttp.HybridKeyExchanges(),
	}
	fmt.Println("listener groups:", listener.CurvePreferences)
	// Output:
	// hardened: true requires hybrid: true
	// listener groups: [X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024]
}
