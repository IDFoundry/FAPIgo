package fapihttp_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
)

// hybridTestServer is a TLS server offering groups (Go's defaults when
// nil).
func hybridTestServer(t *testing.T, groups []tls.CurveID) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	ts.TLS = &tls.Config{CurvePreferences: groups}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

// getWith makes a GET to ts with a NewHTTPClient transport built from cfg
// (loopback allowed, trusting ts), returning the negotiated key exchange.
func getWith(t *testing.T, ts *httptest.Server, cfg fapihttp.TransportConfig) (tls.CurveID, error) {
	t.Helper()
	cfg.AllowLoopbackHosts = true
	cfg.RootCAs = ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	client, err := fapihttp.NewHTTPClient(cfg)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return res.TLS.CurveID, nil
}

func hybridConfig() fapihttp.TransportConfig {
	cfg := validTransportConfig()
	cfg.RequireHybridKeyExchange = true
	return cfg
}

// TestRequireHybridKeyExchangeConnects: against a server with Go's
// defaults, a transport requiring a hybrid key exchange connects with
// one, and still runs its own VerifyConnection.
func TestRequireHybridKeyExchangeConnects(t *testing.T) {
	ts := hybridTestServer(t, nil)
	cfg := hybridConfig()
	var verified bool
	cfg.VerifyConnection = func(tls.ConnectionState) error { verified = true; return nil }
	group, err := getWith(t, ts, cfg)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !slices.Contains(fapihttp.HybridKeyExchanges(), group) {
		t.Errorf("negotiated %v, want one of %v", group, fapihttp.HybridKeyExchanges())
	}
	if !verified {
		t.Error("VerifyConnection didn't run")
	}
}

// TestRequireHybridKeyExchangeRefusesClassicalServer: a server offering
// only classical groups fails the handshake of a transport requiring a
// hybrid key exchange, and serves one that doesn't.
func TestRequireHybridKeyExchangeRefusesClassicalServer(t *testing.T) {
	ts := hybridTestServer(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	if _, err := getWith(t, ts, hybridConfig()); err == nil {
		t.Fatal("Do = nil error, want the handshake refused")
	}
	group, err := getWith(t, ts, validTransportConfig())
	if err != nil {
		t.Fatalf("Do without the requirement: %v", err)
	}
	if slices.Contains(fapihttp.HybridKeyExchanges(), group) {
		t.Fatalf("negotiated %v with a classical-only server", group)
	}
}

// TestRequireHybridKeyExchangeUnderGODEBUG: GODEBUG's tlsmlkem=0 and
// tlssecpmlkem=0 only change Go's default groups, so a transport
// requiring a hybrid key exchange still negotiates one. The server lists
// its groups too, as it would otherwise lose its hybrids to the same
// setting.
func TestRequireHybridKeyExchangeUnderGODEBUG(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssecpmlkem=0")
	ts := hybridTestServer(t, fapihttp.HybridKeyExchanges())
	group, err := getWith(t, ts, hybridConfig())
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !slices.Contains(fapihttp.HybridKeyExchanges(), group) {
		t.Errorf("negotiated %v, want a hybrid key exchange", group)
	}
}

// TestRequireHybridKeyExchangeChecksTheNegotiatedGroup: after the
// handshake, the transport refuses a connection whose key exchange isn't
// hybrid with ErrNoHybridKeyExchange, without running the caller's
// VerifyConnection, and otherwise returns what that returns.
func TestRequireHybridKeyExchangeChecksTheNegotiatedGroup(t *testing.T) {
	refuse := errors.New("pin mismatch")
	var calls int
	cfg := hybridConfig()
	cfg.VerifyConnection = func(tls.ConnectionState) error { calls++; return refuse }
	client, err := fapihttp.NewHTTPClient(cfg)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	verify := client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection
	if err := verify(tls.ConnectionState{ServerName: "as.example.com", CurveID: tls.X25519}); !errors.Is(err, fapihttp.ErrNoHybridKeyExchange) || calls != 0 {
		t.Fatalf("X25519: err = %v after %d calls, want ErrNoHybridKeyExchange before VerifyConnection", err, calls)
	}
	if err := verify(tls.ConnectionState{ServerName: "as.example.com", CurveID: tls.SecP384r1MLKEM1024}); !errors.Is(err, refuse) || calls != 1 {
		t.Fatalf("SecP384r1MLKEM1024: err = %v after %d calls, want VerifyConnection's error", err, calls)
	}

	client, err = fapihttp.NewHTTPClient(hybridConfig())
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	verify = client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection
	if err := verify(tls.ConnectionState{ServerName: "as.example.com", CurveID: tls.X25519MLKEM768}); err != nil {
		t.Fatalf("X25519MLKEM768 with no VerifyConnection of the caller's: %v", err)
	}
	if err := verify(tls.ConnectionState{ServerName: "as.example.com", CurveID: tls.CurveP384}); !errors.Is(err, fapihttp.ErrNoHybridKeyExchange) {
		t.Fatalf("P-384 with no VerifyConnection of the caller's: %v, want ErrNoHybridKeyExchange", err)
	}
}

// TestHardeningOfReportsHybridKeyExchange: HardeningOf reports whether a
// transport requires a hybrid key exchange, and stops recognising one
// that does once its groups or minimum TLS version are changed.
func TestHardeningOfReportsHybridKeyExchange(t *testing.T) {
	plain, ok := fapihttp.HardeningOf(hardenedClient(t, fapihttp.RecommendedTransportConfig()))
	if !ok || plain.RequiresHybridKeyExchange() {
		t.Fatalf("default transport: HardeningOf = %v, requires hybrid %v; want recognised, false", ok, plain.RequiresHybridKeyExchange())
	}
	cfg := fapihttp.RecommendedTransportConfig()
	cfg.RequireHybridKeyExchange = true
	hybrid, ok := fapihttp.HardeningOf(hardenedClient(t, cfg))
	if !ok || !hybrid.RequiresHybridKeyExchange() {
		t.Fatalf("hybrid transport: HardeningOf = %v, requires hybrid %v; want recognised, true", ok, hybrid.RequiresHybridKeyExchange())
	}
	for name, tc := range map[string]struct {
		tamper func(*tls.Config)
		intact bool
	}{
		"one hybrid group only":   {func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }, true},
		"a classical group added": {func(c *tls.Config) { c.CurvePreferences = append(c.CurvePreferences, tls.X25519) }, false},
		"Go's default groups":     {func(c *tls.Config) { c.CurvePreferences = nil }, false},
		"tls 1.2 minimum":         {func(c *tls.Config) { c.MinVersion = tls.VersionTLS12 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := hardenedClient(t, cfg)
			tc.tamper(c.Transport.(*http.Transport).TLSClientConfig)
			if _, ok := fapihttp.HardeningOf(c); ok != tc.intact {
				t.Errorf("HardeningOf = %v, want %v", ok, tc.intact)
			}
		})
	}
}
