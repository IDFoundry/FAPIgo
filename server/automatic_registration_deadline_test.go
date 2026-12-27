package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestAutomaticRegistrationResolutionDeadlineIsAnUnknownClient: a
// client_id whose resolution is still running at
// AutomaticRegistration.MaxResolutionDuration (its Entity Configuration
// never answers, and the fetcher's RequestTimeout is a minute) is
// answered promptly, as any client_id that doesn't resolve is:
// invalid_client at PAR, the token endpoint and the backchannel
// authentication endpoint. The request's own context is intact, so it
// isn't an unavailable store's 500 server_error.
func TestAutomaticRegistrationResolutionDeadlineIsAnUnknownClient(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	stalling := neverAnsweringServer(t)
	srv := newAutomaticRegistrationTestServer(t, f, withBackchannelAuthentication(t), func(cfg *server.Config, deps *server.Dependencies) {
		cfg.AutomaticRegistration.MaxResolutionDuration = 200 * time.Millisecond
		deps.FederationHTTP = fetcherTrusting(t, stalling)
	})

	// Each endpoint names a client_id of its own, so none is answered
	// from another's remembered failure.
	for _, endpoint := range []struct {
		name string
		call func(assertion string) error
	}{
		{"par", func(assertion string) error {
			_, err := srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
			})
			return err
		}},
		{"token", func(assertion string) error {
			_, err := srv.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
				HTTP: server.FormRequest{Parameters: []server.FormParameter{
					formParam("grant_type", "authorization_code"),
					formParam("code", "unused"),
					formParam("redirect_uri", testRedirectURI),
					formParam("client_assertion", assertion),
					formParam("client_assertion_type", clientassertion.AssertionType),
				}},
			})
			return err
		}},
		{"backchannel-authentication", func(assertion string) error {
			return beginBackchannelAuthenticationError(srv, assertion)
		}},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			assertion := anyKeyAssertion(t, stalling.URL+"/"+endpoint.name, f.now)
			start := time.Now()
			err := endpoint.call(assertion)
			if code := serverErrorCode(t, err); code != server.ErrorInvalidClient || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error = %v (%q), want %q caused by the resolution's deadline", err, code, server.ErrorInvalidClient)
			}
			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Fatalf("answered after %v, want it at about the 200ms MaxResolutionDuration", elapsed)
			}
		})
	}
}

// neverAnsweringServer is a TLS server that holds every request until it
// is cancelled or the test ends, then aborts it: an answer sent to a
// client just giving up can still reach it, and net/http then returns
// that response instead of the deadline.
func neverAnsweringServer(t *testing.T) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	ts := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) })
	return ts
}

// fetcherTrusting is a federation fetcher trusting ts, whose
// RequestTimeout, a minute, outlasts the test: only the resolution's own
// deadline ends a fetch from ts sooner.
func fetcherTrusting(t *testing.T, ts *httptest.Server) *fapihttp.Fetcher {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: time.Minute, MaxRedirects: 1, AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}

// withBackchannelAuthentication enables the backchannel authentication
// endpoint.
func withBackchannelAuthentication(t *testing.T) func(*server.Config, *server.Dependencies) {
	t.Helper()
	endpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	return func(cfg *server.Config, deps *server.Dependencies) {
		cfg.Endpoints.BackchannelAuthentication = endpoint
		cfg.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
		cfg.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
		cfg.Limits.MaxBackchannelAuthenticationRequestLifetime = time.Minute
		cfg.Limits.BackchannelAuthenticationPollInterval = time.Second
		deps.Backchannel = memstore.NewBackchannelAuthenticationStore()
		deps.BackchannelNotifier = server.NoBackchannelNotifications{}
	}
}

// anyKeyAssertion is a client assertion for clientID, signed with a key
// of its own: client authentication resolves clientID before it checks
// the signature.
func anyKeyAssertion(t *testing.T, clientID string, now time.Time) string {
	t.Helper()
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: generateKey(t), Algorithm: fapi.ES256, KeyID: "rp-oidc",
		ClientID: clientID, Audience: testIssuer,
		Now: now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	return assertion
}

// beginBackchannelAuthenticationError is the error
// BeginBackchannelAuthentication answers a request authenticated with
// assertion with: its BackchannelAuthenticationLocalError's.
func beginBackchannelAuthenticationError(srv *server.Server, assertion string) error {
	action, err := srv.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(assertion, "unused")},
	})
	if err != nil {
		return err
	}
	local, ok := action.(server.BackchannelAuthenticationLocalError)
	if !ok {
		return fmt.Errorf("action = %T, want server.BackchannelAuthenticationLocalError", action)
	}
	return local.Error
}
