package fedregistration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// The helpers in this file build a small federation over HTTPS test
// servers. They are copies of the ones package federation's own tests
// use (federation/resolver_test.go): one test package can't import
// another's test files.

// fixedClock is a federation.Clock that always reads now.
type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func jwksFor(t *testing.T, kid string, key *ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewJWK(&key.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("jose.NewJWK: %v", err)
	}
	jwkJSON, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	set, err := json.Marshal(map[string][]json.RawMessage{"keys": {jwkJSON}})
	if err != nil {
		t.Fatalf("marshal jwk set: %v", err)
	}
	return set
}

// serveStatement always returns token as an Entity Statement response.
func serveStatement(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/entity-statement+jwt")
		w.Write([]byte(token))
	}
}

// serveFetch implements a federation_fetch_endpoint over bySubject,
// keyed by the "sub" query parameter (OpenID Federation 1.0 §8.1.1).
func serveFetch(bySubject map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub := r.URL.Query().Get("sub")
		token, ok := bySubject[sub]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"not_found"}`))
			return
		}
		w.Header().Set("Content-Type", "application/entity-statement+jwt")
		w.Write([]byte(token))
	}
}

func federationEntityMetadata(t *testing.T, fetchEndpoint string) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"federation_fetch_endpoint": fetchEndpoint})
	if err != nil {
		t.Fatalf("marshal federation_entity metadata: %v", err)
	}
	return map[string]json.RawMessage{"federation_entity": raw}
}

func mustPolicy(t *testing.T, raw string) intfed.MetadataPolicy {
	t.Helper()
	var p intfed.MetadataPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	return p
}

func fetcherFor(t *testing.T, servers ...*httptest.Server) *fapihttp.Fetcher {
	t.Helper()
	pool := x509.NewCertPool()
	for _, s := range servers {
		pool.AddCert(s.Certificate())
	}
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: 5 * time.Second, MaxRedirects: 1,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}
