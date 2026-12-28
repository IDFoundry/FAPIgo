package federation_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
)

// twoLevelFederation is a Trust Anchor and a Relying Party it is the
// immediate superior of (TA -> RP), over HTTPS test servers: as shallow
// as a test of something other than chain-walking, which
// resolver_test.go covers, allows.
type twoLevelFederation struct {
	taID, rpID string
	taJWKS     json.RawMessage
	fetcher    *fapihttp.Fetcher
	now        time.Time

	// pool trusts both servers' certificates, for a test building a
	// fetcher of its own over them.
	pool *x509.CertPool
}

// setupTwoLevelFederation builds the fixture. The RP publishes minimal
// openid_relying_party metadata.
func setupTwoLevelFederation(t *testing.T) *twoLevelFederation {
	t.Helper()
	now := time.Now()

	taKey, rpKey := generateKey(t), generateKey(t)
	taJWKS, rpJWKS := jwksFor(t, "ta", taKey), jwksFor(t, "rp-fed", rpKey)

	taMux, rpMux := http.NewServeMux(), http.NewServeMux()
	taServer, rpServer := httptest.NewTLSServer(taMux), httptest.NewTLSServer(rpMux)
	t.Cleanup(taServer.Close)
	t.Cleanup(rpServer.Close)
	taID, rpID := taServer.URL, rpServer.URL

	sign := func(p federation.CreateParams) string {
		t.Helper()
		p.Algorithm, p.Now, p.Lifetime = fapi.ES256, now, time.Hour
		token, err := federation.Create(p)
		if err != nil {
			t.Fatalf("federation.Create: %v", err)
		}
		return token
	}
	taMux.HandleFunc("/.well-known/openid-federation", serveStatement(sign(federation.CreateParams{
		Signer: taKey, KeyID: "ta", Issuer: taID, Subject: taID, JWKS: taJWKS,
		Metadata: federationEntityMetadata(t, taID+"/fetch"),
	})))
	taMux.HandleFunc("/fetch", serveFetch(map[string]string{rpID: sign(federation.CreateParams{
		Signer: taKey, KeyID: "ta", Issuer: taID, Subject: rpID, JWKS: rpJWKS,
	})}))
	rpMux.HandleFunc("/.well-known/openid-federation", serveStatement(sign(federation.CreateParams{
		Signer: rpKey, KeyID: "rp-fed", Issuer: rpID, Subject: rpID, JWKS: rpJWKS,
		AuthorityHints: []string{taID},
		Metadata: map[string]json.RawMessage{
			"openid_relying_party": json.RawMessage(`{"redirect_uris":["` + rpID + `/cb"]}`),
		},
	})))

	pool := x509.NewCertPool()
	pool.AddCert(taServer.Certificate())
	pool.AddCert(rpServer.Certificate())
	fetcher, err := fapihttp.NewFetcher(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: 5 * time.Second, MaxRedirects: 1,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return &twoLevelFederation{taID: taID, rpID: rpID, taJWKS: taJWKS, fetcher: fetcher, now: now, pool: pool}
}
