package keys_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
)

var (
	_ keys.IssuerBound = (*keys.JWKSIssuerKeySource)(nil)
	_ keys.IssuerBound = (*keys.LocalIssuerKeys)(nil)
)

// TestJWKSIssuerKeySourceBoundIssuer: a JWKSIssuerKeySource reports the
// issuer it was built for.
func TestJWKSIssuerKeySourceBoundIssuer(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	jwksURI, err := fapi.ParseEndpointURL(ts.URL + "/jwks")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	src, err := keys.NewJWKSIssuerKeySource(newTestFetcherTLS(t, ts), issuer, jwksURI, time.Minute)
	if err != nil {
		t.Fatalf("NewJWKSIssuerKeySource: %v", err)
	}
	if got := src.BoundIssuer(); got != issuer.String() {
		t.Errorf("BoundIssuer() = %q, want %q", got, issuer.String())
	}
}

// TestLocalIssuerKeysBoundIssuer: a LocalIssuerKeys is always bound to
// the issuer it was built for.
func TestLocalIssuerKeysBoundIssuer(t *testing.T) {
	km, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.AccessTokenSigning: fapi.ES256})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	l, err := keys.NewLocalIssuerKeys(mustIssuer(t), km)
	if err != nil {
		t.Fatalf("NewLocalIssuerKeys: %v", err)
	}
	if got := l.BoundIssuer(); got != localIssuer {
		t.Errorf("BoundIssuer() = %q, want %q", got, localIssuer)
	}
}
