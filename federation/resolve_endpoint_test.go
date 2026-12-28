package federation_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
)

// selfAnchoredResolveEndpoint starts an httptest.TLSServer that is its
// own Trust Anchor (a degenerate, zero-hop chain, mirroring this file's
// sibling tests' own setupThreeLevelFederation/singleEntityServer
// pattern) and additionally serves a Resolve Endpoint at /resolve,
// answering exactly one configured (subject, metadata) pair with a
// freshly signed Resolve Response. Returns the entity ID, its own
// resolve endpoint URL, and a *federation.Resolver already configured
// to trust it.
func selfAnchoredResolveEndpoint(t *testing.T, subject string, metadata map[string]json.RawMessage) (entityID, resolveEndpoint string, resolver *federation.Resolver, server *httptest.Server) {
	t.Helper()
	return selfAnchoredResolveEndpointRecording(t, subject, metadata, nil)
}

// selfAnchoredResolveEndpointRecording is selfAnchoredResolveEndpoint,
// sending each resolve request's query to queries when it isn't nil.
func selfAnchoredResolveEndpointRecording(t *testing.T, subject string, metadata map[string]json.RawMessage, queries chan<- url.Values) (entityID, resolveEndpoint string, resolver *federation.Resolver, server *httptest.Server) {
	t.Helper()
	key := generateKey(t)
	jwks := jwksFor(t, "resolver-key", key)

	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	entityID = ts.URL
	resolveEndpoint = entityID + "/resolve"

	ecToken, err := federation.Create(federation.CreateParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "resolver-key",
		Issuer: entityID, Subject: entityID,
		Now: time.Now(), Lifetime: time.Hour, JWKS: jwks,
	})
	if err != nil {
		t.Fatalf("federation.Create: %v", err)
	}
	mux.HandleFunc("/.well-known/openid-federation", serveStatement(ecToken))

	responseToken, err := federation.CreateResolveResponse(federation.CreateResolveResponseParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "resolver-key",
		Issuer: entityID, Subject: subject,
		Now: time.Now(), Lifetime: time.Hour,
		// A self-anchored chain ends with the Trust Anchor's own Entity
		// Configuration, which is all ResolveViaEndpoint reads of it.
		Metadata: metadata, TrustChain: []string{ecToken},
	})
	if err != nil {
		t.Fatalf("federation.CreateResolveResponse: %v", err)
	}
	mux.HandleFunc("/resolve", func(w http.ResponseWriter, r *http.Request) {
		if queries != nil {
			queries <- r.URL.Query()
		}
		if r.URL.Query().Get("sub") != subject {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", federation.ResolveResponseContentType)
		w.Write([]byte(responseToken))
	})

	fetcher := fetcherFor(t, ts)
	resolver, err = federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: entityID, JWKS: jwks}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcher, Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return entityID, resolveEndpoint, resolver, ts
}

func TestResolveViaEndpoint(t *testing.T) {
	metadata := map[string]json.RawMessage{
		"openid_provider": json.RawMessage(`{"issuer":"https://op.example.org","token_endpoint":"https://op.example.org/token"}`),
	}
	entityID, resolveEndpoint, resolver, _ := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)

	claims, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID,
	})
	if err != nil {
		t.Fatalf("ResolveViaEndpoint: %v", err)
	}
	if claims.Subject != "https://op.example.org" {
		t.Errorf("Subject = %q", claims.Subject)
	}
	if _, ok := claims.Metadata["openid_provider"]; !ok {
		t.Errorf("Metadata missing openid_provider: %v", claims.Metadata)
	}
	if claims.TrustAnchor != entityID {
		t.Errorf("TrustAnchor = %q, want %q", claims.TrustAnchor, entityID)
	}
}

// TestResolveViaEndpointSendsEntityTypes: §8.3.1's entity_type
// parameter is sent once per requested Entity Type, alongside sub and
// trust_anchor.
func TestResolveViaEndpointSendsEntityTypes(t *testing.T) {
	metadata := map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)}
	queries := make(chan url.Values, 1)
	entityID, resolveEndpoint, resolver, _ := selfAnchoredResolveEndpointRecording(t, "https://op.example.org", metadata, queries)
	if _, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID,
		EntityTypes: []string{"openid_provider", "federation_entity"},
	}); err != nil {
		t.Fatalf("ResolveViaEndpoint: %v", err)
	}
	q := <-queries
	if got := q["entity_type"]; !slices.Equal(got, []string{"openid_provider", "federation_entity"}) {
		t.Errorf("entity_type = %q, want both requested types", got)
	}
	if q.Get("sub") != "https://op.example.org" || q.Get("trust_anchor") != entityID {
		t.Errorf("query = %v, want sub and trust_anchor too", q)
	}
}

func TestResolveViaEndpointRejectsUnresolvableIssuer(t *testing.T) {
	metadata := map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)}
	_, resolveEndpoint, _, server := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)

	// A different Resolver, trusting a different (unrelated) Trust
	// Anchor, can still reach the resolve endpoint over TLS (it trusts
	// the same test server certificate) but has no way to establish
	// trust in the response's own issuer identity.
	otherAnchorKey := generateKey(t)
	otherResolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: "https://unrelated.example.org", JWKS: jwksFor(t, "other", otherAnchorKey)}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcherFor(t, server), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if _, err := otherResolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: "https://unrelated.example.org", ExpectedIssuer: server.URL,
	}); err == nil {
		t.Fatalf("ResolveViaEndpoint(untrusted resolver) = nil error, want error")
	}
}

func TestResolveViaEndpointRejectsNonHTTPSEndpoint(t *testing.T) {
	metadata := map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)}
	entityID, _, resolver, _ := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)
	if _, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: "http://not-https.example.org/resolve", Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID,
	}); err == nil {
		t.Fatalf("ResolveViaEndpoint(non-https endpoint) = nil error, want error")
	}
}

func TestResolveViaEndpointRejectsFetchFailure(t *testing.T) {
	metadata := map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)}
	entityID, resolveEndpoint, resolver, _ := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)
	// The fixture's own /resolve handler 404s for any subject other than
	// the one it was configured to answer about.
	if _, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: resolveEndpoint, Subject: "https://someone-else.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID,
	}); err == nil {
		t.Fatalf("ResolveViaEndpoint(fetch failure) = nil error, want error")
	}
}

func TestResolveViaEndpointRejectsMalformedResponseBody(t *testing.T) {
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	entityID := ts.URL
	key := generateKey(t)
	jwks := jwksFor(t, "k", key)
	ecToken, err := federation.Create(federation.CreateParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "k",
		Issuer: entityID, Subject: entityID,
		Now: time.Now(), Lifetime: time.Hour, JWKS: jwks,
	})
	if err != nil {
		t.Fatalf("federation.Create: %v", err)
	}
	mux.HandleFunc("/.well-known/openid-federation", serveStatement(ecToken))
	mux.HandleFunc("/resolve", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", federation.ResolveResponseContentType)
		w.Write([]byte("not-a-valid-jwt"))
	})

	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: entityID, JWKS: jwks}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcherFor(t, ts), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if _, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: entityID + "/resolve", Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID,
	}); err == nil {
		t.Fatalf("ResolveViaEndpoint(malformed response body) = nil error, want error")
	}
}

// TestResolveViaEndpointRejectsSignatureMismatch confirms establishing
// trust in the response's issuer identity is not, on its own, enough —
// the response is signed with a key different from the one that
// issuer's own Trust Chain actually vouches for (same claimed kid,
// wrong key), and must still be rejected.
func TestResolveViaEndpointRejectsSignatureMismatch(t *testing.T) {
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	entityID := ts.URL
	key := generateKey(t)
	otherKey := generateKey(t)
	jwks := jwksFor(t, "k", key)
	ecToken, err := federation.Create(federation.CreateParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "k",
		Issuer: entityID, Subject: entityID,
		Now: time.Now(), Lifetime: time.Hour, JWKS: jwks,
	})
	if err != nil {
		t.Fatalf("federation.Create: %v", err)
	}
	mux.HandleFunc("/.well-known/openid-federation", serveStatement(ecToken))

	responseToken, err := federation.CreateResolveResponse(federation.CreateResolveResponseParams{
		Signer: otherKey, Algorithm: fapi.ES256, KeyID: "k",
		Issuer: entityID, Subject: "https://op.example.org",
		Now: time.Now(), Lifetime: time.Hour,
		Metadata:   map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)},
		TrustChain: []string{ecToken},
	})
	if err != nil {
		t.Fatalf("federation.CreateResolveResponse: %v", err)
	}
	mux.HandleFunc("/resolve", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", federation.ResolveResponseContentType)
		w.Write([]byte(responseToken))
	})

	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: entityID, JWKS: jwks}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcherFor(t, ts), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if _, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: entityID + "/resolve", Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID,
	}); err == nil {
		t.Fatalf("ResolveViaEndpoint(signature mismatch) = nil error, want error")
	}
}

func TestResolveViaEndpointRequiresFields(t *testing.T) {
	metadata := map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)}
	entityID, resolveEndpoint, resolver, _ := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)

	cases := map[string]federation.ResolveRequest{
		"no endpoint":                {Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID},
		"no subject":                 {Endpoint: resolveEndpoint, TrustAnchor: entityID, ExpectedIssuer: entityID},
		"no trust anchor":            {Endpoint: resolveEndpoint, Subject: "https://op.example.org", ExpectedIssuer: entityID},
		"no expected issuer":         {Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: entityID},
		"expected issuer not an id":  {Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: "http://op.example.org"},
		"expected issuer with query": {Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: entityID, ExpectedIssuer: entityID + "?x=1"},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := resolver.ResolveViaEndpoint(context.Background(), req)
			if err == nil {
				t.Fatalf("ResolveViaEndpoint(%s) = nil error, want error", name)
			}
			// The expected-issuer cases must be refused by its own
			// validation, before anything is fetched.
			if strings.HasPrefix(name, "no expected issuer") || strings.HasPrefix(name, "expected issuer") {
				if !strings.Contains(err.Error(), "ResolveRequest.ExpectedIssuer") {
					t.Errorf("ResolveViaEndpoint(%s) = %v, want the expected issuer refused as such", name, err)
				}
			}
		})
	}
}

// TestResolveViaEndpointRefusesAnotherIssuer covers a Resolve Response
// issued by an entity other than the resolver the caller named. Any
// federation member can run a resolve endpoint and sign a response about
// any subject (here, one this Resolver can resolve and verify), so the
// response must come from ExpectedIssuer, checked before that other
// issuer is resolved at all.
func TestResolveViaEndpointRefusesAnotherIssuer(t *testing.T) {
	metadata := map[string]json.RawMessage{
		"openid_provider": json.RawMessage(`{"issuer":"https://op.example.org","jwks_uri":"https://attacker.example.org/jwks"}`),
	}
	entityID, resolveEndpoint, resolver, _ := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)

	_, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: entityID,
		ExpectedIssuer: "https://trusted-resolver.example.org",
	})
	if err == nil || !strings.Contains(err.Error(), "not the expected resolver") {
		t.Fatalf("ResolveViaEndpoint(response from another issuer) = %v, want refusal before resolving that issuer", err)
	}
}

// TestResolveViaEndpointRefusesAnUnconfiguredTrustAnchor: a Trust Anchor
// this Resolver doesn't trust is refused before anything is fetched,
// so the caller can't take a response as resolved under one it trusts.
func TestResolveViaEndpointRefusesAnUnconfiguredTrustAnchor(t *testing.T) {
	metadata := map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)}
	entityID, resolveEndpoint, resolver, _ := selfAnchoredResolveEndpoint(t, "https://op.example.org", metadata)
	_, err := resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: resolveEndpoint, Subject: "https://op.example.org", TrustAnchor: "https://other-ta.example.org", ExpectedIssuer: entityID,
	})
	if err == nil || !strings.Contains(err.Error(), "not one of this Resolver's Config.TrustAnchors") {
		t.Fatalf("ResolveViaEndpoint(unconfigured trust anchor) = %v, want refused", err)
	}
}
