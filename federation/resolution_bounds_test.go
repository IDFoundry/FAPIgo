package federation_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
)

// slowSuperiorsFederation serves a leaf Entity Configuration listing
// hints superiors, each a valid Entity Configuration whose fetch endpoint
// answers 404, so trying each costs two fetches and leads nowhere. The
// leaf's own answer is immediate; every superior fetch is answered delay
// later, well within fetcherFor's RequestTimeout, and counted in
// answered.
func slowSuperiorsFederation(t *testing.T, hints int, delay time.Duration) (leafID string, ts *httptest.Server, answered *atomic.Int32) {
	t.Helper()
	answered = new(atomic.Int32)
	mux := http.NewServeMux()
	ts = httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	slow := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(delay):
				answered.Add(1)
				next(w, r)
			case <-r.Context().Done():
				// Not an empty 200, which could still reach a client
				// giving up: see stallJWKSURI.
				panic(http.ErrAbortHandler)
			}
		}
	}
	now := time.Now()
	superiors := make([]string, hints)
	for i := range superiors {
		superiors[i] = fmt.Sprintf("%s/sup%d", ts.URL, i)
		key := generateKey(t)
		config, err := intfed.Create(intfed.CreateParams{
			Signer: key, Algorithm: fapi.ES256, KeyID: "sup",
			Issuer: superiors[i], Subject: superiors[i], Now: now, Lifetime: time.Hour,
			JWKS: jwksFor(t, "sup", key), Metadata: federationEntityMetadata(t, superiors[i]+"/fetch"),
		})
		if err != nil {
			t.Fatalf("create superior configuration: %v", err)
		}
		mux.HandleFunc(fmt.Sprintf("/sup%d/.well-known/openid-federation", i), slow(serveStatement(config)))
		mux.HandleFunc(fmt.Sprintf("/sup%d/fetch", i), slow(http.NotFound))
	}
	leafKey := generateKey(t)
	leaf, err := intfed.Create(intfed.CreateParams{
		Signer: leafKey, Algorithm: fapi.ES256, KeyID: "leaf",
		Issuer: ts.URL, Subject: ts.URL, Now: now, Lifetime: time.Hour,
		JWKS: jwksFor(t, "leaf", leafKey), AuthorityHints: superiors,
	})
	if err != nil {
		t.Fatalf("create leaf configuration: %v", err)
	}
	mux.HandleFunc("/.well-known/openid-federation", serveStatement(leaf))
	return ts.URL, ts, answered
}

// resolverWithin is a Resolver fetching from servers through fetcherFor,
// whose Limits.MaxResolutionDuration is limit.
func resolverWithin(t *testing.T, limit time.Duration, servers ...*httptest.Server) *federation.Resolver {
	t.Helper()
	r, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: "https://ta.example.org", JWKS: jwksFor(t, "a", generateKey(t))}},
		Limits: federation.Limits{
			MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second,
			MaxResolutionDuration: limit,
		},
	}, federation.Dependencies{HTTP: fetcherFor(t, servers...), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return r
}

// TestResolveStopsAtMaxResolutionDuration: superiors answering every
// fetch well within the fetcher's RequestTimeout, but slowly enough that
// the fetches one Resolve makes add up to several times
// Limits.MaxResolutionDuration, are cut off at that bound: Resolve fails
// with an error wrapping context.DeadlineExceeded that says so, without
// trying every superior.
func TestResolveStopsAtMaxResolutionDuration(t *testing.T) {
	const hints, delay, limit = 5, 100 * time.Millisecond, 150 * time.Millisecond
	leafID, ts, answered := slowSuperiorsFederation(t, hints, delay)
	r := resolverWithin(t, limit, ts)

	start := time.Now()
	_, err := r.Resolve(context.Background(), leafID)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "max resolution duration") {
		t.Fatalf("Resolve = %v, want an error wrapping context.DeadlineExceeded that names the max resolution duration", err)
	}
	if n := answered.Load(); n >= 2*hints {
		t.Fatalf("%d superior fetches answered, want fewer than the %d of a whole search", n, 2*hints)
	}
	if elapsed > limit+5*time.Second {
		t.Fatalf("Resolve took %v, want it stopped at about %v", elapsed, limit)
	}
}

// TestResolveLeavesTheCallersDeadlineItsOwn: a ctx ending before
// Limits.MaxResolutionDuration ends Resolve, and its error isn't put down
// to the max resolution duration.
func TestResolveLeavesTheCallersDeadlineItsOwn(t *testing.T) {
	leafID, ts, _ := slowSuperiorsFederation(t, 5, 100*time.Millisecond)
	r := resolverWithin(t, 0, ts)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := r.Resolve(ctx, leafID)
	if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "max resolution duration") {
		t.Fatalf("Resolve past the caller's deadline = %v, want its context.DeadlineExceeded, not the max resolution duration", err)
	}
}
