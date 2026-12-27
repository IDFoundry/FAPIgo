package federation_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/storage"
)

// stallingEntityServer is a TLS server whose every response stalls until
// release is closed or the request is cancelled, counting the requests
// it is holding.
func stallingEntityServer(t *testing.T) (ts *httptest.Server, holding *atomic.Int32, release chan struct{}) {
	t.Helper()
	holding = new(atomic.Int32)
	release = make(chan struct{})
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		holding.Add(1)
		defer holding.Add(-1)
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
		http.NotFound(w, nil)
	}))
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		ts.Close()
	})
	return ts, holding, release
}

func stallingRepository(t *testing.T, ts *httptest.Server, cfg federation.AutomaticRegistrationConfig) *federation.AutomaticClientRepository {
	t.Helper()
	return stallingRepositoryWithClock(t, ts, cfg, federation.SystemClock{})
}

// stallingRepositoryWithClock is stallingRepository with clock as the
// repository's own clock, the one its caches expire by; the resolver
// keeps the system clock.
func stallingRepositoryWithClock(t *testing.T, ts *httptest.Server, cfg federation.AutomaticRegistrationConfig, clock federation.Clock) *federation.AutomaticClientRepository {
	t.Helper()
	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: "https://ta.example.org", JWKS: jwksFor(t, "a", generateKey(t))}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcherFor(t, ts), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	repo, err := federation.NewAutomaticClientRepository(cfg, federation.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: fetcherFor(t, ts), Clock: clock})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	return repo
}

// waitFor polls cond until it holds or timeout passes.
func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// TestAutomaticRegistrationCancelsAbandonedResolution: a resolution
// every caller has given up on is cancelled, so callers naming distinct
// client_ids and hanging up at once don't leave outbound fetches running.
func TestAutomaticRegistrationCancelsAbandonedResolution(t *testing.T) {
	ts, holding, _ := stallingEntityServer(t)
	repo := stallingRepository(t, ts, validAutomaticRegistrationConfig())

	const callers = 50
	done := make(chan error, callers)
	for i := range callers {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			_, err := repo.ResolveClient(ctx, fapi.ClientID(fmt.Sprintf("%s/rp%d", ts.URL, i)))
			done <- err
		}()
	}
	for range callers {
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ResolveClient = %v, want context.DeadlineExceeded", err)
		}
	}
	if !waitFor(2*time.Second, func() bool { return holding.Load() == 0 }) {
		t.Fatalf("%d outbound fetches still running after every caller hung up, want 0", holding.Load())
	}
}

// TestAutomaticRegistrationCapsConcurrentResolutions: past
// MaxConcurrentResolutions a new resolution is refused at once with
// ErrTooManyResolutions (an unavailable store, not an unknown client),
// not reported or remembered as the client_id's failure; a caller
// joining a running resolution isn't refused, and a slot frees once a
// resolution ends.
func TestAutomaticRegistrationCapsConcurrentResolutions(t *testing.T) {
	ts, holding, release := stallingEntityServer(t)
	var reported atomic.Int32
	cfg := validAutomaticRegistrationConfig()
	cfg.MaxConcurrentResolutions = 2
	cfg.OnResolutionFailure = func(context.Context, fapi.ClientID, error) { reported.Add(1) }
	repo := stallingRepository(t, ts, cfg)

	running := make(chan error, 2)
	for i := range 2 {
		go func() {
			_, err := repo.ResolveClient(context.Background(), fapi.ClientID(fmt.Sprintf("%s/rp%d", ts.URL, i)))
			running <- err
		}()
	}
	if !waitFor(2*time.Second, func() bool { return holding.Load() == 2 }) {
		t.Fatalf("%d resolutions started, want 2", holding.Load())
	}

	extra := fapi.ClientID(ts.URL + "/extra")
	_, err := repo.ResolveClient(context.Background(), extra)
	if !errors.Is(err, federation.ErrTooManyResolutions) || !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Fatalf("ResolveClient past the limit = %v, want ErrTooManyResolutions wrapping storage.ErrStoreUnavailable", err)
	}
	joinCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := repo.ResolveClient(joinCtx, fapi.ClientID(ts.URL+"/rp0")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ResolveClient joining a running resolution = %v, want context.DeadlineExceeded", err)
	}

	close(release)
	for range 2 {
		if err := <-running; err == nil || errors.Is(err, federation.ErrTooManyResolutions) {
			t.Fatalf("running ResolveClient = %v, want the fetch failure", err)
		}
	}
	_, err = repo.ResolveClient(context.Background(), extra)
	if err == nil || errors.Is(err, federation.ErrTooManyResolutions) {
		t.Fatalf("ResolveClient after slots freed = %v, want the fetch failure", err)
	}
	if n := reported.Load(); n != 3 {
		t.Fatalf("OnResolutionFailure called %d times, want 3 (the refusal isn't reported)", n)
	}
}

// TestAutomaticRegistrationRefusesNonEntityIDWithoutAPlace: a client_id
// that isn't an Entity Identifier is an unknown client even while every
// place under MaxConcurrentResolutions is held: it needs none, so it's
// never refused as an unavailable store.
func TestAutomaticRegistrationRefusesNonEntityIDWithoutAPlace(t *testing.T) {
	ts, holding, _ := stallingEntityServer(t)
	cfg := validAutomaticRegistrationConfig()
	cfg.MaxConcurrentResolutions = 1
	repo := stallingRepository(t, ts, cfg)

	go func() { _, _ = repo.ResolveClient(context.Background(), fapi.ClientID(ts.URL+"/rp")) }()
	if !waitFor(2*time.Second, func() bool { return holding.Load() == 1 }) {
		t.Fatalf("%d resolutions started, want 1", holding.Load())
	}
	_, err := repo.ResolveClient(context.Background(), "not-a-url")
	if err == nil || errors.Is(err, storage.ErrStoreUnavailable) {
		t.Fatalf("ResolveClient(non-entity client_id) with every place held = %v, want an unknown client, not an unavailable store", err)
	}
}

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

// stallJWKSURI has f's RP never answer a fetch of its jwks_uri
// (rpMetadataBuilderWithJWKSURI): it holds each until the request is
// cancelled or the test ends, counting in stalled the fetches it is
// holding or has held. It then aborts, since an answer sent to a client
// just giving up can still reach it, and net/http then returns that
// response instead of the deadline.
func stallJWKSURI(t *testing.T, f *automaticRegistrationFixture) (stalled *atomic.Int32) {
	t.Helper()
	stalled = new(atomic.Int32)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.rpMux.HandleFunc("/jwks.json", func(_ http.ResponseWriter, r *http.Request) {
		stalled.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		panic(http.ErrAbortHandler)
	})
	return stalled
}

// TestAutomaticRegistrationEndsAtMaxResolutionDuration: a registration
// still running when the resolver's Limits.MaxResolutionDuration has
// passed since it started (its Trust Chain resolved, but the RP's
// jwks_uri never answers, and the fetcher's RequestTimeout is a minute)
// ends there although its caller never hangs up. The caller gets a
// failure wrapping context.DeadlineExceeded, not an unavailable store;
// the resolution's place under MaxConcurrentResolutions frees; and the
// failure is reported and remembered as any other.
func TestAutomaticRegistrationEndsAtMaxResolutionDuration(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataBuilderWithJWKSURI(t))
	stalled := stallJWKSURI(t, f)
	fetcher := slowFetcher(t, f.pool)
	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits: federation.Limits{
			MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second,
			MaxResolutionDuration: 2 * time.Second,
		},
	}, federation.Dependencies{HTTP: fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	var failures resolutionFailures
	cfg := validAutomaticRegistrationConfig()
	cfg.MaxConcurrentResolutions = 1
	cfg.OnResolutionFailure = failures.record
	repo, err := federation.NewAutomaticClientRepository(cfg, federation.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	err = resolveWithin(t, repo, fapi.ClientID(f.rpID), 20*time.Second)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, storage.ErrStoreUnavailable) {
		t.Fatalf("ResolveClient = %v, want a failure wrapping context.DeadlineExceeded, not an unavailable store", err)
	}
	if stalled.Load() != 1 {
		t.Fatalf("jwks_uri fetched %d times, want 1: the Trust Chain should resolve before the deadline", stalled.Load())
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID+"/other")); errors.Is(err, federation.ErrTooManyResolutions) {
		t.Fatalf("ResolveClient for another client_id = %v: the place wasn't freed", err)
	}
	if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID)); err == nil || stalled.Load() != 1 {
		t.Fatalf("ResolveClient again = %v after %d jwks_uri fetches, want the remembered failure and 1 fetch", err, stalled.Load())
	}
	if len(failures.ids) != 2 {
		t.Fatalf("OnResolutionFailure called for %q, want the RP and the other client_id", failures.ids)
	}
}

// resolveWithin is repo.ResolveClient(context.Background(), id)'s error,
// failing t if it hasn't returned within wait.
func resolveWithin(t *testing.T, repo *federation.AutomaticClientRepository, id fapi.ClientID, wait time.Duration) error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		_, err := repo.ResolveClient(context.Background(), id)
		result <- err
	}()
	select {
	case err := <-result:
		return err
	case <-time.After(wait):
		t.Fatalf("ResolveClient(%q) still running after %v", id, wait)
		return nil
	}
}

// slowFetcher is a fetcher trusting pool whose RequestTimeout, a minute,
// outlasts any test: only a deadline of the caller's ends a stalled
// fetch sooner.
func slowFetcher(t *testing.T, pool *x509.CertPool) *fapihttp.Fetcher {
	t.Helper()
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: time.Minute, MaxRedirects: 1, AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}

func TestNewAutomaticClientRepositoryRejectsNegativeMaxConcurrentResolutions(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	cfg := validAutomaticRegistrationConfig()
	cfg.MaxConcurrentResolutions = -1
	if _, err := federation.NewAutomaticClientRepository(cfg, federation.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}}); err == nil {
		t.Fatal("NewAutomaticClientRepository with negative MaxConcurrentResolutions = nil error, want error")
	}
}
