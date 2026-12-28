package fedregistration_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
)

// reentrantBackstop bounds how long awaitReentrantHook waits for a
// ResolveClient stuck some way other than the one it watches for, so
// that such a hang fails the test rather than lasting until go test's
// -timeout. It is far longer than resolving a client_id against a local
// server takes, even on a heavily loaded machine, and nothing the tests
// in this file check depends on it.
const reentrantBackstop = time.Minute

// TestReentrantResolutionFailureHookReturns: an OnResolutionFailure
// hook that calls ResolveClient, with no deadline, for the client_id
// whose failure it reports gets that failure at once rather than
// waiting on the resolution calling it, so neither call is stuck and
// the resolution's place under MaxConcurrentResolutions frees. That
// holds when the failure is remembered as the hook runs and also when
// it isn't (here, remembered for less time than the hook takes).
func TestReentrantResolutionFailureHookReturns(t *testing.T) {
	for name, tc := range map[string]struct {
		hookTakes time.Duration
		hookCtx   bool
	}{
		"remembered, no context":     {},
		"remembered, hook's context": {hookCtx: true},
		"forgotten, no context":      {hookTakes: time.Minute},
		"forgotten, hook's context":  {hookTakes: time.Minute, hookCtx: true},
	} {
		t.Run(name, func(t *testing.T) {
			checkReentrantHook(t, tc.hookTakes, tc.hookCtx)
		})
	}
}

// checkReentrantHook resolves an RP that fails registration (it has no
// openid_relying_party metadata) through a repository allowing one
// resolution at a time, whose hook moves the clock on by hookTakes and
// then calls ResolveClient for the same client_id, with its own ctx if
// hookCtx is set or with none.
func checkReentrantHook(t *testing.T, hookTakes time.Duration, hookCtx bool) {
	f := setupAutomaticRegistrationFixture(t, nil)
	clock := &settableClock{now: f.now}
	inner := make(chan error, 1)
	cfg := validAutomaticRegistrationConfig()
	cfg.FailureCacheAge = time.Second
	cfg.MaxConcurrentResolutions = 1
	var repo *fedregistration.AutomaticClientRepository
	cfg.OnResolutionFailure = func(ctx context.Context, id fapi.ClientID, _ error) {
		clock.set(clock.Now().Add(hookTakes))
		if !hookCtx {
			ctx = context.Background()
		}
		_, err := repo.ResolveClient(ctx, id)
		inner <- err
	}
	var err error
	repo, err = fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: clock})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}

	awaitReentrantHook(t, repo, fapi.ClientID(f.rpID), inner)
}

// TestReentrantResolutionFailureHookReturnsWhenMemoryFull is
// TestReentrantResolutionFailureHookReturns with the failure not
// remembered because maxFailedResolutions others, which any caller
// can have resolved, fill the memory. The repository's clock stands
// still, so however long resolving them all takes, none of those
// failures expires and makes room for the target's.
func TestReentrantResolutionFailureHookReturnsWhenMemoryFull(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	target := fapi.ClientID(ts.URL + "/target")
	inner := make(chan error, 1)
	cfg := validAutomaticRegistrationConfig()
	cfg.MaxConcurrentResolutions = 1
	var repo *fedregistration.AutomaticClientRepository
	cfg.OnResolutionFailure = func(_ context.Context, id fapi.ClientID, _ error) {
		if id == target {
			_, err := repo.ResolveClient(context.Background(), id)
			inner <- err
		}
	}
	repo = stallingRepositoryWithClock(t, ts, cfg, fixedClock{now: time.Now()})
	for i := range fedregistration.MaxFailedResolutions {
		if _, err := repo.ResolveClient(context.Background(), fapi.ClientID(fmt.Sprintf("%s/rp%d", ts.URL, i))); err == nil {
			t.Fatalf("ResolveClient(rp%d) = nil error, want the fetch failure", i)
		}
	}
	awaitReentrantHook(t, repo, target, inner)
	if _, _, _, remembered := fedregistration.ResolutionState(repo, target); remembered {
		t.Fatal("the target's failure is remembered, want the memory full")
	}
}

// awaitReentrantHook resolves id, whose resolution fails and whose
// OnResolutionFailure calls ResolveClient for id and sends what that
// returns on inner, and checks both return the failure, leaving no
// resolution running.
//
// The hook's call must get the failure at once rather than join the
// resolution calling the hook, which can't finish before the hook
// returns. Joining it would make the hook's call a second caller
// waiting on id's resolution, beside the one made here, so that is
// watched for while the resolution runs, and fails the test as soon as
// it is seen rather than after a deadline a slow machine could overrun.
func awaitReentrantHook(t *testing.T, repo *fedregistration.AutomaticClientRepository, id fapi.ClientID, inner <-chan error) {
	t.Helper()
	outer := make(chan error, 1)
	go func() {
		_, err := repo.ResolveClient(context.Background(), id)
		outer <- err
	}()
	stuck := func(how string) {
		t.Helper()
		_, otherErr := repo.ResolveClient(context.Background(), "https://other.example.invalid")
		t.Fatalf("ResolveClient whose hook calls ResolveClient for the same client_id %s; an unrelated resolution meanwhile = %v", how, otherErr)
	}
	watch := time.NewTicker(time.Millisecond)
	defer watch.Stop()
	backstop := time.After(reentrantBackstop)
	var err error
wait:
	for {
		select {
		case err = <-outer:
			break wait
		case <-watch.C:
			if _, _, waiters, _ := fedregistration.ResolutionState(repo, id); waiters > 1 {
				stuck(fmt.Sprintf("is stuck: the hook's call joined the resolution calling the hook (%d callers waiting on it)", waiters))
			}
		case <-backstop:
			stuck(fmt.Sprintf("still waiting after %v", reentrantBackstop))
		}
	}
	if err == nil || errors.Is(err, fedregistration.ErrTooManyResolutions) {
		t.Fatalf("ResolveClient = %v, want the registration failure", err)
	}
	if err := <-inner; err == nil || errors.Is(err, fedregistration.ErrTooManyResolutions) {
		t.Fatalf("the hook's own ResolveClient = %v, want the registration failure", err)
	}
	if running, inflight, _, _ := fedregistration.ResolutionState(repo, id); running != 0 || inflight != 0 {
		t.Fatalf("after the resolution: %d running, %d in flight; want 0 and 0", running, inflight)
	}
}
