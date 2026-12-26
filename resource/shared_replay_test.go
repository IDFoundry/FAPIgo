package resource_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestOneDPoPProofAtTwoVerifiers: two resource server instances sharing a
// replay store accept one request, sent to both at once, exactly once
// between them: whoever captured a proof can't use it at the instance
// that hasn't seen it. With a store each, both accept it, which is why
// production assurance asks a scaled deployment for a shared one.
func TestOneDPoPProofAtTwoVerifiers(t *testing.T) {
	const rounds = 25
	for range rounds {
		shared := memstore.NewReplayStore()
		if accepted := verifyAtBoth(t, shared, shared); accepted != 1 {
			t.Fatalf("one proof was accepted %d times by two verifiers sharing a replay store, want once", accepted)
		}
	}
	if accepted := verifyAtBoth(t, memstore.NewReplayStore(), memstore.NewReplayStore()); accepted != 2 {
		t.Fatalf("one proof was accepted %d times by two verifiers with a replay store each, want twice", accepted)
	}
}

// verifyAtBoth sends one request to two verifiers at once, over first and
// second, and returns how many accept it.
func verifyAtBoth(t *testing.T, first, second *memstore.ReplayStore) int32 {
	t.Helper()
	f := newFixture(t)
	start, accepted := make(chan struct{}), atomic.Int32{}
	var wg sync.WaitGroup
	for _, replay := range []*memstore.ReplayStore{first, second} {
		v, err := resource.NewVerifier(validConfig(t), resource.Dependencies{
			AccessTokens: f.accessTokens, Replay: replay, Revocation: f.revocation, Clock: fixedClock{now: f.now},
		})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		wg.Go(func() {
			<-start
			if _, err := v.Verify(context.Background(), resource.VerifyRequest{
				Method: "GET", URL: f.target, Authorization: "DPoP " + f.accessToken, DPoPProofs: []string{f.dpopProof},
			}); err == nil {
				accepted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return accepted.Load()
}
