package keys

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"
)

// jwksCache is one JWK Set's parsed keys, fetched live and cached, with
// the stale-key handling ARCHITECTURE.md design rule 5 asks for: a fresh
// copy is served for cacheTTL; a failed fetch isn't retried for
// refreshBackoff; and a request naming a kid the cached set lacks (the
// key may have been rotated in since the last fetch) may force one
// refetch, at most once per minRefreshInterval, with a miss for that
// kid negative-cached for as long, since the kid comes from an
// unverified JWT header and so is attacker-controlled. Concurrent
// fetches are single-flighted. The forced-refetch rate limit counts
// only forced refetches, never the plain TTL refreshes, so a rotated-in
// kid is picked up within minRefreshInterval of its first use whatever
// the TTL (OIDC Core §10.1.1: "The verifier knows to go back to the
// jwks_uri location to re-retrieve the keys when it sees an unfamiliar
// kid value").
//
// It is shared by JWKSIssuerKeySource (one cache per source) and
// ClientJWKSSource (one per client), and stays unexported: each source
// holds one as a named field, never embedded, so none of its methods
// become part of an exported type.
type jwksCache[V any] struct {
	fetch              func(ctx context.Context) (V, error)
	cacheTTL           time.Duration
	minRefreshInterval time.Duration
	refreshBackoff     time.Duration
	now                func() time.Time

	mu               sync.Mutex
	cached           V
	haveCached       bool
	cachedAt         time.Time
	lastForced       time.Time
	lastRefreshErr   error
	lastRefreshErrAt time.Time
	inflight         *refreshCall[V]
	negativeKIDs     map[[sha256.Size]byte]time.Time // by negativeKIDKey
}

// refreshCall is an in-flight refresh shared by every caller that
// arrives while it is running, so a burst of concurrent unknown-kid
// misses collapses into a single upstream fetch.
type refreshCall[V any] struct {
	done chan struct{}
	keys V
	err  error
}

// maxNegativeKIDs bounds the negative-cache map so an attacker sending
// an unbounded number of distinct unknown kids cannot grow it without
// limit: not in entries, and, since an entry is keyed by its kid's
// fixed-size digest (negativeKIDKey), not in bytes either, however long
// the kids sent. When full, expired entries are evicted first; if it is
// still full, new misses simply aren't remembered — the worst case is
// an occasional extra refresh, which minRefreshInterval already bounds.
const maxNegativeKIDs = 1024

// negativeKIDKey is kid's key in a jwksCache's negative cache: its
// SHA-256 digest, 32 bytes whatever the kid's length, which only the
// JWS size limit bounds (a kid comes from an unverified JWT header). A
// digest rather than a prefix, so two kids sharing a long prefix stay
// distinct: a miss on one can't hold back the refresh for a key later
// rotated in under the other.
func negativeKIDKey(kid string) [sha256.Size]byte {
	return sha256.Sum256([]byte(kid))
}

// defaultMinRefreshInterval is how often, by default, an unknown kid
// may force a refetch of a JWK Set: short enough that a signer's key
// rotation is picked up within a minute of the new kid's first use,
// long enough that a flood of random kids costs the JWKS endpoint at
// most one extra fetch a minute per set.
const defaultMinRefreshInterval = time.Minute

// jwksCacheTiming is a jwksCache's three intervals.
type jwksCacheTiming struct {
	cacheTTL           time.Duration
	minRefreshInterval time.Duration
	refreshBackoff     time.Duration
}

// withDefaults fills t's unset intervals: minRefreshInterval defaults to
// min(cacheTTL, defaultMinRefreshInterval), refreshBackoff to
// min(cacheTTL, 5s).
func (t jwksCacheTiming) withDefaults() jwksCacheTiming {
	if t.minRefreshInterval <= 0 {
		t.minRefreshInterval = min(t.cacheTTL, defaultMinRefreshInterval)
	}
	if t.refreshBackoff <= 0 {
		t.refreshBackoff = min(t.cacheTTL, 5*time.Second)
	}
	return t
}

func newJWKSCache[V any](timing jwksCacheTiming, now func() time.Time, fetch func(ctx context.Context) (V, error)) *jwksCache[V] {
	return &jwksCache[V]{
		fetch:              fetch,
		cacheTTL:           timing.cacheTTL,
		minRefreshInterval: timing.minRefreshInterval,
		refreshBackoff:     timing.refreshBackoff,
		now:                now,
		negativeKIDs:       make(map[[sha256.Size]byte]time.Time),
	}
}

// resolveFromJWKSCache returns match's keys from c's current set. If kid
// is set and matches nothing, it forces one refresh (rate-limited and
// single-flighted, see jwksCache) before giving up with an empty result.
func resolveFromJWKSCache[V, K any](ctx context.Context, c *jwksCache[V], kid string, match func(V) []K) ([]K, error) {
	arrived := c.now()
	current, err := c.current(ctx)
	if err != nil {
		return nil, err
	}
	matched := match(current)
	if len(matched) > 0 || kid == "" {
		return matched, nil
	}
	// The kid's negative-cache key, digested once and before c is
	// locked: the kid can be as long as a JWS allows, and every request
	// for c's set takes that lock.
	missed := negativeKIDKey(kid)
	if !c.reserveForcedRefresh(missed, arrived) {
		return nil, nil
	}
	fresh, err := c.refreshSingleflight(ctx)
	if err != nil {
		return nil, err
	}
	matched = match(fresh)
	if len(matched) == 0 {
		c.rememberMiss(missed)
	}
	return matched, nil
}

// current is c's cached set while it is fresh, the last fetch's error
// while it is within refreshBackoff, and otherwise a new fetch.
func (c *jwksCache[V]) current(ctx context.Context) (V, error) {
	c.mu.Lock()
	now := c.now()
	fresh := c.haveCached && now.Sub(c.cachedAt) < c.cacheTTL
	cached := c.cached
	inBackoff := c.lastRefreshErr != nil && now.Sub(c.lastRefreshErrAt) < c.refreshBackoff
	backoffErr := c.lastRefreshErr
	c.mu.Unlock()
	if fresh {
		return cached, nil
	}
	if inBackoff {
		// Serve the remembered failure rather than issuing another
		// outbound fetch — a sequential request stream against a down
		// JWKS endpoint would otherwise produce one fetch per request.
		// Fail closed: the stale set isn't returned.
		var zero V
		return zero, fmt.Errorf("keys: jwks refresh in backoff after recent failure: %w", backoffErr)
	}
	return c.refreshSingleflight(ctx)
}

// reserveForcedRefresh reports whether an unknown-kid miss, on the kid
// whose negativeKIDKey is missed, in a request that arrived at arrived,
// may force a live refresh right now, and if so records it as the last
// forced refresh. It may not if the kid is still negative-cached, or if
// the last forced refresh was within minRefreshInterval. A plain TTL
// refresh doesn't count against that limit (if it did, a
// minRefreshInterval as long as cacheTTL would let a kid miss force
// nothing at all), but a set fetched since the request arrived is
// already as fresh as a forced refresh would make it, so a miss on it
// is negative-cached instead of refetched.
func (c *jwksCache[V]) reserveForcedRefresh(missed [sha256.Size]byte, arrived time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if retryAt, ok := c.negativeKIDs[missed]; ok && now.Before(retryAt) {
		return false
	}
	if c.haveCached && !c.cachedAt.Before(arrived) {
		c.rememberMissLocked(missed, now)
		return false
	}
	if !c.lastForced.IsZero() && now.Sub(c.lastForced) < c.minRefreshInterval {
		return false
	}
	c.lastForced = now
	return true
}

// rememberMiss negative-caches the kid whose negativeKIDKey is missed
// until minRefreshInterval has passed, so a repeated request for the
// same unknown kid doesn't force another refresh before then. It also
// opportunistically evicts expired entries so the map stays bounded
// under maxNegativeKIDs.
func (c *jwksCache[V]) rememberMiss(missed [sha256.Size]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rememberMissLocked(missed, c.now())
}

// rememberMissLocked is rememberMiss with c.mu held.
func (c *jwksCache[V]) rememberMissLocked(missed [sha256.Size]byte, now time.Time) {
	if len(c.negativeKIDs) >= maxNegativeKIDs {
		for k, retryAt := range c.negativeKIDs {
			if !now.Before(retryAt) {
				delete(c.negativeKIDs, k)
			}
		}
	}
	if len(c.negativeKIDs) < maxNegativeKIDs {
		c.negativeKIDs[missed] = now.Add(c.minRefreshInterval)
	}
}

// refreshSingleflight coalesces concurrent refresh attempts: the first
// caller performs the fetch outside the lock, and every caller that
// arrives while it's in flight waits on the same result instead of
// starting its own.
func (c *jwksCache[V]) refreshSingleflight(ctx context.Context) (V, error) {
	c.mu.Lock()
	if c.inflight != nil {
		call := c.inflight
		c.mu.Unlock()
		return waitRefresh(ctx, call)
	}
	call := &refreshCall[V]{done: make(chan struct{})}
	c.inflight = call
	c.mu.Unlock()

	// Detached: fapihttp.Fetcher.Fetch applies its own RequestTimeout, so
	// the fetch still cannot hang forever; WithoutCancel only stops one
	// caller's cancellation from aborting a fetch shared by others.
	go c.runRefresh(context.WithoutCancel(ctx), call)
	return waitRefresh(ctx, call)
}

// runRefresh runs call, on the goroutine refreshSingleflight starts for
// it, then hands its outcome to finishRefresh. That goroutine is this
// package's own, so no caller can recover a panic on it, and an
// unrecovered one ends the process: a panic in the fetcher's transport,
// or in parsing the set it fetched, for ClientJWKSSource whatever a
// client's jwks_uri serves. It is recovered here instead and fails the
// refresh. call.err starts as errRefreshUnfinished, so a refresh whose
// goroutine exits without returning or panicking (runtime.Goexit) fails
// too.
func (c *jwksCache[V]) runRefresh(ctx context.Context, call *refreshCall[V]) {
	call.err = errRefreshUnfinished
	defer func() { c.finishRefresh(call, recover()) }()
	call.keys, call.err = c.refresh(ctx)
}

// finishRefresh records call's outcome for every caller waiting on it —
// what refresh returned, or, when panicked (what a panic in the refresh
// was recovered with) isn't nil, no keys and a refreshPanicError — then
// lets the next refresh start and wakes the waiters. A refresh that
// panicked isn't remembered as the set's last failure (see current):
// the next request may fetch again. finishRefresh runs deferred, after
// a panic too, so it calls nothing that could panic again.
func (c *jwksCache[V]) finishRefresh(call *refreshCall[V], panicked any) {
	if panicked != nil {
		var zero V
		call.keys, call.err = zero, newRefreshPanicError(panicked)
	}
	c.mu.Lock()
	c.inflight = nil
	c.mu.Unlock()
	close(call.done)
}

// errRefreshUnfinished is what a refresh's callers get when its
// goroutine ends without the refresh returning or panicking (see
// runRefresh).
var errRefreshUnfinished = errors.New("keys: jwks refresh ended without a result")

// refreshPanicError is what every caller waiting on a refresh that
// panicked gets: the panic's value and the stack it was recovered on,
// for the log. A caller treats it as it does a failed fetch.
type refreshPanicError struct {
	value any
	stack []byte
}

// newRefreshPanicError records value, recovered while refreshing a set,
// with the stack it was recovered on.
func newRefreshPanicError(value any) *refreshPanicError {
	return &refreshPanicError{value: value, stack: debug.Stack()}
}

// Error names the panic's value, followed by the stack the panic was
// recovered on.
func (e *refreshPanicError) Error() string {
	return fmt.Sprintf("keys: jwks refresh panicked: %v\n\n%s", e.value, e.stack)
}

// waitRefresh waits for call, or for ctx to be done first.
func waitRefresh[V any](ctx context.Context, call *refreshCall[V]) (V, error) {
	select {
	case <-call.done:
		return call.keys, call.err
	case <-ctx.Done():
		var zero V
		return zero, ctx.Err()
	}
}

// refresh fetches the set and records the outcome for every later
// caller.
func (c *jwksCache[V]) refresh(ctx context.Context) (V, error) {
	parsed, err := c.fetch(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.lastRefreshErr = err
		c.lastRefreshErrAt = c.now()
	} else {
		c.cached = parsed
		c.haveCached = true
		c.cachedAt = c.now()
		c.lastRefreshErr = nil
	}
	return parsed, err
}

// isExpired reports whether c's cached set, if any, is past cacheTTL
// and no fetch is in flight — an entry a bounded cache of jwksCaches
// may evict without losing anything fresh.
func (c *jwksCache[V]) isExpired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inflight == nil && (!c.haveCached || c.now().Sub(c.cachedAt) >= c.cacheTTL)
}
