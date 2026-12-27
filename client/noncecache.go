package client

import (
	"context"
	"net/http"
	"net/url"
	"sync"

	"go.idfoundry.dev/fapigo/internal/par"
)

// asNonceScope is the DPoPNonceCache key shared by the token endpoint,
// PAR and the backchannel authentication endpoint: server's own
// Dependencies.Nonces treats them as one shared nonce space (RFC 9449
// §8), so a nonce obtained from one is valid to present to another. It
// names this client's issuer, so one cache shared by clients for
// different issuers keeps their nonces apart.
func (c *Client) asNonceScope() string {
	return "as " + c.cfg.Issuer.String()
}

// dpopNonceHeader is RFC 9449 §8's "DPoP-Nonce" response header —
// shared by every call site that reads or writes it (a typo here would
// silently break nonce caching, not fail loudly).
const dpopNonceHeader = "DPoP-Nonce"

// resourceNonceScope is a ResourceClient.Do call's DPoPNonceCache key:
// per resource-server origin, since RFC 9449 §9 nonces are scoped to
// the resource server that issued them and Do can be pointed at any
// resource URL, not just one fixed endpoint.
func resourceNonceScope(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// DPoPNonceCache remembers the most recent DPoP nonce a server handed
// this client for a given scope, so the next call can present it
// proactively instead of always paying the initial challenge round
// trip RFC 9449 §8/§9 otherwise requires. It is a hint, not a ledger —
// losing it, or a stale/wrong value, only costs one extra
// challenge/retry round trip on the next call, recovered by the
// existing retry logic exactly as if this cache didn't exist at all.
// A resource server's nonces are cached per origin (scheme and host),
// so resource servers sharing an origin share one slot: a nonce one of
// them sends is presented to the other, which costs at most that retry.
// New installs a NewInMemoryDPoPNonceCache when
// Dependencies.DPoPNonceCache is nil.
type DPoPNonceCache interface {
	// Get returns the nonce last cached for scope, and whether one was
	// found at all.
	Get(ctx context.Context, scope string) (nonce string, ok bool)

	// Set replaces the cached nonce for scope, or, given "", forgets
	// it. It's called with the "DPoP-Nonce" header of a successful
	// response, which a server may send to pre-seed the caller's next
	// request, or of a 4xx error, a use_dpop_nonce challenge or any
	// other (RFC 9449 §8 lets a server supply a new nonce on an error),
	// and with a nonce passed to ResourceClient.UseDPoPNonce: only ever
	// one of RFC 9449 §8.1's syntax (1*NQCHAR), at most 1024 bytes. It's
	// called with "" after a 4xx error that supplies no such nonce and
	// refuses the request as too large (431) or refuses its DPoP proof
	// or nonce (invalid_dpop_proof, use_dpop_nonce), so a nonce that made
	// the request too large to accept, or that the server refused, isn't
	// presented again. Any other error leaves the cached nonce in place:
	// RFC 9449 §8.2 has the client keep using it until the server
	// supplies a new one.
	Set(ctx context.Context, scope, nonce string)
}

// InMemoryDPoPNonceCache is a DPoPNonceCache backed by a plain map, safe
// for concurrent use. Its zero value is an empty cache, ready to use.
// New installs one when Dependencies.DPoPNonceCache
// is nil. It holds at most maxCachedDPoPNonceScopes scopes: setting one
// more forgets another, chosen arbitrarily, which costs that origin one
// use_dpop_nonce retry, so a client sending to many origins (resource
// servers named by data it receives, say) doesn't keep a nonce for each
// for as long as it runs.
type InMemoryDPoPNonceCache struct {
	mu     sync.Mutex
	nonces map[string]string
}

// NewInMemoryDPoPNonceCache builds an empty InMemoryDPoPNonceCache.
func NewInMemoryDPoPNonceCache() *InMemoryDPoPNonceCache {
	return &InMemoryDPoPNonceCache{nonces: make(map[string]string)}
}

// Get implements DPoPNonceCache.
func (c *InMemoryDPoPNonceCache) Get(_ context.Context, scope string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	nonce, ok := c.nonces[scope]
	return nonce, ok
}

// Set implements DPoPNonceCache.
func (c *InMemoryDPoPNonceCache) Set(_ context.Context, scope, nonce string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if nonce == "" {
		delete(c.nonces, scope)
		return
	}
	if c.nonces == nil {
		// A zero InMemoryDPoPNonceCache, not built by
		// NewInMemoryDPoPNonceCache.
		c.nonces = make(map[string]string)
	}
	if _, cached := c.nonces[scope]; !cached && len(c.nonces) >= maxCachedDPoPNonceScopes {
		for evicted := range c.nonces {
			delete(c.nonces, evicted)
			break
		}
	}
	c.nonces[scope] = nonce
}

// maxCachedDPoPNonceScopes bounds how many scopes an
// InMemoryDPoPNonceCache holds: the authorization server and each
// resource server origin this client has had a nonce from. At most
// maxDPoPNonceLength bytes each, it keeps the cache to about a megabyte.
const maxCachedDPoPNonceScopes = 1024

// maxDPoPNonceLength bounds a DPoP nonce this client caches or presents.
// RFC 9449 sets no limit; package server issues 43 characters (32 random bytes,
// base64url), and anything near this bound is already an unusual
// header. Without one, a server could hand out a nonce large enough that
// every later request to its origin is refused as too large (431),
// never answered with the challenge that would replace it.
const maxDPoPNonceLength = 1024

// validDPoPNonce reports whether nonce has RFC 9449 §8.1's syntax,
// 1*NQCHAR (NQCHAR = %x21 / %x23-5B / %x5D-7E), and is at most
// maxDPoPNonceLength bytes.
func validDPoPNonce(nonce string) bool {
	if nonce == "" || len(nonce) > maxDPoPNonceLength {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		if c := nonce[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// cachedDPoPNonce returns the nonce cached for scope, or "" if
// Dependencies.DPoPNonceCache is nil or has none — the same value every
// nonce-aware call site used unconditionally before this cache existed.
// A cached value that isn't a valid nonce (validDPoPNonce), from a cache
// other clients write too, counts as none.
func (c *Client) cachedDPoPNonce(ctx context.Context, scope string) string {
	if c.deps.DPoPNonceCache == nil {
		return ""
	}
	nonce, ok := c.deps.DPoPNonceCache.Get(ctx, scope)
	if !ok || !validDPoPNonce(nonce) {
		return ""
	}
	return nonce
}

// cacheDPoPNonce records nonce for scope, if a cache is configured and
// nonce is a valid one (validDPoPNonce): an empty or malformed value
// leaves whatever was cached before untouched.
func (c *Client) cacheDPoPNonce(ctx context.Context, scope, nonce string) {
	if c.deps.DPoPNonceCache == nil || !validDPoPNonce(nonce) {
		return
	}
	c.deps.DPoPNonceCache.Set(ctx, scope, nonce)
}

// recordDPoPNonce updates scope's cached nonce from a response. A
// success (2xx) or a 4xx error carrying a valid nonce has it cached:
// RFC 9449 §8.2 has the client use the nonce the server last supplied,
// and §8 lets a server supply one on an error, a use_dpop_nonce
// challenge or any other (an invalid_grant, an authorization_pending, a
// resource server's insufficient_scope). A 4xx without one leaves the
// cached nonce alone, since an error unrelated to the nonce says nothing
// against it (§8.2: use it "until the authorization server supplies a
// new nonce"), except that it's forgotten after a 431, which a nonce too
// large to send may have caused, and after an error refusing the
// request's DPoP proof or nonce (refused), so neither is presented
// again. Any other response (1xx, 3xx, 5xx) changes nothing.
func (c *Client) recordDPoPNonce(ctx context.Context, scope string, status int, header http.Header, refused bool) {
	success, clientError := status >= 200 && status < 300, status >= 400 && status < 500
	if c.deps.DPoPNonceCache == nil || !success && !clientError {
		return
	}
	if nonce := header.Get(dpopNonceHeader); validDPoPNonce(nonce) {
		c.deps.DPoPNonceCache.Set(ctx, scope, nonce)
		return
	}
	if clientError && (status == http.StatusRequestHeaderFieldsTooLarge || refused) {
		c.deps.DPoPNonceCache.Set(ctx, scope, "")
	}
}

// recordASDPoPNonce is recordDPoPNonce for a response from the
// authorization server's token, PAR or backchannel authentication
// endpoint, which refuses a DPoP proof or its nonce with an
// invalid_dpop_proof or use_dpop_nonce error (RFC 9449 §5, §8).
func (c *Client) recordASDPoPNonce(ctx context.Context, status int, header http.Header, body []byte) {
	refused := status >= 400 && status < 500 && isASDPoPRefusal(body)
	c.recordDPoPNonce(ctx, c.asNonceScope(), status, header, refused)
}

// isASDPoPRefusal reports whether body is an authorization server's
// error refusing the request's DPoP proof (invalid_dpop_proof, RFC 9449
// §5) or its nonce (use_dpop_nonce, §8).
func isASDPoPRefusal(body []byte) bool {
	errResp, err := par.DecodeErrorResponse(body)
	return err == nil && (errResp.Code == "invalid_dpop_proof" || errResp.Code == "use_dpop_nonce")
}

// isASDPoPNonceChallenge reports whether an authorization server's
// response is a nonce challenge: a use_dpop_nonce error with a valid
// DPoP-Nonce header (RFC 9449 §8). The header alone isn't one: a server
// may send it on any response.
func isASDPoPNonceChallenge(header http.Header, body []byte) bool {
	return validDPoPNonce(header.Get(dpopNonceHeader)) && isDPoPNonceError(body)
}
