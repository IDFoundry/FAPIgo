package keys

import (
	"context"
	"fmt"
	"net/url"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/issuerurl"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/loopback"
)

// jwksContentType is the content type this package primarily expects a
// JWKS fetch to declare. The large majority of real-world authorization
// servers serve their jwks_uri as plain "application/json", so that is
// the default here — but jwksAlternateContentType is also accepted, for
// the servers that instead use RFC 7517 §8.5.1's registered
// "application/jwk-set+json".
const jwksContentType = "application/json"

// jwksAlternateContentType is RFC 7517 §8.5.1's registered media type
// for a JWK Set document, accepted alongside jwksContentType.
const jwksAlternateContentType = "application/jwk-set+json"

// JWKSIssuerKeySource resolves an authorization server's verification
// keys by fetching its published JWKS document live over fapihttp — the
// hardened building block ARCHITECTURE.md design rule 6 describes for
// exactly this case — and caching the result for CacheTTL so a
// verification-heavy workload doesn't refetch on every call. An entry
// it can't use is skipped, among them an EC key whose coordinate isn't
// its curve's full size (see JWK encoding in the package doc).
//
// Per design rule 5, a live JWKS fetch in the request-handling path is a
// last resort; prefer an administratively pre-resolved or cached
// IssuerKeySource where a deployment can arrange one. This type exists
// for the common case where that isn't practical, and implements
// IssuerKeySource so both client and resource can use it.
type JWKSIssuerKeySource struct {
	fetcher *fapihttp.Fetcher
	jwksURI *url.URL
	timing  jwksCacheTiming
	issuer  string
	now     func() time.Time
	cache   *jwksCache[[]IssuerKey]
}

// JWKSOption configures a JWKSIssuerKeySource.
type JWKSOption func(*JWKSIssuerKeySource)

// WithMinRefreshInterval bounds how often an unknown-kid miss may force
// a live refetch, independent of CacheTTL: at most one forced refetch
// per interval, counted from the last forced refetch (the plain TTL
// refreshes don't count). Defaults to min(CacheTTL, 1 minute), so a
// real key rotation is picked up within a minute of the new kid's first
// use (OIDC Core §10.1.1), while an attacker sending requests with
// distinct unknown kids cannot force more than one upstream fetch per
// interval. A zero or negative duration means that default.
func WithMinRefreshInterval(d time.Duration) JWKSOption {
	return func(s *JWKSIssuerKeySource) { s.timing.minRefreshInterval = d }
}

// WithRefreshBackoff bounds how soon the base TTL-refresh path (a
// request arriving once the cache has expired) will re-attempt a fetch
// after one fails, so a sequential request stream against a failing
// upstream doesn't issue one outbound fetch per request. Defaults to min(cacheTTL, 5s) —
// short relative to a long cacheTTL, but never longer than it — so a
// cold-start recovery isn't blocked for a full TTL window. This is
// distinct from minRefreshInterval, which rate-limits only the
// unknown-kid forced-refresh path.
func WithRefreshBackoff(d time.Duration) JWKSOption {
	return func(s *JWKSIssuerKeySource) { s.timing.refreshBackoff = d }
}

// NewJWKSIssuerKeySource returns a JWKSIssuerKeySource fetching issuer's
// keys from jwksURI via fetcher, caching the result for cacheTTL. It
// refuses an issuer with a query, which no issuer identifier has (RFC
// 8414 §2): parse it with fapi.ParseIssuerURL.
//
// The source serves issuer's keys only: ResolveIssuerKeys refuses a
// request naming any other issuer, before fetching, as LocalIssuerKeys
// does. So one source shared by mistake between clients (or verifiers)
// of different issuers can't hand one issuer's keys to a check of
// another's, which would let the first sign for the second. It reports
// issuer through IssuerBound, so client.New and resource.NewVerifier
// refuse a source for an issuer other than their own at construction,
// rather than failing every verification.
//
// It refuses a jwksURI on a loopback host ("localhost", a name under
// ".localhost", or a loopback IP literal) when fetcher is
// fapihttp.Fetcher.HardenedForProduction, as AssuranceProduction
// requires of every role taking this source: such a fetcher grants no
// loopback exception, on itself or its transport, so it would refuse
// every fetch from that URL, leaving each verification to fail instead
// of this constructor. Over a fetcher with a loopback exception, for
// local development, a loopback jwksURI is accepted.
func NewJWKSIssuerKeySource(fetcher *fapihttp.Fetcher, issuer, jwksURI fapi.URL, cacheTTL time.Duration, opts ...JWKSOption) (*JWKSIssuerKeySource, error) {
	if fetcher == nil {
		return nil, fmt.Errorf("keys: NewJWKSIssuerKeySource: fetcher is required")
	}
	if issuer.IsZero() {
		return nil, fmt.Errorf("keys: NewJWKSIssuerKeySource: issuer is required")
	}
	if issuerurl.HasQuery(issuer.URL()) {
		return nil, fmt.Errorf("keys: NewJWKSIssuerKeySource: issuer %s", issuerurl.NoQuery)
	}
	if jwksURI.IsZero() {
		return nil, fmt.Errorf("keys: NewJWKSIssuerKeySource: jwksURI is required")
	}
	if cacheTTL <= 0 {
		return nil, fmt.Errorf("keys: NewJWKSIssuerKeySource: cacheTTL must be positive")
	}
	u := jwksURI.URL()
	if fetcher.HardenedForProduction() && loopback.IsHost(u.Hostname()) {
		return nil, fmt.Errorf("keys: NewJWKSIssuerKeySource: jwksURI's host %q is loopback, which fetcher never fetches from: it is HardenedForProduction, as AssuranceProduction requires, so neither it nor its transport (fapihttp.NewHTTPClient's) grants a loopback exception; serve the JWKS at another address, listing a private one in both fapihttp.FetcherConfig.AllowedPrivateHosts and fapihttp.TransportConfig.AllowedPrivateHosts", u.Hostname())
	}
	s := &JWKSIssuerKeySource{
		fetcher: fetcher,
		jwksURI: &u,
		issuer:  issuer.String(),
		timing:  jwksCacheTiming{cacheTTL: cacheTTL},
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	s.timing = s.timing.withDefaults()
	// now is read through s, so a test may still swap s.now after New.
	s.cache = newJWKSCache(s.timing, func() time.Time { return s.now() }, s.doFetch)
	return s, nil
}

// KeySourceCapabilities implements KeySourceAssurance. fetcher is required and
// non-nil (enforced by NewJWKSIssuerKeySource), so every live fetch
// goes through fapihttp's checks. It declares LiveFetchHardened only when
// fetcher is fapihttp.Fetcher.HardenedForProduction: built over
// fapihttp.NewHTTPClient's client, with that transport still intact, and
// with no loopback exception on either. A fetcher over any other
// HTTPClient, http.DefaultClient included, keeps Fetch's pre-dial
// checks but isn't protected against DNS rebinding, so it isn't
// declared hardened and AssuranceProduction refuses the source.
func (s *JWKSIssuerKeySource) KeySourceCapabilities() KeySourceCapabilities {
	return KeySourceCapabilities{LiveFetchHardened: s.fetcher.HardenedForProduction()}
}

// BoundIssuer implements IssuerBound: the issuer whose keys the source
// serves.
func (s *JWKSIssuerKeySource) BoundIssuer() string {
	return s.issuer
}

// ResolveIssuerKeys returns every cached key matching req.Algorithm
// (and req.KeyID, if set); an entry for EdDSA matches a request for
// Ed25519, and the reverse (see IssuerKey). If a specific KeyID was
// requested and isn't found in the cache, it forces one refresh before
// giving up — the stale-key handling design rule 5 requires, covering
// the case where the authorization server has rotated keys since the
// last fetch. That forced refresh is rate-limited to at most one per
// minRefreshInterval and single-flighted, so an unauthenticated caller
// cannot force unbounded concurrent upstream fetches by sending
// requests with unknown kids (req.KeyID is taken from the unverified
// token header, so it is attacker-controlled). A request for an issuer
// other than the source's own is refused.
func (s *JWKSIssuerKeySource) ResolveIssuerKeys(ctx context.Context, req IssuerKeyRequest) (IssuerKeySet, error) {
	if req.Issuer != s.issuer {
		return IssuerKeySet{}, fmt.Errorf("keys: JWKSIssuerKeySource for %q cannot resolve keys for issuer %q", s.issuer, req.Issuer)
	}
	matched, err := resolveFromJWKSCache(ctx, s.cache, req.KeyID, func(current []IssuerKey) []IssuerKey {
		return matchIssuerKeys(current, req)
	})
	if err != nil {
		return IssuerKeySet{}, err
	}
	return IssuerKeySet{Keys: matched}, nil
}

// matchIssuerKeys is keys' entries for req.Algorithm — an entry for
// EdDSA also answers a request for Ed25519, and the reverse
// (jose.KeyServes) — and req.KeyID, if set.
func matchIssuerKeys(keys []IssuerKey, req IssuerKeyRequest) []IssuerKey {
	var matched []IssuerKey
	for _, k := range keys {
		if !jose.KeyServes(k.Algorithm, req.Algorithm) {
			continue
		}
		if req.KeyID != "" && k.KeyID != req.KeyID {
			continue
		}
		matched = append(matched, k)
	}
	return matched
}

func (s *JWKSIssuerKeySource) doFetch(ctx context.Context) ([]IssuerKey, error) {
	res, err := s.fetcher.Fetch(ctx, fapihttp.FetchRequest{
		URL:                   s.jwksURI,
		ExpectedContentType:   jwksContentType,
		AlternateContentTypes: []string{jwksAlternateContentType},
	})
	if err != nil {
		return nil, fmt.Errorf("keys: fetch jwks: %w", err)
	}
	parsed, err := parseJWKSDocument(res.Body)
	if err != nil {
		return nil, fmt.Errorf("keys: parse jwks: %w", err)
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("keys: jwks document contains no usable keys")
	}
	return parsed, nil
}

// parseJWKSDocument parses a JWK Set (RFC 7517 §5) via the shared
// internal/jose.ParseTrustedJWKSet (an authorization server may publish
// keys for algorithms other clients use; that helper already skips any
// entry this module doesn't support or that doesn't parse) and maps the
// result into this package's own IssuerKey type. The trusted variant is
// used because the operator chose this authorization server, so its RSA
// keys may be up to 8192 bits rather than the 4096 a caller-supplied
// key is held to.
func parseJWKSDocument(body []byte) ([]IssuerKey, error) {
	parsed, err := jose.ParseTrustedJWKSet(body)
	if err != nil {
		return nil, err
	}
	out := make([]IssuerKey, len(parsed))
	for i, k := range parsed {
		out[i] = IssuerKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey}
	}
	return out, nil
}
