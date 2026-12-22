package fapihttp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.idfoundry.dev/fapigo/internal/canonical"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
	"go.idfoundry.dev/fapigo/internal/nofollow"
)

// contentTypeHeader is the one HTTP header name this package ever sets
// or reads itself (a request's own outbound Content-Type for Post, and
// a response's inbound Content-Type for both Fetch and Post's own
// checkContentType call).
const contentTypeHeader = "Content-Type"

// HTTPClient is the narrow interface Client wraps — it matches
// *http.Client's Do method, so a caller can supply either an
// *http.Client (ideally one built by NewClient) or a purpose-built
// implementation, e.g. one that adds mTLS client certificates or routes
// through a corporate proxy.
//
// Client follows redirects itself (Fetch, bounded and same-origin) or
// not at all (Post), so the HTTPClient must not follow one on its own:
// New uses a copy of an *http.Client whose CheckRedirect never follows,
// and a response from any other HTTPClient that did follow one is
// refused with ErrRedirectFollowed. That copy can't be made of an
// HTTPClient that isn't an *http.Client, such as a wrapper around one,
// so Post sends such an HTTPClient its body once: an *http.Client inside
// the wrapper fails a 307 or 308 rather than resend the body. A wrapper that follows a redirect of a Fetch, or a 301, 302
// or 303 of a Post (which net/http turns into a body-less GET), still
// sends that hop the request's headers before the response is refused.
//
// Strongly prefer an *http.Client built by NewClient. Its transport
// resolves each host itself, validates every candidate address before
// dialing, and pins the dial to an address it already validated — the
// only defense here that holds under DNS rebinding (see NewClient's doc
// comment). Fetch's own IP check (see FetchRequest.URL) is best-effort
// pre-dial validation, not a substitute: passing any other HTTPClient,
// including http.DefaultClient, means an actual round trip is made with
// whatever address that client's own transport resolves at connect
// time, which Fetch cannot see or control.
type HTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}

// Config bounds every fetch a Client performs. Its limits have no
// implicit default: New rejects a zero MaxResponseBytes or
// RequestTimeout, and a negative MaxRedirects (zero follows none). The
// host exceptions are all off at their zero value.
type Config struct {
	// MaxResponseBytes bounds how much of a response body Fetch reads
	// before failing — applied regardless of any Content-Length header,
	// which is untrusted until the body has actually been read.
	MaxResponseBytes int64

	// RequestTimeout bounds the total time a single Fetch call may take,
	// including every redirect hop it follows.
	RequestTimeout time.Duration

	// MaxRedirects bounds how many redirect hops Fetch will follow. Zero
	// means a redirect response is never followed — Fetch returns
	// ErrTooManyRedirects instead of the redirect body.
	MaxRedirects int

	// AllowLoopbackHosts permits fetching from a host that is itself a
	// loopback name or address — "localhost", a name under ".localhost"
	// (both reserved for loopback by RFC 6761), 127.0.0.0/8 or ::1 —
	// over https. Only those: a name that merely resolves to a loopback
	// address stays blocked unless it's listed in AllowedLoopbackHosts,
	// so a URL an attacker supplies can't reach this machine's own
	// services through a DNS name they control. Local development only.
	AllowLoopbackHosts bool

	// AllowLoopbackHTTP is AllowLoopbackHosts plus the plain http scheme
	// for those hosts and AllowedLoopbackHosts — the counterpart of
	// fapi.AllowLoopbackHTTP, which admits http URLs when parsing them.
	// Local development only.
	AllowLoopbackHTTP bool

	// AllowedLoopbackHosts is a fixed, explicit set of hostnames (matched
	// case-insensitively and exactly, like AllowedPrivateHosts) permitted
	// to resolve to a loopback address — e.g. a local test suite whose
	// public DNS name points at 127.0.0.1. Never for arbitrary or
	// end-user-supplied input.
	AllowedLoopbackHosts []string

	// AllowedPrivateHosts is a fixed, explicit set of hostnames (matched
	// case-insensitively, exactly — no wildcards, no suffix/prefix
	// matching) an operator has decided to trust resolving to a private
	// address, lifting only the IsPrivate portion of disallowedIP's own
	// block for that host's own resolved IPs — every other SSRF check
	// (link-local, unspecified, multicast, extraBlockedCIDRs, the IPv6
	// tunnel-embedding check) still applies even to an allowed host.
	//
	// Exists for a fixed, closed deployment topology — e.g. a
	// docker-compose network where an operator's own services address
	// each other by a known hostname whose resolved IP is dynamic and
	// outside that operator's control, so a CIDR-based allow-list
	// wouldn't work — never for arbitrary or end-user-supplied input.
	// Nil/empty (the zero value) exempts nothing, matching every other
	// optional field here.
	//
	// The exemption holds for every URL the Client is given, not only
	// the ones an operator configured. A Client that fetches URLs other
	// parties choose — an OpenID Federation resolver following a Trust
	// Chain, whose federation_fetch_endpoint URLs are fetched before the
	// chain is trusted, and so, through automatic registration, for any
	// client_id an unauthenticated caller names — lets them send a GET
	// to any path and query on an allowed host. List a host here only if
	// it is safe for anyone to reach that way, or give such fetches a
	// Client without it.
	AllowedPrivateHosts []string
}

// AllowsLoopback reports whether c grants any of its loopback
// exceptions — AllowLoopbackHosts, AllowLoopbackHTTP or a non-empty
// AllowedLoopbackHosts — which are for local development only. A
// source that fetches through a Client with one of them must not
// declare itself hardened for production (see keys.KeySourceCapabilities'
// LiveFetchHardened). AllowedPrivateHosts is not counted: it names an
// operator's own fixed hosts and keeps every other address check.
func (c Config) AllowsLoopback() bool {
	return c.AllowLoopbackHosts || c.AllowLoopbackHTTP || len(c.AllowedLoopbackHosts) > 0
}

// Client performs hardened GET fetches for discovery documents, JWKS
// documents, and similar security-sensitive resources — the recommended
// building block for an embedder's own ClientKeySource or
// IssuerKeySource implementation that fetches JWKS live, and for
// client's own AS-discovery path. See ARCHITECTURE.md design rule 6. It
// is entirely unexported — construct one with New.
type Client struct {
	http       HTTPClient
	cfg        Config
	resolveIPs func(ctx context.Context, host string) ([]net.IP, error)
}

// New validates cfg and returns a Client wrapping http. An *http.Client
// is copied with its CheckRedirect replaced by one that never follows a
// redirect (see HTTPClient), so the caller's own value is unchanged and
// later changes to it don't reach the Client.
//
// New returns the fetcher, distinct from NewClient's *http.Client
// transport, which it usually wraps:
//
//	transport, err := fapihttp.NewClient(fapihttp.RecommendedTransportConfig())
//	...
//	fetcher, err := fapihttp.New(transport, fapihttp.RecommendedConfig())
//
// client.Discover, keys.NewJWKSIssuerKeySource and the federation
// package take the fetcher; client.Dependencies.HTTP takes the
// transport.
//
// New accepts any HTTPClient, but only a Client over NewClient's client
// is HardenedForProduction: production checks on a fetching dependency
// (keys.JWKSIssuerKeySource's LiveFetchHardened declaration,
// server.Dependencies.FederationHTTP) refuse any other.
func New(http HTTPClient, cfg Config) (*Client, error) {
	if http == nil {
		return nil, fmt.Errorf("fapihttp: New: http is required")
	}
	if cfg.MaxResponseBytes <= 0 {
		return nil, fieldpath.Errorf("fapihttp", "%v must be positive", fieldpath.Path("Config.MaxResponseBytes"))
	}
	if cfg.RequestTimeout <= 0 {
		return nil, fieldpath.Errorf("fapihttp", "%v must be positive", fieldpath.Path("Config.RequestTimeout"))
	}
	if cfg.MaxRedirects < 0 {
		return nil, fieldpath.Errorf("fapihttp", "%v must not be negative", fieldpath.Path("Config.MaxRedirects"))
	}
	// Its own copy of the host lists: a caller changing the slices it
	// passed in afterwards can't change what Fetch allows.
	cfg.AllowedLoopbackHosts = slices.Clone(cfg.AllowedLoopbackHosts)
	cfg.AllowedPrivateHosts = slices.Clone(cfg.AllowedPrivateHosts)
	return &Client{http: nofollow.Client(http), cfg: cfg, resolveIPs: defaultResolveIPs}, nil
}

// defaultResolveIPs resolves host via the system resolver.
func defaultResolveIPs(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, len(addrs))
	for i, a := range addrs {
		ips[i] = a.IP
	}
	return ips, nil
}

// FetchRequest describes one outbound GET fetch. Fetch exists for
// discovery-document and JWKS retrieval, both GET-only per the specs
// that define them — it is not a general-purpose HTTP client, and never
// hands a caller a way to build an arbitrary request.
type FetchRequest struct {
	// URL is the endpoint to fetch. The caller is responsible for having
	// already chosen it validly (e.g. a fapi.URL, or a JWKS URI resolved
	// from a discovery document under the same rules) — Fetch re-checks
	// scheme and host shape itself, on the initial request and on every
	// redirect hop, and additionally makes a best-effort check that the
	// host's resolved addresses aren't loopback/private/link-local/etc.
	// That best-effort check is pre-dial validation only: it does not by
	// itself defeat DNS rebinding, and it is not authoritative — full
	// IP-level SSRF protection, including under DNS rebinding, is
	// provided only by the transport NewClient builds (see HTTPClient
	// and NewClient's doc comments). Passing any other HTTPClient —
	// including http.DefaultClient — disables that protection. Redirects
	// are followed only by Fetch's own bounded, same-origin handling,
	// whatever HTTPClient is passed (see HTTPClient).
	URL *url.URL

	// ExpectedContentType is the media type (ignoring parameters such as
	// charset, compared case-insensitively per RFC 7231 §3.1.1.1) the
	// response's Content-Type header must declare. Required, so a
	// caller can never accidentally accept an arbitrary content type
	// for a security-sensitive fetch.
	ExpectedContentType string

	// AlternateContentTypes are additional media types accepted the
	// same way as ExpectedContentType — for a resource whose own
	// registered media type (e.g. RFC 7517 §8.5.1's
	// "application/jwk-set+json" for a JWKS document) differs from
	// what most real deployments actually serve. Optional; most callers
	// leave this empty and rely on ExpectedContentType alone.
	AlternateContentTypes []string

	// Accept, if set, is sent as the request's Accept header, on the
	// first request and on every redirect hop Fetch follows. Optional:
	// with none, no Accept header is sent. For a resource with more than
	// one representation, such as OpenID4VCI §12.2.2's signed Credential
	// Issuer Metadata, it asks for the one ExpectedContentType names:
	//
	//	fapihttp.FetchRequest{
	//		URL:                   metadataURL,
	//		Accept:                "application/jwt",
	//		ExpectedContentType:   "application/jwt",
	//		AlternateContentTypes: []string{"application/json"},
	//	}
	//
	// It must be printable ASCII of at most 1024 bytes; anything else is
	// refused before a request is made. It doesn't change which response
	// content types are accepted: ExpectedContentType and
	// AlternateContentTypes still decide that.
	Accept string

	// AcceptLanguage, if set, is sent as the request's Accept-Language
	// header (RFC 9110 §12.5.4), for a response in the user's language:
	// OpenID4VCI 1.0 §12.2.2 recommends a Wallet send it when fetching
	// Credential Issuer Metadata, say. It follows Accept's rules. No
	// other request header can be set: the ones this package sends, and
	// the absence of the rest (cookies, credentials), are part of what
	// it hardens.
	AcceptLanguage string
}

// maxAcceptLength bounds FetchRequest.Accept and AcceptLanguage, and
// PostRequest's.
const maxAcceptLength = 1024

// checkHeaderValue refuses a header value that isn't printable ASCII, or
// is longer than maxAcceptLength, so a caller can't smuggle another
// header or a line break into the request. field names the request's
// field holding it, for an error ("FetchRequest.Accept").
func checkHeaderValue(field, value string) error {
	if len(value) > maxAcceptLength {
		return fmt.Errorf("fapihttp: %s is %d bytes, more than %d", field, len(value), maxAcceptLength)
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; c < 0x20 || c > 0x7e {
			return fmt.Errorf("fapihttp: %s has a byte (0x%02x at %d) that isn't printable ASCII", field, c, i)
		}
	}
	return nil
}

// requestHeaders are the headers a caller may set on a request.
type requestHeaders struct {
	accept, acceptLanguage string
}

// check applies checkHeaderValue to each, request naming the type whose
// Accept and AcceptLanguage fields they are ("FetchRequest").
func (h requestHeaders) check(request string) error {
	if err := checkHeaderValue(request+".Accept", h.accept); err != nil {
		return err
	}
	return checkHeaderValue(request+".AcceptLanguage", h.acceptLanguage)
}

// FetchResponse is a successfully fetched, size- and content-type-
// checked response body.
type FetchResponse struct {
	Body       []byte
	StatusCode int
	// Header is the response's header fields, the final response's
	// after any redirects: a DPoP-Nonce a server sends with its answer
	// (RFC 9449 §8, and OpenID4VCI 1.0 §7.2's Nonce Response), say. A
	// copy: changing it changes nothing else.
	Header http.Header
}

// Fetch performs req, following at most c.cfg.MaxRedirects same-origin
// redirects, and enforces every protection described in Config and
// FetchRequest along the way.
func (c *Client) Fetch(ctx context.Context, req FetchRequest) (FetchResponse, error) {
	if req.URL == nil {
		return FetchResponse{}, fmt.Errorf("fapihttp: FetchRequest.URL is required")
	}
	if req.ExpectedContentType == "" {
		return FetchResponse{}, fmt.Errorf("fapihttp: FetchRequest.ExpectedContentType is required")
	}
	headers := requestHeaders{accept: req.Accept, acceptLanguage: req.AcceptLanguage}
	if err := headers.check("FetchRequest"); err != nil {
		return FetchResponse{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()

	if err := c.validateFetchURL(ctx, "FetchRequest.URL", req.URL); err != nil {
		return FetchResponse{}, err
	}

	origin := requestOrigin(req.URL)
	target := req.URL

	for hop := 0; ; hop++ {
		res, err := c.roundTrip(ctx, target, headers)
		if err != nil {
			return FetchResponse{}, err
		}

		if isRedirect(res.StatusCode) {
			location := res.Header.Get("Location")
			_ = res.Body.Close()
			if hop >= c.cfg.MaxRedirects {
				return FetchResponse{}, ErrTooManyRedirects
			}
			next, err := c.resolveRedirect(ctx, target, location, origin)
			if err != nil {
				return FetchResponse{}, err
			}
			target = next
			continue
		}

		return c.readResponse(res, c.cfg.MaxResponseBytes, req.ExpectedContentType, req.AlternateContentTypes)
	}
}

// readResponse reads and validates res the same way for both Fetch's
// final (non-redirect) response and every Post response: bounded read,
// non-200 rejected, Content-Type checked. Always closes res.Body.
func (c *Client) readResponse(res *http.Response, maxBytes int64, expectedContentType string, alternateContentTypes []string) (FetchResponse, error) {
	body, readErr := readBounded(res.Body, maxBytes)
	_ = res.Body.Close()
	if readErr != nil {
		return FetchResponse{}, readErr
	}
	if res.StatusCode != http.StatusOK {
		return FetchResponse{}, fmt.Errorf("%w: %d", ErrUnexpectedStatus, res.StatusCode)
	}
	if err := checkContentType(res.Header.Get(contentTypeHeader), expectedContentType, alternateContentTypes); err != nil {
		return FetchResponse{}, err
	}
	return FetchResponse{Body: body, StatusCode: res.StatusCode, Header: res.Header.Clone()}, nil
}

// PostRequest describes one outbound POST — the counterpart to
// FetchRequest for a caller that needs to submit a body rather than
// merely retrieve a resource (e.g. OpenID Federation 1.0 §8's Trust
// Mark Status endpoint, POST-only per spec). Like FetchRequest, it is
// narrow and single-purpose: beyond Accept and AcceptLanguage, there is
// no way to add headers or otherwise build an unconstrained request.
type PostRequest struct {
	// URL is the endpoint to POST to. Validated exactly like
	// FetchRequest.URL — see its own doc comment for what that does and
	// does not guarantee.
	URL *url.URL

	// Body is the request body, sent as-is.
	Body []byte

	// ContentType is the request's own Content-Type header. Required.
	ContentType string

	// ExpectedContentType is the response's required Content-Type, and
	// AlternateContentTypes any additional accepted values — both work
	// exactly like their FetchRequest counterparts.
	ExpectedContentType   string
	AlternateContentTypes []string

	// Accept, if set, is sent as the request's Accept header, exactly
	// like FetchRequest.Accept, under the same rules.
	Accept string

	// AcceptLanguage, if set, is sent as the request's Accept-Language
	// header, exactly like FetchRequest.AcceptLanguage.
	AcceptLanguage string
}

// Post performs req and returns the response, enforcing every
// protection Fetch does (URL/SSRF validation, response size limit,
// content-type check, TLS verification) — with one deliberate
// difference: Post never follows a redirect. Resending a POST body
// across a 3xx has ambiguous semantics that differ by status code
// (307/308 preserve method and body; 301/302/303 don't, and most
// clients silently downgrade to GET), and nothing in the specs this
// method exists for requires a POST-only endpoint to redirect at all.
// A 3xx response is therefore treated as ErrUnexpectedStatus, the same
// as any other non-200 — not specially followed the way Fetch's own
// bounded, origin-checked redirect handling does for GET.
func (c *Client) Post(ctx context.Context, req PostRequest) (FetchResponse, error) {
	if req.URL == nil {
		return FetchResponse{}, fmt.Errorf("fapihttp: PostRequest.URL is required")
	}
	if req.ContentType == "" {
		return FetchResponse{}, fmt.Errorf("fapihttp: PostRequest.ContentType is required")
	}
	if req.ExpectedContentType == "" {
		return FetchResponse{}, fmt.Errorf("fapihttp: PostRequest.ExpectedContentType is required")
	}
	headers := requestHeaders{accept: req.Accept, acceptLanguage: req.AcceptLanguage}
	if err := headers.check("PostRequest"); err != nil {
		return FetchResponse{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()

	if err := c.validateFetchURL(ctx, "PostRequest.URL", req.URL); err != nil {
		return FetchResponse{}, err
	}

	res, err := c.doRoundTrip(ctx, http.MethodPost, req.URL, req.Body, req.ContentType, headers)
	if err != nil {
		return FetchResponse{}, err
	}
	return c.readResponse(res, c.cfg.MaxResponseBytes, req.ExpectedContentType, req.AlternateContentTypes)
}

func (c *Client) roundTrip(ctx context.Context, target *url.URL, headers requestHeaders) (*http.Response, error) {
	return c.doRoundTrip(ctx, http.MethodGet, target, nil, "", headers)
}

// doRoundTrip is roundTrip generalized over method/body/contentType —
// headers, when set, become the Accept and Accept-Language headers —
// Fetch's own behavior (GET, no body) is unchanged; Post is the only
// other caller.
func (c *Client) doRoundTrip(ctx context.Context, method string, target *url.URL, body []byte, contentType string, headers requestHeaders) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("fapihttp: build request: %w", err)
	}
	// Omit Go's identifying default on wallet request_uri fetches, including
	// POST (OpenID4VP 1.0 §§15.6, 15.8). An empty header suppresses it on the wire.
	httpReq.Header.Set("User-Agent", "")
	if contentType != "" {
		httpReq.Header.Set(contentTypeHeader, contentType)
	}
	if headers.accept != "" {
		httpReq.Header.Set("Accept", headers.accept)
	}
	if headers.acceptLanguage != "" {
		httpReq.Header.Set("Accept-Language", headers.acceptLanguage)
	}
	// Post's body is sent once, to the target validated above: never
	// resent to a 307/308 redirect target by an HTTPClient that would
	// follow one (see HTTPClient).
	nofollow.SendOnce(c.http, httpReq)
	res, err := c.http.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("fapihttp: %w", err)
	}
	if nofollow.Followed(httpReq, res) {
		_ = res.Body.Close()
		return nil, ErrRedirectFollowed
	}
	if target.Scheme == "https" && res.TLS == nil {
		_ = res.Body.Close()
		return nil, ErrMissingTLS
	}
	return res, nil
}

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func requestOrigin(u *url.URL) string {
	return canonical.LowerASCII(u.Scheme) + "://" + canonical.LowerASCII(u.Host)
}

func (c *Client) resolveRedirect(ctx context.Context, current *url.URL, location, origin string) (*url.URL, error) {
	if location == "" {
		return nil, fmt.Errorf("fapihttp: redirect response has no Location header")
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("fapihttp: parse redirect location: %w", err)
	}
	next := current.ResolveReference(parsed)
	if requestOrigin(next) != origin {
		return nil, ErrRedirectOriginMismatch
	}
	if err := c.validateFetchURL(ctx, "redirect target", next); err != nil {
		return nil, err
	}
	return next, nil
}

// AllowsLoopback reports whether c was built with a loopback exception
// in its Config (see Config.AllowsLoopback).
func (c *Client) AllowsLoopback() bool {
	return c.cfg.AllowsLoopback()
}

// Hardening reports whether c fetches through a transport NewClient
// built that is still intact (HardeningOf on the *http.Client New was
// given), and if so how that transport was built. It checks at every
// call, not once at New, so a transport weakened after New (a Proxy set,
// its DialContext replaced, verification skipped) is reported as not
// hardened from then on. A Client over any other HTTPClient, including
// http.DefaultClient or a wrapper, isn't hardened: its fetches still get
// Fetch's pre-dial URL and address checks, but nothing checks the address
// its transport actually dials, so DNS rebinding isn't covered.
func (c *Client) Hardening() (Hardening, bool) {
	hc, ok := c.http.(*http.Client)
	if !ok {
		return Hardening{}, false
	}
	return HardeningOf(hc)
}

// HardenedForProduction reports whether every fetch c makes is protected
// the way production requires: its transport is one NewClient built and
// still intact (Hardening), and neither that transport nor c's own Config
// grants a loopback exception. AllowedPrivateHosts, on either, doesn't
// count against it: it names an operator's own fixed hosts and keeps
// every other address check. Production checks on fetching dependencies
// (keys.JWKSIssuerKeySource's LiveFetchHardened declaration,
// server.Dependencies.FederationHTTP) use this.
func (c *Client) HardenedForProduction() bool {
	hardening, ok := c.Hardening()
	return ok && !hardening.AllowsLoopback() && !c.AllowsLoopback()
}

// validateFetchURL checks u's scheme/host shape and makes a best-effort
// check that every address its host resolves to is allowed — loopback
// only for a host the loopback fields permit, and http only under
// AllowLoopbackHTTP. See FetchRequest.URL and HTTPClient's doc comments
// for what this does and does not guarantee. name names u in an error
// about its shape: the request's field, or the redirect target.
func (c *Client) validateFetchURL(ctx context.Context, name string, u *url.URL) error {
	if !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("fapihttp: %s must be absolute", name)
	}
	if u.User != nil {
		return fmt.Errorf("fapihttp: %s must not contain embedded credentials", name)
	}
	loopback := c.loopback().permits(u.Hostname())
	switch canonical.LowerASCII(u.Scheme) {
	case "https":
		return c.checkHostIPs(ctx, u.Hostname(), loopback)
	case "http":
		if c.cfg.AllowLoopbackHTTP && loopback {
			return c.checkHostIPs(ctx, u.Hostname(), true)
		}
		return ErrInsecureURL
	default:
		return ErrInsecureURL
	}
}

// checkHostIPs resolves host (via c.resolveIPs, or directly if host is
// already an IP literal) and returns ErrSSRFBlocked if any resulting
// address is disallowed per disallowedIP. This is pre-dial validation
// only: it does not defeat DNS rebinding, since the caller's own
// HTTPClient may re-resolve the host at connect time — see
// FetchRequest.URL's doc comment.
func (c *Client) checkHostIPs(ctx context.Context, host string, allowLoopback bool) error {
	allowPrivate := hostListed(host, c.cfg.AllowedPrivateHosts)
	if ip := net.ParseIP(host); ip != nil {
		if disallowedIP(ip, allowLoopback, allowPrivate) {
			return ErrSSRFBlocked
		}
		return nil
	}
	ips, err := c.resolveIPs(ctx, host)
	if err != nil {
		return fmt.Errorf("fapihttp: resolve host: %w", err)
	}
	if len(ips) == 0 {
		return ErrSSRFBlocked
	}
	for _, ip := range ips {
		if disallowedIP(ip, allowLoopback, allowPrivate) {
			return ErrSSRFBlocked
		}
	}
	return nil
}

// loopback is c's loopbackPolicy.
func (c *Client) loopback() loopbackPolicy {
	return loopbackPolicy{
		literalHosts: c.cfg.AllowLoopbackHosts || c.cfg.AllowLoopbackHTTP,
		named:        c.cfg.AllowedLoopbackHosts,
	}
}

// loopbackPolicy decides which hosts may reach a loopback address:
// literal loopback hosts when literalHosts is set, and the named ones.
// Shared by Client's pre-fetch check and NewClient's dial-time check.
type loopbackPolicy struct {
	literalHosts bool
	named        []string
}

func (p loopbackPolicy) permits(host string) bool {
	return (p.literalHosts && isLoopbackHost(host)) || hostListed(host, p.named)
}

// isLoopbackHost reports whether hostname — a URL's Hostname(), with any
// port and IPv6 brackets already removed — is itself a loopback name or
// address: "localhost", a name under ".localhost" (RFC 6761), or a
// loopback IP literal.
func isLoopbackHost(hostname string) bool {
	lower := canonical.LowerASCII(hostname)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	ip := net.ParseIP(hostname)
	return ip != nil && ip.IsLoopback()
}

// hostListed reports whether host (stripped of any port) exactly
// matches one of allowed, case-insensitively — see
// Config.AllowedPrivateHosts/AllowedLoopbackHosts for why this stays
// this narrow.
func hostListed(host string, allowed []string) bool {
	h := host
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		h = hostOnly
	}
	for _, a := range allowed {
		if canonical.EqualFoldASCII(h, a) {
			return true
		}
	}
	return false
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("fapihttp: read response body: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, ErrResponseTooLarge
	}
	return data, nil
}

func checkContentType(got, want string, alternates []string) error {
	if got == "" {
		return fmt.Errorf("%w: response has no Content-Type", ErrUnexpectedContentType)
	}
	mediaType, _, err := mime.ParseMediaType(got)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnexpectedContentType, err)
	}
	if strings.EqualFold(mediaType, want) {
		return nil
	}
	for _, alt := range alternates {
		if strings.EqualFold(mediaType, alt) {
			return nil
		}
	}
	return fmt.Errorf("%w: got %q, want %q", ErrUnexpectedContentType, mediaType, want)
}
