// Package fapihttp provides the hardened HTTP transport used internally
// by client, server, keys, federation and backchannelhttp: strict TLS
// verification, response-size limits, bounded (or disabled) redirects,
// endpoint origin validation, connection and body-read deadlines, SSRF
// restrictions for discovery and JWKS fetches, and content-type checks.
// Fetch and Post omit User-Agent, including on redirected fetches, to
// avoid identifying a wallet's HTTP implementation (OpenID4VP 1.0 §15.8).
//
// Callers configure a role via a narrow HTTPClient interface (a Do method,
// matching *http.Client); fapihttp wraps whatever is supplied with these
// protections rather than trusting the caller to have applied them. It has
// no role-specific behaviour of its own — every role differentiates its
// fetches (e.g. the server does not fetch client JWKS the way the client
// fetches AS discovery documents) through Fetcher.Fetch's FetchRequest
// fields, such as ExpectedContentType, rather than through separate
// per-role types. FetchRequest.Accept and AcceptLanguage (and
// PostRequest's) are the only request headers a caller can set: Accept
// for a resource with more than one representation, such as OpenID4VCI's
// signed Credential Issuer Metadata (Accept: application/jwt).
//
// NewHTTPClient additionally builds an *http.Client with a hardened
// *http.Transport (SSRF-resistant dialing that validates a resolved
// address before connecting to it, TLS 1.2 minimum, no automatic
// redirect following) for callers who don't need to supply their own — see
// Fetcher.Fetch for why a Fetch-level URL/origin check on its own cannot
// substitute for that, and why fapihttp owns bounded redirect handling
// itself instead of delegating it to the underlying HTTP client.
//
// HardeningOf recognises NewHTTPClient's *http.Client, and any copy of it,
// while its transport stays as NewHTTPClient built it, so a dependency that
// must be hardened can be checked rather than only documented:
// client.New refuses any other Dependencies.HTTP under
// AssuranceProduction. TransportConfig.Certificates presents a client
// certificate for mutual TLS, and RootCAs and VerifyConnection set the
// roots and any pinning, without touching the transport afterwards.
// RequireHybridKeyExchange has every connection negotiate a hybrid
// post-quantum key exchange (HybridKeyExchanges), which Go's defaults
// only prefer.
//
// One helper is for incoming requests instead: ForwardedClientCertificate
// reads the client certificate a TLS-terminating reverse proxy forwards
// in RFC 9440's Client-Cert header, for a server or resource server
// behind one, and only from a request its trusted function (RemoteAddrIn,
// say) says came from the proxy.
package fapihttp
