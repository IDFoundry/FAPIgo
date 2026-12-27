// Package issuerurl holds the rule an issuer identifier keeps on top of
// an endpoint URL's: it has no query.
//
// fapi.ParseIssuerURL refuses one, but an issuer is a fapi.URL, which
// fapi.ParseEndpointURL also returns, and an endpoint may have a query.
// So every constructor taking an issuer checks it: an authorization
// server or a client with such an issuer is refused, and a resource
// server or a key source with one would match no token, and only say so
// a request at a time.
package issuerurl

import "net/url"

// NoQuery ends the error for an issuer HasQuery reports, after the name
// of the field or argument holding it.
const NoQuery = "must not contain a query (RFC 8414 §2): parse it with fapi.ParseIssuerURL"

// HasQuery reports whether issuer has a query component, an empty one
// ("https://as.example/?") included: RFC 8414 §2 and OpenID Connect
// Core §2 define an issuer as a URL without one.
func HasQuery(issuer url.URL) bool {
	return issuer.RawQuery != "" || issuer.ForceQuery
}
