# Pushed Authorization Requests (PAR) in Go

With PAR ([RFC 9126]), a client doesn't put its authorization request in
the browser's URL. It sends the request straight to the authorization
server, authenticated, and gets back a short-lived `request_uri`. The
browser then carries only that reference and the `client_id`. Nothing
in the request can be read or altered on the way through the user
agent, and the server checks it before the user sees anything.

FAPI 2.0 requires PAR for every authorization request. FAPIgo has no
other way to start one: the client always pushes, and the server only
accepts a `request_uri` it issued.

## Client: one call

```go
session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{
	Scope: []string{"openid", "accounts"},
})
// ...
http.Redirect(w, r, session.URL().String(), http.StatusFound)
```

`BeginAuthorization` builds the request (PKCE, `state`, `nonce`, and a
DPoP key commitment when the client is DPoP-bound), authenticates as the
client, pushes it, and returns the authorization URL that carries only
the `request_uri` and `client_id`. Under the FAPI 2.0 Message Signing
profile it pushes a signed request object (JAR, [RFC 9101]) instead of
plain parameters.
Keep the session's handle with the user agent where only your
application can have put it (`client/sessioncookie` seals it into a
cookie for a browser; never keep it as a plain cookie value), and pass
the callback to `CompleteAuthorization`. The `state` it pushes is a
one-way digest of the handle, so the authorization response doesn't
reveal it.

## Authorization server: the endpoint and the authorization step

```go
func par(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result, err := srv.PushAuthorizationRequest(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w) // 201 with request_uri and expires_in
}
```

`PushAuthorizationRequest` authenticates the client, verifies the signed
request object or the plain parameters (per `Config.Profile`), checks
them against the client's registration (redirect URI, scopes, Rich
Authorization Request types, PKCE), and stores them for
`Limits.PushedRequestLifetime`. At the authorization endpoint,
`BeginAuthorizationRequestFromHTTP` and `BeginAuthorization` accept only
a `request_uri` this server issued, to the client it was issued to,
before it expires. A plain authorization request without one is
refused. A reload can begin the same `request_uri` again, up to eight
times, but only one interaction for it can complete, so treat it as a
bearer value until then: serve the login page with
`Referrer-Policy: no-referrer`, so it can't leak into the CSRF FAPI 2.0
Security Profile §6.4 describes. Each interaction stores its own copy
of the pushed request, so a ninth is refused with `invalid_request_uri`
rather than stored; the count is kept in `Dependencies.Replay`, so it
holds across instances.

Counting writes a record before anyone has authenticated, so set
`Dependencies.PushedRequestLookup` to the lookup built on your
`Transactions` storage (`memstore.NewPushedRequestLookup` for
memstore's, `db.PushedRequestLookup()` for sqlstore's from sqlstore
v0.11.0): `BeginAuthorization` then refuses a `request_uri` that is
unknown, expired, already used or presented with another `client_id`
before it writes anything, where otherwise each such request leaves a
record until it expires. Rate-limit the authorization endpoint either
way.

Unregistered parameters are ignored rather than echoed into the grant,
and a PAR request that itself carries a `request_uri` is refused. The
core parameters stored with the request are bounded: `state`, `nonce`,
`login_hint` and `acr_values` at 4 KiB each, `scope` at the larger of
4 KiB and the client's registered `AllowedScopes` joined with single
spaces, `id_token_hint` at 16 KiB, `code_challenge` and `dpop_jkt` at
128 bytes, and `max_age` at 32; a longer one is refused with
`invalid_request`. An overlong
`ui_locales`, `claims_locales` or `display` is trimmed to what the
interaction would read from it instead, since those never fail a
request (OIDC Core §15.1).

The key that verifies a client assertion or request object comes from
`Dependencies.ClientKeys`, for the client the token names, and the
server accepts whatever key it returns. Use one of the bundled sources
rather than writing your own: `keys.NewStaticClientKeys` for keys you
register per client up front, or `keys.NewClientJWKSSource` to follow
each client's registered `jwks_uri` (or inline `jwks`), cached per
client. Both look a `kid` up only within the requesting client's own
keys. A source that looks it up across every client's keys lets one
client authenticate as another; if you write your own, run
`keystest.TestClientKeySourceContract` against it.

## See it running

- [payment-consent](../../examples/payment-consent/README.md): its attack
  lab skips PAR and tampers with the pushed request, and its protocol
  trace shows the push and the redirect. The endpoint above is from
  [`payment/bank.go`](../../examples/payment-consent/payment/bank.go).
- [GETTING_STARTED](../../GETTING_STARTED.md): the full authorization
  code flow.

[RFC 9126]: https://www.rfc-editor.org/rfc/rfc9126
[RFC 9101]: https://www.rfc-editor.org/rfc/rfc9101
