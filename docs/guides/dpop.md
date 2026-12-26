# DPoP in Go

DPoP (OAuth 2.0 Demonstrating Proof of Possession, [RFC 9449]) binds an
access token to a key the client holds. Every request that uses the
token carries a short-lived signed proof, made with that key, for that
exact method and URL. A stolen token is useless without the key.

FAPI 2.0 requires every access token to be sender-constrained, by DPoP
or by mutual TLS ([RFC 8705]). FAPIgo does DPoP by default, on all three
sides, without exposing a single proof to your code.

## Client: nothing to build

DPoP is the zero value of `client.Config.SenderConstrain`, so a client is
DPoP-bound unless you choose mTLS. Give `client.Dependencies.Keys` a key
for `keys.DPoPProofSigning` and the client:

- signs a proof for every token request and CIBA request, and for every
  pushed authorization request unless it sends `dpop_jkt` there (below),
  and retries once when the server answers `use_dpop_nonce`.
  With attestation-based client authentication it also retries once for a
  `use_attestation_challenge`, in either order, so a request takes at most
  three attempts;
- commits to the key at PAR time, with a DPoP header (the default,
  `client.PARDPoPBindingProof`) or a `dpop_jkt` parameter
  (`client.PARDPoPBindingJKT`), so the authorization code can only be
  redeemed with it;
- calls protected resources with the same key, through `ProtectedResource`:

```go
tokens, err := c.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: saved})
// ...
req, err := http.NewRequestWithContext(ctx, http.MethodPost, paymentsURL, body)
// ...
res, err := c.ProtectedResource(tokens).Do(ctx, req)
```

`Do` sets `Authorization: DPoP <token>` and a fresh proof bound to the
token (its `ath` claim), and retries once if the resource server
challenges for a nonce. It requires an `https` URL (a loopback host,
over `http` or `https`, only under `AssuranceDevelopment`) and never
follows a redirect: a 3xx
comes back as the response, so the token and proof are only ever sent
to the URL you gave.

A `client.PublicClient`, for a wallet whose authorization server redeems
pre-authorized codes anonymously, presents its tokens the same way, with
its own `ProtectedResource`. A `Bearer` token it took under
`client.BearerTokensAccepted` goes as `Authorization: Bearer <token>`,
with no proof; under `client.BearerTokensRefused` a `Bearer` token set
is refused before anything is sent.

An application that stored an access token and its DPoP key, but not the
configuration of the server that issued it, presents the token with
`client.NewResourceClient`, as
[Native wallet](native-wallet.md#tokens-over-the-apps-lifetime) shows.

## Authorization server: verified for you

Register the client with `storage.SenderConstrainDPoP` (the default).
`server.Server` then verifies each DPoP proof at the PAR, backchannel
authentication and token endpoints, and binds the access token to the
key (`cnf.jkt`). The checks are the ones RFC 9449 §4.3 lists, plus the
ones that are easy to miss:

- the proof's `htu` is checked against one configured endpoint URL,
  never against the request's `Host` header: the `Config.Endpoints` URL,
  or its `MTLSEndpoints` alias for a request received there, which the
  alias listener says by wrapping its handler in
  `server.WithEndpointRoute(server.MTLSEndpointAlias, mux)` (see the
  mutual TLS guide). A proof accepted at both could be used once at
  each;
- `iat` must fall within `Limits.MaxDPoPProofAge`, and a proof's `jti`
  can be used once (`Dependencies.Replay`);
- a key committed at PAR must match the key at the token endpoint.

Only a DPoP-bound client's proofs are verified. A client registered
`storage.SenderConstrainMTLS` gets tokens bound to its certificate
instead (see the [mutual TLS guide](mtls.md)): a `DPoP` header it sends
is ignored at all three endpoints, never binding its authorization code
or `auth_req_id` to a key, and a `dpop_jkt` parameter from it is refused
with `invalid_request`.

A token endpoint no `server.Server` serves, such as a Credential
Issuer's that serves only the pre-authorized code grant, checks its
proofs with a `server.TokenRequestDPoPVerifier`
(`server.NewTokenRequestDPoPVerifier`). It runs the same checks, from
an `Assurance` level (with a `Deployment` in production), the token
endpoint's URL, `DPoPProofAlgorithms`, the DPoP limits, a replay store, a
nonce store with `Random` (or `NoDPoPNonces{}`), a clock and, in
production, an audit sink. With a `Server`, use its
`VerifyTokenRequestDPoP` instead.

### Server nonces: on in production, unless you decline

Set `Dependencies.Nonces` and `Limits.DPoPNonceLifetime`, and the server
challenges a proof without a current nonce ([RFC 9449] §8) and sends its
current nonce with the challenge, with each successful pushed
authorization response, and with each token endpoint response to a
DPoP-bound client whose proof it verified. A nonce is valid until it
expires, for any number of proofs, so concurrent requests from one
client all succeed (the `jti` check is what refuses a replayed proof); the server
switches to a new nonce once half the lifetime has passed, and the
previous one keeps working until it expires.

Why it matters: without a server nonce, a proof's freshness rests on the
`iat` the client chose. An attacker who can have a client generate
proofs for later, or who captures them, can use one until it ages out
of `MaxDPoPProofAge` (RFC 9449 §11; the FAPI 2.0 attacker model's A5).
A nonce the server picked can't be known in advance. The cost is one
extra round trip on a client's first request (the `400
use_dpop_nonce` challenge and the retry), and another when the nonce it
holds has expired; a response's `DPoP-Nonce` header otherwise keeps the
client current. FAPIgo's client takes that header from an error as well as a
success, keeps the nonce it holds across an error that supplies none
(an `invalid_grant`, a CIBA `authorization_pending`), as RFC 9449 §8.2
has it do, and forgets the nonce only after a `431` or an error refusing
its proof or nonce (`invalid_dpop_proof`, `use_dpop_nonce`).

`AssuranceProduction` requires the choice to be made:

```go
deps.Nonces = sharedNonceStore // every instance's, declaring storage.StoreAssurance
cfg.Limits.DPoPNonceLifetime = 5 * time.Minute // at most 15 in production

// or, to explicitly decline (an mTLS-only deployment, say):
deps.Nonces = server.NoDPoPNonces{}
```

Behind a load balancer the store must be shared and declare `Durable`
and `CrossInstanceConsistent` (with `DeploymentHorizontallyScaled`): a
nonce one instance hands out must be valid at the next. Under
`AssuranceDevelopment`, nil still means no nonces.

## Resource server: one call

`resource.Verifier` checks the access token and its DPoP proof together:
the signature, `htm` against the method exactly, `htu` against the
request's escaped path at your API's own external URL (never a `Host`
the request describes), `ath` against the token, the key against
`cnf.jkt`, and replay. You give it that URL once, as
`resource.Config.ResourceURLs` (or `serverresource.Options.ResourceURLs`):
an origin, optionally with a path prefix. A request whose path no prefix
covers is refused, and so is a proof whose `htu` is relative or names
another scheme. List every origin the API is reached at; if two of
them cover the same path (an mTLS alias host, say), wrap each
listener's handler in `resource.WithResourceOrigin(origin, mux)`, or set
`VerifyRequest.URL`, so a proof is checked against the one origin that
received it. Without either, such a DPoP request is refused with `500`
`server_error`, since the `Host` header can't be trusted to say.

Nonces work as at the authorization server ([RFC 9449] §9, answered
`401` with a `WWW-Authenticate: DPoP error="use_dpop_nonce"` challenge):
set `resource.Dependencies.Nonces`, `Random` and
`Limits.DPoPNonceLifetime`, or `resource.NoDPoPNonces{}` to decline;
`resource.AssuranceProduction` requires one or the other. Use a store of
the resource server's own, never the authorization server's, so a nonce
one hands out isn't valid at the other. `serverresource.NewVerifier`
takes it as `Options.Nonces` (and follows a server that declined with
`server.NoDPoPNonces{}` when you leave it nil).

```go
// verifier's ResourceURLs: this API's own external URL, e.g. https://api.example.com.
func pay(w http.ResponseWriter, r *http.Request) {
	authz, err := verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
	if err != nil {
		resource.WriteError(w, err) // 401 with the matching DPoP challenge
		return
	}
	authz.SetDPoPNonce(w.Header()) // when the verifier issues nonces
	// Whose payment: not InternalSubject alone, which for a client
	// credentials token is the client's own client_id.
	user, ok := authz.EndUser()
	if !ok {
		resource.NewInsufficientScopeError(authz, "the access token wasn't issued for a user").WriteJSON(w)
		return
	}
	// user, authz.Scopes, authz.Claims ...
}
```

## See it running

- [linked-accounts](../../examples/linked-accounts/README.md): an app
  syncing with a DPoP-bound refresh token, rotating its DPoP key midway,
  and an attack that presents its access token with another app's key.
- [payment-consent](../../examples/payment-consent/README.md): a
  DPoP-bound payment API, with the `use_dpop_nonce` challenge and retry
  in its protocol trace; the handler above is from
  [`payment/api.go`](../../examples/payment-consent/payment/api.go).
- [payroll-run](../../examples/payroll-run/README.md): the mTLS
  alternative, with its own stolen-token attack.
- [GETTING_STARTED](../../GETTING_STARTED.md): wiring all three roles.

[RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
[RFC 8705]: https://www.rfc-editor.org/rfc/rfc8705
