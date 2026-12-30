# Production checklist

What a deployment must do before real clients rely on it. Where
[GETTING_STARTED.md](../GETTING_STARTED.md) or a guide explains an item
further, the item links to it. `New` refuses many of these mistakes at startup under
production assurance, but not all of them. The items marked *(yours)*
are things no constructor can check.

## Authorization server (`server`)

- [ ] **`Config.Assurance = server.AssuranceProduction`**, with
  `Config.Deployment` set. `AssuranceDevelopment` is not FAPI 2.0
  conformant, though its metadata looks the same.
  [Step 2](../GETTING_STARTED.md#2-build-a-config)
- [ ] **Durable stores** that declare `storage.StoreAssurance` *and* pass
  the contract tests in your own test suite, since the declaration isn't
  verified: `storagetest.TestClientRepositoryContract`,
  `TestTransactionStoreContract`, `TestGrantStoreContract`,
  `TestReplayStoreContract`, `TestRevocationStoreContract`, plus
  `TestAccessTokenStoreContract` (opaque access tokens),
  `TestNonceStoreContract` (DPoP nonces),
  `TestBackchannelAuthenticationStoreContract` (CIBA) and
  `TestPairwiseSubjectStoreContract` (`pairwise.NewMapping`). The
  optional stores have theirs: `TestInteractionLookupContract`,
  `TestPushedRequestLookupContract`, `TestGrantRegistryContract`,
  `TestBackchannelInboxContract` and
  `TestPairwiseSubjectEraserContract`. With
  `DeploymentHorizontallyScaled`, every instance must share them.
  The [`sqlstore`](../sqlstore) module provides the client repository,
  transaction, grant, replay, nonce, revocation, opaque access token,
  CIBA and pairwise subject stores, and every optional one, on
  PostgreSQL (any deployment) or SQLite (`DeploymentSingleInstance`
  only), already passing those contracts: see
  [Storage with `sqlstore`](#storage-with-sqlstore).
  [Step 1](../GETTING_STARTED.md#1-dependencies-use-the-reference-implementations-to-start)
- [ ] **Durable signing keys** that declare `keys.KeyCustodyAssurance`
  (`keys.NewKeyManagerFromSigners` with `keys.DeclareCustody`), and a
  plan for [rotating them](../GETTING_STARTED.md#9-rotating-a-signing-key).
- [ ] **Client keys** from `keys.NewStaticClientKeys` or
  `keys.NewClientJWKSSource`. A `keys.ClientKeySource` of your own must
  pass `keystest.TestClientKeySourceContract`.
  [Step 1](../GETTING_STARTED.md#1-dependencies-use-the-reference-implementations-to-start)
- [ ] **An audit sink** (`Dependencies.Audit`), `server.SystemClock{}`
  and `crypto/rand.Reader`. Auditing is best-effort: an event the sink
  can't record is lost and the request carries on. If a token must
  never be issued without a record, have the sink implement
  `server.FailClosedAuditSink` (returning true): token issuance,
  revocation and a revoking code reuse then fail with `server_error`
  when their event can't be recorded, after the state change, so a
  spent code or `auth_req_id` stays spent, and a revocation made. The
  tokens issued for a refused response are revoked, and its failure
  event says so, or names what couldn't be. Events name the end user
  (`Subject`), so store and expire them as personal data, or clear the
  field in the sink.
  [Step 4](../GETTING_STARTED.md#4-wire-dependencies-and-construct-the-server)
- [ ] *(yours)* **Application audit for grant withdrawals.** Record the
  authenticated actor, target and result of each `RevokeGrant`,
  `RevokeListedGrant` and `RevokeSubjectGrants` command in a restricted,
  durable destination. Keep the bulk count on error and handle audit
  delivery failures.
  [Account-closure example](guides/grant-withdrawal-audit.md#account-closure-example)
- [ ] **A revocation choice:** a revocation store the resource servers
  share, or `server.NoRevocation{}` with access tokens that last at most
  15 minutes, which production enforces,
  knowing that a reused code then revokes its refresh token but not its
  access tokens, and `RevokeGrant` refuses.
  [Step 2](../GETTING_STARTED.md#2-build-a-config)
- [ ] *(yours)* **A revocation store sized for revoked grants,** each
  kept at least 400 days, including the grant of every refresh token
  revoked at the revocation endpoint or with `RevokeListedGrant` or
  `RevokeSubjectGrants`, so with clients that revoke their refresh token
  at every logout, every logout adds records kept that long. With a
  `Limits.RefreshTokenLifetime` over that, withdraw grants with
  `RevokeListedGrant`, or through a `Dependencies.Grants` that implements
  `storage.GrantRefreshTokenRevoker`, so their refresh tokens are
  revoked too, not only refused while the grant's record lasts.
  sqlstore's `Grants()` implements it from v0.10,
  but can't revoke the refresh tokens stored before its migration 0005,
  or by a v0.9 instance during the deploy that applies it, this way:
  they aren't indexed by their grants.
  [Step 5](../GETTING_STARTED.md#5-the-one-piece-thats-genuinely-yours-the-login-flow)
- [ ] *(yours)* **A way to end a client's refresh tokens:** removing
  `offline_access` from its `AllowedScopes` stops its refreshes only
  while it stays removed. To end them for good, revoke the grants
  (`RevokeGrant`, `RevokeListedGrant`, `RevokeSubjectGrants`).
  [Step 5](../GETTING_STARTED.md#5-the-one-piece-thats-genuinely-yours-the-login-flow)
- [ ] **A DPoP nonce choice:** a nonce store every instance shares
  (`Dependencies.Nonces`, with `Limits.DPoPNonceLifetime` of at most 15
  minutes), so a DPoP proof generated ahead of time or captured is
  refused, at the cost of one extra round trip per client on first use;
  or `server.NoDPoPNonces{}` to decline, as an mTLS-only deployment can.
  [Step 4](../GETTING_STARTED.md#4-wire-dependencies-and-construct-the-server)
- [ ] **A client certificate trust choice:** `NoPKIClientAuthentication{}`
  unless a client uses `tls_client_auth`; otherwise `TrustedClientCAs`
  with revocation checking, or `ClientCertificateChainVerifiedUpstream{}`
  only when your TLS termination verifies every chain.
  [Step 4](../GETTING_STARTED.md#4-wire-dependencies-and-construct-the-server)
- [ ] *(yours)* **Retire self-signed certificates by thumbprint:** a
  `self_signed_tls_client_auth` certificate has no revocation check, so
  remove a retired or compromised certificate's thumbprint from the
  client's registration rather than waiting for it to expire.
  [mTLS](guides/mtls.md#authorization-server-trust-registration-and-the-certificate)
- [ ] **Client assertion audiences:** leave
  `Config.CIBAEndpointURLAudiences` off unless CIBA clients you can't
  change name an endpoint URL as `aud`: an endpoint URL is what
  audience injection exploits.
  [CIBA](guides/ciba.md#authorization-server-three-calls-around-your-users-decision)
- [ ] **Client attestation, if wallets authenticate with it**
  (`Config.AttestationBasedClientAuthentication`, for HAIP and
  OpenID4VCI wallets: it isn't a FAPI 2.0 method).
  `Dependencies.AttesterTrust`: `X5CAttesterChain` with its
  `IssuerBinding` and `Revocation`, or `RegisteredAttesterKeys`.
  `Dependencies.ClientAttestationStatus`: a checker of your attesters'
  status lists, or `NoClientAttestationStatusCheck{}` if they publish
  none. And the two limits `RecommendedLimits()` leaves zero:
  `MaxClientAttestationPoPAge` (at most 5 minutes) and
  `MaxClientAttestationLifetime`. An attestation's freshness rests on
  its `exp`, which `MaxClientAttestationLifetime` (plus `MaxClockSkew`)
  bounds: `iat` is optional, as in draft 07, and refused only when it's
  further in the future than `MaxClockSkew`, unless you set
  `Config.RequireClientAttestationIssuedAt` once every attester issues
  it. Production puts no ceiling on that lifetime, so set it no longer
  than your attesters' attestations are meant to last.
  [Wallet attestation status](../GETTING_STARTED.md#wallet-attestation-status)
- [ ] *(yours)* **Authenticate before redirecting.** Before a user has
  authenticated, end with `DenyLocally`, never `Deny` or
  `AuthenticationFailed`.
  [Step 5](../GETTING_STARTED.md#5-the-one-piece-thats-genuinely-yours-the-login-flow)
- [ ] *(yours)* **Pass the real authentication time** to
  `server.NewAuthenticationContext`: when the user actually
  authenticated, not `time.Now()` when you reuse a session, so `max_age`
  and `prompt=login` hold.
  [Step 5](../GETTING_STARTED.md#5-the-one-piece-thats-genuinely-yours-the-login-flow)
- [ ] *(yours)* **Bind the interaction to the browser** with
  `server/interactioncookie` (its keys shared by every instance) or the
  equivalent: a cookie only your server could have set, sealed, MACed or
  naming a server-side session. Never the raw handle in a plain cookie.
  Protect the consent form against CSRF.
  [Step 5](../GETTING_STARTED.md#5-the-one-piece-thats-genuinely-yours-the-login-flow)
- [ ] *(yours)* **Wrap `/authorize` and every login, consent and error
  page in `server.AuthorizationPageHeaders`** (anti-framing,
  `Referrer-Policy: no-referrer`, `no-store`). Load no third-party
  scripts or images there, and don't log full `/authorize` URLs. The
  library's results log redacted, and so do its requests when you log
  the request itself; don't log what bypasses that: `Destination()`,
  `AuthorizationSession.URL()`, a handle's or a `RequestURI`'s
  `String()` (which slog's text handler calls for one in an exported
  field of your struct), `Reveal()`, a request's fields, a storage
  encoding, or a slice or struct holding results through slog's JSON
  handler.
  Redirect with 303 after a form POST, and render errors with
  `WriteText`/`WriteJSON`, never `Error()`.
  [Step 5](../GETTING_STARTED.md#5-the-one-piece-thats-genuinely-yours-the-login-flow)
- [ ] *(yours)* **Rate-limit `/authorize`, and size the replay store for
  it.** `BeginAuthorization` runs before anyone has authenticated, and
  counts each interaction it begins in `Dependencies.Replay`: a 32-byte
  record, kept `Limits.PushedRequestLifetime` plus twice
  `Limits.MaxClockSkew`, up to eight per `request_uri`. Set
  `Dependencies.PushedRequestLookup` to the `storage.PushedRequestLookup`
  built on your `Transactions` storage, if it has one (sqlstore's
  `db.PushedRequestLookup()` from sqlstore v0.11.0; one of your own
  must pass `storagetest.TestPushedRequestLookupContract`): a `request_uri`
  that is unknown, expired, already used or presented with another
  `client_id` is then refused before anything is written. Without it,
  every such request leaves a record until it expires.
  [PAR](guides/par.md#authorization-server-the-endpoint-and-the-authorization-step)
- [ ] *(yours)* **The HTTP layer:** TLS 1.2 or later with BCP 195 cipher
  suites (at the proxy, if one terminates TLS), HSTS on browser-facing
  endpoints, and no CORS on the authorization endpoint.
  [Step 6](../GETTING_STARTED.md#6-the-rest-of-the-http-surface)
- [ ] *(yours)* **Client certificates behind a proxy:** read a forwarded
  certificate with `fapihttp.ForwardedClientCertificate` (RFC 9440
  `Client-Cert`), passing a `trusted` check such as
  `fapihttp.RemoteAddrIn` that accepts only your own proxy, and have the
  proxy strip any copy of the header a client sent.
  [Step 7](../GETTING_STARTED.md#verify-a-request)
- [ ] **Subjects:** decide between public and pairwise subjects before
  clients store any `sub`. For pairwise, choose a `Prefix` none of your
  internal subjects begins with: a user whose internal subject does
  gets no grant at a pairwise client.
  [Pairwise subjects](../GETTING_STARTED.md#pairwise-subjects)

### A token endpoint without a `Server` (`server.TokenRequestDPoPVerifier`)

- [ ] **`AssuranceProduction`** with `Deployment` set. Under it,
  `NewTokenRequestDPoPVerifier` applies `New`'s checks to the replay
  store, the nonce choice (a store, or `server.NoDPoPNonces{}`), the
  clock, `Random`, the audit sink, the DPoP limits and the token
  endpoint URL, and nothing else.
  [Serving a grant this package doesn't](../GETTING_STARTED.md#6-the-rest-of-the-http-surface)
- [ ] *(yours)* **Publish `dpop_signing_alg_values_supported`** in your
  own metadata, matching `DPoPProofAlgorithms` (ES256, PS256, EdDSA
  and Ed25519 when empty): no `Server.Metadata` describes this endpoint.
- [ ] *(yours)* **Never run one beside a `Server`** at the same token
  endpoint: use that `Server`'s `VerifyTokenRequestDPoP`.

## Resource server (`resource`)

- [ ] **`resource.AssuranceProduction`** with `Deployment` set, and
  stores that pass the same contract tests as above.
  [Build a `Config`](../GETTING_STARTED.md#build-a-config)
- [ ] **`Config.ResourceURLs`** set to this API's own external URLs;
  behind a proxy that rewrites paths, set `VerifyRequest.URL`.
  [Verify a request](../GETTING_STARTED.md#verify-a-request)
- [ ] **The access token format matches the authorization server's.**
  JWT: `MaxTokenLifetime` at least the server's `AccessTokenLifetime`,
  and `Audience` set. Opaque: the *same* `storage.AccessTokenStore` the
  authorization server writes to, since there is no introspection
  endpoint.
  [Wire `Dependencies`](../GETTING_STARTED.md#wire-dependencies)
- [ ] **An authorization server on a private network address**, when
  `JWTAccessTokens.IssuerKeys` fetches its JWKS: list it on both
  `fapihttp` layers, as
  [Reaching a server on a private interface](#reaching-a-server-on-a-private-interface)
  describes; production refuses a source whose fetcher allows loopback,
  and `keys.NewJWKSIssuerKeySource` refuses a loopback JWKS URI over a
  hardened one.
  Opaque access tokens, and `keys.NewLocalIssuerKeys` in the
  authorization server's own process, fetch nothing and need none of it.
- [ ] **The same revocation store as the authorization server**, or
  `resource.NoRevocationUntilExpiry{MaxTokenLifetime: ...}` (at most 15
  minutes) to decline checking it; production refuses `NoRevocation{}`.
  [Wire `Dependencies`](../GETTING_STARTED.md#wire-dependencies)
- [ ] **A DPoP nonce choice:** a nonce store of the resource server's
  own (never the authorization server's; with `sqlstore`, `Nonces()`
  from a DB with a `TablePrefix` of its own), shared by its instances, with
  `Random` and `Limits.DPoPNonceLifetime`; or `resource.NoDPoPNonces{}`
  to decline. `serverresource.NewVerifier` takes it as `Options.Nonces`.
  [Wire `Dependencies`](../GETTING_STARTED.md#wire-dependencies)
- [ ] *(yours)* **Authorize anything a user owns by
  `AuthorizationContext.EndUser()`**, never by `InternalSubject` alone (a
  client credentials token's subject is a client), and use
  `ClientSubject` for anything returned to a client. `EndUser` tells a
  client's token apart only for FAPIgo's authorization server, which
  marks one with `grant_type`; behind another, check that it keeps
  client IDs and user identifiers apart (RFC 9068 §5), or refuse a
  token whose `InternalSubject` equals its `ClientID`. [Pairwise subjects at a resource server](../GETTING_STARTED.md#pairwise-subjects-at-a-resource-server)
- [ ] *(yours)* **`PeerCertificate` behind a proxy:** the same rule as
  the authorization server's, with `fapihttp.ForwardedClientCertificate`.
  [Verify a request](../GETTING_STARTED.md#verify-a-request)
- [ ] *(yours)* **A UserInfo response no cache keeps.** Your handler
  writes the response `serverresource.UserInfoClaims` builds, so it sets
  `Cache-Control: no-store` on a successful one, whether JSON, signed
  or encrypted.
  [Verify a request](../GETTING_STARTED.md#verify-a-request)

## Client (`client`)

- [ ] **`client.AssuranceProduction`**, with `Dependencies.HTTP` from
  `fapihttp.NewHTTPClient` and any client certificate or private roots given
  when it's built.
  `client.NewPublicClient` and `client.NewResourceClient` apply the same
  checks to what they use.
  [Step 10](../GETTING_STARTED.md#10-the-client-side-calling-a-fapi-20-authorization-server)
- [ ] **A server on a private network address** listed in
  `AllowedPrivateHosts` on both the transport and any fetcher built over
  it, as
  [Reaching a server on a private interface](#reaching-a-server-on-a-private-interface)
  describes. A production client never reaches a server on loopback:
  `client.New` and `client.NewPublicClient` refuse an issuer or
  endpoint there, and `ResourceClient.Do` a request.
- [ ] **A durable session store** that passes
  `storagetest.TestSessionStoreContract` (`sqlstore`'s `Sessions()` does;
  for a native app with `CallbackBindingDeviceLocalStore`, on SQLite),
  and durable keys declaring `keys.KeyCustodyAssurance`.
- [ ] *(yours)* **Bind each authorization to the browser** that began it,
  against login CSRF, where only your application can have put the
  handle: `client/sessioncookie`'s sealed `__Host-` cookie, a cookie you
  MAC, or a server-side record. Never the raw handle in a plain cookie.
  [Step 10](../GETTING_STARTED.md#10-the-client-side-calling-a-fapi-20-authorization-server)
- [ ] *(yours)* **Serve the redirect URI with `Referrer-Policy:
  no-referrer`**, and no third-party content, and keep callback URLs out
  of logs, so the authorization code doesn't leak (RFC 9700 §4.2.4):
  under plain `ProfileFAPISecurity` the callback URL carries the code
  and `state` unsigned.
  [Step 4](../GETTING_STARTED.md#4-wire-dependencies-and-construct-the-server)
- [ ] **`RequireAuthorizationResponseIss`**, and `MaxIDTokenLifetime`
  set to your provider's ID token lifetime if you know it.
- [ ] *(yours)* **Seal stored tokens** with `client.TokenSetSealer` if you
  keep them past the request.
  [Step 10](../GETTING_STARTED.md#10-the-client-side-calling-a-fapi-20-authorization-server)

### A wallet redeeming pre-authorized codes

For a wallet redeeming OpenID4VCI pre-authorized codes: a `Client` with
a Wallet Attestation (`ExchangePreAuthorizedCode`), held to the checks
above, or a `client.PublicClient`, which redeems them with no client
authentication where the authorization server allows that, outside
FAPI 2.0 and HAIP 1.0.
[Native wallet](guides/native-wallet.md#client-keys-from-the-platform-attestation-and-the-redirect)

- [ ] **`client.AssuranceProduction` for a `PublicClient` too.**
  `NewPublicClient` then checks what it uses, and nothing else:
  `PublicClientDependencies.HTTP` from `fapihttp.NewHTTPClient` with no
  loopback exception, `crypto/rand.Reader` itself, `client.SystemClock{}`
  (or a clock declaring `client.ClockAssurance`), a DPoP key declaring
  durable custody (`keys.DeclareCustody`), `Limits.MaxClockSkew` from 10
  to 60 seconds (`client.RecommendedLimits()` sets it, with the two
  other limits a `PublicClient` uses), and https for the issuer, token
  endpoint and revocation endpoint, on a host that isn't loopback.
- [ ] **`BearerTokens: client.BearerTokensRefused`** for a
  `PublicClient`, unless the one authorization server you need doesn't
  support DPoP. A Bearer access token works for whoever holds it, and an
  authorization server serving several Credential Issuers that doesn't
  restrict it to one lets any of them use the token the wallet sends it
  at another.
- [ ] *(yours)* **Send each code to the authorization server the
  Credential Issuer's metadata names** (`authorization_servers`), never
  one the offer alone suggests: configure a client for that server, and
  name the Credential Issuer in `PreAuthorizedCodeRequest.Resource`.
- [ ] *(yours)* **Never resend a code after a lost response:** the
  server may have redeemed it. A wrong transaction code comes back as
  `invalid_grant` in the error's `ServerResponse`: ask the End-User
  again.
- [ ] *(yours)* **Keep the DPoP key as long as the tokens bound to it**,
  the refresh token included, which a server binds to the DPoP key of a
  public client (RFC 9449 §5). Revoke the refresh token with
  `RevokeToken` before discarding the key.
- [ ] *(yours)* **Seal stored tokens** with a `client.TokenSetSealer`
  from `client.NewPublicTokenSetSealer`. A `PublicClient` has no client
  ID, so a sealed set is bound to the issuer and the owner you name:
  `PublicClient`s of one issuer that share sealing keys, one per DPoP
  key say, open each other's sets for the same owner, so name the one a
  set belongs to in its owner, or give each its own keys.
- [ ] **`client.AssuranceProduction` for `client.NewResourceClient`**, if
  the wallet presents a stored access token without its authorization
  server's configuration, as when it polls for a deferred credential
  after a restart. It checks what `NewPublicClient` does, other than the
  issuer and endpoints it doesn't have, and the DPoP key only for a
  DPoP-bound token.
- [ ] *(yours)* **Store the Credential Issuer with each token kept that
  way**, and present the token only there: `NewResourceClient` knows no
  issuer, so it can't refuse another's token as `ProtectedResource`
  does. Seal the token with a key of the wallet's own: a
  `client.TokenSetSealer` needs the client that obtained it.

## Reaching a server on a private interface

Under production assurance, a client, and every key source that fetches
keys live, reaches only public addresses and the private hosts you list.
A local or private-network deployment, a test of the production wiring
included, composes this way:

- [ ] **The server listens on a private interface address, not
  loopback:** an RFC 1918 IPv4 address (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`) or an IPv6 unique local address (`fc00::/7`), or a
  hostname resolving only to such addresses, such as a Docker Compose
  service's. Listing a host lifts only the block on these ranges:
  link-local, carrier-grade NAT (`100.64.0.0/10`) and the other reserved
  ranges stay refused.
- [ ] **Its issuer and endpoints are https URLs naming that host**, with
  a certificate for it from a CA in `fapihttp.TransportConfig.RootCAs`
  (a private CA, say). Set `RootCAs` there, not on the transport
  afterwards, which `fapihttp.HardeningOf` then no longer recognises.
- [ ] **The host is listed on both layers**, spelled as the URLs spell
  it (the lists match exactly, ignoring case):
  `fapihttp.TransportConfig.AllowedPrivateHosts`, which the transport
  checks at every dial, and `fapihttp.FetcherConfig.AllowedPrivateHosts`, which
  a fetcher checks before it connects. On the transport alone, a
  client's own requests through `Dependencies.HTTP` (PAR, token,
  UserInfo, resource calls) go through, but a fetch (discovery, a JWKS)
  is refused before it connects with `fapihttp.ErrSSRFBlocked`; on the
  fetcher alone, the transport refuses the dial.

```go
tc := fapihttp.RecommendedTransportConfig()
tc.RootCAs = privateCAs                          // the CA that issued the server's certificate
tc.AllowedPrivateHosts = []string{"as.internal"} // the host as the URLs spell it
transport, err := fapihttp.NewHTTPClient(tc)         // client.Dependencies.HTTP

fc := fapihttp.RecommendedFetcherConfig()
fc.AllowedPrivateHosts = tc.AllowedPrivateHosts
fetcher, err := fapihttp.NewFetcher(transport, fc) // client.Discover, keys.NewJWKSIssuerKeySource
```

`AllowedPrivateHosts`, on either layer, leaves a fetcher
`HardenedForProduction`, so a `keys.JWKSIssuerKeySource` or
`keys.ClientJWKSSource` over it still declares `LiveFetchHardened`, and
`server.New` still accepts it as `Dependencies.FederationHTTP`. A
loopback exception (`AllowLoopbackHosts`, `AllowLoopbackHTTP` or
`AllowedLoopbackHosts`) on either layer makes `HardenedForProduction`
false, and production refuses the source.

Loopback is never reachable under production. `client.New`,
`client.NewPublicClient` and `client.NewResourceClient` refuse a
transport with a loopback exception, production refuses a key source
over a fetcher with one, and without one the transport and the fetcher
refuse every loopback address, even one listed in `AllowedPrivateHosts`.
A loopback URL is refused where it's given, rather than at its first
request: `client.New` and `client.NewPublicClient` refuse an issuer or
endpoint on a loopback host (`localhost`, a name under `.localhost`, or
a loopback IP literal), and `ResourceClient.Do` a request URL there.
Over a fetcher that is `HardenedForProduction`,
`keys.NewJWKSIssuerKeySource` refuses a JWKS URI there, and `server.New`
and `federation.NewResolver` a Trust Anchor's Entity Identifier. The
URLs these fetch can come from other parties (discovered metadata, a
client's registered `jwks_uri`, a Trust Chain's statements), and
loopback is where a machine's own services listen. A host with no
private interface address can't run a production composition: keep its
tests under development assurance.

A listed host is reachable through every URL the fetcher is given,
including ones others choose: a federation resolver's fetcher should
list it only if anyone may send it a GET (see
`fapihttp.FetcherConfig.AllowedPrivateHosts`).

## Storage with `sqlstore`

For a deployment keeping its stores in the
[`sqlstore`](../sqlstore) module.
[Durable storage](../GETTING_STARTED.md#durable-storage-the-sqlstore-module)

- [ ] **The right database for the deployment:** PostgreSQL for
  `DeploymentHorizontallyScaled`; SQLite (WAL mode, a busy timeout)
  only for `DeploymentSingleInstance`, on the one host that serves.
- [ ] **The schema migrated before serving:** `Migrate` at startup as a
  role that may create tables, or from a deployment step, with
  `CheckSchema` at startup to fail fast when it's behind.
- [ ] **`Sweep` on a schedule** (every few minutes) with the server's
  time, or the tables grow without bound. A CIBA request is kept
  `BackchannelExpiredRetention` (an hour) past its expiry, so a late
  poll is told `expired_token`.
- [ ] **Isolate pooled PostgreSQL tenants.** For schema-based tenancy, give
  each tenant a backend role whose default `search_path` selects its schema,
  with a separate PgBouncer pool for each database and backend role, or use
  a database per tenant. Check the pooler's actual backend roles. Selecting
  schemas through DSN `search_path` or `options` on a shared transaction pool
  can misroute records on PostgreSQL 13–17. Apply database or role isolation
  on PostgreSQL 18 too. Run `Migrate` and `SealRecords` directly against the
  intended tenant. Use distinct sealing keys or table prefixes across tenants.
- [ ] **Verify the pool cutover before restoring traffic.** Remove tenant
  `search_path` overrides from client DSNs, including those passed in
  `options`. PostgreSQL applies a login role's new default to fresh
  backend sessions. If reusing a login, stop affected application traffic
  and drain the old sessions after changing its default. In PgBouncer,
  `PAUSE` the affected database, wait for the command to finish, then
  `RESUME` with application traffic still stopped. Through each tenant's
  Authorization Server and resource server pools, check that
  `SELECT current_database(), session_user, current_schema()` returns the
  expected database, backend login and schema.
- [ ] **Recover from a previously shared schema-selection pool.** Stop the
  affected traffic, preserve the database and incident records, and correct
  routing for the Authorization Server and its resource servers. For each
  issuer, compare successful token issuances during the exposure window
  with independent records of the grants and client registrations valid
  there at the time. Include tokens issued under another tenant's client
  registration, even if nobody requested revocation. Through isolated
  connections, reapply missed revocations and revoke improperly issued
  grants and their refresh tokens. Use the issuing server's
  `RevokeGrant` for a known grant ID. For access tokens outside that
  grant's coverage, deny them at each resource server or keep the affected
  access blocked until they expire. Before restoring access, verify that
  the Authorization Server refuses affected refresh tokens and that each
  resource server refuses the affected access tokens.
- [ ] **One `TablePrefix` per role and tenant:** the authorization
  server and the resource servers reading its opaque access tokens or
  revocations share the server's prefix (and `Sealer`); a resource
  server's DPoP nonces get a prefix of their own; servers with
  different issuers never share one.
- [ ] *(yours)* **A least-privilege database role for each resource
  server:** `SELECT` on the server's `access_tokens`, `revocations` and
  `schema_migrations`, `SELECT`/`INSERT` on `replay`, and its own
  prefix's tables; only the authorization server sweeps the tables they
  share.
- [ ] *(yours)* **A sealing key kept outside the database** and its
  backups (`Options.Sealer`, `AESGCMSealer`), with a rotation plan:
  `RotatingSealer`, in three deploys (open with both keys everywhere,
  then seal with the new one, then drop the old one once its records
  expire; see sqlstore's Sealing documentation), well before a key's
  2^32 seals (weeks, on a busy server).
- [ ] *(yours)* **`CheckClientRegistration` on every client** at
  startup (`Clients().All`) and after each `Clients().Put`. It compares
  each record with the server's configuration, its redirect URIs
  included; it doesn't resolve a client's encryption keys.
- [ ] **`ReadUnsealed` only while migrating** an existing database to
  sealing: deploy with it, run `SealRecords`, then deploy without it.
- [ ] *(yours)* **Write access to the database as tight as read
  access:** sealing keeps records confidential and bound to their row,
  but anyone who can write can still delete rows or change lookup
  columns.

## Approved-mode cryptography

The built-in AES-GCM cookie, client session, token-set and SQL record sealers
generate their 96-bit nonces inside Go's cryptographic module. A256GCM JWE
content encryption uses the same service. Existing ciphertexts remain
readable. Enforce each sealer's per-key encryption limit across all replicas.

A FIPS assessment also covers the toolchain, key management and every
algorithm the deployment enables. Three constructions are assembled in
FAPIgo's own code, outside the validated module, though the primitives
they call are the module's:

- **ECDH-ES+A256KW** JWE key management. After the ECDH, FAPIgo's own
  JOSE Concat KDF (NIST SP 800-56A, over the module's SHA-256) derives
  the key-wrapping key, and its own AES Key Wrap (RFC 3394, which NIST
  SP 800-38F specifies as KW, over the module's AES block cipher) wraps
  or unwraps the content encryption key. Both run in FAPIgo even when an
  HSM performs the ECDH (`keys.ECDHAgreer`).
- **A256CBC-HS512** JWE content encryption: an encrypt-then-MAC
  composition of the module's AES-256-CBC and HMAC-SHA-512 (RFC 7518
  §5.2).
- **`pairwise.NewReversible`**: an SIV composition of the module's
  HMAC-SHA-256 and AES-256-CTR. `pairwise.NewReversibleWith` takes
  those two operations from your HSM or KMS, and composes them in FAPIgo
  too.

RSA-OAEP-256 with A256GCM is the JWE pairing with nothing assembled
outside the module: `crypto/rsa`'s OAEP (or your HSM's, through
`keys.KeyDecrypter`) and AES-GCM with a module-generated nonce. Follow
the [Go FIPS documentation](https://go.dev/doc/security/fips140) for the
supported build and runtime settings.
