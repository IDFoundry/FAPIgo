# A FAPI 2.0 wallet in Go

A wallet, or any native app, is an OAuth client that runs on a phone or
desktop rather than on a server. That changes what the client has to get
right:

- the redirect comes back to the app, through a private-use URI scheme
  or a loopback listener ([RFC 8252]), not to a web page;
- each installation is a separate client instance, proving itself with a
  Client Attestation and a key of its own;
- its keys live in the platform's key store, not in a file;
- the operating system may stop the app while the user is at the
  authorization server, so the callback can arrive in a fresh process;
- its tokens and refresh grants outlive any one launch.

FAPIgo's `client` package handles each of these. Its package
documentation has a "Native apps" section with the full detail; this
page shows how the pieces fit.

## Authorization server: register the app as native

```go
wallet, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
	ID:              "wallet",
	ApplicationType: storage.ApplicationTypeNative,
	RedirectURIs:    []fapi.RegisteredRedirectURI{"com.example.wallet:/callback"},

	ClientAuthMethod:           storage.ClientAuthMethodAttestation,
	ExpectedAttesterIssuer:     "https://attester.example.com",
	ClientAttestationAlgorithm: fapi.ES256,
	AllowedScopes:              []string{"openid", "offline_access"},
})
```

A native client may use a private-use scheme in reverse-domain form,
preferably written with a single slash (`com.example.wallet:/callback`)
but also with an authority (`com.example.wallet://callback`), loopback
`http` to `127.0.0.1` or `[::1]` (never `localhost`, RFC 8252 §8.3),
matched on any port, or a claimed `https` URI, in production as well;
`NewRegisteredClient` refuses any other form. The attestation is the
client's authentication method, not an extra signal beside another
one: the server doesn't support the attestation-based client
authentication draft's use alongside `private_key_jwt` (draft-12
§7.6), and refuses a request carrying both an attestation and a
`client_assertion` with `invalid_request`. The server also
needs `Config.AttestationBasedClientAuthentication` and an
`AttesterTrust`: `server.RegisteredAttesterKeys` with the attesters'
own keys, by issuer (a `keys.AttesterKeySource` such as
`keys.StaticAttesterKeys` — never the clients' keys), or
`server.X5CAttesterChain` to verify the attestation's `x5c` chain.
HAIP 1.0 §4.4.1 has the wallet send the signing certificate and its
intermediates only, leaving out the trust anchor. The server refuses
an `x5c` that includes any self-signed certificate, or whose every
verified chain ends at an anchor `x5c` carries itself (a certificate
with a configured anchor's subject and public key, such as a
cross-signed copy of it), with `invalid_client`. An intermediate the
server also lists as an anchor is accepted when the chain verifies on
to another anchor, since the wallet can't know which of its CAs the
server lists. Each RSA key in `x5c` must be at most 4096 bits, with
exponent 65537. With
a trust list shared by several attesters, use its
`AttesterIssuerBoundToAnchor` binding, so each anchor vouches only for
the attesters it's bound to. Its `LeafPolicy`, by default
`server.DefaultAttesterLeafPolicy{}`, refuses a signing certificate
issued for another role (such as a TLS server or client, code signing,
an OCSP responder, an ISO/IEC 18013-5 or 23220-4 mdoc role, RFC 9336
document signing, or SSH), or chaining only through a CA
restricted to such roles, so an anchor that also certifies those can't
turn their keys into attestation keys. Wrap it in a
`server.AttesterLeafPolicyFunc` to also require your ecosystem's own
Wallet Provider purpose; `server.AnyAttesterLeaf{}` declines the check.

### Checking Wallet Attestation status

`X5CAttesterChain` also needs a `Revocation` for the attesters'
signing certificates: `server.ClientCertificateCRLs{...}`, your own
`server.ClientCertificateRevocation`, or
`server.NoClientCertificateRevocationCheck{}` to decline. A revoked
certificate is `invalid_client` (your own checker wraps
`server.ErrCertificateRevoked` for it); a check that couldn't decide,
such as a stale CRL, is `server_error`. That covers a
Wallet Provider's key, not one wallet instance: every installation
shares the attestation's `sub`, so a Wallet Provider withdraws a single
compromised instance through the attestation's `status` claim (a Token
Status List). Pass a `server.ClientAttestationStatusChecker` as
`Dependencies.ClientAttestationStatus` to act on it: it's given every
claim of each verified attestation, along with the attester's key and
certificate chain to check a Status List Token's signer against, and
refuses a withdrawn attestation by returning an error wrapping
`server.ErrClientAttestationRevoked` (`invalid_client`). Fetch lists
through a `fapihttp.Fetcher`, and cache them. A checker also checks its
own configuration, a hardened fetcher say, in `CheckConfiguration`
(`server.ClientAttestationStatusAssurance`), which `New` calls at every
assurance level. Under `AssuranceProduction` the dependency is
required, and so is that check;
`server.NoClientAttestationStatusCheck{}` declines when your attesters
publish no status. [GETTING_STARTED.md](../../GETTING_STARTED.md#wallet-attestation-status)
sketches a checker.

## Client: keys from the platform, attestation, and the redirect

```go
// Signers backed by the Secure Enclave or Android Keystore.
km, err := keys.NewKeyManagerFromSigners(
	[]keys.SignerSpec{
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
		{Purpose: keys.ClientAttestationPoPSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(instanceKey)},
	},
	keys.DeclareCustody(keys.KeyCustody{Durable: true}),
)

c, err := client.New(client.Config{
	// Issuer, ClientID, Endpoints, Profile, Algorithms, Limits ...
	RedirectURI:      "com.example.wallet:/callback",
	ClientAuthMethod: storage.ClientAuthMethodAttestation,
	CallbackBinding:  client.CallbackBindingDeviceLocalStore,
}, client.Dependencies{
	Keys:        km,
	Sessions:    onDeviceSessionStore, // durable, in the app's own container
	Attestation: attestations,         // a client.AttestationSource
	// IssuerKeys, HTTP, Clock, Random ...
})
```

- **Attestation.** Every request to the authorization server carries the
  Client Attestation from `Dependencies.Attestation` and a fresh PoP
  signed with the instance key. `client.StaticAttestation(jwt)` serves a
  fixed one; implement `AttestationSource` to renew it before it expires.
  An authorization server refusing an expired one answers
  `use_fresh_attestation` (in the error's `ServerResponse`): get a new
  attestation and retry. Challenges an authorization server sends in
  `OAuth-Client-Attestation-Challenge` are followed for you: the latest
  goes in every PoP, and a `use_attestation_challenge` error is retried
  once. A `use_dpop_nonce` challenge to the same request is retried once
  too, in either order. For a request you send yourself with
  `ClientAttestationHeaders`, pass its response headers to
  `ObserveAttestationChallenge`.
- **Pre-authorized codes.** `ExchangePreAuthorizedCode` redeems the
  code from an OpenID4VCI Credential Offer, with the transaction code the
  holder entered (`HasTxCode` when the offer asked for one), using the
  same Wallet Attestation, DPoP key and challenge retries. Configure the
  client for the authorization server the Credential Issuer's metadata
  names. A wrong transaction code comes back as `invalid_grant` in the
  error's `ServerResponse`. The `TokenSet` refreshes and revokes like any
  other. A wallet whose authorization server redeems codes anonymously,
  outside HAIP, uses `client.NewPublicClient` instead. Beside the
  `Limits`, `Assurance`, `HTTP`, `Clock` and `Random` a `Client` takes
  too, it needs only the issuer, token endpoint, a DPoP key and an
  explicit `BearerTokens` choice, redeems, refreshes and revokes with
  no client authentication, and presents the access token with
  `ProtectedResource`, as a `Client` does (below).
- **Keys.** The Secure Enclave signs ES256 only. Keep each key until the
  tokens bound to it are discarded.
- **Loopback.** A desktop app on a port the OS picks per flow sets
  `RedirectURI` to the port-less `http://127.0.0.1/callback` and passes
  each flow's port as `BeginAuthorizationRequest.RedirectPort`.
- **Production.** Under `client.AssuranceProduction`, `client.New`
  requires the session store to declare `Durable` and `AtomicConsume`,
  the keys to declare custody (`DeclareCustody`, as above), a hardened
  `IssuerKeys`, `Random` to be `crypto/rand.Reader`, `Clock` to be
  `client.SystemClock{}` (or declare `client.ClockAssurance`), `Limits`
  within its bounds (`RecommendedLimits` is), `HTTP` from
  `fapihttp.NewHTTPClient` with no loopback exception,
  `AuthorizationResponseIssPolicy` set to
  `RequireAuthorizationResponseIss`, and an https issuer and
  endpoints on a host that isn't loopback (`localhost`, a name under
  `.localhost`, or a loopback IP literal), which the transport from
  `fapihttp.NewHTTPClient` never dials. A loopback redirect URI is still
  fine; a loopback authorization server, as in local testing, is not,
  over https or plain http, and `ProtectedResource`'s `Do` refuses a
  request to a loopback host before sending it.
  `CallbackBindingDeviceLocalStore` is accepted only with a native app's
  redirect URI — a private-use scheme, or loopback http to `127.0.0.1`
  or `[::1]` — and a session store that doesn't declare
  `CrossInstanceConsistent`. `client.NewPublicClient` applies the same
  rules to what a `PublicClient` uses: the DPoP key's custody, `Random`,
  `Clock`, `HTTP` from `fapihttp.NewHTTPClient`, `Limits.MaxClockSkew` from
  10 to 60 seconds, and an https issuer, token endpoint and revocation
  endpoint on a host that isn't loopback. It checks nothing else:
  refusing Bearer tokens (`BearerTokensRefused`), the authorization
  server each code goes to, and keeping the DPoP key as long as its
  tokens are yours, as the production checklist's
  [wallet items](../PRODUCTION_CHECKLIST.md#a-wallet-redeeming-pre-authorized-codes)
  list.

## Completing after a relaunch

With `CallbackBindingDeviceLocalStore`, the callback completes from its
query alone, so it works in whatever process the OS starts for the
deep link:

```go
result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{
	RawQuery: deepLink.RawQuery,
})
```

Build the client from the same config, keys and session store first. The
binding is safe only because the session store is the app's own on-device
storage; a browser-based client keeps the default binding, and
`AssuranceProduction` refuses it for an https redirect URI.

## Tokens over the app's lifetime

- **Keep them** between launches with a `TokenSetSealer`, from
  `NewTokenSetSealer` for a `Client` or `NewPublicTokenSetSealer` for a
  `PublicClient`: `Seal` before writing them to storage, `Open` to read
  them back, bound to their issuer and owner. A `PublicClient` has no
  client ID to bind as well, so `PublicClient`s of one issuer that share
  sealing keys, one per DPoP key say, open each other's sets for the
  same owner: name the one a set belongs to in its owner, or give each
  its own keys.
- **Present** the access token, at the Credential Issuer's Credential
  Endpoint say, with `ProtectedResource(tokens).Do(ctx, req)` on the
  `Client` or `PublicClient` that obtained it. It signs a DPoP proof
  for each request with the key the token is bound to, retries once
  when the resource server answers `use_dpop_nonce`, and never follows
  a redirect. Pass a nonce from the Credential Issuer's Nonce Endpoint
  (its response's `DPoP-Nonce` header) to `UseDPoPNonce` first, and the
  first request needs no retry. A `PublicClient` sends a `Bearer`
  `TokenSet`, which it takes only under `BearerTokensAccepted`, as a
  Bearer token with no proof.
- **Resume** with a stored access token alone, once the app no longer has
  the configuration of the server that issued it, with
  `client.NewResourceClient`. A wallet polling after a restart for a
  deferred credential (OpenID4VCI 1.0 §9) is one case: it contacts only
  the Credential Issuer.

  ```go
  rc, err := client.NewResourceClient(client.ResourceClientConfig{
  	Algorithms:   client.Algorithms{DPoP: fapi.ES256},
  	BearerTokens: client.BearerTokensRefused,
  	Limits:       client.RecommendedLimits(),
  	Assurance:    client.AssuranceProduction,
  }, client.ResourceClientDependencies{
  	Keys:   walletKeys, // hold the DPoP key the token is bound to
  	HTTP:   transport,  // from fapihttp.NewHTTPClient
  	Clock:  client.SystemClock{},
  	Random: rand.Reader,
  }, client.TokenSet{AccessToken: accessToken, TokenType: tokenType})
  if err != nil {
  	return err
  }
  res, err := rc.Do(ctx, req)
  ```

  It presents the token as `ProtectedResource` does, but knows no issuer,
  so it can't refuse another's token: store the Credential Issuer with
  the token, and send it nowhere else. Seal the stored token with a key of
  the app's own, since a `TokenSetSealer` is made from the client that
  obtained it. A `Bearer` token needs `BearerTokensAccepted`, and no key.
- **Refresh** with `RefreshTokens`. When the client authenticates with a
  Client Attestation, the refresh token is bound to the instance key
  (attestation-based client authentication §10.3): only this
  installation can redeem it. A FAPIgo authorization server also refuses
  an installation a refresh token issued to the same client_id under
  another method, such as your backend's `private_key_jwt`.
- **Revoke** with `RevokeToken(ctx, tokens)` when the app no longer needs
  a refresh token, before deleting the key it's bound to. It takes the
  `TokenSet`, and refuses one from another issuer. `ErrorRevocationNotSupported`
  means the server offers no revocation endpoint, and the token can only
  be forgotten.
- **Errors** may include text the server wrote. Before an error crosses
  into platform code (gomobile turns `Error()` into an `NSError`
  message), map a `*client.Error` to `Code()` and `ServerResponse()`.
  The code says what to do: `ErrorTransport` is a request that got no
  answer and can be tried again, `ErrorServerResponse` is the server
  refusing (its `ServerResponse()` says why), `ErrorInvalidSession` is
  a sign-in to start over, and `ErrorInvalidResponse` is a response
  that failed validation, which is worth reporting.

## Issuing to wallets: the pre-authorized code grant

An issuer that serves its own grant, such as OpenID4VCI's
pre-authorized code, at the token endpoint uses
`AuthenticateAttestedClient` and `VerifyTokenRequestBinding` for the
client and its DPoP proof, then `IssueAccessToken` for the access
token, with `IssueRefreshToken` set on its request so the wallet can
refresh, bound to the same instance key; a `GrantID` lets revoking the
grant end every token issued for it. See "Serving a grant this
package doesn't" in
[GETTING_STARTED §6](../../GETTING_STARTED.md#6-the-rest-of-the-http-surface).

## Further reading

- The `client` package documentation, "Native apps" section.
- [DPoP in Go](dpop.md) and [PAR in Go](par.md), which every request
  above uses.

[RFC 8252]: https://www.rfc-editor.org/rfc/rfc8252
