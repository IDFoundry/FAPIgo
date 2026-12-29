# Interoperability tests

The OIDF conformance suite checks FAPIgo against the specifications.
This directory checks something narrower and complementary: that an
independent, widely used client implementation completes real FAPI 2.0
flows against FAPIgo's authorization server, with no FAPIgo code on the
client side.

The client is [`openid-client`](https://github.com/panva/openid-client)
(Node.js). The server is [`cmd/conformance-as`](../cmd/conformance-as),
the same FAPIgo authorization server the conformance runs use, started
with a configuration written for this suite. Only positive flows are
run: negative cases are covered by FAPIgo's own tests and the
conformance suite, and a correct client can't produce them.

## Legs

Each leg is a separate `node:test` case and passes or fails on its own.

| # | Leg | Server instance |
|---|-----|-----------------|
| 1 | Authorization code + PAR + PKCE (S256) + `private_key_jwt` + DPoP-bound tokens; ID token validated by openid-client; UserInfo and the `/accounts` resource with DPoP; refresh-token grant with DPoP. Every `use_dpop_nonce` challenge is answered by openid-client's own retry. | FAPI 2.0 Security Profile |
| 2 | Authorization code + PAR + PKCE with `self_signed_tls_client_auth` and certificate-bound tokens (RFC 8705), using `mtls_endpoint_aliases` for PAR, token, UserInfo and refresh; `/accounts` over mTLS. | FAPI 2.0 Security Profile, `-mtls` |
| 3 | Message signing: a signed request object (JAR) pushed via PAR, a JARM response (`response_mode=jwt`) verified by openid-client, `private_key_jwt` + DPoP; UserInfo and `/accounts`. The client signs with PS256 (an RSA key): its client assertion, request object and DPoP proofs. | FAPI 2.0 Message Signing |
| 4 | `client_credentials` + `private_key_jwt` + DPoP; `/accounts`. | FAPI 2.0 Security Profile, `-client-credentials-grant` |
| 5 | CIBA poll: signed authentication request, `private_key_jwt`, certificate-bound tokens (FAPI-CIBA's sender constraint is mTLS); polling meets `authorization_pending` before approval via `POST /backchannel-approve`; UserInfo and `/accounts` over mTLS. | FAPI 2.0 Security Profile, `-mtls -ciba` |
| 6 | CIBA ping: as leg 5, with the harness serving the `client_notification_endpoint` over HTTPS (a certificate from the run's test CA), checking the ping's bearer token and body, then redeeming the `auth_req_id`. | FAPI 2.0 Security Profile, `-mtls -ciba` |
| 7 | Authorization code + PAR + PKCE + `private_key_jwt` + DPoP, with an ID token signed with ES384, and a refresh whose ID token is too. openid-client is told the algorithm through the client's `id_token_signed_response_alg`. | FAPI 2.0 Security Profile, extension ID tokens |
| 8 | As leg 7, with ES512. | FAPI 2.0 Security Profile, extension ID tokens |
| 9 | As leg 1's authorization code flow, with an ES256 ID token, against a server whose JWKS also holds an ML-DSA-65 key (an AKP JWK, RFC 9964) that nothing is signed with. This is the [crypto-agility gate](#the-crypto-agility-gate). | FAPI 2.0 Security Profile, unused AKP key |
| 10 | As leg 7, with ML-DSA-65 ID tokens, which openid-client verifies with the server's AKP key. The leg also checks each ID token's `at_hash` itself, as the [OpenID Connect Token Hash Algorithm Implementer's Guide](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html) defines it for ML-DSA (SHAKE256, 64 bytes, the left-most 32): openid-client doesn't check `at_hash` in the authorization code flow. It runs only on a Node.js whose WebCrypto has ML-DSA (24.7 or later), and is skipped with that reason otherwise. | FAPI 2.0 Security Profile, extension ID tokens |
| 11 | Authorization code + a signed request object (JAR) pushed via PAR + `private_key_jwt` + DPoP, then a refresh, with the client signing with ML-DSA-65: openid-client signs the request object and every client assertion with the client's ML-DSA-65 key, and the server verifies them with the AKP JWK the client registered. The server requires a signed request object of this client, so the flow completes only if it accepted one, and the leg checks that each PAR and token request carried an ML-DSA-65 assertion. ID tokens and DPoP proofs stay ES256. Like leg 10, it needs Node.js 24.7 or later. | FAPI 2.0 Security Profile, extension ID tokens and client signatures |
| 12 | As leg 10, with ML-DSA-87 ID tokens (NIST security category 5, which CNSA 2.0 requires) and the server's ML-DSA-87 AKP key; the same `at_hash` (the guide gives every ML-DSA parameter set SHAKE256). Like leg 10, it needs Node.js 24.7 or later. | FAPI 2.0 Security Profile, extension ID tokens |
| 13 | As leg 11, with the client signing its request object and client assertions with ML-DSA-87. | FAPI 2.0 Security Profile, extension ID tokens and client signatures |

Users interact the way the conformance suite drives them: the harness
submits `cmd/conformance-as`'s consent form (`POST /authorize/decision`)
in place of a browser, and approves CIBA requests through
`POST /backchannel-approve` in place of an authentication device.

openid-client has no CIBA-specific request signer, so the CIBA legs sign
the authentication request (CIBA Core §7.1.1) with its JAR signer,
`buildAuthorizationUrlWithJAR`, which produces the claims §7.1.1 needs
(`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) and adds `client_id` and
`response_type=code`, which the server ignores.

Every client signs with ES256 (P-256 keys) except leg 3's, which
signs with PS256 (a 2048-bit RSA key), so the server is exercised with
both FAPI 2.0 signing algorithms clients commonly use, and legs 11 and
13's, which sign their client assertions and request objects with
ML-DSA-65 and ML-DSA-87.

Client IDs follow the `fapigo-{family}-{axis1}-{axis2}` convention in
[AGENTS.md](../AGENTS.md); leg 3's `fapigo-ms-pkjwt-dpop` uses `ms` for
the Message Signing family. Legs 7 to 13 append what differs from leg 1's
`fapigo-sp-pkjwt-dpop`, as `-pairwise` does: `-es384`, `-es512`,
`-akp`, `-mldsa65` and `-mldsa87` for the algorithm the server signs ID
tokens with, and `-mldsa65-signing` and `-mldsa87-signing` for legs 11
and 13's clients, which sign with ML-DSA themselves.

Legs 7 to 13 run against two more `cmd/conformance-as` instances, set up
through the `interop` block of its config file, which only these suites
use. The conformance runs leave it out, so they test FAPI 2.0's
algorithms alone:

- **Extension ID tokens** (`"interop": {"extension_id_tokens": true}`):
  ES256, ES384, ES512, ML-DSA-65 and ML-DSA-87 ID tokens, with a P-256,
  P-384, P-521 and two AKP keys in the JWKS and `ExtensionAlgorithms`
  on. Each
  client names the one it is signed for (`id_token_signing_algorithm`).
  The same instance also has **extension client signatures**
  (`"extension_client_signatures": true`): ES384, ES512, ML-DSA-65 and
  ML-DSA-87 client assertions and request objects are accepted beside
  FAPI 2.0's algorithms, each client registering its own
  (`client_assertion_algorithm`, `request_object_algorithm`). Legs 11
  and 13's clients register ML-DSA-65 and ML-DSA-87 for both, each with
  an AKP key.
- **Unused AKP key** (`"interop": {"unused_akp_key": true}`): the JWKS
  holds, beside the server's own keys, an ML-DSA-65 public key that
  nothing is signed with.

## The crypto-agility gate

FAPIgo's cryptographic agility design signs ID tokens with ML-DSA-65
only once its authorization server may publish an ML-DSA-65 key in its
JWKS. Every relying party fetches that JWKS, including those signed for
ES256. Some relying party libraries reject a whole JWK Set holding a
key type they don't know, so one such key would stop them all from
verifying anything. Leg 9 is the gate: it passes when the relying party
still validates its ES256 ID token from a JWKS holding an ML-DSA-65
key. While it fails for a library this suite runs, FAPIgo's servers
don't publish AKP keys.

Both libraries pass it: openid-client 6.9.1 and huskarl 0.11.11 (with
huskarl-crypto-native 0.11.4, which skips a JWK Set entry it can't
use) each validate the ES256 ID token beside the ML-DSA-65 key.

## Pinned versions

`openid-client/package.json` pins every direct dependency to an exact
version and `package-lock.json` pins the whole tree; the runner installs
with `npm ci`. Updates are made by hand, when the
[`peer-versions`](#newer-peer-releases) job says a newer release is
out. A bump of `openid-client` also updates the table below and the
version named in the top-level README.

| Package | Version |
|---------|---------|
| `openid-client` | 6.9.1 (with `oauth4webapi` 3.8.9 and `jose` 6.2.18) |
| `undici` | 8.14.0 (TLS options for the client's `customFetch`) |

## Running it

```sh
./interop/run-openid-client.sh
```

It needs Go (the version in `go.mod`), Node.js 22.12 or later (24.7 or
later for legs 10 to 13, which are skipped on an older one), npm, curl and
openssl. The runner builds `cmd/conformance-as`, generates a fresh
test CA, server certificate, client certificates and client signing keys
in a temporary directory (nothing is committed), writes the server
configurations, starts four server instances on ports 28443-28445,
28447 and 28448 (the harness's notification endpoint uses 28446), runs
the legs, and always stops the servers and deletes the directory. Set
`INTEROP_AS_PORT`, `INTEROP_AS_MTLS_PORT`, `INTEROP_AS_MS_PORT`,
`INTEROP_HARNESS_PORT`, `INTEROP_AS_EXT_PORT` or `INTEROP_AS_AKP_PORT`
to move a port, and `INTEROP_KEEP_WORK_DIR=1` to keep the directory
(configurations, keys, server logs) after the run. Set
`INTEROP_REQUIRE_MLDSA=1`, as CI does, to fail on a Node.js without
ML-DSA where legs 10 to 13 would be skipped.

The `interop-openid-client` job in
[`../.gitlab-ci.yml`](../.gitlab-ci.yml) runs it nightly (a pipeline
with `SCHEDULE=interop`), on demand (a pipeline started with that
variable, see [CONTRIBUTING.md](../CONTRIBUTING.md#ci)), and on a merge
request that changes this suite or `cmd/conformance-as` and the
packages it builds from. A failing leg fails the job: it blocks the
merge request, and fails the nightly pipeline.

## huskarl (Rust)

A second client, in a second language:
[huskarl](https://github.com/huskarl-rs/huskarl), a Rust OAuth 2.0
client library, runs the same flows against the same server
configuration from [`huskarl/`](huskarl), a small binary crate built
only on huskarl's public API. The runner reuses
`openid-client/setup.mjs` to write the server configurations and client
keys (it needs only Node.js, no npm packages), so both suites drive
identically configured servers with the same client IDs. Each leg
prints `ok` or `not ok` on its own; the binary exits non-zero if any
leg fails.

| # | Leg | huskarl |
|---|-----|---------|
| 1 | Authorization code + PAR + PKCE + `private_key_jwt` + DPoP; UserInfo, `/accounts`, refresh | Runs. `AuthorizationCodeGrant` (PAR, PKCE and ID-token validation built in), `JwtBearer` with `Audience::Issuer`, `DPoP`; `UserInfoClient`; `/accounts` through `HttpAuthorizer`, re-sent once when `dpop_resend_advised`; `RefreshGrant` from `to_refresh_grant()`. |
| 2 | `self_signed_tls_client_auth` + certificate-bound tokens | Runs. `NoAuth` over an mTLS `ReqwestClient` (`MtlsPem`), which makes huskarl use the `mtls_endpoint_aliases` for PAR, token, UserInfo and refresh. |
| 3 | Message signing: JAR via PAR + JARM | Runs. The client's PS256 signing key as the grant's `jar` and for `private_key_jwt`, `ResponseMode::Jwt` (the mode conformance-as advertises), DPoP with a PS256 key setup.mjs generated (an RSA key generated in huskarl's unoptimized build would be slow). |
| 4 | `client_credentials` + `private_key_jwt` + DPoP | Runs. `ClientCredentialsGrant`. |
| 5 | CIBA poll | Runs. `CibaPollGrant` (new in huskarl 0.11.11) with a `request_signer`, whose signed request huskarl gives `typ` `oauth-authz-req+jwt`, `private_key_jwt`, and an mTLS `ReqwestClient`, as in leg 2. The leg polls once itself, for `authorization_pending`, approves, and leaves the rest to `poll_to_completion`; UserInfo, `/accounts` and `RefreshGrant` follow over mTLS. |
| 7 | ES384 ID tokens, code and refresh | Runs. As leg 1, against the extension ID token instance: the server signs the client's ID tokens with ES384 and never another algorithm, so huskarl validating one is huskarl validating ES384. |
| 8 | ES512 ID tokens, code and refresh | Skipped: huskarl-crypto-native 0.11.4 verifies ES256 and ES384 but not ES512. It has no P-521 support, and skips a JWK Set's P-521 key, so an ES512 ID token finds no key to verify with. ES512 is outside FAPI 2.0; the leg can be added when a release supports it. |
| 9 | An unused ML-DSA-65 (AKP) key in the JWKS | Runs. As leg 7, against the unused AKP key instance, with an ES256 ID token. |
| 10 | ML-DSA-65 ID tokens | Skipped: huskarl-crypto-native 0.11.4 implements no ML-DSA. |
| 11 | ML-DSA-65 client assertions and request object | Skipped: huskarl-crypto-native 0.11.4 implements no ML-DSA. |
| 12 | ML-DSA-87 ID tokens | Skipped, for the same reason. |
| 13 | ML-DSA-87 client assertions and request object | Skipped, for the same reason. |
| 6 | CIBA ping | Skipped: huskarl implements no CIBA ping (or push) mode. |

The consent form is submitted the same way as in the openid-client
suite. The harness trusts only the run's test CA
(`ReqwestClient::builder().root_certificates`).

`huskarl/Cargo.toml` pins every direct dependency to an exact version
(`=x.y.z`) and `huskarl/Cargo.lock` pins the whole tree; the runner
builds with `cargo build --locked`, and the `interop-huskarl` job in
[`../.gitlab-ci.yml`](../.gitlab-ci.yml) pins the Rust toolchain
(`RUSTUP_TOOLCHAIN`); it runs the suite nightly, on demand, and on a
merge request that changes the suite or the server it drives, and
fails on a failing leg like the job above. Crate updates are made by
hand, when the [`peer-versions`](#newer-peer-releases) job says a newer
release is out. A bump of `huskarl` also updates this table and the
version named in the top-level README.

| Crate | Version |
|-------|---------|
| `huskarl` | 0.11.11 (with `huskarl-core` 0.10.11) |
| `huskarl-reqwest` | 0.9.4 (`rustls-tls`) |
| `huskarl-crypto-native` | 0.11.4 |
| Rust toolchain (CI) | 1.99.1 |

```sh
./interop/run-huskarl.sh
```

It needs Go (the version in `go.mod`), Rust 1.92 or later (cargo),
Node.js 22.12 or later (for `setup.mjs` only), curl and openssl, and
otherwise behaves like `run-openid-client.sh`: the same temporary
directory, ports 28443-28445, 28447 and 28448, and environment
variables.

## When a leg fails

First establish, with a citation to the specification, whose
interpretation is wrong before changing anything in FAPIgo. A green
conformance suite and a red interop leg mean one of the two
implementations reads a requirement differently, and either could be
the one at fault.

- If FAPIgo is wrong, fix it in a separate merge request with its own
  test, and keep the leg as the end-to-end check.
- If the other implementation is wrong, report it upstream in generic
  terms (the request, the response, the specification text), and note it
  below with a link, so the workaround in this suite is removed when the
  fix ships.

## Newer peer releases

Every suite pins its peer, so a run tests a change to FAPIgo and never
one to the peer. Nothing proposes updates on GitLab, as Dependabot did
on GitHub; the `peer-versions` job (`.gitlab/scripts/peer-versions`)
stands in for it. It runs nightly with the suites, compares each pin
with the newest release on npm, crates.io and quay.io, and ends with a
warning when one is behind, listing the pins to move (for Keycloak,
with the new image's digest):

```sh
go run ./.gitlab/scripts/peer-versions
```

A bump is a merge request changing the pin, its lock file and the
versions this file and the top-level README name. Its pipeline runs the
suite against the new release. A bump is also when to try a skipped leg
again: the new release may implement what the skip records as missing.

## Known disagreements

None open.

The oidc-provider suite found two in FAPIgo's client, both fixed in
v0.72.2: `NewFromDiscovery` kept a discovered CIBA endpoint for a
client not configured for CIBA, so `New` refused it; and
`ResourceClient.Do` didn't cache a protected resource's challenge DPoP
nonce, so every later request was challenged again (RFC 9449 §9 and
§8.2). The openid-client suite found one in the server, also fixed in
v0.72.2: a DPoP nonce challenge at PAR or the CIBA endpoint consumed
the signed request the client then resent with the nonce.

## oidc-provider: FAPIgo's client against an independent server

The second suite runs the other direction. The server is
[`oidc-provider`](https://github.com/panva/node-oidc-provider)
(Node.js), configured as a FAPI 2.0 authorization server in
[`oidc-provider/server.mjs`](oidc-provider/server.mjs); the client is
FAPIgo's `client` package, driven by
[`fapigo-client`](fapigo-client), a Go program in a module of its own
(building against this checkout through a `replace` directive, and
limited to FAPIgo's public API, which the `interop-oidc-provider` job
checks). Only positive
flows are run, for the same reason as above.

The provider runs with oidc-provider's `fapi` profile `'2.0'`, PAR
required, PKCE (S256), DPoP with a server nonce required on every
request, mTLS (`self_signed_tls_client_auth` and certificate-bound
tokens) with `mtls_endpoint_aliases` on a second listener that requires
a client certificate, request objects and JARM, `client_credentials`,
CIBA poll and ping, resource indicators, and ES256 and PS256 signing.
ES384, ES512, ML-DSA-65 and ML-DSA-87 are also advertised for ID tokens, beyond
FAPI 2.0, so `NewFromDiscovery` doesn't pick the ID token algorithm on
its own. Each client registers one (`id_token_signed_response_alg`), and
the driver is told it, as an integrator sets `Algorithms.IDToken` from
their registration: PS256 for `code-mtls-mtls` and `ciba-ping`, ES384,
ES512, ML-DSA-65 and ML-DSA-87 for legs 7, 8, 9 and 11, and ES256 for
the others. ML-DSA-65 and ML-DSA-87 client assertions and request
objects are accepted too, which legs 10 and 12's clients register. For
any of these the driver also sets `ExtensionAlgorithms`, as an
integrator must. ML-DSA needs a Node.js whose WebCrypto has it (24.7 or
later): on an older one, the provider has no ML-DSA keys and legs 9 to
12 are skipped with that reason. It sends
`iss` on every authorization response (RFC 9207) and says so in its
metadata. It keeps oidc-provider's default for refresh tokens, its
reading of OIDC Core §11: one only for `offline_access` requested with
`prompt=consent`, so the authorization code legs send
`BeginAuthorizationRequest.Prompt` as an integrator would.

### Legs

The driver runs each leg on its own and prints `PASS`, `FAIL` or `SKIP`
per leg. Every leg with an ID token also checks that it was signed with
the client's registered algorithm.

| # | Leg | Client |
|---|-----|--------|
| 1 | `code-pkjwt-dpop`: authorization code + PAR + PKCE + `private_key_jwt` + DPoP-bound tokens; the ID token's `sub`; UserInfo with DPoP; the refresh-token grant with DPoP, and UserInfo again with the new access token. Every `use_dpop_nonce` challenge (PAR, token, UserInfo) is answered by FAPIgo's own retry. | `fapigo-sp-pkjwt-dpop` |
| 2 | `code-mtls-mtls`: as leg 1 with `self_signed_tls_client_auth` and certificate-bound tokens; PAR, token, UserInfo and refresh go to the `mtls_endpoint_aliases`. | `fapigo-sp-mtls-mtls` |
| 3 | `message-signing`: a signed request object (JAR) pushed via PAR, to a client registered with `require_signed_request_object`; a JARM response (`response_mode=jwt`) verified by FAPIgo; `private_key_jwt` + DPoP; UserInfo and refresh. | `fapigo-ms-pkjwt-dpop` |
| 4 | `client-credentials`: `client_credentials` + `private_key_jwt` + DPoP, with a resource indicator (RFC 8707) the provider issues the `accounts` scope for. No resource is called: oidc-provider serves no protected resource besides UserInfo, which needs an end user. | `fapigo-sp-cc-pkjwt-dpop` |
| 5 | `ciba-poll`: a signed authentication request (CIBA Core §7.1.1), `private_key_jwt`, certificate-bound tokens (FAPI-CIBA's sender constraint is mTLS) at the aliases; the first poll meets `authorization_pending`, then the request is approved and redeemed; UserInfo over mTLS. | `fapigo-ciba-poll-pkjwt` |
| 6 | `ciba-ping`: as leg 5 in ping mode, with the driver serving the `client_notification_endpoint` over HTTPS (a certificate from the run's test CA), reading the ping with `client.ParseBackchannelNotification` and checking its bearer token against the session before redeeming the `auth_req_id`. | `fapigo-ciba-ping-pkjwt` |
| 7 | `code-pkjwt-dpop-es384`: as leg 1, with a client registered for ES384 ID tokens, which the provider signs with a P-384 key, from the code exchange and the refresh. | `fapigo-sp-pkjwt-dpop-es384` |
| 8 | `code-pkjwt-dpop-es512`: as leg 7, with ES512 and a P-521 key. | `fapigo-sp-pkjwt-dpop-es512` |
| 9 | `code-pkjwt-dpop-mldsa65`: as leg 7, with ML-DSA-65 and the provider's AKP key. The provider's token endpoint puts no `at_hash` in its ID tokens (OIDC Core §3.1.3.6 makes it optional there), so the leg checks the signature alone. | `fapigo-sp-pkjwt-dpop-mldsa65` |
| 10 | `message-signing-mldsa65`: as leg 3, with the client signing its client assertions and request object with ML-DSA-65, which it registers for both (`token_endpoint_auth_signing_alg`, `request_object_signing_alg`). The provider refuses either signed with another algorithm. | `fapigo-ms-pkjwt-dpop-mldsa65` |
| 11 | `code-pkjwt-dpop-mldsa87`: as leg 9, with ML-DSA-87 and the provider's ML-DSA-87 AKP key. | `fapigo-sp-pkjwt-dpop-mldsa87` |
| 12 | `message-signing-mldsa87`: as leg 10, with the client signing with ML-DSA-87. | `fapigo-ms-pkjwt-dpop-mldsa87` |

The user is a fixture. `server.mjs` serves oidc-provider's interaction
routes: `GET /interaction/:uid` signs in the one test user
(`interop-user`) and consents to whatever was requested, then hands back
to the provider, so the driver's user agent (a cookie jar following
redirects) reaches the redirect to the client's redirect URI, which is
never served. `POST /harness/ciba-approve` (form parameter
`auth_req_id`) stands in for the authentication device: it approves the
request through `provider.backchannelResult`, which also sends a
ping-mode client its notification. oidc-provider refuses to send
anything to a loopback address (SSRF protection); `server.mjs` lifts
that for the driver's notification endpoint only.

The client is built the way an integrator would build one:
`client.Discover` through a hardened `fapihttp` fetcher, the JWKS from
the metadata, `RecommendedAlgorithms` and `RecommendedLimits` (plus a
one-minute CIBA request lifetime), `fapihttp.NewHTTPClient`'s transport, and
`NewFromDiscovery`, which picks the mTLS aliases and requires `iss` on
authorization responses. It runs at `AssuranceDevelopment` because of
the test environment, in three places `AssuranceProduction` refuses:
the provider is on localhost (`AllowLoopbackHosts` on the transport and
the fetcher), authorization sessions are in `memstore`, and the keys are
the run's throwaway keys, held in memory with no declared custody.

The driver isn't tied to oidc-provider: it reads the issuer, the CA, the
test user, the CIBA approval hook's URL, the notification listener and
each leg's client registration from a JSON file the runner writes
(`setup.mjs` here; see `runConfig` in `fapigo-client/config.go`), and a
leg can be marked skipped there with a reason.

### Pinned versions

`oidc-provider/package.json` pins `oidc-provider` exactly and
`package-lock.json` pins the whole tree; the runner installs with
`npm ci --ignore-scripts`. The driver has no dependency besides FAPIgo.
Updates are made by hand, when the
[`peer-versions`](#newer-peer-releases) job says a newer release is
out. A bump of `oidc-provider` also updates the table below and the
version named in the top-level README.

| Package | Version |
|---------|---------|
| `oidc-provider` | 9.15.1 (with `jose` 6.2.17 and `koa` 3.3.0) |

### Running it

```sh
./interop/run-oidc-provider.sh
```

It needs Go (the version in `fapigo-client/go.mod`), Node.js 22.12 or
later (24.7 or later for legs 9 to 12, which are skipped on an older
one), npm, curl and openssl. The runner builds the driver, generates a
fresh test CA, a localhost certificate and two self-signed client
certificates in a temporary directory, has `setup.mjs` generate the
clients' signing keys and write the provider's client registrations and
the driver's configuration there (nothing is committed), starts the
provider on ports 29443 (issuer) and 29444 (mTLS aliases), runs the
legs (the driver's notification endpoint uses 29446), and always stops
the provider and deletes the directory. Set `INTEROP_OP_PORT`,
`INTEROP_OP_MTLS_PORT` or `INTEROP_DRIVER_PORT` to move a port, and
`INTEROP_KEEP_WORK_DIR=1` to keep the directory (configuration, keys,
the provider's log) after the run. Set `INTEROP_REQUIRE_MLDSA=1`, as CI
does, to fail on a Node.js without ML-DSA where legs 9 to 12 would be
skipped. `fapigo-client -leg <name>` runs one leg.

The `interop-oidc-provider` job in
[`../.gitlab-ci.yml`](../.gitlab-ci.yml) runs it nightly, on demand,
and on a merge request that changes this directory, the driver, or the
packages FAPIgo's client builds from. A failing leg fails the job, as
in the suites above.

## Keycloak: FAPIgo's client against a second independent server

The third suite runs FAPIgo's client package, through the same
[`fapigo-client`](fapigo-client) driver, against
[Keycloak](https://github.com/keycloak/keycloak) (Java), run with
Docker. Only positive flows are run, for the same reason as above.

Keycloak runs in development mode (`start-dev`: an in-memory database,
no clustering) over HTTPS with the run's test CA, requesting (not
requiring) a client certificate on its one listener, which it also
advertises as `mtls_endpoint_aliases`; its trust store is the test CA,
for client certificates and for the driver's CIBA notification
endpoint. [`keycloak/setup.mjs`](keycloak/setup.mjs) configures a realm
through the admin REST API: a CIBA setup (poll by
default, `login_hint` as the username), the test user, the eight
clients, a P-384 and a P-521 realm key, and one client policy per kind
of client applying Keycloak's own global client profiles:
`fapi-2-dpop-security-profile` (legs 1, 4, 7 and 8),
`fapi-2-security-profile` (leg 2), `fapi-2-dpop-message-signing`
(leg 3), and `fapi-2-security-profile` with `fapi-ciba` (legs 5 and 6).
Each client is saved once more after the policies are in place, so the
profiles' executors check it and auto-configure what they own (consent
required, full scope disabled, PKCE, the sender constraint); setup fails
if a client isn't under a profile. What each client signs (client
assertions, request objects, CIBA requests) is ES256. What Keycloak
signs is left to the profiles, whose `secure-signature-algorithm`
executor fills in PS256 for ID tokens, access tokens and UserInfo
responses (which it also turns signed), using the realm's RSA key: the
configuration a FAPI 2.0 deployment of Keycloak gets by default. JARM
responses are the exception: the profiles don't set their algorithm and
Keycloak would otherwise use the realm's default RS256, which FAPI 2.0
doesn't allow, so the Message Signing client registers PS256 for them.
The clients of legs 7 and 8 register ES384 and ES512 for their ID
tokens instead, beyond FAPI 2.0, which the profiles' executors accept.

### Legs

| # | Leg | Keycloak |
|---|-----|----------|
| 1 | `code-pkjwt-dpop` | Runs. PAR required, PKCE (S256), `private_key_jwt` with the client's JWKS registered, DPoP-bound access and refresh tokens, signed UserInfo. Keycloak doesn't require DPoP nonces, so FAPIgo's nonce retry isn't exercised here. |
| 2 | `code-mtls-mtls` | Runs, with `tls_client_auth` (RFC 8705 §2.1) instead of `self_signed_tls_client_auth`: Keycloak's X.509 client authenticator matches the certificate's subject DN against the registration and needs a chain to a CA in its trust store, and Keycloak has no self-signed method. The client certificate comes from the run's test CA; the driver's leg sets `tls_client_auth`. Certificate-bound tokens. |
| 3 | `message-signing` | Runs. A signed request object required, pushed via PAR, and a JARM response (`response_mode=jwt`): the request object ES256, the response PS256; `private_key_jwt` + DPoP. |
| 4 | `client-credentials` | Runs, without a resource indicator: Keycloak doesn't implement RFC 8707, so the leg asks only for the `accounts` scope (the client's one optional scope) and checks that exactly it is granted. |
| 5 | `ciba-poll` | Runs. A signed authentication request (`fapi-ciba` requires one), `private_key_jwt`, certificate-bound tokens. |
| 6 | `ciba-ping` | Runs. Keycloak sends the ping to the driver's endpoint as `host.docker.internal`. |
| 7 | `code-pkjwt-dpop-es384` | Runs. As leg 1, with the client registered for ES384 ID tokens (`id.token.signed.response.alg`), signed with the realm's P-384 key. |
| 8 | `code-pkjwt-dpop-es512` | Runs. As leg 7, with ES512 and the realm's P-521 key. |
| 9 | `code-pkjwt-dpop-mldsa65` | Skipped: Keycloak 26.8.2 implements no ML-DSA. Its nightly builds add an ML-DSA key provider. |
| 10 | `message-signing-mldsa65` | Skipped, for the same reason. |
| 11 | `code-pkjwt-dpop-mldsa87` | Skipped, for the same reason. |
| 12 | `message-signing-mldsa87` | Skipped, for the same reason. |

The user signs in through Keycloak's own login page: the driver's
configuration names the login form's fields (`login_form`), and its user
agent, when the authorization request lands on a page with a form
instead of a redirect, fills them in, keeps the form's hidden inputs and
posts it, which also accepts the consent page the profiles require.

Keycloak hands each CIBA request to an authentication channel. Its HTTP
channel provider is pointed at
[`keycloak/harness.mjs`](keycloak/harness.mjs), which stands in for the
authentication device: it holds the request Keycloak posts, and when the
driver calls its approval hook it completes that request through
Keycloak's channel callback endpoint. Keycloak doesn't pass the
`auth_req_id` to the channel; as the driver runs one leg at a time, the
hook approves the oldest request waiting.

Each leg's ID token, UserInfo and JARM signing algorithm comes from the
driver's configuration (`id_token_signed_response_alg`,
`userinfo_signed_response_alg`, `authorization_signed_response_alg`),
which setup copies from each client's registration once the profiles
have filled it in, as an integrator would set the algorithms registered
for its client: Keycloak advertises many, and `NewFromDiscovery` takes
the ID token's only when one is advertised.

### Pinned versions

[`keycloak/Dockerfile`](keycloak/Dockerfile) is never built: its `FROM`
line is the image the runner pulls and runs, pinned by tag and digest,
and updates are made by hand, when the
[`peer-versions`](#newer-peer-releases) job says a newer release is
out, with its digest. A bump also updates the table below, the version
`setup.mjs` names in its skip reasons, and the version named in the
top-level README. `setup.mjs` and `harness.mjs` use Node.js's standard
library only.

| Image | Version |
|-------|---------|
| `quay.io/keycloak/keycloak` | 26.8.2 |

### Running it

```sh
./interop/run-keycloak.sh
```

It needs Go (the version in `fapigo-client/go.mod`), Docker, Node.js
22.12 or later, curl and openssl. The runner builds the driver,
generates a fresh test CA, a server certificate (for `localhost` and
`host.docker.internal`) and two client certificates from that CA in a
temporary directory (nothing is committed), starts Keycloak on port
29543, configures the realm and writes the driver's configuration,
starts the harness on port 29547, runs the legs (the driver's
notification endpoint uses 29546), and always removes the container,
stops the harness and deletes the directory. On Linux, the harness and
the notification endpoint listen on the Docker bridge's gateway address,
which the container reaches as `host.docker.internal`; elsewhere (Docker
Desktop) on the loopback address. Set `INTEROP_KC_PORT`,
`INTEROP_DRIVER_PORT` or `INTEROP_HARNESS_PORT` to move a port, and
`INTEROP_KEEP_WORK_DIR=1` to keep the directory (configuration, keys,
Keycloak's and the harness's logs) after the run.

The `interop-keycloak` job in [`../.gitlab-ci.yml`](../.gitlab-ci.yml)
runs it nightly, on demand, and on a merge request that changes this
directory, the driver, or the packages FAPIgo's client builds from. A
failing leg fails the job, as in the suites above.
