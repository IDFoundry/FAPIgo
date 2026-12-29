# Interoperability tests

The OIDF conformance suite checks FAPIgo against the specifications.
This directory checks something narrower and complementary: that an
independent, widely used client implementation completes real FAPI 2.0
flows against FAPIgo's authorization server, with no FAPIgo code on the
client side.

The client is [`openid-client`](https://github.com/panva/openid-client)
(Node.js). The server is [`cmd/conformance-as`](../cmd/conformance-as),
the same FAPIgo authorization server the conformance runs use, started
with a configuration written for this suite. The legs are what a
correct client does and meets: flows that complete, a user who says no,
and a token that was revoked. Malformed and hostile requests stay with
FAPIgo's own tests and the conformance suite: a correct client can't
produce them.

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
| 7 | Authorization code + PAR + PKCE + `private_key_jwt` + DPoP, with an ID token signed with ES384, and a refresh whose ID token is too. openid-client is told the algorithm through the client's `id_token_signed_response_alg`. The leg also checks each ID token's `at_hash` itself, with the hash the [OpenID Connect Token Hash Algorithm Implementer's Guide](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html) gives the algorithm: openid-client doesn't check `at_hash` in the authorization code flow. | FAPI 2.0 Security Profile, extension ID tokens |
| 8 | As leg 7, with ES512. | FAPI 2.0 Security Profile, extension ID tokens |
| 9 | As leg 1's authorization code flow, with an ES256 ID token, against a server whose JWKS also holds an ML-DSA-65 key (an AKP JWK, RFC 9964) that nothing is signed with. This is the [crypto-agility gate](#the-crypto-agility-gate). | FAPI 2.0 Security Profile, unused AKP key |
| 10 | As leg 7, with ML-DSA-65 ID tokens, which openid-client verifies with the server's AKP key. Their `at_hash` is the guide's for ML-DSA: SHAKE256, 64 bytes, the left-most 32. It runs only on a Node.js whose WebCrypto has ML-DSA (24.7 or later), and is skipped with that reason otherwise. | FAPI 2.0 Security Profile, extension ID tokens |
| 11 | Authorization code + a signed request object (JAR) pushed via PAR + `private_key_jwt` + DPoP, then a refresh, with the client signing with ML-DSA-65: openid-client signs the request object and every client assertion with the client's ML-DSA-65 key, and the server verifies them with the AKP JWK the client registered. The server requires a signed request object of this client, so the flow completes only if it accepted one, and the leg checks that each PAR and token request carried an ML-DSA-65 assertion. ID tokens and DPoP proofs stay ES256. Like leg 10, it needs Node.js 24.7 or later. | FAPI 2.0 Security Profile, extension ID tokens and client signatures |
| 12 | As leg 10, with ML-DSA-87 ID tokens (NIST security category 5, which CNSA 2.0 requires) and the server's ML-DSA-87 AKP key; the same `at_hash` (the guide gives every ML-DSA parameter set SHAKE256). Like leg 10, it needs Node.js 24.7 or later. | FAPI 2.0 Security Profile, extension ID tokens |
| 13 | As leg 11, with the client signing its request object and client assertions with ML-DSA-87. | FAPI 2.0 Security Profile, extension ID tokens and client signatures |
| 14 | As leg 7, with PS256 ID tokens: FAPI 2.0's own algorithm, where the first instance signs with ES256 alone. | FAPI 2.0 Security Profile, FAPI 2.0 algorithms |
| 15 | As leg 14, with EdDSA ID tokens, signed with an Ed25519 key (`at_hash` with SHA-512). | FAPI 2.0 Security Profile, FAPI 2.0 algorithms |
| 16 | As leg 15, with the client registered for `Ed25519`, [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)'s name for the same signature, which the ID tokens' `alg` then is. | FAPI 2.0 Security Profile, FAPI 2.0 algorithms |
| 17 | As leg 11, with the client signing with an Ed25519 key: its client assertions, its request object and its DPoP proofs. openid-client names those signatures `Ed25519` and never `EdDSA`, so the client registers that name, which FAPIgo's recommended algorithms accept. The leg checks every assertion and proof carried it. | FAPI 2.0 Security Profile, FAPI 2.0 algorithms |
| 18 | Token revocation (RFC 7009) with `private_key_jwt`: after leg 1's flow, openid-client revokes the refresh token at the advertised `revocation_endpoint`. A refresh is then refused with `invalid_grant`, and `/accounts`, which took the access token before, answers 401, since revoking a refresh token ends its grant. A second revocation is answered like the first. | FAPI 2.0 Security Profile, `-token-revocation` |
| 19 | As leg 18 with `self_signed_tls_client_auth`: openid-client calls the revocation endpoint's `mtls_endpoint_aliases` entry. | FAPI 2.0 Security Profile, `-mtls -token-revocation` |
| 20 | The user denies consent in leg 1's flow. The redirect carries `error=access_denied`, the `state` and `iss` (RFC 9207), and openid-client reports the authorization response's error. | FAPI 2.0 Security Profile |
| 21 | The user denies consent in leg 3's flow. The error comes inside the JARM response, which openid-client verifies before reporting it. | FAPI 2.0 Message Signing |
| 22 | The user denies leg 5's CIBA request on their device, and the poll is answered `access_denied`. | FAPI 2.0 Security Profile, `-mtls -ciba` |
| 23 | The user denies leg 6's CIBA request. The server pings the client about a denial as about an approval (CIBA Core §10.2), and the token request that follows is answered `access_denied`. | FAPI 2.0 Security Profile, `-mtls -ciba` |
| 25 | Rich Authorization Requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)): leg 1's flow with two `authorization_details` pushed beside the scope, as the JSON text of a form parameter. The token response of the code exchange carries the details granted, and so does the JWT access token. A refresh returns them again; one asking for the first alone gets an access token narrowed to it (§6.1), and one asking for a detail outside the grant is refused. A type the server doesn't know is refused with `invalid_authorization_details` when it is pushed. | FAPI 2.0 Security Profile |
| 26 | As leg 25's flow under Message Signing: the details are a JSON array claim of the signed request object, which the leg checks openid-client produced. | FAPI 2.0 Message Signing |

There is no leg 24 here: it is the huskarl suite's.

Users interact the way the conformance suite drives them: the harness
submits `cmd/conformance-as`'s consent form (`POST /authorize/decision`)
in place of a browser, and approves or denies CIBA requests through
`POST /backchannel-approve` in place of an authentication device.

openid-client has no CIBA-specific request signer, so the CIBA legs sign
the authentication request (CIBA Core §7.1.1) with its JAR signer,
`buildAuthorizationUrlWithJAR`, which produces the claims §7.1.1 needs
(`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) and adds `client_id` and
`response_type=code`, which the server ignores.

Every client signs with ES256 (P-256 keys) except leg 3's, which
signs with PS256 (a 2048-bit RSA key), leg 17's, which signs with an
Ed25519 key, so the server is exercised with all three of FAPI 2.0's
signing algorithms, and legs 11 and 13's, which sign their client
assertions and request objects with ML-DSA-65 and ML-DSA-87.

Client IDs follow the `fapigo-{family}-{axis1}-{axis2}` convention in
[AGENTS.md](../AGENTS.md); leg 3's `fapigo-ms-pkjwt-dpop` uses `ms` for
the Message Signing family. Legs 7 to 17 append what differs from leg 1's
`fapigo-sp-pkjwt-dpop`, as `-pairwise` does: `-es384`, `-es512`,
`-akp`, `-mldsa65`, `-mldsa87`, `-ps256`, `-eddsa` and `-ed25519` for
the algorithm the server signs ID tokens with, and `-mldsa65-signing`,
`-mldsa87-signing` and `-ed25519-signing` for legs 11, 13 and 17's
clients, which sign with those themselves (`-eddsa-signing` is the
huskarl suite's). Legs 18 to 23 use the clients of legs 1 to 6, and
legs 25 and 26 those of legs 1 and 3, asking for the one authorization
details type `cmd/conformance-as` registers for every client
(`transaction_approval`), whose consent form grants what was asked.

The first instance runs with three things the conformance runs don't
set: `-token-revocation`, for legs 18 and 19, and two `interop`
options.

- **`issuer_audience_only`:** under `-ciba` the server otherwise also
  accepts a CIBA client's assertion naming an endpoint URL, as the OIDF
  FAPI-CIBA suite signs its own. With the option, the CIBA legs pass
  only if the clients name the issuer alone (RFC 10070 §4), which both
  do.
- **`backchannel_notifier_ca_pem`:** the pings of legs 6 and 23 are sent
  by [`backchannelhttp`](../backchannelhttp), the notifier FAPIgo ships
  and a deployment would use, trusting the run's test CA alone. The
  conformance runs send theirs with `cmd/conformance-as`'s own
  notifier, which trusts any certificate, because the OIDF suite's
  notification endpoint presents a self-signed one.

Legs 7 to 17 run against three more `cmd/conformance-as` instances, set
up through the `interop` block of its config file, which only these
suites use. The conformance runs leave it out, so they test the
recommended algorithms alone:

- **FAPI 2.0 algorithms** (`"interop": {"fapi2_id_tokens": true}`):
  ES256, PS256, EdDSA and Ed25519 ID tokens, with an RSA and two Ed25519
  keys in the JWKS beside the P-256 one, each client naming its
  algorithm. Leg 17's client needs no option: every instance accepts
  client assertions, request objects and DPoP proofs under both of
  EdDSA's names, as FAPIgo's recommended algorithms do.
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
| `undici` | 8.14.1 (TLS options for the client's `customFetch`) |

## Running it

```sh
./interop/run-openid-client.sh
```

It needs Go (the version in `go.mod`), Node.js 22.12 or later (24.7 or
later for legs 10 to 13, which are skipped on an older one), npm, curl and
openssl. The runner builds `cmd/conformance-as`, generates a fresh
test CA, server certificate, client certificates and client signing keys
in a temporary directory (nothing is committed), writes the server
configurations, starts five server instances on ports 28443-28445 and
28447-28449 (the harness's notification endpoint uses 28446), runs
the legs, and always stops the servers and deletes the directory. Set
`INTEROP_AS_PORT`, `INTEROP_AS_MTLS_PORT`, `INTEROP_AS_MS_PORT`,
`INTEROP_HARNESS_PORT`, `INTEROP_AS_EXT_PORT`, `INTEROP_AS_AKP_PORT` or
`INTEROP_AS_ALG_PORT`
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
prints `ok` or `not ok` on its own, or `xfail` for a leg huskarl is
known to fail: that leg runs all the same, and counts as a failure if
it passes or fails another way. The binary exits non-zero if any leg
fails.

| # | Leg | huskarl |
|---|-----|---------|
| 1 | Authorization code + PAR + PKCE + `private_key_jwt` + DPoP; UserInfo, `/accounts`, refresh | Runs. `AuthorizationCodeGrant` (PAR, PKCE and ID-token validation built in), `JwtBearer` with `Audience::Issuer`, `DPoP`; `UserInfoClient`; `/accounts` through `HttpAuthorizer`, re-sent once when `dpop_resend_advised`; `RefreshGrant` from `to_refresh_grant()`. |
| 2 | `self_signed_tls_client_auth` + certificate-bound tokens | Runs. `NoAuth` over an mTLS `ReqwestClient` (`MtlsPem`), which makes huskarl use the `mtls_endpoint_aliases` for PAR, token, UserInfo and refresh. |
| 3 | Message signing: JAR via PAR + JARM | Runs. The client's PS256 signing key as the grant's `jar` and for `private_key_jwt`, `ResponseMode::Jwt` (the mode conformance-as advertises), DPoP with a PS256 key setup.mjs generated (an RSA key generated in huskarl's unoptimized build would be slow). |
| 4 | `client_credentials` + `private_key_jwt` + DPoP | Runs. `ClientCredentialsGrant`. |
| 5 | CIBA poll | Runs. `CibaPollGrant` (new in huskarl 0.11.11) with a `request_signer`, whose signed request huskarl gives `typ` `oauth-authz-req+jwt`, `private_key_jwt`, and an mTLS `ReqwestClient`, as in leg 2. The leg polls once itself, for `authorization_pending`, approves, and leaves the rest to `poll_to_completion`; UserInfo, `/accounts` and `RefreshGrant` follow over mTLS. |
| 7 | ES384 ID tokens, code and refresh | Runs. As leg 1, against the extension ID token instance: the server signs the client's ID tokens with ES384 and never another algorithm, so huskarl validating one is huskarl validating ES384. |
| 8 | ES512 ID tokens, code and refresh | Runs as an expected failure: huskarl-crypto-native 0.11.4 verifies ES256 and ES384 but not ES512. It has no P-521 support, and skips a JWK Set's P-521 key, so an ES512 ID token finds no key to verify with. ES512 is outside FAPI 2.0. A release that verifies it fails the run until the leg is moved to the ones that must pass. |
| 9 | An unused ML-DSA-65 (AKP) key in the JWKS | Runs. As leg 7, against the unused AKP key instance, with an ES256 ID token. |
| 10 | ML-DSA-65 ID tokens | Runs as an expected failure: huskarl-crypto-native 0.11.4 implements no ML-DSA, so huskarl can't verify the ID token. |
| 11 | ML-DSA-65 client assertions and request object | Skipped: huskarl-crypto-native 0.11.4 has no ML-DSA key for the client to sign with. |
| 12 | ML-DSA-87 ID tokens | Runs as an expected failure, as leg 10. |
| 13 | ML-DSA-87 client assertions and request object | Skipped, as leg 11. |
| 6 | CIBA ping | Skipped: huskarl implements no CIBA ping (or push) mode. |
| 14 | PS256 ID tokens, code and refresh | Runs. As leg 7, against the FAPI 2.0 algorithms instance. |
| 15 | EdDSA ID tokens, code and refresh | Runs. |
| 16 | Ed25519 ID tokens, code and refresh | Runs. |
| 17 | The client signing with an Ed25519 key, named `Ed25519` | Runs. huskarl names an Ed25519 key's signatures as the key's JWK does, so this client's keys say `Ed25519`: its signing key as the grant's `jar` and for `private_key_jwt`, and a second key setup.mjs generated for `DPoP`. |
| 24 | As leg 17, named `EdDSA` | Runs, in this suite only: openid-client has no name but `Ed25519` for these signatures. The client's keys say `EdDSA`, the name FAPI 2.0 uses. |
| 18 | Token revocation, `private_key_jwt` | Runs. `TokenRevocation` built from the metadata, with the refresh token; then `RefreshGrant` is refused with `invalid_grant` and `/accounts` answers 401. |
| 19 | Token revocation, `self_signed_tls_client_auth` | Runs. As leg 18 over the mTLS `ReqwestClient`, which makes huskarl use the revocation endpoint's alias. |
| 20 | The user denies consent | Runs. `complete` reports the server's `access_denied`. |
| 21 | The user denies consent, JARM | Runs. As leg 20, the error inside the JARM response huskarl verifies. |
| 22 | The user denies a CIBA poll request | Runs. `poll` returns `PollError::AccessDenied`. |
| 23 | The user denies a CIBA ping request | Skipped: huskarl implements no CIBA ping mode. |
| 25 | Rich Authorization Requests, code and refresh | Runs. `StartInput`'s `authorization_details`, built with `AuthorizationDetail::builder`; `TokenResponse::authorization_details()` from the code exchange and from a refresh, and from one whose `RefreshGrantParameters` ask for the first detail alone. |
| 26 | Rich Authorization Requests in a signed request object | Runs. As leg 25 with the grant's `jar`, as in leg 3. |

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
directory, ports 28443-28445 and 28447-28449, and environment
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
The Keycloak suite does that itself: its setup checks each skip's
reason against the running server, and the driver runs the one leg
Keycloak is known to refuse, so a release that removes a reason fails
the bump's pipeline until the leg is written (see
[its legs](#legs-2)). The huskarl suite runs the three legs whose ID
tokens huskarl can't verify as expected failures, to the same end. Its
four skips are for things its API doesn't have, which only a reader of
its release notes can find.

## Known disagreements

None open in FAPIgo.

Two differences in Keycloak are recorded in the suites:

- **Keycloak's FAPI 2.0 client profiles refuse EdDSA**, for what a
  client signs and for its ID tokens, though FAPI 2.0 allows it. That
  is within what the specifications allow, so it isn't reported
  upstream. The Keycloak suite skips those legs; oidc-provider runs
  them.
- **A confidential client can't revoke its refresh token under
  Keycloak's FAPI 2.0 DPoP profiles.** Their revocation endpoint
  requires a DPoP proof, which neither RFC 7009 nor RFC 9449 defines
  there and FAPIgo's client doesn't send, and answers
  `invalid_dpop_proof` without one. A proof isn't enough either:
  Keycloak then requires the token being revoked to carry the proof
  key's thumbprint (`cnf.jkt`), and, following RFC 9449 §5, binds a
  refresh token to a DPoP key only for a public client. A confidential
  client's refresh token has no `cnf`, so the revocation is refused
  with `invalid_token` whatever the client sends (checked with a proof
  against 26.8.4; Keycloak's main branch had the same check on
  2026-12-29). The
  suite's `revocation` leg runs with that client as an expected
  failure, and `revocation-mtls` revokes with the certificate-bound
  client, which Keycloak accepts. Reported upstream as
  [keycloak/keycloak#56647](https://github.com/keycloak/keycloak/issues/56647).
  A release that fixes it fails the leg as an expected failure that
  passed: it then becomes an ordinary leg.

One more difference needed a change to FAPIgo's defaults, not to its
behaviour. FAPI 2.0 names an Ed25519 key's signature `EdDSA`; RFC 9864
deprecates that name for `Ed25519`, the only one openid-client signs
with. huskarl and oidc-provider use both names, and Keycloak `EdDSA`
alone. FAPIgo's recommended algorithm set, and its default lists for
DPoP proofs and federation statements, had `EdDSA` alone until v0.105.0
and list both since, so legs 17 and 24 run against the recommended
algorithms.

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
checks). As above, the legs are what a correct client does and meets.

The provider runs with oidc-provider's `fapi` profile `'2.0'`, PAR
required, PKCE (S256), DPoP with a server nonce required on every
request, mTLS (`self_signed_tls_client_auth` and certificate-bound
tokens) with `mtls_endpoint_aliases` on a second listener that requires
a client certificate, request objects and JARM, `client_credentials`,
CIBA poll and ping, resource indicators, token revocation, Rich
Authorization Requests (RFC 9396) with one type, `payment_initiation`,
and ES256 and PS256 signing. EdDSA, FAPI 2.0's third algorithm, is advertised for
ID tokens too, under that name and as `Ed25519`, and ES384, ES512,
ML-DSA-65 and ML-DSA-87 beyond FAPI 2.0, so `NewFromDiscovery` doesn't
pick the ID token algorithm on its own. Each client registers one
(`id_token_signed_response_alg`), and the driver is told it, as an
integrator sets `Algorithms.IDToken` from their registration: PS256 for
`code-mtls-mtls` and `ciba-ping`, ES384, ES512, ML-DSA-65 and ML-DSA-87
for legs 7, 8, 9 and 11, EdDSA and Ed25519 for legs 13 and 14, and
ES256 for the others. Client assertions, request objects and DPoP
proofs are accepted under EdDSA and Ed25519 as well as ES256 and PS256,
and client assertions and request objects under ML-DSA-65 and
ML-DSA-87, which legs 10 and 12's clients register. For an algorithm
beyond FAPI 2.0 the driver also sets `ExtensionAlgorithms`, as an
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
per leg, or `XFAIL` for a leg the run's configuration says the server
refuses (`expected_failure`, with the error and the reason): that leg
runs all the same, and fails the run if it passes or fails another way.
Every leg with an ID token also checks that it was signed with the
client's registered algorithm.

Every leg with a plain authorization response first hands the client
that response with its `iss` taken out, which the client must refuse
(RFC 9207), and then the response as the server sent it. The driver's
own configuration tolerates a missing `iss`, so this passes only if
`NewFromDiscovery` made the client require it from the server's
metadata. A JARM response carries its issuer inside the signed
response and has no parameter to take out.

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
| 13 | `code-pkjwt-dpop-eddsa`: as leg 7, with EdDSA ID tokens, which the provider signs with an Ed25519 key. | `fapigo-sp-pkjwt-dpop-eddsa` |
| 14 | `code-pkjwt-dpop-ed25519`: as leg 13, with the client registered for `Ed25519`, RFC 9864's name for the same signature. | `fapigo-sp-pkjwt-dpop-ed25519` |
| 15 | `message-signing-ps256`: as leg 3, with FAPIgo's client signing with PS256 (an RSA key): its client assertions and request object, which the client registers PS256 for, and its DPoP proofs. | `fapigo-ms-pkjwt-dpop-ps256` |
| 16 | `message-signing-eddsa`: as leg 15, signing with an Ed25519 key under the name EdDSA. | `fapigo-ms-pkjwt-dpop-eddsa` |
| 17 | `message-signing-ed25519`: as leg 16, under the name Ed25519. | `fapigo-ms-pkjwt-dpop-ed25519` |
| 18 | `revocation`: after leg 1's flow, `RevokeToken` revokes the refresh token at the provider's `revocation_endpoint`, which `NewFromDiscovery` took from the metadata. `RefreshTokens` then reports the provider's `invalid_grant`, and a second revocation is answered like the first. | `fapigo-sp-pkjwt-dpop` |
| 19 | `consent-denied`: the user denies consent in leg 1's flow, and `CompleteAuthorization` returns `CompletionDenied` with `access_denied`. | `fapigo-sp-pkjwt-dpop-denied` |
| 20 | `message-signing-denied`: as leg 19 in leg 3's flow: the error comes inside the JARM response, which FAPIgo verifies first. | `fapigo-ms-pkjwt-dpop-denied` |
| 21 | `ciba-poll-denied`: the user denies leg 5's request, and `PollBackchannelAuthentication` returns `BackchannelAuthenticationDenied`. | `fapigo-ciba-poll-pkjwt` |
| 22 | `ciba-ping-denied`: the user denies leg 6's request. The provider pings the client about the denial, and the poll that follows returns `BackchannelAuthenticationDenied`. | `fapigo-ciba-ping-pkjwt` |
| 23 | `revocation-mtls`: as leg 18 with leg 2's client, which revokes with its certificate at the revocation endpoint's `mtls_endpoint_aliases` entry. | `fapigo-sp-mtls-mtls` |
| 24 | `code-pkjwt-dpop-rar`: Rich Authorization Requests (RFC 9396). As leg 1's flow, with `BeginAuthorizationRequest.AuthorizationDetails` asking for two payments, pushed as the JSON text of a form parameter, and a resource indicator, which the provider wants beside them. The user approves one payment and not the other, and `TokenSet.AuthorizationDetails` must be the one granted, from the code exchange and from the refresh: what the provider's token response says, not what the client asked for. UserInfo isn't called: the access token is for the resource. | `fapigo-sp-pkjwt-dpop-rar` |
| 25 | `message-signing-rar`: as leg 24 under Message Signing, where FAPIgo's client puts the details in its signed request object as a JSON array claim. | `fapigo-ms-pkjwt-dpop-rar` |

The user is a fixture. `server.mjs` serves oidc-provider's interaction
routes: `GET /interaction/:uid` signs in the one test user
(`interop-user`) and consents to whatever was requested, then hands back
to the provider, so the driver's user agent (a cookie jar following
redirects) reaches the redirect to the client's redirect URI, which is
never served. `POST /harness/ciba-approve` (form parameter
`auth_req_id`) stands in for the authentication device: it approves the
request through `provider.backchannelResult`, which also sends a
ping-mode client its notification, and `POST /harness/ciba-deny` denies
it the same way. The user refuses two clients of their own, legs 19 and
20's: for those the interaction route answers the consent prompt with
`access_denied`. Of the payments legs 24 and 25 ask for, the user
approves one up to 100 and leaves a larger one out of the grant. oidc-provider refuses to send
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
| `oidc-provider` | 9.16.4 (with `jose` 6.3.1 and `koa` 3.3.1) |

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
Docker. The legs are the oidc-provider suite's.

Keycloak runs in development mode (`start-dev`: an in-memory database,
no clustering) over HTTPS with the run's test CA, requesting (not
requiring) a client certificate on its one listener, which it also
advertises as `mtls_endpoint_aliases`; its trust store is the test CA,
for client certificates and for the driver's CIBA notification
endpoint. [`keycloak/setup.mjs`](keycloak/setup.mjs) configures a realm
through the admin REST API: a CIBA setup (poll by
default, `login_hint` as the username), the test user, the eleven
clients, a P-384 and a P-521 realm key, and one client policy per kind
of client applying Keycloak's own global client profiles:
`fapi-2-dpop-security-profile` (legs 1, 4, 7, 8, 18 and 19),
`fapi-2-security-profile` (legs 2 and 23), `fapi-2-dpop-message-signing`
(legs 3, 15 and 20), and `fapi-2-security-profile` with `fapi-ciba`
(legs 5, 6, 21 and 22).
Each client is saved once more after the policies are in place, so the
profiles' executors check it and auto-configure what they own (consent
required, full scope disabled, PKCE, the sender constraint); setup fails
if a client isn't under a profile. What each client signs (client
assertions, request objects, CIBA requests) is ES256, except leg 15's,
which signs with PS256. What Keycloak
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
| 9 | `code-pkjwt-dpop-mldsa65` | Skipped: Keycloak 26.8.4 implements no ML-DSA. Its nightly builds add an ML-DSA key provider. |
| 10 | `message-signing-mldsa65` | Skipped, for the same reason. |
| 11 | `code-pkjwt-dpop-mldsa87` | Skipped, for the same reason. |
| 12 | `message-signing-mldsa87` | Skipped, for the same reason. |
| 13 | `code-pkjwt-dpop-eddsa` | Skipped: Keycloak has Ed25519 keys and EdDSA signatures, but its FAPI 2.0 client profiles refuse a client that registers EdDSA ("not allowed signature algorithm"). Their `secure-signature-algorithm` executor allows ES256, ES384, ES512, PS256, PS384 and PS512. |
| 14 | `code-pkjwt-dpop-ed25519` | Skipped, for the same reason. |
| 15 | `message-signing-ps256` | Runs. The client registers PS256 for its client assertions and request object, and signs its DPoP proofs with PS256 too. |
| 16 | `message-signing-eddsa` | Skipped, as leg 13: the profiles refuse EdDSA for what the client signs too. |
| 17 | `message-signing-ed25519` | Skipped, for the same reason. |
| 18 | `revocation` | Runs as an expected failure. Under the FAPI 2.0 DPoP profiles Keycloak's revocation endpoint requires a DPoP proof (`invalid_dpop_proof`, "DPoP proof is missing"), and a token bound to the proof's key, which a confidential client's refresh token never is: see [Known disagreements](#known-disagreements). The run fails if Keycloak accepts the revocation or refuses it another way. |
| 19 | `consent-denied` | Runs. The user signs in, then presses the consent page's other button. |
| 20 | `message-signing-denied` | Runs. As leg 19: Keycloak puts the error in a JARM response. |
| 21 | `ciba-poll-denied` | Runs. |
| 22 | `ciba-ping-denied` | Runs. Keycloak pings the client about the denial. |
| 23 | `revocation-mtls` | Runs, with leg 2's client and `tls_client_auth`. Keycloak binds that client's refresh token to its certificate, and takes the revocation. |
| 24 | `code-pkjwt-dpop-rar` | Skipped: Keycloak 26.8.4 advertises no authorization details types (RFC 9396) for a client to ask for. |
| 25 | `message-signing-rar` | Skipped, for the same reason. |

`setup.mjs` checks the reason for each skipped leg against the running
Keycloak before it writes the driver's configuration, and stops the run
if one no longer holds, naming the legs to write:

- **ML-DSA (legs 9 to 12):** Keycloak's server information lists no
  ML-DSA signature provider.
- **Rich Authorization Requests (legs 24 and 25):** the realm's
  metadata has no `authorization_details_types_supported`.
- **EdDSA (legs 13, 14, 16 and 17):** a client like leg 1's that
  registers EdDSA, or `Ed25519`, for its ID tokens or for what it signs
  is refused by the FAPI 2.0 DPoP profile for its signature algorithm.
  The same client registering ES256 is accepted, so the refusal is
  about the algorithm.

The user signs in through Keycloak's own login page: the driver's
configuration names the login form's fields (`login_form`), and its user
agent, when the authorization request lands on a page with a form
instead of a redirect, fills them in, keeps the form's hidden inputs and
posts it, which also accepts the consent page the profiles require. In
legs 19 and 20 the user refuses instead: on a form offering the button
the configuration's `denial_form` names (`cancel`, on the consent page),
the user agent presses that. Those two legs have clients of their own,
because Keycloak remembers a consent and shows a client the user has
consented to no consent page again.

Keycloak hands each CIBA request to an authentication channel. Its HTTP
channel provider is pointed at
[`keycloak/harness.mjs`](keycloak/harness.mjs), which stands in for the
authentication device: it holds the request Keycloak posts, and when the
driver calls its approval or denial hook it completes that request
through Keycloak's channel callback endpoint, as `SUCCEED` or
`UNAUTHORIZED`. Keycloak doesn't pass the `auth_req_id` to the channel;
as the driver runs one leg at a time, either hook completes the oldest
request waiting.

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
out, with its digest. A bump also updates the table below and the
version named in the top-level README; `setup.mjs` reads the version
its skip reasons name from the server. `setup.mjs` and `harness.mjs` use Node.js's standard
library only.

| Image | Version |
|-------|---------|
| `quay.io/keycloak/keycloak` | 26.8.4 |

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
