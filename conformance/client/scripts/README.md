# client scripts

`cmd/conformance-client` (repo root) drives this module's `client`
package through a FAPI2 relying-party conformance test plan against a
locally running OIDF conformance suite. Unlike the server side
(`conformance/server`), there's no docker-compose setup, no browser
config, and no `oidf-config/*.json` to fill in — the driver is a single
self-contained Go binary that plays **both** roles a real conformance
run needs a human or a browser for:

- **The RP under test**, via `client` itself — real PAR, token, and
  (for the message-signing profile) request-object/JARM traffic against
  the suite's mock authorization server.
- **The "browser"**, by intercepting the `/authorize` redirect itself
  and reading its `Location` header directly rather than letting an
  `http.Client` follow it for real (see `followAuthorizationRedirect`'s
  doc comment in `main.go` — actually following it is a documented,
  suite-verified way to permanently wedge a module).

This is the architectural inverse of `conformance/server`'s setup: there,
the suite drives requests at this repo's hosted AS; here, this repo's
own driver drives requests at the suite's mock AS.

Pass counts quoted per profile below ("Confirmed live: N/N", "Result of
a live run") record that profile's first live confirmation; the suite
adds modules over time, so later runs can run more. For current counts,
see the latest run's summary: the `report.md` that
[`conformance/scripts/run-all.sh`](../../scripts/run-all.sh) writes,
which in CI is printed at the end of the `conformance` job's log and
kept in its `conformance-results/` artifacts.

## Running it

The suite must already be running locally (see
[`../../server/scripts/README.md`](../../server/scripts/README.md)'s
step 1 if you don't have it up — `docker compose -f
docker-compose-prebuilt.yml up` from an OIDF `conformance-suite`
checkout, ideally of the release CI pins in
[`../../scripts/suite-version.env`](../../scripts/suite-version.env)
with [`suite-pinned.override.yml`](../../scripts/suite-pinned.override.yml)
added, reachable at `https://localhost.emobix.co.uk:8443`). No AS
container, network attachment, or generated key file is needed on this
side — everything the driver's plan config needs (a throwaway ES256
keypair, a unique alias, the registered `client_id`/`redirect_uri`) is
generated in-process, once per run, and never persisted.

```
go run ./cmd/conformance-client -profile=baseline
go run ./cmd/conformance-client -profile=message-signing
go run ./cmd/conformance-client -profile=baseline -client-auth-mtls
go run ./cmd/conformance-client -profile=baseline -mtls
go run ./cmd/conformance-client -profile=baseline -mtls -client-auth-mtls
go run ./cmd/conformance-client -profile=ciba
go run ./cmd/conformance-client -profile=ciba -mtls
go run ./cmd/conformance-client -profile=federation
```

- `-profile` selects which plan to run — `baseline`
  (`fapi2-security-profile-final-client-test-plan`, plain query-param
  authorization responses), `message-signing`
  (`fapi2-message-signing-final-client-test-plan`, signed request
  objects and JARM), `ciba` (`fapi-ciba-id1-client-test-plan` — see its
  own section below; unlike the other two, most of its modules are
  expected to FAIL, for a confirmed, documented reason, not a driver
  bug), or `federation`
  (`openid-federation-entity-joined-to-test-federation-rp-test-plan` —
  see its own section below; 6 of 10 modules PASS, the rest blocked by
  confirmed suite-side bugs). Defaults to `baseline`.
- `-mtls`, with `-profile=ciba` or `-profile=baseline`: use
  `storage.SenderConstrainMTLS` (RFC 8705 §3, a throwaway self-signed
  client certificate) instead of DPoP for sender-constraining — see
  this profile's own section below. Ignored/invalid for
  `message-signing`.
- `-client-auth-mtls`, with `-profile=baseline` only: register via
  `storage.ClientAuthMethodSelfSignedTLSClientAuth` (RFC 8705 §2)
  instead of `private_key_jwt` — this driver presents a certificate
  (`client_id` + certificate, no `client_assertion`) at PAR and token
  instead of a signed assertion. Orthogonal to `-mtls`; combine both
  for the MTLS+MTLS profile — see this profile's own section below. Not
  supported with `-profile=message-signing`/`ciba`.
- `-evidence-dir` writes one named log file per test module, in OIDF
  RP-certification evidence format, alongside the usual combined
  stdout log — see "Certification evidence" below. Empty (off) by
  default; unused by daily CI.
- `-suite` overrides the suite's base URL. Defaults to
  `https://localhost.emobix.co.uk:8443/`, the same dev-mode instance
  `conformance/server`'s own scripts target.

Each run creates one fresh plan (a random alias like
`gofapi-rp-driver-<suffix>`, so consecutive runs never collide) and
drives every module the plan returns, in the suite's own order,
printing a `=== summary ===` block at the end: one line per module, its
graded PASSED/FAILED/WARNING/etc. result, and — in `[driver: ...]` —
this driver's own error, if it hit one. For most of a plan's
negative-test modules, a driver-side error mid-flow (a rejected ID
token, a denied callback, a JARM signature failure, ...) is exactly the
point, not a bug — `client` detecting the problem and stopping *is* the
correct behavior the module is checking for. **The suite's own graded
result is always the actual verdict; this driver's own error or lack of
one never is** — see `awaitVerdict`'s doc comment in `main.go`.

A non-PASSED result needs its module's own log to diagnose, the same
way the AS side does: `GET
https://localhost.emobix.co.uk:8443/api/log/<moduleID>` (the driver
doesn't print module IDs: find the module on the `plan detail: <url>`
page logged near the top of the run, or run with `-evidence-dir`, whose
file for each module has a `SUITE LOG:` URL), or the suite's own web UI at
`plan-detail.html?plan=<planID>`.

## What each profile actually needs

Both profiles use `client_auth_type=private_key_jwt`,
`sender_constrain=dpop`, `fapi_profile=plain_fapi`,
`fapi_client_type=oidc` as plan variant selectors — the same shape as
the AS side's plans, confirmed empirically the same way (probing
`POST /api/plan` directly and reading the suite's own `400`
error body for a missing-variant complaint, not guessed from the AS
side's config alone). `message-signing` additionally needs
`fapi_request_method=signed_non_repudiation` and
`fapi_response_mode=jarm` set **explicitly** — the baseline plan
hardcodes both instead of exposing them as selectable variants, so
omitting them on the message-signing plan fails plan creation outright
rather than silently defaulting.

`message-signing` also registers a second client key
(`keys.RequestObjectSigning`, alongside the client-authentication key
every profile needs) in the plan config's `client.jwks`, and picks
`ES256` specifically out of the issuer's advertised
`request_object_signing_alg_values_supported` rather than taking its
first entry — the suite lists `PS256` first, which this driver's
ES256-only key manager can't sign with. If a future profile needs an
algorithm this driver doesn't generate a key for, the `purposes` that
`run` (`main.go`) gives `ephemeral.NewKeyManager` are the place to add
it, not this selection logic.

## Gotchas discovered building this driver

These were all real, previously-undetected bugs or suite-specific
quirks, found by driving a live module and reading either the suite's
own response/log or its Java source directly — worth knowing before
changing this driver or `client` itself:

- **Well-known URL construction** (`client/discover.go`): OIDC
  Discovery 1.0 §4.1 appends `/.well-known/openid-configuration`
  *after* the issuer's path; RFC 8414 §3.1 inserts it *before* — a real
  bug in `client`, invisible against every issuer this package had
  talked to before (empty issuer path, so both algorithms produced the
  same URL) until tested against a suite-hosted issuer with a genuine
  path component (`/test/a/<alias>/`).
- **Firing a request before the module is ready.** A module instance
  isn't usable immediately after `POST /api/runner` — the suite still
  has async setup to do. A request that arrives too early doesn't fail
  harmlessly; the module treats it as belonging to a later step and
  gets permanently stuck (`INTERRUPTED`, "Illegal test state change").
  `waitUntilWaiting` (`suite.go`) polls `GET /api/info/{id}` for
  `status == "WAITING"` first.
- **Following the `/authorize` redirect for real.** A standard
  `http.Client` auto-follows it straight to the suite's own
  `/test/a/<alias>/callback` route, which the suite does **not** expect
  an RP-under-test to visit directly (unlike the AS side, where the
  suite's *own* scripted browser visiting that same shape of URL is
  exactly what's expected) — it logs "Got unexpected HTTP call to
  callback" and permanently interrupts the module.
  `followAuthorizationRedirect` uses a `CheckRedirect` that returns
  `http.ErrUseLastResponse` and reads `Location` directly instead.
- **The happy-path module never finishes even after a successful token
  exchange and a `/userinfo` call.** `userInfoIsResourceEndpoint()` is
  `false` for plain FAPI2 in the suite's own
  `FAPI2ClientProfileBehavior` (only `true` for ConnectID/CBUAE
  variants this driver doesn't target) — the module specifically wants
  a GET against the profile's "accounts" resource endpoint, whose URL
  isn't part of standard OIDC discovery at all. The suite publishes it
  as an "exported value" — the same mechanism a human operator reads
  from the web UI — under `GET /api/runner/{id}`'s `"exposed"` map,
  keyed `accounts_endpoint`; `GET /api/info/{id}` never carries it.
  `fetchExposedValues` (`suite.go`) fetches it; `runModule` calls it
  when present.
- **DPoP nonce challenge/retry (RFC 9449 §8).** `client.ExchangeCode`
  originally had no support for it at all — a real gap, fixed in
  `client` itself (not this driver) since it's the token-endpoint call
  that needs the retry, not anything suite-specific.
- **JARM `exp` lifetime.** The suite's own JARM responses carry a
  10-minute `exp` (`GenerateJARMResponseClaims.java`:
  `Instant.now().plusSeconds(600)`) — a driver-configured
  `Limits.MaxJARMResponseLifetime` tighter than that rejects every
  legitimate response, not just the deliberately-expired negative-test
  ones.
- **RFC 9207 `iss` and JARM together.** A JARM response has no
  top-level `iss` *query parameter* to check — `iss` lives inside the
  signed JWT claims instead, already verified cryptographically by
  `jarm.Verify`. `client`'s RFC 9207 plain-mode `iss` check used to run
  unconditionally regardless of response mode, and `internal/jarm`'s
  claims parsing pops `iss` out of the parameters map entirely — so
  `Config.AuthorizationResponseIssPolicy=RequireAuthorizationResponseIss`
  rejected *every* legitimate JARM response as "missing iss". Fixed in
  `client` by scoping that check to plain-mode responses only.

## CIBA (`-profile=ciba`)

Drives `client.BeginBackchannelAuthentication`/
`PollBackchannelAuthentication` against the OIDF suite's
`fapi-ciba-id1-client-test-plan` (`ciba.go`, not `main.go`'s own
`runModule` — CIBA has no browser hop for that shape to apply to, so
`runCIBA`/`runCIBAModule` drive their own discover → begin → poll
sequence per module). Confirmed live, not assumed:
`FAPICIBARPProfileBehavior.requiresMtlsForBackchannelEndpoint()` is
`false` for `plain_fapi`, so — unlike the AS-side `fapi-ciba-id1-test-plan`,
which is entirely unreachable without MTLS support this module doesn't
have — the backchannel authentication step itself is genuinely
attemptable under `client_auth_type=private_key_jwt`.

**Result of a DPoP-only (`sender_constrain=dpop`) live run: 3 of 22
modules PASS, 19 FAIL** — for one single, confirmed, uniform reason,
not a grab-bag of unrelated issues:

- **PASS** (3): `fapi-ciba-id1-client-invalid-missing-authreqid-test`,
  `-invalid-missing-expiresin-test`, `-invalid-unknown-user-id-test` —
  each is a negative test for the *backchannel response itself*
  (`AbstractFAPICIBAClientTest.backchannelEndpointCallComplete()`
  fires the module's completion right after that one call), so none of
  them ever reach token exchange.
- **FAIL** (19, everything else — happy path, refresh token, polling-
  interval/slow-down, every id_token/token-endpoint negative test):
  `AbstractFAPICIBAClientTest.handleHttp`'s own routing hardcodes
  `case "token":` to throw "Token endpoint must be called over an mTLS
  secured connection using the token_endpoint found in
  mtls_endpoint_aliases" unconditionally — there is no non-MTLS branch
  for this case at all, unlike `case "backchannel":`, which is gated on
  the variant. So the token endpoint carries the same MTLS wall the
  AS-side plan has everywhere, even though the backchannel endpoint
  doesn't; every module that calls `PollBackchannelAuthentication` at
  least once hits it.

### `-mtls`: the genuine re-attempt

Once `client.Config.SenderConstrain` gained `storage.SenderConstrainMTLS`
support (RFC 8705 §3), the token-endpoint wall above was worth a real
re-attempt. `-profile=ciba -mtls` presents a throwaway self-signed
client certificate (`mtls.go`'s `selfSignedClientCert`) instead of a
DPoP proof, and redirects to `discovered.MTLSEndpointAliases` for the
token/backchannel calls once discovery advertises them.

**Confirmed live: 22/22 PASS.** The token-endpoint MTLS wall is fully
resolved — never hit again in a full run — and every negative ID-token
module now gets full suite-graded credit, not just a correct driver-side
detection: `fapi-ciba-id1-client-invalid-iss-test` correctly rejects a
bad `iss`, `-invalid-aud-test`/`-invalid-secondary-aud-test` a bad
`aud`, `-invalid-signature-test` a bad signature,
`-invalid-null-alg-test`/`-invalid-alternate-alg-test` a malformed or
disallowed `alg`, `-invalid-expired-exp-test` an expired token,
`-invalid-iat-is-week-in-past-test` a stale `iat`,
`-invalid-missing-aud-test`/`-invalid-missing-exp-test`/`-invalid-missing-iss-test`
a missing required claim — each one this client's own ID token
validation (`internal/token`'s `IDToken.Validate`) catching exactly the
fault the module name says.

Getting here took four fixes, three in this driver and one genuine
`client`/`internal/token` gap — found by re-running this plan live and
tracing each non-PASS module's own suite-side log, not by inspecting
this driver's code in isolation:

- **This driver discarded the issued tokens outright
  (`case client.BackchannelAuthenticationApproved: _ = r.Tokens`) and
  never called the plan's own "accounts" resource endpoint.** Every
  module that reaches a successful token exchange — the happy path,
  `-valid-aud-as-array-test`, `-no-scope-in-token-endpoint-response-test`,
  `-respects-interval-test`, `-slow-down-test` — needs that call before
  the suite will ever mark it FINISHED (the same
  `accounts_endpoint`-as-an-"exported-value" mechanism `runModule`
  already uses for the baseline/message-signing profiles — see that
  gotcha above — CIBA just never had it wired in). Without it these
  modules sat in `WAITING` forever, confirmed live: still waiting after
  a 45-second driver timeout with a fully successful token exchange
  already logged. `callAccountsEndpoint` (`resource.go`) fetches the
  exported `accounts_endpoint` value and calls it through
  `cl.ProtectedResource(tokens).Do` — as a plain Bearer credential
  under `-mtls`, or DPoP-proofed otherwise.
- **The plan config never registered this driver's own mTLS client
  certificate.** `EnsureClientCertificateMatches`
  (`net.openid.conformance.condition.as`) compares the certificate
  actually presented on the connection against a `client.certificate`
  value read straight out of the plan's own static config
  (`GetStaticClientConfiguration`/`configureClient` — confirmed by
  disassembling both, not assumed) — there is no other registration
  mechanism. Every `-mtls` request failed this check with "Couldn't
  find registered client certificate" until `runCIBA` PEM-encoded
  `selfSignedClientCert`'s own generated certificate and added it as
  `client.certificate` in the plan config JSON.
- **`clientID` was a fixed constant, unlike the already-randomized
  `alias`.** Under `-mtls`, per-module certificate registration is
  keyed by `client_id`, not `alias` — a fixed value let an orphaned
  module instance from an earlier, killed-mid-run driver process
  corrupt a fresh run's own registration under the same `client_id`,
  surfacing as the same `EnsureClientCertificateMatches` failures above
  even with the certificate now correctly registered. Both `client_id`
  and `alias` now share one random per-run suffix (`ciba.go` and, for
  the same reason even though not proven to bite it, `main.go`'s own
  browser-flow driver).
- **A genuine `client` gap, not a driver issue:**
  `internal/token.IDToken.Validate` never checked `iat` staleness at
  all — OIDC Core §3.1.3.7 step 10 explicitly permits an RP to reject a
  token whose `iat` is implausibly old. New `ErrIssuedAtTooOld`, bounded
  by the same `MaxLifetime` that already governs how far `exp` may sit
  in the future, applied symmetrically to how far `iat` may sit in the
  past — mirroring `internal/requestobject.VerifyPolicy`'s own
  nbf-vs-exp symmetry under one shared window.
- One run also caught a stale "alias conflict" interruption on a module
  whose token exchange succeeded slower than this driver's own
  `cibaMaxPolls` budget — a same-process back-to-back-runs artifact
  fully explained (and resolved) by the `awaitVerdict` timeout fix
  above, not a protocol defect of its own.

Now wired into `../../scripts/run-all.sh` as its own "RP ciba-mtls" leg
(`cmd/conformance-client -profile=ciba -mtls`), the same clean-pass gate
the AS side gets — `run_rp_plan`'s own PASSED-count check requires
every module PASSED, no partial credit, so this only stayed wired in
because the result is a genuine 22/22.

Two gotchas specific to this plan, beyond the ones listed above for the
baseline/message-signing profiles:

- **`server.jwks` must be supplied explicitly in the plan config.**
  Unlike the baseline/message-signing plans' own
  `GenerateServerConfiguration`, this plan's `LoadServerJWKs` condition
  does not auto-generate the mock AS's own signing key — an omitted
  `server.jwks` fails every module immediately with "LoadServerJWKs:
  Couldn't find a JWK set in configuration", before the module ever
  reaches `WAITING` (confirmed live via `GET /api/log/{id}`, not
  guessed from the suite's Java source). `runCIBA` generates a fresh
  ES256 key for this role and encodes it as a full private JWK
  (`ecdsaPrivateJWK` in `ciba.go`) — this key belongs to the suite's
  mock AS, never to this driver, and plays no role beyond satisfying
  this one requirement. See the suite repo's own sample config,
  `scripts/test-configs-rp-against-op/fapi-ciba-rp-test-config.json`,
  for the same shape.
- **A CIBA-only client needed a real `client`/`internal/metadata`
  package fix, not just driver plumbing.** The suite's own CIBA mock AS advertises no
  `authorization_endpoint`/`pushed_authorization_request_endpoint` at
  all (it's CIBA-only), which `client.Discover`/`client.Config` didn't
  support before this was found live — see ARCHITECTURE.md's
  Conformance strategy section for the fix (Authorization/
  PushedAuthorizationRequest became a conditionally-required pair,
  mirroring `Endpoints.BackchannelAuthentication`'s own optionality).

## Federation (`-profile=federation`)

Drives `openid-federation-entity-joined-to-test-federation-rp-test-plan`
(`federation.go`, not `main.go`'s own `run`/`buildModuleClient` — this
plan needs its own live-hosted Entity Configuration endpoint and
federation-based discovery, both different enough from every other
profile to need their own driving functions, `runFederationRP`/
`runFederationModule`/`buildFederationModuleClient`). This is the
architectural mirror of everything else this driver does: here, the
suite plays the OP (self-hosting its own Trust Anchor, exactly like
`cmd/conformance-as`'s `-federation-trust-anchor-admin` work drives on
the AS side — same alias-based predictable-Entity-Identifier trick, for
the same race-avoidance reason), and this driver is the one that gets
resolved through federation, rather than resolving a client through it.

Every key both sides sign with is generated by this driver itself, never
the suite — its own federation signing key and client-authentication
key, plus three more (`federation.op_ec_jwks`, `federation.op_server_jwks`,
`federation_trust_anchor.trust_anchor_jwks`) the suite reads straight out
of the plan config and signs *its own* mock OP/Trust Anchor identities
with (confirmed against `OpenIDFederationClientTest.java`'s own
`configure()`, which never generates any key material of its own). Since
this driver already holds the Trust Anchor's own public half locally the
moment it generates that key, `DiscoverViaFederation`'s own trust anchor
is pinned from a value made up in-process, not fetched or configured
externally.

Unlike every other profile, this one needs a real inbound listener:
`federation_server.go` starts an HTTPS server (a throwaway self-signed
cert, SAN covering `host.docker.internal` — Docker Desktop's own DNS
name for reaching the host machine from inside a container) serving this
driver's own signed Entity Configuration at
`/.well-known/openid-federation`, reachable by the suite's own dockerized
backend. This was *not* obvious going in: the plan's own `server_metadata`
variant name (`static` vs `discovery`) suggests a static config value
might avoid needing this — it doesn't, for this specific plan.
`loadClientPublicJwksFromRPMetadata` (the suite's own condition,
`OpenIDFederationClientTest.java`) unconditionally fetches the RP's live
entity configuration to validate an incoming authorization/PAR request's
signature, with no static-config shortcut in that particular code path —
found by reading the suite's own source, not assumed from the variant's
own description.

**Result of a live run (2026-09-24, suite image with commit
`37ae2faad`): 6 of 10 modules PASS, 4 blocked by two suite-side bugs at
the suite's own token endpoint.**

- **PASS** (6): every negative test where the RP must refuse the OP
  before any authorization request. Four catch a malformed *Entity
  Configuration* (`-invalid-{iss,sub}-in-entity-configuration`,
  `-invalid-missing-{exp,iat}-in-entity-configuration`), all caught by
  `federation.Resolver`. The other two catch an OP whose
  `openid_provider` metadata is missing `client_registration_types_supported`
  or has it empty (`-invalid-{missing,empty}-client-registration-types-supported`).
  `client.DiscoverViaFederation` refuses an OP that doesn't list
  `automatic` there, since OpenID Federation 1.0 §12.1 says an OP
  supporting Automatic Registration MUST.
- **FAIL** (4): `openid-federation-client-test` (the happy path),
  `-valid-unknown-client-registration-types-supported`,
  `-invalid-aud-in-id-token`, `-invalid-iss-in-id-token`: every module
  that reaches the token endpoint. The suite's `tokenResponse` checks the
  client assertion's `aud` against the plan config's
  `federation.entity_identifier`, which is the RP's own Entity
  Identifier in this plan, not the OP's. So an assertion addressed to
  the OP's issuer fails with `aud mismatch`, even though the suite's
  `ValidateClientAssertionClaims` otherwise accepts the issuer. The same
  response also carries only `id_token`, with no `access_token` or
  `token_type` (RFC 6749 §5.1 requires both), which
  `client.CompleteAuthorization` correctly rejects.
  `conformance/client/expected-failures-federation.json` names these 4
  modules. The leg reports UNEXPECTED RESULTS if reality drifts from
  that file in *either* direction.

Two things the driver does specifically for this plan:

- **Signed request object at PAR.** OpenID Federation 1.0 §12.1.1.2
  lets an automatically registered RP prove control of its keys at PAR
  with *either* a signed request object *or* `private_key_jwt` client
  authentication. The suite's OP only implements the request-object
  option (`ExtractRequestObject` on every PAR), so the driver sets
  `client.Config.PushedRequestEncoding` to
  `PushedRequestEncodingRequestObject`, signing with the same published
  RP key as its client assertion. Client authentication stays
  `private_key_jwt`.
- **`host.docker.internal` on Linux.** The suite's server container
  fetches the driver's Entity Configuration from
  `https://host.docker.internal:<port>`. Docker Desktop resolves that
  name; Linux Docker Engine doesn't, so the `conformance` job in
  `.gitlab-ci.yml` brings the suite up with
  `conformance/scripts/suite-host-gateway.override.yml`, which maps it
  to `host-gateway`. For a local run on Linux, pass the same override.

History: until 2026-09-23 the suite's mock OP metadata had no `issuer`,
so `client.DiscoverViaFederation` refused it before any module reached
an authorization request. That made the leg report 7 of 10 PASS, three
of them for the wrong reason (the missing `issuer`, not the
`client_registration_types_supported` problem each module tests).

## Client authentication mTLS (`-client-auth-mtls`)

The RP-side counterpart to `conformance/server`'s own AS
client-auth-mtls profile — RFC 8705 §2 certificate-based client
authentication, this time with this driver playing the RP under test
against the suite's own mock AS. Reuses `-profile=baseline`'s plan
(`fapi2-security-profile-final-client-test-plan`), just with
`client_auth_type=mtls` instead of `private_key_jwt`; `sender_constrain`
stays `dpop`, the same orthogonality the AS side established.

**Confirmed live: 22/22 PASS, on the first attempt** — no driver fixes
needed, unlike every other mTLS re-attempt in this repo's conformance
history. The library groundwork was already complete on both sides
before this driver flag existed at all: `client.Config.ClientAuthMethod`
(RFC 8705 §2, PR #182) already builds a plain `client_id` form
parameter instead of a signed assertion at PAR and token, and the AS
side's own fix for a DPoP proof presented at an mTLS-alias URL (found
chasing the AS-side client-auth-mtls profile, see
`../../server/oidf-config/README.md`'s own section) already covers
that —
exactly what this driver's own token/PAR calls need once they switch to
the alias.

Mechanically, this reuses `mtls.go`'s existing `-profile=ciba -mtls`
machinery almost entirely unchanged: `selfSignedClientCert` generates
the throwaway certificate, `mtlsSuiteHTTPClient` presents it on every
outbound connection (including this driver's own calls to the suite's
control API — already proven safe by the CIBA `-mtls` precedent), and
the certificate's PEM encoding is registered as the plan config's
`client.certificate` value, the same field
`EnsureClientCertificateMatches` (`net.openid.conformance.condition.as`)
reads to validate whatever certificate is actually presented on the
connection — confirmed by disassembly to be the same generic condition
FAPI2's own `checkMtlsCertificate` calls for `client_auth_type=mtls`,
regardless of whether the variant conceptually means
"self-signed" or "CA-issued" from this repo's own more precise
`storage.ClientAuthMethod` split; the suite draws no such distinction
on the RP-test side either (confirmed by disassembling
`net.openid.conformance.variant.ClientAuthType` — a single generic
`MTLS` value, matching the equivalent finding on the AS side).

One addition beyond the CIBA `-mtls` precedent: for a client that
authenticates with its certificate, `client.MTLSEndpoints.ApplyForConfig`
(called in `buildModuleClient`, `main.go`) overrides both
`Endpoints.Token` *and* `Endpoints.PushedAuthorizationRequest` with
their discovered `mtls_endpoint_aliases` values — CIBA's own
`ApplyForSenderConstrain` only ever needed Token/BackchannelAuthentication,
since sender-constraining binds only at token-issuance time (RFC 8705
§3 has no PAR-time pre-commitment concept), but certificate-based
client *authentication* is checked at every endpoint that authenticates
a client, PAR included — the same asymmetry `server/par.go`'s own
`authenticateClient` enforces on the AS side.

No `client.Config.Algorithms.ClientAuthentication`/plan-config
`client.jwks` entry is built under this flag at all: RFC 8705 §2 client
authentication carries no signed assertion, so there is nothing for
either side to sign or verify there — mirroring
`client/jwks.go`'s own conditional omission of the
`ClientAuthentication`-purpose key from `PublicJWKS` under a
non-`private_key_jwt` `ClientAuthMethod`.

## Sender-constrain mTLS (`-mtls` with `-profile=baseline`)

The RP-side counterpart to `conformance/server`'s own AS mtls profile
— RFC 8705 §3 sender-constraining on the ordinary baseline plan, this
time with this driver playing the RP under test. Reuses
`-profile=baseline`'s plan, just with `sender_constrain=mtls` instead
of `dpop`; `client_auth_type` stays `private_key_jwt` unless combined
with `-client-auth-mtls` below. Closes the "FAPI2SP RP private key +
MTLS" register profile — previously unreachable, since `-mtls` was
hardcoded to `-profile=ciba` only (see `run-all.sh`'s own header
comment for the history).

Mechanically this is `run()` (`main.go`) gaining the same
`selfSignedClientCert`/`mtlsSuiteHTTPClient`/`client.certificate`
machinery `-client-auth-mtls` already had, generalized behind a shared
`clientAuthMTLS || senderConstrainMTLS` condition — one certificate
covers both axes when combined, since RFC 8705 doesn't require separate
certificates for §2 client auth vs. §3 binding, and the suite's own
`EnsureClientCertificateMatches` condition reads the same
`client.certificate` plan-config value regardless of which axis
triggered the check. `buildModuleClient` sets `cfg.SenderConstrain =
storage.SenderConstrainMTLS` and applies the aliases with
`ApplyForConfig` (Token only — RFC 8705 §3 has no PAR-time
pre-commitment concept, so unlike client authentication this never
touches PAR), and the happy-path resource call
(`cl.ProtectedResource(tokens).Do`) then presents the token as a plain
Bearer credential instead of with a DPoP proof.

`-mtls -client-auth-mtls` together (both flags) exercises "FAPI2SP RP
MTLS + MTLS" — the last of the four FAPI2SP auth×sender-constrain
combos, and the last one this driver was missing.

**Confirmed live: 20/20 PASS for both `-mtls` alone and `-mtls
-client-auth-mtls` together, on the first attempt** — unlike every
other mTLS re-attempt in this repo's conformance history, no driver
fixes were needed here: all the underlying pieces
(`client.Config.SenderConstrain`, the alias handling, the Bearer
resource call) already existed from the CIBA `-mtls` work, and the
client-authentication aliases from `-client-auth-mtls`'s own — this was
purely a matter of wiring the existing pieces together behind the
generalized flag.

## Certification evidence (`-evidence-dir`)

OIDF's RP certification process needs, for every test, evidence of
what the client itself actually did — the suite grades the protocol
interaction it can observe, but can't see inside the client under test,
so a bare PASSED/FAILED grade alone isn't sufficient evidence for
submission. OIDF's own guidance is explicit that this needs to be one
appropriately-named file per test (e.g.
`fapi2-client-test-invalid-iss.log`), not one combined log covering the
whole run, and that a log which doesn't demonstrate the client's own
behavior can result in a request to retest.

`-evidence-dir=<path>` writes exactly that: one file per test module
into `<path>`, named after the module's own suite-assigned test name
(`writeEvidence`, `evidence.go`), containing:

```
TEST: <test name>
RESULT: <suite-graded verdict>
DRIVER: <this driver's own step/error, or a statement that the flow
         completed without error>
SUITE LOG: <suite base URL>api/log/<module ID>
INTERACTIONS: <request/response transcript — -issuer mode only, see below>
```

The `DRIVER` line is exactly the same text this driver has always
produced for negative-test modules (e.g. "complete authorization: jarm:
signature verification failed") — this flag just gives each one its own
named file instead of interleaving all of them into one shared stdout
log. `-evidence-dir` is opt-in and unused by daily CI (the
`conformance` job only runs against a local suite instance, never
`certification.openid.net` — see below), so it adds no new artifacts to
the automated daily run.

**`INTERACTIONS`** (`-issuer` mode only, `interactions.go`) is a full
request/response transcript of every call the driver actually made —
discovery, JWKS, PAR, the authorize redirect (including its `Location`
header), token exchange, and the resource call — recorded generically
by wrapping the shared `*http.Client`'s own `Transport`, not by
instrumenting each call site. A bare `DRIVER` line states the outcome
but not how the client got there; OIDF's own submission instructions
require evidence that "demonstrates that your application is detecting
the error condition under test", and the reference RP client itself
logs this same level of detail. Bearer credentials (`access_token`,
`refresh_token`, `client_assertion`, `client_secret`) are redacted
before recording; everything else — including a full `id_token`, since
its claims are exactly what most of these tests are about — is
recorded as-is.

**Workflow for an actual certification run:** OIDF requires certification
evidence to come from the OIDF-hosted production suite at
`certification.openid.net`, not a local instance — and explicitly
recommends against automating runs against it, reserving local suite
runs (everything else in this README) for development.

The invocation this section used to suggest — pointing `-suite` straight
at the hosted suite and letting this driver self-generate a plan the
same way it does locally — does **not** work against the real hosted
suite: confirmed live, `POST /api/plan` there requires an authenticated
session this driver has no support for, and (separately) the hosted
suite requires a plan to be created through its own guided web UI
first, with a fixed alias/`client_id`/certificate registered up front —
not something this driver can create on its own. This was cross-checked
against OIDF's own official reference RP client
(`gitlab.com/openid/sample-openbanking-client-nodejs`), which takes its
issuer/accounts-endpoint/certificate as fixed, literal config rather
than fetching or generating any of it.

**`-issuer` mode (`fixed_identity.go`)** is what actually works: create
the plan through the hosted UI first (selecting the same
client-auth-type/sender-constrain/profile variants this driver's own
`-mtls`/`-client-auth-mtls`/`-profile` flags represent), note the
`issuer`/`accounts_endpoint` values the UI's own "Exported Values" panel
shows (identical across every module in the plan — they're derived from
the plan's fixed alias, not the module), then drive one module at a
time:

```
go run ./cmd/conformance-client -suite=https://certification.openid.net/ \
    -profile=baseline -mtls -client-auth-mtls \
    -issuer=https://www.certification.openid.net/test/a/<your-alias>/ \
    -client-id=<registered client_id> \
    -redirect-uri=<registered redirect_uri> \
    -accounts-endpoint=<the plan's exported accounts_endpoint> \
    -client-cert=./client.pem -client-key=./client.key \
    -test-name=<module under test> \
    -scope="openid" \
    -evidence-dir=./evidence/mtls-mtls
```

`-client-cert`/`-client-key` are required whenever `-mtls`/
`-client-auth-mtls` is set — the certificate must be the exact one
already registered with the suite through the UI, not a
driver-generated throwaway; `tls.LoadX509KeyPair` loads it. Repeat once
per module under test (the suite attributes traffic to whichever module
is currently "waiting" for that alias, the same shared-alias-routing
behavior the AS side of this repo already relies on) and once per
profile being certified.

**`-scope` must exactly match the plan's own configured scope on the
suite** (defaults to `"openid"`; some plans add e.g. `offline_access`).
Confirmed live: on a mismatch, the hosted suite doesn't send a normal
OAuth `error=invalid_scope` redirect back to `redirect_uri` — it
redirects to its own internal log-detail page instead (a bare
`log=<id>` query string), which this driver has no way to distinguish
from a malformed response and reports as `authorization response is
missing iss`. If you hit that error, check the suite's own log viewer
for the run before assuming it's an RFC 9207 problem — it's very
likely a `-scope` mismatch instead. Each module instance is also
single-shot: after any attempt (success or failure), restart/re-arm it
in the UI before running the driver against it again, or discovery
itself starts 400ing.

**No suite-graded verdict is available in this mode** — there's no
suite module ID to poll a result from, since no plan/module REST call
ever happens. The suite's own plan-detail page in the hosted UI is the
source of truth for PASS/FAIL, the same way OIDF's own downloaded
results ZIP has always been the authoritative certification evidence;
this driver's evidence file is, as it always has been, supplementary
evidence of what the client itself did, not a substitute for it.

**`private_key_jwt` profiles** (private key+DPoP, private key+MTLS —
`client_auth_type=private_key_jwt`, i.e. `-issuer` without
`-client-auth-mtls`) need `-client-jwks=<path>`: a JWK Set JSON file
holding the client's PRIVATE key, matching the public JWK already
handed to the suite through its own guided UI at plan-creation time —
without it, `validate()` fails fast rather than signing every client
assertion with a useless ephemeral key the suite was never told about.
`client_jwks.go`'s `loadFixedClientSigner` reads the first P-256 EC
key it finds, and refuses it unless `x`, `y` and `d` are each the full
32 octets RFC 7518 §6.2 requires (write them with `FillBytes`, not
`big.Int.Bytes`, which drops leading zeros) and `x` and `y` are `d`'s
public key; `buildFixedClientKeyManager` builds the actual
`keys.KeyManager` from it via `keys.NewKeyManagerFromSigners`
(`keys/signer_keymanager.go`) — a signed request object
(`-profile=message-signing`) is signed with the same key, since the
suite verifies it against the same registered JWKS; only DPoP proof
signing still gets a fresh ephemeral key, since a proof carries its own
public key. A `gen-rp-pkjwt-mtls.go`-style
one-off script (crypto/ecdsa + hand-rolled RFC 7518 §6.2.1 JSON, no
external dependency) is the fastest way to produce both halves: the
server JWKS (full private key — the suite signs `id_token`s with it)
and the client JWKS (public half registered with the suite; private
half is what `-client-jwks` points at).

### Submitting to OIDF

Confirmed against OIDF's own submission instructions
(`openid.net/certification/how-to-submit-your-certification-request/`):
submission is a form at `submissions.openid.net`, and its "Exported
Test Results" field wants **ZIP files**, one per profile being
certified. Two separate evidence sources go into that ZIP (or a
sibling one in the same submission — OIDF's own wording is "upload all
relevant ZIP files... in a single submission"):

- **The suite's own official export** — from the plan's own page in
  the hosted UI, its "Publish for certification" button. This is the
  suite-graded verdict for every module, the actual PASS/FAIL source of
  truth (see above) — not something this driver produces or can
  produce, since fixed-identity mode never queries the suite's API at
  all.
- **This driver's own `-evidence-dir` output** — the client-side
  evidence OIDF's instructions explicitly require alongside the suite's
  own logs: *"You must submit (at least) one log file per test, do not
  submit one large log file covering all tests"* and *"the client data
  evidence must demonstrate that your application is detecting the
  error condition under test"*. `-evidence-dir`'s one-file-per-module,
  test-name-prefixed output already matches this naming convention
  as-is — no renaming needed before zipping it up, e.g.:

  ```
  cd <evidence-dir> && zip -j ../<plan-alias>-client-evidence.zip *.log
  ```

  (`-j` flattens the directory structure into the zip root — OIDF's own
  filename convention is what identifies each test, not a directory
  path.)

## Extending this driver

The `profiles` map in `main.go` (of `driverProfile`) is the extension
point for a new plan: a `planName`, its variant selectors, which
`client.Profile` it needs, and (currently) whether it needs a
request-object signing key.
`runModule` is written to be plan-agnostic — it doesn't hardcode a
module name or count, just loops over whatever `createPlan` reports the
plan actually contains — so a new profile entry is normally the only
change needed, unless the new plan exercises a `client` capability this
driver doesn't wire up yet (a new algorithm, a new resource endpoint
shape, ...).
