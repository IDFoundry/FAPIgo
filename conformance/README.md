# Conformance

[![FAPI Conformance](https://img.shields.io/endpoint?url=https%3A%2F%2Fgitlab.com%2Fapi%2Fv4%2Fprojects%2F89928765%2Fpackages%2Fgeneric%2Fbadges%2Fmain%2Fconformance.json&label=FAPI%20conformance)](https://gitlab.com/idfoundry/fapigo/-/pipeline_schedules)

## OIDF Certification

**OpenID Certified™** by Oscar Sanderson (Implementer) that FAPIgo
0.25.0 (Deployment) conforms to the profiles below of the OpenID
Connect™ protocol — official [OpenID Foundation
certification](https://openid.net/certification/), submitted to and
published by OIDF, not merely a self-run pass against the live
conformance suite. As with any conformance certification, it is a
statement of tested conformance for the listed deployment version, not
an OIDF endorsement of FAPIgo generally, and it doesn't automatically
extend to a later release without its own renewed submission (OpenID
Certification Terms and Conditions §4(a)).

| Certification | Profiles certified | Listing |
| --- | --- | --- |
| FAPI 2.0 OP — Security Profile Final + Message Signing Final | MTLS+MTLS, MTLS+DPoP, private key+MTLS, private key+DPoP, FAPI2MS OP JARM | [openid.net](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/) |
| FAPI 2.0 OP — Client Credentials Grant Type | Client Credentials × {MTLS+MTLS, MTLS+DPoP, private key+MTLS, private key+DPoP} | [openid.net](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/) |
| FAPI 2.0 RP — Security Profile Final + Message Signing Final | MTLS+MTLS, MTLS+DPoP, private key+MTLS, private key+DPoP, OpenID Connect, FAPI2MS RP JAR, FAPI2MS RP JARM | [openid.net](https://openid.net/certification/certified-fapi-2-0-rp-security-profile-final-message-signing-final/) |
| FAPI-CIBA OP | Poll w/ MTLS, Poll w/ Private Key, Ping w/ MTLS, Ping w/ Private Key | [openid.net](https://openid.net/certification/certified-fapi-ciba-openid-providers-profiles/) |

Everything else in this document — the live-suite runs, pass counts,
and bug-by-bug breakdowns per plan, below and in
[`server/oidf-config/README.md`](server/oidf-config/README.md)/
[`client/scripts/README.md`](client/scripts/README.md) — is the
self-run work that produced the evidence behind these certifications,
not a substitute for them; see
[`client/scripts/README.md`](client/scripts/README.md#certification-evidence--evidence-dir)
specifically for how certification evidence itself is captured and
submitted.

What the certified 0.25.0 configuration was, and wasn't:
`cmd/conformance-as` ran under `server.AssuranceDevelopment`. In 0.25.0,
`server.AssuranceProduction` refused only a missing audit sink, a
client registry, transaction, grant, replay or CIBA store that doesn't
declare `storage.StoreAssurance`, and an issuer or endpoint parsed with
`fapi.AllowLoopbackHTTP`; the binary had no audit sink and used
`memstore`'s in-memory stores. `client` had no assurance levels until
0.28.0. Production refuses much more today, and both conformance
binaries still run under development assurance, though a third, for one
configuration, doesn't ([A server under production
assurance](#a-server-under-production-assurance)): see [How the
conformance binaries differ from a production
deployment](#how-the-conformance-binaries-differ-from-a-production-deployment)
below. Every mTLS client-authentication profile used
`self_signed_tls_client_auth`: the
PKI-based `tls_client_auth` method (`server.TrustedClientCAs`, CRLs,
subject DN and SAN matching) was outside that certification. The local
`client-auth-pki` plan now exercises CA validation and subject DN matching.
The Message Signing runs used a `MaxRequestObjectLifetime` of
600 seconds, set by a message-signing-only override in
`cmd/conformance-as`, since the suite signs request objects valid for
300 seconds and the recommendation was then 60 seconds;
`server.RecommendedLimits()` now uses 600 seconds itself, so the
override is gone (see
[`server/oidf-config/README.md`](server/oidf-config/README.md)).

Reflects the latest scheduled or manually started run of
[`scripts/run-all.sh`](scripts/run-all.sh) in CI: the `conformance`
job in [`../.gitlab-ci.yml`](../.gitlab-ci.yml), which runs only in a
pipeline with `SCHEDULE=conformance` (nightly on `main`, or started by
hand for a branch; see
[CONTRIBUTING.md](../CONTRIBUTING.md#ci)) — not a per-commit
guarantee, since it doesn't run on every push or merge request. The
job keeps `report.md` and each leg's logs as artifacts
(`conformance-results/`). CI runs a pinned OIDF suite release, named in
[`scripts/suite-version.env`](scripts/suite-version.env), with that
release's images
([`scripts/suite-pinned.override.yml`](scripts/suite-pinned.override.yml));
the `conformance-newer-suite` job in the same pipeline fails when a
newer release is out, and moving the pin is described in
[`server/scripts/README.md`](server/scripts/README.md#manual-test-run-end-to-end)'s
step 1.

Conformance testing is tracked separately per role: passing the
authorization-server suite says nothing about client conformance, even
where both sides use the same internal JOSE code, because the protocol
behaviour and negative-test expectations differ. See
[ARCHITECTURE.md](../ARCHITECTURE.md#conformance-strategy).

- `client/` — OpenID Foundation RP/client conformance configuration and
  run scripts.
- `server/` — OpenID Foundation FAPI 2.0 AS conformance configuration and
  run scripts.
- `scripts/run-all.sh` — runs all twenty-eight test configurations this repo
  has driver support for (AS baseline, AS RAR, AS plain OAuth, AS client-auth-pki, AS pairwise, AS production, AS message-signing, AS
  ciba-mtls, AS ciba-ping, AS mtls, AS message-signing-mtls, AS
  client-auth-mtls, AS client-auth-mtls-and-mtls, AS
  ciba-client-auth-mtls, AS ciba-ping-client-auth-mtls, AS
  baseline/mtls/client-auth-mtls/
  client-auth-mtls-and-mtls-client-credentials, RP baseline, RP
  message-signing, RP ciba-mtls, RP client-auth-mtls, RP mtls, RP
  client-auth-mtls-and-mtls, RP federation-rp, Federation
  federation-deployed-entity, Federation federation-trust-anchor) against a
  locally running suite and prints
  one combined summary. See the script's own header comment for
  prerequisites and env vars.
- `resource/` — reserved for resource-server verification test vectors;
  it holds none today, and the `resource` package's own tests cover that
  role instead (see [`resource/vectors/README.md`](resource/vectors/README.md)).
  The suite doesn't run its own dedicated resource-server conformance
  plan against this role, but the AS test plan's happy-flow module does
  call a real protected-resource endpoint with the token it just
  issued — `cmd/conformance-as` points it at its own `/userinfo`
  endpoint (`resource.go`, backed by the `resource` package) for every
  OIDC profile. Plain OAuth and client credentials point at a second
  `/accounts` endpoint instead (see [Client Credentials
  Grant](#client-credentials-grant) below) — both satisfy that AS-plan
  requirement as a side effect of already needing to exist for real,
  not as resource-role certification in their own right.

## A server under production assurance

One configuration, AS production, runs AS baseline's plan against
[`server/production-as`](server/production-as), a server under
`server.AssuranceProduction`. It shows that what production assurance
accepts still passes the suite, which none of the others can: their
server, `cmd/conformance-as`, is one production assurance refuses (see
the next section).

It is built as [the production
checklist](../docs/PRODUCTION_CHECKLIST.md) says to, on FAPIgo's public
API alone:

- `Config.Deployment` is `server.DeploymentHorizontallyScaled`, and it is:
  two instances run behind a load balancer that sends each connection to
  the next one, so the requests of one sign-in land on both. The run
  fails if either did nothing.
- Every store is `sqlstore`'s, on PostgreSQL, with its records sealed:
  pushed requests, interactions, grants, the grant registry, replay,
  DPoP nonces, revocations, opaque access tokens, pairwise subjects, and
  the clients with their keys.
- The instances load one signing key, one sealing key and one cookie key.
- The sign-in page checks a PIN. The interaction is bound to the
  browser with `server/interactioncookie`, and the form is protected from
  cross-site requests.

A request it can't begin ends on its own error page, not a redirect, so
the four modules that send one finish as REVIEW, as the next section
explains.
[`server/expected-reviews-production.json`](server/expected-reviews-production.json)
lists them, and
[`scripts/check-reviews.py`](scripts/check-reviews.py) fails the run if
any other module does, or if one of these doesn't. Nobody looks at the
page in a nightly run: `production-as`'s own tests check it.

It remains a test server: one user, whose PIN the form fills in, and
keys read from a file.

## How the conformance binaries differ from a production deployment

`cmd/conformance-as`, the authorization server every AS leg (and the
openid-client and huskarl interop suites) runs against, is a test
server: it runs under `server.AssuranceDevelopment` (`wiring.go`).
Under `server.AssuranceProduction`, `server.New` would refuse it first
for setting no `Config.Deployment` (production requires
`server.DeploymentSingleInstance` or
`server.DeploymentHorizontallyScaled`), and with one set, for each of
these at once:

- no audit sink (`Dependencies.Audit`);
- `memstore`'s stores, none of which declares `storage.StoreAssurance`:
  the client registry, transactions and the pushed request lookup,
  grants, replay, revocation, DPoP nonces (`-dpop-nonce-challenge`, on
  by default), opaque access tokens (`-access-token-format=opaque`)
  and, with `-ciba`, backchannel authentication requests;
- its signing keys (for ID tokens, JWT access tokens, JARM and the
  rest) from `keys/ephemeral`'s `NewKeyManager`, generated at startup
  and held only in memory, which don't implement
  `keys.KeyCustodyAssurance`;
- client keys from `ephemeral.NewClientKeySource`, which doesn't
  implement `keys.KeySourceAssurance` (production takes
  `keys.StaticClientKeys`, or `keys.NewClientJWKSSource` over a
  hardened fetcher);
- `server.NoClientCertificateChainTrust{}`, which lets any certificate
  whose subject or SAN matches a `tls_client_auth` client authenticate
  as it. Only the `conformance-as-client-auth-pki` service (the
  `client-auth-pki`, `rar` and `plain-oauth` legs), whose configuration
  sets `client_ca_pem`, uses `server.TrustedClientCAs` instead, with
  `server.NoClientCertificateRevocationCheck{}` (which production
  accepts);
- with `-ciba`, a ping notifier of its own (`backchannel_notify.go`)
  that trusts any TLS certificate and doesn't implement
  `server.BackchannelNotifierAssurance` (production takes
  `backchannelhttp.Notifier`);
- with `-pairwise-subjects`, a `pairwise.NewReversible` deriver under
  keys generated at startup, with no durable custody declared;
- with a `federation` configuration, federation fetches through a
  plain `*http.Client` that trusts the run's self-signed certificates,
  where production requires `Dependencies.FederationHTTP` to be built
  over `fapihttp.NewHTTPClient`'s.

The protected resource it hosts (`serverresource.NewVerifier`) follows
the server's assurance level, and would be refused for the same
in-memory stores and keys. Its limits and algorithms are within
production's bounds
(`server.RecommendedLimits()` and `server.RecommendedAlgorithms()`,
with CIBA request lifetimes of 5 and 10 minutes and a one-minute DPoP
nonce lifetime), and its clock and random source are the ones
production requires.

One difference changes what the suite sees. `server.BeginAuthorization`
answers a request it can't begin — one sent without PAR, or whose
`request_uri` is unknown, expired, already used or presented with
another `client_id` — with a `LocalErrorResponse`: nobody has
authenticated, and nothing establishes a redirect URI it can trust. A
production server renders that as a page in the browser.
`cmd/conformance-as` (`authorize.go`) redirects the error to the
request's `redirect_uri` instead, once it has checked that the URI is
registered for the `client_id`, using
`serverconformance.BuildAuthorizationErrorRedirect`: the suite checks a redirected
error automatically, but for an error page it can only ask for a
screenshot. Under `AssuranceProduction` that function refuses (RFC 9700
§4.11.2: authenticate the user before redirecting), and the binary
renders its local page. So under production, the modules that send
such requests — `par-attempt-reuse-request_uri`,
`par-attempt-to-use-expired-request_uri`,
`par-attempt-to-use-request_uri-for-different-client`,
`ensure-unsigned-authorization-request-without-using-par-fails` and
their kind — would each wait for an uploaded screenshot and finish as
REVIEW, for a person to check, rather than PASSED. The 0.25.0
certification ran with these redirects; production has refused them
since v0.64.0.

Several parts of the binary stand in for what a deployment provides
itself, and aren't a model for it:

- The consent page authenticates nobody: the subject is a free-text
  form field, the authentication context is a fixed placeholder (`acr`
  `urn:mace:incommon:iap:silver`, `amr` `pwd`), and the interaction
  handle travels in a hidden field with no cookie binding it to the
  browser and no CSRF protection (see `server.InteractionHandle`).
- CIBA decisions come from `POST /backchannel-approve`, the local
  suite's automated approval (allowed only for the TLS client
  certificates `ciba_approval_certificate_thumbprints` pins), or, with
  `-ciba-approval-ui-token`, a token-gated page; an approval always
  names the configured `default_subject`.
- Every requested Rich Authorization Requests detail is granted, at
  request time (`sampleRARPolicy`) and at consent
  (`approvedAuthorizationDetails`), both in `rar.go`.
- Identity claims are fixed values for that one subject
  (`identity_claims.go`).
- With `-ciba`, `Config.CIBAEndpointURLAudiences` is set, so a CIBA
  client's assertion may name an endpoint URL rather than the issuer
  alone, as the suite's do. Production permits this; the default,
  issuer only, is what RFC 10070 §4 requires.
- `-federation-trust-anchor-admin` lets a holder of its bearer token add
  a Trust Anchor at runtime, for the suite's per-test federation.

`cmd/conformance-client`, which drives `client` through the RP legs,
likewise runs under `client.AssuranceDevelopment`. Under
`client.AssuranceProduction`, `client.New` would refuse its HTTP
client, which trusts any TLS certificate and isn't built by
`fapihttp.NewHTTPClient` (its issuer key source fetches through it, with a
loopback exception for the suite's host); its `memstore` session
store; its keys, from `keys/ephemeral` or, with `-client-jwks`, loaded
with no custody declared; the `TolerateAbsentAuthorizationResponseIss`
policy it starts from, which `client.NewFromDiscovery` raises only when
the suite's metadata advertises `iss` support; and, under message
signing, its 15-minute `MaxJARMResponseLifetime`, where production
allows 10 minutes.

## CIBA

`server`'s CIBA support (`BeginBackchannelAuthentication`/
`CompleteBackchannelAuthentication`/`ExchangeBackchannelAuthentication`,
poll and ping delivery) runs against the live OIDF suite on every
conformance run, in four AS legs (poll and ping, each with
`private_key_jwt` and mTLS client authentication) plus the RP-side
"RP ciba-mtls" leg. It was first verified by unit/integration tests only,
because `fapi-ciba-id1-test-plan` requires MTLS-bound access tokens
unconditionally. Once this module supported mTLS sender-constraining
(RFC 8705 §3, `-mtls`), it was re-attempted live against
`ciba-mtls.config.json` — **34/34 PASS** on that first run; the suite
has since added a module, and the daily run passes all 35.
Seven real library/harness gaps the attempt surfaced were all fixed
along the way: `tls_client_certificate_bound_access_tokens` metadata,
client-assertion `aud` acceptance being far too narrow, a stricter
legacy FAPI-RW §8.5 TLS check that needed both a narrower cipher list
*and* an RSA (not ECDSA) server certificate, a CIBA-specific error code
that had incorrectly borrowed PAR's `invalid_request_object`
convention, a missing `iat` requirement on CIBA's own request object, 3
modules that self-skip without an RSA/PS256-registered client
(switching the plan's own client 1 from ES256 turned all three from
SKIPPED to PASSED), and a `binding_message` acceptability check (CIBA
§13's `invalid_binding_message`) this module didn't have at all — the
last one was initially misdiagnosed as an unfixable gap in the suite's
own automated-approval design (the check the suite runs after
*accepting* an overlong/unusual binding message unconditionally fails
under automated approval, since it requires demonstrating the value was
actually displayed to a human); disassembling the actual test module's
bytecode showed the suite has a dedicated, fully-supported *rejection*
branch instead — reject a binding message the AS can't safely/faithfully
display with `invalid_binding_message`, and the display-verification
check is never reached. Full breakdown, live findings and reproduction
steps in
[`server/oidf-config/README.md`](server/oidf-config/README.md#ciba-mtlsconfigjson--the-genuine-mtls-re-attempt-automated).
Wired into `scripts/run-all.sh` as its own "AS ciba-mtls" leg.

CIBA §10.2 ping delivery mode got its own AS-side re-attempt too, once
`server.BackchannelNotifier`/`storage.BackchannelTokenDeliveryModePing`
existed — two extra clients on the same `conformance-as-ciba-mtls`
container, driven under `ciba-ping-plan.json`. Surfaced two more real
bugs: the interval throttle rejected a client's poll made immediately
after receiving a ping notification with `slow_down` (fixed by exempting
exactly that one poll per notification), and the outbound notifier
followed an HTTP redirect from the notification endpoint instead of
treating it as the final response. Confirmed live: the core
`fapi-ciba-id1` module plus all five ping-specific modules PASS. Full
breakdown in
[`server/oidf-config/README.md`](server/oidf-config/README.md#ciba-ping-planjson--ciba-102-ping-delivery-mode-automated).
Wired into `scripts/run-all.sh` as its own "AS ciba-ping" leg — no
RP-side counterpart, since `cmd/conformance-client` only ever plays a
poll-mode CIBA client.

`client`'s own CIBA support
(`BeginBackchannelAuthentication`/`PollBackchannelAuthentication`) was
genuinely attempted, live, against the RP-side
`fapi-ciba-id1-client-test-plan` (`cmd/conformance-client -profile=ciba`) —
unlike the AS side, its backchannel-authentication step doesn't share
the unconditional MTLS mandate, but its *token* endpoint does, for a
separately confirmed reason. Under DPoP: 3 of 22 modules genuinely PASS
(the ones that never reach token exchange); the rest FAIL for that one
uniform reason. Re-attempted live with `-mtls`
(`storage.SenderConstrainMTLS`) once `client` gained that support: the
token-endpoint MTLS wall is now fully resolved — every module reaches
real token exchange and correctly performs this client's own ID-token
validation against each negative-test perturbation (bad iss/aud/signature/alg,
expired, missing claims), with full suite-graded credit, not just a
correct driver-side detection. **Confirmed live: 22/22 PASS.** Wired
into `scripts/run-all.sh` as its own "RP ciba-mtls" leg. See
[`client/scripts/README.md`](client/scripts/README.md#ciba--profileciba)
for the full breakdown, including the four fixes (three driver-side,
one genuine `client`/`internal/token` gap) that took the `-mtls`
re-attempt from its first partial result to a clean 22/22 (the suite has
since added a module; the run for v0.50.0 passed all 23).

## RAR

Rich Authorization Requests (RFC 9396, `authorization_details`) is
implemented end-to-end across FAPIgo's three AS token-acquisition
grants — Authorization Code (browser-based; PAR is mandatory for it
under FAPI 2, not a distinct grant of its own), CIBA (backchannel,
also user-involved), and client_credentials (RFC 9396 §6,
machine-to-machine, no end user) — the same
`extension.RARDefinition`/`RARRegistry` types validated identically
across all three. The *entitlement* decision on top of that structural
validation is a `server.RARPolicy` in three independent roles:
`Dependencies.AuthorizationCodeRARPolicy` and `Dependencies.CIBARARPolicy` each gate
what a client may even request on their own grant, before it's ever
stored or shown to a resource owner (the resource owner's own approval
remains the primary check for both grants either way, and the two
fields are genuinely separate — an integrator can permit
`authorization_details` on Authorization Code while refusing it on
CIBA, or vice versa); `Dependencies.ClientCredentialsRARPolicy` is the
*only* entitlement check client_credentials ever gets, since that grant
has no resource owner at all (RFC 9396 §6's own "client's policy"
framing). None of the three fields' absence is permissive — an
unconfigured policy refuses any `authorization_details`, the same
stance an unconfigured `Config.RAR` itself takes (see ARCHITECTURE.md's
own RAR section for the full detail). The OIDF FAPI 2.0 Security
Profile and Message Signing plans have an `authorization_request_type=rar`
variant. The local AS `rar` plan sends a transaction approval object and
checks the token response. The library tests in `extension/rar_test.go`
and `server/rar_test.go` cover the other grants and validation paths
(narrowing-grant validation, full Authorization Code/CIBA/client_credentials
end-to-end flows, rejection of ungranted/over-scoped
`authorization_details`, every `RARPolicy` field's own rejection and
narrowing paths, and the Authorization Code and CIBA policies acting
independently of each other), and `cmd/conformance-as`'s own real-HTTP smoke tests
(`TestSmokeAuthorizationCodeFlowWithAuthorizationDetails`,
`TestSmokeCIBAFlowWithAuthorizationDetails`,
`TestSmokeClientCredentialsGrantFlowWithAuthorizationDetails`).

## OpenID Connect register profiles

The OIDF register's "...OpenID Connect" AS/RP profiles aren't a
separate plan this repo needs to add a leg for — they're earned as a
byproduct of the OIDC legs above. The
OIDC AS legs select `openid=openid_connect` and the OIDC RP legs select
`fapi_client_type=oidc` in `run-all.sh` (see
`main.go`'s `profiles` map for RP, the plan variant strings in
`run-all.sh` for AS); confirmed live via `GET /api/plan/{id}`'s own
`certificationProfileName` field against the baseline AS and RP plans:
`["FAPI2SP OP OpenID Connect", "FAPI2SP OP private key + DPoP"]` and
`["FAPI2SP RP OpenID Connect", "FAPI2SP RP private key + DPoP"]`
respectively. The AS `plain-oauth` leg also exercises the authorization-code grant
with `accounts offline_access`, PKCE, DPoP and the accounts resource.
Client credentials uses plain OAuth as described below.

## Client Credentials Grant

`server.RequestClientCredentialsToken` (RFC 6749 §4.4) — opt-in via
`Config.ClientCredentialsGrant` plus a per-client
`storage.RegisteredClientConfig.AllowsClientCredentialsGrant`, matching
the same two-layer gate CIBA already established — was run live against
all four FAPI2SP OP "Client Credentials Grant" register profiles
(MTLS+MTLS, MTLS+DPoP, private key+MTLS, private key+DPoP), reusing the
same four already-running `conformance-as-{baseline,mtls,client-auth-mtls,
client-auth-mtls-and-mtls}` containers rather than standing up new ones
— this grant has no PAR/authorize/redirect_uri/browser hop at all, so
nothing about container topology needed to change, only the token
endpoint's own `grant_type` dispatch. **Confirmed live: all four
clean, 0 failures/0 warnings** — as of the 2026-09-27 daily run,
private key+DPoP (`baseline`) 16 modules, private key+MTLS (`mtls`) 12,
MTLS+DPoP (`client-auth-mtls`) 10, and MTLS+MTLS
(`client-auth-mtls-and-mtls`) 6. Also
supports Rich Authorization Requests (RFC 9396 §6) when both
`Config.RAR` and `Dependencies.ClientCredentialsRARPolicy` are
configured — see the [RAR](#rar) section above. `cmd/conformance-as`'s
own policy (`sampleRARPolicy`, `rar.go` — also reused for the
Authorization Code and CIBA grants' own
`Dependencies.AuthorizationCodeRARPolicy`/`CIBARARPolicy`) grants
everything requested, the same stand-in-for-a-real-consent-UI role
`approvedAuthorizationDetails` already plays for those two grants.
Since no client-credentials leg selects the suite's `authorization_request_type=rar`
variant, this is verified by
`server/client_credentials_test.go` and
`TestSmokeClientCredentialsGrantFlowWithAuthorizationDetails`, not the
live suite.

One real, previously-undocumented finding: the OIDF suite's
`fapi2-security-profile-final-test-plan` requires the `openid` variant
to be set to `plain_oauth`, not `openid_connect`, for
`fapi_profile=fapi_client_credentials_grant` — under `openid_connect`,
`happy-flow` fails outright expecting an `id_token` no grant with no end
user can ever produce; under `plain_oauth`, requesting the `openid`
*scope* is itself forbidden ("openid scope cannot be used with
PLAIN_OAUTH"). That collided with this binary's existing `/userinfo`
endpoint, which requires the `openid` scope per its own real OIDC
contract — client_credentials tokens here are registered for `accounts`
scope only, so every resource-calling module got `403
insufficient_scope`. Fixed by giving `cmd/conformance-as` a second,
genuinely non-OIDC protected-resource endpoint, `/accounts`
(`accountsHandler`, `resource.go`) — the client_credentials plans'
`resource.resourceUrl` points there, as the later `plain-oauth` plan's
does; every OIDC profile still uses `/userinfo`.

Also required each combo's plan to register two clients, not one:
`GetStaticClient2Configuration` interrupts every module outright
("Definition for client2 not present in supplied configuration")
regardless of `fapi_profile` — client1 alone is ever actually used to
request a token (it is PS256/RSA for the `private_key_jwt` combos,
matching the same RS256-negative-test-un-skip reasoning `ciba-mtls`
already established); client2, plain ES256, is structural-only. Full
breakdown in
[`server/oidf-config/README.md`](server/oidf-config/README.md#client-credentials-grant).
Wired into `scripts/run-all.sh` as its own four
"AS {baseline,mtls,client-auth-mtls,client-auth-mtls-and-mtls}
-client-credentials" legs. No RP-side counterpart: this grant has no
authorization request for `client` to drive at all — a client_credentials
caller is, structurally, closer to `cmd/conformance-as`'s own role in
this exchange than to `client`'s.

## Access-token format coverage

`cmd/conformance-as` supports both of `server`'s access-token formats
via a runtime `-access-token-format=jwt|opaque` flag (see
`server/docker-compose.yml`'s `ACCESS_TOKEN_FORMAT` env var for a
manual one-off run against either), but `scripts/run-all.sh` only runs
the live suite under the default, `jwt`. An earlier version of this
script looped the AS legs over both formats on every run; that was
dropped once `resource.AccessTokenResolver`'s contract was tightened
(see PR #62) so DPoP binding, ordinary expiry, and revocation are
enforced exactly once, uniformly, in `resource.Verify()` itself rather
than by each format's own implementation — the two formats can no
longer disagree on those checks by construction, so duplicating the
full live suite per format stopped pulling its weight against the
doubled runtime. `OpaqueAccessTokens`' own format-specific behavior
(issuance, storage lookup) is still covered continuously by
`server`/`resource`'s own unit and integration tests and by
`cmd/conformance-as`'s smoke test (`smoke_test.go`), which runs its
authorization-code-flow case under both formats on every `go test`.
