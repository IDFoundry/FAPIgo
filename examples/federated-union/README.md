# Federated union demo

Three fictional countries — **Northland**, **Southport** and
**Eastmark** — each run their own identity federation, then join the
**Meridian Union**, an [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html)
trust anchor above them. A service in one country can then accept a
citizen of another: neither registers with the other beforehand, and the
Union's rules apply on top of each country's own.

Everything runs in one process, on your machine, each entity at its own
`*.localhost` host.

> This is a demo. Every store is in memory, every protocol key is
> generated at startup, and the countries, schemes and people are made up. That
> includes the identity providers' pairwise subject keys, so a citizen's
> subs change each run; a real provider keeps them wrapped by a KMS,
> since changing them changes every sub.

This is a separate Go module. It builds against this checkout of the
library (`replace` in `go.mod`), and the release tooling ignores it.

## Running it

```sh
cd examples/federated-union
go run ./cmd/federated-union -open
```

`-open` starts Chrome (or Chromium; `-chrome` gives its path) on
**https://console.localhost:8643/**, in a separate profile under
`.union-state/chrome-profile` that accepts the demo's certificate — only
that one, identified by its key — without a warning. Use that window for
the whole demo, and only for it: Chrome accepts that key for *any* host
in this profile, and the key sits in `.union-state/`. Chrome shows a
banner about an unsupported command-line flag; that's expected. Ctrl-C
stops the demo.

### Other browsers

Every page is served over HTTPS with one certificate from the demo's own
CA. The CA can only vouch for `*.localhost` (an X.509 name constraint),
never a real site or an IP address, and it's kept in `.union-state/`, so
this is once, not every run. The startup banner prints the command for
your system:

| | Trust | Remove |
|---|---|---|
| macOS (Chrome, Safari) | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db .union-state/ca.pem` | `security delete-certificate -c "Meridian Union demo CA"` |
| Linux (Chrome) | `certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n "Meridian Union demo CA" -i .union-state/ca.pem` | `certutil -d sql:$HOME/.pki/nssdb -D -n "Meridian Union demo CA"` |
| Windows | `certutil -user -addstore Root .union-state\ca.pem` | `certutil -user -delstore Root "Meridian Union demo CA"` |
| Firefox | Settings → Privacy & Security → View Certificates → Authorities → Import | Same list → Delete |

Or accept the warning on each host the first time you reach it. The
certificate is reused across runs, but a sign-in visits several hosts.
`*.localhost` names resolve to your own machine in Chrome and Firefox
with no setup.

`-reset` deletes `.union-state/` and issues a new CA; remove the old one
from your trust store if you'd trusted it. `-state` moves the directory,
and `-port` changes the port.

Everything else (keys, registrations, sign-ins) is in memory and starts
fresh each run.

## Who's who

```
                      Meridian Union (trust anchor)
          ┌─────────────────────┼─────────────────────┐
  Northland authority    Southport authority    Eastmark authority      national authorities
     │         │            │         │            │         │
  NorthID  Accreditation  SouthID  Accreditation  EastID  Accreditation    identity providers
           Office                  Office                 Office           + accreditation bodies
                         Southport              Eastmark
                         Savings Bank           Telecom                    services
```

| Host | Entity |
|---|---|
| `console.localhost` | The Union's console: members, scenes, Trust Chain inspector, federation traffic |
| `union.localhost` | Meridian Union — the trust anchor |
| `ta.<country>.localhost` | Each country's federation authority |
| `accreditation.<country>.localhost` | Each country's accreditation office, which issues level-of-assurance Trust Marks |
| `id.<country>.localhost` | Each country's identity provider: NorthID, SouthID, EastID |
| `bank.southport.localhost` | Southport Savings Bank |
| `telco.eastmark.localhost` | Eastmark Telecom |
| `bank.northland.localhost` | An impostor, used by one scene |

Services trust the Union and their own country's authority. Identity
providers do too, and register services they've never seen automatically
(OpenID Federation 1.0 §12.1).

## What to try

The console's **Start here** panel walks through all of this in order,
with a button for each scene. While any scene is on, every page says so
and offers to turn them all off.

**1. Cross-border sign-in with no onboarding.** Open Southport Savings
Bank and sign in with **EastID**. The bank finds EastID by resolving its
Trust Chain (EastID → Eastmark authority → Meridian Union); EastID
registers the bank the same way when its request arrives. Neither was
told about the other.

**2. Union rules on top of national rules.** In the console, open the
bank's **trust chain**. The bank declares three grant types; the Union's
metadata policy allows two, and Southport's adds that services must
publish a contact. Compare "as the entity declares it" with "after every
superior's policy".

**3. Recognised assurance.** Each identity provider carries a
level-of-assurance Trust Mark from its country's accreditation office.
The Union lists exactly those offices as accredited issuers, and
services only accept providers whose mark checks out.

**4. Data minimisation.** The bank asks for name, date of birth,
nationality and address. On EastID's consent page, untick the address:
only what's ticked leaves EastID, and the bank's page shows the address
as not shared.

**5. A different sub at each service.** Sign in with EastID as the same
citizen at the bank and then at Eastmark Telecom. Each service asks for
pairwise subs in its metadata (`subject_type: pairwise`), so EastID
gives each its own sub for that citizen ([OpenID Connect Core
§8.1](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg)):
the two services can't link the citizen by sub. The console's
**Pairwise subjects** panel shows both side by side. A federation
service's sector is its own Entity Identifier's host, which its Trust
Chain vouches for. Pairwise subs hide only the sub: two services that
are both given the citizen's name can still link them by it.

**6. A stronger algorithm for one service.** Eastmark's banking rules
have ID tokens for a bank signed with ES512 (ECDSA on P-521), so EastID
holds Southport Savings Bank to it. The bank lists ES256 and ES512 in
its metadata (`id_token_signing_alg_values_supported`, from [OpenID
Connect RP Metadata Choices 1.0](https://openid.net/specs/openid-connect-rp-metadata-choices-1_0.html)),
so EastID registers it with ES512. Eastmark Telecom lists none and gets
EastID's first choice, ES256, as the bank does from NorthID and SouthID,
which sign with ES256 alone. Sign in with EastID at both services: each
welcome page names the algorithm its ID token was signed with, and the
console's **Automatic registrations** panel shows what each identity
provider registered each service with. A service isn't told which of
its listed algorithms it got, so the bank accepts both from every
provider.

Then the console's scenes:

| Scene | What happens | What stops it |
|---|---|---|
| **EastID forges its assurance mark** | EastID publishes a level-of-assurance mark it signed itself | The signature verifies — EastID is a federation member — but the Union doesn't accredit EastID to issue that mark, so services refuse EastID |
| **Suspend Eastmark** | The Union stops vouching for Eastmark's authority | Cross-border sign-ins with EastID fail; Eastmark Telecom, which also trusts Eastmark's authority directly, keeps working |
| **Eastmark's authority is compromised** | Eastmark's authority vouches for an impostor claiming a Northland host | The Union's naming constraints confine Eastmark to `*.eastmark.localhost`: the impostor resolves through Eastmark alone, but not through the Union. That protects only parties relying on the Union: EastID, which trusts Eastmark's authority directly, would still accept the impostor |
| **Eastmark Telecom claims the bank's sector** | The telecom publishes the bank's redirect URI as its own, hoping to be given the bank's pairwise subs and link its customers to the bank's | Identity providers refuse to register a pairwise federation service whose redirect URIs aren't all on its own Entity Identifier's host; sign-ins at the telecom fail with `invalid_client` |
| **The bank stops accepting ES512** | A new release of the bank's service drops ES512 from the ID token algorithms it accepts and lists | The bank's metadata can narrow what EastID holds it to, never widen it: EastID refuses to register the bank rather than fall back to ES256, so its sign-ins with EastID fail with `invalid_client`, and the console shows why. NorthID and SouthID, which hold the bank to nothing, keep registering it with ES256 |

Identity providers cache a service's registration for 10 seconds, and
remember a registration that failed for 10 seconds too (FAPIgo's
default, so repeated requests can't each trigger a fresh resolution),
so a scene can take that long to affect a sign-in, or to stop
affecting one once it's turned off.
Everything else here resolves Trust Chains afresh, which is why
suspension is near-instant. In a real federation, a Subordinate
Statement stays valid until it expires (24 hours in this demo), so a
party that cached it keeps trusting a suspended authority until then.

The console's **Recent federation traffic** shows every request one
entity made to another: each Entity Configuration, Subordinate Statement
and key set fetched to build a Trust Chain.

## How it's built

Everything here uses FAPIgo's public API only.

| Piece | FAPIgo |
|---|---|
| Union and national authorities | `federation.SelfIssuer` (with `TrustMarkIssuers`), `federation.SubordinateIssuer` with `MetadataPolicy` and `Constraints` |
| Accreditation offices | `federation.TrustMarkIssuer` |
| Identity providers | `server.Server` with `Config.AutomaticRegistration` and `Config.Federation`; EastID's `AutomaticRegistration.EntityRequirements` holding the bank to ES512 ID tokens, with an ES512 key beside its ES256 one in `Config.Algorithms.IDToken` and `Config.ExtensionAlgorithms` set; `AutomaticRegistration.OnRegistered` and `OnResolutionFailure` feeding the console; pairwise subs by default (`Config.Subjects`, `pairwise.NewReversible`), which also offers federation services pairwise subs alone; `Server.EntityConfiguration` publishing the Trust Mark and the subject types federation services are offered; `GrantedAuthorization.ApprovedIdentityClaims` from the consent page; the pending sign-in's interaction handle kept in an encrypted cookie (`server/interactioncookie` with `Options.Lookup`) rather than in the process, as a provider running several instances would, and the request read back from the provider's store with `Server.LookupInteraction` (`Dependencies.InteractionLookup`) |
| Services | `federation.OpenIDRelyingPartyMetadata.SubjectType` asking for pairwise subs, `IDTokenSigningAlgValuesSupported` listing the ID token algorithms the bank accepts, which its client accepts too (`client.Algorithms.IDTokenAlgorithms`), `client.DiscoverViaFederation`, `client.NewFromDiscovery`, `BeginAuthorizationRequest.Claims`, `Resolver.VerifyTrustMark` with `RequireFederationAccreditation` |
| Sign-in | PAR with a signed request object, PKCE, DPoP-bound tokens, and the session cookie binding (`client/sessioncookie`, carrying the identity provider too) |

The code:

- [`union/world.go`](union/world.go) — the countries, the Union and its policy, the scenes.
- [`union/idp.go`](union/idp.go) — the identity providers, whose pending sign-ins travel in an `interactioncookie.Cookie`, and their pairwise subs.
- [`union/rp.go`](union/rp.go) — the services.
- [`union/console.go`](union/console.go) — the console.
- [`../internal/demokit`](../internal/demokit/net.go) — one listener serving every host, the certificate, and the Chrome window; shared with the other example demos.
- [`union/e2e_test.go`](union/e2e_test.go) — every scene, driven end to end.

## What's simplified

- The identity providers and the services run under
  `AssuranceDevelopment`, so the identity providers aren't FAPI 2.0
  conformant, though their metadata looks the same as a production
  server's. Under `AssuranceProduction`, `server.New` refuses each
  identity provider: it names no `Config.Deployment` and has no audit
  sink, its in-memory stores, generated signing keys and
  `keys/ephemeral` client key source don't declare
  `storage.StoreAssurance`, `keys.KeyCustodyAssurance` or
  `keys.KeySourceAssurance`, its pairwise keys don't declare durable
  custody, and its federation fetcher allows loopback addresses.
  `client.NewFromDiscovery` refuses each identity provider's
  `*.localhost` issuer first, and then each service's in-memory sessions
  and generated keys, and the demo's HTTP client and issuer key fetcher,
  which allow loopback addresses. Work through the [production
  checklist](../../docs/PRODUCTION_CHECKLIST.md) before copying this
  wiring.

## Not shown

- Explicit registration (§12.2) — FAPIgo implements automatic registration only.
- Key rollover through the Federation Historical Keys endpoint
  (`federation.HistoricalKeysIssuer` and `Resolver.FetchHistoricalKeys`;
  see the [federation guide](../../docs/guides/openid-federation.md)).
- Trust Mark status queries.
