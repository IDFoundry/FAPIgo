# Compatibility

This is what FAPIgo will keep stable from v1.0.0. It isn't in force
yet: until then a `v0.x.0` release may change anything, and
[UPGRADING.md](UPGRADING.md) says what to do about each change.

It covers the root module, `go.idfoundry.dev/fapigo`. `sqlstore` has
versions of its own, [below](#sqlstore).

## What a v1 release keeps

- **The Go API.** Code that compiles against v1.x compiles against every
  later v1 release. A change that would break it needs v2, which has an
  import path of its own.
- **What is sent.** An authorization server, its clients and its
  resource servers on different v1 releases work together, for the
  specifications the [README](README.md#relevant-specifications) lists.
- **What is stored.** A v1 release reads the records earlier v1 releases
  stored. Instances on two successive minor releases can share a store
  while you upgrade, without stopping or draining it. If a record needs a
  new format, one minor release reads it before a later one writes it.
  [Stored records](#stored-records) has the detail.
- **Errors.** Exported error values and types, and the codes they carry,
  keep their meaning.
- **Pairwise subjects.** An end user keeps the `sub` a client knows them
  by. In every v1 release `pairwise.NewReversible` and `pairwise.NewHMAC`,
  and their `With` forms, derive the same identifier from the same
  issuer, sector, subject and keys, and `pairwise.NewMapping` returns the
  one it stored. A deriver that maps identifiers back does so for those
  an earlier v1 release issued.

A v1 minor release may add to the API: packages, functions, methods,
struct fields and optional interfaces. Three habits keep your code
building when it does:

- Name the fields in struct literals (`server.Config{Issuer: …}`), so
  that a new field doesn't break them.
- Give a `switch` over a set of constants, such as an error code or an
  audit event type, a `default`. A set may gain a value.
- Give a `switch` over a result with several variants, such as
  `server.AuthorizationAction`, a `default` too. One may gain a variant
  where its documentation says so.

No method is added to an interface you may implement. A store, a key
source or a hook gains a capability through a new optional interface,
and one that doesn't implement it keeps working as it did.

Something marked `Deprecated` keeps working for the rest of v1.

## Stricter production checks

`AssuranceProduction` refuses configurations, clients and requests that
aren't safe to accept. Once v1 is out, a change that refuses something a
v1 release accepted follows this rule:

- **It ships in a minor or patch release only if it fixes a vulnerability
  or a violation of a specification.** UPGRADING.md has an entry saying
  what is now refused and what to do.
- **Any other new check is opt-in,** as a configuration field, say. It can
  become the default in the next major version.

## Stored records

A store keeps each record as FAPIgo hands it over: what it is found by,
the client it belongs to, when it expires, and a payload that carries
its own version.

- **Every unexpired record is read.** Refresh tokens and grants live for
  months, and revocations and pairwise subjects for longer, so within v1
  there is no release after which an earlier one's records stop being
  read.
- **What a record is found by doesn't change.** The digest of a token, a
  code or a handle, a grant's or a subject's key, a revocation's key, a
  replay namespace and a client's sector are each computed the same way
  by every v1 release.
- **A new format is read before it is written.** If a record needs a new
  format, or a member an earlier release mustn't ignore, one minor
  release reads it and a later one first writes it. So instances one
  minor release apart can share a store, and you can go back one minor
  release. To move several minor releases at once while instances share
  a store, go by way of the releases UPGRADING.md names.
- **The same holds for FAPIgo's own tokens.** If an access token needs
  something new that a resource server must understand, one minor
  release accepts it before a later one issues it. Keep resource servers
  no more than one minor release behind their authorization server.
- **In a store of your own, the payload is opaque.** Keep it and return
  it byte for byte. Its contents aren't part of the API.

## Security fixes

Security fixes go into the latest release only, as they do now
([SECURITY.md](SECURITY.md)). Earlier releases aren't patched. Within v1
the latest release is a compatible upgrade from any other, so taking a
fix means updating the version you require. A fix may tighten a
[production check](#stricter-production-checks) under the conditions
above. A fix that breaks a covered Go signature requires v2 and its own
import path. Once a v2 is out, v1 gets no more fixes.

## What isn't covered

- **What follows a draft.** OAuth 2.0 Attestation-Based Client
  Authentication is an IETF draft, and FAPI-CIBA an Implementer's Draft.
  FAPIgo follows the versions the
  [README](README.md#exclusions-and-deliberate-deviations) names. The Go
  API for them is covered. Behaviour may follow a newer draft, or the
  final text.
- **What the packages for tests check.** `fapitest`'s Go API is covered,
  and so are the signatures of the contract test suites
  (`Test…Contract`). What they check is not: a new check can fail a
  test, or a store, that passed before.
- **`serverconformance`.** It exists for binaries that are run against
  the OpenID Foundation's conformance suite, and may change in any minor
  release, with an entry in UPGRADING.md.
- **Text for people.** The wording of errors and log lines can change.
  Compare errors with `errors.Is` and `errors.As`, or by their code.
- **`internal`, `cmd`, `conformance`, `interop` and `examples`.**
- **The Go version.** A minor release may require a newer Go release, to
  take its security fixes, for example.

## sqlstore

`go.idfoundry.dev/fapigo/sqlstore` has versions of its own, and stays at
v0 when the root module reaches v1: a release may change its API or its
tables. UPGRADING.md has a section for each release that does, and its
[README](sqlstore/README.md) says how its `go.mod` chooses the FAPIgo
release it is built against.
