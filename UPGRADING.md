# Upgrading

This page covers every breaking change from v0.30.0 onward; from
v0.79.0, each tightened storage contract that a store of your own
must now meet; from v0.81.0, each fix that can refuse something
a deployment relies on; and, from v0.105.0, each default that accepts
more than it did where the parts of a deployment have to agree on it:
who each one affects and what to change.
Releases with none of these aren't listed. [CHANGELOG.md](CHANGELOG.md)
has the full history.

`New` fails at startup when a new requirement isn't met, and the error
names the missing field, so a skipped step can't slip through to
runtime. Where it can't — a requirement on stored data, such as a
client's registration — the section says so, and what the failure looks
like. If you're several versions behind, work through the sections
from oldest to newest.

Most production-assurance changes only affect `Config.Assurance =
AssuranceProduction`. A development-assurance setup built on `memstore`
and `keys/ephemeral` needs only the steps not marked *production only*.

## v1.0.0

### The library is stable from here

**Affects:** nothing in your code. v1.0.0 is the code of v0.106.0: what
builds against v0.106.0 builds against v1.0.0, and what it sends and
stores is the same. Coming from an earlier release, follow the sections
below, up to v0.106.0's, first.

**What changes:** what later releases may do. From v1.0.0
[COMPATIBILITY.md](COMPATIBILITY.md) applies: every v1 release keeps the
Go API, what is sent and what is stored. This page still gains a section
where that policy promises one, such as a fix that refuses something a
deployment relies on, or a change to `serverconformance`.

`sqlstore` stays v0, with versions of its own, and its sections continue
below.

## v0.106.0

### Withdrawing one listed grant acts on that grant alone (server, storage)

**Affects:** code that calls `Server.RevokeListedGrant`, and a
`storage.GrantRegistry` of your own. `ListGrants` and
`RevokeSubjectGrants` are unchanged, and `memstore` and `sqlstore` need
nothing.

**Why:** `RevokeListedGrant` listed every one of the subject's registry
entries to find the one its ID names, decoded each record and checked
each grant's revocation, and then cleaned up the others that were
already revoked. One withdrawal cost as much as the subject had grants,
and an ID naming no entry could report another entry's read or cleanup
failure.

**What changes:**

- `RevokeListedGrant` asks the registry for the entry by subject and
  key, and acts on it alone. A live grant is withdrawn as before. One
  already revoked has its refresh token revoked and its entry removed,
  and the answer is `server.ErrGrantNotListed`. A failure to read or
  clean up that entry is reported.
- It no longer revokes the refresh tokens, or removes the entries, of
  the subject's other grants revoked another way (`RevokeGrant`,
  `RevokeToken`, or the reuse of an authorization code), and no longer
  reports their failures. `RevokeSubjectGrants` still does both.
- An ID that names no entry answers `server.ErrGrantNotListed` whatever
  state the subject's other entries are in. One that hasn't the form of
  a `ListedGrant.ID` (43 base64url characters), an empty one included,
  is answered the same without the registry being asked.

**What to change:**

- **Retries.** Keep the subject and listed ID of a withdrawal that
  failed, and retry with the same pair. It finishes the job from
  wherever it stopped, and answers `ErrGrantNotListed` once nothing is
  left, which a caller can treat as done.
- **Cleanup of grants revoked another way.** `ListGrants` doesn't list
  a revoked grant, so there is no ID to pass for one unless your
  application kept it from an earlier listing. If you relied on later
  `RevokeListedGrant` calls to end such a grant's refresh token, that
  now happens only in `RevokeSubjectGrants`, which also withdraws every
  grant the subject has. It matters with a `GrantStore` that isn't a
  `storage.GrantRefreshTokenRevoker`, and after a `RevokeGrant` that
  failed part way. The token is refused all the while the grant's
  revocation record lasts (see `RevokeGrant`), so what is left undone
  is the cleanup for a refresh token lifetime longer than the record.
- **A `storage.GrantRegistry` of your own.** `ListGrants` with
  `GrantListing.Key` set must return the entry whole, with its `Record`,
  `ClientID` and `ExpiresAt` as recorded, as a listing without `Key`
  does. `Key` was documented as asking only whether the entry is
  listed, and a registry that answers with the key alone now fails
  every `RevokeListedGrant` with an entry it can't read.
  `storagetest.TestGrantRegistryContract` checks it. A registry that
  ignores `Key` and returns all of the subject's entries still works,
  and still reads them all: the server sets the others aside before
  decoding anything. To read one row, find the entry by `Key` and
  `SubjectKey` together.

## v0.105.0

### `Ed25519` is accepted wherever a default accepted `EdDSA`

**Affects:** nothing that worked before. Read on if your authorization
server and resource servers are upgraded separately, or if you rely on
the defaults accepting exactly ES256, PS256 and EdDSA.

**Why:** `Ed25519` is RFC 9864's name for the signature FAPI 2.0 calls
`EdDSA`, made with the same key. RFC 9864 deprecates the older name, and
some client libraries sign under the new one only. FAPIgo accepted it
only where a list named it, so a server built from
`server.RecommendedAlgorithms()` refused such a client's assertions
with `invalid_client`.

**What changes:**

- `server.RecommendedAlgorithmSet()` is ES256, PS256, EdDSA and
  Ed25519, and so are the `ClientAssertion` and `RequestObject` lists of
  `server.RecommendedAlgorithms()`.
- A list left empty means the same four: `Algorithms.DPoPProof` in
  `server.Config`, `DPoPProofAlgorithms` in `resource.Config` and in
  `server.TokenRequestDPoPConfig`, `Algorithms` in `federation.Config`,
  and `FederationAlgorithms` in `server.AutomaticRegistrationConfig`.
- The server's metadata and a resource server's DPoP challenges list
  `Ed25519` where those lists apply.

A client still signs under the one name its registration gives it, and
a list that names its algorithms means what it did.

**What to change:** usually nothing.

- **Resource servers upgraded after the authorization server.** An
  authorization server on v0.105.0 accepts a DPoP proof named `Ed25519`,
  and a resource server built with an earlier release refuses it, so a
  client signing its proofs that way would be issued a token it can't
  use. Upgrade the resource servers first, or set the authorization
  server's `Algorithms.DPoPProof` to
  `server.AlgorithmSet{fapi.ES256, fapi.PS256, fapi.EdDSA}` until they
  are. The same holds for a resource server that isn't FAPIgo's and
  doesn't accept the name.
- **To keep the earlier lists,** name them: those three algorithms for
  `ClientAssertion`, `RequestObject` and `DPoPProof`, and for
  `resource.Config.DPoPProofAlgorithms` and
  `federation.Config.Algorithms`.

## sqlstore v0.19.0

### `DB.BatchingGrants` is removed, and two capabilities are no longer declared (sqlstore)

**Affects:** code that wires `db.BatchingGrants()`, and code that reads
`SerializableRedemption` or `EncryptedAtRest` from a `sqlstore` store's
`Capabilities()`. Stores wired into `server.Dependencies` any other way
need nothing, and there is no migration.

**Why:** v0.18.0 deprecated `BatchingGrants`, once `db.Grants()`
recorded a code's tokens in one statement itself. FAPIgo v0.103.0
deprecated the two `storage.Capabilities` fields, which nothing reads,
and [v0.104.0](#v01040) removes them, so a `sqlstore` that set them
wouldn't build with it.

**What fails:** the build, where `BatchingGrants` is called. A store's
`Capabilities()` no longer sets the two fields: on SQLite it was
`SerializableRedemption`, and with a `Sealer` `EncryptedAtRest`.

**What to change:** wire `db.Grants()`, which is what `BatchingGrants`
returned.

```go
// Before
deps.Grants = db.BatchingGrants()
// After
deps.Grants = db.Grants()
```

v0.19.0 still requires FAPIgo v0.103.0, and it builds with v0.104.0,
which v0.18 doesn't: take the two together.

## v0.104.0

### Automatic client registration is configured through `server` only (federation)

**Affects:** code that builds automatic registration itself, with
`federation.NewAutomaticClientRepository`,
`federation.NewAutomaticClientKeySource` or
`federation.NewAutomaticClientEncryptionKeySource`: to put it in front of
`server.Dependencies.Clients` by hand, or for an authorization server
not built on `server`. A server that turns it on with
`server.Config.AutomaticRegistration` changes nothing.

**Why:** `federation` exported the whole mechanism: the repository, its
two key sources, and a configuration of 24 fields, 12 of which
`server.New` filled from the server's own algorithms and limits. A v1
release would have frozen all of it, and two configurations of one name
(`federation.AutomaticRegistrationConfig` and
`server.AutomaticRegistrationConfig`) with it, where every new algorithm
family adds a field to both.

**What changes:** these leave `federation`'s API, for a package inside
the module:

- `AutomaticClientRepository` and `NewAutomaticClientRepository`
- `AutomaticClientKeySource` and `NewAutomaticClientKeySource`
- `AutomaticClientEncryptionKeySource` and
  `NewAutomaticClientEncryptionKeySource`
- `AutomaticRegistrationConfig` and `AutomaticRegistrationDependencies`
- `DefaultFailureCacheAge` (10 seconds), `DefaultMaxConcurrentResolutions`
  (128) and `ErrTooManyResolutions`

`federation.EntityRequirements`, `RegisteredAlgorithms` and
`AlgorithmChoice`, which `server.AutomaticRegistrationConfig` names,
stay, as does `OpenIDRelyingPartyMetadata`. What automatic registration
does is unchanged, and is now documented on
`server.AutomaticRegistrationConfig`. A resolution refused under
`MaxConcurrentResolutions` still wraps `storage.ErrStoreUnavailable`.

**What fails:** the build, where one of the names is used.

**What to change:** configure it on the server, and pass the server the
statically registered clients and their keys, which it wraps itself.
The fields have the same names.

```go
// Before
repo, err := federation.NewAutomaticClientRepository(federation.AutomaticRegistrationConfig{
	AllowedScopes: []string{"openid"},
	MaxCacheAge:   time.Hour,
	// ...and the server's algorithms, repeated
}, federation.AutomaticRegistrationDependencies{Clients: clients, Resolver: resolver, HTTP: fetcher, Clock: clock})
clientKeys, err := federation.NewAutomaticClientKeySource(staticKeys, repo)
srv, err := server.New(cfg, server.Dependencies{Clients: repo, ClientKeys: clientKeys /* ... */})

// After
cfg.AutomaticRegistration = server.AutomaticRegistrationConfig{
	TrustAnchors:         anchors,
	AllowedScopes:        []string{"openid"},
	MaxCacheAge:          time.Hour,
	MaxPathLength:        5,
	MaxAuthorityHints:    5,
	MaxStatementLifetime: 24 * time.Hour,
}
srv, err := server.New(cfg, server.Dependencies{Clients: clients, ClientKeys: staticKeys, FederationHTTP: fetcher /* ... */})
```

The Trust Anchors are then fixed when the server is built: to change
them, build a new `Server`. A `Metadata.ClientRegistrationTypesSupported`
you set by hand is set for you. There is no replacement for an
authorization server that isn't built on `server`.

### The federation issuers sign with a `keys.KeyManager` (federation)

**Affects:** code that builds a `federation.SelfIssuer`,
`SubordinateIssuer`, `TrustMarkIssuer`, `ResolveIssuer` or
`HistoricalKeysIssuer` itself. `Server.EntityConfiguration`,
`Server.HistoricalKeys` and `Client.EntityConfiguration` need nothing:
they already signed with the server's or client's own key manager.

**Why:** each issuer was given a signer, its algorithm and its key ID as
three separate values, and `SelfIssuer` and `HistoricalKeysIssuer` a JWK
Set as raw JSON beside them. Nothing tied the four together: an Entity
Configuration could publish a `jwks` its own signature didn't verify
against, or name a `kid` that wasn't the signing key's. And since the
values were fixed when the issuer was built, rotating the federation key
meant building every issuer again. The server and the client sign with a
`keys.KeyManager`, which answers for all of it; the issuers now do too.

**What fails:** the build: `Signer`, `Algorithm`, `KeyID` and `JWKS` are
no longer fields of the `...IssueDependencies` types.

**What to change:** give each issuer's dependencies one `Keys`, a
`keys.KeyManager` that holds the entity's federation key under
`keys.FederationEntitySigning`, and name the algorithm in the issuer's
config. `keys.NewKeyManagerFromSigners` makes a manager from the signer
you passed before. Give every issuer of one entity the same manager.

```go
// Before
deps := federation.SelfIssueDependencies{
	Signer: keys.HoldSigner(signer), Algorithm: fapi.ES256, KeyID: "fed-2026",
	JWKS: jwks, Clock: clock,
}
self, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: id, Lifetime: lifetime}, deps)
// After
federationKeys, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
	Purpose: keys.FederationEntitySigning, Algorithm: fapi.ES256,
	Signer: keys.HoldSigner(signer), KeyID: "fed-2026",
}})
// ...
self, err := federation.NewSelfIssuer(
	federation.SelfIssueConfig{EntityID: id, Lifetime: lifetime, Algorithm: fapi.ES256},
	federation.SelfIssueDependencies{Keys: federationKeys, Clock: clock},
)
```

The other four issuers change the same way: `Algorithm` moves to
`SubordinateIssueConfig`, `TrustMarkIssueConfig`, `ResolveIssueConfig`
and `HistoricalKeysIssueConfig`, and `Keys` replaces the rest.

What an issuer does with the manager:

- It asks for the current key each time it signs, and names that key's
  `kid` in the header. Rotate the key in the manager and the next
  statement uses it: no issuer is rebuilt.
- `SelfIssuer` publishes the keys the manager reports as the Entity
  Configuration's `jwks`, in place of the JWK Set you passed. A key you
  still publish through a rotation's overlap goes in
  `SignerSpec.Previous`, or comes from your own
  `keys.RotatingKeyManager`. Compare the `jwks` of an Entity
  Configuration issued after the upgrade with the one you published
  before: a superior that vouches for your keys has the earlier set.
- `HistoricalKeysIssuer` refuses a retired key the manager still signs
  with or publishes, in place of the optional `JWKS` it compared with.
  It asks at each `Response`, so a key becomes reportable as soon as the
  manager stops publishing it.
- A `SignContext` method on your signer still receives the context each
  issuing method is given, through the manager.

New refusals, each when a statement is issued:

- a key the manager reports with no `kid`;
- a signature the manager reports as made by a key other than the one it
  just reported, as during a rotation between the two calls: issue again;
- from `SelfIssuer`, published keys that leave out the signing key, or
  hold another key under its `kid`.

A JWK Set of your own could also publish a federation key of a second
algorithm beside the signing key's, as during a change of algorithm. An
Entity Configuration publishes the keys of its issuer's `Algorithm`; to
publish another algorithm's too, list it in
`SelfIssueConfig.AdditionalPublishedAlgorithms` (and in
`HistoricalKeysIssueConfig`'s, so that key isn't reported as retired),
or in `Config.Federation.AdditionalPublishedAlgorithms` on a server or
a client. The manager must hold a `keys.FederationEntitySigning` key of
each listed algorithm.

### `fapihttp`'s earlier names are removed (fapihttp)

**Affects:** code that still names `fapihttp.Client`, `fapihttp.Config`,
`fapihttp.New`, `fapihttp.NewClient` or `fapihttp.RecommendedConfig`.
v0.103.0 deprecated them: see "`fapihttp`'s fetcher and HTTP client are
named for what they are" under [v0.103.0](#v01030).

**What fails:** the build, where one of the names is used.

**What to change:** the name, as that section's table lists. Each was an
alias of its replacement, so nothing else changes.

| Removed | Use |
|---|---|
| `fapihttp.Client` | `fapihttp.Fetcher` |
| `fapihttp.Config` | `fapihttp.FetcherConfig` |
| `fapihttp.New` | `fapihttp.NewFetcher` |
| `fapihttp.RecommendedConfig` | `fapihttp.RecommendedFetcherConfig` |
| `fapihttp.NewClient` | `fapihttp.NewHTTPClient` |

`sqlstore` v0.18.0 names `fapihttp.Client`, so it doesn't build with
this release: take `sqlstore` v0.19.0 with it.

### The contract suites are only in their own packages (storage, keys, pairwise)

**Affects:** tests that still call `storage.TestGrantStoreContract` or
another of `storage`'s 15 `Test...Contract` functions,
`keys.TestClientKeySourceContract` or `pairwise.TestDeriverContract`.
v0.103.0 deprecated them: see "The contract test suites have packages of
their own" under [v0.103.0](#v01030).

**Why:** `storagetest`, `keystest` and `pairwisetest` now hold the
suites themselves, and the functions that ran them from `storage`,
`keys` and `pairwise` are removed. Those three packages no longer import
package `testing`, so neither does a program for importing them.

**What fails:** the build of a test that calls one of the removed
functions.

**What to change:** the import and the qualifier. Each suite has the
name and the parameters it had, and checks what it checked.

```go
// Before
storage.TestGrantStoreContract(t, func() storage.GrantStore { return newStore(t) })
// After
storagetest.TestGrantStoreContract(t, func() storage.GrantStore { return newStore(t) })
```

### `extension.RARSet` is removed (extension)

**Affects:** code that still builds an authorization detail with
`extension.RARSet`. v0.103.0 deprecated it: see "`extension.RARSet` is
`extension.RAREncode`" under [v0.103.0](#v01030).

**What fails:** the build, where `RARSet` is called.

**What to change:** the name. `RAREncode` takes the same parameters and
returns the same detail object.

```go
// Before
detail, err := extension.RARSet(PaymentType, payment)
// After
detail, err := extension.RAREncode(PaymentType, payment)
```

### Seven `storage` exports nothing read are removed (storage)

**Affects:** a store of your own that sets `SerializableRedemption` or
`EncryptedAtRest` in its `Capabilities`, and code that calls one of the
three `RegisteredClient` methods below. v0.103.0 deprecated all seven:
see "Seven `storage` exports nothing reads are deprecated" under
[v0.103.0](#v01030).

**What fails:** the build, where one is named.

| Removed | Instead |
|---|---|
| `Capabilities.SerializableRedemption`, `Capabilities.EncryptedAtRest` | Delete them from the declaration. Nothing read either, so what production assurance accepts is unchanged. |
| `BackchannelAuthenticationAlreadyRedeemedError.IssuedAccessTokenKey`, `.IssuedRefreshTokenHash` | Nothing: no store set them, and nothing read them. |
| `RegisteredClient.ClientAuthMethod()` | `AllowsClientAuthMethod(method)`, or `ClientAuthMethods()` for the list |
| `RegisteredClient.ClientAssertionAlgorithm()` | `AllowsClientAssertionAlgorithm(alg)`, or `ClientAssertionAlgorithms()` |
| `RegisteredClient.ExpectedCertificateThumbprint()` | `ExpectedCertificateThumbprints()` |

`RegisteredClientConfig` keeps its fields of those names: only the
methods that answered for the first of several values are gone.

```go
// Before
if client.ClientAuthMethod() == storage.ClientAuthMethodPrivateKeyJWT {
// After
if client.AllowsClientAuthMethod(storage.ClientAuthMethodPrivateKeyJWT) {
```

`sqlstore` v0.18.0 sets the two capabilities, so it doesn't build with
this release: take `sqlstore` v0.19.0 with it.

## sqlstore v0.18.0

### FAPIgo v0.103.0 is the minimum, and the stores follow its interfaces (sqlstore)

**Affects:** every project that uses `sqlstore`: upgrading it moves the
project to FAPIgo v0.103.0, so work through [v0.103.0](#v01030) below.
Beyond that, code that calls the methods below on a `sqlstore` store
itself, or wraps a store and overrides one. Stores wired into
`server.Dependencies` as they are need nothing else, and there is no
migration.

**Why:** FAPIgo v0.103.0 changes five `storage` methods, and a store
can implement only one version of each. v0.18.0 implements the new
ones, so it builds with v0.103.0 or later, and v0.17 with releases
before it.

| Before | Now |
|---|---|
| `GrantStore.RecordIssuedAccessToken`, `RecordIssuedRefreshToken` | `GrantStore.RecordIssuedTokens(ctx, storage.IssuedTokens)` |
| `GrantStore.RevokeRefreshToken(ctx, tokenHash)` | `RevokeRefreshToken(ctx, storage.RefreshTokenRevocation)` |
| `BackchannelAuthenticationStore.LookupBackchannelAuthentication(ctx, handleHash)` | `LookupBackchannelAuthentication(ctx, storage.LookupBackchannelAuthentication)` |
| `PairwiseSubjectStore.Lookup(ctx, issuer, sector, body)` | `Lookup(ctx, storage.PairwiseSubjectLookup)` |
| `PairwiseSubjectStore.ForgetSubject(ctx, issuer, subject)` | `ForgetSubject(ctx, storage.PairwiseSubjectErasure)` |

**What to change:** upgrade the two together.

```sh
go get go.idfoundry.dev/fapigo@v0.103.0 go.idfoundry.dev/fapigo/sqlstore@v0.18.0
```

`db.BatchingGrants()` is deprecated and returns `db.Grants()`, which
now records a code exchange's tokens in one statement itself. Wire
`db.Grants()`. `db.BatchingRevocation()` is unchanged.

A wrapper of your own that embeds `*sqlstore.GrantStore` and overrode
`RecordIssuedAccessToken` or `RecordIssuedRefreshToken` overrides
`RecordIssuedTokens` in their place: the server calls nothing else to
record a code's tokens.

## v0.103.0

### The client's error codes tell more outcomes apart (client)

**Affects:** code that branches on `(*client.Error).Code()`, or records
it in a metric or an alert.

**Why:** three codes each covered outcomes an application handles
differently, and after 1.0 splitting them would have changed what
`Code()` returns for errors that already had one.

- `ErrorInvalidResponse` was both a server's ordinary error response
  (`invalid_grant`) and a response that failed validation (a bad
  signature, a wrong issuer), which is a security signal.
- `ErrorInternal` was both a network failure and a local key or store
  failure.
- `ErrorInvalidRequest` was both bad input from your code and a
  callback whose session had expired or been used.

**What changes:**

| Outcome | Before | After |
|---|---|---|
| The server answered with an error response (`ServerResponse()` is set) | `ErrorInvalidResponse` | `ErrorServerResponse` |
| A response failed validation | `ErrorInvalidResponse` | `ErrorInvalidResponse` |
| The request got no answer: not sent, or its response not read | `ErrorInternal` | `ErrorTransport` |
| A key or store of this client's failed, or a request couldn't be built | `ErrorInternal` | `ErrorInternal` |
| A callback's session is unknown, expired, already used, or another client's | `ErrorInvalidRequest` | `ErrorInvalidSession` |
| The `SessionStore` couldn't be read (`storage.ErrStoreUnavailable`, or a context that ended) | `ErrorInvalidRequest` | `ErrorInternal` |
| A protected resource's response was over `Limits.MaxHTTPResponseBytes` | `ErrorInvalidResponse` | `ErrorResponseTooLarge` |
| A UserInfo response's body couldn't be read | `ErrorInvalidResponse` | `ErrorTransport` |

`ServerResponse()` is set exactly when the code is
`ErrorServerResponse`. The code is the first word of `Error()`'s text
after `client:`, so that text changes with it.

**What fails:** nothing at build. A branch on one of the three old
codes no longer runs for the outcomes that moved.

**What to change:** add the new codes where you handle the old ones.

```go
// Before
case client.ErrorInvalidResponse:
	if resp, ok := cerr.ServerResponse(); ok && resp.Code == "invalid_grant" {
		return signInAgain()
	}
	return alert(cerr)
case client.ErrorInternal:
	return retryLater() // or was it a key failure?
// After
case client.ErrorServerResponse:
	if resp, _ := cerr.ServerResponse(); resp.Code == "invalid_grant" {
		return signInAgain()
	}
	return refused(resp)
case client.ErrorInvalidResponse:
	return alert(cerr)
case client.ErrorTransport:
	return retryLater()
case client.ErrorInvalidSession:
	return signInAgain()
```

### `PublicClientConfig` and `ResourceClientConfig` name their fields as `Config` does (client)

**Affects:** code that builds a `client.PublicClient` or a
`client.NewResourceClient`: a wallet, typically.

**Why:** both configs spelled the same settings differently from
`client.Config`: `TokenEndpoint` where `Config` has `Endpoints.Token`,
`DPoPAlgorithm` where it has `Algorithms.DPoP`. Both were added this
month, and after 1.0 the two spellings would have stayed.

**What changes:**

| Before | After |
|---|---|
| `PublicClientConfig.TokenEndpoint` | `PublicClientConfig.Endpoints.Token` |
| `PublicClientConfig.RevocationEndpoint` | `PublicClientConfig.Endpoints.Revocation` |
| `PublicClientConfig.DPoPAlgorithm` | `PublicClientConfig.Algorithms.DPoP` |
| `ResourceClientConfig.DPoPAlgorithm` | `ResourceClientConfig.Algorithms.DPoP` |

`Endpoints` and `Algorithms` are `client.Config`'s types. Each
constructor reads only the fields above and ignores the rest, so the
`Endpoints` of a discovered server can be passed as they are. The
errors that name a field name it the new way.

**What fails:** the build.

**What to change:** nest the fields.

```go
// Before
client.PublicClientConfig{
	Issuer:        issuer,
	TokenEndpoint: tokenEndpoint,
	DPoPAlgorithm: fapi.ES256,
	// ...
}
// After
client.PublicClientConfig{
	Issuer:     issuer,
	Endpoints:  client.Endpoints{Token: tokenEndpoint},
	Algorithms: client.Algorithms{DPoP: fapi.ES256},
	// ...
}
```

### `ClientAttestationHeaders` returns an `http.Header` (client)

**Affects:** code that calls `Client.ClientAttestationHeaders`, to
authenticate by attestation on a request the client doesn't send
itself, or that declares an interface with its signature.

**Why:** it returned two bare strings, the attestation and its proof of
possession, and left the header names to the caller. The names come
from an IETF draft that has already changed between the two versions
this client is used with, and a later one may add a header. The Go API
is part of what 1.0 promises, so it now returns the headers themselves:
a renamed or added header changes what is in the result, not the
method.

**What fails:** the build.

**What to change:** copy the headers onto the request. Read one by its
name if you need its value.

```go
// Before
attestation, pop, err := c.ClientAttestationHeaders(ctx)
if err != nil {
	return err
}
req.Header.Set("OAuth-Client-Attestation", attestation)
req.Header.Set("OAuth-Client-Attestation-PoP", pop)
// After
headers, err := c.ClientAttestationHeaders(ctx)
if err != nil {
	return err
}
for name, values := range headers {
	req.Header[name] = values
}
```

### The federation issuers take a context (federation, server, client)

**Affects:** code that calls `SelfIssuer.EntityConfiguration`,
`SubordinateIssuer.SubordinateStatement`, `TrustMarkIssuer.TrustMark`,
`Delegation` or `StatusResponse`, `ResolveIssuer.Response`,
`HistoricalKeysIssuer.Response`, `Server.EntityConfiguration` or
`Client.EntityConfiguration`.

**Why:** the issuers took no context, so a federation signing key held
in an HSM or a KMS couldn't be cancelled or given a deadline.
`EntityConfiguration` took Trust Marks as trailing arguments on the
issuer and the server and not at all on the client, so a Relying Party
couldn't publish the Trust Marks issued about it. `ResolveIssuer.Response`
took two lists of strings side by side, which could be swapped.

**What fails:** the build.

**What to change:** pass the request's context first. Give
`EntityConfiguration` its metadata and Trust Marks in
`federation.EntityConfigurationParams`, and `ResolveIssuer.Response` its
arguments in `federation.ResolveResponseParams`.

```go
// Before
self.EntityConfiguration(metadata, marks...)
srv.EntityConfiguration(ctx, metadata, marks...)
rp.EntityConfiguration(ctx, metadata)
subordinates.SubordinateStatement(p)
issuer.TrustMark(p) // and Delegation, StatusResponse
resolves.Response(resolved, trustAnchors, entityTypes, verified)
historical.Response(retired)
// After
params := federation.EntityConfigurationParams{Metadata: metadata, TrustMarks: marks}
self.EntityConfiguration(ctx, params)
srv.EntityConfiguration(ctx, params)
rp.EntityConfiguration(ctx, params)
subordinates.SubordinateStatement(ctx, p)
issuer.TrustMark(ctx, p) // and Delegation, StatusResponse
resolves.Response(ctx, federation.ResolveResponseParams{
	Resolved: resolved, TrustAnchors: trustAnchors, EntityTypes: entityTypes, TrustMarks: verified,
})
historical.Response(ctx, retired)
```

The context reaches a signer that can use it. `crypto.Signer` has no
context, so give the signer you pass to `keys.HoldSigner` a `SignContext`
method as well (`keys.ContextSigner`): the issuers call it with the
context you gave them. A signer without one signs as before, and can't be
interrupted.

### Each federation endpoint's request has a type (federation)

**Affects:** a federation endpoint that reads its request with
`SubjectFromFetchRequest`, `SubordinateListingFiltersFromRequest`,
`TrustMarkRequestFromHTTP`, `TrustMarkFromStatusRequest`,
`TrustMarkListingFilters` or `ResolveRequestFromHTTP`, and a caller of
`Resolver.FetchHistoricalKeys`.

**Why:** the readers had five naming patterns between them, and three
returned their values loose, two or three strings and lists in a row,
which nothing could be added to. `FetchHistoricalKeys` took an endpoint
and an Entity Identifier, two strings, side by side. Each reader is now
`<Request>FromHTTP` and returns that request, as `server`'s are.

**What fails:** the build.

**What to change:** rename the call and read the fields.

| Before | After | Fields |
|---|---|---|
| `SubjectFromFetchRequest(r)`, on the package and on `SubordinateIssuer` | `SubordinateStatementRequestFromHTTP(r)` | `Subject` |
| `SubordinateListingFiltersFromRequest(r)` | `SubordinateListingFiltersFromHTTP(r)` | unchanged |
| `TrustMarkRequestFromHTTP(r)` | the same name | `TrustMarkType`, `Subject` |
| `TrustMarkFromStatusRequest(r)` | `TrustMarkStatusRequestFromHTTP(r)` | `TrustMark` |
| `TrustMarkListingFilters(r)` | `TrustMarkListingRequestFromHTTP(r)` | `TrustMarkType`, `Subject` |
| `ResolveRequestFromHTTP(r)` | `ResolveEndpointRequestFromHTTP(r)` | `Subject`, `TrustAnchors`, `EntityTypes` |

```go
// Before
subject, trustAnchors, entityTypes, err := federation.ResolveRequestFromHTTP(r)
claims, err := resolver.FetchHistoricalKeys(ctx, endpoint, entityID)
// After
req, err := federation.ResolveEndpointRequestFromHTTP(r) // req.Subject, req.TrustAnchors, req.EntityTypes
claims, err := resolver.FetchHistoricalKeys(ctx, federation.HistoricalKeysRequest{Endpoint: endpoint, EntityID: entityID})
```

`ResolveRequest` is still the request `Resolver.ResolveViaEndpoint`
sends. `FetchHistoricalKeys`' errors about its arguments now name
`HistoricalKeysRequest.Endpoint` and `HistoricalKeysRequest.EntityID`.

### `NewAutomaticClientRepository` takes its collaborators in a struct (federation)

**Affects:** code that builds a `federation.AutomaticClientRepository`
itself. A server that sets `Config.AutomaticRegistration` doesn't:
`server.New` builds its own.

**Why:** it was the package's only constructor that didn't take a config
and its dependencies, and its five arguments left no room for another
collaborator: a registration cache shared between instances, say.

**What fails:** the build.

**What to change:** the config comes first, and the rest go in
`federation.AutomaticRegistrationDependencies`.

```go
// Before
federation.NewAutomaticClientRepository(clients, resolver, fetcher, cfg, clock)
// After
federation.NewAutomaticClientRepository(cfg, federation.AutomaticRegistrationDependencies{
	Clients: clients, Resolver: resolver, HTTP: fetcher, Clock: clock,
})
```

An error for a missing one names its field,
`AutomaticRegistrationDependencies.Resolver` for instance.

### `ResolvedEntity` is opaque (federation)

**Affects:** code that reads the fields of a `federation.ResolvedEntity`,
or builds one.

**Why:** its documentation said never to pass one built by hand, but
every field was exported. `Resolver.VerifyTrustMark` took the subject's
Entity Identifier and Trust Anchor from it, so a hand-built one chose the
federation that judged the Trust Mark, and `ResolveIssuer.Response`
signed its metadata beside whatever Trust Chain it carried. Only
`Resolver.Resolve` and `client.DiscoveredMetadata.ResolvedEntity` return
one now, and nothing it returns reaches back into it.

**What fails:** the build.

**What to change:** call the method of the same name.

```go
// Before
resolved.EntityID
resolved.Metadata["openid_provider"]
// After
resolved.EntityID()
resolved.Metadata()["openid_provider"]
```

The methods are `EntityID`, `TrustAnchor`, `Chain`, `Metadata`,
`ExpiresAt`, `JWKS`, `TrustMarks`, `TrustMarkOwners`, `TrustMarkIssuers`
and `Tokens`. One that returns a slice, a map or a JSON value returns a
copy, so keep the result if you read it more than once. `IsZero` reports
the zero value, which `VerifyTrustMark` and `ResolveIssuer.Response`
refuse.

A test that built a `ResolvedEntity` has to resolve one, with a
`Resolver` over an `httptest` server that serves the Entity
Configurations. `encoding/json` now writes one as an empty object. A copy made that way was never complete: it had
already lost the metadata policy it was resolved with.

### `fapihttp`'s fetcher and HTTP client are named for what they are (fapihttp)

**Affects:** code that names `fapihttp.Client`, `fapihttp.Config`,
`fapihttp.New`, `fapihttp.NewClient` or `fapihttp.RecommendedConfig`.
Nothing breaks in this release: the earlier names remain, marked
deprecated. They are removed in the next one.

**Why:** two different things were both called "client". `NewClient`
didn't return a `Client`: it returned the `*http.Client` transport, and
`New` returned the `*Client` that fetches through it. Several doc
comments existed to untangle the two.

| Earlier name | Now |
|---|---|
| `fapihttp.Client` | `fapihttp.Fetcher` |
| `fapihttp.Config` | `fapihttp.FetcherConfig` |
| `fapihttp.New` | `fapihttp.NewFetcher` |
| `fapihttp.RecommendedConfig` | `fapihttp.RecommendedFetcherConfig` |
| `fapihttp.NewClient` | `fapihttp.NewHTTPClient` |

`TransportConfig`, `RecommendedTransportConfig` and `HTTPClient` keep
their names. The errors that named `fapihttp.Config`'s fields name
`fapihttp.FetcherConfig`'s.

**What to change:** rename, at your convenience in this release and
before the next.

```go
// Before
transport, err := fapihttp.NewClient(fapihttp.RecommendedTransportConfig())
fetcher, err := fapihttp.New(transport, fapihttp.RecommendedConfig())
// After
transport, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
fetcher, err := fapihttp.NewFetcher(transport, fapihttp.RecommendedFetcherConfig())
```

### `extension.RARSet` is `extension.RAREncode` (extension)

**Affects:** code that builds an authorization detail with
`extension.RARSet`. Nothing breaks in this release: `RARSet` remains,
marked deprecated, and is removed in the next one.

**Why:** it sets nothing. It encodes one detail object as JSON, for the
caller to append to a request's `AuthorizationDetails`, where
`extension.Set` does put a value into an `extension.Values`. The name
would otherwise be frozen at v1.

**What to change:** the name. The parameters and the result are the
same.

```go
// Before
detail, err := extension.RARSet(PaymentType, payment)
// After
detail, err := extension.RAREncode(PaymentType, payment)
```

`extension.Get`, `Set` and `RARGet` stay package-level functions, and
that is their final form: the package documentation no longer describes
them as a workaround.

### The contract test suites have packages of their own (storage, keys, pairwise)

**Affects:** a store, a client key source or a pairwise deriver of your
own that runs FAPIgo's contract suite in its tests. Nothing breaks in
this release: the functions in `storage`, `keys` and `pairwise` remain,
marked deprecated. They are removed in the next one.

**Why:** the suites sat beside the interfaces they check, so `storage`,
`keys` and `pairwise` imported package `testing`, and so did every
program that imports them: every server, client and resource server.

| Earlier name | Now |
|---|---|
| `storage.TestGrantStoreContract`, and the other 14 `storage.Test...Contract` | `storagetest.Test...Contract`, in `go.idfoundry.dev/fapigo/storage/storagetest` |
| `keys.TestClientKeySourceContract` | `keystest.TestClientKeySourceContract`, in `.../keys/keystest` |
| `pairwise.TestDeriverContract` | `pairwisetest.TestDeriverContract`, in `.../pairwise/pairwisetest` |

Each has the name and the parameters it had. The errors that tell you
which suite a store must pass name the new packages.

**What to change:** the import and the qualifier, at your convenience
in this release and before the next.

```go
// Before
storage.TestGrantStoreContract(t, func() storage.GrantStore { return newStore(t) })
// After
storagetest.TestGrantStoreContract(t, func() storage.GrantStore { return newStore(t) })
```

### Seven `storage` exports nothing reads are deprecated (storage)

**Affects:** a store of your own that sets them, or code that calls
them. Nothing breaks in this release. They are removed in a later one.

| Deprecated | Why | Instead |
|---|---|---|
| `Capabilities.SerializableRedemption`, `Capabilities.EncryptedAtRest` | Nothing in the module reads either, so declaring one changes nothing. | Stop setting them. |
| `BackchannelAuthenticationAlreadyRedeemedError.IssuedAccessTokenKey`, `.IssuedRefreshTokenHash` | No store method records what a CIBA request issued, so they are never set, and never read. | Leave them zero. |
| `RegisteredClient.ClientAuthMethod()`, `.ClientAssertionAlgorithm()` | Each answers for the first of several values, so code deciding by it is wrong for a client registered with more than one. | `AllowsClientAuthMethod`, `AllowsClientAssertionAlgorithm` |
| `RegisteredClient.ExpectedCertificateThumbprint()` | It answers for one certificate, where a client may have several during a rotation. | `ExpectedCertificateThumbprints` |

### Enums are written by name (fapi, storage, resource, server)

**Affects:** code that writes one of these with `encoding/json` or
`log/slog`, or reads what it wrote: `fapi.SignatureAlgorithm`,
`KeyManagementAlgorithm`, `ContentEncryptionAlgorithm` and `SubjectType`;
`storage.ClientAuthMethod`, `SenderConstrain`, `ApplicationType`,
`BackchannelTokenDeliveryMode` and `BackchannelAuthenticationStatus`; and
`resource.SubjectKind`. That is an audit sink that writes a whole
`server.AuditEvent`, a handler that logs a `resource.AuthorizationContext`,
and a store of your own that writes a `storage` record or a
`storage.RegisteredClientConfig` as JSON.

**Why:** each was written as its number, the order its constants are
declared in, which nothing promised to keep. v0.102.0 gave an audit
event's type and outcome their names. This does the same for every other
enum, so no number is left for a later release to hold still.

**What fails:** nothing at build. What you write changes.

```
Before  {"Type":"exchange_authorization_code","Algorithm":2,"ClientAlgorithm":1}
After   {"Type":"exchange_authorization_code","Algorithm":"PS256","ClientAlgorithm":"ES256"}
```

A field left unset is written as `""`. Four enums have no unset value,
since their zero value is their default, and are always written as a
name: `ClientAuthMethod` (`private_key_jwt`), `SenderConstrain` (`dpop`),
`ApplicationType` (`web`) and `BackchannelTokenDeliveryMode` (`poll`).

**What to change:**

- Change the queries, alerts and dashboards that look for the numbers.
- To read what an earlier release wrote, nothing: each type reads its
  name and its number.
- If a store of your own writes these with `encoding/json`, and instances
  on different releases share it, an instance on an earlier release can't
  read a name. Upgrade the instances that share the store together, or
  convert the value yourself (`int(v)`, or `v.String()` and the type's
  `Parse` function) so that what you store doesn't depend on how the
  library encodes it. `sqlstore` already does, and nothing changes in
  what it stores.

`storage.BackchannelAuthenticationStatus` and `resource.SubjectKind` had
no names: both have a `String` now, and the first a
`ParseBackchannelAuthenticationStatus`.

### `SignUserInfoResponse` returns an `error` (server)

**Affects:** code that calls `Server.SignUserInfoResponse` itself, not
through `serverresource.SignUserInfoResponse`.

**Why:** it returned `*server.Error`, the only method of `Server` whose
error was the concrete type. Assigned to a variable that is already an
`error`, a nil `*server.Error` is not nil, so every signed response read
as a failure:

```go
body, err := userInfoClaims(r) // err is an error
// ...
signed, err := srv.SignUserInfoResponse(ctx, clientID, body)
if err != nil { // true for every response, signed or not
```

**What fails:** the build, where the result is assigned to a
`*server.Error` or one of its methods (`Code`, `HTTPStatus`) is called.

**What to change:** read the error with `errors.As`, as for every other
method of `Server`.

```go
// Before
signed, srvErr := srv.SignUserInfoResponse(ctx, clientID, claims)
if srvErr != nil && srvErr.Code() == server.ErrorInvalidClient {
// After
signed, err := srv.SignUserInfoResponse(ctx, clientID, claims)
var srvErr *server.Error
if errors.As(err, &srvErr) && srvErr.Code() == server.ErrorInvalidClient {
```

### `IssueAccessToken` issues the refresh token too (server)

**Affects:** a token endpoint that serves a grant of its own
(`Config.AdditionalGrantTypes`) and calls `Server.IssueRefreshToken`, or
names `server.IssueRefreshTokenRequest`.

**Why:** the refresh token came from a second call, with a second
request type whose fields were the first's. You copied its result into
the token response and had to set `HasRefreshToken` as well: without it
the response was written without the refresh token, and nothing said
so. When the second call failed, the access token from the first stayed
live for a response that was never sent.

**What changes:** `IssueRefreshToken` and `IssueRefreshTokenRequest` are
removed. `IssueAccessTokenRequest` has an `IssueRefreshToken` field:
with it set, the `TokenResult` carries the refresh token, ready for
`WriteJSON`.

- A call that issues a refresh token records `issue_access_token` and
  then `issue_refresh_token`, as the two calls did. A request refused
  before any token is issued records one `issue_access_token` failure;
  the second call used to record an `issue_refresh_token` failure of its
  own for the same refusal.
- A refresh token that can't be issued, or whose event a
  `FailClosedAuditSink` can't record, fails the call, and the access
  token already issued for it is revoked. That failure is an
  `issue_refresh_token` event described with the error code and what was
  done: `invalid_grant: issued and revoked`, say.

**What fails:** the build.

**What to change:** set the field, and drop the second call. A token
endpoint that issued its own access token and took only the refresh
token from the server takes both from `IssueAccessToken`. One that
carried on without a refresh token when the second call failed, since
what it redeemed for the grant was already spent, calls
`IssueAccessToken` again with the field unset, and the same `Client`
and `Binding`.

```go
// Before
result, err := srv.IssueAccessToken(ctx, req)
if err != nil {
	return err
}
refresh, err := srv.IssueRefreshToken(ctx, server.IssueRefreshTokenRequest(req))
if err != nil {
	return err
}
result.RefreshToken, result.HasRefreshToken = refresh, true
// After
req.IssueRefreshToken = true
result, err := srv.IssueAccessToken(ctx, req)
if err != nil {
	return err
}
```

### `BuildAuthorizationErrorRedirect` moves to `serverconformance` (server)

**Affects:** a conformance test harness that calls
`Server.BuildAuthorizationErrorRedirect` to redirect an authorization
error for a request that never got as far as an interaction. It already
refused under `AssuranceProduction`.

**Why:** it exists for conformance harnesses: the OpenID Foundation
conformance suite can check such an error only when it is redirected.
It redirects before any user has authenticated, which RFC 9700 §4.11.2
forbids, so it was never for a deployment, and as a method of `Server`
it sat beside the ones every deployment calls. It is now a function of
the new package `serverconformance`, and takes the error itself where
it took a code and a description.

**What fails:** the build.

**What to change:** a harness calls the function. Anything else renders
the `LocalErrorResponse` that `BeginAuthorization` returns as a page.

```go
// Before
dest, err := srv.BuildAuthorizationErrorRedirect(ctx, client, redirectURI, state,
	string(a.Error.Code()), a.Error.PublicDescription())
// After
dest, err := serverconformance.BuildAuthorizationErrorRedirect(ctx, srv, serverconformance.AuthorizationErrorRedirect{
	Client: client, RedirectURI: redirectURI, State: state, Error: a.Error,
})
```

### `RedirectResponse` is removed (server)

**Affects:** an authorization endpoint whose switch on
`BeginAuthorization`'s result has a `case server.RedirectResponse`.

**Why:** it was reserved for an outcome no release has returned, so the
branch could never run, and its exported `Destination` field printed a
whole redirect URL where `AuthorizationRedirect` shows none of its
values. `BeginAuthorization` returns `InteractionRequired` or
`LocalErrorResponse`.

**What fails:** the build.

**What to change:** delete the case, and give the switch a default. A
later release may add an outcome for an option you would have to turn
on; a default that answers an error keeps one your handler doesn't know
from being served as an empty success.

```go
// Before
case server.RedirectResponse:
	http.Redirect(w, r, a.Destination.String(), http.StatusFound)
case server.LocalErrorResponse:
	a.Error.WriteText(w)
}
// After
case server.LocalErrorResponse:
	a.Error.WriteText(w)
default:
	http.Error(w, "server error", http.StatusInternalServerError)
}
```

### `UserInfo` and `NextDPoPNonce` are spelled one way (server, resource, federation)

**Affects:** code that names any of these.

| Before | After |
|---|---|
| `server.RequestedUserinfoClaimsKey` | `server.RequestedUserInfoClaimsKey` |
| `server.RequestedUserinfoClaimValuesKey` | `server.RequestedUserInfoClaimValuesKey` |
| `server.Metadata.UserinfoSigningAlgValuesSupported` | `UserInfoSigningAlgValuesSupported` |
| `server.Metadata.UserinfoEncryptionAlgValuesSupported` | `UserInfoEncryptionAlgValuesSupported` |
| `server.Metadata.UserinfoEncryptionEncValuesSupported` | `UserInfoEncryptionEncValuesSupported` |
| `federation.OpenIDRelyingPartyMetadata.UserinfoSignedResponseAlg` | `UserInfoSignedResponseAlg` |
| `federation.OpenIDRelyingPartyMetadata.UserinfoSigningAlgValuesSupported` | `UserInfoSigningAlgValuesSupported` |
| `federation.OpenIDRelyingPartyMetadata.UserinfoEncryptedResponseAlg` | `UserInfoEncryptedResponseAlg` |
| `federation.OpenIDRelyingPartyMetadata.UserinfoEncryptedResponseEnc` | `UserInfoEncryptedResponseEnc` |
| `(*server.Error).Nonce()` | `NextDPoPNonce()` |
| `(*resource.Error).Nonce()` | `NextDPoPNonce()` |

**Why:** every other identifier in the module spells it `UserInfo`
(`SignUserInfoResponse`, `FetchUserInfo`, `Algorithms.UserInfo`), and
every result that carries the next DPoP nonce calls it `NextDPoPNonce`
(`TokenResult`, `PushAuthorizationResult`, `TokenBinding`,
`resource.AuthorizationContext`). After 1.0 the second spelling could
only have been added beside the first.

Nothing written changes: the JSON names (`userinfo_signing_alg_values_supported`,
`requested_userinfo_claims`) and the `DPoP-Nonce` header are as before.

**What fails:** the build.

**What to change:** rename.

```go
// Before
w.Header().Set("DPoP-Nonce", srvErr.Nonce())
// After
w.Header().Set("DPoP-Nonce", srvErr.NextDPoPNonce())
```

### `BeginBackchannelAuthentication` returns its refusal as an error (server)

**Affects:** a backchannel authentication endpoint (CIBA).

**Why:** the method returned a two-variant result and an error that
was always nil. One variant was the request to decide, and the other,
`BackchannelAuthenticationLocalError`, was the only way it reported a
refusal. Every endpoint wrote a switch and an error branch that could
never run, where `PushAuthorizationRequest` and the token methods
return a result and an error.

**What changes:** it returns `(BackchannelInteractionRequired, error)`.
A refused request is a `*server.Error`. `BackchannelAuthenticationAction`
and `BackchannelAuthenticationLocalError` are removed. What is refused,
and what is audited, is as before.

**What fails:** the build.

**What to change:**

```go
// Before
action, err := srv.BeginBackchannelAuthentication(ctx, req)
if err != nil {
	server.WriteError(w, err)
	return
}
switch a := action.(type) {
case server.BackchannelAuthenticationLocalError:
	a.Error.WriteJSON(w)
case server.BackchannelInteractionRequired:
	askTheUser(a.Handle, a.Interaction)
	a.WriteJSON(w)
}
// After
required, err := srv.BeginBackchannelAuthentication(ctx, req)
if err != nil {
	server.WriteError(w, err)
	return
}
askTheUser(required.Handle, required.Interaction)
required.WriteJSON(w)
```

### A listed grant's ID has a type of its own (server)

**Affects:** code that calls `Server.RevokeListedGrant`, or reads
`ListedGrant.ID`: a page where a user sees and withdraws the access
they have given.

**Why:** `ListedGrant.ID` and `ListedGrant.GrantID` were both strings,
side by side. `RevokeGrant` takes the second. Passed the first, it
compiled, recorded a revocation for a grant that doesn't exist, and
returned nil: the user was told access was withdrawn, and it wasn't.

**What changes:** `ListedGrant.ID` is a `server.ListedGrantID`, and
`RevokeListedGrant` takes one. `GrantID` and `RevokeGrant` keep their
strings.

**What fails:** the build, where the ID is read from a form or put in a
string field.

**What to change:** convert where it leaves and enters your code.

```go
// Before
view.ID = grant.ID
err := srv.RevokeListedGrant(ctx, subject, r.FormValue("grant"))
// After
view.ID = string(grant.ID)
err := srv.RevokeListedGrant(ctx, subject, server.ListedGrantID(r.FormValue("grant")))
```

### `ClientSubject` takes a `SubjectID` (server)

**Affects:** code that calls `Server.ClientSubject`.

**Why:** it took an `AuthenticatedSubject`, the type that says your
application verified the user. `ClientSubject` is for a user the
application only knows: one to compare with a `login_hint`, or to look
up before anyone has signed in. `ListGrants` and the other calls about
a known user take a `SubjectID`.

**What fails:** the build.

**What to change:** pass the `SubjectID`.

```go
// Before
sub, err := srv.ClientSubject(ctx, clientID, authenticated)
// After
sub, err := srv.ClientSubject(ctx, clientID, authenticated.ID())
```

### `AttestedClient` is `AuthenticatedClient` (server)

**Affects:** a token endpoint that serves a grant of its own and names
the type `server.AttestedClient`: a variable, a field or a function
parameter holding what `AuthenticateAttestedClient` returns.

**Why:** it is the only client `IssueAccessTokenRequest.Client`
accepts, and it was named for the one way there is to authenticate
one. A way to authenticate a client by another method for such a grant
would have needed a second type, and a second field on the request.
Named for what it is, the same type can be returned by both.

**What changes:** the type's name only. `AuthenticateAttestedClient`,
`AttestedClientAuthenticationRequest` and the type's methods keep
theirs.

**What fails:** the build, where the type is named.

**What to change:** rename it.

```go
// Before
func grant(attested server.AttestedClient, binding server.TokenBinding) server.IssueAccessTokenRequest {
// After
func grant(attested server.AuthenticatedClient, binding server.TokenBinding) server.IssueAccessTokenRequest {
```

### A key source declares itself through `KeySourceCapabilities` (keys)

**Affects:** a key source of your own that implements
`keys.KeySourceAssurance`: a `ClientKeySource`, `IssuerKeySource`,
`ClientEncryptionKeySource` or `AttesterKeySource` used under production
assurance, and a wrapper around one of FAPIgo's that overrides its
declaration.

**Why:** the method was `Capabilities`, which is also the method of
`storage.StoreAssurance`, with a different result. One type couldn't have
both, so a client registry in a database couldn't also be the source of
its clients' keys under production assurance.

**What fails:** usually nothing at build, and nothing under development
assurance. Under production assurance `New` and `NewVerifier` refuse the
source at startup, and say to rename its `Capabilities` method. The build
fails only where your code calls `Capabilities` on one of FAPIgo's key
sources.

**What to change:** rename the method.

```go
// Before
func (s *MyKeys) Capabilities() keys.KeySourceCapabilities {
// After
func (s *MyKeys) KeySourceCapabilities() keys.KeySourceCapabilities {
```

### `NewRARRegistry` takes its limits as a struct (extension)

**Affects:** code that calls `extension.NewRARRegistry`: every server
or client that registers an `authorization_details` type.

**Why:** it took the two limits as adjacent ints, which can be swapped
without the build noticing, and its list of definitions had a type
with no exported name, so definitions from several packages couldn't
be collected in a slice and passed together. Neither a constructor's
parameters nor a type's name can change after 1.0.

**What changes:** the limits are an `extension.RARLimits`, and the
definitions' common type is exported as `extension.RegisteredRAR`. The
errors for a zero limit name `RARLimits.MaxTotalBytes` and
`RARLimits.MaxDepth`.

**What fails:** the build.

**What to change:** name the two limits.

```go
// Before
registry, err := extension.NewRARRegistry(4096, 4, paymentType)
// After
registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentType)
```

### A resource server's client IDs are `fapi.ClientID` (resource)

**Affects:** a protected resource that reads
`resource.AuthorizationContext.ClientID`, and a custom
`AccessTokenResolver`, which sets `resource.ResolvedAccessToken.ClientID`.

**Why:** both were `string`. Every other client ID in the module, in
`server`, `client` and `storage`, is a `fapi.ClientID`, so code crossing
from a token to a client's registration converted each way.

**What fails:** the build, where the field is assigned to or from a
`string` variable, or compared with one. A comparison with a string
constant still builds.

**What to change:** convert where your own code keeps a string.

```go
// Before
log.Printf("request from %s", authz.ClientID)
if authz.ClientID != allowed { // allowed is a string
// After
log.Printf("request from %s", authz.ClientID) // unchanged: it prints the same
if authz.ClientID.String() != allowed {
```

### `fapitest.AutoApprove` is unexported (fapitest)

**Affects:** nothing that could use it. The type was exported, but no
exported function, method or field took or returned one: what the
harness approves is set through `fapitest.Config`.

**What fails:** the build, only where the type's name appears.

**What to change:** remove the reference.

### `keys.StaticAttesterKeys` is built with `NewStaticAttesterKeys` (keys, server)

**Affects:** a server that trusts attesters by registered key
(`server.RegisteredAttesterKeys`) and builds a
`keys.StaticAttesterKeys` as a map.

**Why:** it was an exported map type. `server.New` validated it once,
and a change to the map afterwards went unchecked. A map also can't
gain anything per attester later, and attestation's Go API is part of
what 1.0 promises.

**What changes:** `StaticAttesterKeys` is opaque.
`keys.NewStaticAttesterKeys` takes the same map, makes the checks
`server.New` made (an attester with no issuer, a key that doesn't suit
its algorithm, one kid naming two different keys of an attester) and
copies the keys, so the map can't change what the server trusts.
Rotating an attester's key means building a new one.

**What fails:** the build.

**What to change:** call the constructor.

```go
// Before
trust := server.RegisteredAttesterKeys{Keys: keys.StaticAttesterKeys{
	attesterIssuer: {{KeyID: "a1", Algorithm: fapi.ES256, PublicKey: pub}},
}}
// After
attesters, err := keys.NewStaticAttesterKeys(map[string][]keys.VerificationKey{
	attesterIssuer: {{KeyID: "a1", Algorithm: fapi.ES256, PublicKey: pub}},
})
if err != nil {
	return err
}
trust := server.RegisteredAttesterKeys{Keys: attesters}
```

### A custom access token resolver declares itself through `ResolverAssurance` (resource)

**Affects:** an `AccessTokenResolver` of your own that implements
`resource.AccessTokenResolverAssurance`.

**Why:** its method was `AccessTokenAssurance`, which is also the method
of `server.AccessTokenIssuerAssurance`, with a different result. A token
format of your own that both issues and resolves couldn't declare what
it relies on to the server and to the resource server from one type.

**What fails:** nothing at build, and nothing under development
assurance. Under production assurance `resource.NewVerifier` refuses the
resolver at startup, and says to rename its `AccessTokenAssurance`
method.

**What to change:** rename the method. The server's keeps its name.

```go
// Before
func (r *MyTokens) AccessTokenAssurance() resource.AccessTokenAssurance {
// After
func (r *MyTokens) ResolverAssurance() resource.AccessTokenAssurance {
```

### A `RARPolicy` takes a request, and refuses with `ErrAuthorizationDetailsNotAllowed` (server)

**Affects:** a `server.RARPolicy` of your own:
`Dependencies.AuthorizationCodeRARPolicy`, `CIBARARPolicy` or
`ClientCredentialsRARPolicy`.

**Why:** `Authorize` took the client's ID and the details, side by
side. It couldn't be told the grant, which is why `Dependencies` has
three fields, and it had to look the client up again to read its
registration. Every error it returned, an unreachable policy engine
included, was answered `invalid_authorization_details`: the client was
told its request was wrong when the server had failed.
`Dependencies.ResourcePolicy` already told the two apart.

**What changes:**

- `Authorize` takes a `server.RARPolicyRequest`: the registered client,
  the grant type and the requested details.
- To refuse, return nothing granted, or an error that is or wraps
  `server.ErrAuthorizationDetailsNotAllowed`. Either is answered
  `invalid_authorization_details`, as before.
- Any other error is answered `server_error` (500).

**What fails:** the build. After that, a policy that returned a plain
error to refuse answers 500 where it answered 400.

**What to change:** take the request, and wrap the sentinel in the
errors that mean "no".

```go
// Before
func (p policy) Authorize(ctx context.Context, clientID fapi.ClientID, requested []json.RawMessage) ([]json.RawMessage, error) {
	limit, err := p.limits.For(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if over(requested, limit) {
		return nil, errors.New("over the limit")
	}
	return requested, nil
}
// After
func (p policy) Authorize(ctx context.Context, request server.RARPolicyRequest) ([]json.RawMessage, error) {
	limit, err := p.limits.For(ctx, request.Client.ID())
	if err != nil {
		return nil, err // couldn't decide: server_error
	}
	if over(request.Requested, limit) {
		return nil, fmt.Errorf("over the limit: %w", server.ErrAuthorizationDetailsNotAllowed)
	}
	return request.Requested, nil
}
```

### An `IdentityClaimsSource` takes a request (server, serverresource)

**Affects:** a `server.IdentityClaimsSource` of your own
(`Dependencies.IdentityClaims`, and what `serverresource.UserInfoClaims`
is given).

**Why:** `ResolveIdentityClaims` took the subject and the claim names
side by side, and nothing else: not the client the values are released
to. Every OpenID Connect deployment implements this interface, and
after 1.0 anything more it needed to be told would have meant a second
interface. A request struct can gain fields.

**What changes:** it takes a `server.IdentityClaimsRequest`, with the
`Subject` and `Names` it took before and the `ClientID` the values are
released to.

**What fails:** the build.

**What to change:** read the two values from the request.

```go
// Before
func (s source) ResolveIdentityClaims(ctx context.Context, subject string, names []string) (map[string]json.RawMessage, error) {
	return s.lookup(ctx, subject, names)
}
// After
func (s source) ResolveIdentityClaims(ctx context.Context, request server.IdentityClaimsRequest) (map[string]json.RawMessage, error) {
	return s.lookup(ctx, request.Subject, request.Names)
}
```

### `server.RevocationSink` is `storage.RevocationStore` (server)

**Affects:** code that names the type `server.RevocationSink`: a
variable, a field or a function parameter. A store that implements it
needs no change.

**Why:** it had the same two methods as `storage.RevocationStore`, so
one store had two names, and "sink" stopped describing it when the
server began reading it back. Every other store in `Dependencies` is a
`storage` type.

**What changes:** `Dependencies.Revocation` is a
`storage.RevocationStore`, and `server.RevocationSink` is removed.
`server.NoRevocation` is unchanged.

**What fails:** the build, where the type is named.

**What to change:** name the `storage` type.

```go
// Before
var revocation server.RevocationSink = db.Revocation()
// After
var revocation storage.RevocationStore = db.Revocation()
```

### `CheckClientRegistration` takes a context (server)

**Affects:** code that calls `Server.CheckClientRegistration`, when
registering a client or over every client at startup.

**Why:** it took none, so it could never make a check that reads
anything outside the registration and `Config`. Its documentation
already names one it can't make: resolving the client's encryption
key. After 1.0 that check would have needed a second method.

**What fails:** the build.

**What to change:** pass the context.

```go
// Before
err := srv.CheckClientRegistration(client)
// After
err := srv.CheckClientRegistration(ctx, client)
```

### A grant store records a code's tokens in one call (storage, server)

**Affects:** a `storage.GrantStore` of your own, and a wrapper around
one that overrides its recording methods. Stores wired from `memstore`
or `sqlstore` v0.18.0 need nothing.

**Why:** three methods recorded one fact. `RecordIssuedAccessToken` and
`RecordIssuedRefreshToken` were required, and the optional
`IssuedTokensRecorder.RecordIssuedTokens` recorded both at once, with
five positional parameters. The server kept two orders of issuance to
serve both forms, and found the optional one by type assertion, which a
wrapper embedding a store inherited past its own overrides.

`GrantStore.RecordIssuedTokens` now takes a `storage.IssuedTokens` and
is the only one. `RecordIssuedAccessToken`, `RecordIssuedRefreshToken`
and `storage.IssuedTokensRecorder` are removed.

**What to change:** implement the one method. `RefreshTokenHash` is nil
when the exchange issued no refresh token.

```go
// Before
func (s *Store) RecordIssuedAccessToken(ctx context.Context, codeHash [32]byte, key string, expiresAt time.Time) error
func (s *Store) RecordIssuedRefreshToken(ctx context.Context, codeHash, refreshTokenHash [32]byte, expiresAt time.Time) error

// After
func (s *Store) RecordIssuedTokens(ctx context.Context, tokens storage.IssuedTokens) error {
	// Record tokens.AccessTokenKey against tokens.CodeHash and, when
	// tokens.RefreshTokenHash isn't nil, that hash too: both or neither.
}
```

Run `TestGrantStoreContract` against the store: it checks that a reuse
of the code reports both tokens, and no refresh token when none was
recorded.

**What changes at run time:** every grant store now gets the order the
optional method had. With `offline_access` the server stores the refresh
token first, then issues the access token and records both in the one
call. If the access token or the ID token then can't be issued, it
revokes the refresh token it stored. A store that didn't implement
`IssuedTokensRecorder`, `memstore`'s included, used to see the access
token recorded first and the refresh token stored after the ID token
was signed.

### Four store methods take a struct (storage)

**Affects:** a store of your own that implements one of these, a wrapper
that overrides one, and code that calls one on a store directly.

**Why:** each took positional parameters, so none could gain an input
without breaking every implementation. `PairwiseSubjectStore.Lookup`
took three strings that could be swapped unnoticed.

| Method | Before | Now |
|---|---|---|
| `GrantStore.RevokeRefreshToken` | `(ctx, tokenHash [32]byte)` | `(ctx, storage.RefreshTokenRevocation{TokenHash})` |
| `BackchannelAuthenticationStore.LookupBackchannelAuthentication` | `(ctx, handleHash [32]byte)` | `(ctx, storage.LookupBackchannelAuthentication{HandleHash})` |
| `PairwiseSubjectStore.Lookup` | `(ctx, issuer, sector, body string)` | `(ctx, storage.PairwiseSubjectLookup{Issuer, Sector, Body})` |
| `PairwiseSubjectEraser.ForgetSubject` | `(ctx, issuer, subject string)` | `(ctx, storage.PairwiseSubjectErasure{Issuer, Subject})` |

What each must do is unchanged.

**What to change:** the signature, and the fields in place of the
parameters.

```go
// Before
func (s *Store) RevokeRefreshToken(ctx context.Context, tokenHash [32]byte) error
n, err := subjects.ForgetSubject(ctx, issuer, userID)

// After
func (s *Store) RevokeRefreshToken(ctx context.Context, revocation storage.RefreshTokenRevocation) error
n, err := subjects.ForgetSubject(ctx, storage.PairwiseSubjectErasure{Issuer: issuer, Subject: userID})
```

## v0.102.0

### `SignUserInfoResponse` looks the client up (server, serverresource)

**Affects:** a UserInfo endpoint that calls
`serverresource.SignUserInfoResponse` or `Server.SignUserInfoResponse`.

**Why:** both had you find the client. One registered automatically
through OpenID Federation (`Config.AutomaticRegistration`) isn't in the
repository you gave the server, so its users signed in, and its signed
UserInfo requests were then refused with `invalid_token`, "the access
token's client is unknown". The server looks the client up itself now, as
its endpoints do.

**What fails:** the build.

**What to change:** drop the repository, or pass the client's ID.

```go
// Before
serverresource.SignUserInfoResponse(ctx, srv, clients, authz, claims)
srv.SignUserInfoResponse(ctx, client, claims)
// After
serverresource.SignUserInfoResponse(ctx, srv, authz, claims)
srv.SignUserInfoResponse(ctx, fapi.ClientID(authz.ClientID), claims)
```

`Server.SignUserInfoResponse` returns `invalid_client` (401) for a client
it doesn't know. Answer that with `invalid_token`, as
`serverresource.SignUserInfoResponse` does.

If you built a `federation.AutomaticClientRepository` only to look up
federated clients at your UserInfo endpoint, you no longer need it.

### An issuer with a query is refused (resource, keys)

**Affects:** a resource server, or a key source, given an issuer with a
`?` in it: a URL from `fapi.ParseEndpointURL`, which allows one, instead
of `fapi.ParseIssuerURL`, which doesn't.

**Why:** RFC 8414 §2 gives an issuer no query, and `server.New` and
`client.New` refuse one. A resource server accepted it, and then refused
every token that didn't name exactly that issuer.

**What fails:** `resource.NewJWTAccessTokens`,
`resource.NewOpaqueAccessTokens`, `resource.NewVerifier`,
`keys.NewJWKSIssuerKeySource` and `keys.NewLocalIssuerKeys`, naming the
issuer.

**What to change:** give the issuer as the authorization server's
metadata has it, and parse it with `fapi.ParseIssuerURL`.

### Audit events' types and outcomes are written by name (server)

**Affects:** an `AuditSink` that writes a `server.AuditEvent`, or its
`Type` or `Outcome`, as JSON, with `%v`, or through `log/slog`, and
whatever reads what it wrote.

**Why:** both were written as numbers, so an audit log said
`"Type":4,"Outcome":2`, and nothing in it said what 4 was.

**What fails:** nothing in your build. A query, alert or parser that looks
for the numbers finds nothing new, and one that expects a number may fail
on a name.

**What to change:** match the names, which are the constants' in snake
case: `AuditEventExchangeAuthorizationCode` is
`exchange_authorization_code`, and the outcomes are `success` and
`failure`. While both forms are in your log, match both. A JSON event
decoded into a `server.AuditEvent` may have either.

To keep the numbers, convert them yourself: `uint8(e.Type)`. A sink that
does already is unaffected, as is one that writes names of its own.

## v0.101.0

### A certificate's subject is compared attribute by attribute (storage, server)

**Affects:** a client registered for `ClientAuthMethodTLSClientAuth`
(`tls_client_auth`), if its `ExpectedSubjectDN` isn't the certificate's
subject as RFC 4514 writes it. Two kinds of string were accepted before
and aren't now:

- Go's `Certificate.Subject.String()`, where it differs. It is the same
  string for a subject of country, organization, unit and common name in
  that order. It isn't when an attribute Go doesn't know, such as an
  email address or an `organizationIdentifier`, comes after one it does,
  or when those it knows are in another order.
- A string that isn't in RFC 4514's form, such as one with a space after
  each `,`. It matched no certificate, but the client was registered,
  and could use another of its `ClientAuthMethods`.

**Why:** the two were compared as strings, so a subject written as RFC
4514 and RFC 8705 §2.1.2 have it was refused when it named a `DC`, a
`UID`, or an attribute by its OID: what a client's
`tls_client_auth_subject_dn` holds. Go's form loses the attributes' order.

**What fails:**

- for the first, the client's requests, with `invalid_client` (401),
  "client certificate subject does not match the registered subject". The
  error's own text, for your log, gives the subject to register.
- for the second, `storage.NewRegisteredClient`, saying what to change,
  and so your `ClientRepository` when it loads the client: every request
  of that client, whichever method it authenticates with. `sqlstore`
  fails the same way, reading the client or putting it.

Check your registrations before you upgrade.

**What to change:** register the subject as `openssl` prints it, without
the `subject=` before it:

```sh
openssl x509 -in client.pem -noout -subject -nameopt RFC2253
```

### `TokenBinding` and `AttestedClient` can't be built or changed (server)

**Affects:** code that serves a grant of its own
(`Config.AdditionalGrantTypes`) and reads what
`VerifyTokenRequestBinding` or `AuthenticateAttestedClient` returned, or
builds a `TokenBinding` for `IssueRefreshToken`.

**Why:** tokens are issued for the client that authenticated, bound to the
key it proved. A changed or hand-made value could name another, and was
refused only when the token was issued; `IssueRefreshToken` accepted a
hand-made binding.

**What fails:** the build, where a field is used. `IssueRefreshToken`
refuses a binding that `VerifyTokenRequestBinding` didn't return, or
returned for another client, as `IssueAccessToken` did already.

**What to change:** call the methods that replace the fields.

| Before | After |
|---|---|
| `binding.Thumbprint` | `binding.Thumbprint()` |
| `binding.SenderConstrain` | `binding.SenderConstrain()` |
| `binding.NextDPoPNonce` | `binding.NextDPoPNonce()` |
| `attested.Client` | `attested.Client()` |
| `attested.AttestationExpiresAt` | `attested.AttestationExpiresAt()` |

`DPoPProofBinding`, for a grant without client authentication, still has
fields.

### An invalid `requested_expiry` is refused (server)

**Affects:** a CIBA client that sends a `requested_expiry` that isn't a
positive whole number: `0`, `-30`, `30.5` or `"5m"`.

**Why:** CIBA Core 1.0 §7.1 requires "a positive integer". Such a client
got the server's own lifetime, and wasn't told.

**What fails:** the client's backchannel authentication request, with
`invalid_request` (400) and "requested_expiry must be a positive whole
number of seconds".

**What to change:** nothing at the server. The client sends a whole number
of seconds, as a number or a string, or leaves it out. One longer than
`Limits.BackchannelAuthenticationRequestLifetime` is still cut to it.

### `NewJWKSIssuerKeySource` takes the issuer (keys, client)

**Affects:** code that calls `keys.NewJWKSIssuerKeySource` or uses
`keys.WithIssuer`, and code that calls `IssuerKeySource` on a
`client.DiscoveredMetadata` it built itself.

**Why:** naming the issuer was optional. A source without one served its
keys for any issuer. Shared by mistake between verifiers of two issuers,
it let the one whose keys it fetched sign tokens that the other's verifier
accepted.

**What fails:** the build. `IssuerKeySource` fails on metadata that
`Discover` or `DiscoverViaFederation` didn't return, which names no
issuer. `client.New` and `resource.NewVerifier` refuse a source for an
issuer other than their own, as they did for one built with `WithIssuer`.

**What to change:** pass the issuer before the JWKS URI, and drop
`WithIssuer`.

```go
// Before
keys.NewJWKSIssuerKeySource(fetcher, jwksURI, 10*time.Minute, keys.WithIssuer(issuer))
// After
keys.NewJWKSIssuerKeySource(fetcher, issuer, jwksURI, 10*time.Minute)
```

With metadata from `Discover`, use its `IssuerKeySource` instead.

### A revocation store must be readable (server)

**Affects:** a `server.RevocationSink` of your own without an `IsRevoked`
method, or one that embeds `server.NoRevocation`. `memstore`'s and
`sqlstore`'s stores have it.

**Why:** with a store it could only write to, the server revoked just the
tokens it had recorded for a reused authorization code. A reuse that raced
the first exchange could leave the refresh token working.

**What fails:** the build, for a store without the method. One that takes
`IsRevoked` from `NoRevocation` fails each token request with
`server_error`: `NoRevocation` can't say that something isn't revoked.

**What to change:** implement `IsRevoked`, and run
`storage.TestRevocationStoreContract` against the store. To do without
revocation, use `server.NoRevocation{}` itself.

### Access tokens are revoked under one key (server, resource, storage)

**Affects:**

- a resource server on a version before v0.85.0 that shares a revocation
  store with a server you upgrade;
- a `resource.RevocationChecker` of your own that looks for a token's jti,
  or an opaque token's hash, as it is;
- code that revokes an access token itself, by calling `Revoke` with the
  key `AccessTokenIssuer.IssueAccessToken` returned;
- a `resource.AccessTokenResolver` of your own that leaves
  `ResolvedAccessToken.Issuer` empty.

**Why:** since v0.85.0 the key names the token's issuer, so that one
issuer's revocation can't refuse another's token. The old key was still
written and checked beside it, for servers not yet upgraded, as was the
grant key from before v0.61.0. That doubled the checks on every request to
a resource server.

**What fails, without an error, for the first three:** a revoked token is
accepted until it expires. For the last, every request fails with
`server_error`, "access token resolver returned no issuer".

**What to change:**

- Upgrade every resource server to v0.85.0 or later first.
- Build the key with `storage.AccessTokenRevocationKey(issuer, key)`, to
  revoke a token or to compare with the key a checker is asked about.
- Set `ResolvedAccessToken.Issuer`.

A token revoked by a server before v0.85.0 is accepted again until it
expires, so upgrade from such a version by way of v0.100.0, and wait for
its longest access token lifetime.

### `ValidateGrant` no longer judges a token request (extension)

**Affects:** an `extension.RARDefinition` that sets `ValidateGrant` and no
`ValidateNarrowing`.

**Why:** `ValidateGrant` judged two things: what your server grants, and
what a client asks for later in a token request narrowing that grant. Your
server built the first, so a hook that compared only what a user may
change, say an amount, was enough. The client builds the second, and could
change everything the hook left out: a user approved a payment to one
payee, and the client got an access token naming another.

**What fails:** `extension.NewRARRegistry`, with "sets ValidateGrant
without ValidateNarrowing", so your server at startup.

**What to change:** set one of these on the definition.

- `ValidateNarrowing`, to say what a token request may ask for. If your
  `ValidateGrant` compares every member, use the same function.
- `NarrowsExactly: true`, if clients don't narrow objects of this type. A
  token request may then leave out a granted object, but not change one.

Check the hook first: with one that doesn't compare every member, look at
the access tokens already issued for grants of this type.

### Access tokens that can't be revoked last at most 15 minutes (server, *production only*)

**Affects:** a server with `Dependencies.Revocation` set to
`server.NoRevocation{}` and `Limits.AccessTokenLifetime` over 15 minutes.
`RecommendedLimits` sets 10.

**Why:** nothing ends such a token before it expires, even once it's known
to be stolen. A resource server that doesn't check revocation was already
held to 15 minutes.

**What fails:** `server.New`, naming the limit.

**What to change:** shorten `AccessTokenLifetime`, or use a revocation
store that your resource servers share.

### `FAPIRWTLSCipherSuites` is a function (server)

**Affects:** code that uses `server.FAPIRWTLSCipherSuites`.

**Why:** it was a variable, so any code in the program could change the
list every TLS server used.

**What fails:** the build.

**What to change:** call it: `server.FAPIRWTLSCipherSuites()`.

### A client certificate's RSA key must be long enough (server)

**Affects:** a client whose TLS certificate has an RSA key shorter than
2,048 bits, or than `Limits.MinRSAModulusBits` when that is higher. It
may authenticate with the certificate (`tls_client_auth` or
`self_signed_tls_client_auth`), or have its tokens bound to it.

**Why:** FAPI 2.0 Security Profile §5.4.1 requires RSA keys of at least
2,048 bits. Every other RSA key was held to that, but a certificate's
wasn't checked, by this server or by `crypto/tls`.

**What fails:** the client's requests, with "client certificate's RSA key
is too short": `invalid_client` (401) when it authenticates with the
certificate, and `invalid_request` (400) when it asks for a token bound to
it. A resource server still accepts tokens already issued.

**What to change:** nothing at the server. The client needs a certificate
with a longer RSA key, or an EC one, and a client registered by its
certificate's thumbprint needs the new one registered.

### `CheckClientRegistration` reports unusable redirect URIs (server)

**Affects:** code that treats an error from `CheckClientRegistration` as
fatal, at startup say, with a client that has a redirect URI the server
doesn't accept for it: a web client's `http` one, or its loopback `http`
one under `AssuranceProduction`.

**Why:** such a client was reported as fine, and each of its requests
naming that redirect URI was then refused.

**What fails:** `CheckClientRegistration`, naming the client and the
redirect URI. Requests are answered as before.

**What to change:** correct the redirect URI, or register a native app's
client with `storage.ApplicationTypeNative`.

### One unreadable entry no longer hides a user's others (storage)

**Affects:** a `storage.GrantRegistry` or `storage.BackchannelInbox` of
your own that fails a listing when one entry's record can't be read, and
code that calls `sqlstore`'s listings itself.

**Why:** with one such entry, `RevokeSubjectGrants` revoked none of the
user's grants, and every new CIBA request for the user was refused until
the entry expired.

**What fails:** nothing. `sqlstore`, from v0.17.1, lists the entry with a
nil `Record` beside those it can read, and the server reports it while
acting on the rest. When none can be read, the listing still fails.

**What to change:** have a store of your own do the same. Code that reads
`sqlstore`'s listings itself must expect a nil `Record`.

## v0.100.0

### The `...FromHTTP` constructors read a POST only (server)

**Affects:** an endpoint that hands `server.FormRequestFromHTTP`,
`PushAuthorizationRequestFromHTTP`, `TokenEndpointRequestFromHTTP`,
`BeginBackchannelAuthenticationRequestFromHTTP` or
`TokenRevocationRequestFromHTTP` a request with another method, such as a
`PUT` with a form body. `BeginAuthorizationRequestFromHTTP` still reads
any other method's query.

**Why:** a client must send each of these as a POST (RFC 6749 §3.2, RFC
9126 §2, RFC 7009 §2.1, CIBA §7.1), and the server checks a DPoP proof
presented there as a POST's. It never saw that the request was something
else.

**What fails:** the constructor, with `invalid_request` (400) and "the
request must use the HTTP POST method".

**What to change:** nothing for a conforming client. If you build an
`*http.Request` yourself, in a test say, set its `Method`.

### The federation issuers take a `keys.SignerHandle` (federation)

**Affects:** code that builds a `SelfIssuer`, `SubordinateIssuer`,
`TrustMarkIssuer`, `ResolveIssuer` or `HistoricalKeysIssuer`. The
`Signer` field of each one's `*IssueDependencies` was a `crypto.Signer`.
`server` and `client` build their own from `Dependencies.Keys`, so a
deployment using only `Config.Federation` has nothing to change.

**Why:** the field often holds the private key itself. The dependencies
print `[REDACTED]` for it, but `fmt` calls no method of a value in
another struct's unexported field, and prints what it finds: for an
`ed25519.PrivateKey`, a byte slice, the whole key. `keys.SignerSpec` was
changed the same way in v0.90.0.

**What fails:** compilation, with `cannot use privateKey (variable of
type *ecdsa.PrivateKey) as keys.SignerHandle value in struct literal`. A
nil pointer to a key is now refused by the constructor (`Signer is
required`), instead of failing when the issuer first signs.

**What to change:** wrap each signer, software or hardware, with
`keys.HoldSigner`:

```go
// Before
federation.SelfIssueDependencies{Signer: privateKey, Algorithm: fapi.ES256, KeyID: "fed-key-1", JWKS: jwks, Clock: clock}

// After
federation.SelfIssueDependencies{Signer: keys.HoldSigner(privateKey), Algorithm: fapi.ES256, KeyID: "fed-key-1", JWKS: jwks, Clock: clock}
```

A `SignerHandle` is now itself a `crypto.Signer`, so code that calls
`deps.Signer.Public()`, or passes `deps.Signer` on as one, needs no
change. To test for a missing one, compare with `keys.SignerHandle{}`
rather than `nil`.

### Automatic registration requires a key to encrypt to (federation, server)

**Affects:** a server with automatic registration that encrypts ID tokens
or UserInfo responses, when a federated Relying Party asks for either
encrypted but its JWK Set (`jwks`, or what its `jwks_uri` serves) holds no
key for the algorithm it names. An RSA key shorter than
`Limits.MinRSAModulusBits` doesn't count.

**Why:** such a Relying Party was registered, and each of those
responses then failed with `server_error`: for an ID token, after the
end user had authenticated and consented and the code was spent. The
algorithms themselves have been checked at registration since v0.97.0.

**What fails:** the Relying Party's registration. The request is
answered `invalid_client`, and `OnResolutionFailure` receives an error
such as `id_token_encrypted_response_alg RSA-OAEP-256: the Relying
Party's JWK Set holds no key to encrypt ID tokens to`. One that never
asked for `openid`, or whose UserInfo responses your handler never
signed, did work, and is now refused too. So is one that registers again
after it has dropped the key from its set. A server issuing no ID tokens
(`OAuthOnly`) still leaves the ID token pair unchecked.

**What to change:** nothing at the server. The Relying Party publishes a
key for its algorithm, with that `alg` or `"use": "enc"`, or stops asking
for encryption. An embedder that builds a
`federation.AutomaticClientRepository` itself, for a server whose
`Limits.MinRSAModulusBits` is over 2048, sets
`AutomaticRegistrationConfig.MinRSAModulusBits` to the same value.

### A resource indicator must be a URI (server, storage, federation, serverresource, client)

**Affects:** a resource with a character RFC 3986 doesn't allow in a
URI: anything but ASCII, one of `` " < > \ ^ ` { | } ``, or a `%` without
two hex digits after it. It may be in `Config.Resources`, a client's
`AllowedResources`, `serverresource.Options.Resource`, or a `resource`
parameter a client sends.

**Why:** RFC 8707 §2 requires an absolute URI. Such a value was accepted
and copied into access tokens' `aud`, where another party may encode it
differently and not match it.

**What fails:** `server.New`, `storage.NewRegisteredClient`,
`federation.NewAutomaticClientRepository` and `serverresource`'s
constructors, with "resource contains a character RFC 3986 doesn't allow
in a URI". A client stored with such a resource, in `sqlstore` say, no
longer loads, so its requests are refused until its registration is
corrected. A client's own `resource` is answered `invalid_target`.

**What to change:** percent-encode the value (`https://api.example.com/caf%C3%A9`),
or write an internationalised host in its `xn--` form, at the server, its
resource servers and its clients alike.

### Endpoints must be https URLs (server)

**Affects:** a `server.Config`, or a `TokenRequestDPoPConfig`, with a
native app's private-use redirect URI (`com.example.app:/token`, from
`fapi.ParseRedirectURL`) as its issuer or one of its endpoints.

**Why:** no client can reach such an endpoint, and every DPoP proof
presented to a `TokenRequestDPoPVerifier` built with one was refused.

**What fails:** `New` and `NewTokenRequestDPoPVerifier`, naming the field.

**What to change:** parse endpoints with `fapi.ParseEndpointURL`.

### Audit events name the end user (server)

**Affects:** an `AuditSink` that writes whole `server.AuditEvent` values,
by encoding or printing them, say. Code that builds one without field
names, or compares two with `==`, is affected too.

**Why:** an event said which client an operation was for, not which user
or grant, nor why it failed. It has four new fields: `Subject`, your own
identifier for the user; `GrantID` and `CodeGrantID`, which name the
grant; and `Cause`, why a failure happened.

**What fails:** nothing at runtime. An audit log that takes whole events
starts to hold user identifiers, and text that can quote what a client
sent. An `AuditEvent` literal without field names no longer compiles.

**What to change:** check that your audit log may hold a user identifier,
and for how long. If it mustn't, clear `e.Subject` before you write the
event. Never send `Cause` to a client. A database sink needs columns for
the new fields: `Subject` is at most 255 bytes for a user authorized since
v0.53.0, `GrantID` 128, `CodeGrantID` 43 and `Cause` 1,024.

## v0.99.1

### `Client.PublicJWKS` publishes the CIBA request key (client)

**Affects:** a client with `Config.Endpoints.BackchannelAuthentication`
set that calls `Client.PublicJWKS`. The set gains the client's
`keys.BackchannelAuthenticationRequestSigning` key, unless that key is
one it already publishes for another purpose (the same `kid` and
algorithm), and then nothing changes.

**Why:** a CIBA client signs every authentication request with that
key, and the server verifies the signature against the client's
registered keys. `PublicJWKS` left the key out. A client that keeps a
key of its own for CIBA requests (`keys/ephemeral` generates one per
purpose) and registered what `PublicJWKS` returned had every request
refused. A FAPIgo server answers `invalid_request`, `no matching client
key`.

**What fails:** `PublicJWKS` holds this key to the rules it holds every
key it publishes to. Where it returned the other keys, it now returns
an error for a CIBA request key that

- has no `kid`, with `keys: key manager returned an empty kid`. `New`
  accepts such a key;
- shares its `kid` with the client assertion or request object key
  while `Config.Algorithms.BackchannelAuthenticationRequest` names a
  different algorithm from that purpose's, with `kid "…" names two
  different keys`.

**What to change:** give the key a `kid`, and one of its own unless it
is the same key under the same algorithm. A server that holds a copy of
what `PublicJWKS` returned earlier (a static `jwks` registration) needs
the result registered again to have the key. One that fetches the
client's `jwks_uri` gets it on its next fetch. Nothing to do if you
assemble the set yourself with `keys.PublicJWKS`.

## sqlstore v0.17.0

### FAPIgo v0.99.0 is the minimum (sqlstore)

**Affects:** every project that uses `sqlstore` with a FAPIgo release
older than v0.99.0. That includes a project that never chose a FAPIgo
version: `go get` of `sqlstore` v0.16.1 alone selects v0.94.0.

**Why:** such a project stays on v0.94.0, through `go mod tidy` too,
without the security fixes in the releases since.

**What to change:** upgrading `sqlstore` moves the project to FAPIgo
v0.99.0, so work through the sections below for each release after the
one you're on: [v0.97.0](#v0970), [v0.98.0](#v0980) and
[v0.99.0](#v0990) if that's v0.94.0. `sqlstore`'s own API and schema are
the same as in v0.16.1, so there's no migration to run.

## v0.99.0

### Presenting an empty access token is refused before anything is sent (client)

**Affects:** an application that calls `Do` on a `ResourceClient` made
for a token set, or a client credentials result, with no access token,
such as the zero `TokenSet` of a user with no stored tokens, or that
calls `FetchUserInfo` with one.

**Why:** the request went out, its body included, with an
`Authorization` header naming a scheme and no token, and `Do` returned
whatever the resource server answered: a 401, from one that checks.

**What fails:** `Do` and `FetchUserInfo`, with `ErrorInvalidRequest` and
`there is no access token to present`, before anything is sent. A token
set or result this library obtained always has an access token.

**What to change:** if you relied on the 401 to have the user sign in,
do that when you find no stored tokens instead, or on this error.

## v0.98.0

### A production client's `Do` refuses a loopback resource URL over https too (client, *production only*)

**Affects:** under `AssuranceProduction`, a request whose URL is https
on a loopback host, sent with `Do` on a `ResourceClient` from
`Client.ProtectedResource`, `Client.ClientCredentialsResource` or
`PublicClient.ProtectedResource`. A loopback host is the same as for
the issuer and endpoints since v0.97.0: `localhost` or a name under
`.localhost`, with or without a trailing dot, or a loopback IP literal
(`127.0.0.0/8`, `[::1]`, or an IPv4-mapped `[::ffff:127.0.0.1]`).

**Why:** `AssuranceProduction` requires `Dependencies.HTTP` from
`fapihttp.NewClient` with no loopback exception, and that transport
refuses to dial any loopback address. `Do` refused only plain http
there, so a request to `https://127.0.0.1:8443/accounts` got as far as
the transport, its DPoP proof signed, and failed there with
`ErrorInternal` and "fapihttp: target address is not allowed".

**What fails:** `Do`, with `ErrorInvalidRequest`, before any proof is
built or anything is sent, and an error naming the host, such as
`client: invalid_request: protected resource URL is not allowed:
client: protected resource URL's host "127.0.0.1" is loopback, which is
not permitted under AssuranceProduction`. A request to a loopback IP
literal, or to a name resolving to a loopback address, already failed.
What's new is `localhost`, or a name under `.localhost`, that your
resolver maps elsewhere, such as through a hosts-file entry or a
container network alias (`api.localhost`): the transport dialed that
address if it was public or listed in `AllowedPrivateHosts`, and `Do`
now refuses the name itself.

**What to change:** in production, reach the resource server at a name
or address that isn't loopback. For one on a private network, list its
host in `fapihttp.TransportConfig.AllowedPrivateHosts`: see [Reaching a
server on a private interface](docs/PRODUCTION_CHECKLIST.md#reaching-a-server-on-a-private-interface).
If you told the failure apart by `ErrorInternal`, expect
`ErrorInvalidRequest`. A loopback test server belongs under
`AssuranceDevelopment`.

### A JWKS key source over a hardened fetcher refuses a loopback JWKS URI (keys, client)

**Affects:** `keys.NewJWKSIssuerKeySource`, and
`client.DiscoveredMetadata.IssuerKeySource`, which calls it, given a
fetcher that is `fapihttp.Client.HardenedForProduction` (`fapihttp.New`
over `fapihttp.NewClient`'s client, with no loopback exception on
either) and a JWKS URI on a loopback host: `localhost` or a name under
`.localhost`, with or without a trailing dot, or a loopback IP literal
(`127.0.0.0/8`, `[::1]`, or an IPv4-mapped `[::ffff:127.0.0.1]`). That
fetcher is the one `AssuranceProduction` requires of the source, as
`client.Dependencies.IssuerKeys` or a `resource.JWTAccessTokens`'
`IssuerKeys`. A fetcher with a loopback exception, for development, is
unaffected, and so is `keys.ClientJWKSSource`, which takes each
client's `jwks_uri` when it resolves the client's keys, not when it's
built.

**Why:** such a fetcher refuses a loopback host before it connects, and
its transport refuses to dial a loopback address, so the source was
built, passed the role's production checks (it declares
`LiveFetchHardened`), and then every fetch failed with
`fapihttp.ErrSSRFBlocked`: each token or ID token it should have
verified was refused instead, at runtime.

**What fails:** `NewJWKSIssuerKeySource` (and so `IssuerKeySource`),
with an error naming the host, such as `keys: NewJWKSIssuerKeySource:
jwksURI's host "127.0.0.1" is loopback, which fetcher never fetches
from`. A JWKS URI on a loopback IP literal, or on a name resolving to a
loopback address, was never fetched. What's new is `localhost`, or a
name under `.localhost`, that your resolver maps elsewhere, such as
through a hosts-file entry or a container network alias: the fetcher
fetched from that address if it was public or listed in
`AllowedPrivateHosts`, and the constructor now refuses the name itself.

**What to change:** in production, serve the JWKS at a name or address
that isn't loopback. For one on a private network, list its host in
`AllowedPrivateHosts` on both `fapihttp.Config` and
`fapihttp.TransportConfig`: see [Reaching a server on a private
interface](docs/PRODUCTION_CHECKLIST.md#reaching-a-server-on-a-private-interface).
For a loopback test server, give the fetcher a loopback exception
(`fapihttp.Config.AllowLoopbackHosts`) under development assurance, or,
for a verifier in the authorization server's own process, use
`keys.NewLocalIssuerKeys`, which fetches nothing.

### A malformed Trust Anchor Entity Identifier is refused when the resolver is built (federation, server)

**Affects:** `federation.NewResolver`, and `server.New` with
`Config.AutomaticRegistration.TrustAnchors` set, given a Trust Anchor
whose `EntityID` isn't a valid Entity Identifier (OpenID Federation 1.0
§1.2, `federation.ValidEntityID`): one that isn't an `https` URL with a
host, has a query, fragment or userinfo, ends its host with a dot, or
has a host that isn't ASCII.

**Why:** resolving a Trust Chain fetches its Trust Anchor's own Entity
Configuration, and the resolver never fetches one for such an
identifier. It was accepted, and then every resolution through that
Trust Anchor failed.

**What fails:** the constructor, with an error naming the Trust Anchor,
such as `server: Config.AutomaticRegistration.TrustAnchors[0].EntityID:
federation: entity identifier "http://ta.example.org" must be an https
URL with a host`. It fails even if other Trust Anchors in the list work,
and with any fetcher, one with a loopback exception included.

**What to change:** give `EntityID` exactly as the Trust Anchor
publishes it, as the `iss` and `sub` of its own Entity Configuration, or
remove the entry: no Trust Chain could end at it.

### A federation resolver over a hardened fetcher refuses a loopback Trust Anchor (federation, server)

**Affects:** `federation.NewResolver`, and `server.New` with
`Config.AutomaticRegistration.TrustAnchors` set, given a
`Dependencies.HTTP` (for `server.New`, `Dependencies.FederationHTTP`)
that is `fapihttp.Client.HardenedForProduction`, as
`AssuranceProduction` requires of the server's, and a Trust Anchor
whose `EntityID` is on a loopback host: `localhost` or a name under
`.localhost`, or a loopback IP literal (`127.0.0.0/8`, `[::1]`, or an
IPv4-mapped `[::ffff:127.0.0.1]`). A fetcher with a loopback exception,
for development, is unaffected.

**Why:** resolving a Trust Chain fetches its Trust Anchor's own Entity
Configuration, and such a fetcher never reaches a loopback address. The
resolver was built, and then every resolution through that Trust Anchor
failed with `fapihttp.ErrSSRFBlocked`, so no client registered through
it.

**What fails:** the constructor, with an error naming the Trust Anchor
and its host, such as `server:
Config.AutomaticRegistration.TrustAnchors[0].EntityID's host "127.0.0.1"
is loopback, which Dependencies.FederationHTTP never fetches from`. It
fails even if other Trust Anchors in the list work. A Trust Anchor on a
loopback IP literal, or on a name resolving to a loopback address, was
never fetched. What's new is `localhost`, or a name under `.localhost`,
that your resolver maps elsewhere, such as through a hosts-file entry or
a container network alias: the fetcher fetched from that address if it
was public or listed in `AllowedPrivateHosts`, and the constructor now
refuses the name itself.

**What to change:** remove a loopback Trust Anchor left over from
development. If it's a real one, serve its Entity Configuration under an
Entity Identifier that isn't loopback, and list a private host in
`AllowedPrivateHosts` on both `fapihttp.Config` and
`fapihttp.TransportConfig`. For a loopback test federation, give the
fetcher and its transport a loopback exception
(`AllowLoopbackHosts` on both) under development assurance.

## v0.97.0

### Withdrawing `offline_access` from a client stops its refreshes (server)

**Affects:** a server whose operators remove `offline_access` from a
client's `AllowedScopes` and expect the refresh tokens the client
already holds to keep working. That includes an automatically
registered Relying Party whose resolved `scope` no longer lists
`offline_access` after a superior's metadata policy changes.

**Why:** `offline_access` is the scope that lets a client hold a
refresh token (OpenID Connect Core §11). Removing it stopped the client
getting new refresh tokens, but not using the ones it had: a refresh of
the whole grant was refused with `invalid_scope`, as for any removed
scope, while a refresh narrowed to leave `offline_access` out (such as
`scope=openid accounts`) succeeded and returned the same refresh token,
until `Limits.RefreshTokenLifetime` ran out. `RefreshAccessToken` now
refuses a refresh token whose grant included `offline_access` once the
client's current registration doesn't allow it, whatever scope the
request asks for. It writes nothing to the store: allowed
`offline_access` again, the client can refresh the same tokens again,
as it can once registered again for the grant type a refresh token came
from. A grant without `offline_access` (one from `IssueRefreshToken`
needn't include it) is unaffected, and removing any other scope still
leaves the client refreshing with a narrower scope.

**What fails:** the client's refresh of a grant that included
`offline_access`, with `invalid_grant` (400) and the description "the
client is no longer registered for offline_access: authorize again",
whatever its `scope` parameter. A refresh of the whole grant was
refused with `invalid_scope` before.

**What to change:** nothing, if withdrawing `offline_access` was meant
to end the client's refreshes. To keep a client refreshing the grants
it holds, keep `offline_access` in its `AllowedScopes`. To end a
grant's refresh tokens for good, rather than until `offline_access` is
allowed again, revoke the grant:

```go
// a grant you gave a GrantID
err := srv.RevokeGrant(ctx, grantID)
// or every grant a user gave, with Dependencies.GrantRegistry set
n, err := srv.RevokeSubjectGrants(ctx, subject)
```

### `NewPublicClient` checks the issuer, endpoints and `MaxClockSkew` as `New` does (client)

**Affects:** a `client.PublicClientConfig` with

- under `AssuranceProduction`, an `Issuer`, `TokenEndpoint` or
  `RevocationEndpoint` parsed with `fapi.AllowLoopbackHTTP`;
- under `AssuranceProduction`, a `Limits.MaxClockSkew` outside 10 to 60
  seconds;
- a negative `Limits.MaxClockSkew`, at either assurance level;
- an `Issuer` containing a query, at either assurance level.

**Why:** `client.New` refuses each of these for a `Client`, and
`AssuranceProduction` promises https and FAPI 2.0's clock-skew window,
but `NewPublicClient` (new in v0.96.0) checked only its dependencies.
A loopback http endpoint failed at the first request instead, when the
hardened transport refused to dial it. An issuer with a query, which
RFC 8414 §2 rules out, became every `TokenSet.Issuer`. A zero
`MaxClockSkew` under production was reported as the clock reading too
far from the system's time, and a 10-minute one was accepted.

**What fails:** `NewPublicClient`, with an error naming the field, such
as "client: PublicClientConfig.TokenEndpoint was parsed with
fapi.AllowLoopbackHTTP, which is not permitted under
AssuranceProduction", "client: PublicClientConfig.Issuer must not
contain a query (RFC 8414 §2)" or "client:
PublicClientConfig.Limits.MaxClockSkew must be between 10s and 1m0s
under AssuranceProduction".

**What to change:** in production, use the authorization server's https
URLs; a loopback test server belongs under `AssuranceDevelopment`.
Parse the issuer with `fapi.ParseIssuerURL`, which refuses a query.
Set `Limits.MaxClockSkew` from 10 to 60 seconds under
`AssuranceProduction` and to zero or more under `AssuranceDevelopment`;
`RecommendedLimits()` sets 10 seconds.

### A client certificate outside its validity period no longer authenticates its client (server)

**Affects:** an authorization server whose clients authenticate with a
TLS client certificate that has expired, or isn't valid yet, at the
server's clock. Most likely a `self_signed_tls_client_auth` client
still presenting a registered certificate past its `notAfter`, since
nothing checked a self-signed certificate's validity period before;
an automatically registered (federation) Relying Party whose RP JWK
Set `x5c` certificate has expired is one too. A `tls_client_auth`
client, or one of its SAN siblings, is affected the same way under
`ClientCertificateChainVerifiedUpstream{}`, when the TLS termination
didn't already refuse the certificate, and under
`NoClientCertificateChainTrust{}`. Under `TrustedClientCAs` such a
certificate was already refused; only the error description changes.
In tests, a `fapitest` harness whose `Config.ClientAuthMethod` is a
certificate method fails once its `Clock` is advanced more than an
hour: its client certificate is valid for an hour from `New`.

**Why:** a `self_signed_tls_client_auth` client was authenticated by
its certificate's thumbprint alone (RFC 8705 §2.2 leaves validity
unspecified), so a registered certificate kept authenticating its
client for as long as its thumbprint stayed registered, years past its
expiry. Whoever held a retired certificate's key could still
authenticate as the client and obtain tokens bound to that certificate.
A certificate's own lifetime now bounds it, as `TrustedClientCAs`
already bounded a CA-issued one.

**What fails:** client authentication with such a certificate, at every
endpoint that authenticates a client (PAR, token, backchannel
authentication and revocation), is refused with 401 `invalid_client`
("client certificate is outside its validity period"). The period is
judged at `Dependencies.Clock`'s time, allowing `Limits.MaxClockSkew`
at both ends. Under `TrustedClientCAs`, an expired certificate now gets
this description instead of "client certificate does not chain to a
trusted root". A client that authenticates with `private_key_jwt` or a
Client Attestation and has its tokens bound to its certificate
(`SenderConstrainMTLS`) is unaffected: binding a token doesn't check
the certificate's validity period.

**What to change:** give each affected client a certificate within its
validity period. For a self-signed one, register the new certificate's
thumbprint in place of the old one's; from then on, remove a retired
certificate's thumbprint rather than waiting for it to expire, since
nothing else retires it sooner. A federated Relying Party publishes
its new certificate in its RP JWK Set. Make sure `Dependencies.Clock`
keeps accurate time: a clock wrong by more than `Limits.MaxClockSkew`
now refuses valid certificates too.

### Internal subjects may not begin with the pairwise Prefix (server)

**Affects:** a server with pairwise subjects and a non-empty
`Config.Subjects.Prefix` whose end users' internal subjects (the
`server.SubjectID`s you authenticate) can begin with that prefix, such
as `u:12345` under `pairwise.NewPrefix("u:")`. A server with only public
subjects, an empty prefix, or internal subjects that never begin with
the prefix is unaffected.

**Why:** a non-empty prefix is what `Server.SignUserInfoResponse` uses
to tell the `sub` a pairwise client was given from the user's internal
subject: its backstop for a UserInfo handler that passes
`AuthorizationContext.InternalSubject` where `ClientSubject` belongs.
An internal subject beginning with the prefix passed that check, so it
could be signed to a pairwise client, handing over the identifier its
pairwise `sub` exists to hide.

**What fails:** at a pairwise client, for a user whose internal subject
begins with the prefix:

- `CompleteAuthorization` returns an `AuthorizationLocalError` with
  `server_error`, and `CompleteBackchannelAuthentication` returns
  `server_error`; nothing is issued;
- `IssueAccessToken` and `IssueRefreshToken` return `server_error`;
- `Server.ClientSubject` returns `server_error`.

Public clients are unaffected. A grant made before this release keeps
the `sub` it was issued with: its code exchanges and it refreshes as
before.

`SignUserInfoResponse` also refuses, with `server_error`, a prefixed
`sub` whose body isn't the length your deriver always gives, when it is
`pairwise.NewHMAC`'s or `pairwise.NewReversible`'s, which catches the
internal subject of a grant made before this release. With a deriver
that has no fixed body length (`pairwise.NewMapping`, or one of your
own), the internal subject of such an earlier grant is not caught by
this backstop: only new grants are stopped, by the refusal above. The
`sub` an access token carries (what `serverresource.SignUserInfoResponse`
passes) is accepted as before, except after a switch to `NewHMAC` or
`NewReversible` from a deriver whose bodies have another length: signed
UserInfo for grants issued before the switch is then refused.

**What to change:** choose a `Prefix` your internal subjects can't
begin with (`ppid:` when they are numeric account IDs, say). A new
prefix gives every user a new `sub` at every pairwise client and ends
every pairwise grant at its next use (`invalid_grant`); giving only the
affected users new internal subjects changes only their `sub`s. Plan
either as an identity migration.

### A Trust Chain resolution stops after 30 seconds (federation, server)

**Affects:** a server using automatic registration
(`Config.AutomaticRegistration`), or code calling
`federation.Resolver.Resolve` (directly, or through `VerifyTrustMark`,
`CheckTrustMarkStatus`, `FetchHistoricalKeys` or `ResolveViaEndpoint`),
whose Trust Chains legitimately take longer than 30 seconds to resolve:
deep chains, or several authority hints, fetched over slow federation
endpoints.

**Why:** `Limits.MaxPathLength` and `Limits.MaxAuthorityHints` bound
how many fetches a resolution makes, and `fapihttp.Config.RequestTimeout`
how long each may take, but nothing bounded their sum. A federation
answering each fetch just within `RequestTimeout` could keep one
resolution going for (2 × `MaxPathLength` × `MaxAuthorityHints` + 1) ×
`RequestTimeout`, over eight minutes at 5, 5 and 10 seconds. Under
automatic registration it held one of the `MaxConcurrentResolutions`
places all that time, whether or not any request still waited on it,
so an unauthenticated caller naming slow Entity Identifiers could keep
every place held, and every new Relying Party was answered
`server_error` meanwhile.

The new `federation.Limits.MaxResolutionDuration`
(`server.AutomaticRegistrationConfig.MaxResolutionDuration`) bounds
each resolution. Zero means `federation.DefaultMaxResolutionDuration`,
30 seconds. Automatic registration holds a client's whole registration
to it, its `jwks_uri` fetch included, and a `client_id` that isn't an
Entity Identifier no longer takes a place at all.

**What fails:** a resolution still running 30 seconds after it started
returns an error wrapping `context.DeadlineExceeded` ("resolving ...
took longer than the max resolution duration"). For automatic
registration, the requests waiting on it get `invalid_client`, as for
any other `client_id` that doesn't resolve, and the failure is reported
to `OnResolutionFailure` and remembered for `FailureCacheAge`. The
hook's `ctx` has then already ended: a hook doing I/O with it should
detach it with `context.WithoutCancel`. `federation.NewResolver`, and so
`server.New`, refuses a negative `MaxResolutionDuration`.

**What to change:** nothing, unless such failures show up in
`OnResolutionFailure`. Then raise the bound:

```go
// server.New
cfg.AutomaticRegistration.MaxResolutionDuration = time.Minute

// federation.NewResolver
federation.Limits{
	// ...
	MaxResolutionDuration: time.Minute,
}
```

A longer bound lets a slow federation hold each `MaxConcurrentResolutions`
place for that much longer.

### Automatic registration refuses encryption the server doesn't offer (federation, server)

**Affects:**

- A server with automatic registration whose federated Relying Parties
  ask for encrypted ID tokens (`id_token_encrypted_response_alg` and
  `id_token_encrypted_response_enc`) or UserInfo responses
  (`userinfo_encrypted_response_alg` and
  `userinfo_encrypted_response_enc`) with an algorithm its
  `Algorithms.IDTokenEncryptionKeyManagement`,
  `IDTokenEncryptionContentEncryption`,
  `UserInfoEncryptionKeyManagement` or
  `UserInfoEncryptionContentEncryption` leaves out. With those sets
  empty, the default, that's every Relying Party asking for encryption.
- Code that builds a `federation.AutomaticClientRepository` itself.
  `federation.AutomaticRegistrationConfig` has four new sets, which
  `New` fills from the server's: left empty, they refuse every Relying
  Party asking for encryption.

**Why:** such a Relying Party used to be registered with its pair
copied unchecked. The server never sends an unencrypted response in
place of an encrypted one, so its token requests failed with
`server_error` after the end user had authenticated and consented,
once the authorization code or `auth_req_id` was spent, and its retry
was audited as reuse of the code. OpenID Federation 1.0 §12.1.1.1.2
says the OP should verify the Relying Party's resolved metadata, and
automatic registration already refused a `subject_type` the server
doesn't issue.

**What fails:** the Relying Party's registration. The request is
answered `invalid_client`, and `OnResolutionFailure` receives an error
naming the parameter, such as `id_token_encrypted_response_alg
RSA-OAEP-256 is not one this OP encrypts ID tokens with`. Most such
Relying Parties couldn't sign anyone in before. One that never asked
for `openid`, or whose UserInfo responses your handler never signed,
did work, and is now refused too. A server issuing no ID tokens
(`OAuthOnly`) still leaves the ID token pair unchecked.

**What to change:** nothing, to refuse these Relying Parties at
registration. To serve one encrypted responses, add its algorithms to
the sets (which need `Dependencies.ClientEncryptionKeys`). `New` now
wraps that source in `federation.AutomaticClientEncryptionKeySource`,
which encrypts to a key in the Relying Party's own `jwks` or
`jwks_uri`, so the Relying Party has to publish one for its algorithm
(see the [federation guide](docs/guides/openid-federation.md)). Your
source keeps answering for statically registered clients, and is no
longer asked about an automatically registered one: a source that
resolved federated Relying Parties' keys by Entity Identifier itself
stops being used for them. An embedder building the repository itself
passes the server's sets, and wraps its key source:

```go
federation.AutomaticRegistrationConfig{
	// ...
	IDTokenEncryptionKeyManagementAlgorithms:      srvCfg.Algorithms.IDTokenEncryptionKeyManagement,
	IDTokenEncryptionContentEncryptionAlgorithms:  srvCfg.Algorithms.IDTokenEncryptionContentEncryption,
	UserInfoEncryptionKeyManagementAlgorithms:     srvCfg.Algorithms.UserInfoEncryptionKeyManagement,
	UserInfoEncryptionContentEncryptionAlgorithms: srvCfg.Algorithms.UserInfoEncryptionContentEncryption,
}
// ...
encryptionKeys, err := federation.NewAutomaticClientEncryptionKeySource(staticEncryptionKeys, repo)
```

### CheckClientRegistration, PAR and CIBA check a client's encryption algorithms (server)

**Affects:**

- A deployment that refuses to start, or to register a client, on any
  `Server.CheckClientRegistration` error. It now also reports a
  client's ID token encryption pair
  (`storage.RegisteredClientConfig.IDTokenEncryptionKeyManagement` and
  `IDTokenEncryptionContentEncryption`), for a client that may ask for
  `openid`, and its UserInfo encryption pair, when either algorithm
  isn't in `Config.Algorithms`' matching set. A client it used to
  accept can now stop it starting: a statically registered client with
  a UserInfo pair the server doesn't encrypt with, say, unnoticed
  because your UserInfo handler never signs a response for it.
- A client registered for an ID token encryption pair outside those
  sets. Its pushed authorization request asking for `openid`, and its
  CIBA request, now fail with `server_error` before the end user is
  asked anything.

**Why:** the pair was checked only when the ID token was issued, after
the end user had authenticated and consented. The token endpoint then
answered `server_error` once the authorization code or `auth_req_id`
was spent, and the client's retry was audited as reuse of the code.
Nothing reported such a client in advance, although the crypto-agility
guide said `CheckClientRegistration` would.

**What fails:** `CheckClientRegistration` returns an error naming the
client's field and the server's set, such as `its ID tokens can't be
encrypted as it registered: the client's IDTokenEncryptionKeyManagement
RSA-OAEP-256 isn't in Config.Algorithms.IDTokenEncryptionKeyManagement
[]`. The pushed authorization request and the CIBA request answer
`server_error` ("the client's ID token encryption algorithms are not
ones this server encrypts with"), where the token endpoint used to fail
after the code was spent. A client whose pair the sets hold is
unaffected: `CheckClientRegistration` still doesn't resolve its
encryption key, so a key `Dependencies.ClientEncryptionKeys` can't find
still fails only when the response is encrypted.

**What to change:** fix the client's registration (a pair the server
encrypts with, or none for unencrypted responses), or add its
algorithms to `Config.Algorithms.IDTokenEncryptionKeyManagement` and
`IDTokenEncryptionContentEncryption`, or the UserInfo sets, with a
`Dependencies.ClientEncryptionKeys` that resolves its key.

### `ResolveViaEndpoint` checks the Trust Anchor the response's `trust_chain` ends at (federation)

**Affects:** code calling `federation.Resolver.ResolveViaEndpoint`
whose resolver answers with an empty or `null` `trust_chain`, one whose
last entry isn't an Entity Statement, or one ending at a Trust Anchor
other than the request's `TrustAnchor`.

**Why:** `ResolveViaEndpoint` read the `trust_chain` claim only as an
array of strings. A resolver that ignored the `trust_anchor` parameter
and resolved the subject under another Trust Anchor, even another one
the `Resolver` trusts with a laxer metadata policy, had its metadata
returned as if resolved under the one asked for, with nothing in the
result saying otherwise. OpenID Federation 1.0 §8.3.1 says the resolver
MUST use the requested Trust Anchor, and §8.3.2 requires the chain from
the subject to it. The resolver is still trusted for an authentic
answer (§8.3.3): this is a consistency check, not a verification of the
chain.

**What fails:** after the response's signature is verified, a
`trust_chain` that is empty or `null` ("resolve response's trust_chain
is empty"), whose last entry isn't an Entity Statement JWT ("does not
end with an Entity Statement"), or whose last entry isn't issued by the
requested Trust Anchor ("trust_chain ends at ..., not the requested
trust anchor ...") is refused. That last entry is the Trust Anchor's
own Entity Configuration, or its Subordinate Statement about the next
entity down when the chain leaves the Entity Configuration out, as §4
allows; either is accepted. Only that entry is parsed, and its
signature isn't checked. A resolve endpoint built on
`ResolveIssuer.Response` already answers this way.

**What to change:** nothing if your resolver follows §8.3. One that
doesn't has to resolve under the `trust_anchor` it is sent and return
that chain; until it does, resolve the subject yourself with
`Resolver.Resolve`. The new `ResolveResponseClaims.TrustAnchor` field
names the Trust Anchor the response was resolved under, as
`ResolvedEntity.TrustAnchor` does for `Resolve`:

```go
claims, err := resolver.ResolveViaEndpoint(ctx, federation.ResolveRequest{
	Endpoint: taID + "/resolve", ExpectedIssuer: taID,
	Subject: opID, TrustAnchor: taID,
})
if err != nil {
	return err
}
// claims.TrustAnchor == taID
```

### The client keeps its DPoP nonce across unrelated errors (client)

Not a breaking change: it's here for a custom `DPoPNonceCache`, and for
anyone counting the client's requests.

**Affects:** a `Client`, `PublicClient` or `ResourceClient` under
`SenderConstrainDPoP` (the default) talking to a server that requires
DPoP nonces, and a `DPoPNonceCache` of your own.

**Why:** after any 4xx that wasn't a `use_dpop_nonce` challenge, the
client forgot the nonce it held and ignored the error's `DPoP-Nonce`
header. RFC 9449 §8.2 has a client use the nonce the server last
supplied "until the authorization server supplies a new nonce", and §8
lets a server supply one on an error. So the request after an
`invalid_grant`, a CIBA `authorization_pending` or a resource server's
`403 insufficient_scope` was challenged and retried, an extra round
trip, even when the error carried the current nonce, as FAPIgo's own
server's errors do.

**What fails:** nothing that worked before. A 4xx carrying a valid
`DPoP-Nonce` (`1*NQCHAR`, at most 1024 bytes) now has it cached, as a
success does, and a 4xx without one leaves the cached nonce alone. The
client forgets it, calling `DPoPNonceCache.Set` with `""`, only after a
`431` or an error refusing the request's proof or nonce
(`invalid_dpop_proof`, or a `use_dpop_nonce` with no usable nonce) that
supplies none. A 5xx still changes nothing.

**What to change:** nothing. A custom `DPoPNonceCache` now sees `Set`
with nonces from error responses, and `Set` with `""` less often.

### A `client_notification_token` needs 22 characters before its `=` padding (server)

**Affects:** a CIBA client registered for ping delivery whose
`client_notification_token` has fewer than 22 characters before its
trailing `=`, such as `a` followed by 21 `=`, or ends with more than
two `=`. Tokens from FAPIgo's own `client` (43 characters, unpadded)
and base64 encodings of 16 or more random bytes are unaffected.

**Why:** the 22-character floor, added in v0.82.3, refuses a token too
short to hold the 128 bits of entropy CIBA §7.1 requires, but it
counted the `=` padding, which carries none. A token of one character
and 21 `=`, about 6 bits, passed, and the server later presented it as
the bearer token authenticating its ping to the client. The floor now
counts only the characters before the padding. More than two `=` pads
nothing in base64, so a token ending with more is refused too, though
RFC 6750's Bearer syntax allows it. The floor is a length check, not an
entropy measurement: generating the token randomly is still the
client's job.

**What fails:** nothing at startup. The backchannel authentication
request is refused with 400 `invalid_request` ("client_notification_token
must be a bearer token of at most 1024 characters, with at least 22
before its '=' padding and at most two '='"). The 1024-character
maximum still counts the whole token, padding included.

**What to change:** have the client send at least 128 random bits: 16
random bytes are 22 characters in unpadded base64url, or 22 and `==` in
padded base64.

### Automatic registration refuses a client assertion algorithm the server doesn't accept (federation, server)

**Affects:**

- A server with automatic registration whose federated Relying Parties
  name a `token_endpoint_auth_signing_alg` its
  `Algorithms.ClientAssertion` leaves out (ES512 or ML-DSA-87 on a
  server without `ExtensionAlgorithms`, say), or list none of that set
  in `token_endpoint_auth_signing_alg_values_supported`.
- Code that builds a `federation.AutomaticClientRepository` itself with
  `AutomaticRegistrationConfig.ClientAssertionAlgorithms` set: the same
  applies against that set. Left empty, it still leaves the algorithms
  a Relying Party names unchecked.

**Why:** automatic registration held each Relying Party's request
object, ID token, JARM and UserInfo algorithms to the server's set for
that purpose, but not its client assertion algorithms. Such a Relying
Party was registered with the algorithm it named, and `OnRegistered`
reported it, but every request it then authenticated was refused with
`invalid_client` ("client assertion algorithm is not permitted"), the
reason reaching neither `OnResolutionFailure` nor the audit event. A
list was registered whole, algorithms the server refuses included.

**What fails:** the Relying Party's registration. The request is
answered `invalid_client`, `OnResolutionFailure` receives an error
naming the parameter, such as `token_endpoint_auth_signing_alg "ES512"
is not one this OP accepts client assertions signed with`, and the
failure is remembered for `FailureCacheAge`. The Relying Party isn't
given another algorithm from its list instead: it signs with the one
it named. No such Relying Party could authenticate before: it now
fails at registration rather than at every request. One listing its
algorithms in `token_endpoint_auth_signing_alg_values_supported` alone
is registered with those of them the server accepts, and authenticates
as before;
`OnRegistered` now reports only those. One listing `private_key_jwt`
only in `token_endpoint_auth_methods_supported`, beside another method
it can use, is now registered for that method alone.

**What to change:** nothing, to refuse these Relying Parties at
registration. To serve one, have it name an algorithm in your
`Algorithms.ClientAssertion`, or add its algorithm there (ES512 and
the ML-DSA algorithms need `ExtensionAlgorithms`). An embedder building
the repository itself passes the server's set, as `New` does:

```go
federation.AutomaticRegistrationConfig{
	// ...
	ClientAssertionAlgorithms: srvCfg.Algorithms.ClientAssertion,
}
```

### `IssueAccessToken` and `IssueRefreshToken` check and issue for the client as it authenticated (server)

**Affects:** an embedder serving its own grant
(`Config.AdditionalGrantTypes`) that, after `AuthenticateAttestedClient`
returned a `server.AttestedClient`, replaces its `Client` with another
`storage.RegisteredClient` of the same client ID, such as one looked up
again from the client store or built with `storage.NewRegisteredClient`,
before passing it to `IssueAccessToken` or `IssueRefreshToken`. An
embedder that passes the `AttestedClient` as returned is unaffected.

**Why:** both documented that an `AttestedClient` whose `Client` was
changed is refused, but they compared only its client ID with the one
authenticated, then checked the grant against, and issued for, whatever
registration `Client` held. A replacement with wider `AllowedScopes`,
`AllowedResources` or `AuthorizationDetailsTypes`, another sender
constraint or another subject type had grants checked against a
registration the server never authenticated. Each now keeps its own
copy of the client as authenticated, and `Client` is there to read.

**What fails:** nothing at startup. With such a replacement:

- a scope, resource or authorization details type only the replacement
  allows is refused, with `invalid_scope`, `invalid_target` or
  `invalid_authorization_details`;
- a `Binding` of the replacement's sender constraint, where the
  authenticated registration has the other one, is refused with
  `server_error`;
- what is issued follows the authenticated registration: the `sub` is
  derived for its subject type and sector, and the default audience for
  its `AllowedResources`. A scope or resource the replacement didn't
  allow, but the authenticated registration does, is now issued.

A `Client` naming another client is refused with `server_error`, as
before. The failure audit event now names the client that
authenticated rather than the one `Client` names, and no client for an
`AttestedClient` that `AuthenticateAttestedClient` didn't return.

**What to change:** pass the `AttestedClient` exactly as
`AuthenticateAttestedClient` returned it for the request. To grant less
than the client's registration allows, narrow the request's `Scope`,
`AuthorizationDetails` and `Resources`, not its `Client`. A change to
the client's registration in your store applies from the client's next
authentication.

```go
attested, err := srv.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
if err != nil {
	return err
}
binding, err := srv.VerifyTokenRequestBinding(ctx, attested.Client, req)
if err != nil {
	return err
}
result, err := srv.IssueAccessToken(ctx, server.IssueAccessTokenRequest{
	GrantType: grantType, Client: attested, Binding: binding,
	Subject: subject, Scope: granted, // narrowed here, not in attested.Client
})
```

### PAR and CIBA refuse a certificate-bound client's `dpop_jkt` and ignore its DPoP header (server)

**Affects:** a client registered `storage.SenderConstrainMTLS` (its
tokens bound to its TLS client certificate) that sends a `dpop_jkt`
parameter, or a `DPoP` header, with its pushed authorization request
or its CIBA backchannel authentication request. An automatically
registered (federation) Relying Party declaring
`tls_client_certificate_bound_access_tokens` is registered that way.
FAPIgo's own `client` package sends neither for such a client.

**Why:** both endpoints bound the authorization code or `auth_req_id`
to the key the `dpop_jkt` named, or to the DPoP proof's key, whatever
the client was registered for. The token endpoint ignores an mTLS-bound
client's DPoP proofs and looks its codes and `auth_req_id`s up under no
DPoP key, so it never found one bound to a key: once the end user had
authenticated and consented, every exchange or poll answered
`invalid_grant` ("code is invalid, expired, or already used", or
"auth_req_id is invalid or unknown") until the code or request
expired, with nothing in the audit trail but `invalid_grant`. Both
endpoints now apply the token endpoint's policy for such a client.

**What fails:** a pushed authorization or CIBA request from such a
client carrying `dpop_jkt`, as a plain parameter or inside its signed
request, is refused with 400 `invalid_request` ("dpop_jkt is not
accepted from a client whose tokens are bound to its TLS client
certificate") before anything is stored or the end user is asked
anything. No flow that used to complete fails: such a request was
accepted, but its code or `auth_req_id` could never be redeemed.

A single `DPoP` header from such a client is now ignored, as the token
endpoint ignores it: it isn't verified, so a proof that used to be
refused (`invalid_dpop_proof`, or `use_dpop_nonce` without the server's
nonce) no longer is, and the code or `auth_req_id` redeems over mTLS
with a certificate-bound token. More than one `DPoP` header is still
refused with `invalid_dpop_proof`, from any client. A client registered
`SenderConstrainDPoP` is unaffected, whichever way it authenticates.

**What to change:** nothing on the server. A client registered for
certificate-bound tokens stops sending `dpop_jkt`; its `DPoP` header
may stay. A client that wants DPoP-bound tokens is registered
`SenderConstrainDPoP`:

```go
storage.RegisteredClientConfig{
	// ...
	SenderConstrain: storage.SenderConstrainDPoP, // the zero value
}
```

### A production client refuses a loopback issuer or endpoint over https too (client, *production only*)

**Affects:** under `AssuranceProduction`, a `client.Config` whose
`Issuer` or any `Endpoints` URL, or a `client.PublicClientConfig` whose
`Issuer`, `TokenEndpoint` or `RevocationEndpoint`, is on a loopback
host: `localhost` or a name under `.localhost`, with or without a
trailing dot (RFC 6761 §6.3 reserves them all for loopback), or a
loopback IP literal (`127.0.0.0/8`, `[::1]`, or an IPv4-mapped
`[::ffff:127.0.0.1]`). That includes `NewFromDiscovery` given metadata
from such a server, or a loopback mTLS endpoint alias. `RedirectURI`
is unaffected: a native app's loopback redirect stays valid.

**Why:** `AssuranceProduction` requires `Dependencies.HTTP` from
`fapihttp.NewClient` with no loopback exception, and that transport
refuses to dial any loopback address. `New` and `NewPublicClient`
refused only plain http there (a URL parsed with
`fapi.AllowLoopbackHTTP`), so `https://127.0.0.1:8443` passed
construction and every request to it failed with "fapihttp: target
address is not allowed".

**What fails:** `New`, `NewFromDiscovery` and `NewPublicClient`, with an
error naming the field and its host, such as `client:
Config.Endpoints.Token's host "127.0.0.1" is loopback, which is not
permitted under AssuranceProduction`. Every request a client sent to
such a URL already failed. What's new is that a client which used one
for only some calls (a loopback `Endpoints.UserInfo` or `Revocation`,
say), or named only its issuer or authorization endpoint there, which
it never dials itself, no longer starts.

**What to change:** in production, reach the authorization server at an
address that isn't loopback. To run a production configuration on one
machine, serve the authorization server on a private interface address
and list it in `fapihttp.TransportConfig.AllowedPrivateHosts` (and in
`fapihttp.Config.AllowedPrivateHosts` for a discovery or JWKS fetcher),
with `RootCAs` for its certificate's issuer: see [Reaching a server on
a private interface](docs/PRODUCTION_CHECKLIST.md#reaching-a-server-on-a-private-interface).
A loopback test server belongs under `AssuranceDevelopment`.

### Cookies sealed by an earlier version no longer open (client/sessioncookie, server/interactioncookie)

**Affects:** a client using `client/sessioncookie`, and an
authorization server using `server/interactioncookie`, for the flows
in progress while it upgrades.

**Why:** a sealed cookie's AEAD additional data bound the cookie's name
and the format, but not which of the two packages sealed it. A
`sessioncookie.Cookie` and an `interactioncookie.Cookie` given the same
key and cookie name, which both packages' docs already forbid, opened
each other's values: `sessioncookie`'s `Read` returned an interaction
cookie's `InteractionHandle` as its `SessionHandle`, with a nil error.
That handle names no authorization session, so the callback was still
refused, but the binding now holds by construction: a sealed value
binds the package too, in a new format (version 2).

**What fails:** nothing at startup. A cookie sealed by an earlier
version doesn't open: `sessioncookie`'s `Read` answers `ErrNoSession`
for it, and `interactioncookie`'s `Read` answers `ErrNoInteraction`, as
for any cookie that doesn't open. Neither cookie outlives the flow it
binds: a session cookie expires with its `AuthorizationSession`
(`Limits.SessionLifetime`), an interaction cookie with its
`InteractionHandle` (`Limits.InteractionLifetime`). So only a flow
begun before the upgrade and finished after it fails: a callback
arriving after the client upgrades, or a consent form submitted after
the authorization server upgrades. The user starts again, once. Nobody
already signed in is affected, since neither cookie holds a sign-in.
During a rolling upgrade, a flow begun on an instance of one version
and finished on an instance of the other fails the same way, in either
direction.

**What to change:** nothing, in code or configuration. Keep giving
each package its own keys and cookie name, as their docs say. Two
`Cookie`s of one package under one key and name still open each
other's values, which is how instances share them, so a different
issuer, client registration or tenant still needs its own keys, or at
least its own name.

### Pushed requests and interactions are stored under digests covering the issuer (server, storage)

**Affects:** every server, once, at deploy: an authorization in
progress across the upgrade fails. No code changes.

**Why:** the digests a pushed authorization request and an interaction
are stored under (`NewPARRecord.Reference`, which
`BeginAuthorizationTransaction.Reference` and
`LookupPushedRequestTransaction.Reference` name, and
`BeginAuthorizationTransaction.Handle`, which
`CompleteAuthorizationTransaction.Handle` and
`LookupAuthorizationTransaction.Handle` name) didn't include the
server's issuer, as those of codes, refresh tokens and `auth_req_id`s
didn't before v0.85.0. Two servers of different issuers sharing one
`TransactionStore` and `ReplayStore` found each other's records, and
changed them before refusing them as another issuer's:

- one server's `request_uri` presented to the other's
  `BeginAuthorization` claimed one of the `request_uri`'s eight
  interaction slots and stored a copy of the pushed request under a
  handle nobody held, so after eight such requests the server that
  issued it refused its own end user with `invalid_request_uri`
  ("request_uri has begun too many interactions");
- one server's interaction handle presented to the other's
  `CompleteAuthorization` spent the interaction and its `request_uri`,
  so the server that began it could no longer complete it, complete
  another interaction begun for the same `request_uri`, or begin a new
  one.

Each digest now also covers the issuer, length-prefixed, behind a new
domain-separation prefix: a `request_uri` or interaction handle
presented to a server of another issuer is unknown to the store, and
nothing is claimed, stored or spent.

**What fails:** a pushed request or interaction stored before the
upgrade is under a digest the upgraded server no longer computes, so
each authorization in progress at deploy fails once:

- A `request_uri` pushed before the upgrade (live for
  `Limits.PushedRequestLifetime`) is unknown: `BeginAuthorization`
  answers a `LocalErrorResponse` with `invalid_request_uri`
  ("request_uri is invalid, expired, or already used"), as for one
  never pushed. The end user sees your local error page instead of the
  login page, and nothing is sent back to the client.
- An interaction begun before the upgrade (live for
  `Limits.InteractionLifetime`) is unknown: `CompleteAuthorization`
  answers an `AuthorizationLocalError` with `invalid_request`
  ("interaction handle is invalid, expired, or already used"), and
  `LookupInteraction` refuses it with the same error. The end user
  signing in sees your local error page instead of being redirected to
  the client.
- In either case the end user starts again from the client, which
  pushes a new request. During a rolling deploy this lasts until every
  instance is upgraded: upgraded instances and the others don't find
  each other's pushed requests or interactions.
- Rows a `TransactionStore` holds for the old digests, and their
  interaction slots in the `ReplayStore`, are no longer reachable
  through the server and expire as usual. Codes already issued, refresh
  tokens and CIBA requests are unaffected.

**What to change:** nothing in code, and no store migration: `memstore`,
`sqlstore` and any custom `TransactionStore`, `PushedRequestLookup` or
`InteractionLookup` key records by whatever digest the server hands
them. To fail as few authorizations as possible, deploy when few are in
progress. Servers of different issuers sharing one store need nothing
more; each now sees only its own pushed requests and interactions,
though keeping each issuer's records apart, as the `storage` package
documentation advises, is still the better setup.

### A JWK or JWK Set may not repeat a member name (keys, server, resource, client, federation)

**Affects:** a deployment reading a JWK Set that repeats a member name
at any depth, exactly or as a case variant (`"kid"` twice, or `"use"`
and `"USE"`), identical copies included: a client's set given in
`keys.ClientKeyMaterial.JWKS`, read by `keys.ClientJWKSSource` (inline
or at its `jwks_uri`, sqlstore's `DB.ClientKeys` included) or by
`keys/ephemeral`'s `ClientKeySource`; an authorization server's set
read by `keys.JWKSIssuerKeySource`, which the `client` and `resource`
packages verify its tokens with; a federated Relying Party's
`jwks_uri`; the `JWKS` given to `federation.NewHistoricalKeysIssuer`;
and an entry of a Federation Historical Keys response. A JWK in a JWS
or JWE header or a client attestation's `cnf`, and a JWK Set inside an
Entity Statement, were already refused for a repeat (v0.81.0), and
sqlstore already refused a client's inline `jwks` repeating a member
exactly.

**Why:** RFC 7517 §4 and §5 require the member names of a JWK and of a
JWK Set to be unique, and let a parser refuse a repeat or keep its
last copy. These parsers kept encoding/json's last copy, where another
reader of the same set may keep the first: an entry with
`"kid":"k1","kid":"k2"` was the key for `k2` here and for `k1` there,
and one with `"use":"enc","use":"sig"` a verification key here and an
encryption key there. A repeated `"keys"` gave the set itself two
readings. Refusing leaves none for two readers to disagree on, as for
JOSE headers, metadata and Entity Statements.

**What fails:**

- An entry of a set (one key in its `keys` array) that repeats a member
  is skipped, as an entry whose key doesn't parse already was: nothing
  is verified with its key or encrypted to it. A set left with no usable
  key is refused as before: `jwks contains no usable keys` from
  `keys.NewStaticClientKeys` and `keys.ClientJWKSSource`, and `keys: jwks
  document contains no usable keys` from `keys.JWKSIssuerKeySource`.
- A set that repeats a member outside its entries (`"keys"` twice, or a
  repeat inside another of its members) is refused whole, with an error
  such as `malformed jwks: strictjson: duplicate member name "keys"`:
  by `keys.NewStaticClientKeys` and `federation.NewHistoricalKeysIssuer`
  at construction, by `keys.ClientJWKSSource` and
  `keys.JWKSIssuerKeySource` when they parse or fetch it, and by
  automatic registration when it fetches a Relying Party's `jwks_uri`.
- The server answers a client whose key is lost this way as one that
  never registered the key: a client assertion with 401
  `invalid_client` ("no matching client key"), a request object with
  `invalid_request_object` and a signed CIBA request with
  `invalid_request`, both with the same description. The client and the
  resource server can't verify a token signed with a key lost this way,
  nor, when an authorization server's whole set is refused, any of its
  tokens, as when its `jwks_uri` can't be fetched.

**What to change:** nothing in your code. Whoever publishes such a JWK
Set writes each member of each key once, spelled one way; a set built
with `json.Marshal` from Go values, or with `keys.PublicJWKS`, never
repeats one.

### Automatic registration holds a singular parameter to the policy on its list (federation, server)

**Affects:** a server with automatic registration in a federation where
a superior publishes a `subset_of` or `one_of` metadata policy on one of
the OpenID Connect RP Metadata Choices 1.0 list parameters automatic
registration reads: `token_endpoint_auth_methods_supported`,
`token_endpoint_auth_signing_alg_values_supported`,
`id_token_signing_alg_values_supported`,
`authorization_signing_alg_values_supported`,
`userinfo_signing_alg_values_supported` or
`request_object_signing_alg_values_supported`. Only Relying Parties
whose metadata lacks that list, once every superior's policy has
applied, are affected. Code building a
`federation.AutomaticClientRepository` itself is affected the same way.

**Why:** OpenID Federation 1.0 §6.1.3.1.5 applies `subset_of` (and
§6.1.3.1.4 `one_of`) only to a parameter that is present. A Relying
Party naming only `id_token_signed_response_alg` PS256, under a
`subset_of` of ES256 on `id_token_signing_alg_values_supported`, was
registered with PS256, while one naming PS256 in both parameters was
refused, since its singular value must be among its list (RP Metadata
Choices 1.0 §2) and the policy had taken PS256 out of the list.
Automatic registration already held a value chosen from the list to the
policy on the singular parameter; it now also holds the singular
parameter to the policy on the list, for every pair it reads. So does a
value chosen from the server's own algorithms for a Relying Party
naming neither parameter. This is stricter than §6.1.3.1.5 read
literally, which leaves a parameter the policy doesn't name alone: a
superior narrowing the algorithms or methods its subordinates may list
means the ones they may use, whichever parameter names them.

**What fails:** the Relying Party's registration. The request is
answered `invalid_client`, the failure is remembered for
`FailureCacheAge`, and `OnResolutionFailure` receives an error such as
`token_endpoint_auth_method "private_key_jwt" is not permitted by the
metadata policy`, `token_endpoint_auth_signing_alg "ES256" is not
permitted by the metadata policy`, or, for the ID token, JARM, UserInfo
and request object algorithms, `no algorithm id_token_signed_response_alg
or id_token_signing_alg_values_supported names is one this OP signs ID
tokens with, permitted by the entity's requirements and the metadata
policy`. A Relying Party naming neither parameter now gets the first of
the server's ID token or JARM algorithms the list's policy permits,
which may differ from the one it got before, and may sign client
assertions only with those of the server's algorithms it permits. It
fails to register when the policy permits none of them.

**What to change:** nothing, to hold these Relying Parties to the
superior's policy. A Relying Party refused this way names a value the
policy permits, or lists its choices in the list parameter instead,
where the policy narrows them. A superior that didn't mean to restrict the
singular value widens its `subset_of` or `one_of` on the list, for
instance:

```json
{
  "openid_relying_party": {
    "id_token_signing_alg_values_supported": {"subset_of": ["ES256", "PS256"]}
  }
}
```

## v0.93.0

### Automatic registration chooses each Relying Party's signing algorithms from its metadata (federation, server)

**Affects:**

- Code that builds a `federation.AutomaticClientRepository` itself. In
  `federation.AutomaticRegistrationConfig`, the sets
  `IDTokenSigningAlgorithms` and `UserInfoSigningAlgorithms` replace
  `IDTokenSigningAlgorithm` and `UserInfoSigningAlgorithm`.
  `RequestObjectAlgorithms` and `AuthorizationResponseSigningAlgorithms`
  are new.
- A server with automatic registration whose federated Relying Parties
  name request object or JARM algorithms it doesn't offer, or list only
  algorithms it doesn't offer (see "What fails").

**Why:** an automatically registered Relying Party gets no
registration response, so OpenID Connect RP Metadata Choices 1.0 has
it list the algorithms it supports (`id_token_signing_alg_values_supported`
and its siblings), and the OP choose. FAPIgo signed every federated
Relying Party's responses with the server's one algorithm per purpose.
It refused a server offering several, ignored JARM and the lists, and
registered a request object algorithm without checking it against the
server's set.

Each Relying Party is now registered with one algorithm for ID tokens,
JARM responses (under `ProfileFAPISecurityWithMessageSigning`), UserInfo
responses and request objects. The algorithm comes from the server's
set for that purpose. Registration uses the Relying Party's singular
parameter when the server offers it, and otherwise the first algorithm
in the server's set that the Relying Party's list names. A superior's
metadata policy on the singular parameter bounds the choice, and so
does the new `AutomaticRegistration.EntityRequirements` hook, which
holds a given Relying Party to the algorithms you choose. The new
`OnRegistered` hook reports what each Relying Party advertised and was
given. `New` no longer refuses an `Algorithms.IDToken`, `JARM` or
`UserInfo` set of several algorithms while automatic registration is
enabled.

**What fails:** the Relying Party's registration. The request is
answered `invalid_client`, and `OnResolutionFailure` receives an error
naming the parameter. This happens to a Relying Party:

- whose `request_object_signing_alg` isn't in `Algorithms.RequestObject`.
  It used to be registered, and every request object it sent refused;
- whose `authorization_signed_response_alg` isn't in `Algorithms.JARM`,
  under `ProfileFAPISecurityWithMessageSigning`. That parameter used to
  be ignored;
- whose singular parameter isn't among its own list beside it, such as
  an `id_token_signed_response_alg` missing from its
  `id_token_signing_alg_values_supported`;
- whose list names no algorithm the server offers for that purpose,
  including `userinfo_signing_alg_values_supported` and
  `request_object_signing_alg_values_supported` when the server signs
  UserInfo responses or accepts request objects;
- that leaves `id_token_signed_response_alg` or
  `authorization_signed_response_alg` out while a superior's metadata
  policy on it forbids every algorithm the server offers.

A server with one algorithm per set registers every other Relying Party
as before, with the same algorithm.

**What to change:** an embedder building the repository itself passes
the server's sets:

```go
federation.AutomaticRegistrationConfig{
	// ...
	ClientAssertionAlgorithms: srvCfg.Algorithms.ClientAssertion,
	RequestObjectAlgorithms:   srvCfg.Algorithms.RequestObject,
	IDTokenSigningAlgorithms:  srvCfg.Algorithms.IDToken, // nil under OAuthOnly
	UserInfoSigningAlgorithms: srvCfg.Algorithms.UserInfo,
	// Under ProfileFAPISecurityWithMessageSigning only:
	AuthorizationResponseSigningAlgorithms: srvCfg.Algorithms.JARM,
}
```

A set left empty means the server doesn't do that, and the Relying
Party's parameters for it go unread. With `RequestObjectAlgorithms`
empty, no Relying Party is registered for request objects. A federated
Relying Party listing several request object algorithms should also
name its preference in `request_object_signing_alg`: it never learns
which one it was given.

## v0.92.0

### Go 1.27.5 is the minimum Go version (this module and sqlstore)

**Affects:** every project building this module, or `sqlstore` from
v0.16.0, with Go 1.26. In particular, a build that pins its toolchain
with `GOTOOLCHAIN=local`, such as one using a distribution's Go
package or building offline, stops compiling until it moves to Go 1.27.

**Why:** Go 1.27 adds the standard library's ML-DSA package
(`crypto/mldsa`), and it honours an explicit list of hybrid
post-quantum key exchanges in `tls.Config.CurvePreferences` even under
`GODEBUG=tlsmlkem=0`. Upcoming post-quantum work in this module builds
on both, and the module takes no third-party dependencies. 1.27.5 is
the latest Go 1.27 patch release.

**What to change:**

- If your build uses `GOTOOLCHAIN=local`, install Go 1.27.5 or later.
  With the default `GOTOOLCHAIN=auto`, the go command downloads it.
- Requiring this release raises the `go` line in your own `go.mod` to
  1.27.5. Two `GODEBUG` defaults follow that line, so they change in
  your binaries:
  - `tracebacklabels=1`: a traceback's goroutine header includes the
    goroutine's `runtime/pprof` labels. If your labels can carry
    sensitive values, add `godebug tracebacklabels=0` to your `go.mod`.
  - `x509sslcertoverrideplatform=1` (macOS and Windows only): with
    `SSL_CERT_FILE` or `SSL_CERT_DIR` set, the system root pool is
    loaded from those files and Go's own verifier replaces the
    platform's. `godebug x509sslcertoverrideplatform=0` keeps the
    platform verifier.
- In every Go 1.27 build, `encoding/json` runs on its v2
  implementation. Behaviour is unchanged apart from the text of some
  error messages, and this module's tests pass under it.

### NewKeyManagerFromSigners holds a signer per purpose and algorithm (keys)

**Affects:** code calling `PublicKey` or `PublicKeys` on a KeyManager
from `keys.NewKeyManagerFromSigners` with an algorithm other than the
one its `SignerSpec` names.

**Why:** a purpose can now have a signer for each of several
algorithms, so the algorithm asked for decides which key answers, as
the `KeyManager` contract always said. Both methods used to ignore it
and return the purpose's one key.

**What to change:** pass the algorithm the key is used with. A call
naming an algorithm the purpose has no signer for now fails, as `Sign`
already did.

### AlgorithmPolicy.IDToken, JARM and UserInfo are sets, chosen from per client (server, storage)

**Affects:** a server configuration that sets `Config.Algorithms.IDToken`,
`JARM` or `UserInfo` itself rather than taking them from
`server.RecommendedAlgorithms()`, and code that reads one of them as a
single algorithm.

**Why:** the server signed every client's ID tokens, JARM responses and
UserInfo responses with one algorithm each, so a client registered for
another (OpenID Connect's `id_token_signed_response_alg`, JARM's
`authorization_signed_response_alg`, `userinfo_signed_response_alg`)
couldn't be served, and a deployment couldn't move its clients to a new
algorithm one at a time. Each client's registration can now name its
own (`storage.RegisteredClientConfig.IDTokenSigningAlgorithm`,
`AuthorizationResponseSigningAlgorithm` and `UserInfoSigningAlgorithm`),
and the three `AlgorithmPolicy` fields are the sets the server chooses
from.

**What to change:** make each a set:

```go
// Before
cfg.Algorithms.IDToken = fapi.ES256
cfg.Algorithms.JARM = fapi.ES256
cfg.Algorithms.UserInfo = fapi.ES256 // or left zero: no signed UserInfo

// After
cfg.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256}
cfg.Algorithms.JARM = server.AlgorithmSet{fapi.ES256}
cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256} // or left empty
```

Where you passed one of them on as a single algorithm — to
`server.NewJWTAccessTokens`, a key manager's configuration or
`federation.AutomaticRegistrationConfig` — pass its one entry instead.
`New` refuses a set listing an algorithm twice.

A server with one algorithm in each set behaves as before: every client
is signed for with it, whether its registration names that algorithm or
none, and discovery lists it alone. Offering a second algorithm changes
that, so first set every client's own choice, then add the algorithm:
with several in a set, a client that chose none can't be served, since
the server can't tell which it accepts. Its pushed authorization
requests and CIBA requests are then refused with `server_error`, before
any end user is asked, and so is each ID token, JARM response or UserInfo
response signed for it; a client whose chosen algorithm isn't in the set
fails the same way. Neither ever falls back to another algorithm.
`Server.CheckClientRegistration` reports both cases: run it over your
clients before changing a set.

`Dependencies.Keys` needs a key for every algorithm in each set: `New`
resolves and test-signs each, failing at startup for one it can't, and
`PublicJWKS` publishes them all. `keys.NewKeyManagerFromSigners` takes
a `SignerSpec` per purpose and algorithm; `keys/ephemeral`, for
development, holds one algorithm's key per purpose. An
`id_token_hint` is accepted signed with any algorithm in
`Algorithms.IDToken`, whichever its client chose since.

With automatic registration enabled (`AutomaticRegistration.TrustAnchors`
set), `New` refuses, for now, an `IDToken` or `UserInfo` set holding
more than one algorithm, and a `JARM` one under
`ProfileFAPISecurityWithMessageSigning`: an automatically registered
Relying Party is held to the server's one algorithm for each, as before.

`sqlstore` stores the three client fields from v0.16.0, released
alongside this version, as the configuration document's
`id_token_signing_algorithm`, `authorization_response_signing_algorithm`
and `userinfo_signing_algorithm` members. v0.15.1 and earlier don't:
their `sqlstore.MarshalClientConfig` leaves the fields out, so a client
their `ClientRepository` returns has chosen no algorithm, and their
`ParseClientConfig` refuses a document carrying one of the members.
Keep one algorithm in each set while your clients are kept by such a
release.

### client.NewFromDiscovery no longer picks EdDSA when the issuer also advertises Ed25519

**Affects:** a client built with `client.NewFromDiscovery` that leaves
`Config.Algorithms.IDToken` zero, against an authorization server whose
`id_token_signing_alg_values_supported` lists both `EdDSA` and
`Ed25519`, and no other algorithm this module supports.

**Why:** `fapi.SignatureAlgorithm` now includes `Ed25519`, RFC 9864's
fully-specified name for EdDSA with Ed25519, so `client.Discover`
reports both names where it used to drop `Ed25519` as unsupported.
`NewFromDiscovery` fills in `Algorithms.IDToken` only when the issuer
advertises exactly one algorithm this module supports, since with
several the one a client gets is its registration's choice. Such an
issuer now advertises two, so `IDToken` stays zero and `client.New`
refuses the configuration, where `EdDSA` used to be chosen.

**What to change:** set `Config.Algorithms.IDToken` to the algorithm the
client is registered for (its `id_token_signed_response_alg`):
`fapi.EdDSA` keeps the earlier choice.

## v0.91.0

### The module path is now go.idfoundry.dev/fapigo (every package, and sqlstore)

**Affects:** every project importing this module or `sqlstore`.

**Why:** the repository moved from GitHub to GitLab. Rather than tie
the import path to a host again, the module now lives at the custom
path `go.idfoundry.dev/fapigo`, which points at the repository (at
[gitlab.com/idfoundry/fapigo](https://gitlab.com/idfoundry/fapigo)
today), so a future move won't change it. Releases up to v0.90.0 (and
`sqlstore` up to v0.14.1) stay available at `github.com/idfoundry/fapigo`
from the Go module proxy, but no new release is published there.

**What to change:** rewrite the import paths and `go.mod`
requirements, then require the new releases:

```sh
grep -rlE --include='*.go' --include=go.mod 'github\.com/idfoundry/fapigo' . |
  xargs perl -pi -e 's#github\.com/idfoundry/fapigo#go.idfoundry.dev/fapigo#g'
go get go.idfoundry.dev/fapigo@v0.91.0        # and go.idfoundry.dev/fapigo/sqlstore@latest if you use it
go mod tidy
gofmt -w .                                    # the new path sorts differently among your imports
```

The old and new paths are different modules to Go, so their types don't
mix: a value from `github.com/idfoundry/fapigo/server` isn't a
`go.idfoundry.dev/fapigo/server` one. Move everything that imports
FAPIgo in one build together, including `sqlstore`: use v0.15.1 or
later at the new path. (v0.15.0 still requires FAPIgo v0.90.0, which
doesn't exist at the new path, so it only builds alongside a FAPIgo
v0.91.0 requirement of your own.)

## v0.90.0

### `SignerSpec.Signer` is a `SignerHandle` built with `HoldSigner` (keys)

**Affects:** every call to `keys.NewKeyManagerFromSigners`, since each
`keys.SignerSpec` sets `Signer`, and code that reads a `SignerSpec`'s
`Signer` back. A `keys/ephemeral` key manager is unaffected.

**Why:** a `SignerSpec`'s `Signer` is often the private key itself.
Since v0.84.0 a `SignerSpec` prints `[REDACTED]` for it, but only
through its own `Format` and `LogValue` methods. `fmt` calls neither
for a `SignerSpec` in an unexported field of another struct, or for
one printed with `%p`, or with `%w` outside `fmt.Errorf`: it prints the
fields one by one, and an `ed25519.PrivateKey` in the exported `Signer`
field, a byte slice, came out byte by byte. A `SignerHandle` keeps the
signer behind unexported pointers, which `fmt` prints as addresses.

**What fails:** the build. A key or signer set as `Signer` fails with
`cannot use privateKey (variable of type *ecdsa.PrivateKey) as
keys.SignerHandle value in struct literal`. Before v0.100.0 a
`SignerHandle` has no methods, so code calling `spec.Signer.Public()`, or
passing `spec.Signer` on as a `crypto.Signer`, fails too.

**What to change:** wrap each signer, software or hardware (an HSM or
KMS `crypto.Signer`), with `keys.HoldSigner`:

```go
// Before
keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: privateKey, KeyID: "as-key-1"}

// After
keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(privateKey), KeyID: "as-key-1"}
```

`HoldSigner` doesn't take ownership: the key manager signs with the
signer you pass, and you can go on using it yourself. Where your code
read a spec's `Signer` back, keep your own reference to the signer
instead. A zero `SignerHandle` holds no key, and neither does
`HoldSigner` of a nil signer, typed (a nil `*ecdsa.PrivateKey`) or
not: `NewKeyManagerFromSigners` refuses either, as it refused a nil
`Signer` before, with an error naming the spec (`specs[i].Signer is nil`
since v0.98.0).

## v0.88.1

### JSON you supply may not repeat a member with differing values (server, serverresource, federation, client)

**Affects:** an application whose own JSON values go into a token,
response or request this module signs or sends, when one of them
repeats a member name with differing copies, or as a case variant
(`{"sub":"a","sub":"b"}`, `{"kid":"a","KID":"a"}`), at any depth, or
when two of its claim names differ only in case (`roles` and `Roles`).
JSON that never repeats a name is unaffected, and so, except in
`authorization_details`, is a repeat whose copies are identical.

**Why:** since v0.87.0 this module's own readers refuse an ID token, JWT
access token, UserInfo response, request object or Resolve Response
carrying such a repeat, and other readers take different values from it
(one keeps the first copy, another the last, a case-insensitive one
merges the variants). A value carrying one could only ever produce a
token or document this module's own peers refuse and others read
inconsistently, so each is now refused where it is handed over.

**What fails:**

- `server.Server.CompleteAuthorization` and
  `CompleteBackchannelAuthentication` refuse such a value, or such a pair
  of names, in `GrantedAuthorization.IDTokenClaims` with
  `invalid_request`, as they refuse invalid JSON there.
- A value an `IdentityClaimsSource` returns for an ID token fails the
  token request (authorization code, refresh or CIBA) with
  `server_error`, as an identity claim over the ID token claims budget
  does. So does a grant stored before this release whose
  `IDTokenClaims` carry one, or, with `JWTAccessTokens`, whose
  requested UserInfo claim values do.
- `server.Server.SignUserInfoResponse` refuses such a claim with
  `server_error`, and `serverresource.UserInfoClaims` returns an error
  for one its claims source returns (a claim named `Sub` included,
  beside the `sub` it sets).
- A plain (form) `claims` parameter at PAR or the backchannel
  authentication endpoint carrying such a repeat is `invalid_request`,
  as a request object carrying it already was.
- `federation.ResolveIssuer.Response` refuses `ResolvedEntity.Metadata`
  carrying one. A `Resolver`'s own resolution never produces it.
- `client.Client.BeginAuthorization`, `BeginBackchannelAuthentication`
  and `RequestClientCredentialsToken` refuse an `AuthorizationDetails`
  entry that repeats a member name at all, identical copies included,
  with `invalid_request`: a FAPIgo authorization server refuses any
  repeat in `authorization_details`, and this client refuses one in a
  token response. An `extension.Values` entry that would put such a
  repeat in a request object (one named `Scope`, say, beside `scope`)
  fails the request as an internal error instead of being signed.

**What to change:** build these values with `json.Marshal` from Go
values, or `extension.RARSet` for authorization details, which never
repeat a name, rather than by hand, and remove the repeat from any you
store.

## v0.88.0

### A DPoP proof is accepted only for the URL that received it (server)

**Affects:** an authorization server with `Config.MTLSEndpoints` set
whose clients send DPoP proofs to an mTLS alias: typically a client
that authenticates with its certificate (`tls_client_auth`,
`self_signed_tls_client_auth`) but binds its tokens with DPoP, at PAR,
the token endpoint (extension grants included, through
`VerifyTokenRequestBinding` and `VerifyTokenRequestDPoP`) or the
backchannel authentication endpoint. A server without aliases, or whose
alias traffic is all mTLS-bound, is unaffected.

**Why:** RFC 9449 §4.3 binds a proof to the URL of the request it is
sent with. The server accepted a proof naming either an endpoint's
`Config.Endpoints` URL or its alias, wherever it arrived, so where the
two routes keep separate replay records one unused captured proof could
be used once at each.

**What fails:** each proof is now checked against one URL, chosen by the
request's new `FormRequest.EndpointRoute`: the alias for
`server.MTLSEndpointAlias`, the `Config.Endpoints` URL for
`server.PrimaryEndpoint` or no route at all. A request received at the
alias without a route, carrying a proof for the alias, is refused with
400 `invalid_dpop_proof` ("DPoP proof verification failed"); the
error's cause, in your logs but not the response, names the route
setters. A request on the alias route at an endpoint with no alias of
its own, on a server advertising others, gets the same 400. The alias
route on a server with no `MTLSEndpoints` at all, or a route value the
package doesn't define, is a deployment mistake: 500 `server_error`,
whose cause names the setters.

**What to change:** wrap the handler of the listener serving the aliases
in `server.WithEndpointRoute(server.MTLSEndpointAlias, mux)`. The
`*FromHTTP` request constructors read the mark, so no handler changes.
Behind a front end that routes both URLs to one listener, set
`FormRequest.EndpointRoute`, or call
`TokenEndpointRequest.SetEndpointRoute`, from its trusted routing,
never from the `Host` header. The primary listener needs nothing.

### A DPoP request needs its origin when several ResourceURLs cover its path (resource)

**Affects:** a resource server whose `Config.ResourceURLs` (or
`serverresource.Options.ResourceURLs`) cover the same path at more than
one origin, such as an API also served at an mTLS alias host, serving
DPoP-bound tokens with requests built by `VerifyRequestFromHTTP`.

**Why:** a proof naming any covering origin was accepted, with the same
consequence as at the authorization server.

**What fails:** such a DPoP request is refused with 500 `server_error`
("ambiguous DPoP request target"), whose cause names the request path
and the fix. mTLS-bound requests, and paths only one origin covers, are
unaffected.

**What to change:** wrap each listener's handler in
`resource.WithResourceOrigin(origin, mux)` with the origin it serves,
or set `VerifyRequest.URL` from a trusted proxy route, keeping the
escaped path the client sent. Never build either from the `Host`
header. An origin none of `ResourceURLs` is at is refused as a 500.

## v0.87.0

### A JWT or UserInfo response may not repeat a claim with differing values (all packages)

**Affects:** a deployment whose peer repeats a member name, in any
object at any depth, of a JWT's claims set, with copies whose values
differ, or writes two names that differ only in case there: an
authorization server's ID tokens, JARM responses, UserInfo responses or
JWT access tokens; a client's request objects, signed CIBA requests,
client assertions, DPoP proofs or attestation PoPs; or a federation
entity's Trust Marks, Trust Mark Delegations, Trust Mark Status,
Resolve or Historical Keys responses. A member repeated with identical
copies (the same JSON text, ignoring whitespace), such as a JARM
response carrying `iss` both as its JWT claim and as the RFC 9207
response parameter, is still accepted. v0.81.0 refused any repeat in
JOSE headers, client attestations, metadata and Entity Statements, and
still does; these claims sets kept encoding/json's last copy of a
repeated claim.

**Why:** RFC 7519 §4 requires a JWT's claim names to be unique, and
lets a recipient reject a repeat or keep the last copy. Keeping the
last copy left a JWT with differing copies two readings: another reader
of the same token (a gateway in front of a resource server, a log
processor, a second verifier) that keeps the first copy would see a
different `sub`, `aud` or `scope` than FAPIgo acted on. Identical
copies read the same to every reader, so they are accepted. Two names
differing only in case are refused whatever their values, since
encoding/json reads them as one member where another reader reads two.
Copies are compared as text: values another reader might take as equal
but written differently (`"a"` and `"\u0061"`, `1` and `1.0`) are
refused.

**What fails:** nothing at startup. The server answers such a request
object with `invalid_request_object`, a signed CIBA request with
`invalid_request`, a client assertion or attestation PoP with
`invalid_client`, and a DPoP proof with `invalid_dpop_proof`; a
resource server answers such a JWT access token with `invalid_token`,
and a DPoP proof with `invalid_dpop_proof`. The client refuses such an
ID token, JARM response or UserInfo response, signed, encrypted or
plain JSON, with `invalid_response`. A federation JWT that repeats a
claim with differing values fails to parse, with the error its parser
gives any malformed one.

**What to change:** nothing in your code. A peer producing such JWTs
must write each claim once, spelled one way, or repeat it only with an
identical value.

## v0.86.0

### A Trust Chain that expires while it resolves is refused (federation)

**Affects:** a server using automatic registration
(`Config.AutomaticRegistration`), or code calling
`federation.Resolver.Resolve`, whose Relying Parties' Trust Chains can
expire while they are being resolved: a chain with little lifetime
left, fetched over slow federation endpoints.

**Why:** `Resolve` verified every statement at the time it started,
so a resolution whose fetches outlasted the chain's earliest `exp`
returned a chain that had already expired, and automatic registration
handed the requests waiting on it a client registered from that chain.
`Resolve` now checks the chain's expiry (`ResolvedEntity.ExpiresAt`,
with `Limits.MaxClockSkew`'s tolerance) again when it finishes, and
automatic registration checks it once more after building the
registration (which can fetch the RP's `jwks_uri`).

**What fails:** such a resolution returns an error ("the trust chain
for ... expired at ..., before its resolution finished"); for automatic
registration the client gets `invalid_client`, the failure is reported
to `OnResolutionFailure` and remembered for `FailureCacheAge`, as any
other registration failure. A resolution started after the chain
expired was already refused, so the only new refusals are of chains
that expire mid-resolution.

**What to change:** nothing in code. If it shows up in
`OnResolutionFailure`, the federation's statements are issued with too
little lifetime for how long its endpoints take to answer: ask the
superior or RP to issue them for longer.

### A store of your own should report an unknown CIBA handle as not found (server, storage)

**Affects:** a deployment with `Dependencies.BackchannelInbox` set that
calls `Server.ListBackchannelInteractions` or
`Server.DenyBackchannelInteractions`, with a
`storage.BackchannelAuthenticationStore` of its own. `memstore` and
`sqlstore` (from the release that wraps it) need nothing.

**Why:** the listing left out every inbox entry whose request lookup
the store refused with anything but an outage, taking each for a
request that is gone. A store that refuses a lookup for another reason
with a plain error, or a request record the server can't read as its
own, was therefore hidden from the operator, and an account closure
could look finished while such an entry remained. A store now says a
request is gone by wrapping the new
`storage.ErrBackchannelAuthenticationNotFound`, and only such an entry
(or one whose client is no longer registered) is left out; any other is
reported. `DenyBackchannelInteractions` also passes over, and takes out
of the inbox, a request the store says is gone when it comes to deny
it.

**What fails:** with a store that doesn't wrap it, an inbox entry whose
request the store no longer holds is no longer left out silently:
`ListBackchannelInteractions` still returns every other request, but
with an error for that entry, and `DenyBackchannelInteractions` reports
it in its error, until the entry expires. `LookupBackchannelInteraction`
and `CompleteBackchannelAuthentication` answer an unknown handle as
before.

**What to change:** in `LookupBackchannelAuthentication`, and
`DecideBackchannelAuthentication`, wrap the sentinel for a handle the
store doesn't hold, and for nothing else (not an outage, not a request
already decided):
`fmt.Errorf("...: %w", storage.ErrBackchannelAuthenticationNotFound)`.
`storage.TestBackchannelAuthenticationStoreContract` checks it once you
do.

### An issuer key source bound to another issuer is refused at construction (client, resource)

**Affects:** a client whose `Dependencies.IssuerKeys`, or a resource
server whose `JWTAccessTokens.IssuerKeys`, is a `keys.LocalIssuerKeys`
or a `keys.JWKSIssuerKeySource` built with `keys.WithIssuer` for an
issuer other than the configured one (`client.Config.Issuer`,
`JWTAccessTokens.Issuer`), compared exactly, so a trailing slash or a
different scheme or host counts as different. A source built by
`DiscoveredMetadata.IssuerKeySource` is bound to the discovered issuer
and so matches a client built from the same metadata.

**Why:** a bound source refuses every lookup for any issuer but its
own, so such a client or verifier could never verify anything its
issuer signs: every JARM response, ID token, signed UserInfo response
or JWT access token failed. The new optional `keys.IssuerBound`
interface lets a source report its binding, and construction now
checks it.

**What fails:** `client.New` (and `client.NewFromDiscovery`),
`resource.NewJWTAccessTokens` and `resource.NewVerifier` return an
error naming both issuers ("issuer keys is bound to issuer ..., not
..."). A deployment that hit this was already failing every
verification; it now fails at startup instead.

**What to change:** build the key source for the issuer the client or
verifier is configured for. An unbound source, or one of your own that
doesn't implement `keys.IssuerBound`, is accepted as before; if one
source is shared between clients or verifiers of different issuers,
bind it (`keys.WithIssuer`), or build one per issuer, so none of them
can be handed another issuer's keys.

## v0.85.0

### Codes, refresh tokens and `auth_req_id`s are stored under digests covering the issuer (server, storage)

**Affects:** every server, once, at deploy. Most visibly a server
issuing refresh tokens (`offline_access`). No code changes.

**Why:** the digest an authorization code, a refresh token or a CIBA
`auth_req_id` is stored under (`NewAuthorizationCode.CodeHash`,
`NewRefreshToken.TokenHash`, `NewBackchannelAuthentication.AuthReqIDHash`)
didn't include the server's issuer. Two servers of different issuers
sharing one store found each other's records: the store spent the code
or the CIBA approval (or reported a code reused, revoking what it had
issued) before the server could refuse the record as another issuer's.
So one issuer's client could burn a code or `auth_req_id` the other
issued. Each digest is now taken over the issuer as well, behind a new
domain-separation prefix: a code, refresh token or `auth_req_id`
presented to a server of another issuer is unknown to the store, and
neither found nor consumed.

**What fails:** every value stored before the upgrade is under the old
digest, which the upgraded server no longer computes, so:

- **Every refresh token issued before the upgrade stops working.**
  `RefreshAccessToken` answers `invalid_grant` ("refresh_token is
  invalid, expired, or already used"), as for a token that never
  existed, and `RevokeToken` treats it as unknown too. Clients must get a new one through a new
  authorization: the end user signs in (and consents) again. Access
  tokens already issued are unaffected and run out their lifetime.
- Authorization codes in flight at deploy (issued, not yet redeemed)
  fail once: the exchange answers `invalid_grant` and the client starts
  the authorization again. Codes live `Limits.AuthorizationCodeLifetime`
  (a minute at most). A pre-upgrade code presented again after the
  upgrade is unknown rather than reused, so it no longer revokes the
  tokens issued from it; those tokens were issued at most a code
  lifetime before the upgrade, and expire as usual.
- CIBA requests in flight at deploy fail once: a poll answers
  `invalid_grant` and the client starts a new request.
- Rows a `GrantStore`, `BackchannelAuthenticationStore` or
  `GrantRegistry` holds for the old digests are no longer reachable
  through the server and expire as usual. `ListGrants` may still list
  a pre-upgrade grant until its entry expires, and `RevokeListedGrant`
  still revokes it.

**What to change:** nothing in code, and no store migration: `memstore`,
`sqlstore` and any custom store key records by whatever digest the
server hands them. Plan the deploy: expect every refresh-token holder
to re-authorize, and tell client operators (or their users) that a
one-time sign-in is coming. A store shared by servers of different
issuers needs nothing more; each server now sees only its own records.

### A reused code's access token is revoked under an issuer-namespaced key too (server, resource)

**Affects:** a deployment with its own `server.RevocationSink` or
`resource.RevocationChecker` that does more than store and compare keys
exactly, such as one that only accepts keys shaped like a jti or an
opaque token's hex hash, or limits a key's length.

**Why:** the server revoked a reused code's access token under the
token's own key alone (a JWT's `jti`, an opaque token's hex SHA-256).
With servers of different issuers sharing one revocation store, one
issuer's revoked `jti` would refuse another issuer's token with the same
`jti`. The server now also revokes it under that key namespaced by its
issuer: `access-token:`, the issuer's length in bytes, `:`, the issuer,
then the token's key. It still writes the raw key as well, so a resource
server that hasn't been upgraded, or a checker that knows only the raw
form, keeps refusing the token. `resource.Verifier` asks about the
namespaced key (when the resolver reports the token's issuer) and then
the raw one, so a record an older server wrote still refuses the token.
A later release will stop writing and checking the raw key.

**What fails:** nothing for `memstore`, `sqlstore` or any store that
keeps keys as given and compares them exactly; such a store holds one
more record per reused code. A sink that refuses the new key makes a
code reuse's revocation report a failure
(`AuditEventRevokeReusedAuthorizationCode` with
`AuditOutcomeFailure`), though the raw key is still written.

**What to change:** make a custom sink accept any key (an opaque
token's namespaced key runs about 30 bytes longer than the
`code-grant:` keys it already stores for the same issuer), and a custom
checker answer the namespaced key from what the sink stored, as it
answers every other key. Don't rely on the raw key alone: it will be
dropped.

### A `one_of` on an omitted `authorization_details_types` bounds the types registered (federation)

**Affects:** an `AutomaticClientRepository` whose
`AuthorizationDetailsTypes` is non-empty, registering Relying Parties
under a Trust Anchor or Intermediate whose metadata policy sets
`one_of` on `authorization_details_types`.

**Why:** `one_of` acts only on a parameter that is present (OpenID
Federation 1.0 §6.1.3.1.4), and registration reads an omitted
`authorization_details_types` as every type the operator allows. A
Relying Party publishing the parameter under
`{"one_of":["account_information"]}` was refused, but one leaving it out
was registered for every `AuthorizationDetailsTypes` entry, `payment`
included, so leaving the parameter out escaped the policy. A `one_of` on
the merged policy now bounds an omitted array parameter the way
`subset_of` already did: a Relying Party leaving
`authorization_details_types` out is registered only for the
`AuthorizationDetailsTypes` the `one_of`'s options list between them (a
string option lists itself, an array option its elements), intersected
across the chain as `one_of` merges. `grant_types` is read the same way,
though a Relying Party leaving it out already got no grant beyond the
authorization code flow; `scope` already worked this way.

**What fails:** nothing is refused that was accepted. A Relying Party
leaving `authorization_details_types` out under such a policy is
registered for fewer Rich Authorization Request types (possibly none),
once its cached registration expires (`MaxCacheAge`): an authorization
request naming a type the `one_of` doesn't list is refused, and so is a
refresh of a grant for one.

**What to change:** nothing, if the policy meant what it says. If a
federation relied on Relying Parties that leave the parameter out getting
every type, list those types in the Trust Anchor's or Intermediate's
`one_of`, or have the Relying Parties publish the types they use.

### A grant revoked while its refresh token is issued is `invalid_grant`, not `server_error` (server)

**Affects:** servers issuing refresh tokens (`offline_access`, CIBA,
`IssueRefreshToken`), and clients or monitoring that count their
token errors. No code changes.

**Why:** when the grant was revoked while its refresh token was being
stored, most often a reused authorization code racing the exchange
that redeemed it, the server withdrew the token and answered
`server_error` (HTTP 500) "failed to issue refresh token": nothing was
issued, but the client saw a store outage for what is a refused grant.

**What fails:** nothing is refused that wasn't before. That token
request now answers `invalid_grant` (HTTP 400) "the grant has been
revoked", from the authorization code exchange, the CIBA token
request and `IssueRefreshToken` alike, and its audit event records
`invalid_grant`. A genuine store failure there, including a failure to
withdraw the token, still answers `server_error`.

**What to change:** nothing, unless an alert or client keys on the
500: expect a 400 `invalid_grant` instead, and the client starts a new
authorization as for any other refused grant.

### Encoding a federation issuer's dependencies fails (federation)

**Affects:** code that encodes a `federation.HistoricalKeysIssueDependencies`,
`ResolveIssueDependencies`, `SelfIssueDependencies`,
`SubordinateIssueDependencies` or `TrustMarkIssueDependencies`, or a
struct holding one, with `encoding/json`, `encoding/xml` or another
encoder that uses `MarshalText` or `MarshalJSON`. Building and running
the issuers is unchanged.

**Why:** their `Signer` is often the private key itself, and an encoder
wrote it out: `encoding/json`, `encoding/xml` and `log/slog`'s JSON
handler encoded an ECDSA or RSA key's private exponent, into a config
dump or a log line, say. `keys.SignerSpec` already refuses encoding for
the same reason.

**What fails:** encoding returns an error wrapping
`federation.ErrIssueDependenciesSerialization`.

**What to change:** encode the entity's public keys instead (the
`JWKS` you pass `SelfIssueDependencies`, say), or the fields you need
without `Signer`.

### Key holders print `[REDACTED]` for their keys (keys, federation)

**Affects:** only code that compares the `fmt` or `log/slog` output of
the `KeyManager` `keys.NewKeyManagerFromSigners` returns, a
`keys/ephemeral.KeyManager`, the backends `keys.NewInMemoryECDH` and
`keys.NewInMemoryRSA` return, or a federation issuer or its
dependencies.

**Why:** they printed whatever `fmt` makes of their keys, which for an
`ed25519.PrivateKey`, a byte slice, is every byte of it, and for an
`*ecdh.PrivateKey` under `%s` is what it points to. An issuer printed
its dependencies field by field, its `Signer` included.

**What fails:** nothing fails. Each now prints its kids and the rest
of what it holds but its keys, with `[REDACTED]` for each private key
or signer, under every verb and in `log/slog`.

**What to change:** nothing, unless a test matched the old output.

## v0.84.0

### A JWT access token's `client_sub` claim no longer sets `ClientSubject` (resource)

**Affects:** a resource server using `resource.JWTAccessTokens` with an
authorization server, other than FAPIgo's, whose JWT access tokens carry
a `client_sub` claim.

**Why:** `client_sub` is how a FAPIgo server-side access token record
(`OpaqueAccessTokens`) keeps the client's pairwise sub beside the end
user's internal subject. A FAPIgo server never puts it in a JWT access
token, whose `sub` is already the client's. `Verify` still read it from
a JWT: such a token's `sub` became `InternalSubject` and its
`client_sub` became `ClientSubject`, skipping the pairwise lookup a
token with `pairwise_sector` needs, so a pairwise sub could be reported
as the internal subject.

**What fails:** for a JWT access token carrying `client_sub`,
`ClientSubject` is now its `sub`. One that also carries
`pairwise_sector` is now mapped back through
`Dependencies.PairwiseSubjects` or `PairwiseSubjectResolver`, and is
refused when neither can map it, as any other pairwise JWT is. The
claim itself is still in `AuthorizationContext.Claims`. Opaque tokens
and custom `AccessTokenResolver`s are unchanged.

**What to change:** nothing for FAPIgo's own tokens. If your
authorization server's `client_sub` means something you rely on, read
it from `AuthorizationContext.Claims`.

### A CIBA resolver must agree with a public client's `id_token_hint` (server)

**Affects:** a server with `Dependencies.BackchannelSubjects` set whose
resolver, for a CIBA request carrying an `id_token_hint` from a client
with public subject identifiers, returns a different end user than the
hint's `sub`.

**Why:** the resolver's contract already requires it to return the user
an `id_token_hint` names, and for a pairwise client the server checked
this. For a public client, whose `sub` is the internal subject itself,
it didn't, so a resolver bug bound the request to someone other than the
user the client asked for.

**What fails:** `BeginBackchannelAuthentication` refuses such a request
with `server_error` (500) instead of starting it. Before, it started,
but any approval of it was recorded as a failed authentication: it
requires the resolver's user, while the `id_token_hint` requires the
hint's.

**What to change:** make the resolver return the hint's `sub` for an
`id_token_hint` from a public-subject client
(`hints.IDTokenHint` is already verified; `Server.VerifyIDTokenHint`
returns its `sub`).

### An automatically registered Relying Party's default scope and subject type follow the metadata policy (federation)

**Affects:** an OP with automatic registration whose federation has a
superior publishing a `scope` policy (`subset_of`, `one_of` or `value`)
or a `subject_type` `one_of` for its Relying Parties, where some of
those Relying Parties leave the parameter out of their own metadata.

**Why:** OpenID Federation 1.0 has a policy operator act on a parameter
only when it is present, so a Relying Party leaving `scope` out was
registered for every `AllowedScopes`, and one leaving `subject_type`
out for `DefaultSubjectType`, whatever the policy permitted. A superior
couldn't withhold a scope or require pairwise identifiers from such a
Relying Party.

**What fails:** such a Relying Party now gets only the `AllowedScopes`
the policy permits, and fails to register (`invalid_client`, with the
reason passed to `OnResolutionFailure`) if that is none. One leaving
`subject_type` out gets the first of `SubjectTypes` the policy permits
when it forbids `DefaultSubjectType` — so its end users' `sub` values
change, for example from public to pairwise — and fails to register if
the policy permits none of `SubjectTypes`, or if a pairwise
registration's redirect URIs aren't all https on its Entity
Identifier's host.

**What to change:** nothing, if the policy says what the federation
meant. Otherwise have the superior publish a policy that includes the
scopes and subject type its Relying Parties should get, or have the
Relying Party publish `scope` and `subject_type` itself. For a
Relying Party's users to keep their public `sub` values, the superior's
`subject_type` `one_of` must include `public`.

### Encoding a `keys.SignerSpec` fails (keys)

**Affects:** code that encodes a `keys.SignerSpec`, or a struct holding
one, with `encoding/json` or another encoder that uses `MarshalText` or
`MarshalJSON`.

**Why:** a `SignerSpec`'s `Signer` is often the private key itself, and
an encoder wrote it out: `encoding/json` encoded an ECDSA key's private
scalar, into a config dump or a debug response, say.

**What fails:** encoding returns an error wrapping
`keys.ErrSignerSpecSerialization`.

**What to change:** encode the public keys instead (`keys.PublicJWKS`),
or the fields you need without `Signer`.

### A store of your own should report an already-decided CIBA request (server, storage)

**Affects:** a deployment with `Dependencies.BackchannelInbox` set that
calls `Server.DenyBackchannelInteractions`, with a
`storage.BackchannelAuthenticationStore` of its own. `memstore` and
`sqlstore` (from the release that wraps it) need nothing.

**Why:** `DenyBackchannelInteractions` took any request whose decision
the store refused, other than for an outage it recognised
(`storage.ErrStoreUnavailable` or a context error), for one already
decided, and took it out of the user's inbox. A store that reports an
outage with a plain error therefore emptied the inbox of requests still
awaiting a decision, so the bulk denial looked finished when it wasn't.
A store now says a request was already decided by wrapping the new
`storage.ErrBackchannelAuthenticationAlreadyDecided`, and only then is
the entry removed.

**What fails:** with a store that doesn't wrap it, an inbox entry left
behind for a request already decided (its removal failed) is no longer
cleared: `DenyBackchannelInteractions` reports it in its error each
time, and `ListBackchannelInteractions` lists it, until the request
expires. Approving or denying it is still refused as before.

**What to change:** in `DecideBackchannelAuthentication`, wrap the
sentinel for a request that already has a decision, and for nothing
else: `fmt.Errorf("...: %w", storage.ErrBackchannelAuthenticationAlreadyDecided)`.
`storage.TestBackchannelAuthenticationStoreContract` checks it once you
do.

### A JWK Set entry's `key_ops` decides what it is used for (keys, client, server, federation)

**Affects:** a party whose JWK Set lists a key with a `key_ops` member
that doesn't name the operation FAPIgo uses the key for: a client's
JWK Set (registered, fetched, or published through federation), an
authorization server's `jwks_uri`, or a federation entity's `jwks`.

**Why:** RFC 7517 §4.3's `key_ops` says which operations a key is
for. FAPIgo ignored it, so a key its publisher marked for encryption
only (`["encrypt"]`, say) was still used to verify signatures, and one
marked `["verify"]` could still be encrypted to.

**What fails:** an entry whose `key_ops` lists operations but not
`verify` is no longer a verification key: it is skipped, and when a
JWS names its kid the error says why. An entry whose `key_ops` lists
none of `encrypt`, `wrapKey`, `deriveKey` and `deriveBits` is no
longer a key to encrypt to. An entry whose `key_ops` isn't an array of
strings is skipped. Entries with no `key_ops`, or an empty one, are
unchanged.

**What to change:** publish `key_ops` that list the key's real
operations (`["verify"]` for a signing key's public half), or leave
`key_ops` out.

### A self-signed certificate must hold its JWK's own key (federation)

**Affects:** an `AutomaticClientRepository` registering a relying party
for `self_signed_tls_client_auth` whose RP JWK Set entry carries an
`x5c` certificate for a different key from the entry's own.

**Why:** RFC 7517 §4.7 requires the key in an entry's first `x5c`
certificate to match the entry's key. The thumbprint of that
certificate was registered whatever key it held, so an RP JWK Set could
register a certificate for a key it doesn't list.

**What fails:** such an entry no longer registers its certificate. When
no entry is left, registration fails with "jwks has no usable x5c
certificate", naming the entry and the reason.

**What to change:** publish, in each entry's `x5c`, the certificate for
that entry's own key.

### `server.New` checks a `keys.StaticAttesterKeys` (server)

**Affects:** a server with `Dependencies.AttesterTrust` set to
`server.RegisteredAttesterKeys` over a `keys.StaticAttesterKeys`.

**Why:** a key that could never verify an attestation (nil, a private
key, a point off its curve, a key of the wrong type for its
`Algorithm`) was accepted at `New` and only showed up as
`invalid_client` at the first attestation it should have verified.

**What fails:** `New` refuses the configuration, naming the attester
and the key, when a key's `PublicKey` doesn't suit its `Algorithm`, an
attester's issuer is empty, or one kid names two different keys of one
attester.

**What to change:** register each attester's public keys with the
algorithm they sign with, and give different keys of one attester
different kids.

### A client refuses an OP's federation entity key as a protocol key (client)

**Affects:** a client built with `client.NewFromDiscovery` from
`client.DiscoverViaFederation`'s metadata, for an OP that signs ID
tokens, JARM responses or UserInfo responses with one of its federation
entity keys.

**Why:** a federation entity key signs the OP's Entity Configuration,
which vouches for its protocol keys. OpenID Federation keeps the two
apart, and a FAPIgo server already refuses to reuse one; the client
accepted such a key whenever `Dependencies.IssuerKeys` returned it.

**What fails:** a key `Dependencies.IssuerKeys` returns that is also
one of the OP's entity keys (its Trust Chain's keys for it, or its
Entity Configuration's `jwks`) isn't tried. A JWS only such a key
matches fails with `ErrorInvalidResponse`, saying its only matching key
is a federation entity key.

**What to change:** have the OP sign protocol messages with a key
distinct from its federation entity keys.

## v0.83.0

### A client with `Algorithms.UserInfo` accepts only signed UserInfo (client)

**Affects:** a client that sets `Config.Algorithms.UserInfo`, and code
that sets `Config.RequireSignedUserInfo`, which is removed.

**Why:** setting `Algorithms.UserInfo` means the client registered
`userinfo_signed_response_alg`, so its server signs every UserInfo
response (OIDC Dynamic Client Registration §2). `FetchUserInfo` still
accepted a plain JSON response unless `RequireSignedUserInfo` was also
set, and anyone able to answer for the UserInfo endpoint can produce a
plain JSON one. Requiring a signature is now the default.

**What fails:** code setting `RequireSignedUserInfo` no longer
compiles. With `Algorithms.UserInfo` set, `FetchUserInfo` refuses a
plain JSON response with `ErrorInvalidResponse`. `client.New` refuses
`AllowUnsignedUserInfo` without `Algorithms.UserInfo`.

**What to change:** delete `RequireSignedUserInfo: true`; it is now the
default. If your server signs some UserInfo responses and not others,
set `AllowUnsignedUserInfo: true`.

### A mutual-TLS client must present a certificate in production (client, *production only*)

**Affects:** a client under `AssuranceProduction` that does mutual TLS
(`Config.SenderConstrain` is `SenderConstrainMTLS`, or its
`ClientAuthMethod` is a certificate method), whose `Dependencies.HTTP`
presents no client certificate.

**Why:** without one, the client sends its requests without a
certificate. A server that doesn't insist answers with a Bearer token
bound to nothing, and the client can't tell it from a certificate-bound
one: both have `token_type` Bearer (RFC 8705 §3).

**What fails:** `client.New` returns an error saying the HTTP client
presents no TLS client certificate.

**What to change:** set `fapihttp.TransportConfig.Certificates`, or
`GetClientCertificate`, on the transport config you pass to
`fapihttp.NewClient`.

### A request object parameter may not be named `sub` (client)

**Affects:** a client whose authorization or backchannel request
parameters, an extension's included, carry a `sub` member in a signed
request object.

**Why:** a request object carrying `sub` has every claim a client
assertion authenticates with (RFC 7523 §3), so it could be presented as
one. FAPIgo's server already refuses such a request object; the client
now refuses to build one.

**What fails:** building the request fails with an error naming the
reserved claim, instead of the server refusing it.

**What to change:** rename the parameter. To name the end user, use
`login_hint`, or a `sub` value in the `claims` parameter.

### A request object must name its `client_id`, and may not nest `request` (server)

**Affects:** a client whose signed request objects at PAR leave out
`client_id`, or carry a `request` member.

**Why:** RFC 9101 §5 has the request's `client_id` match the request
object's own, and the OIDF conformance suite's clients, like FAPIgo's,
always send one. Without it the request object names its client only
by `iss`, a claim the same key signs for every kind of JWT the client
issues. RFC 9101 §4 forbids `request` inside a request object, as it
does `request_uri`. A nested one was dropped as an unrecognized
parameter, and the outer request accepted.

**What fails:** nothing at startup. The pushed authorization request
is refused with 400 `invalid_request_object`.

**What to change:** include `client_id` in the request object, and
don't nest one request object in another.

## sqlstore v0.11.1

### `ClientCacheTTL` is at most a minute (sqlstore)

**Affects:** a `sqlstore` DB opened with `Options.ClientCacheTTL` over
one minute.

**Why:** the cache serves a client as last read for up to the TTL, so
a client removed, reconfigured or rekeyed through another instance (or
by SQL run on the table) goes on authenticating on this one that long.
A PostgreSQL DB's stores declare `CrossInstanceConsistent`, which
`server.New` relies on for a horizontally scaled deployment, so the
staleness needs a bound short enough for an emergency revocation.

**What fails:** `sqlstore.New` returns an error naming
`ClientCacheTTL`.

**What to change:** set it to `sqlstore.MaxClientCacheTTL` or less.
A few seconds keeps nearly all of the cache's saving.

## v0.82.4

### A built-in access token issuer needs its keys or store (server)

**Affects:** a server whose `Dependencies.AccessTokens` is a
`JWTAccessTokens` without `Keys`, with a nil key manager behind it, or
without a valid `Algorithm`, or an `OpaqueAccessTokens` without `Store`
or with a nil store behind it, by value or pointer.

**Why:** `New` checked only that `AccessTokens` was set, so such a
server started and then failed at its first token request. Under
`AssuranceProduction`, the checks of the keys' or store's assurance
skipped a missing one.

**What fails:** `server.New` returns an error naming the missing
field, such as `JWTAccessTokens.Keys is required`, under either
assurance level.

**What to change:** build the issuer with `server.NewJWTAccessTokens`
or `server.NewOpaqueAccessTokens`, which check the same things, or set
the missing field.

### A client assertion lives at most 5 minutes in production (server, *production only*)

**Affects:** a server under `AssuranceProduction` whose
`Limits.MaxClientAssertionLifetime` is over 5 minutes.

**Why:** a client assertion's `exp` is how long a captured assertion
stays usable, and how long its `jti` must be remembered to refuse a
replay. Production assurance bounded the other proof lifetimes but not
this one. Five minutes is the bound FAPIgo's client already puts on
the assertions it makes under `AssuranceProduction`.
`RecommendedLimits` uses 60 seconds.

**What fails:** `server.New` returns an error naming
`limits.max_client_assertion_lifetime`.

**What to change:** set it to 5 minutes or less. Clients that make
assertions with a longer `exp` must shorten it, since this server
refuses an assertion whose `exp` is further away than the limit.

### An empty `naming_constraints` `permitted` list permits nothing (federation)

**Affects:** a federation whose Trust Anchor or Intermediate publishes
a Subordinate Statement with `"naming_constraints": {"permitted": []}`.

**Why:** the resolver read an empty `permitted` list as absent, so it
permitted every Entity Identifier. A superior that publishes the list
means to restrict its Subordinates' names, and an empty one restricts
them to none. An absent `permitted` member still imposes no
restriction.

**What fails:** nothing at startup. A Trust Chain through such a
statement is refused, as for a name outside a non-empty `permitted`
list.

**What to change:** have the superior list the namespaces it permits,
or leave `permitted` out to permit any name.

## v0.82.3

### CIBA: a `binding_message` may not hold characters that display as nothing (server)

**Affects:** a CIBA client whose `binding_message` holds a Unicode
default-ignorable character outside the format characters already
refused: a Hangul filler (U+115F, U+1160, U+3164, U+FFA0), the
combining grapheme joiner (U+034F), or another listed in Unicode's
Other_Default_Ignorable_Code_Point. With `Config.RequireBindingMessage`,
also a client whose message shows only blank Braille cells (U+2800).

**Why:** a display renders these as nothing, so the end user could be
shown a different, or an empty, message from the one the consumption
device shows. The Hangul fillers are classed as letters, so a required
message made of them passed as visible.

**What fails:** nothing at startup. The backchannel authentication
request is refused with 400 `invalid_binding_message`.

**What to change:** send a message of ordinary text. Korean text in
precomposed syllables is unaffected.

### CIBA: `client_notification_token` must be at least 22 characters (server)

**Affects:** a CIBA client registered for ping delivery that sends a
`client_notification_token` shorter than 22 characters.

**Why:** CIBA §7.1 requires the token to carry at least 128 bits of
entropy, and the token is all that authenticates the ping callback to
the client. 22 characters is the fewest that can hold 128 bits.
FAPIgo's own client sends 43.

**What fails:** nothing at startup. The backchannel authentication
request is refused with 400 `invalid_request`.

**What to change:** have the client send a token of at least 128
random bits, such as 16 random bytes base64url-encoded.

### CIBA: a pending request lives at most an hour in production (server, *production only*)

**Affects:** a server with `Endpoints.BackchannelAuthentication` set,
under `AssuranceProduction`, whose
`Limits.BackchannelAuthenticationRequestLifetime` is over 60 minutes.

**Why:** the lifetime is how long an end user can be asked to approve
a request, and how long the client can poll it. Without a ceiling, a
request could wait for approval for days. An hour matches the 60
minutes FAPI-CIBA §5.2.2 allows a signed request's own lifetime.

**What fails:** `server.New` returns an error naming
`limits.backchannel_authentication_request_lifetime`.

**What to change:** set the lifetime to 60 minutes or less.

### Reserved claim names are reserved in any case (server, extension)

**Affects:** an application whose claims for an ID token, access token
or signed UserInfo response use a case variant of a name FAPIgo
reserves, such as `Sub`, `ACR` or `Nonce`. This covers
`GrantedAuthorization.IDTokenClaims`, an `IdentityClaimsSource`'s
values, the claims passed to `SignUserInfoResponse`, and a custom
`AccessTokenIssuer`'s claims. It also covers an extension registered
with `ReturnInTokenClaims` under such a name, such as `Roles` or
`Grant_Type`.

**Why:** JWT claim names are case-sensitive, so `Sub` passed as an
unreserved claim. But a recipient decoding claims with Go's
`encoding/json`, or any other case-insensitive decoder, reads it as
`sub`, and the last of the two wins. A value meant to describe the
subject could replace the token's subject, nonce or roles.

**What fails:** names are now compared under Unicode simple case
folding, so `ſub` (long s) is reserved too. `extension.NewRegistry` or
`server.New` refuses such an extension at startup. A case-variant claim
is refused where the exact name is: `CompleteAuthorization` and
`CompleteBackchannelAuthentication` return `invalid_request`,
`SignUserInfoResponse` returns `server_error`, and token issuance
fails.

**What to change:** rename the claim so it isn't a case variant of a
reserved name.

### An essential `acr` with both `value` and `values` must meet both (server)

**Affects:** a client whose `claims` parameter asks for an essential ID
token `acr` with both `value` and `values`.

**Why:** the server took the union of the two, so an authentication at
any of the `values` met a request whose `value` asked for one in
particular. Every other claim requested with both must equal `value`
and be among `values`, as `internal/claimvalues` applies them.

**What fails:** nothing at startup. The essential `acr` must now equal
`value`. A request whose `value` isn't among its `values` can't be met,
so it is refused with `invalid_request` at the pushed authorization or
backchannel authentication request. A voluntary `acr`, without
`essential`, is still only a preference.

**What to change:** send `value` or `values`, not both.

### The client refuses an ambiguous token, CIBA or PAR response (client)

**Affects:** a client talking to an authorization server whose token,
backchannel authentication or pushed authorization response repeats a
member, spells a member the client reads in another case
(`ACCESS_TOKEN`), or has anything after its JSON object.

**Why:** Go's `encoding/json` keeps the last copy of a repeated member,
matches member names case-insensitively, and a `json.Decoder` stops
after the first value. A strict parser reading the same body would
pick different values, so a response could tell this client and a
gateway or log processor two different things, such as two access
tokens or two lifetimes.

**What fails:** nothing at startup. The exchange, refresh, client
credentials, CIBA poll, backchannel authentication or pushed
authorization request fails with `ErrorInvalidResponse` (`client.Error`)
for such a response. Members the client doesn't read are still ignored,
as RFC 6749 §5.1 requires.

**What to change:** nothing for a conforming authorization server. A
server that sends such responses must send each member once, under its
exact name.

## v0.82.2

### `InteractionNeeded` answers only a `prompt=none` request (server)

**Affects:** an application that completes an interaction with
`server.InteractionNeeded` for a request whose
`InteractionRequest.Prompt` doesn't include `server.PromptNone`: to end
a sign-in page the user abandoned, say.

**Why:** `CompleteAuthorization` redirected the browser to the client's
redirect URI with `login_required` (or another `InteractionNeeded`
error) although nobody had authenticated. RFC 9700 §4.11.2 forbids
that redirect, since a client can register any page as its redirect
URI, and allows it only for `prompt=none`'s silent authentication.
`Deny` and `AuthenticationFailed` already documented the same rule.

**What fails:** nothing at startup. For such a request,
`CompleteAuthorization` ends the interaction and returns
`AuthorizationLocalError` with `server_error`, instead of the redirect.
A `prompt=none` request is answered as before.

**What to change:** end a sign-in nobody completed with
`DenyLocally`, and render the outcome yourself. Use `Deny` or
`AuthenticationFailed` once the user has authenticated, and keep
`InteractionNeeded` for `prompt=none` requests.

### A resource request path must be in normal form (resource)

**Affects:** a resource server whose clients call it with a path
holding a dot segment (`/accounts/../admin`, `/accounts/./1`) or a
percent-encoded unreserved character (`/accounts/%31`, `/%7Euser`).
Clients that build request URLs from the resource server's own don't
send these.

**Why:** a DPoP proof's `htu` is compared after both forms are
resolved, so a proof for `/accounts/1` also matched
`/other/../accounts/1`. A router dispatching on the path as sent,
rather than as resolved, would then run a different handler from the
one the proof names.

**What fails:** nothing at startup. `Verify` refuses such a request
with 400 `invalid_request` ("request path is not in normal form"),
whether it was built by `VerifyRequestFromHTTP` or given an explicit
`VerifyRequest.URL`. A percent-encoded reserved character, such as
`%2F`, is still accepted.

**What to change:** nothing for clients that send normal paths. A
client that encodes unreserved characters, such as `~` as `%7E`, must
send them unencoded.

### A peer certificate must carry its DER encoding (server, resource)

**Affects:** code that sets `PeerCertificate` (on a server request type
or `resource.VerifyRequest`) to an `x509.Certificate` it built field by
field, rather than one from a TLS connection, `x509.ParseCertificate`
or `fapihttp.ForwardedClientCertificate`.

**Why:** the RFC 8705 §3.1 thumbprint is a digest of the certificate's
DER encoding (`Raw`). A certificate without one has the digest of
nothing, which every such certificate shares, so a token could be bound
to it, and certificate client authentication compared it.

**What fails:** nothing at startup. Certificate client authentication,
an mTLS-bound token request, and `resource.Verify` of an mTLS-bound
token fail with 500 `server_error` when `PeerCertificate.Raw` is empty.

**What to change:** pass the certificate as parsed, for example from
`x509.ParseCertificate` on the DER bytes your proxy forwards.

## v0.82.0

### A Sensitive extension parameter can't be returned in token claims (extension)

**Affects:** an `extension.Definition` with `Sensitivity:
extension.Sensitive` and `ReturnInTokenClaims: true`, and code that
calls `extension.AsParameters` with one.

**Why:** the authorization server copied the value into the access
token's and ID token's claims, where every holder of the token, and
every log that records one, can read it without a key: the opposite of
what `Sensitive` promises.

**What fails:** `extension.NewRegistry` returns an error wrapping
`extension.ErrSensitiveTokenClaim` that names the parameter, so
building the registry for `Config.Extensions` fails at startup, before
`server.New`. `extension.AsParameters` leaves a Sensitive definition's
value out.

**What to change:** drop `ReturnInTokenClaims`, or declare the
parameter `extension.NotSensitive` if tokens may carry it.

### `fapi.Secret` can't be compared with `==` (root, client, server, storage)

**Affects:** code that compares two `fapi.Secret` values with `==` or
`!=`, compares one with `fapi.Secret{}`, uses one as a map key or in a
`switch`, or passes one as a `comparable` type argument (to
`slices.Contains`, say); and code that compares, or
keys a map by, a struct holding one: `client.ResourceClient`,
`client.AuthorizationSession`, `server.AuthorizationRedirect`,
`server.BackchannelNotification`, `storage.DecidedBackchannelAuthentication`,
or a type of your own. The handle types (`client.SessionHandle`,
`server.InteractionHandle`, `server.BackchannelAuthenticationHandle`,
`server.AuthReqID`), `server.RequestURI` and
`client.BackchannelNotification` stay comparable, so
`Parse(h.String()) == h` still holds.

**Why:** a `Secret` kept its value in a plain string field, which fmt
prints through reflection under most verbs, and under every verb when
the `Secret` sits in an unexported field, as log/slog's text handler
prints a struct. The value now sits behind a pointer, which fmt never
follows below the top level. Comparing those pointers would silently
stop matching equal values, so a `Secret` isn't comparable at all.
Interning each value, so that `==` could still compare values, cost a
relying party holding 100,000 token sets about half as much memory
again and several times the garbage collector's marking work, and
added to the token endpoint's tail latency.

**What fails:** compilation, at each such use, with
`invalid operation: a == b (struct containing [0]func() cannot be
compared)`, `invalid map key type fapi.Secret`, `cannot switch on s
(variable of struct type fapi.Secret) (fapi.Secret is not
comparable)` or `fapi.Secret does not satisfy comparable`; for a struct
holding one, `invalid operation: a == b (struct containing fapi.Secret
cannot be compared)` or, as a map key, `invalid map key type
client.AuthorizationSession`. A comparison through an interface
(`any(a) == any(b)`, a `map[any]` or `sync.Map` key) compiles and
panics at run time instead. No comparison changes its result silently.

**What to change:** `a.Equal(b)`, which takes constant time, for
`a == b`; `s.IsZero()` for `s == fapi.Secret{}`; key a map by
`s.Reveal()` (or by a hash of it, if the map can end up in a log); and
compare a struct of your own that holds one field by field, with
`Equal` for the `Secret`. `reflect.DeepEqual` and
testify keep comparing `Secret`s by value, and go-cmp uses `Equal`.

## v0.81.0

### Automatic registration: an omitted `grant_types` means the authorization code flow alone, and CIBA needs a delivery mode (federation, server)

**Affects:** a server with `AutomaticRegistration.TrustAnchors` set and
`AutomaticRegistration.AllowsClientCredentialsGrant` or
`AutomaticRegistration.AllowsCIBA` enabled, or code passing those
switches to `federation.NewAutomaticClientRepository`; and the
federation Relying Parties that use `client_credentials` or CIBA there,
or that publish `backchannel_authentication_request_signing_alg` while
leaving `grant_types` out and name an endpoint URL as their client
assertions' `aud` on a server that sets
`Config.CIBAEndpointURLAudiences`. With neither
`AllowsClientCredentialsGrant` nor `AllowsCIBA` on, nothing changes:
automatically registered clients already get the authorization code
flow alone.

**Why:** automatic registration read a Relying Party's resolved
metadata without `grant_types` as permitting every grant the operator
enabled, and registered an RP for CIBA with `poll` when it named no
`backchannel_token_delivery_mode`. RFC 7591 §2 and OpenID Connect
Dynamic Client Registration 1.0 §2 say a client omitting `grant_types`
uses `authorization_code` alone, and CIBA Core 1.0 §4 has a client
registering for CIBA list the CIBA grant type and name its delivery
mode, which it makes REQUIRED. So any federation member could get
`client_credentials` tokens, or send backchannel authentication
requests for any user its hints named, without saying it would use
either grant, unless a superior's policy on `grant_types` withheld
them. No storage interface changes.

**What fails:** nothing at startup. For an automatically registered RP
whose resolved metadata leaves `grant_types` out:

- A `client_credentials` request and a backchannel authentication
  request get `unauthorized_client`. At the token endpoint, so does a
  CIBA request it began before the upgrade, and a refresh token from a
  CIBA grant recorded by v0.61.0 or later (older grant records don't
  name their grant type, so aren't checked), since the server checks a
  CIBA grant against the client's current registration. These are the
  answers to a client assertion whose `aud` is the issuer identifier.
- An RP the old default registered for CIBA, because it named
  `backchannel_authentication_request_signing_alg`, is no longer a CIBA
  client, so `Config.CIBAEndpointURLAudiences` (see the next section)
  doesn't apply to it: a client assertion of its naming an endpoint
  URL rather than the issuer identifier as `aud` gets `invalid_client`
  (HTTP 401, `client assertion aud must be the authorization server's
  issuer identifier`) at every endpoint, as for any client not
  registered for CIBA.
- Otherwise its authorization code flow, and the refresh tokens that
  flow issues (which follow `offline_access`, not `grant_types`), are
  unchanged: with assertions naming the issuer, they work as before.

With `AllowsCIBA` on, an RP whose resolved `grant_types` lists
`urn:openid:params:grant-type:ciba` and that names
`backchannel_authentication_request_signing_alg` but no
`backchannel_token_delivery_mode` isn't registered at all: every request
from it gets `invalid_client`, and `OnResolutionFailure` reports
`backchannel_token_delivery_mode is required to register for CIBA`.

**What to change:** have each Relying Party that uses these grants list
them in its `openid_relying_party` metadata, and name its delivery mode
for CIBA:

```json
{
  "grant_types": ["authorization_code", "refresh_token", "client_credentials", "urn:openid:params:grant-type:ciba"],
  "backchannel_authentication_request_signing_alg": "ES256",
  "backchannel_token_delivery_mode": "poll"
}
```

A `ping` RP also publishes its `backchannel_client_notification_endpoint`.
With `federation.OpenIDRelyingPartyMetadata`, set `GrantTypes`, and add
the CIBA parameters to the metadata JSON. A Relying Party that doesn't
list the CIBA grant, such as one that stops using CIBA, names the issuer
identifier as its client assertions' `aud` at every endpoint (FAPI 2.0
Security Profile §5.3.2.1).

A superior's metadata policy can still withhold a listed grant
(`subset_of` or `value` on `grant_types`), or give the Relying Parties
under it a value they leave out (`default`), such as `grant_types` or
`backchannel_token_delivery_mode`; your switches still bound the
grants. With `AllowsCIBA` on, a policy that puts the CIBA grant into
the `grant_types` of a Relying Party naming the signing algorithm but
no delivery mode (a `default` or an `add`) now makes its registration
fail.

A Relying Party can use the authorization code flow alone until it
republishes its Entity Configuration and the server resolves it again,
within `AutomaticRegistration.MaxCacheAge`. One refused for a missing
delivery mode can't use any flow meanwhile. Once it publishes one, its
first request after the server's memory of the failure lapses
registers it; the server remembers a failure for
`AutomaticRegistration.FailureCacheAge` (10 seconds by default).

### Client assertions name the issuer; CIBA's endpoint URLs are an opt-in (server)

**Affects:** a server with CIBA enabled whose CIBA clients sign client
assertions with the token endpoint URL or the backchannel
authentication endpoint URL (or one's mTLS alias) as `aud`, as CIBA
Core 1.0 §7.1 allowed and the OpenID Foundation's FAPI-CIBA conformance
suite does; and any client registered for CIBA that refreshes an
authorization code grant, or revokes a token, with an assertion naming
an endpoint URL. Clients whose assertions name the issuer identifier,
as FAPIgo's `client` always does, are unaffected.

**Why:** RFC 10070 §4 requires the authorization server to "reject any
JWT that does not contain its issuer identifier as its sole audience
value". An endpoint URL in `aud` is what audience injection exploits:
a client that takes `aud` from each server's metadata signs, for a
malicious server whose metadata lists this server's token endpoint, an
assertion that server can present here. Until now a client registered
for CIBA could name the token endpoint URL (or its mTLS alias) to
refresh any grant, an authorization code grant included, and the
revocation endpoint URL (or its mTLS alias) at revocation, even on a
server serving no CIBA endpoint: with a leaked refresh token, such an
assertion got an access token bound to the attacker's own key.

**What fails:** nothing at startup. A client assertion whose `aud` is
an endpoint URL is refused with `invalid_client` (HTTP 401, with the
error_description "client assertion aud must be the authorization
server's issuer identifier"):

- at the backchannel authentication endpoint and in the CIBA token
  request, unless `Config.CIBAEndpointURLAudiences` is set;
- to refresh a grant, unless the option is set and the refresh token is
  from a CIBA grant. A CIBA grant issued before v0.61.0, which didn't
  record its grant type, isn't known to be one, so refreshing it needs
  the issuer, where such a grant can be refreshed at all;
- at revocation, always.

The option covers only a client registered for CIBA, as its
registration stands when it makes the request: an assertion naming an
endpoint URL from a client no longer registered for CIBA gets
`invalid_client`, even in a CIBA token request or to refresh a CIBA
grant. With the option set, an assertion typed
`client-authentication+jwt` must still name the issuer (any other
`typ`, or none, doesn't count), and the option has no effect while
`Config.Endpoints.BackchannelAuthentication` is unset.

**What to change:** have every client put the issuer identifier in a
client assertion's `aud`, as RFC 10070 requires. Where CIBA clients
you can't change sign with an endpoint URL, set:

```go
cfg.CIBAEndpointURLAudiences = true
```

That accepts the token and backchannel authentication endpoint URLs at
the backchannel authentication endpoint, and the token endpoint URL in
the CIBA token request and to refresh a CIBA grant, each with its mTLS
alias for a client registered `SenderConstrainMTLS`. A client that
names an endpoint URL at revocation, or to refresh an authorization
code grant, must name the issuer instead: no setting restores those.

### A CRL with a critical extension FAPIgo doesn't process is skipped (server)

**Affects:** a server checking client or attester certificates with
`ClientCertificateCRLs`, whose CA marks critical an extension on its
CRLs, or on their entries, that FAPIgo doesn't process: an extension
of the CA's own, or an issuer alternative name, freshest CRL or
authority information access extension marked critical. A CA marking
RFC 5280's extensions critical only as RFC 5280 directs is unaffected:
an issuer alternative name should be non-critical, and a freshest CRL
or authority information access extension must be.

**Why:** RFC 5280 (§5.2, §5.3) forbids using a CRL that carries a
critical extension the reader can't process. `ClientCertificateCRLs`
used one anyway, so a revoked certificate that such a CRL didn't list
was accepted.

**What fails:** nothing at startup. A CRL is skipped, as a stale one
is, when a critical extension other than an authority key identifier
or a CRL number marks it, or a critical extension other than a reason
code or an invalidity date marks one of its entries. A certificate
whose CA has no other usable CRL can't be decided, so the request is
refused with `server_error`, as with a missing CRL. And a certificate
that only such a CRL names is no longer refused as revoked when
another current, usable CRL from its CA doesn't name it.

**What to change:** have your CA stop marking such extensions
critical. Until it does, have `Lists` also return a CRL from the same
CA without them (a complete CRL, say), or check revocation with a
`ClientCertificateRevocation` of your own that processes the
extension.

### A refresh token revoked before it's stored must stay revoked (storage)

**Affects:** a `storage.GrantStore` of your own whose
`RevokeRefreshToken` returns an error for a hash no refresh token is
stored under, or keeps nothing of revoking one, so that a token stored
under the hash afterwards can be redeemed. memstore's grant store
already behaves as required, and so do sqlstore's once every instance
runs sqlstore v0.10. sqlstore v0.9's `RevokeRefreshToken` only deletes
a stored token: to move to v0.10, see
[Upgrading from v0.9](sqlstore/README.md#upgrading-from-v09) in
sqlstore's README.

**Why:** the server revokes refresh tokens already revoked, or gone,
in the normal course (since v0.79.0, `RevokeToken` once it has revoked
the token's grant, and `RevokeListedGrant` and `RevokeSubjectGrants`
again once they've deleted the grant's registry entry), so an error
makes `RevokeToken` answer `server_error`, and the other two fail on
every call. Those two can also revoke a token before its issuance has
stored it; the server checks again once the token is stored, but
that's a second layer, and the store must keep the revocation too.

**What fails:** nothing at startup, and the server doesn't change.
`storage.TestGrantStoreContract` has three new subtests:
`RevokeRefreshTokenIsIdempotent` fails a store whose
`RevokeRefreshToken` returns an error for a hash with no token, or one
revoked before, and `RevokeRefreshTokenBeforeCreateKeepsItUnredeemable`
and `ConcurrentRevokeAndCreateRefreshTokenKeepItUnredeemable` fail one
that redeems a token, with grant keys or without, stored after, or
while, its hash was revoked. They don't check how long a revocation
lasts.

**What to change:** if you implement `storage.GrantStore` yourself,
`RevokeRefreshToken` must return nil for a hash no token is stored
under (not stored yet, already revoked, or removed once it expired), as
for one revoked before. Once it has, the first token stored under the
hash must never be redeemable if its `CreateRefreshToken` hadn't
returned when `RevokeRefreshToken` was called and returns within an
hour of it: `CreateRefreshToken` can fail, as sqlstore's does on the
tombstone its revocation leaves, or store the token so that
`RedeemRefreshToken` refuses it, as memstore's does. Run
`storage.TestGrantStoreContract` against your store.

### A JOSE header, attestation or metadata document may not repeat a member name (all packages)

**Affects:** a deployment whose peer repeats a member name, in any
object at any depth, of a JWS or JWE header, a client attestation's
claims or authorization server metadata, or writes two names that
differ only in case there or in an Entity Statement's claims (which
already refused an exact repeat). No two registered names differ only
in case, so the second rule reaches only private names, such as a
vendor's `"x_ext"` beside `"X_EXT"`. In metadata, a
repeat of any member counts: a client whose authorization server lists
`scopes_supported` twice, which v0.80.0 read last-wins, can no longer
discover it. RFC 7515 §4, RFC 7516 §4 and RFC 7519 §4 forbid a repeated
header parameter or claim name, and RFC 7517 §4 a repeated JWK member.
Metadata, and objects nested inside a private member, are plain JSON:
RFC 8259 §4 says their names SHOULD be unique, and notes that some
recipients refuse a repeat.

**Why:** encoding/json keeps the last copy of a repeated member, and
merges the copies of an object: a JWE header with two `epk` members was
decrypted with one key built from both, and the case check saw only
the last copy, so a case variant (`"X"` for `"x"`) in an earlier one was
read as the member. Another implementation keeps one copy, or refuses
the header, so two readers could take different keys or claims from one
signed or encrypted message.

**What fails:** such a header, at any depth (its `jwk` or `epk`
included), such attestation claims or metadata, and an Entity Statement
with two names that differ only in case (an exact repeat in its claims
was already refused). So does a header, attestation claims set or
metadata document that nests objects and arrays more than 64 deep, a
bound only Entity Statements had before. The server answers a request
object with `invalid_request_object`, a client assertion, client
attestation or attestation PoP with `invalid_client`, a DPoP proof with
`invalid_dpop_proof` and a signed CIBA request with `invalid_request`;
a resource server answers a JWT access token with `invalid_token`, and
a DPoP proof with `invalid_dpop_proof`. The client refuses an ID token,
JARM response or UserInfo response, signed or encrypted, with
`invalid_response`.

`client.Discover` fails for such a discovery document, so there is no
metadata to build a client from. Its error starts
`client: discover: metadata: malformed document:`, then names the
member (`strictjson: duplicate member name "scopes_supported"`), or
both members when they differ only in case. A client configured with
its endpoints by hand never reads the document.
`client.DiscoverViaFederation` refuses such an Entity Statement while
it resolves the Trust Chain, as it does any malformed statement.

**What to change:** nothing in your code. A peer producing such JSON
must write each member once, spelled one way.

### An EC JWK's coordinates must be their curve's full size (all packages)

**Affects:** a peer that writes an EC key's `x` or `y`, in a JWK or a
JWE `epk`, in other than 32 octets for P-256: without its leading zero
octets, as a coordinate below 2^248 (about one key in 128) comes out of
a producer that drops them, or with extra ones. RFC 7518 §6.2.1.2 and
§6.2.1.3 require the full size, leading zeros included.

**Why:** the parser read the integer such a coordinate encoded,
whatever its length, so it accepted keys other implementations refuse,
and many spellings of one key. An EC key now has one spelling. An RSA
key's `n` and `e` may still carry leading zero octets, which some
producers write (a 257-octet modulus): they are read as the integers
they encode. Either way, every thumbprint and key ID the module derives
is computed from the parsed key, never from the strings received.

**What fails:** a DPoP proof whose `jwk` has such a coordinate is
refused with `invalid_dpop_proof`, by the server and by a resource
server, and a client attestation whose `cnf.jwk` has one with
`invalid_client`. Any other JWS whose protected header carries such a
`jwk` is refused as malformed, with the error its path gives (only
DPoP requires a header `jwk`). The client refuses an encrypted ID token
or UserInfo response whose `epk` has one with `invalid_response`.

A JWK Set entry with such a coordinate, from `jwks` or `jwks_uri` and
whether a client's, an authorization server's or a federation
entity's, is skipped like any other unusable entry, so a JWS that only
that key could verify fails as signed with an unknown key, and an ID
token or UserInfo response the server could encrypt only to a client's
skipped key fails with `server_error`. In a federation Relying Party's
`jwks`, a TLS client certificate that only such an entry vouched for
(its `x5c` for `self_signed_tls_client_auth`, or the key a
`tls_client_auth` certificate must carry) is refused with
`invalid_client`. What happens to a set left with no usable key
depends on where it comes from:

- `keys.NewStaticClientKeys` fails, naming the client
  (`client "c": jwks: jwks contains no usable keys`), so a server built
  on it doesn't start until a key in that client's `jwks` is usable
  again: pad the short keys, since removing them leaves a set with no
  usable key, which is refused the same way.
- `keys.ClientJWKSSource` refuses the set with the same
  `jwks contains no usable keys` error when it resolves the client's
  inline `jwks` or fetches its `jwks_uri`, and
  `keys.JWKSIssuerKeySource` refuses a fetched set as containing no
  usable keys: everything that needs the set fails.
- `keys/ephemeral`'s `ClientKeySource` keeps the set without the entry,
  so the client's signed requests fail as signed with an unknown key.
- A federation `TrustAnchor` whose `JWKS`, or an entity whose `jwks`,
  is left with no usable key validates no statement, so every
  resolution through it fails.
- `federation.NewAutomaticClientRepository` keeps a Relying Party's
  `openid_relying_party` `jwks` without the entry. One left with no
  usable key that authenticates with `tls_client_auth` or
  `self_signed_tls_client_auth` isn't registered: every request from
  it gets `invalid_client`, and `OnResolutionFailure` reports why. One
  using `private_key_jwt` is registered, and its client assertions
  fail as signed with an unknown key.

**What to change:** nothing in your code. A peer writing short
coordinates must pad each one to 32 octets with leading zero octets. A
client registered with such a key in its `jwks` must register it again,
padded. In a `keys.NewStaticClientKeys` configuration, pad it before
upgrading (removing it helps only if another key in that client's
`jwks` is usable and nothing needs this one): if no other key in that
client's `jwks` is usable, the server won't start; otherwise the
server starts and skips it silently, and whatever only that key
verified, such as the client's assertions or request objects if it
signs with it, fails as signed with an unknown key, and a response
the server could encrypt only to it fails with `server_error`. Pad a
Trust Anchor's configured key the same way.

## v0.79.0

### CIBA requests: core parameter size bounds, and at most 32 `acr_values` (server)

**Affects:** a server with CIBA enabled whose clients send a
backchannel authentication request with a core parameter longer than
its new bound, or with `acr_values` naming more than 32 values.

**Why:** the 16 KiB cap on the signed request was the only bound on
most of a CIBA request's core parameters, so `acr_values` could carry
about 12 KiB, or 5,993 one-character values. Every lookup of the
request, and every listing of its user's inbox, splits `acr_values`
again: about 100 KiB per request each time. The parameters a CIBA
request shares with a pushed request now have the same bounds (see
v0.69.0), and `acr_values` names at most 32 values. No storage
interface changes.

**What fails:** nothing at startup. `BeginBackchannelAuthentication`
refuses with `invalid_request` a request whose:

- `login_hint` or `acr_values` is longer than 4 KiB;
- `id_token_hint` or `login_hint_token` is longer than 16 KiB;
- `dpop_jkt` is longer than 128 bytes;
- `requested_expiry` is longer than 32 bytes;
- `acr_values` names more than 32 values.

A string's length is that of its value, after JSON unescaping. The
request is refused before its hint is checked or resolved, so nothing
is filed in the inbox or stored. The bound on `scope` is unchanged.

**What to change:** keep core parameters within the bounds. Send a
short identifier as `login_hint`, and name in `acr_values` only the few
values the client accepts, in order of preference.

### CIBA: at most 32 pending requests per end user, 8 from one client (server)

**Affects:** a server with `Dependencies.BackchannelInbox` set whose
end users can have more than 32 CIBA requests awaiting their decision
at once, or more than 8 from one client; code that relies on
`ListBackchannelInteractions` or `DenyBackchannelInteractions` reading
on after their context has ended; and a `storage.BackchannelInbox` of
your own that can lose an add, or whose listing can miss one that has
returned. A server without an inbox is unaffected.

**Why:** any registered CIBA client could file any number of requests
for any user whose hint it knew, and every `ListBackchannelInteractions`
and `DenyBackchannelInteractions` call rebuilt every one of them, with
a store read and a client lookup each. One client could make a user's
listing slow and memory-hungry, and under a deadline return nothing,
hiding other clients' requests. Once a request is filed, before it's
stored, the server now counts the user's pending requests by the
`ClientID` each inbox entry carries. No storage interface gains a
method, but `storage.BackchannelInbox` must now show an add at once
(see What to change).

**What fails:** nothing at startup, unless either new limit is
negative. `BeginBackchannelAuthentication` refuses with `access_denied`
(HTTP 403, CIBA Core §13) a request that would leave its end user more
than `Limits.MaxPendingBackchannelAuthenticationRequests` pending
requests (32 when zero), or more than
`Limits.MaxPendingBackchannelAuthenticationRequestsPerClient` from its
client (8 when zero). A request counts until it's decided or expires.
`ListBackchannelInteractions` and `DenyBackchannelInteractions` return
an error wrapping `ctx.Err()` if their context ends before the listing
finishes, rather than reading on; `DenyBackchannelInteractions` then
denies nothing. `storage.TestBackchannelInboxContract` has a new
subtest, `ConcurrentAddsAreAllListed`, which an inbox fails if it loses
an add to a concurrent add or removal, or if a listing misses an add
that had returned before it began.

**What to change:** if your users legitimately have more requests
pending at once, raise the limits:

```go
limits := server.RecommendedLimits()
limits.MaxPendingBackchannelAuthenticationRequests = 64
limits.MaxPendingBackchannelAuthenticationRequestsPerClient = 16
```

Otherwise, have a client wait for a request's outcome before it sends
another for the same user, and keep
`Limits.BackchannelAuthenticationRequestLifetime` short, so undecided
requests free their place sooner. Pass `ListBackchannelInteractions`
and `DenyBackchannelInteractions` a context that lasts as long as the
call needs.

If you implement `storage.BackchannelInbox` yourself, it must show an
add at once: every listing begun after `AddBackchannelRequest`
returned, on any instance sharing the store, includes the entry, and
no add is lost to a concurrent add or removal. Otherwise requests filed
at the same moment can be admitted together past a cap. memstore's and
sqlstore's inboxes already do this.

## v0.78.0

### A client attestation status checker must check its own configuration (server, *production only*)

**Affects:** a server under `AssuranceProduction` with
`Config.AttestationBasedClientAuthentication` whose
`Dependencies.ClientAttestationStatus` is a checker of your own, not
`server.NoClientAttestationStatusCheck{}`. A struct embedding
`NoClientAttestationStatusCheck` counts as your own.

**Why:** a checker fetching Token Status Lists reaches URIs the
attester's attestations name. How it's configured to do so is out of
`New`'s sight: whether its fetcher may reach loopback or private
addresses, whether it checks a list signer's certificate for
revocation, whether it caches what it fetches. Every other outbound
dependency production relies on, such as the CIBA notifier, the
federation fetcher and the attester trust-anchor sources, has to show
`New` it's hardened; the status-list fetch was the one production
never checked. The new `server.ClientAttestationStatusAssurance` lets a
checker check its own configuration: `New` calls its
`CheckConfiguration` with `Config.Assurance` and refuses to start on its
error, as `client_attestation_status: …`.

**What fails:** under `AssuranceProduction`, `server.New` returns an
error naming `server.ClientAttestationStatusAssurance` for a checker
that doesn't implement it. At any level, a checker that does implement
it and returns an error stops `New`.

**What to change:** add `CheckConfiguration` to your checker, refusing
what your production rules don't allow:

```go
func (w walletStatus) CheckConfiguration(level server.AssuranceLevel) error {
	if level == server.AssuranceProduction && !w.lists.fetcher.HardenedForProduction() {
		return errors.New("status lists must be fetched through fapihttp.New over fapihttp.NewClient's client")
	}
	return nil
}
```

A checker that fetches nothing, reading a revocation table of your own
say, returns nil, or checks that table's store. `New` calls the method
at every assurance level, so it can apply development rules too. A
wrapper embedding a checker that implements it inherits that check: if
the wrapper fetches some other way, override `CheckConfiguration`.

### RARRegistry.ValidateNarrowing takes the access token's scope (extension)

**Affects:** code that calls `extension.RARRegistry.ValidateNarrowing`
itself. The server calls it at the token endpoint, so a deployment that
only registers `RARDefinition`s is unaffected.

**Why:** the new `RARDefinition.ValidateOmission` hook judges each
granted object a token request leaves out, given the scope the access
token will carry, so a type can refuse an omission that widens the
token: an OpenID4VCI `openid_credential` object left out while its
credential configuration's scope is kept, say. `ValidateNarrowing` runs
it, so it needs that scope.

**What fails:** the call doesn't compile.

**What to change:** pass the scope the access token will carry as the
third argument, or nil when it carries none.

A token request whose `authorization_details` is an empty array now has
the grant's stored details checked, as a request naming objects always
has. So a grant holding a type `Config.RAR` no longer registers is
refused with `invalid_authorization_details`, rather than given a token
without details.

## v0.77.0

### A claim may be requested with at most 64 values (server)

**Affects:** a client whose OIDC `claims` parameter (OIDC Core §5.5.1)
gives one claim, in `id_token` or `userinfo`, a `values` array of more
than 64 entries, at PAR or the backchannel authentication endpoint.

**Why:** the acceptable values are kept with the grant and compared with
the released claim at each token issuance and UserInfo request. Only the
whole parameter's 16 KiB limit bounded how many there could be. The
comparison of `value` with each entry of `values` is also now linear;
before, a large `value` with many entries cost about 3 s of CPU for each
completed authorization.

**What fails:** the request is refused with `invalid_request`, naming
the claim.

**What to change:** give a claim at most 64 acceptable values. Real
requests give a handful.

## v0.76.0

### An attester's x5c must be a single path, in order (server)

**Affects:** a deployment using `server.X5CAttesterChain` whose wallets
send an attestation `x5c` that:

- lists its certificates out of order: each must come before the
  certificate that certifies it, as RFC 7515 §4.1.6 requires;
- has two certificates with the same subject or the same public key,
  other than up to two cross-certificates of one CA at the end;
- ends with more than two certificates of one CA.

An `x5c` in the order RFC 7515 and HAIP 1.0 require, leaf first, is
unaffected, and so is a CA cross-certified to two anchors sent as its
last two certificates.

**Why:** the certificates were handed to crypto/x509's path builder as
an unordered pool. An unauthenticated caller could send CA certificates
under two names that certify each other, and drive the builder to its
limit of 100 signature checks, about 60 ms of CPU per request with
P-521 keys. The cost now grows only with the length of `x5c`.

**What fails:** the request is refused with `invalid_client`, as for a
chain that doesn't verify. The error names the certificates at fault.

**What to change:** have the wallet send `x5c` leaf first, each
certificate followed by the one that certifies it, with no certificate
repeated except a cross-certified CA at the end.

## v0.75.0

### Redirect URIs: query text, dot segments, ports and private-use authorities (fapi, storage, client)

**Affects:** a client registered with, or a `client.Config.RedirectURI`
of, a redirect URI that:

- has a query with a character RFC 3986 doesn't allow, or a malformed
  `%`-encoding (`?a=<x>`, `?a b`, `?a=%zz`);
- has a `.` or `..` path segment, written or percent-encoded
  (`/a/../cb`, `/%2e/cb`);
- has an empty or impossible port (`https://rp.example:/cb`, `:0`,
  `:99999`);
- is a private-use redirect with an uppercase authority
  (`com.example.app://Wallet/cb`).

Every other redirect URI is unaffected.

**Why:** v0.74.0 required a redirect URI to be written as it's sent, but
Go's `net/url` gives a query back byte for byte, so a query was never
checked. A browser resolves dot segments away before requesting the
path. An uppercase private-use authority passed `fapi.ParseRedirectURL`,
and so `client.New`, but `storage.NewRegisteredClient` refused it, so no
server could register what the client was configured with.

**What fails:**

- `storage.NewRegisteredClient` refuses the client.
- A client stored before the upgrade, which sqlstore and similar
  repositories rebuild with `NewRegisteredClient`, fails to resolve, as
  in v0.74.0.
- `fapi.ParseRedirectURL` refuses the URI, so `client.New` refuses such a
  `Config.RedirectURI`.

The new `fapi.CheckRedirectURIForm` is the form check registration
applies.

**What to change:** register the URI percent-encoded (`?a=%3Cx%3E`), with
its path resolved (`/cb`), with no `:` or with a real port, and with a
lowercase authority (`com.example.app://wallet/cb`). Update the client's
configuration to match.

## v0.74.0

### Redirect URIs must be written as they're sent (fapi, storage, client)

**Affects:** a client registered with a redirect URI that isn't in its
normalized form: an uppercase letter in the scheme or host
(`https://RP.example/cb`, `Com.Example.App:/cb`), or a character RFC 3986
doesn't allow left unencoded, such as a space, a non-ASCII letter, `|`
or `"` (`https://rp.example/c b`). A `client.Config.RedirectURI` written
that way is affected too. URIs already in normalized form, which covers
nearly all of them, are unaffected.

**Why:** a registered redirect URI is matched against the request's
exactly, but the redirect was sent to its normalized form, so
`https://rp.example/c b` sent the user to `https://rp.example/c%20b`.
The URI a client registered and the one it was redirected to could
differ.

**What fails:**

- `storage.NewRegisteredClient` refuses the client, saying the URI must
  be written exactly as it is sent and giving the normalized form.
- A client stored before the upgrade, in sqlstore or a repository of
  your own that rebuilds clients with `NewRegisteredClient`, fails to
  resolve: sqlstore's `ResolveClient` returns an error wrapping
  `storage.ErrStoreUnavailable` and `sqlstore.ErrClientConfig`.
- `fapi.ParseRedirectURL` refuses such a URI, so `client.New` refuses a
  `Config.RedirectURI` written that way.

**What to change:** re-register the client with the URI in the form the
error gives, and update the client's own configuration to match, so its
`redirect_uri` is still the registered string. The redirect goes to the
same place as before.

## sqlstore v0.8.0

### The batching adapters move from the stores to `DB` (sqlstore)

**Affects:** a deployment calling `Revocation().Batching()` or
`Grants().Batching()`, or `stores.Revocation.Batching()` on what
`sqlstore.ResourceServer` returns — the wiring sqlstore v0.7.0
recommended.

**Why:** `Batching()` was itself a method of `*sqlstore.RevocationStore`
and `*sqlstore.GrantStore`, so it was promoted into any wrapper that
embeds one, as `IsAnyRevoked` had been before v0.7.0. On such a wrapper
(tenant prefixing, a cache, a fallback), `wrapper.Batching()` reads as
"batch this wrapper" but returned the inner store's adapter, without
the wrapper's overrides: its `IsRevoked` and `IsAnyRevoked` answered
from the inner store, so a token or grant the wrapper revoked read as
not revoked, and its `RecordIssuedTokens` skipped `RecordIssued*`
overrides. The adapters are now reached through the `DB`, which a store
wrapper doesn't embed.

**What fails:** a call to `Batching()` on a store doesn't compile.
Nothing changes at runtime once it's rewired.

**What to change:**

```go
deps := server.Dependencies{
	Grants:     db.BatchingGrants(),     // was db.Grants().Batching()
	Revocation: db.BatchingRevocation(), // was db.Revocation().Batching()
	// …
}
stores, err := sqlstore.ResourceServer(serverDB, rsDB)
rsDeps := resource.Dependencies{Revocation: stores.BatchingRevocation /* was stores.Revocation.Batching() */}
```

If you called `wrapper.Batching()` on a wrapper of your own, that
wrapper wasn't being consulted: wire the wrapper itself, and implement
`IsAnyRevoked` (or `RecordIssuedTokens`) on it, consistent with its
overrides, if you want the batched call.


## v0.72.0

### An issuer embedding `JWTAccessTokens` declares its own keys (server)

**Affects:** a deployment whose `Dependencies.AccessTokens` is a type of
its own that embeds `server.JWTAccessTokens` (by value or pointer), for
example a wrapper adding claims or metrics. `JWTAccessTokens`,
`OpaqueAccessTokens` and issuers that don't embed `JWTAccessTokens` are
unaffected.

**Why:** the server used to treat such a wrapper as `JWTAccessTokens`
through Go's method promotion: it published the embedded `Keys` at the
JWKS endpoint and, under `AssuranceProduction`, checked only their
custody. But those keys describe what `JWTAccessTokens.IssueAccessToken`
signs with, and the wrapper overrides that method. A wrapper that signs
with other keys, or issues opaque tokens kept in a store of its own,
passed the production gate with nothing it actually relies on checked —
an in-memory token store included — and had the wrong key published.

**What fails:** `New` refuses the wrapper at every assurance level,
naming `server.AccessTokenKeyPublisher`. Under `AssuranceProduction`,
it is also refused until it implements
`server.AccessTokenIssuerAssurance`.

**What to change:** implement `server.AccessTokenKeyPublisher` on the
wrapper, naming the keys its access tokens are signed with. `PublicJWKS`
publishes them, and `RevokeToken` now recognises the wrapper's access
tokens (answering `unsupported_token_type`, as for `JWTAccessTokens`').
A wrapper that issues no JWTs returns a nil key manager. Under
`AssuranceProduction`, also implement `AccessTokenIssuerAssurance`,
naming the signing keys or token store it relies on. A wrapper that
still signs with the embedded keys needs two methods:

```go
func (w Wrapper) AccessTokenSigningKeys() (keys.KeyManager, fapi.SignatureAlgorithm) {
	return w.Keys, w.Algorithm
}

func (w Wrapper) AccessTokenAssurance() server.AccessTokenAssurance {
	return server.AccessTokenAssurance{SigningKeys: w.Keys}
}
```

### A notifier embedding `NoBackchannelNotifications` declines ping (server)

**Affects:** a deployment whose `Dependencies.BackchannelNotifier` is a
type of its own that embeds `server.NoBackchannelNotifications` and
overrides `Notify` to send CIBA ping notifications.

**Why:** such a notifier inherited `NoBackchannelNotifications`'
`BackchannelNotifierAssurance` declaration, `OutboundHardened`, which is
true only because that type sends nothing. A notifier sending to
clients' `client_notification_endpoint` over an unhardened HTTP client
passed the production gate on that inherited claim, while ping was
still advertised.

**What fails:** nothing at startup. The server treats the notifier as
declining ping, as it treats `NoBackchannelNotifications`: metadata
advertises `poll` alone, a client registered for ping is refused with
`unauthorized_client`, and `Notify` is never called.

**What to change:** a notifier that sends must not embed
`NoBackchannelNotifications`. Use `backchannelhttp.Notifier`, or a
notifier of your own implementing `BackchannelNotifierAssurance` itself.

### A checker embedding `NoRevocationUntilExpiry` keeps its bound (resource)

**Affects:** a deployment whose `resource.Dependencies.Revocation` is a
type of its own that embeds `resource.NoRevocationUntilExpiry`.

**Why:** the `MaxTokenLifetime` bound was found with a concrete type
switch, so such a checker silently lost it: `Verify` accepted tokens of
any remaining lifetime, and a zero `MaxTokenLifetime` wasn't refused.

**What fails:** `NewVerifier` refuses the checker when its embedded
`MaxTokenLifetime` isn't positive, and, under `AssuranceProduction`,
when it is over 15 minutes. `Verify` refuses a token expiring later
than `MaxTokenLifetime` (plus `Limits.MaxClockSkew`) from now. Under
`AssuranceProduction` a checker within 15 minutes is accepted as
`NoRevocationUntilExpiry` is, without a `storage.StoreAssurance`
declaration of its own.

**What to change:** set the embedded `MaxTokenLifetime` to at least the
authorization server's access token lifetime, or hold the checker you
delegate to in a named field rather than embedding
`NoRevocationUntilExpiry`.

## v0.71.0

### `memstore` stores no longer implement the batch methods (storage)

**Affects:** code that calls `IsAnyRevoked` on a
`*memstore.RevocationStore` or `RecordIssuedTokens` on a
`*memstore.GrantStore`, or asserts that they implement
`storage.RevocationBatchChecker` or `storage.IssuedTokensRecorder`; and
a deployment whose own store implements either interface and is
wrapped by struct embedding.

**Why:** the server and `resource.Verifier` find both interfaces by
type assertion. A wrapper that embeds a store and overrides `IsRevoked`
(a cache tier, tenant prefixing, a fallback), or `RecordIssuedAccessToken`
and `RecordIssuedRefreshToken`, inherits the store's batch method
through Go's method promotion. The server then calls the inner store's
batch method and never the override: a token the wrapper's `IsRevoked`
says is revoked is accepted. An in-memory store gains nothing from
batching, so `memstore` drops the methods, and a wrapper embedding a
`memstore` store gets the per-key calls its overrides answer.

**What fails:** nothing at startup. A call to `IsAnyRevoked` or
`RecordIssuedTokens` on a `memstore` store no longer compiles, and an
assertion to either interface on one is false. The server and
`resource.Verifier` make the per-key calls (`IsRevoked`,
`RecordIssuedAccessToken`, `RecordIssuedRefreshToken`) to a `memstore`
store, with the same results.

**What to change:** call `IsRevoked` for each key, or
`RecordIssuedAccessToken` then `RecordIssuedRefreshToken`, in place of
the batch methods on a `memstore` store. If your own store implements
`RevocationBatchChecker` or `IssuedTokensRecorder` and a wrapper embeds
it, have the wrapper override the batch method too, or deliberately
forward it, whenever it overrides the per-key methods — or hold the
inner store in a field of the plain interface type, so nothing is
promoted. `TestRevocationStoreContract` and `TestGrantStoreContract`,
run against the wrapper, catch a batch method whose results disagree
with its per-key overrides'.

`sqlstore` does the same from sqlstore v0.7.0: its stores expose the
batch methods only through an explicit adapter, so a wrapper embedding
them no longer inherits them; use the adapter where you want the
batched calls (from sqlstore v0.8.0, `db.BatchingRevocation()` and
`db.BatchingGrants()`).

## sqlstore v0.7.0

### The batch methods move to `Batching()` (sqlstore)

**Affects:** a deployment using `sqlstore` v0.6.0's
`RevocationStore.IsAnyRevoked` or `GrantStore.RecordIssuedTokens`, or
wiring `db.Revocation()` and `db.Grants()` into `server.Dependencies`
(or `resource.Dependencies`) and wanting their batched calls.

**Why:** with the methods on the store types, a deployment's own
wrapper that embeds `*sqlstore.RevocationStore` and overrides
`IsRevoked` (a cache in front of a shared store, tenant prefixing, a
fallback) inherited `IsAnyRevoked` by promotion. The wrapper was then a
`storage.RevocationBatchChecker`, and the server and resource verifier
asked the inner store directly, bypassing the override: a grant the
override reports revoked could still be refreshed. A wrapper embedding
`*sqlstore.GrantStore` and overriding `RecordIssuedAccessToken` or
`RecordIssuedRefreshToken` had its overrides skipped the same way,
through `RecordIssuedTokens`. The batch methods are now only on what
`Revocation().Batching()` and `Grants().Batching()` return, typed as
the plain `storage.RevocationStore` and `storage.GrantStore`, so
embedding never opts a wrapper in.

**What fails:** a call to `IsAnyRevoked` on a `*sqlstore.RevocationStore`
or to `RecordIssuedTokens` on a `*sqlstore.GrantStore` doesn't compile.
Nothing else fails: a server given `db.Revocation()` and `db.Grants()`
as before gets the same answers, from one `IsRevoked` per key and the
two `RecordIssued*` calls, a few more statements per request.

**What to change:** wire the adapters where you want the batched calls.
Upgrade straight to sqlstore v0.8.0 and use its accessors,
`db.BatchingRevocation()`, `db.BatchingGrants()` and
`stores.BatchingRevocation` — see [sqlstore v0.8.0](#sqlstore-v080).
v0.7.0's `Revocation().Batching()` and `Grants().Batching()` were
promoted into wrappers embedding the stores, and are removed there.

A wrapper of your own keeps embedding `*sqlstore.RevocationStore` or
`*sqlstore.GrantStore` and now gets no batch method; to keep batching,
implement `IsAnyRevoked` or `RecordIssuedTokens` on the wrapper itself,
consistent with its overrides, and run `storage.TestRevocationStoreContract`
or `storage.TestGrantStoreContract` against it.

## v0.69.0

### Pushed requests: core parameter size bounds, and at most eight interactions per `request_uri` (server)

**Affects:** a server whose clients push an authorization request with
a core parameter longer than its new bound, or whose users' browsers
open the authorization endpoint more than eight times with one
`request_uri` before it expires.

**Why:** the 1 MiB form limit was the only bound on `state`, `nonce`
and the other free-form core parameters, and every call to
`BeginAuthorization` stored a new interaction record holding a full
copy of the pushed request. One pushed request with a 900 KB `state`
and 200 GETs of the authorization endpoint added about 175 MB to the
store. The parameters now have bounds of their own, and one
`request_uri` begins at most eight interactions, counted in
`Dependencies.Replay` so the bound holds across instances. No storage
interface changes.

**What fails:** nothing at startup. `PushAuthorizationRequest` refuses
with `invalid_request` a request whose:

- `state`, `nonce`, `scope`, `login_hint` or `acr_values` is longer
  than 4 KiB;
- `id_token_hint` is longer than 16 KiB;
- `code_challenge` or `dpop_jkt` is longer than 128 bytes;
- `max_age` is longer than 32 bytes.

From the next release, `scope`'s bound is the larger of 4 KiB and the
client's registered `AllowedScopes` joined with single spaces
(`storage.RegisteredClient.AllowedScopesLength`), so a client
registered for many fine-grained scopes can request all of them at
once; a client registered for under 4 KiB of scopes keeps the 4 KiB
bound. The same bound now also applies to the `scope` of a CIBA
backchannel authentication request, a `client_credentials` request and
a refresh request.

A string's length is that of its value, after JSON unescaping. An
overlong `ui_locales`, `claims_locales` or `display` isn't refused: it
is trimmed to what `InteractionRequest` would read from it, as before.
The ninth `BeginAuthorization` for one `request_uri` returns a
`LocalErrorResponse` with `invalid_request_uri`, and a replay store
that can't answer (`storage.ErrStoreUnavailable`) one with
`server_error`. A `request_uri` that doesn't exist or has expired now
leaves a 32-byte record in the replay store until
`Limits.PushedRequestLifetime` plus twice `Limits.MaxClockSkew` has
passed.

**What to change:** keep core parameters within the bounds. A client
that carries application data in `state` should store it on its side
and send a short reference instead:

```go
// Keep the data in the client's session, send only a key for it.
key := rand.Text()
session.Put(key, returnTo)
params.Set("state", key)
```

If your authorization endpoint redirects to itself, or a page reloads
it in a loop, make it call `BeginAuthorization` once per visit and
keep the `InteractionHandle` (for example in an
`interactioncookie`) for later steps.

### CIBA `binding_message` refuses format characters and blank text (server)

**Affects:** a server with `Endpoints.BackchannelAuthentication` set
whose clients send a `binding_message` containing a Unicode format
character (category Cf: bidi controls, zero-width characters, the
byte order mark, the soft hyphen, the zero-width joiner in emoji
sequences), or, with `Config.RequireBindingMessage`, one with no
visible character.

**Why:** the binding message is what the user compares on two
devices. Invisible and bidi characters can hide or reorder what the
authentication device shows, and an empty or blank message satisfied
`RequireBindingMessage` without binding anything. CIBA Core §7.1 asks
for "a limited set of plain text characters".

**What fails:** nothing at startup. Such a backchannel authentication
request is refused with `invalid_binding_message`. A missing
`binding_message` under `RequireBindingMessage` is still
`invalid_request`, as before.

**What to change:** send a short code or sentence in plain text, for
example letters and digits:

```go
req.BindingMessage = "W4SCT"
```

### `X5CAttesterChain` limits the RSA keys of `x5c` certificates (server)

**Affects:** a server whose `Dependencies.AttesterTrust` is
`server.X5CAttesterChain`, when a wallet's attestation `x5c` carries a
certificate — the signing certificate or an intermediate — whose
public key is RSA with a modulus over 4096 bits or a public exponent
other than 65537. Anchors you configure (`TrustAnchors`, `Anchors`)
aren't limited.

**Why:** the `x5c` certificates are the caller's, and `crypto/x509`
bounds neither an RSA modulus nor its exponent. Path building spent an
RSA operation on whatever key an unauthenticated request carried, so a
31,744-bit modulus with exponent 2^31-1 cost the server about 60 ms of
CPU per request. v0.63.0 already limited every other RSA key a caller
supplies (a DPoP `jwk`, an attestation's `cnf.jwk`, a client's JWK Set)
to 4096 bits and exponent 65537; `x5c` now follows the same rule,
checked before any signature.

**What fails:** nothing at startup. Such an attestation is refused
with `invalid_client`. There is no option to keep the old behaviour.

**What to change:** have the attester's CA issue its signing and
intermediate certificates for 2048-, 3072- or 4096-bit RSA keys with
exponent 65537, or for EC keys:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out attester-ca.pem
```

### `IssueAccessToken` and `IssueRefreshToken` refuse an edited binding or attestation expiry (server)

**Affects:** an embedder serving its own grant
(`Config.AdditionalGrantTypes`) that changes, after the server returned
them, the `Thumbprint` of a `server.TokenBinding` from
`VerifyTokenRequestBinding` before passing it to `IssueAccessToken`, or
the `AttestationExpiresAt` of a `server.AttestedClient` from
`AuthenticateAttestedClient` before passing it to `IssueAccessToken` or
`IssueRefreshToken`.

**Why:** both documented that only what the server verified is
accepted, but the check covered only the client the value was verified
for. An edited `Thumbprint` bound the access token to a key that never
proved possession, and an extended `AttestationExpiresAt` let a
`Client` kept from an earlier request pass the attestation expiry
check. Each now keeps its own copy of what was verified.

**What fails:** nothing at startup. Such a call is refused with a
`server_error` `*server.Error`.

**What to change:** pass both exactly as the server returned them, for
the current request:

```go
attested, err := srv.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
if err != nil {
	return err
}
binding, err := srv.VerifyTokenRequestBinding(ctx, attested.Client, req)
if err != nil {
	return err
}
result, err := srv.IssueAccessToken(ctx, server.IssueAccessTokenRequest{
	GrantType: grantType, Client: attested, Binding: binding,
	Subject: subject, Scope: scope,
})
```

### `server.New` and `client.New` refuse an issuer with a query (server, client)

**Affects:** a server's or a client's `Config.Issuer` with a query,
even an empty `?`. `fapi.ParseIssuerURL` has refused one since v0.65.0,
so this only reaches an issuer built another way, such as with
`fapi.ParseEndpointURL`, which allows a query.

**Why:** RFC 8414 §2 and OpenID Connect Core §2 define an issuer as a
URL with no query or fragment. v0.65.0 made `fapi.ParseIssuerURL`
refuse a query, but `New` accepted any `fapi.URL` as the issuer, so a
server could still publish and sign (`iss` in ID tokens, authorization
responses and JARM) an issuer conformant clients refuse.

**What fails:** `New` returns an error ending "issuer must not contain
a query (RFC 8414 §2): parse it with fapi.ParseIssuerURL", at either
assurance level.

**What to change:** parse the issuer with `fapi.ParseIssuerURL` and
give it without a query. An issuer that needs to tell tenants apart
puts the tenant in the path:

```go
issuer, err := fapi.ParseIssuerURL("https://as.example/tenants/a") // not ParseEndpointURL("https://as.example/?tenant=a")
if err != nil {
	return err
}
cfg.Issuer = issuer
```

### An empty fragment (`#`) is refused in issuer, endpoint and redirect URIs (all packages, storage)

**Affects:**

- a URL ending in a bare `#` given to `fapi.ParseIssuerURL`,
  `fapi.ParseEndpointURL` or `fapi.ParseRedirectURL`, including an
  issuer a client discovers and a `redirect_uri` a client sends to a
  server;
- a client registered with `storage.NewRegisteredClient` (and so
  `sqlstore`) whose `RedirectURIs` has a URI containing `#`, even a
  web client's.

**Why:** RFC 3986 §3.5 makes everything after the first `#` a fragment
component, an empty one included. RFC 8414 §2 rules one out of an
issuer and RFC 6749 §3.1.2 out of a redirect URI. The parsers refused
a non-empty fragment but parsed a bare `#` away, silently rewriting the
value. `NewRegisteredClient` checked a web client's redirect URIs for
no fragment at all, and registered one that could only match a request
spelled the same way, which the server's own parser then refused.

**What fails:** the parsers return an error ending "URL must not
contain a fragment". `NewRegisteredClient` returns an error saying the
redirect URI "has a fragment, which a redirect URI must not (RFC 6749
§3.1.2)". A client already stored in `sqlstore` with such a URI fails
to resolve with `sqlstore.ErrClientConfig`, so requests naming it are
refused until it is stored again without the `#`.

**What to change:** drop the `#`, from the configuration and from each
client's registered redirect URIs:

```go
cfg.RedirectURIs = []fapi.RegisteredRedirectURI{"https://rp.example/cb"} // not "https://rp.example/cb#"
```

## sqlstore v0.4.0

### A sealing key that isn't random is refused (sqlstore)

**Affects:** a deployment passing `sqlstore.AESGCMSealer` a key that is
one byte repeated (all zeros, say) or made entirely of printable text:
a passphrase, or a hex or base64 key passed without decoding it.

**Why:** such a key gave no confidentiality, and anyone who could guess
it and write to the database could forge sealed records.

**What fails:** `AESGCMSealer` returns an error for the key, so the
stores can't be built. `RotatingSealer` also refuses two
`AESGCMSealer`s over the same key.

**What to change:** generate 32 bytes with `crypto/rand`, and decode an
encoded key before passing it:

```go
key, err := hex.DecodeString(os.Getenv("FAPIGO_SEAL_KEY")) // `openssl rand -hex 32`
sealer, err := sqlstore.AESGCMSealer(key)
```

Records sealed under the old key open only under it. Either let them go
(clients authorize again, as with a lost key), or keep reading them
with a `Sealer` of your own over the old key, as
[sqlstore's README](sqlstore/README.md#upgrading-from-v03) shows.

### A SQLite database must be in WAL mode (sqlstore)

**Affects:** a deployment on SQLite whose database isn't in WAL mode.

**Why:** without WAL, a read made while a write commits fails with
`SQLITE_BUSY`, which the stores answer as an outage. Under concurrent
requests, that was most of them.

**What fails:** `Migrate` and `CheckSchema` return an error unless
`PRAGMA journal_mode` is `wal`.

**What to change:** open the file with both pragmas, `busy_timeout`
first:

```go
sql.Open("sqlite", "file:fapigo.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
```

The first connection opened that way switches the file to WAL mode,
and the mode lasts.

## v0.68.0

### `DefaultAttesterLeafPolicy` refuses more signing roles (server)

**Affects:** a server whose `Dependencies.AttesterTrust` is
`server.X5CAttesterChain` with the default `LeafPolicy` (nil or
`server.DefaultAttesterLeafPolicy{}`, including inside an
`AttesterLeafPolicyFunc`), when an attester's signing certificate
lists one of these extended key usages, or chains to the anchor only
through a CA whose extended key usage lists nothing but such roles:

- ISO/IEC 18013-5 mDL JWS signer (`1.0.18013.5.1.3`) or VICAL signer
  (`1.0.18013.5.1.8`);
- ISO/IEC TS 23220-4 mdoc document signer (`1.0.23220.4.1.2`) or mdoc
  reader authentication (`1.0.23220.4.1.6`);
- RFC 9336 document signing (`1.3.6.1.5.5.7.3.36`);
- RFC 6187 SSH client or server (`1.3.6.1.5.5.7.3.21`,
  `1.3.6.1.5.5.7.3.22`).

**Why:** the default policy refuses certificates issued for another
role that signs things, so an anchor that also certifies those roles
can't turn their keys into attestation keys. v0.66.0 listed only the
mDL document signer and mdoc reader purposes of ISO/IEC 18013-5. It
missed the mDL JWS signer, which signs JWTs just as an attester does,
the same purposes on the ISO/IEC 23220-4 arc, and the IETF document
signing and SSH purposes.

**What fails:** nothing at startup. An attestation signed by such a
certificate is refused with `invalid_client`. Purposes the policy
doesn't list, such as an ecosystem's own Wallet Provider purpose, are
accepted as before.

**What to change:** issue the attester a dedicated attestation signing
certificate without another role's extended key usage. If the anchors
certify nothing but attesters, you may opt out with
`LeafPolicy: server.AnyAttesterLeaf{}`, or write a
`server.AttesterLeafPolicyFunc` that applies your own role rules
instead of calling `DefaultAttesterLeafPolicy`:

```go
deps.AttesterTrust = server.X5CAttesterChain{
	// ...
	LeafPolicy: server.AnyAttesterLeaf{},
}
```

### `X5CAttesterChain` refuses a re-issued or cross-signed anchor in `x5c` (server)

**Affects:** a server whose `Dependencies.AttesterTrust` is
`server.X5CAttesterChain`, when a wallet's attestation `x5c` carries,
after the signing certificate, a certificate with the same subject and
public key as an anchor a verified chain ends at, but not
byte-identical to it: a copy re-issued by the anchor's own issuer, or
cross-signed by another CA.

**Why:** HAIP 1.0 keeps the trust anchor out of `x5c`. v0.66.0 refused
an anchor in `x5c` only when its DER bytes matched the configured
anchor exactly, so another certificate for the same CA (same subject,
same key) got through. Path building treats such a certificate as the
anchor itself, so the check now compares subject and public key.

**What fails:** nothing at startup. Such an attestation is refused
with `invalid_client`. There is no option to keep the old behaviour.

**What to change:** have the wallet (or its Wallet Provider) send
`x5c` as the signing certificate followed by its intermediates only,
leaving out every certificate for a CA the server trusts as an
anchor, including cross-signed copies:

```go
// x5c: signing certificate, then intermediates, never the anchor.
x5c := [][]byte{leaf.Raw, intermediate.Raw}
```

*Relaxed in v0.69.0:* a configured anchor in `x5c` that isn't
self-signed is accepted when a verified chain also ends at an anchor
`x5c` doesn't carry, as `[leaf, intermediate]` does with both the root
and the intermediate configured as anchors. It's refused only when
every verified chain ends at an anchor the wallet sent.

## v0.66.0

### `X5CAttesterChain` refuses other roles' signing certificates (server)

**Affects:** a server whose `Dependencies.AttesterTrust` is
`server.X5CAttesterChain`, when an attester's signing certificate lists
another role's extended key usage (TLS server or client, OCSP signing,
code signing, an ISO/IEC 18013-5 mdoc reader or mDL document signer
purpose), or chains to the anchor only through a CA whose extended key
usage lists nothing but such roles.

**Why:** any end-entity certificate under a client's anchors could sign
Wallet Attestations, whatever role it was issued for. An anchor that
also certifies TLS servers, OCSP responders or mdoc readers turned each
of those keys, often online and less protected than a Wallet Provider's
attestation key, into an attestation key: under
`AttesterIssuerByTrustAnchors` nothing in the certificate is bound, and
a TLS certificate for the Wallet Provider's own origin can carry the URI
subject alternative name the other bindings look for. The new
`X5CAttesterChain.LeafPolicy` judges each verified chain by role, and
defaults to `server.DefaultAttesterLeafPolicy{}`. Chains it refuses
play no part in the issuer binding or `Revocation`, so under
`AttesterIssuerBoundToAnchor` only an approved chain can end at the
client's bound anchor.

**What fails:** nothing at startup. An attestation signed by such a
certificate is refused with `invalid_client`. A certificate with no
extended key usage, with `anyExtendedKeyUsage`, or with only purposes
of the ecosystem's own is accepted as before.

**What to change:** issue the attester a dedicated attestation signing
certificate without another role's extended key usage. If the anchors
certify nothing but attesters, you may instead opt out:

```go
deps.AttesterTrust = server.X5CAttesterChain{
	// ...
	LeafPolicy: server.AnyAttesterLeaf{},
}
```

To require an ecosystem's own Wallet Provider purpose as well, pass a
`server.AttesterLeafPolicyFunc` that calls
`(server.DefaultAttesterLeafPolicy{}).CheckAttesterChain` first.

### Production bounds the Client Attestation PoP age (server, *production only*)

**Affects:** a server under `AssuranceProduction` with
`Config.AttestationBasedClientAuthentication` whose
`Limits.MaxClientAttestationPoPAge` is over 5 minutes.

**Why:** a Client Attestation PoP JWT has no `exp` and is meant to be
created fresh for each request (OAuth 2.0 Attestation-Based Client
Authentication §10.2). The server issues no challenge for it, so its
`iat` window is its only freshness bound: with a window of hours or
days, a PoP generated in advance — by malware with brief access to the
client instance's key, say — authenticates the client long after that
access has ended. Production now holds it to 5 minutes, the same bound
as `MaxDPoPProofAge`.

**What fails:** `server.New` returns an error naming
`limits.max_client_attestation_pop_age`.

**What to change:** set it to at most 5 minutes; 60 seconds is a
sensible value. Wallets and other attested clients should create a
fresh PoP for each request rather than reuse one.

```go
cfg.Limits.MaxClientAttestationPoPAge = 60 * time.Second
```

### `X5CAttesterChain` refuses a trust anchor in `x5c` (server)

**Affects:** a server whose `Dependencies.AttesterTrust` is
`server.X5CAttesterChain`, when a wallet's attestation `x5c` includes,
after the signing certificate, a self-signed certificate (typically the
root) or a certificate that is itself one of the client's configured
anchors (such as an intermediate configured as an anchor, through
`TrustAnchors` or `Anchors`).

**Why:** HAIP 1.0 keeps the trust anchor out of `x5c`, and
`X5CAttesterChain`'s documentation already said so, but only a
self-signed signing certificate was refused: every other `x5c`
certificate was used as an intermediate, so `[leaf, intermediate,
root]` verified. The anchor added no trust, since the chain still had
to end at a configured anchor, but verifiers that enforce HAIP refuse
the same attestation, so one deployment disagreed with itself.

**What fails:** nothing at startup. An attestation whose `x5c` carries
a self-signed certificate below the signing certificate, or a
certificate equal to the anchor a verified chain ends at, is refused
with `invalid_client`. There is no option to keep the old behaviour.

**What to change:** have the wallet (or its Wallet Provider) send
`x5c` as the signing certificate followed by its intermediates only,
leaving out the root and any certificate the server trusts as an
anchor:

```go
// x5c: signing certificate, then intermediates, never the anchor.
x5c := [][]byte{leaf.Raw, intermediate.Raw}
```

*Relaxed in v0.69.0:* a configured anchor in `x5c` that isn't
self-signed is accepted when a verified chain also ends at an anchor
`x5c` doesn't carry, as `[leaf, intermediate]` does with both the root
and the intermediate configured as anchors. It's refused only when
every verified chain ends at an anchor the wallet sent.

## v0.65.0

### `Limits.MaxAccessTokenClaimsBytes` is required (server)

**Affects:** every server that builds its `Limits` without
`RecommendedLimits()`, at every assurance level, `Config.OAuthOnly`
included.

**Why:** nothing bounded an access token's size. Its non-standard claims
(`authorization_details`, extension parameters registered with
`ReturnInTokenClaims`, and the requested userinfo claim names) are capped
only part by part, so a large enough grant made the server issue a JWT
access token over the 16 KiB `resource.JWTAccessTokens` parses, which its
own resource servers then refused. Issuance now refuses claims over
`Limits.MaxAccessTokenClaimsBytes` with `server_error`, and any token
over `Limits.MaxAccessTokenBytes()`, which is 16 KiB at the recommended
6144 and grows only as the claims budget does. Resource servers get a
matching `resource.JWTAccessTokens.MaxTokenBytes` (zero keeps 16 KiB),
which `serverresource.NewVerifier` sets from the server's limits itself.

**What fails:** `server.New` returns an error naming
`limits.max_access_token_claims_bytes`.

**What to change:** set it, starting from `RecommendedLimits()`'s value:

```go
cfg.Limits.MaxAccessTokenClaimsBytes = 6144
```

If you raise it past 6144, set `MaxTokenBytes` on each standalone
resource server's `resource.JWTAccessTokens` to the server's
`cfg.Limits.MaxAccessTokenBytes()`.

### `AllowedResources` needs resource indicators enabled (server)

**Affects:** a server with neither `Config.Resources` nor
`Dependencies.ResourcePolicy` set, that has a client registered with
`storage.RegisteredClientConfig.AllowedResources`, or sets
`Config.AutomaticRegistration.AllowedResources`.

**Why:** with resource indicators disabled, the `resource` parameter is
ignored and every access token is addressed to the issuer, which every
resource server accepting the issuer as an audience takes, whatever the
client's `AllowedResources` says. The list was documented as having no
effect then, so removing `Config.Resources` silently turned every
confined client into one getting issuer-audience tokens. A client listing
`AllowedResources` is now refused instead of having its confinement
lifted.

**What fails:** `server.New` returns an error naming
`automatic_registration` when `Config.AutomaticRegistration.AllowedResources`
is set without resource indicators. A statically registered client can't
be seen at `New`: `Server.CheckClientRegistration` now reports it, and
each request from it that would be given a token (PAR, CIBA,
client_credentials, the code exchange of a grant made without resources,
and the embedder's `IssueAccessToken` and `IssueRefreshToken`) is refused
with `server_error` (500).

**What to change:** enable resource indicators for the resources the
client is confined to, or drop its `AllowedResources`. Call
`CheckClientRegistration` over every client at startup to find them:

```go
cfg.Resources = []string{"https://rs.example.com"}

for _, c := range registeredClients {
	if err := srv.CheckClientRegistration(c); err != nil {
		log.Fatal(err)
	}
}
```

### Pushed requests and interactions are stored under digests (server, storage)

**Affects:** every server, once, at deploy; and a custom
`storage.TransactionStore` that doesn't refuse an expired pushed
request at `BeginAuthorization`. `memstore` needs no change.

**Why:** a pushed request's `request_uri` reference and an interaction
handle were the store's keys as they were, while codes and refresh
tokens were stored as digests, so a read of the transaction store
yielded live bearer values. And `BeginAuthorization` minted an
interaction record before it compared the `client_id` and expiry, so a
`request_uri` presented with any `client_id`, or after it expired,
added a record each time. Now:

- `NewPARRecord.Reference` and `BeginAuthorizationTransaction.Reference`
  are a domain-separated SHA-256 digest of the reference bound to the
  client that pushed it, base64url-encoded, and
  `BeginAuthorizationTransaction.Handle` and
  `CompleteAuthorizationTransaction.Handle` a digest of the interaction
  handle. Both stay opaque strings, at most 64 bytes. A `request_uri`
  presented with another `client_id` is unknown to the store, so mints
  nothing; it's still `invalid_request_uri`, now with the description
  "request_uri is invalid, expired, or already used".
- `BeginAuthorizationTransaction.Now` carries the server's `Clock`
  time, and a store refuses a reference whose `ExpiresAt` isn't after
  it, without minting the handle.

**What fails:**

- An authorization in progress at deploy can't continue: a
  `request_uri` pushed before it (live for `Limits.PushedRequestLifetime`,
  under 600 seconds at production assurance) is unknown, and so is an
  interaction handle begun before it (live for
  `Limits.InteractionLifetime`). The user
  sees a local error, and the client starts the authorization again.
- `storage.TestTransactionStoreContract` has a new subtest,
  `BeginAuthorizationExpiredReferenceMintsNoHandle`, which a store that
  ignores expiry at `BeginAuthorization` fails.
- Anything outside the server that looked a pushed request up by its
  `request_uri`, or an interaction by its handle, no longer finds it.

**What to change:** to avoid failing authorizations in progress, deploy
when few are, or drain them first. A custom store compares
`BeginAuthorizationTransaction.Now` with the pushed request's
`ExpiresAt` before it mints the handle:

```go
func (s *Store) BeginAuthorization(ctx context.Context, txn storage.BeginAuthorizationTransaction) (storage.PushedAuthorizationRequest, error) {
	rec, err := s.lookupPAR(ctx, txn.Reference)
	if err != nil {
		return storage.PushedAuthorizationRequest{}, err
	}
	if !txn.Now.Before(rec.ExpiresAt) {
		return storage.PushedAuthorizationRequest{}, errors.New("request_uri has expired")
	}
	// ... then insert the interaction under txn.Handle.
}
```

### A token request's `authorization_details` is checked against the grant (server)

**Affects:** a client that sends an `authorization_details` parameter
on a token request for the authorization code, refresh token or CIBA
grant (`ExchangeAuthorizationCode`, `RefreshAccessToken`,
`ExchangeBackchannelAuthentication`).

**Why:** RFC 9396 §6 lets a token request ask for an access token with
only part of the grant's authorization details, and says the server
refuses the request with `invalid_authorization_details` when the grant
doesn't allow what was asked. The parameter used to be ignored at these
three grants: a request for less got the whole grant, and a malformed or
wider value was accepted. The server now parses it against
`Config.RAR`, compares it with the grant the way a resource owner's
approval is compared with the request (`RARDefinition.ValidateGrant`,
or an exact match), and issues the access token, and the token
response's `authorization_details`, with only what was asked for. The
refresh token keeps the whole grant. A token request without the
parameter is unchanged.

**What fails:** the token request, with `invalid_authorization_details`
(400), when its `authorization_details` is malformed, names a type or
field `Config.RAR` doesn't accept, asks for more than the grant holds,
or is sent to a server without `Config.RAR`. A malformed value is
refused before the authorization code or CIBA approval is spent.

**What to change:** send `authorization_details` on a token request
only to narrow the grant, with objects taken from it; to get everything
granted, leave the parameter out:

```go
form := url.Values{
	"grant_type": {"refresh_token"},
	"refresh_token": {refreshToken},
	// no authorization_details: the access token gets the whole grant
}
```

### An approval granting no scope of a request that asked for one is refused (server)

**Affects:** an application that calls `CompleteAuthorization` with
`server.Authorize(..., server.GrantedAuthorization{Scope: nil})` (or an
empty slice) for a request that asked for a scope — to approve only its
`authorization_details`, say — and a refresh request whose `scope` is
only spaces.

**Why:** RFC 6749 §5.1 lets a token response omit `scope` only when it
is "identical to the scope requested", and §3.3's scope has at least one
value, so a response can't say that no scope was granted. The server
issued the code anyway, and the token response then left `scope` out,
which a client reads as the whole requested scope granted (FAPIgo's own
client does).

**What fails:** `CompleteAuthorization` returns an
`AuthorizationLocalError` with `invalid_request` and the description
"granted scope is empty or exceeds requested scope", and no code is
issued. `CompleteBackchannelAuthentication` already refused such a grant
(it must keep `openid`). A refresh request with a blank `scope` gets
`invalid_scope`.

**What to change:** grant at least one requested scope value, or deny
the request when the user approved none of it:

```go
if len(approvedScope) == 0 {
	result = server.Deny("the user approved none of the requested access")
} else {
	result = server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: approvedScope})
}
```

### Redirect and authorization endpoint queries are kept byte for byte, and may not name the parameters added to them (storage, server, client)

**Affects:** a client registered (`storage.NewRegisteredClient`, and so
OpenID Federation automatic registration) with a redirect URI whose
query names `code`, `state`, `iss`, `error`, `error_description`,
`error_uri` or `response`; a `client.Config` whose `RedirectURI` query
names one of those, or whose `Endpoints.Authorization` query names
`client_id` or `request_uri`; and anything that compared the exact
redirect the server built for a redirect URI with a query.

**Why:** RFC 6749 §3.1 and §3.1.2 say an endpoint's query "MUST be
retained when adding additional query parameters". The server and the
client rebuilt it through `url.Values`, which sorted it, turned `?flag`
into `flag=`, dropped pairs with a `;` or an invalid escape, and let a
registered `state` be overwritten. The query is now kept as registered
and the added parameters follow it, so a name in both would arrive
twice, and the client couldn't tell which value is the response's.

**What fails:** `storage.NewRegisteredClient` returns an error naming
the redirect URI and the parameter, and `client.New` returns one naming
`redirect_uri` or `endpoints.authorization`. A name is matched after
percent-decoding, and pairs split at `;` as well as `&`.

**What to change:** rename the colliding query parameter, or move what
it carries into the path:

```go
storage.RegisteredClientConfig{
	RedirectURIs: []fapi.RegisteredRedirectURI{
		"https://rp.example/callback?tenant=acme", // not ?state=acme
	},
}
```

`fapi.URL.WithAddedQuery` adds parameters after a URL's own query in the
same way, for code that builds on an endpoint URL itself.

### `SignUserInfoResponse` requires `sub` (server)

**Affects:** an application that calls `Server.SignUserInfoResponse`
directly, for a client with public subjects, with claims that carry no
`sub` or a `sub` that isn't a non-empty string.
`serverresource.SignUserInfoResponse` and `serverresource.UserInfoClaims`
already supply and check it.

**Why:** OIDC Core §5.3.2 says "The sub (subject) Claim MUST always be
returned in the UserInfo Response". Only a pairwise client's `sub` was
checked, so a public client's response could be signed without one.

**What fails:** the call, with a `server_error` `*server.Error` whose
description names `sub`.

**What to change:** put the sub the client was given for the user in
the claims:

```go
claims["sub"], _ = json.Marshal(authz.ClientSubject)
signed, srvErr := srv.SignUserInfoResponse(ctx, client, claims)
```

### `Limits.PushedRequestLifetime` must be at least a second (server)

**Affects:** a server whose `Config.Limits.PushedRequestLifetime` is
positive but under one second.

**Why:** RFC 9126 §2.2 reports the lifetime as the PAR response's
`expires_in`, a positive whole number of seconds. A shorter lifetime was
sent as `expires_in: 0`.

**What fails:** `server.New` returns an error naming
`limits.pushed_request_lifetime`.

**What to change:** set a lifetime of a second or more; the presets'
90 seconds suits most deployments:

```go
cfg.Limits.PushedRequestLifetime = 90 * time.Second
```

### CIBA's poll interval and request lifetime must be whole seconds (server)

**Affects:** a server with `Endpoints.BackchannelAuthentication` set whose
`Limits.BackchannelAuthenticationPollInterval` or
`Limits.BackchannelAuthenticationRequestLifetime` is under one second or
not a whole number of seconds, at every assurance level.

**Why:** CIBA §7.3 sends `interval` and `expires_in` as integer seconds,
and the acknowledgement truncated them. A 1.5 s interval was advertised
as 1, so a client that waited exactly the advertised interval got
`slow_down`; a sub-second interval or lifetime was advertised as 0.

**What fails:** `server.New` returns an error naming
`limits.backchannel_authentication_poll_interval` or
`limits.backchannel_authentication_request_lifetime`.

**What to change:** use a whole number of seconds, at least one:

```go
cfg.Limits.BackchannelAuthenticationPollInterval = 2 * time.Second
cfg.Limits.BackchannelAuthenticationRequestLifetime = 3 * time.Minute
```

### A ping client is refused under `NoBackchannelNotifications` (server)

**Affects:** a CIBA server whose `Dependencies.BackchannelNotifier` is
`server.NoBackchannelNotifications{}` and which has a client registered
with `BackchannelTokenDeliveryMode: storage.BackchannelTokenDeliveryModePing`.

**Why:** the metadata advertised ping, and a ping client's request was
accepted, although `NoBackchannelNotifications` drops every
notification: the client waited for a ping that never came. The
metadata now lists only `poll` in
`backchannel_token_delivery_modes_supported`, and
`BeginBackchannelAuthentication` refuses a ping client with
`unauthorized_client`.

**What fails:** nothing at startup, since clients live in the
`ClientRepository`. A ping client's backchannel authentication request
gets `unauthorized_client`, and `Server.CheckClientRegistration` returns
an error naming ping for it.

**What to change:** register the client for poll, or send pings with a
real notifier:

```go
deps.BackchannelNotifier, err = backchannelhttp.New(backchannelhttp.Config{ /* ... */ })
```

### The client's CIBA request lifetime is capped at 60 minutes (client)

**Affects:** a client with `Endpoints.BackchannelAuthentication` set and
`Limits.BackchannelAuthenticationRequestLifetime` over 60 minutes, at
every assurance level.

**Why:** FAPI-CIBA §5.2.3 applies FAPI 1.0 Advanced §5.2.3's client
rules to the signed authentication request, so its `exp` may be at most
60 minutes after its `nbf`. The client signed a request with any
lifetime, which a conforming server refuses; `client.New` already capped
PAR's request object the same way.

**What fails:** `client.New` returns an error naming
`limits.backchannel_authentication_request_lifetime`.

**What to change:** use 60 minutes or less; the request is sent at once,
so a minute is plenty:

```go
cfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute
```

### `BackchannelAuthenticationPending` carries the session to poll with (client)

**Affects:** code that compares a `client.BackchannelAuthenticationPending`
with `==`, or a `BackchannelAuthenticationResult` holding one with `==`,
and code that builds one with an unkeyed literal.

**Why:** CIBA §11 says that after `slow_down` the poll interval "MUST be
increased by at least 5 seconds for this and all subsequent requests",
but the session's `Interval()` never changed, so a client polling at
`Interval()` kept being slowed down. `BackchannelAuthenticationPending`
now has a `Session` field: the session to poll with from now on, whose
`Interval()` is 5 seconds longer after each `slow_down`. A sealed copy
of it keeps the longer interval. The new field holds slices, so the
struct is no longer comparable.

**What fails:** `==` on the struct doesn't compile; `==` on a
`BackchannelAuthenticationResult` holding one panics at run time.

**What to change:** switch on the type and read `SlowDown`, and poll
(and seal) `Session` from then on:

```go
switch r := result.(type) {
case client.BackchannelAuthenticationPending:
	session = r.Session
	retryAfter(session.Interval())
}
```

### A custom `keys.Decrypter` must use `apu`/`apv` for ECDH-ES+A256KW (keys, client)

**Affects:** a client whose `Dependencies.Decryption` is your own
`keys.Decrypter` implementation that recovers ECDH-ES+A256KW
content-encryption keys itself (an HSM or KMS wrapper that runs the
Concat KDF and AES key unwrap in its own code). A `Decrypter` built by
`keys.NewDecrypter` or `keys.NewSingleKeyDecrypter` over an
`ECDHAgreer`, `keys/ephemeral`, and any RSA-OAEP-256-only
implementation need no change.

**Why:** RFC 7518 §4.6.2 makes the JWE header's `apu` and `apv` the
PartyUInfo and PartyVInfo inputs of the ECDH-ES key derivation. The
client ignored them, so an encrypted ID token or UserInfo response
from an authorization server whose JOSE library sets them failed to
decrypt. The client now decodes both as strict base64url and passes
them to the `Decrypter` in the new `keys.UnwrapRequest` fields
`AgreementPartyUInfo` and `AgreementPartyVInfo` (nil when absent).

**What fails:** nothing at compile time. An implementation that
ignores the new fields still decrypts JWEs without `apu`/`apv`, and
fails to decrypt those that carry them, as before.

**What to change:** include both fields in the OtherInfo of your
Concat KDF:

```go
func (d *hsmDecrypter) UnwrapContentEncryptionKey(ctx context.Context, req keys.UnwrapRequest) ([]byte, error) {
	z, err := d.hsm.DeriveECDH(ctx, req.KeyID, req.EphemeralPublicKey)
	if err != nil {
		return nil, err
	}
	// AlgorithmID || PartyUInfo || PartyVInfo || SuppPubInfo (RFC 7518 §4.6.2)
	info := otherInfo(req.Algorithm.String(), req.AgreementPartyUInfo, req.AgreementPartyVInfo, 256)
	return aesKeyUnwrap(concatKDF(z, 256, info), req.EncryptedKey)
}
```

Or, when your backend can return the raw shared secret, implement
`keys.ECDHAgreer` and wrap it with `keys.NewDecrypter`, which applies
the KDF, `apu`/`apv` included, for you.

### `VerifyIssuerJWS` refuses an explicitly typed JWS (client)

**Affects:** a caller of `client.Client.VerifyIssuerJWS` that verifies
a JWS whose header `typ` is something other than absent or `JWT`.
`FetchUserInfo` already refused those and is unchanged.

**Why:** an issuer may sign several kinds of JWT with one key (ID
tokens, JWT access tokens, logout tokens), and `VerifyIssuerJWS`
returned the payload of any of them. A caller expecting a generic
artifact, a signed UserInfo response most commonly, could be handed an
access token or a logout token signed with the same key and take it for
one (RFC 8725 §3.11). It now accepts only a generic JWS, as
`FetchUserInfo` does: a `typ` that is absent or `JWT` (`jwt` and
`application/jwt` too).

**What fails:** `VerifyIssuerJWS` returns a `*client.Error` with code
`ErrorInvalidResponse` for a JWS whose `typ` is, for example, `at+jwt`,
`logout+jwt` or `dc+sd-jwt`.

**What to change:** nothing for a signed UserInfo response or another
generic JWS. An explicitly typed artifact needs a validator for that
kind, one that checks its own `typ` and claims, rather than
`VerifyIssuerJWS`:

```go
payload, err := c.VerifyIssuerJWS(ctx, signedUserInfo) // typ absent or "JWT"
```

### Entity Statements that OpenID Federation 1.0 §3.2 rejects are refused (federation)

**Affects:** a federation resolver, automatic registration or RP
discovery that fetches an Entity Configuration or Subordinate Statement
carrying any of the following, and a federation entity that publishes
one:

- `aud` or `trust_anchor` (Explicit Registration claims, §3.2);
- `trust_anchor_hints` in a Subordinate Statement, or as `[]`, or
  listing something other than an https Entity Identifier (§3.1.2);
- `authority_hints` as `[]` or listing a non-https value (§3.1.2);
- `metadata_policy_crit` as `[]` (§3.1.3);
- `metadata` whose Entity Type value isn't a JSON object, or with a
  `null` parameter value (§5);
- a `source_endpoint` that isn't an https URL (§3.2);
- the same JSON member name twice anywhere in the payload (§6.1.2 for
  `metadata_policy`; RFC 7519 §4 for the claims);
- a `trust_chain` or `peer_trust_chain` JWS header (§4.3, §4.4).

**Why:** §3.2 ends "If any of these validation steps fail, the Entity
Statement MUST be rejected". These statements used to be accepted: a
`null` Entity Type read as an empty object, and a duplicate
`metadata_policy` member kept the last value, where another validator
may keep the first and derive a different policy from the same signed
statement.

**What fails:** resolving any Trust Chain through such a statement,
with an error wrapping the internal "malformed claims" (or "forbidden
parameter" for the headers) error and naming the claim. A `null`
metadata parameter, which a metadata policy used to treat as absent,
now fails the chain instead of reading as left out.

**What to change:** leave the member out instead of publishing `null`
or `[]`, publish `source_endpoint` as the issuer's https fetch
endpoint, and publish each claim once:

```json
{"metadata": {"openid_relying_party": {"client_name": "Example RP"}}}
```

rather than `{"client_name": "Example RP", "logo_uri": null}`.

### Statement builders refuse claims OpenID Federation 1.0 forbids (federation, server)

**Affects:** `federation.SelfIssuer.EntityConfiguration`,
`federation.SubordinateIssuer.SubordinateStatement` and
`server.Server.EntityConfiguration` called with any of:

- `SelfIssueConfig.AuthorityHints` or
  `SubordinateStatementParams.MetadataPolicyCritical` set to an empty,
  non-nil slice (§3.1.2, §3.1.3);
- metadata that is `null`, not a JSON object, or has a `null`
  parameter (§5);
- `openid_provider` metadata whose `issuer` isn't the Entity
  Identifier (§5.1.3);
- a Trust Mark that isn't a JWT, or whose own `trust_mark_type` isn't
  the type it is listed under (§3.1.2);
- a `MetadataPolicy` that `ValidatePolicy` refuses, such as `one_of`
  with `subset_of` (§6.1.3);
- `Constraints` with a negative `MaxPathLength` (§6.2.1) or
  `federation_entity` in `AllowedEntityTypes` (§6.2.3);
- a `SourceEndpoint` that isn't an https URL (§3.2).

**Why:** these were signed and published as given, so a misconfigured
Trust Anchor or Intermediate broke every Trust Chain through it, with
the error surfacing at each consumer rather than at the issuer. A
negative `max_path_length` was refused by this library's own resolver.

**What fails:** the builder returns an error naming the claim, and no
statement is signed.

**What to change:** leave an optional claim out (nil, not empty), and
publish only well-formed values. `Server.EntityConfiguration` now adds
`"automatic"` to `client_registration_types_supported` itself when
automatic registration is configured (§12.1), so it can be left out of
the metadata you pass:

```go
cfg := federation.SelfIssueConfig{
	EntityID:       "https://rp.example.org",
	AuthorityHints: nil, // a Trust Anchor: no superiors, not []string{}
	Lifetime:       24 * time.Hour,
}
```

### A federation Entity ID must be the issuer (server) or the client_id (client)

**Affects:** a `server.Config` whose `Federation.EntityID` isn't exactly
`Issuer.String()`, and a `client.Config` whose `Federation.EntityID`
isn't exactly `ClientID`, including a difference of a trailing slash.

**Why:** OpenID Federation 1.0 §5.1.3 says the `openid_provider`
`issuer` "MUST match the Federation Entity Identifier", and a
federation RP addresses its request objects and client assertions to
the OP's Entity Identifier (§12.1.1.1, §12.1.1.2), which the server
compares with its issuer. §12.1 says "the RP employs its Entity
Identifier as the Client ID", which is how the OP finds the RP's Entity
Configuration. A mismatch used to fail only later, when a conformant
peer's request was refused or the OP resolved the wrong entity.

**What fails:** `server.New` or `client.New`, with an error naming
`federation.entity_id` and the value it must equal.

**What to change:** use one identifier for both:

```go
cfg.Issuer = issuer // https://op.example.org
cfg.Federation.EntityID = issuer.String()
```

and on the client, `cfg.ClientID = fapi.ClientID(cfg.Federation.EntityID)`.

### An automatically registered `tls_client_auth` RP's certificate must carry a key of its RP JWK Set (federation, server)

**Affects:** a server with `Config.AutomaticRegistration` that
registers Relying Parties for `tls_client_auth` or one of its
`tls_client_auth_san_*` siblings (under `TrustedClientCAs`, or where
`AllowedClientAuthMethods` names them), and a federation RP
authenticating that way. A custom `storage.ClientRepository` setting
`RegisteredClientConfig.CertificateKeyThumbprints` itself is affected
the same way; one that doesn't is not.

**Why:** OpenID Federation 1.0 §12.1.1.2 says an RP that doesn't sign a
Request Object authenticates at PAR with a method "that proves
possession of one of the RP's private keys", and "the corresponding
public key MUST be in the Entity's RP JWK Set". A CA-issued certificate
naming the RP's subject DN proves possession only of whatever key the
CA certified, which the federation never vouched for. The requirement
that the certificate chain to a trusted CA is kept; the key requirement
is added to it. Automatic registration now records the keys of the RP
JWK Set in `RegisteredClientConfig.CertificateKeyThumbprints`, and the
server requires the client certificate to carry one of them, at every
endpoint.

**What fails:** authentication of such an RP whose certificate's key
isn't in its RP JWK Set, with `invalid_client` (401) and the
description "client certificate's public key is not one of the
client's registered keys". An RP whose RP JWK Set has no usable key
isn't registered for these methods at all.

**What to change:** an RP publishes the public key of its client
certificate in the `jwks` (or `jwks_uri`) of its `openid_relying_party`
metadata, with the certificate in that key's `x5c` if it likes:

```json
{"jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "mtls", "x": "...", "y": "..."}]}}
```

`self_signed_tls_client_auth` now accepts the certificate of any key in
the RP JWK Set, not only the first, which needs no change.

### A Client built from `DiscoverViaFederation` stops at the Trust Chain's expiry (client)

**Affects:** a `client.Client` built with `client.NewFromDiscovery`
from `client.DiscoverViaFederation`'s metadata and kept running past
the resolved Trust Chain's expiry (`DiscoveredMetadata.ResolvedEntity().ExpiresAt`,
the earliest `exp` among the chain's statements).

**Why:** OpenID Federation 1.0 §12.3 says an RP "MUST NOT use it past
the expiration of the Trust Chain" and that "the trust in the OP MUST
be successfully reevaluated before continuing"; §11 has every
participant "support refreshing a Trust Chain when it expires". Such a
Client went on sending users and tokens to an OP the federation might
have dropped since, until the process restarted.

**What fails:** `BeginAuthorization`, `BeginBackchannelAuthentication`,
`RequestClientCredentialsToken` and `RefreshTokens`, with an error
wrapping `client.ErrTrustChainExpired`. A flow already begun completes
as before.

From v0.69.0 every method that contacts or trusts the OP refuses once
the chain has expired, including those that complete a flow already
begun (`HandleAuthorizationResponse`, `ExchangeCode`,
`PollBackchannelAuthentication`), and the error is a `*client.Error`
with code `client.ErrorTrustChainExpired`, still wrapping
`client.ErrTrustChainExpired`.

**What to change:** resolve the chain again and build a new Client
before it expires, for example on a timer from the new
`Client.TrustChainExpiresAt`:

```go
expiresAt, _ := c.TrustChainExpiresAt()
time.AfterFunc(time.Until(expiresAt)-time.Minute, func() {
	md, err := client.DiscoverViaFederation(ctx, resolver, issuer)
	// ... NewFromDiscovery(md, cfg, deps) and swap the Client in
})
```

### Federation JWTs without a `kid` are refused (federation)

**Affects:** a federation peer that signs a Trust Mark, Trust Mark
delegation, Resolve Response, Trust Mark Status Response or historical
keys JWT without a `kid` header, and a historical keys response whose
entries lack `kid`, or a `revoked` object without `revoked_at`. This
library's own builders always set them.

**Why:** OpenID Federation 1.0 §7, §7.2.1, §8.3.2, §8.4.2 and §8.7.2
each say the JWT "MUST include the kid (Key ID) header parameter", and
§8.7.2 makes each historical key's `kid` and each revocation's
`revoked_at` REQUIRED. A JWT without a `kid` was verified against every
key of the issuer that matched its algorithm.

**What fails:** `VerifyTrustMark`, `CheckTrustMarkStatus`,
`ResolveViaEndpoint` and `FetchHistoricalKeys`, with an error naming
the missing `kid`. A historical key entry missing `kid` or
`revoked_at` is left out of `HistoricalKeysClaims.Keys`, as an entry
without `exp` already was.

**What to change:** nothing in code using this library. A peer
publishing these JWTs puts its signing key's `kid` in each header:

```json
{"alg": "ES256", "typ": "trust-mark+jwt", "kid": "tm-signing-2026"}
```

### `CheckTrustMarkStatus` uses the issuer's own endpoint and refuses old answers (federation)

**Affects:** `federation.Resolver.CheckTrustMarkStatus` against a Trust
Mark Issuer that signs its status responses ahead of time and serves
them for more than five minutes, or one whose status endpoint was set
only by a superior's Subordinate Statement metadata. Also anything that
parses `federation.WriteError`'s fallback body as plain text.

**Why:** OpenID Federation 1.0 §8.4 says the status endpoint "MUST be
published directly in Entity Configuration metadata and not in
Subordinate Statements", but it was read from Resolved Metadata, so the
issuer's immediate superior could redirect the queries. A status
response carries no `exp` (§8.4.2), and only a future `iat` was
refused, so an old signed "active" answer could be replayed after the
Trust Mark was revoked. §8.9 makes `error_description` REQUIRED and
says the body SHOULD be JSON; `WriteError` answered an unknown error
with a text/plain body, and an `*Error` built with no description
omitted the member.

**What fails:** `CheckTrustMarkStatus` for a response whose `iat` is
older than `Limits.MaxTrustMarkStatusAge` (default
`DefaultMaxTrustMarkStatusAge`, five minutes), with an error wrapping
the internal "too old" error, and for an issuer whose own Entity
Configuration publishes no `federation_trust_mark_status_endpoint`.

**What to change:** raise the bound if your federation's issuers cache
their responses:

```go
cfg.Limits.MaxTrustMarkStatusAge = time.Hour
```

A Trust Mark Issuer publishes its status endpoint in its own Entity
Configuration's `federation_entity` metadata. `WriteError` now always
writes `{"error": ..., "error_description": ...}` as
`application/json`; the new `ErrorCode` constants cover every §8.9
code.

### `attest_jwt_client_auth` can't be allowed for automatic registration (federation, server)

**Affects:** a `federation.AutomaticRegistrationConfig` or
`server.AutomaticRegistrationConfig` whose `AllowedClientAuthMethods`
lists `storage.ClientAuthMethodAttestation`.

**Why:** an attestation-authenticated client is bound to a trusted
Attester (`RegisteredClientConfig.ExpectedAttesterIssuer`), a grant only
an operator can make, so automatic registration has never been able to
register one: an RP declaring the method failed to resolve whatever this
list said. Listing it suggested otherwise.

**What fails:** `federation.NewAutomaticClientRepository`, and so
`server.New`, with an error naming `allowed_client_auth_methods`.

**What to change:** drop the method from the list. Register clients
that authenticate by attestation statically:

```go
cfg.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{
	storage.ClientAuthMethodPrivateKeyJWT,
	storage.ClientAuthMethodSelfSignedTLSClientAuth,
}
```

### A federation RP asking for a signing algorithm the OP doesn't use isn't registered (federation, server)

**Affects:** automatic registration of a Relying Party whose resolved
`openid_relying_party` metadata names an `id_token_signed_response_alg`
other than the server's `Config.Algorithms.IDToken`, or a
`userinfo_signed_response_alg` other than `Config.Algorithms.UserInfo`
(or any, when that is zero). A `federation.AutomaticClientRepository`
built directly, with the new `IDTokenSigningAlgorithm` and
`UserInfoSigningAlgorithm` left zero, refuses every RP naming a
`userinfo_signed_response_alg`, and doesn't check
`id_token_signed_response_alg`.

**Why:** OpenID Connect Core §10.1 has the ID token signed with the
algorithm the RP registered, and `userinfo_signed_response_alg` asks
for a signed UserInfo JWT. The server signs each with one algorithm for
every client, and automatic registration ignored both parameters, so
such an RP was registered and then got tokens it refuses.

**What fails:** the RP's registration, as for any metadata the OP
can't honour: the request is answered `invalid_client` and
`OnResolutionFailure` receives an error naming the parameter.

**What to change:** a federation RP names the OP's algorithms, or
leaves the parameters out. An embedder building the repository itself
passes the server's algorithms:

```go
federation.AutomaticRegistrationConfig{
	// ...
	IDTokenSigningAlgorithm:  srvCfg.Algorithms.IDToken,
	UserInfoSigningAlgorithm: srvCfg.Algorithms.UserInfo,
}
```

### DPoP nonces are valid for a time window, and `NonceStore.Consume` is now `Lookup` (storage, server, resource)

**Affects:** a `storage.NonceStore` of your own, used as
`server.Dependencies.Nonces`, `resource.Dependencies.Nonces` or
`serverresource.Options.Nonces`. `memstore.NonceStore` needs no change.

**Why:** a nonce was retired on first use and every response issued a
new one, so concurrent requests from one client all presented the
nonce it held, all but the first were challenged, and those
challenged again on their one retry failed with `use_dpop_nonce`.
RFC 9449 §8 doesn't ask for single-use nonces: "clients need to keep
only one nonce value and servers need to keep a window of recent
nonces", and a client uses a nonce "until the server supplies a new
nonce" (§8.2). A replayed proof is still refused by its `jti`
(`Dependencies.Replay`), unchanged. The server and the resource
verifier now hand out one current nonce, valid for
`Limits.DPoPNonceLifetime` for any number of proofs, and store the next
once half of that has passed; the previous nonce keeps working until it
expires. A nonce is written to the store once per half-lifetime per
instance instead of once per request, and
`resource.Verifier.IssueDPoPNonce` no longer adds a record per call.
A nonce store is no longer required to declare `AtomicConsume` under
`AssuranceProduction`; `Durable` (and `CrossInstanceConsistent` when
horizontally scaled) still is.

**What fails:** a custom store no longer compiles: `NonceStore` has
`Lookup(ctx, storage.NonceLookup)` in place of
`Consume(ctx, storage.NonceConsumption)`.

**What to change:** rename the method and its input type, and stop
deleting the record when it's read. Lookup must succeed for every call,
concurrent or not, until the record is dropped; it may drop a record
once its `ExpiresAt` has passed. Run `storage.TestNonceStoreContract`
against it:

```go
func (s *SQLNonceStore) Lookup(ctx context.Context, lookup storage.NonceLookup) (storage.NonceRecord, error) {
	var expiresAt time.Time
	err := s.db.QueryRowContext(ctx,
		`SELECT expires_at FROM dpop_nonces WHERE nonce = $1`, lookup.Nonce).Scan(&expiresAt)
	if err != nil {
		return storage.NonceRecord{}, err
	}
	return storage.NonceRecord{ExpiresAt: expiresAt}, nil
}
```

### An issuer URL with a query is refused (all packages)

**Affects:** anything that parses an issuer with `fapi.ParseIssuerURL`:
a server's `Config.Issuer`, a client's configured issuer, and the
`issuer` a client reads from discovery (`client.Discover`,
`client.NewFromDiscovery`), whose value is parsed the same way.

**Why:** RFC 8414 §2 and OpenID Connect Core §2 define an issuer as an
https URL with no query or fragment, and RFC 9207 and Discovery §3
compare it as an exact string. `ParseIssuerURL` refused a fragment but
accepted a query, in production too, so one issuer could be configured
or discovered under a second spelling (`https://as.example/?` alongside
`https://as.example/`). Endpoint URLs are unaffected:
`fapi.ParseEndpointURL` still accepts a query, as RFC 6749 §3.1 allows.

**What fails:** `fapi.ParseIssuerURL` returns an error ending "URL must
not contain a query", for any query, including an empty `?`. Discovery
of an authorization server whose metadata `issuer` has a query fails
the same way.

**What to change:** give the issuer without its query. An issuer that
needs to tell tenants apart puts the tenant in the path:

```go
issuer, err := fapi.ParseIssuerURL("https://as.example/tenants/a") // not https://as.example/?tenant=a
```

### DPoP server nonces are required under `AssuranceProduction` (server, resource) — *production only*

**Affects:** a server built with `Config.Assurance = AssuranceProduction`
whose `Dependencies.Nonces` is nil; a resource verifier built with
`resource.AssuranceProduction` whose `Dependencies.Nonces` is nil,
including one `serverresource.NewVerifier` builds for a production
server whose `Dependencies.Nonces` is a nonce store while
`Options.Nonces` is nil. `AssuranceDevelopment` is unchanged: nil still
means no nonces.

**Why:** DPoP server nonces (RFC 9449 §8, §9) were off unless a
deployment opted in, so in production a DPoP proof's freshness rested on
the `iat` the client chose. An attacker who can have a client generate
proofs ahead of time, or who captures them, could use one until it aged
out of `MaxDPoPProofAge` (RFC 9449 §11, the FAPI 2.0 attacker model's
A5). With a nonce the server picked, a proof made before it was handed
out is refused. Production now requires the choice to be made: a nonce
store, or the explicit `server.NoDPoPNonces{}` / `resource.NoDPoPNonces{}`
decline, by value or pointer. The cost of nonces is one extra round trip
per client per endpoint on first use, and again each time the nonce
rotates, after half of `Limits.DPoPNonceLifetime`: the server answers
`use_dpop_nonce` with a `DPoP-Nonce` header and the client retries once
with it, as this module's `client` package does on its own.

**What fails:** `server.New` returns an error naming
`nonces is required under AssuranceProduction`; `resource.NewVerifier`
the same, prefixed `resource:`; `serverresource.NewVerifier` an error
naming `Options.Nonces`.

**What to change:** add a nonce store, with a lifetime of at most 15
minutes. It must declare `storage.StoreAssurance` with `Durable`, and be
shared by every instance behind the same issuer (or resource URLs),
declaring `CrossInstanceConsistent`, with `DeploymentHorizontallyScaled`:
a nonce one instance hands out must be valid at the next. Give the
resource side a store of its own, never the server's:

```go
cfg.Limits.DPoPNonceLifetime = 5 * time.Minute
deps.Nonces = sharedNonceStore // your storage.NonceStore

verifier, err := serverresource.NewVerifier(cfg, deps, serverresource.Options{
	ResourceURLs:  []fapi.URL{userinfoURL},
	Nonces:        resourceNonceStore, // not deps.Nonces
	NonceLifetime: cfg.Limits.DPoPNonceLifetime,
})
```

A standalone resource server sets `resource.Dependencies.Nonces`,
`Random` (`crypto/rand.Reader`) and `Limits.DPoPNonceLifetime`.

Or keep the previous behavior by declining explicitly — right when every
client is sender-constrained with mTLS rather than DPoP:

```go
deps.Nonces = server.NoDPoPNonces{}
```

`serverresource.NewVerifier` follows that decline when `Options.Nonces`
is nil; a standalone resource server passes `resource.NoDPoPNonces{}`.
Neither needs `Limits.DPoPNonceLifetime`.

## v0.64.0

### A request carrying two client authentication methods is refused (server)

**Affects:** a client that sends Client Attestation headers
(`OAuth-Client-Attestation`/`OAuth-Client-Attestation-PoP`) together
with a `client_assertion` or `client_assertion_type` form parameter, at
PAR, the token endpoint, CIBA's backchannel authentication endpoint,
revocation, or an embedder's own grant authenticated through
`AuthenticateAttestedClient` with a request from
`TokenEndpointRequest.AttestedClientAuthentication`.

**Why:** RFC 6749 §2.3 says a client "MUST NOT use more than one
authentication method in each request". The attestation headers used to
win silently and the assertion was ignored, so a request whose
`client_assertion` named another client was authenticated as the
attested client, and logs showed a credential that was never checked.
A TLS client certificate doesn't count as a second method: an mTLS
connection presents one on every request, and it authenticates the
client only when neither attestation headers nor a client assertion are
present, so `private_key_jwt` over mTLS is unaffected.

**What fails:** the request, with `invalid_request` (400) and the
description "the request uses more than one client authentication
method" (since v0.69.0, "a client attestation cannot be combined with
another client authentication method").

**What to change:** send one method. An attestation-authenticated client
drops `client_assertion` and `client_assertion_type` from its form:

```go
form := url.Values{"grant_type": {"client_credentials"}, "scope": {"accounts"}}
// no client_assertion / client_assertion_type alongside the
// OAuth-Client-Attestation and OAuth-Client-Attestation-PoP headers
```

### A refresh token from `IssueRefreshToken` stops working once its grant type is removed (server)

**Affects:** a server that issues refresh tokens with
`Server.IssueRefreshToken` for a grant it serves itself
(`Config.AdditionalGrantTypes`), and any server still holding refresh
tokens issued before v0.54.0 for a CIBA grant, or before v0.52.0 for an
authorization code grant.

**Why:** a refresh token is refused once the client is no longer
registered for the grant it came from, but `IssueRefreshToken` didn't
record its `GrantType`, so the check was skipped: an embedder's refresh
token went on working after its grant type, such as
`urn:ietf:params:oauth:grant-type:pre-authorized_code`, was removed from
`Config.AdditionalGrantTypes`. The grant type is now recorded, and
`RefreshAccessToken` refuses the refresh token with `unauthorized_client`
once `Config.AdditionalGrantTypes` no longer lists it. A refresh token
issued by `IssueRefreshToken` before this release has no recorded grant
type, and neither has a code or CIBA refresh token from before the
releases above; the server can't tell which grant type such a token
came from, so it refuses it rather than refreshing past a removal. Code
and CIBA refresh tokens from v0.54.0 onward are unaffected.

**What fails:** a refresh with a refresh token that has no recorded grant type, with
`invalid_grant` and the description "refresh_token was issued for a
grant of unknown type: authorize again"; a refresh with an embedder
refresh token whose grant type was removed, with `unauthorized_client`.

**What to change:** nothing in code: `IssueRefreshTokenRequest.GrantType`
was already required. The client obtains a new grant (a new
pre-authorized code, for example), as it does once a refresh token
expires:

```go
rt, err := srv.IssueRefreshToken(ctx, server.IssueRefreshTokenRequest{
	GrantType: "urn:ietf:params:oauth:grant-type:pre-authorized_code", // now recorded and re-checked
	Client:    attested,
	Binding:   binding,
	Subject:   subject,
	Scope:     []string{"credential"},
})
```

### The authorization server redirects only after authentication, and only to a redirect URI still registered (server)

**Affects:**
- a caller of `Server.BuildAuthorizationErrorRedirect` under
  `AssuranceProduction`;
- a deployment that removes a redirect URI from a client's
  registration (or the client itself) while an authorization for it is
  in flight, or while a code issued for it is unredeemed;
- a login UI that completes with `server.Deny` or
  `server.AuthenticationFailed` for a user who never authenticated. Its
  behaviour hasn't changed, but it no longer meets RFC 9700, as
  described below.

**Why:** RFC 9700 §4.11.2 says the authorization server "MUST always
authenticate the user first ... before redirecting the user". Any
client can register its own phishing page as a redirect URI. That
includes a member of an OpenID Federation registered automatically.
A redirect to that page carries the authorization server's `iss`, so
the server lends the phishing page its name. Before this release:

- `BuildAuthorizationErrorRedirect` built such a redirect for a request
  nobody pushed, with nobody signed in;
- a sign-in page whose Cancel button completed with `Deny` sent the
  user back to the client;
- a redirect URI removed from the registration after the request was
  pushed still received the code, and the code was still exchanged for
  it.

**What fails:**
- `BuildAuthorizationErrorRedirect` returns a `*server.Error` with
  `server_error` under `AssuranceProduction`. Development assurance is
  unchanged.
- `CompleteAuthorization` returns `AuthorizationLocalError` instead of
  a redirect, whatever the result, when the request's redirect URI is
  no longer registered for the client (`invalid_request`) or the client
  no longer resolves (`unauthorized_client`). It now resolves the client
  through `Dependencies.Clients` for every result, not only `Authorize`.
- `ExchangeAuthorizationCode` refuses a code whose redirect URI is no
  longer registered, with `invalid_grant`.

**What to change:** render a `LocalErrorResponse` locally instead of
calling `BuildAuthorizationErrorRedirect` in production. For a user who
cancels or abandons the sign-in page before authenticating, complete
with the new `server.DenyLocally` and render the `AuthorizationLocalError`
it returns (`access_denied`). Keep `Deny` and `AuthenticationFailed` for
a user who has authenticated:

```go
result := server.DenyLocally("you cancelled before signing in")
if signedIn {
	result = server.Deny("the customer declined")
}
```

Also wrap `/authorize` and the login and consent pages in
`server.AuthorizationPageHeaders` (RFC 9700 §4.16 clickjacking), and
show `InteractionRequest.RedirectURI` on the consent page. See
[GETTING_STARTED.md](GETTING_STARTED.md) §5.

### `resource.Config.ResourceURLs` is required, and `VerifyRequestFromHTTP` takes no target (resource, serverresource, fapitest)

**Affects:** every resource server: one built with `resource.NewVerifier`
or `serverresource.NewVerifier`, and every handler calling
`resource.VerifyRequestFromHTTP`. A caller building
`resource.VerifyRequest` by hand is affected when its `URL` isn't under
the new `ResourceURLs`.

**Why:** a DPoP proof's `htu` must name the URL its request was sent to,
and the target was built per request by integrator code. The documented
recipe, a fixed origin with the decoded `r.URL.Path`, let a proof made
for `/accounts/a/b` verify at `/accounts/a%2Fb`, a different resource. A
target built from `r.Host` let a resource server that received a token
and proof replay them, once, at a sibling resource server sharing the
token's audience. The verifier now knows its own external URLs and
builds the target itself, from the escaped path. A target that is
relative, isn't http(s) or isn't under a configured URL is refused, and
so is a proof whose `htu` is relative or names another scheme.

**What fails:**
- `resource.NewVerifier` and `serverresource.NewVerifier` return an
  error naming `resource_urls` until `ResourceURLs` is set. Under
  `AssuranceProduction` an entry parsed with `fapi.AllowLoopbackHTTP` is
  refused, as is any entry with a query.
- `resource.VerifyRequestFromHTTP(r, target)` no longer compiles: it
  takes just `r`.
- A request whose escaped path no `ResourceURLs` prefix covers, or whose
  explicit `VerifyRequest.URL` names another origin, is refused with 400
  `invalid_request`. A relative or non-http(s) `VerifyRequest.URL` is a
  500 `server_error`.
- `fapitest.Harness.Resource` and `Harness.NewResourceVerifier` accept
  only targets at `fapitest.ResourceServer` or the harness server's own
  address, unless given their own `ResourceURLs`.

**What to change:** give the verifier your API's external URL(s), each
an origin or an origin with a path prefix, and drop the target from
`VerifyRequestFromHTTP`:

```go
apiURL, err := fapi.ParseEndpointURL("https://api.example.com")
// ...
cfg := resource.Config{
	// ...
	ResourceURLs: []fapi.URL{apiURL},
}
// or, for endpoints in the authorization server's process:
verifier, err := serverresource.NewVerifier(cfg, deps, serverresource.Options{
	ResourceURLs: []fapi.URL{apiURL},
})

// in the handler:
authz, err := verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
```

List every name the API is reached under, an mTLS alias host included.
Behind a proxy that rewrites the forwarded path, set
`VerifyRequest.URL` to the absolute URL the client called, under one of
`ResourceURLs`.

### A DPoP proof's `htm` must equal the request method exactly (server, resource, client)

**Affects:** a client whose proof's `htm` differs in case from the
method its request is sent with: another client library that upper-cases
`htm` for a request sent as `get`, say. A FAPIgo client no longer does.

**Why:** methods are case-sensitive (RFC 9110 §9.1), but verification
upper-cased the request's method before comparing it with `htm`, so a
proof for `GET` verified on a request sent as `get`. Proofs are now
compared exactly, and `client` writes `htm` exactly as the request is
sent rather than upper-casing it.

**What fails:** the authorization server and resource server refuse
such a proof with `invalid_dpop_proof`.

**What to change:** nothing for a FAPIgo client. Send standard
upper-case methods (`http.MethodGet` and the rest) from any other.

### Production bounds the DPoP, JARM, interaction and client lifetimes (server, client, resource, *production only*)

**Affects:** a server, client or resource verifier at
`AssuranceProduction` whose `Limits` go past the new bounds.
`server.RecommendedLimits()` and `resource`'s documented values are
within them; `client.RecommendedLimits()` is too, now that its
`MaxJARMResponseLifetime` is 10 minutes (it was 15, and that changes
development clients using it as well).

**Why:** production held only the numbers FAPI 2.0 fixes (authorization
code and pushed request lifetimes, the server's clock skew) and accepted
any value for the windows those numbers rely on: a DPoP proof could be
accepted for a month, and a client could tolerate a day of clock skew
past an ID token's or JARM response's `exp`, which also stretches
`max_age` by as much. These are now bounded:

| Package | Limit | Bound |
| --- | --- | --- |
| server, resource | `MaxDPoPProofAge` | at most 5 minutes (RFC 9449 §11.1) |
| server, resource | `DPoPNonceLifetime` | at most 15 minutes, set or not |
| server | `JARMResponseLifetime` | at most 10 minutes (JARM §2.1) |
| server | `InteractionLifetime` | at most an hour |
| client | `MaxClockSkew` | 10 to 60 seconds (FAPI 2.0 §5.3.2.1, as the server and resource server already required) |
| client | `SessionLifetime` | at most an hour |
| client | `ClientAssertionLifetime` | at most 5 minutes |
| client | `MaxIDTokenLifetime` | at most 24 hours |
| client | `MaxJARMResponseLifetime` | at most 10 minutes, with `MaxClockSkew` allowed on top |

The ID token bound is loose on purpose: no spec bounds an ID token's
lifetime, and OpenID Providers commonly issue them for an hour, some
for several, so a day refuses none of them while still refusing a
year.

**What fails:** `server.New`, `client.New` or `resource.NewVerifier`
returns an error naming each limit out of bounds, all at once.

**What to change:** bring each limit within its bound. A client whose
`MaxClockSkew` was below 10 seconds raises it:

```go
cfg.Limits = client.RecommendedLimits() // MaxClockSkew 10s, MaxJARMResponseLifetime 10m
cfg.Limits.MaxIDTokenLifetime = time.Hour // your OpenID Provider's ID token lifetime
```

### Production requires a `Clock` that reads the system time (server, client, resource, *production only*)

**Affects:** a server, client or resource verifier at
`AssuranceProduction` whose `Dependencies.Clock` isn't that package's
`SystemClock{}`.

**Why:** every expiry the library enforces is only as sound as the
clock's reading, and production accepted any `Clock`: a fixed clock
left over from tests made nothing expire. Production now requires the
clock to declare that it reads the system's time, through the new
`ClockAssurance` interface (`ReadsSystemTime() bool`), which every
`SystemClock` implements. The method is the same in `server`, `client`
and `resource`, so one clock type of your own can declare it for all
three. `New` (and `NewVerifier`) also check, at any declaration, that
the clock reads within `Limits.MaxClockSkew` of `time.Now()`.

**What fails:** `New` returns an error saying the clock must be
`SystemClock` or declare `ClockAssurance`, or that it reads too far
from the system's time.

**What to change:** pass `SystemClock{}`, or, for a clock of your own
that does return the current time (one adding tracing, say), declare
it:

```go
func (c tracingClock) ReadsSystemTime() bool { return true }
```

### A typed-nil dependency is refused (server, client, resource)

**Affects:** a `Dependencies` field holding an interface whose value is
a nil pointer (or nil map, slice or func), such as a `*memstore.GrantStore`
variable never assigned, at every assurance level.

**Why:** such a value isn't `== nil`, so it passed `New`'s required-field
checks and then panicked on the first request, or inside `New` for a
nil `KeyManager`.

**What fails:** `server.New`, `client.New` or `resource.NewVerifier`
returns an error naming the field and type, such as
`server: dependencies: grants is a nil *memstore.GrantStore`.

**What to change:** pass a constructed value, or leave an optional
field as a plain `nil`.

### `resource.NoRevocation{}` is refused in production (resource, *production only*)

**Affects:** a resource verifier at `AssuranceProduction` whose
`Dependencies.Revocation` is `resource.NoRevocation{}`, and
`serverresource.NewVerifier` for a production server whose
`Dependencies.Revocation` is `server.NoRevocation{}` and whose
`Limits.AccessTokenLifetime` is over 15 minutes.

**Why:** with `NoRevocation`, a token the authorization server revoked
(on authorization-code reuse, `RevokeGrant`, or a revoked refresh
token's grant) stays usable at the resource server until it expires,
however long it was issued for, which falls short of FAPI 2.0 Security
Profile §5.3.4. Declining revocation now has to state how long that
lasts: the new `resource.NoRevocationUntilExpiry` carries a
`MaxTokenLifetime`, and `Verify` refuses any token expiring further
ahead than that (plus `MaxClockSkew`), whatever resolved it. Production
accepts it with a `MaxTokenLifetime` of at most 15 minutes, and refuses
`NoRevocation`. `serverresource.NewVerifier` now maps
`server.NoRevocation` to `NoRevocationUntilExpiry` with the server's
`AccessTokenLifetime`.

**What fails:** `resource.NewVerifier` (or `serverresource.NewVerifier`)
returns an error naming `NoRevocation`, or saying
`NoRevocationUntilExpiry.MaxTokenLifetime` must be at most 15 minutes.
At any assurance level, a `NoRevocationUntilExpiry` without a positive
`MaxTokenLifetime` is refused.

**What to change:** check the authorization server's revocation store
(`serverresource.NewVerifier` wires it for you), or decline with a
bound at least the authorization server's access token lifetime:

```go
deps.Revocation = resource.NoRevocationUntilExpiry{MaxTokenLifetime: 10 * time.Minute}
```

## v0.63.0

### RSA keys a caller supplies are limited to 4096 bits, and every parsed RSA JWK to exponent 65537

**Affects:** a client, wallet, attester or federation entity presenting
an RSA key with a modulus over 4096 bits, or any RSA JWK with a public
exponent other than 65537 (`"e":"AQAB"`). Keys with a 2048-, 3072- or
4096-bit modulus and exponent 65537 — what every mainstream key
generator, HSM and KMS produces — need no change.

**Why:** a DPoP proof carries its own key, and the proof is checked
before the access token (resource server) or alongside client
authentication (authorization server), so anyone could send a proof
with an 8192-bit RSA key and exponent 2^31−1 and make the server spend
about 30 times the CPU of an ordinary proof on a signature that was
never going to verify. The same choice of key was open to anyone
publishing a client JWK Set, an attestation `cnf.jwk` or a federation
entity's keys. FAPI 2.0 Security Profile §5.4.1 and RFC 7518 set only a
2048-bit minimum. The library now:

- accepts only exponent 65537 in any RSA JWK it parses. Large
  exponents multiply the cost of every verification, and small ones
  are the classic source of forgery bugs in lax verifiers.
- limits RSA keys a caller supplies to a 4096-bit modulus: a DPoP
  proof's `jwk` (authorization server and resource server), an
  attestation PoP's `cnf.jwk`, a client's JWK Set (a
  `keys/ephemeral` client key source and federation automatic
  registration, signing and encryption keys alike), and every
  federation entity's keys, a Trust Anchor's configured `JWKS`
  included.
- keeps 8192 bits for keys the operator chose: its own signing and
  encryption keys, and an authorization server's issuer keys fetched by
  `keys.JWKSIssuerKeySource` (`client.DiscoveredMetadata.IssuerKeySource`).

Both checks run while the key is parsed, before any RSA operation uses
it. A key returned by your own `keys.ClientKeySource` implementation is
used as you return it, so your registration process sets its limits.

**What fails:** nothing at startup. A DPoP proof or attestation PoP
with such a key is refused (`invalid_dpop_proof` or `invalid_client`).
A JWK Set entry with such a key is skipped as unusable, so a client
whose only key is one of them fails authentication with
`invalid_client`, and a federation entity whose only key is one of them
fails trust-chain resolution.

**What to change:** re-key any such client, attester or federation
entity with a 2048-, 3072- or 4096-bit RSA key and exponent 65537, or
with an EC P-256 or Ed25519 key:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out client.pem
```

### A URL's host must be ASCII: give an internationalized domain name as its `xn--` A-label (fapi, server, client, resource, storage, federation, fapihttp)

**Affects:** an issuer, endpoint or redirect URI written with a
non-ASCII host, such as `https://bücher.example`, and a DPoP proof made
for, or presented at, such a host, at every assurance level.

**Why:** hosts were lowercased with `strings.ToLower` and compared with
`strings.EqualFold`, whose Unicode case mapping folds some non-ASCII
letters onto ASCII ones: `İ` (U+0130) lowercases to `i`, and the Kelvin
sign `K` (U+212A) folds to `k`. `net/http` dials a non-ASCII host
through IDNA instead, as a different DNS name (`İbank.example` is
`xn--ibank-7fd.example`). So `fapi.ParseIssuerURL("https://İbank.example")`
returned `https://ibank.example`, and a DPoP proof for a request to
`https://İbank.example/…`, an attacker's host, carried an `htu` that
verified at `https://ibank.example/…`. Hosts and schemes are now
lowercased and compared in ASCII only, and a non-ASCII host is refused
where it used to be folded.

**What fails:**
- `fapi.ParseIssuerURL`, `ParseEndpointURL` and `ParseRedirectURL`
  return an error saying the host is not ASCII. The server's pushed
  authorization request refuses such a `redirect_uri` with
  `invalid_request`.
- `client.ResourceClient.Do` refuses a request to a non-ASCII host with
  `invalid_request` before sending it, whichever sender constraint the
  client uses.
- An authorization or resource server refuses, as an `htu` mismatch,
  every proof whose `htu` has a non-ASCII host, and every proof when
  its own target URL has one.
- A pairwise client registered with `storage.NewRegisteredClient` whose
  redirect URIs have a non-ASCII host derives no sector from them, so
  it needs `Sector` set.
- Federation naming constraints, a pairwise Relying Party's
  redirect-host check, and `fapihttp`'s `AllowedPrivateHosts`,
  `AllowedLoopbackHosts` and same-origin redirect check no longer match
  a non-ASCII host to an ASCII one.

**What to change:** write the host in its A-label (punycode) form, the
name requests are actually sent to. Convert it once, for example with
`golang.org/x/net/idna`:

```go
host, err := idna.Lookup.ToASCII("bücher.example") // "xn--bcher-kva.example"
if err != nil {
	return err
}
issuer, err := fapi.ParseIssuerURL("https://" + host)
```

ASCII hosts in any letter case are unaffected: `https://AS.Example` is
still accepted, as `https://as.example`.

### Authorization codes are stored under a new digest, and `GrantStore` keeps codes and refresh tokens apart (server, storage)

**Affects:** every server, once, at deploy; and a custom
`storage.GrantStore` that keeps authorization codes and refresh tokens
in one table keyed by digest alone. `memstore` needs no change.

**Why:** a non-attested authorization code and a refresh token were
both stored under the plain SHA-256 of their value, and the grant
record didn't say which it was. A store with one table for both — which
passed every `storage.TestGrantStoreContract` subtest — answered
`RedeemRefreshToken` with a code's record, so a client presenting its
code as `refresh_token` got tokens without PKCE, without its
`redirect_uri`, under any DPoP key, as often as it liked, and without
spending the code. Two independent changes close that:

- A code's digest (`NewAuthorizationCode.CodeHash`) is now the SHA-256
  of the code behind a fixed domain-separation prefix, so it never
  equals a refresh token's digest of the same value. A refresh token's
  digest is unchanged: codes live `Limits.AuthorizationCodeLifetime`
  (a minute at most), so moving them costs only the codes in flight at
  deploy, while moving refresh tokens would have orphaned every live
  one. An attested client instance's code digest is unchanged.
- Each grant record now carries its kind (authorization code, refresh
  token, decided CIBA request), and each redemption refuses a record of
  another kind with `invalid_grant`, as if it were unknown. A record
  written before this release has no kind: a refresh token or CIBA
  grant without one is still accepted when it has none of a code's
  fields (`redirect_uri`, PKCE challenge, `nonce`), which every code
  has and a refresh token never does; a code is never accepted without
  one.

**What fails:**

- An authorization code issued before the deploy and exchanged after it
  is unknown (`invalid_grant`), as is the reuse of such a code: the
  client starts the authorization again. Refresh tokens and CIBA
  requests carry over.
- `storage.TestGrantStoreContract` has two new subtests,
  `RedeemRefreshTokenDoesNotReturnAuthorizationCode` and
  `RedeemAuthorizationCodeDoesNotReturnRefreshToken`, which a store
  keyed by digest alone across both kinds fails. The server refuses the
  crossed record either way; the subtests hold the store to the same
  separation.
- Anything outside the server that computed a code's digest itself as
  `sha256.Sum256([]byte(code))` no longer matches what the store holds.

**What to change:** nothing for a store with separate code and refresh
token tables. A single-table store adds the kind to its key or filter:

```go
// One "grants" table: key by (kind, digest), not digest alone.
func (s *Store) RedeemRefreshToken(ctx context.Context, r storage.RefreshTokenRedemption) (storage.RedeemedRefreshToken, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT client_id, grant_record, expires_at FROM grants
		 WHERE kind = 'refresh_token' AND hash = $1 AND NOT revoked`, r.TokenHash[:])
	// ...
}
```

### One reserved-claim-name policy for every claim source (server, extension)

**Affects:**

- an `extension.Definition` with `ReturnInTokenClaims` named `roles`,
  `groups`, `entitlements`, `act`, `may_act`, `events`,
  `_claim_names`, `_claim_sources`, `sub_jwk`, `code`, `state` or
  `error`;
- `GrantedAuthorization.IDTokenClaims` setting `code`, `state` or
  `error`;
- claims passed to `Server.SignUserInfoResponse` that set anything
  beyond the user's claims: `events`, `_claim_names`,
  `_claim_sources`, `sub_jwk`, `azp`, `nonce`, `at_hash`, `c_hash`,
  `s_hash`, `code`, `state` or `error` (`iss` and `aud` were already
  refused);
- a custom `server.AccessTokenIssuer` that adds `events`,
  `_claim_names`, `_claim_sources` or `sub_jwk` to
  `AccessTokenParams.Claims` before calling `JWTAccessTokens`.

**Why:** each claim source kept its own list of names it refused, and
the lists disagreed. An extension's value is the client's own, yet an
extension could put a client-chosen `roles: ["admin"]` into the access
token, which a resource server enforcing RFC 9068 §2.2.3.1 roles
trusts as the authorization server's decision, or `events` into the ID
token, the claim that marks a logout token. An ID token or a signed
UserInfo response carrying `code` passes the check a relying party uses
to tell a JARM response apart. Every source now uses one policy, which
differs by token kind and by who chose the value:

- nothing may set the claims the server sets itself, nor `events`,
  `_claim_names`, `_claim_sources` or `sub_jwk`, which change how a
  recipient processes a token;
- an ID token or signed UserInfo response never carries `code`,
  `state` or `error`, and a UserInfo response never carries an ID
  token's `azp`, `nonce` or hashes;
- a client's value (an extension's) may also never use the RFC 9068
  authorization attributes `roles`, `groups` and `entitlements`, the
  RFC 8693 delegation claims `act` and `may_act`,
  `authorization_details`, or an OIDC Core §5.1 standard claim.

The application may still set authorization attributes and delegation
itself: in `GrantedAuthorization.IDTokenClaims`, a signed UserInfo
response, or its own `AccessTokenIssuer`.

**What fails:**

- `extension.NewRegistry` returns an error wrapping the new
  `extension.ErrReservedTokenClaim`. It now also refuses the names
  `server.New` already refused (`email`, `acr` and the like), so that
  error moves from `server.New` to `NewRegistry`;
- `CompleteAuthorization` returns an `AuthorizationLocalError`
  (`invalid_request`), and `CompleteBackchannelAuthentication` an
  `invalid_request` error, for `IDTokenClaims` setting one of the names above;
- `SignUserInfoResponse` returns `server_error`;
- token issuance fails with `server_error` for a custom
  `AccessTokenIssuer` passing one of those names to `JWTAccessTokens`.

A claim an `IdentityClaimsSource` returns under one of these names is
dropped, for the ID token as before and now also by
`serverresource.UserInfoClaims`, rather than failing.

**What to change:** rename the extension, or drop `ReturnInTokenClaims`
if the value only needs to reach the interaction step
(`InteractionRequest.Extensions`). Set roles or delegation from your own
policy instead of a client's parameter:

```go
server.Authorize(subject, authn, server.GrantedAuthorization{
	Scope:         approvedScope,
	IDTokenClaims: map[string]json.RawMessage{"roles": rolesJSON},
})
```

Drop `code`, `state` and `error` from ID token and UserInfo claims.

### ID tokens, JARM responses and signed UserInfo accept only a generic `typ` (client)

**Affects:** a client whose authorization server sends ID tokens, JARM
responses or signed UserInfo responses with a `typ` header other than
absent or `JWT`, or JARM responses carrying an ID token claim.

**Why:** the client refused a `typ` naming one of a fixed list of other
JWT kinds and accepted everything else. A JWT the same issuer signs for
the same audience under a type outside that list (an SD-JWT credential,
a status list token, or `at+jwt; charset=x`) was taken for an ID token,
a JARM response or a UserInfo response. None of the three has a media
type of its own, so `typ` is now an allow-list: absent, or `JWT` in
any case, with or without `application/`. This is what the OpenID
Foundation conformance suite sends. A JARM response is also refused
when it carries a claim only an ID token carries (`sub`, `nonce`,
`auth_time`, `acr`, `amr`, `azp` or a hash), even alongside a `code`.

**What fails:** `ExchangeCode`, `HandleAuthorizationResponse`, a CIBA
or refresh token response, and `FetchUserInfo` return
`invalid_response`.

**What to change:** nothing for a conforming authorization server. If
yours sets another `typ` on these JWTs, have it send `JWT` or no `typ`.

### A request object or CIBA request carrying `sub` is refused (server)

**Affects:** clients whose request objects (PAR) or signed CIBA
authentication requests carry a `sub` claim. Until now only a client
registered through OpenID Federation automatic registration was refused
one. FAPIgo's own `client` package never sets `sub`.

**Why:** a client signs its request objects, CIBA requests and
`private_key_jwt` client assertions with one key set. A typ-less request
object carrying `sub` = `client_id` has every claim a client assertion
needs, so whoever read one — from an audit log or a debugging proxy —
could present it once as the client's `client_assertion`, for example
to get a client-credentials token bound to their own DPoP key. RFC 9101
§10.8 and RFC 8725 §3.12 have such JWT kinds kept apart, and nothing in
a request object's processing reads `sub`.

**What fails:** PAR answers `invalid_request_object`, and the
backchannel authentication endpoint `invalid_request`.

**What to change:** have the client leave `sub` out of request objects
and CIBA requests:

```go
claims := map[string]any{
	"iss": clientID, "aud": issuer, "client_id": clientID,
	"exp": exp, "nbf": now, "iat": now, "jti": jti,
	// no "sub"
	"response_type": "code", /* ... */
}
```

### A client assertion carrying request claims is refused (server)

**Affects:** clients whose `private_key_jwt` client assertions carry a
claim an authorization or CIBA request carries: `response_type`,
`redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `request`,
`request_uri`, `claims`, `authorization_details`, `login_hint`,
`login_hint_token`, `id_token_hint`, `binding_message` or
`client_notification_token`. FAPIgo's own `client` package sets none.

**Why:** a JWT carrying them is a signed request, not an assertion; it
was accepted as one because an assertion's other claims were ignored.
See the previous section.

**What fails:** client authentication answers `invalid_client` at every
endpoint that authenticates a client.

**What to change:** send only the assertion's own claims (`iss`, `sub`,
`aud`, `jti`, `exp`, and optionally `iat` and `nbf`, RFC 7523 §3).

### One replay namespace for every JWT a client signs (server)

**Affects:** clients that reuse a `jti` across a client assertion, a
request object and a CIBA request; and anyone reading a
`storage.ReplayStore` by namespace.

**Why:** each kind kept its own replay records, so a JWT verified as one
kind could be used once more as another under the same `jti`. Client
assertions, request objects and CIBA requests now share the namespace
`server:client-signed-jwt`, still scoped to the client, so a `jti` is
spent whichever kind first carries it. Each record lasts until the
JWT's own `exp` plus twice `Limits.MaxClockSkew`, as before. The
namespaces `server:client-assertion`, `server:request-object` and
`server:backchannel-authentication-request` are no longer written;
records already in them simply expire, so a store needs no migration.
DPoP proofs and Client Attestation PoPs keep their own namespaces.

**What fails:** a JWT whose `jti` the same client already used in
another kind is refused as a replay: `invalid_client` for an assertion,
`invalid_request_object` for a request object, `invalid_request` for a
CIBA request.

**What to change:** give every signed JWT a fresh, unique `jti`, as RFC
7519 §4.1.7 asks. A store needs no change.

### Request-object parameters of the wrong JSON type are refused (server)

**Affects:** clients whose request objects or CIBA requests carry a core
parameter as a JSON number, object, array, boolean or null where a
string is defined, or an empty `dpop_jkt`. Plain form parameters are
always strings and aren't affected.

**Why:** such a parameter was accepted at PAR, then read as absent: a
`dpop_jkt` array left the authorization code unbound to any key, a
numeric `nonce` gave an ID token with no `nonce`, an object `state`
was left out of the authorization response. The binding, replay or CSRF
protection the client asked for silently disappeared. One check now
types every core parameter as it is defined: `response_type`,
`redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`,
`code_challenge_method`, `response_mode`, `prompt`, `acr_values`,
`login_hint`, `id_token_hint` and `dpop_jkt` (non-empty) are strings;
`max_age` a number or a numeric string; `claims` an object or a string
holding one. For CIBA, `scope`, `login_hint`, `login_hint_token`,
`id_token_hint`, `acr_values`, `binding_message`,
`client_notification_token` and `dpop_jkt` (non-empty) are strings and
`requested_expiry` a number or a numeric string. `authorization_details`
keeps its own check, with `invalid_authorization_details`, and
`ui_locales`, `claims_locales` and `display` are still never refused.

**What fails:** PAR answers `invalid_request_object` (some of these
were refused before with `invalid_request`); the backchannel
authentication endpoint answers `invalid_request`.

**What to change:** send each parameter with its defined type:

```json
{"state": "af0ifjsldkj", "nonce": "n-0S6_WzA2Mj", "dpop_jkt": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "max_age": 300}
```

## v0.62.0

### `X5CAttesterChain.Revocation` is required (server)

**Affects:** a server with `Config.AttestationBasedClientAuthentication`
whose `Dependencies.AttesterTrust` is `server.X5CAttesterChain`, at every
assurance level.

**Why:** an attester's signing certificate was checked for its chain and
validity period only, so a certificate revoked after its key was
compromised went on authenticating attestations until it expired, and
the doc said "Revocation isn't checked". `X5CAttesterChain` now asks a
`ClientCertificateRevocation` — the same interface, check and CRL
implementation `TrustedClientCAs.Revocation` uses for client
certificates — about the verified chain, leaf first and ending at the
trust anchor, at the server's `Clock` time. It runs on every
attestation-authenticated request, once the attestation and its PoP
have verified. An error wrapping `server.ErrCertificateRevoked` is
`invalid_client`; any other error, a check that couldn't decide, is
`server_error` — see the next section.

**What fails:** `server.New` returns an error naming
`X5CAttesterChain.Revocation`.

**What to change:** pass the CRLs of the CAs that issue your attesters'
certificates, your own `ClientCertificateRevocation` (OCSP, for
example), or `server.NoClientCertificateRevocationCheck{}` to keep the
previous behavior:

```go
deps.AttesterTrust = server.X5CAttesterChain{
	Anchors:       server.StaticAttesterAnchors{ /* ... */ },
	IssuerBinding: server.AttesterIssuerBoundToAnchor,
	Revocation: server.ClientCertificateCRLs{
		Lists: func(ctx context.Context) ([]*x509.RevocationList, error) {
			return attesterCRLs.Current(), nil // refreshed in the background
		},
	},
}
```

`ClientCertificateCRLs` needs a current CRL from every CA that issues a
certificate in the chain, the intermediates' issuers included, and
fails closed without one, with `server_error`.

### A `ClientCertificateRevocation` reports a revoked certificate with `ErrCertificateRevoked` (server)

**Affects:** a custom `server.ClientCertificateRevocation` (OCSP, a
revocation service of your own) used as `TrustedClientCAs.Revocation`
or `X5CAttesterChain.Revocation`. `server.ClientCertificateCRLs` and
`server.NoClientCertificateRevocationCheck{}` need no change.

**Why:** every error a revocation check returned refused the client
with `invalid_client` (401), so a check that couldn't decide — a CRL
gone stale because its refresh failed, an OCSP responder that didn't
answer — told every mTLS or attested client that its credentials were
bad. A wallet may then discard its attestation or re-register, and
operators see a server-side outage as a wave of client faults. A
revocation check now tells the two apart, as
`ClientAttestationStatusChecker` does with
`ErrClientAttestationRevoked`: an error wrapping the new
`server.ErrCertificateRevoked` is `invalid_client` (401), with the
description "client certificate is revoked" or "attester certificate is
revoked"; any other error is `server_error` (500). Both still refuse the
request: a check that can't decide fails closed. `ClientCertificateCRLs`
wraps `ErrCertificateRevoked` only when a current CRL names a
certificate in the chain; a CA with no current CRL, or a `Lists` that
fails, is now `server_error` instead of `invalid_client`.

**What fails:** nothing at startup. A custom checker that returns a
plain error for a revoked certificate still refuses it, but with
`server_error` (500) instead of `invalid_client` (401).

**What to change:** wrap `server.ErrCertificateRevoked` in the error
your checker returns for a revoked certificate, and leave other errors
as they are:

```go
func (o ocspChecker) CheckRevocation(ctx context.Context, check server.ClientCertificateRevocationCheck) error {
	status, err := o.status(ctx, check.Chain)
	if err != nil {
		return err // undecided: server_error
	}
	if status == ocsp.Revoked {
		return fmt.Errorf("%w: OCSP says revoked", server.ErrCertificateRevoked)
	}
	return nil
}
```

Anything alerting on `invalid_client` from certificate-authenticated
clients to spot a stale CRL should watch for `server_error` instead.

### Attestation-based client authentication needs `Dependencies.ClientAttestationStatus` (server, *production only*)

**Affects:** a server under `AssuranceProduction` with
`Config.AttestationBasedClientAuthentication` set.

**Why:** a Client Attestation that verifies may still have been
withdrawn by its attester. OpenID4VCI 1.0 gives a Wallet Attestation an
optional `status` claim (a Token Status List,
draft-ietf-oauth-status-list) for that, and since every instance of a
wallet shares the attestation's `sub`, a status list is the only way a
Wallet Provider can revoke a single compromised instance. The new
`Dependencies.ClientAttestationStatus`, a
`server.ClientAttestationStatusChecker`, is asked about every verified
attestation, after its PoP has verified and its `jti` has been recorded.
It's given every claim of the attestation, its `iat` and `exp`, the
Client Instance Key's thumbprint, and the attester's key and (under
`X5CAttesterChain`) verified certificate chain, to bind a Status List
Token's signer to. An error wrapping `server.ErrClientAttestationRevoked`
refuses the request with `invalid_client`; any other error with
`server_error`. Whether to check status is an ecosystem decision this
package can't make for you, so production asks for it explicitly.

**What fails:** under `AssuranceProduction`, `server.New` returns an
error naming `client_attestation_status`. Development assurance accepts
nil, which checks nothing; setting a checker there works too.

**What to change:** pass your checker, or
`server.NoClientAttestationStatusCheck{}` when your attesters publish
no status:

```go
deps.ClientAttestationStatus = walletStatusChecker{lists: statusLists}
// or, when the attesters publish no status:
deps.ClientAttestationStatus = server.NoClientAttestationStatusCheck{}
```

[GETTING_STARTED.md](GETTING_STARTED.md#wallet-attestation-status)
sketches a checker.

## v0.61.0

### `NoClientCertificateChainTrust{}` is refused in production (server, *production only*)

**Affects:** a server under `AssuranceProduction` whose
`Dependencies.ClientCertificateTrust` is
`server.NoClientCertificateChainTrust{}`.

**Why:** `NoClientCertificateChainTrust{}` accepts a `tls_client_auth`
(or SAN-variant) client's certificate without verifying its chain, and
the same value served two different deployments: one whose TLS
termination verifies client certificate chains, and one that verifies
nothing at all. In the second, anyone can present a self-signed
certificate naming a statically registered client's subject or SAN and
authenticate as it. `server.New` can't tell the two apart, and can't
list a repository's static clients to see whether any uses
`tls_client_auth`, so the safe one now has a name of its own.

**What fails:** `server.New` returns an error naming
`client_certificate_trust` under `AssuranceProduction`. Development
assurance still accepts `NoClientCertificateChainTrust{}`.

**What to change:** if your TLS termination (or a gateway in front of
the server) verifies every client certificate's chain — Go's
`tls.Config.ClientCAs` with `RequireAndVerifyClientCert` or
`VerifyClientCertIfGiven`, on every listener that serves a
client-authenticating endpoint — pass
`server.ClientCertificateChainVerifiedUpstream{}`. It behaves exactly as
`NoClientCertificateChainTrust{}` did, automatic registration included.
Otherwise pass `server.TrustedClientCAs{...}` to verify chains in this
package, or `server.NoPKIClientAuthentication{}` when no client uses
`tls_client_auth`.

### Authorization codes are bound to the attested client instance (server)

Not a breaking change for a store or an API: it's here because of what
happens during the upgrade itself.

**Affects:** a server with `Config.AttestationBasedClientAuthentication`
whose clients authenticate by Client Attestation (wallet apps, say).

**Why:** every installation of an app shares one `client_id`, and an
authorization code was bound only to that. Another installation holding
an intercepted code could present it with a wrong PKCE verifier: the
code was spent before PKCE was checked, so the user's own exchange
failed, or, once redeemed, the presentation counted as a reuse and
revoked the tokens issued from it. A code is now stored under a digest
that includes the Client Instance Key that pushed its authorization
request, so to any other installation it's unknown: neither spent nor
reused. Refresh tokens were already bound this way.

**What fails:** an attested authorization pushed before the upgrade and
exchanged after it fails with `invalid_grant`, and the app authorizes
again. That only affects flows in progress while the upgrade rolls out.

**What to change:** nothing.

### A client confined by `AllowedResources` no longer gets issuer-audience tokens (server, storage)

**Affects:** a server with resource indicators enabled (`Config.Resources`
or `Dependencies.ResourcePolicy`) where a client registered with
`storage.RegisteredClientConfig.AllowedResources` makes a request that
names no resource: at PAR, in a CIBA request, for client credentials, or
through `IssueAccessToken`/`IssueRefreshToken`. Also such a client's
grants made without resources, at their next code exchange, refresh or
CIBA token request.

**Why:** a request naming no resource got an access token addressed to
the issuer, which `AllowedResources` was never checked against. Every
resource server accepting the issuer as an audience took it — one
migrating with `serverresource.Options.AcceptIssuerAudience` or the
issuer in `AdditionalAudiences`, and the UserInfo endpoint — so a client
refused a resource could get a token it accepts simply by naming none.

**What fails:** for a client with exactly one `AllowedResources` entry, a
request naming no resource is now for that resource: the grant records
it, and its access tokens are addressed to it, not the issuer. It's
checked against `Config.Resources` and the `ResourcePolicy` as a named
one is, so if the server doesn't accept it the request fails with
`invalid_target`. For a client with several entries, a request naming
none fails with `invalid_target` ("a resource is required"). A grant made
without resources before the client was confined gets the same: its
single resource, or `invalid_target`, so the client must authorize
again. Nothing changes for clients without `AllowedResources`, or while
resource indicators are disabled.

**What to change:** a confined client that also calls the UserInfo
endpoint, which accepts only issuer-audience tokens, lists the issuer
identifier in its `AllowedResources` (and the server accepts it, in
`Config.Resources`, say); having more than one entry, it then names a
resource in every request. A confined client with several entries names
the resource it wants on every request. To confine clients registered
through OpenID Federation too, set the new
`AutomaticRegistrationConfig.AllowedResources`.

### A statically registered client authenticates with its static keys only (federation, server)

**Affects:** a server with OpenID Federation automatic registration (or
a `federation.AutomaticClientKeySource` built by hand) where a client in
`Dependencies.Clients` has a `client_id` that is also an Entity
Identifier resolving under one of `AutomaticRegistration.TrustAnchors`,
and that client signs with a key `Dependencies.ClientKeys` doesn't
return for it. Also a client `Dependencies.Clients` doesn't have, for
which `Dependencies.ClientKeys` does return keys.

**Why:** when `Dependencies.ClientKeys` had no matching key for a client,
its keys were looked up in its federation metadata instead, even for a
statically registered client. Any superior in a Trust Chain can set that
metadata's `jwks`, so a key it published authenticated as the static
client, with the static registration's scopes and grants.

**What fails:** a statically registered client's keys now come from
`Dependencies.ClientKeys` alone; an assertion or request object signed
with a key only its federation metadata publishes fails with
`invalid_client`. A client resolved through federation gets its keys from
its federation metadata alone, never from `Dependencies.ClientKeys`.
Whether a client is statically registered is decided as `ResolveClient`
decides it: `Dependencies.Clients` resolves it. If that store fails with
`storage.ErrStoreUnavailable`, key resolution now fails with that error
too.

**What to change:** give each statically registered client's keys to
`Dependencies.ClientKeys`, or remove its static registration so that it
registers automatically (with automatic registration's scopes and
grants).

### Automatic registration holds RP Metadata Choices to the policy on the singular parameter (federation)

**Affects:** a Relying Party registered automatically under a Trust
Anchor or Intermediate whose `metadata_policy` sets `one_of` or `value` on
`token_endpoint_auth_signing_alg` or `token_endpoint_auth_method`, and
which declares algorithms or methods outside it in
`token_endpoint_auth_signing_alg_values_supported` or
`token_endpoint_auth_methods_supported`, or names no algorithm at all.
Also a Relying Party whose `token_endpoint_auth_signing_alg_values_supported`
or `token_endpoint_auth_methods_supported` is an empty array.

**Why:** a policy operator applies only to the parameter it names, and
`one_of` only when that parameter is present (OpenID Federation 1.0
§6.1.3.1.4). A Relying Party could leave out
`token_endpoint_auth_signing_alg` and list a forbidden algorithm in its
RP Metadata Choices sibling, or name none and get the server's defaults,
and register an algorithm or method the policy rules out. An empty array
(which a superior's `subset_of` can leave) was read as not declared, so
the defaults applied there too.

**What fails:** algorithms and methods outside the policy on the singular
parameter are no longer registered, from either parameter or from
`AutomaticRegistrationConfig.ClientAssertionAlgorithms`. A Relying Party
left with none, or declaring an empty array, isn't registered, and its
requests fail with `invalid_client` (`OnResolutionFailure` is told why).
A Relying Party whose `token_endpoint_auth_method` or
`token_endpoint_auth_signing_alg` isn't in its own empty array is refused
too, as RP Metadata Choices requires it to be in the list.

**What to change:** nothing on the OP. A refused Relying Party lists an
algorithm or method its superiors' policy permits.

### Automatic registration refuses empty-string metadata (federation)

**Affects:** a Relying Party registered automatically whose
`openid_relying_party` metadata gives `""` for a string parameter
automatic registration reads, such as `subject_type`, `client_name`,
`logo_uri` or `request_object_signing_alg`. v0.58.0 already refused it
for the ID token and UserInfo encryption parameters.

**Why:** a metadata policy counts `""` as present, so it met an
`essential` policy (OpenID Federation 1.0 §6.1.3.1.7), while automatic
registration read it as left out and applied the OP's default instead,
such as its default `subject_type`.

**What fails:** the Relying Party isn't registered, and its requests fail
with `invalid_client` (`OnResolutionFailure` names the parameter).

**What to change:** nothing on the OP. A refused Relying Party leaves the
parameter out, or gives it a value.

### Opaque access tokens record their issuer, and resource servers check it (resource, server)

**Affects:** a resource server using `resource.OpaqueAccessTokens`
(directly or through `resource.NewOpaqueAccessTokens`; not one built by
`serverresource.NewVerifier`, which sets everything itself), and code
that calls `server.OpaqueAccessTokens.IssueAccessToken` directly rather
than through the server.

**Why:** an opaque access token's record kept no issuer, and
`resource.OpaqueAccessTokens` checked only its audience. Where two
issuers' servers shared an `AccessTokenStore` (forbidden, see the
`storage` package documentation, but the issuer stamp is there as a
backstop for exactly that mistake) and named the same resource, one
tenant's token was accepted by the other's resource server and acted for
that tenant's user with the same internal subject. A JWT access token's
`iss` already prevented this.

**What fails:** `resource.NewOpaqueAccessTokens` now takes the issuer as
a second argument, and `NewVerifier` refuses a `resource.OpaqueAccessTokens`
without `Issuer`. A token whose record names another issuer, or none, is
refused with `invalid_token`. Every opaque access token issued before
this release has no recorded issuer, so it stops working on upgrade:
these are short-lived (`Limits.AccessTokenLifetime`), and a client
holding one gets a new one with its refresh token or by authorizing
again. With `Audience` set, a record with no audience is now refused
too, where it was accepted; every FAPIgo server since v0.57.0 records
one. `server.OpaqueAccessTokens.IssueAccessToken` fails without
`AccessTokenParams.Issuer`, which the server always sets. The record's
issuer is kept in its `Claims`, as its audience already was, so a store
that persists `Claims` needs no change. `ResolvedAccessToken.Issuer`
(and `AuthorizationContext.Issuer`) is now the recorded issuer for an
opaque token, where it was always empty.

**What to change:** pass the authorization server's issuer to
`resource.NewOpaqueAccessTokens(store, issuer)`, or set
`OpaqueAccessTokens.Issuer` on a literal.

### Records written before v0.58.0 are refused (server)

**Affects:** a server holding records written by a version before
v0.58.0 (released 2026-10-20): in practice only refresh tokens, since
pushed requests, authorization codes and CIBA requests from then have
long expired.

**Why:** v0.58.0 began stamping the server's issuer into every request,
grant and CIBA record, and refusing one another issuer wrote, but still
accepted a record without one so an upgrade didn't fail requests in
flight. Such a record can't be told apart from another issuer's, and a
refresh token isn't rotated and can live for months, so the gap in the
backstop stayed open for as long as `Limits.RefreshTokenLifetime`.

**What fails:** a record without an issuer is now treated as unknown
everywhere it's read: a code exchange, refresh, token revocation and
CIBA token request answer `invalid_grant` (revocation answers as for an
unknown token, revoking nothing), `BeginAuthorization` an invalid
`request_uri`, and completing an interaction or a CIBA decision
`invalid_request`. A user whose client holds a refresh token issued
before v0.58.0 must authorize again.

**What to change:** nothing in code. Expect clients holding refresh
tokens from before 2026-10-20 to send their users through authorization
again.

### Grant revocation keys name their issuer (server, resource, storage)

**Affects:** a resource server with its own `resource.AccessTokenResolver`
whose tokens carry a `grant_id` or `code_grant_id` claim; a
`RevocationStore` that restricts the keys it accepts; and anything
reading the revocation store's keys directly.

**Why:** `RevokeGrant` recorded a grant ID as revoked under
`grant:<grant ID>`, and the application chooses grant IDs. Where two
issuers shared a revocation store, revoking one tenant's grant `g1`
revoked every other tenant's grant `g1` too.

**What fails:** a revoked grant is now recorded under `grant:`, the
grant ID, `@` and the server's issuer (`code-grant:` likewise, for a
reused authorization code's grant), so keys are longer and contain the
issuer URL. The server and `resource.Verifier` still also check the old
key, so a grant revoked before the upgrade stays revoked; those records
expire with the grant, and a later release may stop reading them.
`resource.Verifier` needs the token's issuer to build the key: a token
carrying either claim whose `ResolvedAccessToken.Issuer` is empty is
refused with 500 `server_error`. `JWTAccessTokens` and
`OpaqueAccessTokens` always report it.

**What to change:** a custom `AccessTokenResolver` sets
`ResolvedAccessToken.Issuer` to the issuer that issued the token. A
`RevocationStore` with a key length or character limit allows for the
issuer URL; `storage.TestRevocationStoreContract` covers such keys.

### `RevokeToken` takes the `TokenSet` (client)

**Affects:** every caller of `client.Client.RevokeToken`.

**Why:** `RevokeToken` took a bare refresh token, so nothing tied it to
the issuer it came from. In an application with one `Client` per
issuer, one issuer's refresh token passed to another issuer's client was
posted to that other issuer's revocation endpoint, where
`RefreshTokens` would have refused the same token set.

**What fails:** `RevokeToken(ctx, refreshToken)` no longer compiles. It
is now `RevokeToken(ctx, tokens)` with a `client.TokenSet`, and it
refuses, with `ErrorInvalidRequest` and before sending anything, a set
with no refresh token, one from another issuer, or one that records no
issuer (`TokenSet.Issuer`, or its ID token's `iss`), exactly as
`RefreshTokens` does.

**What to change:** pass the `TokenSet` the refresh token came in, as
`ExchangeCode`, `RefreshTokens` or `TokenSetSealer.Open` returned it. If
you kept only the refresh token, build
`client.TokenSet{RefreshToken: rt, HasRefreshToken: true, Issuer: iss}`
with the issuer you got it from.

### `TokenSetSealer.Seal` refuses a set that records no issuer (client)

**Affects:** a client sealing a `TokenSet` built by hand, or kept from
before `TokenSet.Issuer` existed, with neither `Issuer` nor an ID token
carrying `iss`.

**Why:** `Open` sets `Issuer` to the sealing client's issuer, so sealing
an issuer-less set relabelled it: `RefreshTokens`, which refuses a set
that records no issuer, then sent its refresh token to the sealing
client's issuer, whichever issuer the token came from.

**What fails:** `Seal` returns `ErrorInvalidRequest` for such a set, as
it already did for one from another issuer. Sets sealed before the
upgrade still open.

**What to change:** set `TokenSet.Issuer` to the issuer the tokens came
from before sealing. Sets from `ExchangeCode`, `RefreshTokens`, CIBA
and `Open` already record it.

### `ExchangeCode` redeems only its own client's responses (client)

**Affects:** an application with more than one `Client` (one per
issuer, or two registrations at one issuer) that exchanges a
`ValidatedAuthorizationResponse` on a different `Client` from the one
whose `HandleAuthorizationResponse` returned it, and anything calling
`ExchangeCode` with the zero value.

**Why:** the authorization code, PKCE verifier and redirect URI went to
whichever client's token endpoint `ExchangeCode` was called on, so a
routing mistake handed one issuer's code and verifier to another.

**What fails:** `ExchangeCode` returns `ErrorInvalidRequest`, sending
nothing, for a response another issuer's or client ID's `Client`
validated, and for the zero value.

**What to change:** exchange on the `Client` that handled the callback,
or use `CompleteAuthorization`, which does both on one.

### `CallbackBindingDeviceLocalStore` is for native apps only (client, *production only*)

**Affects:** a client under `AssuranceProduction` with
`Config.CallbackBinding = CallbackBindingDeviceLocalStore` whose
`Config.RedirectURI` is https: a web client, typically a single
instance with a durable sessions store that doesn't declare
`CrossInstanceConsistent`.

**Why:** that binding finds a session by the callback's `state` alone.
v0.58.0 refused it only over a store declaring `CrossInstanceConsistent`,
but a single-instance web client's store also holds every browser's
sessions, so a callback for an attacker's own flow, delivered to a
victim's browser, completed there: login CSRF (RFC 9700 §4.7).

**What fails:** `client.New` returns an error naming
`CallbackBindingDeviceLocalStore` unless `RedirectURI` is a native app's:
loopback http to `127.0.0.1` or `[::1]`, or a private-use URI scheme.
The `CrossInstanceConsistent` refusal still applies. Development
assurance is unchanged.

**What to change:** a web client uses `CallbackBindingSessionHandle`, the
default, and passes the `SessionHandle` it kept with the browser
(`client/sessioncookie`) as `AuthorizationCallback.Session`.

### `resource.Limits.MaxClockSkew` is 10 to 60 seconds (resource, *production only*)

**Affects:** a `resource.Verifier` under `AssuranceProduction` whose
`Config.Limits.MaxClockSkew` is under 10 seconds or over 60.
`serverresource.NewVerifier` takes the server's own `MaxClockSkew`,
which `server.New` already holds to that range, so a verifier built
from it is unaffected.

**Why:** `server.New` enforced FAPI 2.0 Security Profile §5.3.2.1's
bounds (accept a JWT whose `iat` is up to 10 seconds in the future,
refuse one more than 60 seconds ahead), but a directly built verifier
accepted any skew, and the skew also extends how long past its `exp` a
token is still accepted: an hour's skew accepted an expired token for
an hour.

**What fails:** `resource.NewVerifier` returns an error naming
`limits.max_clock_skew`. Development assurance accepts any non-negative
skew, as before.

**What to change:** set `MaxClockSkew` between 10 and 60 seconds; 10
seconds is the usual choice.

### DPoP requests need a URL path in normal form (client)

Not a breaking change to an API: it's here because a request that used
to go out now fails.

**Affects:** a client under `SenderConstrainDPoP` that sends
`ResourceClient.Do` a URL whose path has `.` or `..` segments, or
percent-encodes an unreserved character (`%2e`, `%41`, `%7E`).

**Why:** a DPoP proof's `htu` names the path with those normalized away
(RFC 9449 §4.2), but the request goes out with the path as written. A
front end that routes by the raw path delivers `/rs-a/%2e%2e/rs-b/x` to
the resource server at `/rs-a/`, carrying a token and proof the one at
`/rs-b/` accepts: the first can replay them at the second.

**What fails:** `Do` returns `ErrorInvalidRequest` before sending
anything. A token, PAR or CIBA endpoint with such a path fails the same
way, as an internal error. Percent-encoded reserved characters (`%2F`),
trailing slashes and query strings are unaffected, as is
`SenderConstrainMTLS`.

**What to change:** resolve the path before sending (for a link a
server returned, `url.URL.ResolveReference` removes dot segments), and
don't percent-encode unreserved characters.

### DPoP nonces are bounded, and forgotten after a refused request (client, fapihttp)

Not a breaking change to an API: it's here for a custom
`DPoPNonceCache`, and for a server sending very large headers.

**Affects:** a `client.Dependencies.DPoPNonceCache` of your own, and a
`fapihttp.NewClient` transport talking to a server whose response
headers exceed 256 KiB.

**Why:** the client cached any `DPoP-Nonce` header, of any size, from
any response, per origin, and presented it on every later request there.
Another resource on the same origin could hand out a nonce large enough
that the honest resource server refused every request as too large
(431), never answering with the challenge that would replace it.

**What fails:** nothing that worked before. The client now caches a
nonce only from a successful response or a `use_dpop_nonce` challenge,
and only one of RFC 9449's syntax (`1*NQCHAR`) of at most 1024 bytes;
after any other 4xx it calls `DPoPNonceCache.Set` with an empty nonce to
forget the origin's. `fapihttp.NewClient`'s transport refuses a response
whose headers exceed 256 KiB (net/http's default is 10 MiB).

**What to change:** a custom `DPoPNonceCache` treats `Set` with `""` as
forgetting the scope's nonce (storing `""` works too: the client ignores
an empty or malformed cached value).

## v0.58.0

### Automatic registration skips `tls_client_auth` unless chains are verified (server)

**Affects:** a server with OpenID Federation automatic registration
whose `ClientCertificateTrust` isn't `TrustedClientCAs`, where a Relying
Party authenticates with `tls_client_auth` (or a SAN variant) and
`AutomaticRegistration.AllowedClientAuthMethods` is empty.

**Why:** a Relying Party's `tls_client_auth_subject_dn` (or SAN) is
public in its metadata. With nothing verifying the certificate's chain,
anyone could present a self-signed certificate naming it and
authenticate as that RP: get client credentials tokens, redeem a leaked
refresh token, or revoke its tokens.

**What fails:** with an empty `AllowedClientAuthMethods`, automatic
registration no longer registers `tls_client_auth` or its SAN variants
unless `ClientCertificateTrust` is `TrustedClientCAs`. An RP that lists
another method too is registered for that one; an RP offering only
`tls_client_auth` isn't registered, and its requests fail with
`invalid_client` (`OnResolutionFailure` is told why).

**What to change:** if your TLS termination verifies client certificate
chains, keep `NoClientCertificateChainTrust{}` and list the methods you
accept in `AutomaticRegistration.AllowedClientAuthMethods`, including
`storage.ClientAuthMethodTLSClientAuth`. Otherwise use `TrustedClientCAs`,
or leave those RPs on another method.

### `OpaqueAccessTokens.Audience` is required (resource, *production only*)

**Affects:** a `resource.Verifier` under `AssuranceProduction` whose
`Dependencies.AccessTokens` is a `resource.OpaqueAccessTokens` with no
`Audience`. `serverresource.NewVerifier` always sets one, so a verifier
built through it is unaffected.

**Why:** without `Audience`, the verifier accepted an opaque token
issued for any resource server, so restricting a token with RFC 8707
resource indicators had no effect there. RFC 9700 §2.3 says a resource
server "MUST refuse" a token issued for another. `JWTAccessTokens`
already required an audience.

**What fails:** `NewVerifier` returns an error naming
`OpaqueAccessTokens.Audience`.

**What to change:** set `Audience` to this resource server's own
identifier, the resource indicator clients name for it. If clients
don't name one, use the authorization server's issuer, which a FAPIgo
server records as the audience then. During a move from one to the
other, list the old audience in `AdditionalAudiences`.

### Each `Scope` element must be one scope (client)

**Affects:** a client passing more than one scope in a single `Scope`
element, such as `Scope: []string{"openid profile"}`, to
`BeginAuthorization`, `BeginBackchannelAuthentication`,
`RequestClientCredentialsToken` or `RefreshTokens`.

**Why:** the elements are joined with spaces on the wire, so the server
saw every scope while the client's own checks saw one element.
`[]string{"profile openid"}` asked for `openid`, but the client didn't
then require the ID token, so an authorization server could leave it
out unnoticed.

**What fails:** an element that is empty, or isn't one RFC 6749 §3.3
scope-token (a space, a control character, `"`, `\` or a non-ASCII
character), is refused with `invalid_request` before anything is sent.

**What to change:** pass each scope as its own element:
`[]string{"openid", "profile"}`.

### `CallbackBindingDeviceLocalStore` needs an unshared sessions store (client, *production only*)

**Affects:** a client under `AssuranceProduction` with
`Config.CallbackBinding = CallbackBindingDeviceLocalStore` whose
`Dependencies.Sessions` declares `CrossInstanceConsistent`.

**Why:** that binding finds a session by the callback's `state` alone,
which is safe only in a native app's own on-device store. A store
shared between server instances holds many user agents' sessions, and
there it brings login CSRF back (RFC 9700 §4.7).

**What fails:** `client.New` returns an error naming
`CallbackBindingDeviceLocalStore`.

**What to change:** a web client uses `CallbackBindingSessionHandle`, the
default, and passes `AuthorizationCallback.Session`. A native app's
store has no other instance to be consistent with, so it shouldn't
declare `CrossInstanceConsistent`.

### Production clients require `iss` in the authorization response (client, *production only*)

**Affects:** a client under `AssuranceProduction` with
`Config.AuthorizationResponseIssPolicy =
TolerateAbsentAuthorizationResponseIss`.

**Why:** FAPI 2.0 Security Profile §5.3.2.2 item 7 has the authorization
server return `iss` in the authorization response (RFC 9207), and
§5.3.3.2 item 5 has the client check it, against mix-up attacks. A
production FAPI client facing a server that leaves it out isn't facing
a FAPI server.

**What fails:** `client.New` returns an error naming
`TolerateAbsentAuthorizationResponseIss`.

**What to change:** set `RequireAuthorizationResponseIss`.
`NewFromDiscovery` already raises the policy to it when the server's
metadata says it supports `iss`.

### `Limits.RequestObjectLifetime` is at most 60 minutes (client)

**Affects:** a client that signs request objects
(`ProfileFAPISecurityWithMessageSigning` or
`PushedRequestEncodingRequestObject`) with
`Limits.RequestObjectLifetime` over 60 minutes.

**Why:** FAPI 2.0 Message Signing §5.3.2 item 4 has a client send a
request object whose `exp` is at most 60 minutes away, and a server
following §5.3.1 item 4 refuses a longer one.

**What fails:** `client.New` returns an error naming
`request_object_lifetime`.

**What to change:** set it to 60 minutes or less.
`RecommendedLimits` uses 60 seconds.

### The federation entity key must not be a protocol key (server)

**Affects:** a server with `Config.Federation.EntityID` set whose
`Dependencies.Keys` returns the same key for
`keys.FederationEntitySigning` as for any protocol signing purpose (ID
tokens, JARM, UserInfo, or access tokens).

**Why:** the entity key signs this server's Entity Configuration, which
vouches for its protocol keys. Reusing one of those for it lets anything
that key signs be presented as a statement of the entity itself.
`Config.Federation` already said the key is never reused; now `New`
checks.

**What fails:** `server.New` returns an error saying the federation
entity key is also a protocol key.

**What to change:** give `keys.FederationEntitySigning` its own key in
your key manager.

### Sealing keys must not be text (client, server)

**Affects:** a key passed to `client.NewTokenSetSealer`,
`client.NewBackchannelSessionSealer`, `client/sessioncookie` or
`server/interactioncookie` that is made entirely of printable text: a
passphrase, or a hex or base64 key passed without decoding it. Pairwise
keys already refused these.

**Why:** such a key has far less entropy than 32 random bytes, so
everything sealed under it (token sets, CIBA sessions, session and
interaction cookies) is open to anyone who guesses it.

**What fails:** the constructor returns an error saying the key is all
printable text.

**What to change:** generate the key with `crypto/rand`, and decode an
encoded key before passing it. A random key is refused with probability
about 4×10⁻¹⁴.

### Outbound TLS 1.2 uses only ECDHE AES-GCM suites (fapihttp)

**Affects:** a `fapihttp.NewClient` client connecting to a server that
offers, under TLS 1.2, only cipher suites outside the four ECDHE AES-GCM
ones (CBC suites, say). TLS 1.3 servers are unaffected. So is a client
built some other way.

**Why:** FAPI-CIBA §7.9 (as FAPI 1.0 Part 2 §8.5) permits only those
suites under TLS 1.2.

**What fails:** the TLS handshake with such a server. `HardeningOf` also
no longer counts a transport as hardened if its TLS 1.2 suites were
changed to include any other suite, or cleared back to Go's defaults.

**What to change:** nothing on your side; the server needs a TLS 1.2
ECDHE AES-GCM suite, or TLS 1.3.

### Attestation-based client authentication follows draft-12 (server, client)

Not a breaking change: clients built to draft-07 keep working, and so
does a FAPIgo client against a draft-07 server. It's here because a
server now answers a few requests differently.

**Affects:** a server with `Config.AttestationBasedClientAuthentication`,
and clients of it.

**What changes:**

- A Client Attestation or PoP without `iss` is accepted
  (draft-ietf-oauth-attestation-based-client-auth-08 removed it); one
  that has it is still checked. The attester is still established by
  the key that verifies the attestation, never by `iss`.
- An expired attestation is refused with `use_fresh_attestation` (HTTP
  400, §7.4), not `invalid_client` (401), once its signature verifies.
- A `client_id` parameter naming a different client than the
  attestation's `sub` is refused with `invalid_client`, at every
  endpoint and in `AuthenticateAttestedClient` (through
  `TokenEndpointRequest.AttestedClientAuthentication`, or the new
  `AttestedClientAuthenticationRequest.ClientID`).
- For a client registered for attestation and another method, an
  attested installation can no longer redeem or revoke a refresh token
  issued under the other method. Refresh tokens issued before v0.50.0
  aren't affected.
- PoP replay records are now kept per client instance, so a PoP first
  used within `Limits.MaxClientAttestationPoPAge` before the upgrade
  could be accepted once more after it.

**What to change:** nothing, unless an embedder treats a refused
attestation as `invalid_client` only: handle `use_fresh_attestation` by
getting a new attestation. A FAPIgo client follows the server's
attestation challenges by itself.

### Pass `NoPKIClientAuthentication{}` when no client uses `tls_client_auth` (server)

Not a breaking change: nothing stops working. It's here because the
quick start and the demos used to pass
`ClientCertificateTrust: server.NoClientCertificateChainTrust{}` for a
server with no mTLS clients, and that setting isn't safe for one.

**Affects:** a `server.Dependencies` with
`ClientCertificateTrust: server.NoClientCertificateChainTrust{}` whose
TLS termination doesn't verify client certificate chains
(`tls.RequestClientCert`, `RequireAnyClientCert`, or no client
certificates at all).

**Why:** `NoClientCertificateChainTrust{}` accepts a `tls_client_auth`
(or SAN-variant) client's certificate without verifying its chain. If
nothing in front of the server verifies it either, anyone can present a
self-signed certificate naming a registered subject or SAN and
authenticate as that client. (Automatic registration no longer
registers such methods by default; see above.)

**What to change:** if no client authenticates with a CA-issued
certificate, pass `server.NoPKIClientAuthentication{}`. It refuses
`tls_client_auth` and its SAN variants with `invalid_client`, keeps
automatic registration from registering them, and leaves
`self_signed_tls_client_auth` working. `server.New` refuses it together
with an `AutomaticRegistration.AllowedClientAuthMethods` that names one
of those methods. Keep `NoClientCertificateChainTrust{}` only where your
TLS termination verifies the chain (`RequireAndVerifyClientCert` with
`ClientCAs`, or a gateway that does), or use `TrustedClientCAs`.

### Records now carry their issuer; stores are per issuer (server)

Not a breaking change for a store: the records are the opaque JSON the
server already owns. A pushed request, authorization code, refresh token
or CIBA request written by a server with a different issuer is now
treated as unknown, so two tenants sharing one database can no longer
redeem each other's codes or refresh tokens. A record written before
this release carries no issuer and is accepted until it expires. Keep
each issuer's records apart anyway: see the `storage` package
documentation.

### `prompt` is bounded (server)

A pushed authorization request whose `prompt` is longer than 256 bytes,
or carries more than 16 distinct values, is refused with
`invalid_request`. OpenID Connect defines four values, so no real
request is affected.

### JWT timestamps: future `iat`/`nbf` refused, `exp` allows clock skew (server, resource, client)

Not a breaking change for a client with a working clock. Every JWT the
server or a resource server verifies now follows FAPI 2.0 Security
Profile §5.3.2.1 item 13:

- **Refused:** an `iat` or `nbf` further in the future than
  `Limits.MaxClockSkew`, in client assertions, request objects, CIBA
  requests, DPoP proofs and JWT access tokens. Attestations already
  were. A DPoP proof or access token that carries `nbf` or `exp` is now
  held to it, as RFC 7519 requires of any JWT.
- **Accepted that wasn't:** a JWT whose `exp` is up to the maximum
  lifetime *plus* `MaxClockSkew` away. A client or issuer whose clock
  runs ahead by no more than the skew can now use the full lifetime;
  before, the default 60s limits refused one even 1s fast. The client
  checks ID tokens, JARM responses and federation statements the same
  way.
- **Accepted that wasn't:** a non-integer NumericDate (`"exp":
  1800000000.5`), which RFC 7519 §2 allows; it's rounded down to the
  second.

## v0.57.0

### Read `resource` with `Resources()`, not `Parameters()` (server)

**Affects:** an embedder serving its own token-endpoint grant type
(`TokenEndpointRequest`, such as an OpenID4VCI pre-authorized code)
that reads `Parameters()["resource"]`.

**Why:** a client may send `resource` more than once (RFC 8707 §2).
`Parameters()` could hold only one value while `Resources()` returns
them all, so a grant that checked one and issued for the other could be
widened by repeating the parameter.

**What fails:** `Parameters()` no longer includes `resource`, so
`Parameters()["resource"]` is `""` even when the client sent one.
Nothing errors.

**What to change:** read `TokenEndpointRequest.Resources()`, and pass
what you accept to `IssueAccessTokenRequest.Resources` (and
`IssueRefreshTokenRequest.Resources`), which checks each against your
resource configuration.

### RFC 8707 resource indicators (server, resource; opt-in)

Nothing to change: resource indicators are off until you set
`server.Config.Resources` or `server.Dependencies.ResourcePolicy`, and a
request naming no resource still gets an access token addressed to the
issuer. [GETTING_STARTED.md](GETTING_STARTED.md#audience-restricted-tokens-rfc-8707-resource-indicators)
shows how to turn them on. Three things change whether or not you do:

- `server.OpaqueAccessTokens` now records each token's audience with it,
  under the claim name `aud` in `storage.NewAccessToken.Claims`, and
  `resource.OpaqueAccessTokens` returns it as
  `ResolvedAccessToken.Audience` (and `AuthorizationContext.Audience`)
  rather than among the claims. A store that keeps `Claims` needs no
  change.
- `serverresource.NewVerifier` now checks an opaque token's recorded
  audience, as it always checked a JWT's `aud`. A token recorded before
  this release has none and is still accepted, so for up to one access
  token lifetime after the upgrade an opaque token is accepted without
  an audience check; no token issued by this release lacks one.
- A custom `server.AccessTokenIssuer` keeps working: it gets the first
  resource in `AccessTokenParams.Audience`, so its tokens are still
  restricted to a resource the client named, and every resource in the
  new `Audiences` field. Issue `Audiences` as the token's audience to
  restrict it to all of them.

Once on, a grant's resources are checked against the current
configuration at every access token it issues, so removing a resource
from a client's `AllowedResources` or from `Config.Resources`, or
refusing it in the `ResourcePolicy`, takes effect at the client's next
refresh; turning resource indicators off again makes the grants that
named resources unusable until their clients authorize again.

Once a resource server verifies with its own identifier
(`serverresource.Options.Resource`, or `JWTAccessTokens.Audience` /
`OpaqueAccessTokens.Audience`), tokens from clients that don't send
`resource` yet are refused there. Accept them while clients move with
`serverresource.Options.AcceptIssuerAudience`, or the issuer in
`AdditionalAudiences`, and drop it once they all send it.

### Send resource indicators with `Resource`, not an extension (client)

Not a breaking change: nothing stops working. It's here because a
client already sending `resource` as an `Extensions` value only sends
it on the pushed request.

**Affects:** a `client` caller that sends RFC 8707's `resource`
parameter as an `Extensions` value on `BeginAuthorizationRequest`, such
as an OpenID4VCI wallet naming its Credential Issuer.

**Why:** RFC 8707 §2.2 has the token request name the resource again,
and the extension can't reach the code exchange or a refresh.
`BeginAuthorizationRequest.Resource` does: the client sends it on the
pushed request, the code exchange and each refresh (`TokenSet.Resource`
carries it, sealed sets included). `BeginBackchannelAuthenticationRequest.Resource`
does the same for CIBA.

**What fails:** `BeginAuthorization` refuses a request that sets both
`Resource` and an `Extensions` value named `resource`. `Resource` is
also checked before anything is sent: each must be an absolute URI
without a fragment, and none empty or repeated.

**What to change:** move the value from `Extensions` to `Resource`.
Before rolling it out over several instances, finish deploying v0.57.0
to all of them first if you seal CIBA sessions
(`BackchannelSessionSealer`): an older instance can't open a session
sealed with resource indicators. Sealed token sets are read in both
directions.

## v0.56.0

### A production client's HTTP client must be `fapihttp.NewClient`'s (client, *production only*)

**Affects:** a `client.Config` with `Assurance: client.AssuranceProduction`
whose `Dependencies.HTTP` isn't the `*http.Client` `fapihttp.NewClient`
returned.

**Why:** the endpoints a client calls can come from fetched metadata
(`NewFromDiscovery`, `DiscoverViaFederation`), and only
`fapihttp.NewClient`'s transport refuses private, loopback and
link-local addresses when it dials. The docs always said to use it;
`New` now checks, with `fapihttp.HardeningOf`.

**What fails:** `New` refuses, under production only:
- a `Dependencies.HTTP` that isn't an `*http.Client`, or one
  `fapihttp.NewClient` didn't build (`http.DefaultClient`, your own);
- `NewClient`'s client after its transport was changed in a way that
  affects where it connects or how it verifies the server, cloned
  (`Transport.Clone`) or wrapped in another `RoundTripper`. That's:
  - a `Proxy`, a `DialContext` other than its own (including another
    `NewClient` transport's), `Dial`, `DialTLS` or `DialTLSContext`;
  - in `TLSClientConfig`: `InsecureSkipVerify`, a TLS version below 1.2,
    `RootCAs` or `VerifyConnection` other than the ones it was built
    with, or any `VerifyPeerCertificate`, `ServerName`, `Time`,
    `KeyLogWriter` or insecure cipher suite;
- one built with a loopback exception (`AllowLoopbackHosts`,
  `AllowLoopbackHTTP` or `AllowedLoopbackHosts`).

A copy of `NewClient`'s client (`c2 := *c` with its own `Timeout`, say)
and `AllowedPrivateHosts` are accepted. Development assurance is
unchanged.

**What to change:** build `Dependencies.HTTP` with
`fapihttp.NewClient(fapihttp.RecommendedTransportConfig())`. If you
added a client certificate for mutual TLS by changing the transport's
`TLSClientConfig`, set `fapihttp.TransportConfig.Certificates` (or
`GetClientCertificate`) instead; setting `TLSClientConfig.Certificates`
afterwards also still passes. Likewise set a private CA's roots with
`TransportConfig.RootCAs`, and certificate pinning with
`TransportConfig.VerifyConnection`, not on the transport afterwards. An
instrumented, wrapped transport is refused in production.

`NewClient`'s transport also already has `"https"` and `"http"`
registered, so `Transport.RegisterProtocol` for either panics, in every
assurance level: a `RoundTripper` registered for them would send
requests around the address-validating dialer. Requests themselves are
made as before, over HTTP/2 or HTTP/1.1.

### Fetchers must wrap `fapihttp.NewClient`'s client too (keys, server, *production only*)

**Affects:** under `AssuranceProduction`:
- a `keys.JWKSIssuerKeySource` (from `keys.NewJWKSIssuerKeySource` or
  `client.DiscoveredMetadata.IssuerKeySource`) used as a production
  dependency: `client.Dependencies.IssuerKeys`, a resource server's JWT
  issuer keys, or a server key source;
- `server.Dependencies.FederationHTTP`;

whenever its `*fapihttp.Client` fetcher was built by `fapihttp.New` over
anything other than the `*http.Client` `fapihttp.NewClient` returned.

**Why:** `fapihttp.New` accepts any HTTP client, and a fetcher over
`http.DefaultClient` still checks each URL and the addresses its host
resolves to before fetching. But only `NewClient`'s transport checks the
address it actually dials, which is what holds when DNS changes between
the two (DNS rebinding). `fapihttp.Client` now reports this:
`Hardening` (checked at each call) and `HardenedForProduction`, which
also refuses a loopback exception on the transport or the fetcher.

**What fails:**
- A `JWKSIssuerKeySource` over such a fetcher no longer declares
  `LiveFetchHardened`, so every production check that requires it
  refuses the source (it previously required only that the fetcher
  grant no loopback exception).
- `server.New` refuses such a `FederationHTTP`.

Development assurance is unchanged, and `AllowedPrivateHosts` is still
accepted.

**What to change:** build every fetcher from one transport:

```go
transport, err := fapihttp.NewClient(fapihttp.RecommendedTransportConfig())
fetcher, err := fapihttp.New(transport, fapihttp.RecommendedConfig())
```

## v0.55.0

### `Config.Subjects` is required (server)

**Affects:** every `server.Config` that isn't `OAuthOnly`.

**Why:** a user's `sub` is an identifier relying parties store as the
account key. The new `Config.Subjects` (`server.SubjectConfig`) states
which kind it is (OpenID Connect Core §8): the same at every client
(public), or derived per sector of clients so that clients in different
sectors can't correlate the user (pairwise). It has no default, so
choosing between them is never left to the library. `New` refuses a
zero `Subjects` with `subjects.default is required`.

**What to change:** set `Subjects: server.PublicSubjects()`. Every `sub`
stays exactly as it is today, and nothing else is needed: no deriver,
no key, no change to any client.

```go
cfg := server.Config{
	// ...
	Subjects: server.PublicSubjects(),
}
```

An `OAuthOnly` server may leave `Subjects` zero, which means public.

The rest of this release's subject settings are additions: pairwise
subjects (a pairwise `Default`, or a client's `SubjectType` and
`Sector` on `storage.RegisteredClientConfig`, with
`Dependencies.PairwiseSubjects`; see GETTING_STARTED's "Pairwise
subjects"). A client registered with `SubjectType:
fapi.SubjectTypePairwise` must have a sector, set or derived from its
redirect URIs, or `storage.NewRegisteredClient` refuses it. A client
permitted CIBA, or one that may authenticate by attestation, derives
none: its tokens arrive without a redirect proving the client is served
on its redirect URIs' host, so such a pairwise client sets `Sector` (a
host name, which you set; never take it from the client) itself.

### `AuthorizationContext.Subject` is renamed `InternalSubject` (resource)

**Affects:** every resource server, whether or not it uses pairwise
subjects.

`resource.AuthorizationContext.Subject` is now `InternalSubject`, and
it's left out of the struct's JSON encoding. The value is unchanged:
the token's subject as the authorization server knows it. The rename
makes every resource server choose, at each use, between the two
subjects a request now carries:

- **`InternalSubject`**: for your own authorization decisions only.
- **`ClientSubject`**: anything returned to, or compared with what
  comes from, the client. For a public client it's the same value.

```go
// Before
c := customerByID(authz.Subject)
// After
c := customerByID(authz.InternalSubject)
```

Then check every place the old `Subject` reached a client: a `/me`
endpoint, a response body, a UserInfo `sub` built by hand, an error
message or a log the client can read. Use `ClientSubject` there. For a
client with pairwise subjects, `InternalSubject` is exactly what its
`sub` hides.

### A federation Relying Party's `subject_type` is honoured or refused (federation, server)

**Affects:** a server with `Config.AutomaticRegistration`, and code
building `federation.AutomaticClientRepository` itself.

**Why:** an automatically registered Relying Party's `subject_type`
metadata (OpenID Connect Dynamic Client Registration 1.0 §2) used to be
ignored, so one asking for pairwise subjects silently got public ones,
the identifier it asked not to be given. Now the client gets the
`subject_type` it names, or the server's default when it names none,
and a Relying Party asking for a type the server doesn't issue isn't
registered: it gets `invalid_client`, and
`AutomaticRegistration.OnResolutionFailure` hears
`subject_type pairwise is not one this OP issues`. A pairwise Relying
Party's sector is its Entity Identifier's host, which the Trust Chain
binds to it: its redirect URIs must all be https on that host (so it
can't name another Relying Party's host and receive that Relying
Party's sub values), and it must not publish `sector_identifier_uri`,
which this release doesn't fetch (nor may a superior's metadata policy
add one). Relying Parties whose Entity Identifiers share a host share a
sector, and so each user's `sub`.

**What to change:** nothing, unless a Relying Party you federate with
asks for `"subject_type": "pairwise"` while your server issues only
public subjects: it now fails to register until the server can issue
pairwise subjects. `server.New` sets the new
`federation.AutomaticRegistrationConfig.SubjectTypes` and
`DefaultSubjectType` from `Config.Subjects`; code building an
`AutomaticClientRepository` directly can leave them zero, which means
public only. Under a pairwise `Config.Subjects.Default`, federation
Relying Parties are offered pairwise subjects only, so one can't opt
out of the default by asking for public; list both in
`Config.AutomaticRegistration.SubjectTypes` to offer public too. That
setting also narrows what they're offered in other configurations.
`Server.EntityConfiguration` sets its `openid_provider` metadata's
`subject_types_supported` to what federation Relying Parties are offered
(`Server.AutomaticRegistrationSubjectTypes()`).

### Adopting pairwise subjects (server, resource)

**Affects:** only a deployment that gives some client pairwise
subjects. Nothing changes for one that keeps `PublicSubjects()`.

> **Check every resource server before giving any client pairwise
> subjects.** For a pairwise client,
> `resource.AuthorizationContext.InternalSubject` is the user's
> *internal* subject, the very identifier the client's pairwise `sub`
> hides. Code that sends it back to the client (a `/me` endpoint, a
> response body, a UserInfo `sub`, a log the client can read) leaks it.
> Send `ClientSubject` instead, and authorize by `InternalSubject`.

- **Resource servers:** `resource.AuthorizationContext.InternalSubject`
  is the user's internal subject; the new `ClientSubject` is the `sub`
  the client was given. Compare user IDs a client sends (in a path, a
  body, or an ID token) with `ClientSubject`: for a pairwise client
  they're no longer `InternalSubject`. The OP's own standalone resource
  server verifying JWT access tokens from a server with a reversible
  deriver sets `resource.Dependencies.PairwiseSubjects` and
  `Config.PairwisePrefix`; `serverresource.NewVerifier` wires both.
- **A resource server outside the OP** (a third party accepting your
  access tokens) must never get the keys, store or resolver that
  reverse pairwise subs (OpenID Connect Core §8.1 reserves that to the
  OP). It sets `resource.Config.PairwiseResolution` to
  `resource.PairwiseClientSubjectsOnly` instead: `InternalSubject` is
  then `""` for a pairwise sub, and it authorizes by `ClientSubject`
  and `ClientID`.
- **A one-way deriver** (`pairwise.NewHMAC`, `pairwise.NewHMACWith`) requires `server.OpaqueAccessTokens`: a one-way
  `sub` can't be mapped back, so the internal subject must stay in a
  server-side token record. To issue JWT access tokens instead, keep
  your own record of the subs you issue as a `pairwise.SubjectResolver`,
  set it as `server.Dependencies.PairwiseSubjectResolver`, and give the
  same one to every one of the OP's own resource servers
  (`resource.Dependencies.PairwiseSubjectResolver`).
- **A custom `server.AccessTokenIssuer`** gets the pairwise `sub` as
  `AccessTokenParams.Subject` and the internal subject as the new
  `InternalSubject`. Never put `InternalSubject` in a token the client
  can read; an issuer that keeps tokens server-side should record it,
  as `OpaqueAccessTokens` does.
- **Readable access tokens:** a JWT access token's other claims (a
  `GrantID`, extension claims) must not identify the user either.
- **Switching to `SubjectTypesPairwiseOnly`** ends existing grants made
  while their client got public subs: their next refresh (or code or
  CIBA token exchange) fails with `invalid_grant`, and the client
  authorizes again, now with a pairwise `sub`. A grant keeps the `sub`
  it was issued with, so it can't move to a pairwise one in place.
  Under `SubjectTypesPerClient`, existing grants keep their `sub`.
- **Changing `Config.Subjects.Prefix`** later ends every pairwise grant
  the same way, since resource servers resolve a `sub` under the
  current prefix. Choose it once.
- **Changing a client's sector** (its `Sector`, or the redirect host it
  derives one from) gives its users new `sub`s at their next
  authorization; existing grants keep theirs. With an empty prefix,
  though, `Server.SignUserInfoResponse` checks a pairwise `sub` by
  mapping it back under the client's current sector, so signed UserInfo
  for those existing grants fails with `server_error` until they're
  reauthorized. Deployments with a prefix aren't affected.

## v0.54.0

### An authentication time can't be in the future (server, client)

**Affects:** an application that passes `NewAuthenticationContext` an
`authTime` later than now (a session's expiry instead of when the user
logged in, say) or before the Unix epoch; and a relying party using
this library's `client` against a server that issues such an
`auth_time`.

**Why:** `auth_time` is when the user authenticated. One later than now
didn't happen, but passed `max_age=0` and `prompt=login`, which exist to
force a fresh authentication, as the freshest one possible, and reached
the ID token. Now:

- **`CompleteAuthorization` and `CompleteBackchannelAuthentication`**
  refuse an `Authorize` whose authentication time is later than now
  plus `Limits.MaxClockSkew`, with `server_error`, as they already
  refused a zero `AuthenticationContext{}`.
- **`NewAuthenticationContext`** refuses an `authTime` before the Unix
  epoch, which no `auth_time` can express.
- **The client** refuses an ID token whose `auth_time` is later than
  now plus its `Limits.MaxClockSkew`, or negative, with
  `invalid_response`, on every flow.

**What to change:** pass the time the user actually authenticated.

### CIBA request objects live at most 60 minutes in production (server, *production only*)

**Affects:** a server under `AssuranceProduction` with CIBA enabled
(`Endpoints.BackchannelAuthentication`) whose
`Limits.MaxBackchannelAuthenticationRequestLifetime` is over 60 minutes.

**Why:** FAPI-CIBA §5.2.2 requires a signed authentication request's
`nbf` and `exp` to "limit the lifetime of the request to no more than 60
minutes". `New` now refuses a longer limit under production, reported
with the other FAPI limits. Development assurance is unchanged.

**What to change:** set `MaxBackchannelAuthenticationRequestLifetime` to
60 minutes or less. A request object only needs to live long enough to
reach the server, so a minute or two is plenty.

### A CIBA approval keeps `openid` (server)

**Affects:** an application whose CIBA approval grants a scope without
`openid`, such as `GrantedAuthorization{Scope: []string{"accounts"}}`
for a request asking for `openid accounts`.

**Why:** a CIBA request carries `openid` (required since v0.53.0), and
CIBA Core §10.1.1 requires an ID token in its token response. An
approval that dropped `openid` produced a token response with an access
token and no ID token: a CIBA login with no identity.
`CompleteBackchannelAuthentication` now refuses it with
`invalid_request`, as it refuses a scope beyond the request's, and the
request stays pending for a corrected decision.

**What to change:** keep `openid` in `GrantedAuthorization.Scope` when
approving a CIBA request; narrow the other scopes as you like.

## v0.53.0

### A requested subject is enforced (server)

**Affects:** a server whose clients send `id_token_hint`, or a `claims`
parameter requesting a specific `sub` value, such as
`{"id_token":{"sub":{"value":"248289761001"}}}`, to the pushed
authorization request or the CIBA backchannel authentication endpoint.

**Why:** OIDC Core §3.1.2.2 says the server MUST NOT reply with an ID
token or access token for a different user than a requested `sub`
names (§5.5.1), and `id_token_hint` (§3.1.2.1, CIBA Core §7.1) names
the user the same way. The pushed authorization request dropped
`id_token_hint` as an unregistered parameter, CIBA passed it to the
application unverified, and a `sub` value was never read, so a request
for one user could be answered for whoever logged in. Now:

- **`id_token_hint` is verified** at both endpoints, in plain
  parameters or a request object. It must be an ID token this server
  issued: signed with one of its ID-token keys, current or `Previous`,
  under `Algorithms.IDToken`, with this server's `iss`, and an `aud`
  that includes the requesting client (and an `azp`, if present, equal
  to it). Its expiry isn't checked, as OIDC Core allows an expired one.
  An encrypted ID token isn't accepted: the client decrypts it and
  sends the signed ID token inside. Anything else is `invalid_request`,
  as is any hint under `Config.OAuthOnly`.
- **A `sub` value** in the `claims` parameter (`id_token` or
  `userinfo`) is read. One that isn't a non-empty string, a miscased
  `value` member, and a hint and `sub` value (or two `sub` values) that
  name different users are `invalid_request`.
- **The user reaches your login page** as
  `InteractionRequest.RequiredSubject` (kept by `MarshalText`) and
  `BackchannelInteractionRequest.RequiredSubject`.
- **A completion for anyone else is refused:** `CompleteAuthorization`
  answers the client with `login_required` and no code, and
  `CompleteBackchannelAuthentication` records a failed authentication,
  so the client's poll gets `access_denied`. Requests made before
  upgrading aren't checked.

**What to change:** when `RequiredSubject` isn't empty, authenticate
that user. If another user is logged in, ask them to log in as the
required one, or complete with `AuthenticationFailed` (or
`InteractionNeeded(NeedLogin, ...)` for `prompt=none`).

### CIBA requests must include `openid` (server)

**Affects:** a server with CIBA enabled (`Endpoints.BackchannelAuthentication`)
whose clients send a backchannel authentication request without the
`openid` scope, or that sets `Config.OAuthOnly` together with CIBA; and
a ping-mode CIBA client whose `client_notification_token` is longer than
1024 characters or isn't a Bearer token.

**Why:** CIBA is an OpenID Connect authentication flow, and CIBA Core
§7.1 requires the request's scope to include `openid`. A request without
it is now refused with `invalid_scope`. `OAuthOnly` refuses `openid`, so
a CIBA endpoint can no longer be configured with it, and `New` fails
naming `oauth_only`. The same section limits `client_notification_token`
to 1024 characters with RFC 6750 §2.1 Bearer syntax; a token outside
that is now `invalid_request`. The server sends this token back in an
`Authorization` header, so arbitrary characters there could reach the
client's notification request.

**What to change:** send `openid` in every CIBA request's `scope`.
Remove `OAuthOnly` from a configuration that enables CIBA, or disable
CIBA there. This library's `client` already generates valid
notification tokens; if another client sends its own, keep it to
`A-Z a-z 0-9 - . _ ~ + /`, optionally followed by `=` padding.

### FAPI 2.0's fixed limits are enforced under production (server, *production only*)

**Affects:** a server under `AssuranceProduction` whose `Config.Limits`
go outside the FAPI 2.0 Security Profile's numbers.

**Why:** FAPI 2.0 fixes a few numbers: authorization codes live at most
60 seconds (§5.3.2.1), a `request_uri`'s `expires_in` is under 600
seconds (§5.3.2.2), and JWTs with `iat`/`nbf` up to 10 seconds in the
future are accepted but not more than 60 (§5.3.2.1). Out-of-range values
used to be accepted silently, taking a production deployment out of the
profile. `New` now refuses, under `AssuranceProduction`:

- `AuthorizationCodeLifetime` over 60 seconds;
- `PushedRequestLifetime` of 600 seconds or more;
- `MaxClockSkew` under 10 or over 60 seconds;
- `MaxRequestObjectLifetime` over 60 minutes.

It reports every violation at once. `RecommendedLimits()` is within all
of them. Development assurance is unchanged.

**What to change:** start from `server.RecommendedLimits()`, or bring
the named fields within range. The most likely one is `MaxClockSkew`:
a value under 10 seconds (including zero) must now be at least 10
seconds.

### A subject ID is at most 255 printable ASCII characters (server)

**Affects:** an application that passes `NewSubjectID` a value longer
than 255 bytes, or one with non-ASCII or control characters: an email
address with an internationalized local part, say, or a display name.

**Why:** OIDC Core §2 says `sub` "MUST NOT exceed 255 ASCII characters
in length". Longer or non-ASCII values were accepted and issued in ID
tokens that relying parties may refuse. Control characters, never
needed in an identifier, are refused too.

**What to change:** use a stable identifier of your own (a database key
or opaque ID) as the subject, and return names and email addresses as
claims. `NewSubjectID` now returns an error for any other value. Grants
issued before the upgrade keep their subject; only new authentications
are checked.

## v0.52.0

### An essential `acr` request is enforced (server)

**Affects:** a server whose clients send the `claims` parameter with an
essential `acr` request for the ID token, such as
`{"id_token":{"acr":{"essential":true,"values":["urn:example:gold"]}}}`,
and whose application completes such a request with an authentication
at a different class.

**Why:** OIDC Core §5.5.1.1 says that when `acr` is requested as an
Essential Claim with a value or values, the authorization server MUST
return an `acr` matching one of them, or treat the outcome as a failed
authentication. The server kept only the requested claim names, so the
values never reached the application, and an ID token could carry a
lower `acr` than the relying party required for step-up. It now
surfaces them as `InteractionRequest.EssentialACRValues` (and
`BackchannelInteractionRequest.EssentialACRValues` for CIBA), and
refuses a completion whose `acr` isn't one of them:
`CompleteAuthorization` answers the client with `login_required` and no
code, and `CompleteBackchannelAuthentication` records a failed
authentication, so the client's poll gets `access_denied` and no
tokens. A pushed or backchannel request whose id_token `acr` entry is
malformed (not an object, or an `essential`, `value` or `values` of the
wrong type) is now `invalid_request`. A voluntary `acr` request, and
`acr_values`, remain the client's preference only. Requests made before
upgrading aren't checked.

**What to change:** when `EssentialACRValues` isn't empty, authenticate
the user at one of those classes and pass it as the `acr` of
`NewAuthenticationContext`. If you can't, complete with
`AuthenticationFailed` (or `InteractionNeeded` for `prompt=none`), as
the relying party asked for an authentication you can't provide.

### `Resolver.VerifyTrustMark` takes the subject's resolved Trust Chain (federation)

**Affects:** callers of `federation.Resolver.VerifyTrustMark`.

**Why:** a Trust Mark's accreditation (`trust_mark_issuers`) and
delegation requirement (`trust_mark_owners`) were read from whichever
Trust Anchor the mark's *issuer* happened to resolve through. With
several Trust Anchors configured on one `Resolver`, an issuer accredited
only by a lax federation then passed `RequireFederationAccreditation`
for a subject of a strict federation that never accredited it. The
issuer's chain must now end at the subject's own Trust Anchor, and the
accreditation comes from there.

**What to change:** pass the subject's `ResolvedEntity`, as `Resolve`
returned it from the same `Resolver`, instead of its Entity Identifier:

```go
subject, err := resolver.Resolve(ctx, subjectID)
// ...
for _, mark := range subject.TrustMarks {
	claims, err := resolver.VerifyTrustMark(ctx, subject, mark,
		federation.RequireFederationAccreditation)
	// ...
}
```

A `ResolvedEntity` whose `TrustAnchor` isn't one of the `Resolver`'s is
refused. A mark whose issuer is a member only of another federation
configured on the same `Resolver` is now refused even under
`AcceptAnyFederationIssuer`, since its issuer can't be trusted through
the subject's Trust Anchor. With a single Trust Anchor nothing else
changes.

### Client credentials tokens say so, and two token claims are reserved (server, resource)

**Affects:**
- a resource server that authorizes by `resource.AuthorizationContext.Subject` while its authorization server issues client credentials tokens;
- a server whose extension returns a `grant_type` or `code_grant_id` claim in tokens (`ReturnInTokenClaims`);
- a custom `resource.AccessTokenResolver` whose tokens carry a `grant_type` claim.

**Why:** a client credentials token's `sub` is the client's own
`client_id`, so a resource server couldn't tell it from an end user's
token with the same identifier (RFC 9068 §5). A client registered
automatically through OpenID Federation chooses its own `client_id`, so
it could pick one equal to a privileged user's subject. Client
credentials tokens now carry `grant_type: "client_credentials"`, and
every access token from an authorization code carries `code_grant_id`,
which lets a reused code revoke everything issued from it. The server
sets both claims itself.

**What to change:**

- Where both kinds of token reach a resource server, check
  `AuthorizationContext.SubjectKind` before authorizing by `Subject`:

  ```go
  if authz.SubjectKind != resource.SubjectEndUser {
  	return resource.NewInsufficientScopeError(authz, "this endpoint needs an end user's token")
  }
  ```

  `SubjectClient` means `Subject` is the client's own `client_id`.
- Rename any extension returning `grant_type` or `code_grant_id` in
  token claims: `server.New` now refuses one.
- A token whose `grant_type` claim is anything but `client_credentials`
  is now refused with `invalid_token`. A custom resolver must not pass
  through a `grant_type` claim of its own.

Client credentials tokens issued before the upgrade carry no
`grant_type`, so they read as `SubjectEndUser` until they expire, at
most `Limits.AccessTokenLifetime` after the upgrade.

### `HorizontallyScaled` becomes a required `Deployment` (server, resource, *production only*)

**Affects:** a server or resource server that set
`server.Config.HorizontallyScaled` or `resource.Config.HorizontallyScaled`,
and any configuration under `AssuranceProduction`.

**Why:** a forgotten `HorizontallyScaled: true` on a fleet silently
dropped the requirement that stores, and key custody, be consistent
across instances: the fleet was checked as one instance, and nothing
said so. Production now has to say which it is.

**What to change:**

- Replace the field with `Deployment`: `HorizontallyScaled: true`
  becomes `Deployment: server.DeploymentHorizontallyScaled` (or
  `resource.DeploymentHorizontallyScaled`), and `false`, or leaving it
  out, becomes `DeploymentSingleInstance`.
- *Production only:* `server.New` and `resource.NewVerifier` refuse a
  zero `Deployment` under `AssuranceProduction`, naming both values. Under
  `AssuranceDevelopment` it may stay unset.
- `serverresource.NewVerifier` takes the server's `Deployment`, as it
  took `HorizontallyScaled`.

### Extension definitions declare a `Sensitivity` (extension)

**Affects:** every `extension.Definition[T]` registered with
`extension.NewRegistry`.

**Why:** `Definition.Sensitive` was a bool whose zero value, "may be
logged", was also what forgetting it gave, so a secret parameter whose
definition left it out could reach logs and error messages.

**What to change:** replace `Sensitive: true` with
`Sensitivity: extension.Sensitive`, and set
`Sensitivity: extension.NotSensitive` on every other definition, which
used to leave the field out. `NewRegistry` refuses a definition without
one.

### A stored CIBA session is sealed (client)

**Affects:** a client that stores a `BackchannelAuthenticationSession`
with `MarshalText` and restores it with `UnmarshalText` or
`client.ParseBackchannelAuthenticationSession`.

**Why:** the stored session records whether the request asked for
`openid`, which decides whether an approval without an ID token is
refused, and which of the client's requests to poll. It was stored
without integrity protection, so anyone who could edit it could turn
that check off.

**What to change:** seal the session instead, with 32 random bytes the
application keeps secret, for the owner the request is for (a user,
account or connection ID), as `TokenSetSealer` does:

```go
sealer, err := client.NewBackchannelSessionSealer(c, [][]byte{key})
sealed, err := sealer.Seal(session, userID)          // store this, keyed by session.AuthReqID()
session, reseal, err := sealer.Open(sealed, userID)  // on any instance, for the same owner
```

A sealed session opens only for the owner it was sealed for, so one
leaked from another user's storage doesn't open under this user's.

`MarshalText`, `UnmarshalText` and `ParseBackchannelAuthenticationSession`
are removed. A session stored by v0.51 or earlier doesn't open (the
error wraps `client.ErrUnreadableBackchannelSession`): begin the
backchannel authentication again. Sessions last minutes, so draining
in-flight ones before upgrading avoids that.

### `TokenSet.Issuer` (client)

**Affects:** a client that builds a `TokenSet` by hand (rather than
getting one from the client or `TokenSetSealer.Open`) and refreshes it
with `RefreshTokens`, or seals another issuer's set.

**Why:** a set without an ID token wasn't tied to its issuer, so
refreshing it on another issuer's `Client` sent its refresh token to
that issuer's token endpoint.

**What to change:** every `TokenSet` the client returns now records
`Issuer`, and `TokenSetSealer.Open` restores it. `RefreshTokens` refuses
a set whose `Issuer` isn't this client's, and one recording no issuer
unless its ID token's `iss` is this client's issuer.
`TokenSetSealer.Seal` refuses a set from another issuer. A set you
build by hand sets `Issuer` to the issuer it came from.

### `Config.RedirectURI` is checked at `New` (client)

**Affects:** a client whose `Config.RedirectURI` isn't one a FAPI 2.0
authorization server would accept.

**Why:** an unacceptable redirect URI only failed at the server's
pushed authorization endpoint.

**What to change:** `client.New` now refuses a redirect URI that isn't
https, a loopback http URI or a private-use scheme (RFC 8252 §7.1,
§7.3), or that carries a fragment or credentials. Under
`AssuranceProduction`, a loopback redirect names the IP literal
`127.0.0.1` or `[::1]`, not `localhost` (RFC 8252 §8.3).

### `client.ErrorAuthorizationDenied` is removed (client)

**Affects:** code that compares an error's code with
`client.ErrorAuthorizationDenied`.

**Why:** no function returned it: a denial is a result, not an error.
It was deprecated in v0.50.1.

**What to change:** check the result instead: `CompletionDenied` from
`CompleteAuthorization`, `CallbackDenied` from
`HandleAuthorizationResponse`, or `BackchannelAuthenticationDenied` from
`PollBackchannelAuthentication`, each carrying the server's error `Code`
and `Description`.

### `keys.NewKeyManagerFromSigners` takes one `SignerSpec` per purpose (keys)

**Affects:** every call to `keys.NewKeyManagerFromSigners`.

**Why:** it took three parallel maps — signers, algorithms and kids,
each keyed by purpose — so a purpose present in one map and missing from
another compiled, and a kid map entry for a purpose with no signer was
silently ignored. One value per purpose can't drift that way. The
manager it returns is now a `keys.RotatingKeyManager`, so publishing an
outgoing key through a rotation's overlap window no longer needs a
KeyManager of your own.

**What to change:** pass a `[]keys.SignerSpec`, one per purpose, with
the options as before:

```go
km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
	{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: signer, KeyID: "as-key-1"},
	{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: signer, KeyID: "as-key-1"},
}, keys.DeclareCustody(keys.KeyCustody{Durable: true}))
```

- An empty `KeyID` is no longer published as an empty kid (which
  `/jwks` refused): it's derived from the key's RFC 7638 thumbprint.
  Keep setting `KeyID` if clients or resource servers already pin your
  current kid.
- To rotate, build the manager with the incoming key as `Signer` and
  the outgoing key's public half in `Previous`
  (`[]keys.PublicKeyInfo{{KeyID: "as-key-1", PublicKey: old.Public()}}`);
  both are published until you drop it from `Previous`.
- It refuses what used to fail later: the same purpose twice, a spec
  without a purpose or algorithm, a kid naming two different keys, and
  a previous key that doesn't suit the purpose's algorithm.

### An attester trust-anchor source declares its hardening (server, *production only*)

**Affects:** a server under `AssuranceProduction` with
`Config.AttestationBasedClientAuthentication`, whose
`Dependencies.AttesterTrust` is an `X5CAttesterChain` with a
`TrustAnchors` or `Anchors` source of your own.

**Why:** the anchors an attestation chain must end at decide which
attesters this server trusts. `RegisteredAttesterKeys`' key source
already had to declare `keys.KeySourceAssurance` under production, but
`X5CAttesterChain`'s anchor source didn't, so a trust list fetched
without fapihttp's SSRF and size protections passed unnoticed.

**What to change:**

- `StaticAttesterTrustAnchors` and `StaticAttesterAnchors` declare it
  already: nothing to change.
- A source of your own implements `keys.KeySourceAssurance`, declaring
  `LiveFetchHardened` only when it fetches nothing, or fetches only
  through a `fapihttp` client with no loopback exception:

  ```go
  func (l *TrustList) Capabilities() keys.KeySourceCapabilities {
  	return keys.KeySourceCapabilities{LiveFetchHardened: true}
  }
  ```

  Without it, `New` refuses the configuration, naming
  `attester_trust trust_anchors` or `attester_trust anchors`.

## v0.50.0

### `ResolveViaEndpoint` names the resolver it trusts (federation)

**Affects:** a caller of `federation.Resolver.ResolveViaEndpoint`.

**Why:** OpenID Federation 1.0 lets any Federation Entity run a resolve
endpoint, and leaves choosing a trusted resolver to the caller (§17.2.3).
`ResolveViaEndpoint` trusted a Resolve Response signed by any entity it
could resolve, so any member of the federation, a leaf included, could
sign a response about any subject, with Resolved Metadata of its
choosing (an attacker's `jwks_uri`, say), and it was accepted.

**What to change:** set `ResolveRequest.ExpectedIssuer` to the Entity
Identifier of the resolver you trust, typically the Trust Anchor
(§17.3 recommends the Trust Anchor also serve as the resolver), and point
`Endpoint` at that resolver's `federation_resolve_endpoint`:

```go
claims, err := resolver.ResolveViaEndpoint(ctx, federation.ResolveRequest{
	Endpoint:       "https://ta.example.org/resolve",
	ExpectedIssuer: "https://ta.example.org",
	Subject:        "https://op.example.org",
	TrustAnchor:    "https://ta.example.org",
})
```

A response issued by anyone else is refused, before its issuer is
resolved. An empty or invalid `ExpectedIssuer` is refused at the call.

### Registered attester keys come from their own key source (server, keys)

**Affects:** a server with `Config.AttestationBasedClientAuthentication`
whose `Dependencies.AttesterTrust` is `server.RegisteredAttesterKeys{}`,
and any `keys.ClientKeySource` that answered
`keys.AttestationVerification` requests.

**Why:** `RegisteredAttesterKeys` looked the attester's key up in
`Dependencies.ClientKeys`, by client ID. A key source that answers by
client returns the client's own keys: `keys/ephemeral` returns the
client's registered JWKS whatever the purpose, and federation automatic
registration returns the relying party's own published keys. A client
could then sign its own client attestation with its own key and pass
attestation-based client authentication without any attester vouching
for it. An attester's keys now come from a source keyed by the
attester, which client registrations never feed.

**What to change:**

- Give `RegisteredAttesterKeys` a `Keys` source holding each trusted
  attester's keys, by the issuer clients are registered with
  (`ExpectedAttesterIssuer`):

  ```go
  deps.AttesterTrust = server.RegisteredAttesterKeys{
  	Keys: keys.StaticAttesterKeys{
  		"https://attester.example.com": {
  			{KeyID: "attester-1", Algorithm: fapi.ES256, PublicKey: attesterPublicKey},
  		},
  	},
  }
  ```

  Or implement `keys.AttesterKeySource` yourself. `New` refuses a
  `RegisteredAttesterKeys` without `Keys`.
- *Production only:* the source must implement
  `keys.KeySourceAssurance`, as `ClientKeys` must. `StaticAttesterKeys`
  does.
- `keys.AttestationVerification` is removed. Delete any case for it in
  your `ClientKeySource`, and move the keys it returned into the
  attester key source.

`X5CAttesterChain` is unchanged.

### Loopback http issuers and endpoints are refused in production (client, server, *production only*)

**Affects:** a client under `Config.Assurance = AssuranceProduction`
whose issuer or any endpoint was parsed with `fapi.AllowLoopbackHTTP`
(plain http to 127.0.0.1, [::1] or localhost), or that calls a
protected resource (`ProtectedResource(...).Do`) at a loopback http URL,
and a server under production whose `Config.MTLSEndpoints` has such a
URL.

**Why:** `fapi.AllowLoopbackHTTP` exists for a local development
authorization server. `server.New` already refused it under production
for its issuer and `Config.Endpoints`, but not for the
`mtls_endpoint_aliases` it advertises to mTLS clients, and `client.New`
didn't apply the rule at all, so a production client could talk to its
authorization server over plain http.

**What to change:** use https issuers and endpoints in production, and
keep `fapi.AllowLoopbackHTTP` for development configurations. A native
app's loopback redirect URI (`Config.RedirectURI`, RFC 8252 §7.3) is
unaffected.

The same goes for `fapihttp`'s loopback exceptions (`AllowLoopbackHosts`,
`AllowLoopbackHTTP`, `AllowedLoopbackHosts`, reported by their configs'
`AllowsLoopback`): a `keys.JWKSIssuerKeySource` whose `*fapihttp.Client`
grants one no longer declares `LiveFetchHardened`, a
`backchannelhttp.Notifier` whose `Config.Transport` grants one no longer
declares `OutboundHardened`, and `server.New` refuses a
`Dependencies.FederationHTTP` with one — each under production only.
`AllowedPrivateHosts` is unaffected.

### A CIBA notifier declares how it sends (server, *production only*)

**Affects:** a server under `Config.Assurance = AssuranceProduction`
with CIBA configured (`Endpoints.BackchannelAuthentication` set) whose
`Dependencies.BackchannelNotifier` is its own type, not
`backchannelhttp.Notifier` or `server.NoBackchannelNotifications`.

**Why:** a ping notification goes to the client's registered
`client_notification_endpoint`, which under OpenID Federation automatic
registration is the relying party's own metadata. A notifier sending
through an ordinary HTTP client can be pointed at internal addresses,
follow redirects, or hang. `New` checked every other outbound extension
point under production, but couldn't see how a notifier sends.

**What to change:** use `backchannelhttp.New`, which sends through
`fapihttp`'s guarded client (with no loopback exception in its
`Config.Transport`). Or implement
`server.BackchannelNotifierAssurance` on your notifier and declare
`OutboundHardened`, which promises it sends the same way: a dialer that
refuses non-public addresses, no redirects, https, timeouts and a
bounded response read (`fapihttp.NewClient` builds such a client):

```go
func (n myNotifier) BackchannelNotifierCapabilities() server.BackchannelNotifierCapabilities {
	return server.BackchannelNotifierCapabilities{OutboundHardened: true}
}
```

`NoBackchannelNotifications` needs nothing. Development assurance is
unchanged.

### A resource server declares its assurance level (resource)

**Affects:** every `resource.NewVerifier` call. A verifier built with
`serverresource.NewVerifier` is unaffected: it takes the server's own
`Assurance` and `HorizontallyScaled`.

**Why:** the server and client refuse a production deployment built on
stores and key sources that declare no capabilities, but the resource
server accepted anything. A production resource server could check DPoP
replay against an in-memory store each instance keeps for itself, or
fetch issuer keys through an unhardened source, and nothing said so.

**What to change:**

- Set `resource.Config.Assurance`. `NewVerifier` refuses the zero value:

  ```go
  cfg := resource.Config{
  	Limits:    resource.Limits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second},
  	Assurance: resource.AssuranceProduction, // or AssuranceDevelopment with memstore and keys/ephemeral
  }
  ```

- *Production only:* `resource.AssuranceProduction` requires:
  - the issuer key source of `resource.JWTAccessTokens` to implement
    `keys.KeySourceAssurance` and declare `LiveFetchHardened`.
    `keys.JWKSIssuerKeySource` (on a `fapihttp` client without a loopback
    exception) and `keys.LocalIssuerKeys` do.
  - the `resource.OpaqueAccessTokens` store and the revocation checker
    to implement `storage.StoreAssurance` and declare `Durable`. Pass
    `resource.NoRevocation{}` to decline revocation explicitly instead.
  - `Replay`, and `Nonces` when set, to declare `Durable` and
    `AtomicConsume`.
  - `Random` to be `crypto/rand.Reader` itself when `Nonces` is set.
  - with `Config.HorizontallyScaled`, every store above to also declare
    `CrossInstanceConsistent`.
- *Production only:* an `AccessTokenResolver` of your own must
  implement `resource.AccessTokenResolverAssurance`, naming the issuer
  key source or store it relies on, as a custom
  `server.AccessTokenIssuer` does.

### `prompt=login` is enforced (server)

**Affects:** a server whose clients send `prompt=login`, and whose
application completes such an authorization with an existing session's
authentication time rather than authenticating the user again.

**Why:** OIDC Core §3.1.2.1 says `prompt=login` asks the authorization
server to "reauthenticate the End-User even if the End-User is already
authenticated", and to return `login_required` if it can't. The server
used to leave this to the application without checking. It now surfaces
the request's prompt as `InteractionRequest.Prompt`, and
`CompleteAuthorization` answers the client with `login_required`, and
no code, when the request carried `prompt=login` and the authentication
time passed to `NewAuthenticationContext` is earlier than when the
request was pushed, allowing `Limits.MaxClockSkew`. A pushed request
combining `prompt=none` with another value is now `invalid_request`.
Requests pushed before upgrading aren't checked.

**What to change:** when `InteractionRequest.Prompt.Has(server.PromptLogin)`,
authenticate the user again before calling `Authorize`, and pass the
time they actually authenticated, never an earlier session's. For
`server.PromptNone`, show nothing: authorize from an existing session
and consent, or complete with the new `server.InteractionNeeded`
result, which answers `login_required`, `consent_required`,
`account_selection_required` or `interaction_required`.

### `TolerateUserInfoSubjectEqualsClientID` is removed (client)

**Affects:** a client that set `client.Config.TolerateUserInfoSubjectEqualsClientID`.

**Why:** it worked around an authorization server defect, a UserInfo
response whose `sub` was the client's own `client_id` instead of the
end-user's subject. Accepting that meant the client could no longer
tell one user's UserInfo claims from another's for that server, the
substitution OIDC Core §5.3.2's exact `sub` match exists to catch. The
server it was added for has been fixed.

**What to change:** remove the field from your `client.Config`.
`FetchUserInfo` now always requires the UserInfo response's `sub` to
exactly match the ID token's `sub`, and refuses anything else with
`invalid_response`. If an authorization server you use still returns
its client's `client_id` as `sub`, that server needs fixing; there is
no client-side workaround.

### Records written before upgrading keep their old limits (server)

**Affects:** a server upgraded with codes, CIBA requests or refresh
tokens still outstanding, or deployed as a rolling update.

**Why:** v0.50.0 records when each code, CIBA decision, refresh token
and pushed request was issued, and checks that time against the current
`Limits` (a shortened lifetime now also shortens what was already
issued), against `prompt=login` and against the CIBA request's own
expiry. Records written before the upgrade, or by an instance still on
v0.49 during a rolling deploy, don't carry those times and are judged
only as before, by the expiry stored with them. Codes and CIBA requests
are short-lived, so this passes within minutes; a refresh token isn't
rotated, so one issued before the upgrade keeps its original lifetime
for as long as it lasts.

**What to change:** nothing, unless you shorten
`Limits.RefreshTokenLifetime` and need it to apply to refresh tokens
issued before the upgrade. Then revoke those grants with
`Server.RevokeGrant` *before* shortening it: a revocation record lasts
as long as the `Limits` in force when it's written allow, so one written
after shortening can lapse while such a token, still judged by its
original expiry, works again. Or wait until refresh tokens issued
before the upgrade have expired. `Server.RevokeToken` also works, given
the token itself.

## v0.49.0

### A custom access token issuer declares what it relies on (server, *production only*)

**Affects:** a server under `Config.Assurance = AssuranceProduction`
whose `Dependencies.AccessTokens` is its own `AccessTokenIssuer`, not
`JWTAccessTokens` or `OpaqueAccessTokens` (or a type embedding
`JWTAccessTokens`).

**Why:** under production assurance, `New` checks the custody of the
keys that sign access tokens and the capabilities of the store that
keeps opaque ones. It could only see into `JWTAccessTokens` and
`OpaqueAccessTokens` values, so a custom issuer, and a pointer
`*OpaqueAccessTokens`, skipped those checks entirely: a production
server could run on ephemeral signing keys or an in-memory token
store without being told. `New` now checks pointers too, and refuses
an issuer it can't see into.

**What to change:** implement `server.AccessTokenIssuerAssurance` on
your issuer, returning an `AccessTokenAssurance` that names what it
relies on: `SigningKeys`, the `keys.KeyManager` that signs the tokens,
and/or `Store`, where it keeps them. Those are then checked as
`JWTAccessTokens`' keys and `OpaqueAccessTokens`' store are:

```go
func (i myIssuer) AccessTokenAssurance() server.AccessTokenAssurance {
	return server.AccessTokenAssurance{SigningKeys: i.keys}
}
```

An issuer that embeds `JWTAccessTokens` needs nothing: its keys are
checked as before. Development assurance is unchanged.

## v0.48.0

### `Server.RevokeToken` returns what it revoked (server)

**Affects:** a server serving the token revocation endpoint added in
v0.47.0 (`Config.Endpoints.Revocation`).

**Why:** an application that keeps data for a grant (keyed by its
`GrantID`) had no way to learn that a client had just ended that grant
through the revocation endpoint, so it couldn't delete the data until
its own deadline. `RevokeToken` now returns a `TokenRevocationResult`:
`Revoked` reports that the call revoked a live refresh token, and
`GrantID` names its grant when it had one.

**What to change:** `RevokeToken` returns `(TokenRevocationResult,
error)` instead of `error`. A handler that doesn't need the result
discards it:

```go
_, err = srv.RevokeToken(r.Context(), req)
```

The endpoint's response is unchanged: write a 200 with an empty body on
a nil error, whatever the result says. The result is for the
application only — never put it in the response — and two concurrent
revocations of one token can both report it, so act on it
idempotently.

## v0.43.0

### Clients list the RAR types they may request (storage, server)

**Affects:** a server using Rich Authorization Requests (`Config.RAR`),
for every client that sends `authorization_details`, including clients
registered automatically through OpenID Federation.

**Why:** RFC 9396 §10 defines `authorization_details_types`, the types a
client may use. The server now enforces it per client, before any
`RARPolicy`: a requested type the client isn't registered for is
`invalid_authorization_details`. The default is the safe one — an empty
list allows no type — so every client that requests RAR must list its
types. Before, any registered type reached the policy, which had to
check the client itself.

**What to change:** set `storage.RegisteredClientConfig.AuthorizationDetailsTypes`
to the types each client may request, and
`server.Config.AutomaticRegistration.AuthorizationDetailsTypes` to the
types every automatically registered client may (`New` refuses one
`Config.RAR` doesn't register). If you build a
`federation.NewAutomaticClientRepository` yourself rather than through
`server.Config`, set `federation.AutomaticRegistrationConfig.AuthorizationDetailsTypes`
there. A `RARPolicy` that only checked
which types a client may use can then become
`server.AllowRequestedAuthorizationDetails{}`; keep your own where it
checks the details themselves. Note one difference from a policy that
dropped disallowed details: the server refuses the whole request.

The types list doesn't replace the policies:
`Dependencies.AuthorizationCodeRARPolicy`, `CIBARARPolicy` and
`ClientCredentialsRARPolicy` are still required for their grants, and a
nil one still refuses every `authorization_details` request on it.

`New` can't catch a client registered without its types: they live in
your `ClientRepository`. A client that's missing them is refused at
runtime, at PAR, CIBA or the token endpoint, with
`invalid_authorization_details`; the error's cause, for your logs, reads
`authorization_details type "…" is not registered for this client`.
`Server.CheckClientRegistration(client)` catches a registration listing a
type `Config.RAR` doesn't register (a typo, usually): call it when you
register a client, or over every client at startup. Grants made before
the upgrade aren't checked again: a refresh keeps the authorization
details the grant already holds.

### Custom `SessionStore`s persist an opaque `Record` (client)

**Affects:** a client whose `Dependencies.Sessions` is your own
`storage.SessionStore`, not `memstore`.

**Why:** the client now checks the ID token's `auth_time` against a
requested `max_age` (OIDC Core §3.1.3.7), which means remembering
`max_age` from `BeginAuthorization` to `ExchangeCode`. Rather than add
another field every store has to learn — and that one which isn't
updated would silently drop, skipping the check — `NewSession` now
carries only `State`, `ExpiresAt` and one opaque, versioned `Record`
the client owns, and `ConsumedSession` only `Record` and `ExpiresAt`,
as the server's grant records do (v0.33.0). The nonce, PKCE verifier, expected issuer, redirect URI and
response mode moved into it. A future client feature changes only the
record.

**What to change:** persist `NewSession.Record` as is and return it as
`ConsumedSession.Record`, in any column type that returns equivalent
JSON; drop the `Nonce`, `PKCEVerifier`, `ExpectedIssuer`,
`ExpectedRedirectURI` and `ExpectedResponseMode` columns.
`storage.TestSessionStoreContract` checks the round trip. A store that
returns no record fails every callback with an internal error naming
`NewSession.Record`, never silently.

An authorization in progress when you deploy — its session written by
the previous version — fails at the callback, and the user starts
again; sessions last `Limits.SessionLifetime`.

For a rolling deploy, where old and new instances share the store for a
while: add the `Record` column first, keeping the old ones, and deploy.
A callback that reaches the other version fails as above until every
instance is new. Drop the old columns once `Limits.SessionLifetime` has
passed since the last old instance stopped. Use a column type without a
small length limit (text or JSON): the record holds the nonce, PKCE
verifier, issuer and redirect URI.

### `ExchangeCode` checks `auth_time` against `max_age` (client)

**Affects:** a client that sets `BeginAuthorizationRequest.HasMaxAge`.

**Why:** OIDC Core §2 makes `auth_time` REQUIRED in the ID token when
the request carried `max_age`, and §3.1.3.7 has the client check it.
This package used to leave that to the caller.

**What to change:** nothing, unless you were relying on an
authorization server that ignores `max_age`: `ExchangeCode` (and
`CompleteAuthorization`) now fail with `invalid_response` when the ID
token has no `auth_time`, or when it's older than `MaxAge` plus
`Limits.MaxClockSkew`. Remove any check of your own, or keep it as a
stricter policy.

## v0.42.0

### `TrustedClientCAs` needs `Revocation` (server)

**Affects:** a server whose `Dependencies.ClientCertificateTrust` is
`server.TrustedClientCAs`. `NoClientCertificateChainTrust{}` is
unaffected.

**Why:** a client certificate's validity period alone can't stop a
compromised key before it expires; revocation can, and many mTLS
ecosystems require it. `TrustedClientCAs` had no way to check it, so a
revoked certificate was accepted until it expired. Its new
`Revocation` field is required, so a server built without a revocation
check says so in its own code.

`New` now also rejects a `TrustedClientCAs` with nil `Roots`: crypto/x509
falls back to the system roots for a nil pool, which trusted every
public CA to issue client certificates.

**What to change:** set `Revocation` to one of:

- `server.ClientCertificateCRLs{Lists: ...}`, which checks Certificate
  Revocation Lists your `Lists` function returns. Keep them in memory
  and refresh them before their nextUpdate; a missing or stale list
  rejects the certificate.
- your own `server.ClientCertificateRevocation`, for OCSP or another
  revocation source.
- `server.NoClientCertificateRevocationCheck{}` to keep the old
  behaviour.

If your client certificates are issued by an intermediate CA that you
put in `Roots`, move it to the new `Intermediates` pool and put its root
in `Roots` instead. A CA in `Roots` is a trust anchor, so its own
revocation is never checked. In `Intermediates`, it's part of the
verified chain and is checked against its root's CRL like the leaf.

```go
// Before
ClientCertificateTrust: server.TrustedClientCAs{Roots: pool},

// After
ClientCertificateTrust: server.TrustedClientCAs{
	Roots:      pool,
	Revocation: server.ClientCertificateCRLs{Lists: crlCache.Current},
},
```

### Client certificates are checked at `Dependencies.Clock`'s time (server)

**Affects:** a server using `server.TrustedClientCAs` with a
`Dependencies.Clock` that isn't the wall clock, such as a fixed clock
in tests.

**Why:** a client certificate's validity period was checked against
the wall clock, while everything else (tokens, assertions, attester
certificates) uses `Dependencies.Clock`. A test with a fixed clock now
needs client certificates valid at that clock's time.

### An mTLS-bound token without a certificate is invalid_token (resource)

**Affects:** anything that checks the status or error code
`resource.Verifier` returns for a `Bearer` request arriving without a TLS
client certificate.

**Why:** RFC 8705 §3 has a protected resource reject an access token
whose certificate doesn't match the one presented "using an HTTP 401
status code and the "invalid_token" error code", and no certificate
matches none. Such a request was answered 400 `invalid_request`, before
the token was even looked at. Nothing is missing from the HTTP request
itself: the certificate belongs to the connection. The usual cause is a
client calling the resource's plain host rather than its mTLS host, or
a TLS stack that didn't send its certificate.

**What to change:** expect 401 with `WWW-Authenticate: Bearer
error="invalid_token"` instead. The token is now resolved first, so an
invalid or expired token without a certificate gets the same answer. A
`DPoP` request without a `DPoP` header is unchanged: still 400
`invalid_request`.

### `max_age` is enforced (server)

**Affects:** a server whose clients send `max_age`, and whose
application completes an authorization with an earlier authentication,
from a single sign-on session for example, rather than authenticating
the user again.

**Why:** OIDC Core §3.1.2.1 says that when more than `max_age` seconds
have passed since the user last actively authenticated, "the OP MUST
attempt to actively re-authenticate the End-User". The server used to
ignore `max_age`. It now validates it at the pushed authorization
request (a value that isn't a whole number of seconds from 0 to 100
years is `invalid_request`), surfaces it as
`InteractionRequest.MaxAge`/`HasMaxAge`, and has `CompleteAuthorization`
answer the client with `login_required` when the authentication time
passed to `NewAuthenticationContext` is older than that, allowing
`Limits.MaxClockSkew`.

**What to change:** when `InteractionRequest.HasMaxAge` is set and your
user's last authentication is older than `MaxAge`, authenticate them
again before calling `Authorize`, and pass the time they actually
authenticated, never `time.Now()` for an existing session. A `max_age`
of 0 asks for a fresh authentication every time. `InteractionRequest.ACRValues` now carries
the client's `acr_values` too, for deciding how strongly to
authenticate. It's a request, not a requirement.

## v0.41.0

### An invalid DPoP proof is invalid_dpop_proof

**Affects:** anything that checks the error codes of `server` (the PAR,
token and backchannel authentication endpoints) or `resource.Verifier`.

**Why:** RFC 9449 gives an invalid DPoP proof its own error code,
`invalid_dpop_proof`: at the authorization server "If the DPoP proof is
invalid, the authorization server issues an error response ... with
invalid_dpop_proof" (§5), and at a protected resource for a proof
"deemed invalid based on the criteria of Section 4.3" (§7.1). A proof
that fails verification, is replayed, or isn't the only DPoP header was
reported as `invalid_request` by `server` and `invalid_token` (or, for
more than one DPoP header, 400 `invalid_request`) by `resource`. They're
now `server.ErrorInvalidDPoPProof` (HTTP 400) and
`resource.ErrorInvalidDPoPProof` (HTTP 401, in a `DPoP` challenge). A
request with no proof at all is still `invalid_request`.

### A resource request without credentials gets 401, not 400

**Affects:** anyone using `resource.Verifier`, and anything that checks
its errors' status codes or error codes.

**Why:** RFC 6750 §3.1 answers a request that "lacks any authentication
information (e.g., the client was unaware that authentication is
necessary or attempted using an unsupported authentication method)"
with 401 and a challenge carrying no error code; RFC 9449 §7.2 says the
same for a resource server accepting both DPoP and Bearer. `Verify`
answered it with 400 `invalid_request`. It now returns a
`*resource.Error` with an empty `Code()` and status 401, for a missing
Authorization header and for a scheme other than DPoP or Bearer.
`WriteJSON`/`WriteError` send it as `WWW-Authenticate: Bearer, DPoP
algs="ES256 PS256 EdDSA"` with no body. A header with a supported
scheme but no token is still 400 `invalid_request`.

Errors for a request that used the DPoP scheme are now sent in a `DPoP`
challenge, with `algs`, rather than a `Bearer` one (RFC 9449 §7.2).

If you pass `Verify`'s errors to `WriteJSON` or `WriteError`, there's
nothing to change. If you build the response yourself, send no error
code when `Code()` is empty, and use the challenge `WriteJSON` would.

### Entity Identifiers with a query or userinfo are rejected

**Affects:** anyone resolving Trust Chains, registering federation
clients automatically, or passing an Entity Identifier to
`federation.ValidEntityID` or `NewSelfIssuer`.

**Why:** OpenID Federation 1.0 §1.2 defines an Entity Identifier as an
https URL with a host and optionally a port and path, which "MUST NOT
contain query parameter or fragment components". Only a non-empty
fragment was rejected: a query, an empty `?` or `#`, and userinfo
(`https://user@host`) were accepted, and the query and userinfo were
carried into the Entity Configuration fetch. All are now rejected.

Entity Identifiers of the form the specification allows are
unaffected.

### Federation metadata member names are case-sensitive

**Affects:** anyone using `federation.AutomaticClientRepository`,
resolving Trust Chains, or calling `client.DiscoverViaFederation`.

**Why:** OpenID Federation metadata policy applies to parameters by
their exact names, but relying-party and `federation_entity` metadata
were decoded with Go's case-insensitive field matching. An RP could
publish `Token_Endpoint_Auth_Method` instead of
`token_endpoint_auth_method`, escape a superior's policy on that
parameter, and still have its value registered. Metadata with a member
name matching a known parameter only in a different case is now
rejected, as are Entity Statement `jwks` keys whose `kid` is spelled
that way.

Metadata using the specifications' exact parameter names is unaffected.
A federation member publishing case-variant names no longer registers
or resolves; it must correct its metadata.

### Entity Statements need a `kid`, unique key IDs, and no `crit`

**Affects:** anyone resolving Trust Chains, and anyone signing Entity
Statements with `internal/federation`-backed issuers (`SelfIssuer`,
`SubordinateIssuer`, `server.Server.EntityConfiguration`).

**Why:** OpenID Federation 1.0 §3.2 requires an Entity Statement's
header `kid` to be a non-empty string naming a key of its issuer, and
§3.1.1 requires every key in its `jwks` to have a unique `kid`. A
statement without a `kid` was verified against every key of the right
algorithm instead. And a statement whose `crit` claim marked an
extension claim critical was accepted, although §3.2 requires rejecting
one the implementation doesn't understand. All three are now rejected.

Issuers already set `kid` from their `KeyID`; `jwks` passed to them must
give every key a unique `kid` (`keys.PublicJWKS` does). A federation
member publishing statements without `kid`, with duplicate or missing
key IDs, or with `crit`, no longer resolves.

### Trust Chain resolution tries every authority hint

**Affects:** anyone resolving Trust Chains for entities that list more
than one authority hint.

**Why:** `Resolver` followed only the first authority hint whose Entity
Configuration verified, so an entity whose first superior led nowhere
trusted failed to resolve even when another hint reached a configured
Trust Anchor (OpenID Federation 1.0 §10.1 builds chains through every
hint). It now tries each hint, backtracking from dead ends, with a
configured Trust Anchor tried first — which also means an entity listing
both an Intermediate and a configured Trust Anchor now resolves through
the Trust Anchor directly (§10.3's shorter chain), so the Intermediate's
metadata policy no longer applies to it. The search is bounded by
`MaxPathLength × MaxAuthorityHints` superiors in total, and each Entity
Statement is fetched at most once per resolution.

Nothing changes for an entity with one authority hint per level.

### A superior's `metadata` for its subordinate now applies

**Affects:** anyone resolving Trust Chains in a federation where an
Intermediate or Trust Anchor puts a `metadata` claim in a Subordinate
Statement.

**Why:** OpenID Federation 1.0 §3.1.1 lets an Immediate Superior set
metadata values for its subordinate, overriding the subordinate's own,
and §6.1.4.2 applies them before any metadata policy. `Resolver`
ignored them, so `ResolvedEntity.Metadata` carried the subordinate's
self-declared values instead of its superior's. Resolved metadata now
reflects them — only for Entity Types the subordinate itself declares,
and only for the statement's own subject. `SubordinateStatementParams`
gains `Metadata`, so a FAPIgo Intermediate or Trust Anchor can set them.

Nothing changes where no superior uses the claim.

### Metadata policies that combine operators the spec disallows now fail

**Affects:** relying parties and OPs resolving Trust Chains
(`federation.Resolver`, automatic registration), when some statement in
the chain uses a metadata policy with a disallowed operator combination.

**Why:** OpenID Federation 1.0 §6.1.3 fixes which policy operators may
appear together for one metadata parameter, and how their values must
relate (e.g. `add`'s values must be among `value`'s). Only one rule was
enforced, so a statement lower in a chain could loosen what a superior
fixed: an Intermediate's `add` extended a Trust Anchor's `value`, and its
`default` restored a parameter the Trust Anchor had removed with
`value: null`. Every rule is now enforced, for each statement's own
policy and for every merge, and a violation is a policy error that fails
the resolution, as §6.1.4 requires.

Nothing changes for a federation whose policies are valid. If a Trust
Chain that used to resolve now fails with a `policy error`, the error
names the entity type, parameter and rule; the federation's policy needs
correcting — don't work around it.


## v0.40.0

### `fapihttp`'s loopback settings: literal hosts only, split from http

**Affects:** `fapihttp.Config` and `fapihttp.TransportConfig` users that
set `AllowLoopbackHTTP` (development setups fetching from a local
issuer, wallet or test suite).

**Why:** `AllowLoopbackHTTP` lifted the loopback SSRF block for https
as well as http, and for any hostname that *resolved* to a loopback
address, not just literal loopback hosts. A development server with it
set could be made to fetch this machine's own services through any DNS
name an attacker points at 127.0.0.1. And a setup that only needed https
to a local server had to enable a flag named for plain http.

Loopback is now reachable only from:

- **`AllowLoopbackHosts`** (new): https to literal loopback hosts —
  `localhost`, names under `.localhost` (RFC 6761), 127.0.0.0/8 and
  `::1`.
- **`AllowLoopbackHTTP`**: the same hosts, plus plain http.
- **`AllowedLoopbackHosts`** (new): exact hostnames allowed to resolve to
  loopback, e.g. a local test suite with public DNS pointing at
  127.0.0.1.

```go
fapihttp.Config{
	// ...
	AllowLoopbackHosts: true, // https://localhost, https://*.localhost, https://127.0.0.1
	// AllowLoopbackHTTP: true, // only if something is served over plain http
	AllowedLoopbackHosts: []string{"suite.example.test"}, // a name that resolves to 127.0.0.1
}
```

If you only fetch from `localhost`, `*.localhost` or a loopback IP over
https, switch `AllowLoopbackHTTP` to `AllowLoopbackHosts`. If you fetch
from a *name* that resolves to loopback (it now fails with
`ErrSSRFBlocked`), list it in `AllowedLoopbackHosts`. Set the same
fields on `TransportConfig` if you use `NewClient`.

### Custom `SessionStore`s must return `ExpectedIssuer`

**Affects:** relying parties using `client` with their own
`storage.SessionStore` (not `memstore`).

**Why:** completing a callback now checks the consumed session's
`ExpectedIssuer` against the completing client's issuer, so a callback
routed to the wrong client (one client per issuer over a shared store)
can't finish another issuer's flow. Nothing read that field before, so
a store that never persisted it now fails every sign-in with "session
was begun by a client for a different issuer".

Stores that pass `storage.TestSessionStoreContract` already round-trip it.
Otherwise, persist `NewSession.ExpectedIssuer` and return it as
`ConsumedSession.ExpectedIssuer`.

## v0.39.0

### `federation.Limits.MaxAuthorityHints` is required

**Affects:** every `federation.NewResolver` caller, and servers setting
`server.Config.AutomaticRegistration` (its new `MaxAuthorityHints`
field).

**Why:** automatic registration resolves an unknown `client_id`'s Trust
Chain before the request can be authenticated, and the resolver fetched
every superior an Entity Configuration listed in `authority_hints`. One
Entity Configuration listing thousands of hints could turn a single
unauthenticated request into thousands of outbound fetches.

```go
federation.Limits{
	MaxPathLength:        5,
	MaxAuthorityHints:    5, // an entity listing more is rejected
	MaxStatementLifetime: 24 * time.Hour,
	MaxClockSkew:         30 * time.Second,
}
```

An Entity Configuration listing more hints than the limit now fails
resolution. Real ones list one, or a handful for an entity in several
federations. Concurrent automatic-registration requests for the same
`client_id` now also share one resolution. Rate-limit PAR per client
address in front of the server too: each distinct unknown `client_id`
still costs one resolution.

### `backchannelhttp.New` builds its own guarded client

**Affects:** CIBA ping deployments using `backchannelhttp`.

**Why:** a client's notification endpoint can come from an OpenID
Federation relying party's own metadata under automatic registration,
and `New` accepted any HTTP client. Passing a plain `http.Client` made
every notification a server-side request forgery that could reach
internal hosts and follow redirects.

```go
notifier, err := backchannelhttp.New(backchannelhttp.Config{
	Timeout: 5 * time.Second,
	Transport: fapihttp.TransportConfig{
		DialTimeout:         5 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	},
})
```

`New` no longer takes a client: it builds one with
`fapihttp.NewClient(cfg.Transport)`, which blocks loopback, private and
link-local addresses at connect time and never follows a redirect. Use
`Transport.AllowedPrivateHosts` for a notification endpoint that really
is on a private network.

### Identity claims need the user's approval (server)

**Affects:** servers with `Dependencies.IdentityClaims` configured, whose
clients request identity claims with the OIDC `claims` parameter.

**Why:** requested claim names went straight to the claims source, with
no scope check, no consent step and no client context, so any
registered client could obtain any identity attribute the source holds.

Show `InteractionRequest.RequestedClaims` (or
`BackchannelInteractionRequest.RequestedClaims`) on the consent screen,
and pass the names the user approves:

```go
server.GrantedAuthorization{
	Scope:                  approvedScope,
	ApprovedIdentityClaims: approvedClaims, // a subset of RequestedClaims.Names()
}
```

Only claims both requested and approved are resolved, for the ID token
or UserInfo wherever each was requested. Leaving the field nil releases
none, and approving a claim that wasn't requested fails
`CompleteAuthorization`/`CompleteBackchannelAuthentication`.

### Extensions can't return values under standard claim names (server)

**Affects:** servers whose `Config.Extensions` registers a definition
with `ReturnInTokenClaims` under a name the server or the resource owner
supplies: a claim the server sets itself (`sub`, `acr`, `cnf`,
`authorization_details`, ...) or an OIDC Core §5.1 identity claim
(`email`, `name`, `phone_number`, ...). `server.New` now rejects it.

**Why:** the value is the client's own, copied into the token. Under a
name like `email`, a relying party would read a client-supplied value
as the user's identity claim — for example when the user didn't approve
releasing their real email.

Rename the extension, or drop `ReturnInTokenClaims` if the value only
needs to reach the interaction step (`InteractionRequest.Extensions`).

### `Resolver.VerifyTrustMark` takes an accreditation policy (federation)

**Affects:** callers of `federation.Resolver.VerifyTrustMark`.

**Why:** a verified Trust Mark only proved its issuer was some member of
the federation. Any member, including the entity the mark is about,
could issue itself a mark of any type and have it verify.

```go
claims, err := resolver.VerifyTrustMark(ctx, subjectID, mark,
	federation.RequireFederationAccreditation) // or AcceptAnyFederationIssuer
```

`RequireFederationAccreditation` accepts a mark only when the Trust
Anchor's `trust_mark_issuers` lists its type and names its issuer (or
leaves that type's list empty, meaning anyone may issue it).
`AcceptAnyFederationIssuer` keeps the previous behaviour for marks
accredited out of band; check `claims.Issuer` yourself then. A Trust
Anchor built with `SelfIssuer` publishes the claim through
`SelfIssueConfig.TrustMarkIssuers`. Trust Marks without a `kid` header
are now rejected.

## v0.38.0

### `Dependencies.Random` must be `crypto/rand.Reader` (production only)

**Affects:** `server.New` and `client.New` under `AssuranceProduction`
with any other `Random`, including a wrapper around `crypto/rand.Reader`.

**Why:** codes, tokens, `state`, `nonce`, PKCE verifiers and every `jti`
are only as unguessable as this reader, and an `io.Reader` can't declare
that it is a CSPRNG.

```go
deps.Random = rand.Reader // crypto/rand
```

`resource.Dependencies.Random` is unchanged.

### JOSE and metadata member names are case-sensitive

**Affects:** nobody talking to a conforming peer. A JWS or JWE header,
JWK, JWK Set, DPoP proof, client assertion, client attestation, access
token `cnf` claim or AS metadata document whose member names only
case-fold to a known name (`"ALG"` for `"alg"`) is now rejected instead
of being read as that member. No code change is needed.

### Scope errors are `invalid_scope` (server)

**Affects:** anything matching on the error code. A pushed
authorization request or CIBA backchannel authentication request naming
a scope the client isn't allowed (or `openid` under `Config.OAuthOnly`)
now gets `invalid_scope` instead of `invalid_request`, as RFC 6749 and
CIBA Core §13 define. A missing or non-string scope is still
`invalid_request`.

### Server error text is character-checked (client)

**Affects:** callers reading server-supplied error text. `error`,
`error_description` and `error_uri` values outside RFC 6749 §5.2's
character set are now dropped from `Error.PublicDescription`,
`CallbackDenied.Description` and `BackchannelAuthenticationDenied.Description`,
and an authorization error redirect whose `error` code is malformed is
rejected as `invalid_response` rather than returned as `CallbackDenied`.
Well-formed responses are unaffected. `Error.ServerResponse()` is new in
this release and exposes the code, description, URI and HTTP status.

## v0.37.0

### `AuthorizationCallback.Session` is required (client)

**Affects:** every client using the browser flow
(`HandleAuthorizationResponse` or `CompleteAuthorization`).

**Why:** a callback's `state` only identifies a session, and anyone can
deliver a callback URL to someone else's browser. Binding the callback to
the browser that started the flow stops login CSRF (RFC 9700 §4.7).

Store the handle with the user agent when you redirect, and pass it back
at the callback:

*Superseded:* keep the handle in `client/sessioncookie`'s sealed cookie, not the plain cookie below (see `client.SessionHandle`).

```go
// Starting the flow.
session, err := rp.BeginAuthorization(ctx, req)
if err != nil { /* ... */ }
http.SetCookie(w, &http.Cookie{
	Name:     "fapi_session",
	Value:    session.Handle().String(),
	HttpOnly: true,
	Secure:   true,
	SameSite: http.SameSiteLaxMode, // Lax, so the cookie survives the AS's top-level redirect back
})
http.Redirect(w, r, session.URL().String(), http.StatusFound)

// At the redirect URI.
cookie, err := r.Cookie("fapi_session")
if err != nil { /* reject: no session for this browser */ }
handle, err := client.ParseSessionHandle(cookie.Value)
if err != nil { /* reject */ }
result, err := rp.CompleteAuthorization(ctx, client.AuthorizationCallback{
	RawQuery: r.URL.RawQuery,
	Session:  handle,
})
```

A callback whose `Session` doesn't match its `state` is rejected before
the session is consumed. Tests using `fapitest.RunAuthorizationCodeFlowWithCallback`
now pass the session handle as its second argument.

### Signing and decryption keys must declare custody (production only)

**Affects:** `server.Dependencies.Keys`, `JWTAccessTokens.Keys`,
`client.Dependencies.Keys` and `client.Dependencies.Decryption` under
`AssuranceProduction`.

Declare how the keys are held when you build the key manager or
decrypter:

```go
km, err := keys.NewKeyManagerFromSigners(signers, algorithms, kids,
	keys.DeclareCustody(keys.KeyCustody{
		Durable:                 true, // keys survive a restart (KMS, HSM, or your own durable storage)
		CrossInstanceConsistent: true, // every instance uses the same keys (needed with HorizontallyScaled)
	}))
```

`keys.NewDecrypter` and `keys.NewSingleKeyDecrypter` take the same
option. A custom `KeyManager` or `Decrypter` implements
`keys.KeyCustodyAssurance` instead. `keys/ephemeral` never declares
custody and is rejected in production.

## v0.36.0

### `X5CAttesterChain.IssuerBinding` is required (server)

**Affects:** servers using `X5CAttesterChain` for attestation-based
client authentication.

**Why:** a client attestation's `iss` is chosen by the attester. Without a
binding, any attester certified under a shared trust anchor could
authenticate as another attester's clients.

```go
deps.AttesterTrust = server.X5CAttesterChain{
	TrustAnchors:  server.StaticAttesterTrustAnchors{Roots: pool},
	IssuerBinding: server.AttesterIssuerInCertificate,
}
```

- `AttesterIssuerInCertificate`: the signing certificate carries a URI
  SAN exactly equal to the client's `ExpectedAttesterIssuer`. Use this
  whenever anchors are shared between attesters.
- `AttesterIssuerByTrustAnchors`: your `AttesterTrustAnchors` returns
  anchors belonging to each client's attester alone, so the chain itself
  identifies the attester.

## v0.34.0

### `Dependencies.AttesterTrust` is required with attestation auth (server)

**Affects:** servers with `Config.AttestationBasedClientAuthentication`
set.

- To keep the previous behavior (attester key looked up by `kid` in
  `ClientKeys`), pass `server.RegisteredAttesterKeys{}`.
- To verify the attestation's `x5c` certificate chain (HAIP 1.0 §4.4.1),
  pass `server.X5CAttesterChain` with trust anchors and, from v0.36.0,
  an `IssuerBinding` (see above).

## v0.33.0

### `Limits.MaxIDTokenClaimsBytes` is required (server)

**Affects:** servers building `Limits` by hand, unless `Config.OAuthOnly`
is set. `server.RecommendedLimits()` already sets it to 4096.

### Stores persist an opaque `Request` or `Grant` value (storage)

**Affects:** custom `TransactionStore`, `GrantStore` and
`BackchannelAuthenticationStore` implementations. `memstore` is already
updated.

- Replace the removed per-field columns with the single `Request` or
  `Grant` value, and persist and return it unmodified. The server owns
  its format, so future fields never touch your schema.
- Run `storage.TestTransactionStoreContract`, `TestGrantStoreContract`
  and `TestBackchannelAuthenticationStoreContract` against your store.
- Records written by an earlier version can't be read after upgrading.
  Pushed requests, authorization codes and CIBA requests are
  short-lived. Refresh tokens are not, so clients will need to
  re-authorize once.

## v0.31.0

### `AuthorizationResponseIssPolicy` is required (client)

**Affects:** every client. `Config.RequireAuthorizationResponseIss`
(bool) is replaced by `Config.AuthorizationResponseIssPolicy`, with no
default:

- `client.RequireAuthorizationResponseIss` matches the former `true`.
- `client.TolerateAbsentAuthorizationResponseIss` matches the former
  `false` or unset.

### Key sources must declare `KeySourceAssurance` (production only)

This one wasn't flagged as breaking in the v0.31.0 changelog.

**Affects:** `server.Dependencies.ClientKeys`, `ClientEncryptionKeys`
and `client.Dependencies.IssuerKeys` under `AssuranceProduction`. A
custom key source implements `keys.KeySourceAssurance` and declares
`LiveFetchHardened`: every live fetch goes through `fapihttp`, or there
is no live fetch at all. `keys.JWKSIssuerKeySource` and
`keys.NewLocalIssuerKeys` already declare it.

## v0.30.0

### `ClientCertificateTrust` replaces `MTLSClientCAs` (server)

**Affects:** every server. `Dependencies.MTLSClientCAs` is renamed to
`Dependencies.ClientCertificateTrust` and is now required:

- `server.TrustedClientCAs{Roots: pool}` if you previously set
  `MTLSClientCAs` (this package verifies the chain).
- `server.NoClientCertificateChainTrust{}` if you left it unset and
  verify client certificate chains yourself (for example, at a
  TLS-terminating proxy).
