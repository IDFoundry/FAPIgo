# OpenID Federation in Go

[OpenID Federation 1.0] lets parties that have never met trust each other
through a shared authority. Each entity publishes a signed Entity
Configuration about itself; superiors (Intermediates, and at the top a
Trust Anchor) publish signed Subordinate Statements about the entities
they vouch for, with metadata policy those entities must follow. To
trust a peer, you walk its Trust Chain up to a Trust Anchor you already
trust and apply every policy on the way.

The payoff for OAuth is that a client needs no registration step: with
automatic registration (§12.1), it presents its own Entity Identifier as
its `client_id`, and the authorization server resolves its chain and
takes its registration from the resolved metadata.

## Authorization server: publish, and accept federated clients

```go
cfg := server.Config{
	// Issuer, Endpoints, Profile, Algorithms, Limits, Subjects ...
	Federation: server.FederationConfig{
		EntityID:       "https://id.example.com",
		AuthorityHints: []string{"https://federation.example.org"},
		Lifetime:       24 * time.Hour,
		Algorithm:      fapi.ES256, // a keys.FederationEntitySigning key in Dependencies.Keys
	},
	AutomaticRegistration: server.AutomaticRegistrationConfig{
		TrustAnchors:         []federation.TrustAnchor{anchor},
		AllowedScopes:        []string{"openid"},
		MaxPathLength:        4,
		MaxAuthorityHints:    5,
		MaxStatementLifetime: 48 * time.Hour,
		MaxClockSkew:         30 * time.Second,
		MaxCacheAge:          10 * time.Minute,
	},
}
```

Serve your Entity Configuration at `federation.WellKnownPath`. You build
the metadata, typically your server's own `Metadata` as
`openid_provider`, plus `federation_entity`, and the server signs it:

```go
token, err := srv.EntityConfiguration(ctx, federation.EntityConfigurationParams{
	Metadata: map[string]json.RawMessage{
		"openid_provider":   providerMetadata,
		"federation_entity": entityMetadata,
	},
	TrustMarks: trustMarks, // the Trust Marks issued about you, if any
})
// ...
federation.WriteEntityStatement(w, token)
```

With `AutomaticRegistration.TrustAnchors` set, an unknown `client_id`
that is an `https` Entity Identifier of at most 2 KiB is resolved through
its Trust Chain, and its `openid_relying_party` metadata becomes its
registration.
Outbound fetches go through `Dependencies.FederationHTTP`, which `New`
requires once trust anchors are set: build it with `fapihttp.NewFetcher` over
`fapihttp.NewHTTPClient`'s client, since the Entity Identifiers it fetches
come from Relying Parties. Under `AssuranceProduction` `New` refuses one
that isn't `HardenedForProduction`. `New` (and `federation.NewResolver`)
also refuses a Trust Anchor whose `EntityID` isn't a valid Entity
Identifier, or is on a loopback host when the fetcher is
`HardenedForProduction`, since that never fetches from one. The
fetcher's `fapihttp.FetcherConfig.RequestTimeout` bounds each fetch, and
`AutomaticRegistration.MaxResolutionDuration` (30 seconds by default) a
client's whole resolution: see
[What's checked for you](#whats-checked-for-you). Statically registered
clients always take priority.

An automatically registered Relying Party gets no registration
response, so it can't be told which algorithms it was given. Its
metadata can list what it supports instead, as OpenID Connect RP
Metadata Choices 1.0 describes, and the server chooses from that list.
The server registers one algorithm each for ID tokens, JARM responses
(under `ProfileFAPISecurityWithMessageSigning`), UserInfo responses and
request objects. Each comes from the matching `Algorithms` set, in that
set's order:

| Purpose | Singular parameter | List parameter |
|---|---|---|
| ID token | `id_token_signed_response_alg` | `id_token_signing_alg_values_supported` |
| JARM response | `authorization_signed_response_alg` | `authorization_signing_alg_values_supported` |
| UserInfo response | `userinfo_signed_response_alg` | `userinfo_signing_alg_values_supported` |
| Request object | `request_object_signing_alg` | `request_object_signing_alg_values_supported` |

1. If the Relying Party names both parameters, the singular value must
   be in the list. Otherwise it fails to register.
2. It gets the singular value if the server's set has it and the
   algorithm is permitted.
3. Otherwise it gets the first algorithm in the server's set that its
   list names and that is permitted. A preference the server can't
   honour isn't an error when the list has an alternative.
4. If it names neither parameter, it gets the first permitted algorithm
   in the server's set for ID tokens and JARM responses, which are
   always signed. It gets none for UserInfo responses (they stay
   unsigned) and none for request objects (it can't send them).
5. Otherwise it fails to register. It's never given an algorithm it
   didn't list.

An algorithm is permitted when a superior's metadata policy on the
singular parameter allows it, so does the policy on the list parameter,
and so does `AutomaticRegistration.EntityRequirements` if you've set it.
A policy operator such as `one_of` or `subset_of` acts only on a
parameter the Relying Party's metadata has, but here each bounds the
choice however it's made. A policy on the singular parameter also
bounds a choice made from the list or from your set, so it applies even
when the Relying Party leaves the singular parameter out. A `subset_of`
or `one_of` on the list also bounds the singular value and a choice
from your set, so it applies even when the Relying Party leaves the
list out: a Relying Party naming only `id_token_signed_response_alg`
PS256 under a `subset_of` of ES256 on
`id_token_signing_alg_values_supported` fails to register, as it would
if it listed PS256 beside it. Because the Relying Party never learns
which request object algorithm it was given, one listing several should
also name its preference in `request_object_signing_alg`. RP Metadata
Choices §4 recommends the same.

Client assertions are bounded by your `Algorithms.ClientAssertion` the
same way, but a Relying Party may sign them with several algorithms
rather than one. If it names `token_endpoint_auth_signing_alg`, it
signs with that algorithm alone, which must be in your set and
permitted. If it isn't, it's never given another: `private_key_jwt`
isn't usable, so the Relying Party fails to register, unless that was one
of several methods in its `token_endpoint_auth_methods_supported` and
another is usable. If it names only
`token_endpoint_auth_signing_alg_values_supported`, it may sign with
every algorithm in that list that your set has and that is permitted,
and it fails to register when there's none. If it names neither, it
may sign with every permitted algorithm in your set. A superior's policy
on `token_endpoint_auth_method` or `token_endpoint_auth_methods_supported`
bounds the client authentication methods registered the same way,
whichever of the two parameters names them.

`EntityRequirements` holds individual Relying Parties to the
algorithms you choose, by Entity Identifier, across every
registration:

```go
cfg.AutomaticRegistration.EntityRequirements = func(ctx context.Context, entityID string) (federation.EntityRequirements, error) {
	req, err := requirements.Get(ctx, entityID) // your own store
	if errors.Is(err, errNotFound) {
		return federation.EntityRequirements{}, nil // no requirement
	}
	if err != nil {
		return federation.EntityRequirements{}, fmt.Errorf("%w: %v", storage.ErrStoreUnavailable, err)
	}
	return federation.EntityRequirements{IDToken: req.IDTokenAlgorithms}, nil
}
```

A non-empty set narrows that purpose's choice, and the Relying Party's
metadata can't widen it. If the Relying Party later lists ES256 again,
a requirement of PS256 still applies. If it stops listing PS256, it
fails to register rather than falling back to ES256. An error fails the
registration. If the error wraps `storage.ErrStoreUnavailable`, the
client gets `server_error` instead of `invalid_client`. Like every
registration failure, it's remembered for `FailureCacheAge`.
`AutomaticRegistration.OnRegistered` receives, for each registration,
what the Relying Party advertised and what it was registered with. That
shows which algorithms your federation's Relying Parties are ready for
before you require one. It never changes a requirement itself.
[federated-union](../../examples/federated-union/README.md) holds one
service to ES512 ID tokens this way, and shows every registration in its
console.

What a client may do beyond the authorization code flow is your grant,
never its own metadata's: `AllowedScopes`, `AuthorizationDetailsTypes`,
`AllowsClientCredentialsGrant`, `AllowsCIBA` and
`AllowedClientAuthMethods`. The federation can narrow those grants but
never widen them: when the Relying Party's resolved metadata (after every
superior's metadata policy) has `scope`, it gets only the `AllowedScopes`
that also lists; and when it has `authorization_details_types`, only the
`AuthorizationDetailsTypes` that lists. A superior's `subset_of`, `one_of`
or `value` on `authorization_details_types` withholds the types it leaves
out even from a Relying Party that leaves the parameter out of its
metadata, which the policy's operators leave absent (a `one_of`'s options
permit the types they list between them); so does a `subset_of`, `one_of`
or `value` on `scope` for the scopes it leaves out. A `value` of `null`
removes the parameter rather than restricting it: a Relying Party whose
`authorization_details_types` a superior's `"value": null` removes reads
as having left it out, and gets every `AuthorizationDetailsTypes` entry no
other operator withholds, however few it listed. A Trust Anchor meaning to
restrict the types uses `subset_of` or `one_of` instead.

`client_credentials` and CIBA go only to a Relying Party whose resolved
`grant_types` lists them (`client_credentials`,
`urn:openid:params:grant-type:ciba`), so a superior's `subset_of` or
`value` on `grant_types` withholds what it leaves out. A Relying Party
leaving `grant_types` out gets neither, whatever you enable: Dynamic
Client Registration's default for an omitted `grant_types` is
`authorization_code` alone. Refresh tokens don't depend on
`grant_types`: like any client, such a Relying Party gets one when its
granted scope includes `offline_access`, which needs `AllowedScopes`,
and the Relying Party's resolved `scope` if it has one, to include it.
Registered again without it, the Relying Party can't refresh the grants
that included it until it is allowed `offline_access` again. A
Relying Party registering for CIBA must also name its
`backchannel_token_delivery_mode` (CIBA Core §4): `poll`, or `ping` with
a `backchannel_client_notification_endpoint`. With `AllowsCIBA` on, one
whose resolved `grant_types` lists the CIBA grant and that names its
`backchannel_authentication_request_signing_alg` but no delivery mode
fails to register. To hold a branch of the federation to the
authorization code flow whatever its Relying Parties list, have its
superior publish a `grant_types` policy, such as a `subset_of` of
`authorization_code` and `refresh_token`.

A Relying Party asking for encrypted ID tokens
(`id_token_encrypted_response_alg` and `id_token_encrypted_response_enc`)
or UserInfo responses (`userinfo_encrypted_response_alg` and
`userinfo_encrypted_response_enc`) is registered only when your
`Algorithms.IDTokenEncryptionKeyManagement` and
`IDTokenEncryptionContentEncryption` (or their UserInfo counterparts)
hold both of its algorithms. Otherwise it fails to register, as a
`subject_type` you don't issue does: the server never sends an
unencrypted response in place of the encrypted one it asked for, so it
would register only to fail at its first token request, once its end
user had signed in. With no encryption sets configured,
every Relying Party asking for encryption is refused this way.

The server encrypts to a key in the Relying Party's own resolved
metadata: the JWK Set of its `jwks`, or the one its `jwks_uri` served
when it registered, the same set its signatures are verified with. `New`
puts automatic registration in front of
`Dependencies.ClientEncryptionKeys` (which encryption sets require) to
do this, so there's nothing to add. Your source still answers for every
client `Dependencies.Clients` registers statically, and is never
asked about an automatically registered one. A key qualifies as it
does in a statically registered `jwks`: its `alg` names the Relying
Party's key management algorithm, or it has no `alg` but
`"use": "enc"` and a key of that algorithm's type (RSA for
`RSA-OAEP-256`, P-256 for `ECDH-ES+A256KW`). `Limits.MinRSAModulusBits`
applies to it. A Relying Party whose set has no such key fails to
register, as one asking for an algorithm the server doesn't encrypt with
does. One that rotates its keys at its `jwks_uri` is encrypted to the old
ones until it registers again, at most `MaxCacheAge` later, when the set
must still hold a key for its algorithm.

A UserInfo endpoint signs for a federated Relying Party as for any other
client: `serverresource.SignUserInfoResponse` has the server look up the
client the access token was issued to, resolving its Trust Chain again
when its registration is no longer cached. One that no longer resolves
gets `invalid_token`.

A Relying Party's `subject_type` is
honoured within `AutomaticRegistration.SubjectTypes` (pairwise alone by
default when `Config.Subjects.Default` is pairwise). One that names none
gets `Config.Subjects.Default`, unless a superior's `one_of` on
`subject_type` forbids it: then it gets the first of `SubjectTypes` the
policy permits, or fails to register if there is none.
`EntityConfiguration` advertises `SubjectTypes` as the `openid_provider`
metadata's `subject_types_supported`; a pairwise Relying Party's sector
is its Entity Identifier's host. A resolved registration is cached for at most
`MaxCacheAge`, so a superior that stops vouching for a client takes
effect within that time. The cache is shared fairly: one superior's
Relying Parties, or one branch of a Trust Anchor's, can hold only part of
it, so an intermediate minting many Relying Parties only ever displaces
its own (see `MaxCacheAge`). A failed one is remembered for `FailureCacheAge`
(10 seconds by default), so requests repeating a client_id that doesn't
resolve don't each repeat the outbound fetches. `OnResolutionFailure` tells
your operator why a client was refused, once per resolution attempted; the
client itself only sees `invalid_client`. The hook runs on a goroutine of
the library's own, shared by the requests for that client_id made while it
resolves, and can run after the request that triggered the resolution has
returned. It must not block or panic; resolving the same client_id from it
gets the failure it reports at once, rather than waiting on itself. A panic
in it is recovered rather than ending the process: the requests waiting on
that resolution get `server_error`, and the failure is remembered as if the
hook had returned.

## Relying party: be resolvable, and find providers

A federated client's `client_id` is its Entity Identifier, and it pushes
a signed request object, which is how it proves control of the keys in
its resolved metadata (§12.1.1.1):

```go
c, err := client.NewFromDiscovery(discovered, client.Config{
	ClientID:              fapi.ClientID("https://bank.example.com"),
	PushedRequestEncoding: client.PushedRequestEncodingRequestObject,
	// RedirectURI, Profile, Algorithms, Limits ...
}, deps)
```

Publish your own Entity Configuration with `Client.EntityConfiguration`
(set `Config.Federation`), with an `openid_relying_party` object
describing your redirect URIs, keys, authentication method and the
algorithm you sign request objects with
(`federation.OpenIDRelyingPartyMetadata` is a typed form of it, with a
field for every parameter a FAPIgo provider reads from it), and the
Trust Marks issued about you in `EntityConfigurationParams.TrustMarks`,
for a provider that requires one. A FAPIgo
provider registers a Relying Party that names neither
`request_object_signing_alg` nor
`request_object_signing_alg_values_supported` for no request objects,
and then refuses the one it pushes with `invalid_request_object`. To
let a provider choose an algorithm, list every one you accept, such as
`IDTokenSigningAlgValuesSupported` for ID tokens, and accept them all in
your client (`Algorithms.IDTokenAlgorithms`): a provider registering you
automatically doesn't say which one it chose. A
`grant_types` left out there means the authorization code flow alone
(Dynamic Client Registration §2), so list any other grant you use, such
as `client_credentials` or `urn:openid:params:grant-type:ciba`; for
CIBA, also name `backchannel_authentication_request_signing_alg` and
`backchannel_token_delivery_mode`. To find a provider through the
federation rather than plain discovery, `client.DiscoverViaFederation`
resolves the provider's Trust Chain with a `federation.Resolver` and
returns the same `DiscoveredMetadata`. A client `NewFromDiscovery`
builds from it refuses an ID token, JARM response or signed UserInfo
response signed with one of the provider's federation entity keys:
those vouch for the provider's protocol keys and are never one.

## Trust Anchors and Intermediates

A superior signs its own Entity Configuration with `federation.SelfIssuer`
and a Subordinate Statement for each entity it vouches for with
`federation.SubordinateIssuer`, carrying that entity's keys, metadata
policy and constraints. Serve the statements from your
`federation_fetch_endpoint`:

```go
func fetch(w http.ResponseWriter, r *http.Request) {
	req, err := issuer.SubordinateStatementRequestFromHTTP(r)
	if err != nil {
		federation.WriteError(w, err)
		return
	}
	token, err := issuer.SubordinateStatement(r.Context(), federation.SubordinateStatementParams{
		Subject:        req.Subject,
		JWKS:           jwksOf(req.Subject),
		MetadataPolicy: policyFor(req.Subject),
		SourceEndpoint: fetchEndpoint,
	})
	// ...
	federation.WriteEntityStatement(w, token)
}
```

You keep the list of subordinates: the package signs statements, but
doesn't store who your subordinates are.

Every issuer in the package (`SelfIssuer`, `SubordinateIssuer`,
`TrustMarkIssuer`, `ResolveIssuer` and `HistoricalKeysIssuer`) signs
with a `keys.KeyManager`: the manager's `keys.FederationEntitySigning`
key of the algorithm the issuer's config names. `keys.NewKeyManagerFromSigners`
makes one from a key, or from the HSM or KMS signer that holds it:

```go
federationKeys, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
	Purpose: keys.FederationEntitySigning, Algorithm: fapi.ES256,
	Signer: keys.HoldSigner(signer), KeyID: "fed-2026",
}})
// ...
issuer, err := federation.NewSubordinateIssuer(
	federation.SubordinateIssueConfig{EntityID: entityID, Lifetime: 24 * time.Hour, Algorithm: fapi.ES256},
	federation.SubordinateIssueDependencies{Keys: federationKeys, Clock: federation.SystemClock{}},
)
```

An issuer asks the manager for its current key each time it signs, so
rotating the key in the manager needs no new issuer. Give every issuer
of one entity the same manager: `SelfIssuer` publishes the manager's
keys as the Entity Configuration's `jwks`, a rotation's outgoing key
included (`SignerSpec.Previous`), so what the other issuers sign
verifies against it.

### Changing the algorithm

A rotation keeps the algorithm. To move an entity's federation key to
another algorithm, publish the new algorithm's key before signing with
it, through `AdditionalPublishedAlgorithms` (on `SelfIssueConfig` and
`HistoricalKeysIssueConfig`, or `Config.Federation` on a server or a
client). The entity signs with `Algorithm` only; the listed algorithms'
keys are published after it, in order:

1. Give the key manager a `keys.FederationEntitySigning` key of the new
   algorithm, and list that algorithm. The Entity Configuration now
   publishes both keys. Wait until every superior vouches for the new
   key in its Subordinate Statement about you.
2. Make the new algorithm `Algorithm`, and list the old one. Statements
   are signed with the new key, and what the old key signed still
   verifies.
3. Once every statement the old key signed has expired, take the old
   algorithm off the list and its key out of the manager.

```go
cfg.Federation.Algorithm = fapi.ES256
cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA} // step 1
```

A listed algorithm the manager has no key for is refused: at `New` on a
server or a client, and when a statement is issued otherwise. The
manager need only publish a listed key, not sign with it, so after step
2 the old key's private half can go. A key still listed can't be
reported as a historical key.

A Trust Anchor can also serve a resolve endpoint (§8.3), answering with
the resolved metadata of an entity on its callers' behalf:
`federation.ResolveEndpointRequestFromHTTP` reads the request, a `Resolver`
resolves the subject, and `ResolveIssuer.Response` signs the answer. To
use someone's resolve endpoint, call `Resolver.ResolveViaEndpoint` with
`ExpectedIssuer` naming the resolver you trust, typically the Trust
Anchor (§17.3): a response issued by anyone else is refused before any
fetch. The response's `trust_chain` must end at the `TrustAnchor` you
asked for, or it is refused; the result's `TrustAnchor` names it.

## Key rollover: historical keys

After rotating its federation signing key, any entity can keep
statements its old key signed checkable by publishing that key at a
Federation Historical Keys endpoint (§8.7). `federation.HistoricalKeysIssuer`
signs the response from the retired keys you list (on an authorization
server, `Server.HistoricalKeys` signs with its own federation key), each
with its `exp` and, if it was revoked, when and why:

```go
token, err := srv.HistoricalKeys(ctx, []federation.HistoricalKeyParams{{
	KeyID: "fed-2025", Algorithm: fapi.ES256, PublicKey: oldKey,
	ExpiresAt: rotatedAt,
	Revoked:   &federation.KeyRevocation{RevokedAt: rotatedAt, Reason: federation.KeyRevocationReasonSuperseded},
}})
// ...
federation.WriteHistoricalKeys(w, token)
```

Publish the endpoint's URL as `federation_historical_keys_endpoint` in
your `federation_entity` metadata. A key your key manager still signs
with or publishes, which is what your Entity Configuration's `jwks`
holds, is refused, and so is a
revocation reason other than §8.7.3's `unspecified`, `compromised` and
`superseded` unless you list it in
`HistoricalKeysIssueConfig.AdditionalRevocationReasons`. You keep the
record of which keys you retired. To read a peer's, call
`Resolver.FetchHistoricalKeys`: the response is checked against the
peer's current key from its resolved Trust Chain.

## What's checked for you

`federation.Resolver` validates every statement's signature and expiry at
each hop, and applies:

- **Metadata policy** from every superior, merged top-down by entity
  type, parameter and operator (§6.1.4.1), refusing a combination that
  conflicts or uses an operator marked critical that it doesn't know.
- **Constraints**: each statement's `max_path_length`,
  `naming_constraints` and `allowed_entity_types`.
- **Bounded fetching**: `Limits.MaxPathLength` and
  `Limits.MaxAuthorityHints` cap one resolution at
  2 × `MaxPathLength` × `MaxAuthorityHints` + 1 outbound fetches, since
  automatic registration resolves a `client_id` chosen by an
  unauthenticated caller. The fetcher's `fapihttp.FetcherConfig.RequestTimeout`
  bounds each fetch, but they run one after another, so a federation
  answering each just within it could stretch one resolution to that
  many times `RequestTimeout`: over eight minutes at 5, 5 and 10
  seconds. `Limits.MaxResolutionDuration`
  (`AutomaticRegistration.MaxResolutionDuration`, 30 seconds by default)
  bounds the whole, an automatic registration's `jwks_uri` fetch
  included: past it the resolution stops with an error wrapping
  `context.DeadlineExceeded`, and the requests waiting on a registration
  get `invalid_client`, as for any `client_id` that doesn't resolve.
  That is also the longest a resolution holds one of the
  `MaxConcurrentResolutions` places every new `client_id` needs, whether
  or not its requests still wait. Those places are a count, not a rate:
  while slow federations hold every one, a new Relying Party gets
  `server_error`, but each place frees within that bound. What isn't
  bounded is where the fetches go: a chain is fetched before it can be
  verified, so the
  `federation_fetch_endpoint` URLs of its not-yet-trusted superiors
  (host, port, path and query) are the caller's choice. The fetcher's
  address checks are what limit them; a host you list in
  `fapihttp.FetcherConfig.AllowedPrivateHosts` is reachable by anyone this way.
- **Strict JSON**: entity metadata and keys are decoded case-sensitively,
  so a member that differs only in case (`REDIRECT_URIS`) can't slip past
  a policy written for the real one, and a statement whose header or
  claims repeat a member name anywhere, or hold two names that differ
  only in case, is refused.
- **Trust Marks**, when you ask: `Resolver.VerifyTrustMark` takes the
  subject's own `ResolvedEntity`, resolves the mark's issuer through the
  same Trust Anchor the subject was trusted through, and checks the
  mark's signature against that chain. With
  `federation.RequireFederationAccreditation` it also requires that Trust
  Anchor to list the issuer in its `trust_mark_issuers`. A
  federation-member signature alone isn't accreditation, and neither is
  another federation's: with several Trust Anchors configured, an issuer
  trusted only through one of them can't vouch for a subject of another.

## See it running

- [federated-union](../../examples/federated-union/README.md): three
  countries under one Trust Anchor, identity providers registering
  services automatically, Union and national policy combined, a
  suspended authority, and one service held to ES512 ID tokens. The
  entities are in
  [`union/entity.go`](../../examples/federated-union/union/entity.go),
  the providers in [`union/idp.go`](../../examples/federated-union/union/idp.go),
  and the services in [`union/rp.go`](../../examples/federated-union/union/rp.go).

[OpenID Federation 1.0]: https://openid.net/specs/openid-federation-1_0.html
