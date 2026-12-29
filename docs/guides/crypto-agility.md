# Cryptographic agility in Go

Cryptographic agility means changing the algorithms and keys a deployment uses without
breaking the parties that depend on them. A client moves its ID tokens from PS256 to
ES256, a deployment requires longer RSA keys, a key is rotated, or connections must use a
post-quantum key exchange.

FAPIgo enforces the algorithm policy you configure and reports which algorithm and key
each exchange used. It doesn't model migration stages, deadlines or exceptions. Those are
changes to client records and configuration that you make, in an order this guide
describes.

Recipes 1 to 5 stay within FAPI 2.0: PS256, ES256 and EdDSA (FAPI 2.0 Security Profile
§5.4.1), and the RFC 9864 name Ed25519 for that same EdDSA variant. ES384, ES512,
ML-DSA-65 and ML-DSA-87 go beyond it, behind a switch (see the two sections after the
recipes).

## Where each algorithm is decided

Each signature has one algorithm at each end. The server keeps a set of algorithms it
accepts or offers. A client's registration picks from that set. The relying party
(`client.Config`) states what it signs with and what it expects back.

| Signature | Server (`server.Config.Algorithms`) | Client record (`storage.RegisteredClientConfig`) | Relying party (`client.Config.Algorithms`) |
|---|---|---|---|
| Client assertion | `ClientAssertion` | `ClientAssertionAlgorithm`, or `ClientAssertionAlgorithms` | `ClientAuthentication` |
| Request object | `RequestObject` | `RequestObjectAlgorithm` | `RequestObject` |
| DPoP proof | `DPoPProof` | – | `DPoP` |
| ID token | `IDToken` | `IDTokenSigningAlgorithm` | `IDToken`, and `IDTokenAlgorithms` |
| JARM response | `JARM` | `AuthorizationResponseSigningAlgorithm` | `JARM`, and `JARMAlgorithms` |
| UserInfo response | `UserInfo` | `UserInfoSigningAlgorithm` | `UserInfo` |

A resource server takes its DPoP proof algorithms from `resource.Config.DPoPProofAlgorithms`.
`serverresource.NewVerifier` copies the server's. A token endpoint no `server.Server` serves
takes them from `server.TokenRequestDPoPConfig.DPoPProofAlgorithms`. Federation statements use
`federation.Config.Algorithms`, and automatic registration uses
`AutomaticRegistrationConfig.FederationAlgorithms`.

Every verifier checks a token's `alg` against its own list before it checks the signature.
A DPoP or federation list left empty means ES256, PS256 and EdDSA, the last under both of
its names (EdDSA and Ed25519), and stays that way when FAPIgo adds an algorithm; the other
lists have no default, and `New` refuses an empty `ClientAssertion` or `RequestObject`. A
new algorithm is accepted only where you list it.

The authorization server and each resource server check DPoP proofs against lists of their
own, so keep them the same: a proof the first accepts and the second refuses leaves the
client with a token it can't use. The default gained Ed25519 in v0.105.0. If a resource
server is built with an earlier release, upgrade it first, or set the authorization
server's `DPoPProof` to ES256, PS256 and EdDSA until it is.

For what the server signs (ID tokens, JARM responses, UserInfo responses), each client gets
one algorithm:

1. The algorithm its record names. It must be in the server's set.
2. If the record names none, the set's only entry.
3. If the record names none and the set holds several, the request fails with
   `server_error`: the server can't tell which algorithm the client accepts.

The server never falls back to another algorithm. If a key is missing or a signer fails, it
answers `server_error` for that client. Other clients, signed with other keys, are
unaffected.

## Recipe 1: standard FAPI 2.0

```go
cfg.Algorithms = server.RecommendedAlgorithms()
// ClientAssertion and RequestObject: ES256, PS256 and EdDSA, the last
// under both of its names (EdDSA and Ed25519).
// IDToken and JARM: ES256 only, so no client needs to choose.
// DPoPProof: left empty, which means the same algorithms and names.
```

A client library may sign with an Ed25519 key under one name only, so the sets list both.
Each client's record still names the one it signs under.

With one algorithm per signing set, client records needn't name any. Before you add a
second algorithm to `IDToken`, `JARM` or `UserInfo`, give every client an explicit choice.
`Server.CheckClientRegistration` reports a client that doesn't have one, but only on a
server whose set holds more than one algorithm: with one, a record naming none is fine. So
check against a `Server` built from the configuration you're moving to (it needn't serve
anything):

```go
next, err := server.New(nextCfg, deps) // nextCfg has the second algorithm, deps its key
// ...
for _, c := range allClients {
	if err := next.CheckClientRegistration(ctx, c); err != nil {
		log.Printf("client %s: %v", c.ID(), err)
	}
}
```

`Dependencies.Keys` needs a key for every algorithm in each set. `New` checks this, and
`PublicJWKS` publishes all of them. `keys.NewKeyManagerFromSigners` takes one `SignerSpec`
per purpose and algorithm.

## Recipe 2: requiring 3072-bit RSA keys with PS256

FAPI 2.0's minimum RSA key is 2048 bits. `Limits.MinRSAModulusBits` raises it on each role:

```go
serverCfg.Limits.MinRSAModulusBits = 3072   // the server
clientCfg.Limits.MinRSAModulusBits = 3072   // a relying party
resourceCfg.Limits.MinRSAModulusBits = 3072 // a resource server (serverresource copies the server's)
```

The floor applies to every RSA key the role uses:

- **Keys the role receives:** a client's assertion, request object, DPoP proof and
  attestation PoP keys, an attester's keys, and an authorization server's keys that a relying
  party or resource server verifies with. A key under the floor is refused, or passed over
  for another candidate, before any signature is checked with it.
- **Client certificates:** the key in the TLS certificate a client authenticates to the
  server with, or has its tokens bound to. The resource server doesn't check it again.
- **Keys the role encrypts to:** a client's RSA-OAEP-256 key for encrypted ID tokens and
  UserInfo responses.
- **The role's own keys:** its signing and decryption keys. `New` refuses one under the
  floor at startup.

Zero means 2048. Any other value must be between 2048 and 4096, the largest RSA key a client
may present. To require stronger keys for some clients only, give those clients ES256 rather
than a per-client floor.

## Recipe 3: moving a client from PS256 to ES256

The server offers both, and the client moves while both are offered:

| Step | Server `Algorithms.IDToken` | Client record `IDTokenSigningAlgorithm` | Relying party `Algorithms.IDTokenAlgorithms` |
|---|---|---|---|
| 1. Pin | `{PS256}` | `PS256` | unset (`IDToken` = PS256) |
| 2. Prepare | `{PS256, ES256}`, with an ES256 key | `PS256` | unset |
| 3. Transition | `{PS256, ES256}` | `PS256` | `{PS256, ES256}` |
| 4. Enforce | `{PS256, ES256}` | `ES256` | `{PS256, ES256}` |
| 5. Narrow | `{PS256, ES256}` | `ES256` | `{ES256}`, and `IDToken` = ES256 |
| 6. Retire | `{ES256}`, once no record names PS256 | `ES256` | `{ES256}` |

- **Step 2:** the JWKS and discovery now list ES256, but no client uses it yet.
- **Step 3:** the relying party accepts either algorithm, so the switch in step 4 can happen
  at any time.
- **Step 5:** the relying party refuses a PS256 ID token, even one the server validly signed.
- **Step 6:** `PublicJWKS` publishes a key only for the algorithms in the set, so the PS256
  key leaves the JWK Set with PS256. Narrow the set only once every token signed with PS256
  has expired.

JARM responses move the same way, with `AuthorizationResponseSigningAlgorithm` and
`JARMAlgorithms`. Client assertions move the other way round: the server accepts
`ClientAssertionAlgorithms: {PS256, ES256}` while the client switches, then the record
narrows to ES256.

To know when a client has switched, watch the audit events (see below).

## Recipe 4: rotating a key without changing the algorithm

The algorithm stays the same and only the key changes. Move the outgoing key's public half
into the new `SignerSpec`'s `Previous`:

```go
manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
	Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256,
	Signer: keys.HoldSigner(newKey), KeyID: "as-2026-12",
	Previous: []keys.PublicKeyInfo{{KeyID: "as-2026-06", PublicKey: oldPublicKey}},
}})
```

New tokens are signed with the new key. `PublicJWKS` keeps publishing the old key so that
tokens it signed still verify. GETTING_STARTED §9 covers the timing: when to publish the new
key, when to start signing with it, and when to drop the old one. The `KeyID` on audit
events shows which key signed each token.

## Recipe 5: requiring a hybrid post-quantum key exchange

Go's TLS stack already prefers a hybrid post-quantum key exchange (X25519MLKEM768 and its
P-256 and P-384 counterparts) whenever the other side supports one. Requiring one makes the
connection fail if the server doesn't support it, instead of falling back to a classical
exchange.

For outbound connections (to authorization servers, JWKS endpoints, resource servers), set
it on the hardened transport:

```go
cfg := fapihttp.RecommendedTransportConfig()
cfg.RequireHybridKeyExchange = true
transport, err := fapihttp.NewHTTPClient(cfg)
```

The transport offers only those groups, over TLS 1.3. A server that supports none of them
fails the handshake. `fapihttp.HardeningOf` reports the requirement, which a production
check can insist on:

```go
if h, ok := fapihttp.HardeningOf(transport); !ok || !h.RequiresHybridKeyExchange() {
	return errors.New("outbound transport must require a hybrid key exchange")
}
```

For your own listeners (the authorization server, a resource server, a mutual-TLS
terminator), set the same groups:

```go
tlsConfig := &tls.Config{
	MinVersion:       tls.VersionTLS13,
	CurvePreferences: fapihttp.HybridKeyExchanges(),
	// Certificates, ClientAuth, …
}
```

Both lists are explicit, so `GODEBUG=tlsmlkem=0` and `tlssecpmlkem=0` don't remove the
groups. Those settings only change Go's default list.

## Beyond FAPI 2.0: ES384 and ES512

FAPIgo also implements ES384 (P-384, SHA-384) and ES512 (P-521, SHA-512). FAPI 2.0 doesn't
list them, so each role accepts them only with its config's `ExtensionAlgorithms` set:

```go
serverCfg.ExtensionAlgorithms = true     // serverresource.NewVerifier copies it
clientCfg.ExtensionAlgorithms = true     // a relying party
resourceCfg.ExtensionAlgorithms = true   // a resource server built without serverresource
federationCfg.ExtensionAlgorithms = true // a federation.Resolver of your own
```

With the switch off, `New` refuses ES384 or ES512 in any field of that config, naming the
field. With it on, nothing changes until an algorithm is listed: an ES384 client still needs
ES384 in the server's set and in its own record, the way recipe 3 moves a client between
PS256 and ES256. No default allow-list (DPoP proofs, federation statements) includes either
algorithm, and the presets never set the switch.

Moving a client to ES384 follows the six steps below, for ID tokens and, the same way, for
client assertions (the record's `ClientAssertionAlgorithms` goes from ES256, to both, to
ES384, while the relying party's `ClientAuthentication` switches at step 4).
[`examples/crypto-agility`](../../examples/crypto-agility/README.md) runs them against a real
server and three relying parties, and shows each refusal:

| Step | Server `Algorithms.IDToken` | Client record | Relying party `IDTokenAlgorithms` |
|---|---|---|---|
| 1. Pin | ES256 | ES256 | ES256 |
| 2. Prepare: add a P-384 key, set `ExtensionAlgorithms` | ES256, ES384 | ES256 | ES256 |
| 3. Transition | ES256, ES384 | ES256 | ES256, ES384 |
| 4. Enforce: a missing P-384 key now fails issuance | ES256, ES384 | ES384 | ES256, ES384 |
| 5. Narrow: an ES256 ID token is refused | ES256, ES384 | ES384 | ES384 |
| 6. Retire, once `CheckClientRegistration`, on a server built with this row's set, finds no client naming ES256 | ES384 | ES384 | ES384 |

A P-384 or P-521 key in a JWK Set is only a candidate: no verifier tries it unless its
allow-list names the algorithm. Verification is slower than ES256's: about 1 ms for ES384
and 3 ms for ES512, against 0.1 ms. So list them where a client needs them, rather than in
the DPoP or federation allow-lists, which are checked far more often.
[`examples/federated-union`](../../examples/federated-union/README.md) signs one service's ID
tokens with ES512: an identity provider that also signs with ES256 holds that one service to
ES512 through OpenID Federation automatic registration.

## Post-quantum signatures: ML-DSA-65 and ML-DSA-87

ML-DSA-65 (FIPS 204, with JOSE's RFC 9964) is a post-quantum signature. FAPIgo accepts it,
behind `ExtensionAlgorithms`, for client assertions and request objects, which a client signs
and the server verifies, and for ID tokens, which the server signs. Steps 7 and 8 of
[`examples/crypto-agility`](../../examples/crypto-agility/README.md) move one relying party to
it in that order, client assertions and request objects first, while the others keep their
algorithms.

ML-DSA-87 is the same signature with FIPS 204's largest parameter set, NIST security category
5 where ML-DSA-65 is category 3. CNSA 2.0 requires it, so a deployment that follows CNSA 2.0
uses `fapi.MLDSA87` and `mldsa.MLDSA87()` wherever this section shows `fapi.MLDSA65` and
`mldsa.MLDSA65()`. FAPIgo accepts it for exactly the same purposes, with the same `at_hash`,
and refuses a key of one parameter set for the other, as step 9 of the example shows when it
moves its relying party on to ML-DSA-87. It costs more bytes: a 2,592-byte
public key and a 4,627-byte signature, against ML-DSA-65's 1,952 and 3,309. Verifying one
takes about 1.6 times as long as ML-DSA-65, still less than ES384, and signing takes about
the same time.

### Client assertions and request objects

The server lists ML-DSA-65 in those two sets, and the client record names it as for any other
algorithm:

```go
serverCfg.ExtensionAlgorithms = true
serverCfg.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256, fapi.MLDSA65}
serverCfg.Algorithms.RequestObject = server.AlgorithmSet{fapi.ES256, fapi.MLDSA65}

storage.RegisteredClientConfig{
	// ...
	ClientAssertionAlgorithm: fapi.MLDSA65,
	RequestObjectAlgorithm:   fapi.MLDSA65,
}
```

A relying party built with FAPIgo signs with an `*mldsa.PrivateKey` from `crypto/mldsa`,
which `keys.NewKeyManagerFromSigners` holds like any other `crypto.Signer` (`keys/ephemeral`
generates one for development):

```go
key, err := mldsa.GenerateKey(mldsa.MLDSA65())
// ...
manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
	{Purpose: keys.ClientAuthentication, Algorithm: fapi.MLDSA65, Signer: keys.HoldSigner(key)},
	{Purpose: keys.RequestObjectSigning, Algorithm: fapi.MLDSA65, Signer: keys.HoldSigner(key)},
	{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
})
clientCfg.ExtensionAlgorithms = true
clientCfg.Algorithms.ClientAuthentication = fapi.MLDSA65
clientCfg.Algorithms.RequestObject = fapi.MLDSA65
```

The public key goes in the client's JWK Set as an AKP key, which must name its algorithm:
`{"kty":"AKP","alg":"ML-DSA-65","pub":"..."}`. An AKP key without `alg` is skipped. Its
`pub` is 1,952 bytes, so each such key adds about 2.7 KB to the JWK Set. If you fetch client
JWK Sets, check the response size limit of your `fapihttp` client. A signature is 3,309
bytes, and verifying one takes about 0.3 ms, faster than ES384. Measured against the server's
limits:

| What | ML-DSA-65 | ML-DSA-87 | Limit |
|---|---|---|---|
| Client assertion | 4.8 KB | 6.5 KB | 16 KiB for each signed token |
| Request object, with a 1 KB `authorization_details` | 6.5 KB | 8.2 KB | 16 KiB |
| PAR body carrying both | 11.4 KB | 14.9 KB | 1 MiB |
| AKP key in a JWK Set | 2.7 KB | 3.6 KB | |

### ID tokens

The server lists ML-DSA-65 in `Algorithms.IDToken`, with a key for it, and signs a client's ID
tokens with it when the client's record names it, as with any per-client algorithm (recipe 3
and the migration above):

```go
serverCfg.ExtensionAlgorithms = true
serverCfg.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256, fapi.MLDSA65}
// Dependencies.Keys: a SignerSpec for keys.IDTokenSigning under fapi.MLDSA65 too.

storage.RegisteredClientConfig{
	// ...
	IDTokenSigningAlgorithm: fapi.MLDSA65,
}

clientCfg.ExtensionAlgorithms = true
clientCfg.Algorithms.IDToken = fapi.MLDSA65 // the relying party's registration
```

`PublicJWKS` then publishes the key as an AKP JWK beside the others, and discovery lists
ML-DSA-65 among `id_token_signing_alg_values_supported`. Every relying party fetches that JWK
Set, including those on ES256, so it matters that relying parties skip a key type they don't
know rather than refuse the whole set. openid-client and huskarl, which FAPIgo's interop
suites run, both do ([interop/README.md](../../interop/README.md#the-crypto-agility-gate)).

An ML-DSA-65 ID token carries `at_hash` like any other. OIDC Core takes the hash from the ID
token's algorithm, and ML-DSA, which signs the message itself, has none of its own. The
[OpenID Connect Token Hash Algorithm Implementer's Guide](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html)
fills that gap: SHAKE256 with 64 bytes of output, of which `at_hash` is the left-most 32
bytes. FAPIgo's server computes it that way and its relying party checks it that way, as
`oauth4webapi` (openid-client) and `oidc-token-hash` do. The same guide confirms the hashes
FAPIgo already used for EdDSA (SHA-512), ES384 (SHA-384) and ES512 (SHA-512), and gives
ML-DSA-87 the same SHAKE256. An ML-DSA-65 ID token is about 5 KB, and an ML-DSA-87 one about
6.8 KB, within the 16 KiB a FAPIgo relying party parses under `client.RecommendedLimits()`.

### Everything else

Everything else stays on FAPI 2.0's algorithms. `New` refuses ML-DSA-65 and ML-DSA-87 in any other field
of any role's config, naming the field, whether or not `ExtensionAlgorithms` is set. That
covers JARM and UserInfo responses, DPoP proofs, access tokens, CIBA requests, attestations
and federation statements. A DPoP proof would carry both the public key and the signature:
about 8.2 KB with ML-DSA-65 and 11 KB with ML-DSA-87, at or over the 8 KB that common
proxies allow a request header by default, so DPoP proofs stay on their current algorithms.

`crypto/mldsa` is unavailable in a build that selects version v1.0.0 of the FIPS 140-3 Go
Cryptographic Module (`GOFIPS140=v1.0.0`), which predates ML-DSA. A server or relying party
configured for ML-DSA-65 or ML-DSA-87 signs and verifies once when `New` runs, so such a build fails at
startup, naming the algorithm, rather than at the first request.

## Federated relying parties

A relying party registered automatically through OpenID Federation has no record for you
to edit. Registration chooses its algorithm for each purpose from the server's set, using
the lists in its metadata (`id_token_signing_alg_values_supported` and its siblings), as
OpenID Connect RP Metadata Choices 1.0 describes. The
[federation guide](openid-federation.md) gives the full rule.

To hold particular relying parties to stronger algorithms, return a requirement for them
by Entity Identifier:

```go
cfg.AutomaticRegistration.EntityRequirements = func(ctx context.Context, entityID string) (federation.EntityRequirements, error) {
	if migrated.Contains(entityID) {
		return federation.EntityRequirements{IDToken: []fapi.SignatureAlgorithm{fapi.PS256}}, nil
	}
	return federation.EntityRequirements{}, nil
}
cfg.AutomaticRegistration.OnRegistered = func(ctx context.Context, algs federation.RegisteredAlgorithms) {
	log.Printf("%s lists %q for ID tokens, registered %v", algs.EntityID, algs.IDToken.Supported, algs.IDToken.Registered)
}
```

The relying party's metadata can't widen a requirement. A relying party that stops listing
the required algorithm fails to register instead of falling back. `OnRegistered` shows what
each relying party lists before you require anything of it.

## Watching a migration: audit events

Every `server.AuditEvent` records the signatures behind it:

- **`Algorithm` and `KeyID`:** what the server signed for the client. That is the ID token of
  a code, refresh or CIBA token response, or the JARM response of an authorization
  redirect.
- **`ClientAlgorithm` and `ClientKeyID`:** what the client authenticated with. That is the
  `alg` and `kid` of its client assertion, or its attestation PoP's `alg`, on a successful
  request.

A field is zero when the event has no such signature. Counting events by client and
algorithm shows when each client has actually switched, before you narrow its record:

```go
func (s *sink) Record(ctx context.Context, e server.AuditEvent) error {
	if e.Outcome == server.AuditOutcomeSuccess && e.ClientAlgorithm != 0 {
		s.assertions.Add(ctx, 1, metric.WithAttributes(
			attribute.String("client", e.ClientID.String()),
			attribute.String("alg", e.ClientAlgorithm.String()),
		))
	}
	return s.next.Record(ctx, e)
}
```

## When something goes wrong

| Failure | On the wire | Recovery |
|---|---|---|
| A client record names an algorithm the server's set leaves out | `server_error` at PAR and CIBA for an ID token or JARM response, before the end user is asked, and when the response is signed (a UserInfo response's only then) | Fix the record, or add the algorithm (and its key) to the set. `CheckClientRegistration` finds such clients in advance |
| The server's set holds several algorithms and a client record names none | `server_error`, as above | Pin the client (recipe 1) |
| A client record names an ID token or UserInfo encryption algorithm the server's encryption sets leave out | `server_error` at PAR and CIBA for an ID token, before the end user is asked, and when the response is encrypted (a UserInfo response's only then). Never an unencrypted response | Fix the record, or add the algorithm to the set. `CheckClientRegistration` finds such clients in advance |
| No encryption key resolves for a statically registered client's encryption algorithm | `server_error` when the response is encrypted: for an ID token, at the token endpoint, once the code or `auth_req_id` is spent | Fix the key in `ClientEncryptionKeys`. `CheckClientRegistration` doesn't resolve keys, so it doesn't find this |
| The key for a client's algorithm is missing | At startup, `New` fails. Later, `server_error` at issuance for that client only, with no fallback | Restore the key. Other clients are unaffected |
| The signer fails (a KMS outage, say) | `server_error` for responses signed with that key | Restore the signer, then the client retries |
| The client store is unavailable | `server_error` (500), never `invalid_client` | Restore the store, then the client retries |
| A federated relying party lists no algorithm that the server's set and its `EntityRequirements` permit, or names a `token_endpoint_auth_signing_alg` outside them | `invalid_client`. `OnResolutionFailure` names the parameter | Have it list a permitted algorithm, or relax its requirement |
| A federated relying party asks for ID tokens or UserInfo responses encrypted with an algorithm the server's encryption sets leave out | `invalid_client`. `OnResolutionFailure` names the parameter | Have it ask for algorithms in the sets, or add its algorithms to them ([federation guide](openid-federation.md)) |
| A federated relying party asks for ID tokens or UserInfo responses encrypted, but its JWK Set holds no key for its algorithm, or only RSA keys under `MinRSAModulusBits` | `invalid_client`. `OnResolutionFailure` names the parameter | Have it publish a key in its `jwks` or `jwks_uri` ([federation guide](openid-federation.md)) |
| `EntityRequirements` returns an error wrapping `storage.ErrStoreUnavailable` | `server_error` (500) until `FailureCacheAge` passes | Restore your requirements store |
| A token is signed with an algorithm the verifier doesn't list | `invalid_client` for an assertion, `invalid_request_object` for a request object, `invalid_dpop_proof` for a DPoP proof (a resource server's challenge lists the algorithms it accepts), and `client.ErrorInvalidResponse` for an ID token or JARM response at a relying party | Align the signer with the verifier's list, or widen the list during a migration (recipe 3) |
| An RSA key is under `MinRSAModulusBits` | `invalid_client`, `invalid_request_object` or `invalid_dpop_proof` for the client's key, and `invalid_client` or `invalid_request` for its TLS certificate's. `client.ErrorInvalidResponse` for an authorization server's key at a relying party. `server_error` for an encryption key. `New` fails for the role's own key. The error's cause reads `jose: rsa key too small: N bits, at least M required` | Replace the key with a longer one, or lower the floor |
| No hybrid key exchange is negotiated | The TLS handshake fails, so the request returns a transport error. If a non-hybrid group were negotiated anyway, the error wraps `fapihttp.ErrNoHybridKeyExchange` | Enable a hybrid group on the server, or don't require one for that connection |

## Tested against this release

The recipes and the failure table run as tests:

- **Recipe 1 and the per-client rules:** `server/response_signing_test.go`. It covers the
  choice at PAR and CIBA, no fallback, a key for every algorithm, and
  `CheckClientRegistration`. `server/response_encryption_test.go` covers the encryption
  pairs the same way.
- **Recipe 2:** `rsa_floor_test.go` in `server`, `client`, `resource` and `serverresource`.
- **Recipe 3:**
  - `client/accepted_algorithms_test.go` for the relying party's lists;
  - `server/response_signing_test.go` for each client signed with its own algorithm;
  - `server/audit_keys_test.go` for the events that show it.
- **Recipe 4:** `ExampleNewKeyManagerFromSigners_rotation` in `keys`.
- **Recipe 5:** `ExampleTransportConfig_requireHybridKeyExchange` and
  `hybrid_key_exchange_test.go` in `fapihttp`.
- **Federated relying parties:** `automatic_registration_algorithms_internal_test.go` and
  `automatic_registration_algorithms_test.go` in `federation` for the choice, requirements,
  metadata policy and `OnRegistered`, and `server/automatic_registration_algorithms_test.go`
  for the server's wiring. `server/automatic_registration_encryption_test.go` covers
  encryption algorithms.
- **The failure table:** the tests above, and `server/client_store_outage_test.go` for an
  unavailable client store.
- **Beyond FAPI 2.0:** `fapitest/extension_algorithms_test.go` (a full flow under ES384 and
  under ES512), and `extension_algorithms_test.go` in `server`, `client`, `resource`,
  `federation`, `keys` and `internal/jose`. The six steps:
  `examples/crypto-agility/agility/walkthrough_test.go`.
- **ML-DSA-65 and ML-DSA-87:** `fapitest/extension_algorithms_test.go` (full flows with
  client assertions and request objects, and with ID tokens, under each),
  `server/mldsa_id_tokens_test.go` (ES256, ML-DSA-65 and ML-DSA-87 clients of one server), the Token
  Hash Algorithm Implementer's Guide's test vectors in `internal/token`, `internal/token/mldsa_idtoken_test.go`, `internal/jose/mldsa_test.go`, `federation/mldsa_test.go`,
  the ML-DSA tests in `extension_algorithms_test.go` in `server`, `client`, `resource` and
  `keys`, and `server/mldsa_sizes_internal_test.go` for the sizes above. Steps 7 to 9 of
  `examples/crypto-agility/agility/walkthrough_test.go` run ML-DSA-65 and then ML-DSA-87 client
  assertions, request objects and ID tokens over HTTP, beside ES256 and ES384 clients.
