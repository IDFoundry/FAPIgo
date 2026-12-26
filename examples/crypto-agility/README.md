# Crypto-agility walk-through

One authorization server moves ID tokens and client assertions from
ES256 to ES384 across three relying parties. The walk-through follows the six
steps of the [crypto-agility guide](../../docs/guides/crypto-agility.md),
then three more from its post-quantum section:

- **standard** stays on ES256 throughout;
- **migrating** moves from ES256 to ES384, one step at a time;
- **enforced** is held to ES384 from the start, for the request objects
  it signs too. It moves to the post-quantum ML-DSA-65 in steps 7 and 8,
  then to ML-DSA-87, which CNSA 2.0 requires, in step 9.

At each step the walk-through changes the server's configuration, its
client records and the relying parties' own configuration, as an
operator would. Then it signs each relying party in for real: a pushed
authorization request, the authorization server's approval, and the code
exchange, over HTTP. It prints what each one got: the algorithm and key
its ID token was signed with, and the algorithms of its client assertion
and request object, or the refusal.

It also shows the refusals that keep a migration safe, each a deliberate
deviation from its step.

This is a separate Go module. It builds against this checkout of the
library (`replace` in `go.mod`), and the release tooling ignores it.
Unlike the [demos](../README.md), it has no browser or console: it
runs in one process, on a loopback listener, and prints a report.

## Running it

```sh
cd examples/crypto-agility
go run ./cmd/crypto-agility
```

`go test ./...` runs the same walk-through and checks every outcome.

## The steps

| Step | Server's ID token algorithms | migrating's record | migrating accepts | What it shows |
|---|---|---|---|---|
| 1. Pin | ES256 | ES256 | ES256 | Every client names its algorithm before the server offers a second. `Server.CheckClientRegistration` under the next step's configuration reports a record naming none. **enforced** is refused (`invalid_client`): the server offers no ES384 yet. |
| 2. Prepare | ES256, ES384, with `ExtensionAlgorithms` | ES256 | ES256 | A P-384 key is added, and the JWKS and discovery list ES384. Only **enforced** uses it. |
| 3. Transition | ES256, ES384 | ES256 | ES256, ES384 | **migrating** accepts either, and its record allows either for client assertions. Everything it gets is still ES256. |
| 4. Enforce | ES256, ES384 | ES384 | ES256, ES384 | The server signs **migrating**'s ID tokens with ES384, and it signs its assertions with ES384. With the P-384 key withdrawn, its code exchange fails with `server_error` rather than falling back to ES256, while **standard** carries on. |
| 5. Narrow | ES256, ES384 | ES384 | ES384 | **migrating** accepts ES384 only, and its record ES384 assertions only. Rolling back the record alone gets it an ES256 ID token, which it refuses (`invalid_response`), though the server signed it. An ES256 assertion is refused (`invalid_client`). |
| 6. Retire | ES384 | ES384 | ES384 | `CheckClientRegistration` reports that **standard** still names ES256, and retiring it anyway leaves **standard** with `server_error`. ES256 can leave only once no client names it. |
| 7. Post-quantum assertions | ES256, ES384 | ES384 | ES384 | ES256 is back, since **standard** still names it. The server also accepts ML-DSA-65 client assertions and request objects, and **enforced**'s record allows only ML-DSA-65 for both: it signs them with ML-DSA-65, while its ID tokens stay ES384. A request object it signs with ES384 again is refused (`invalid_request_object`). |
| 8. Post-quantum ID tokens | ES256, ES384, ML-DSA-65 | ES384 | ES384 | An ML-DSA-65 key is added, and the JWKS publishes it as an AKP key beside the EC ones. The server signs **enforced**'s ID tokens with it, and **enforced** accepts only ML-DSA-65. The other two are unaffected. |
| 9. ML-DSA-87 | ES256, ES384, ML-DSA-65, ML-DSA-87 | ES384 | ES384 | An ML-DSA-87 key is added, and **enforced** moves its client assertions, request objects and ID tokens to ML-DSA-87 together. ML-DSA-65 stays until no client names it. `keys.NewKeyManagerFromSigners` refuses the ML-DSA-65 key for ML-DSA-87, and an ML-DSA-65 assertion is refused (`invalid_client`). |

## How it's built

| Piece | FAPIgo API |
|---|---|
| The server's algorithm sets, and the switch for ES384 | `server.AlgorithmPolicy.IDToken`, `ClientAssertion`, `RequestObject`, `server.Config.ExtensionAlgorithms` |
| Each client's own algorithms | `storage.RegisteredClientConfig.IDTokenSigningAlgorithm`, `ClientAssertionAlgorithms`, `RequestObjectAlgorithm`, `RequireSignedRequestObject` |
| A relying party accepting either algorithm during the move | `client.Algorithms.IDToken`, `IDTokenAlgorithms`, `ClientAuthentication`, `client.Config.ExtensionAlgorithms` |
| A relying party signing its pushed requests | `client.Config.PushedRequestEncoding` (`PushedRequestEncodingRequestObject`), `client.Algorithms.RequestObject` |
| A key per algorithm | `keys.NewKeyManagerFromSigners`, one `SignerSpec` per purpose and algorithm |
| ML-DSA-65 and ML-DSA-87 keys, for the server's ID tokens and a relying party's client assertions and request objects | Go's `crypto/mldsa` (`mldsa.MLDSA65()`, `mldsa.MLDSA87()`), in a `SignerSpec` with `fapi.MLDSA65` or `fapi.MLDSA87`; the relying party's public keys in `keys.NewStaticClientKeys` |
| Checking clients before changing a set | `server.Server.CheckClientRegistration` |
| Seeing which algorithm each client got | `server.AuditEvent.Algorithm`, `KeyID`, `ClientAlgorithm` |

Every key is generated at startup and every store is in memory. The
clients are made up. The authorization server and the relying parties
run under `AssuranceDevelopment`, so the server isn't FAPI 2.0
conformant, though its metadata looks the same as a production
server's. That's what lets them use an http issuer on a loopback
listener, in-memory stores and generated keys, and the server a
`MaxClockSkew` of 5 seconds, all of which `AssuranceProduction` refuses
at startup: see the [production checklist](../../docs/PRODUCTION_CHECKLIST.md).
