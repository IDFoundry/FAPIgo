# Rich Authorization Requests in Go

A scope says what kind of access a client wants ("payments"). Rich
Authorization Requests ([RFC 9396]) say exactly what: one payment of
EUR 129.00 to a named account, or read access to the accounts the
customer picks. The client sends an `authorization_details` array of
typed JSON objects, the user approves those details (or a narrower
version), and the access token carries what was granted.

FAPIgo validates the details against types you define in Go when the
client asks and when the user approves, and decodes what was granted
into the same types when a resource server reads the token.

## Define a type

```go
type paymentInitiation struct {
	InstructedAmount struct {
		Currency string `json:"currency"`
		Amount   string `json:"amount"`
	} `json:"instructedAmount"`
	CreditorName string `json:"creditorName"`
}

var paymentType = extension.RARDefinition[paymentInitiation]{
	Type: "payment_initiation", MaxObjects: 1, MaxBytesPerObject: 1024,
	Validate: func(p paymentInitiation) error { /* your own checks */ return nil },
	// ValidateGrant nil: approved exactly as asked, or not at all.
}

registry, err := extension.NewRARRegistry(4096, 4, paymentType) // total bytes, nesting depth
```

`Validate` adds your own checks to the type's shape, on requested and
granted objects alike. `ValidateRequest` adds checks that apply only to
what a client asks for when it starts a grant (at PAR, a CIBA request or
a client credentials token request), not to what the server grants or to
a later token request narrowing that grant. Use it for a member only the
server may set, such as an identifier it mints into the grant for the
client to name later: refuse a client-supplied value there, and the
server can still add one at approval. `ValidateGrant` decides what
counts as an acceptable narrowing at approval (a lower amount, fewer
accounts); left nil, a granted object must match what was requested
exactly, as your Go type reads the two (see below).

`ValidateNarrowing` decides what a client may ask for when a later token
request narrows the grant. Here the client chose every member, where at
approval your own server did, so this check must compare all of them. One
that checked only that an amount hasn't grown would let a client swap the
approved payee for another. It must also refuse a member that the grant
doesn't hold, such as an identifier your server adds at approval. If
your `ValidateGrant` compares every member, use it for both.

A type that sets `ValidateGrant` must say which it wants, or
`NewRARRegistry` refuses it: `ValidateNarrowing`, or `NarrowsExactly:
true`, under which a token request may leave out a granted object but not
change one. A type that sets neither hook behaves that way already.

`ValidateOmission` decides whether a token request may leave out a
granted object, given the scope the access token will carry; left nil,
any object may be left out. Set it when what an object authorizes can
also be reached through a scope, so that leaving the object out widens
the token instead of narrowing it. An OpenID4VCI `openid_credential`
object is one: when a grant carries a credential configuration's scope
beside its object, the object governs, and may limit the claims issued
or pin a dataset. A token keeping the scope without the object would
lose those limits. Refuse leaving out an object while the scope still
covers it, and a client can still ask for a token for one of two granted
credentials.

The hooks see objects decoded into your Go type, and so does the exact
match used without them, so neither can tell a member that's absent, or
`null`, from one holding its zero value: a missing `actions` list passes
a "subset of the requested actions" check, while a resource server may
read it as no restriction at all. Floating-point numbers are compared
after rounding to `float64`. Where that matters, require the member in
`Validate`, or give it a pointer, `json.Number` or `json.RawMessage`
type. At the token endpoint, a type without `ValidateNarrowing` issues
each object as the grant holds it, so a client that leaves out a granted
`"limit": 0` still gets a token carrying it. A type with one issues the
object the client sent, so it must refuse anything in it that wasn't
granted.

## Authorization server: register, gate, approve

Set `server.Config.RAR` to the registry; without it, an
`authorization_details` parameter is refused outright. Then:

- **List each client's types** in
  `storage.RegisteredClientConfig.AuthorizationDetailsTypes`. Any other
  type is refused with `invalid_authorization_details`, and an empty list
  allows none. `Server.CheckClientRegistration` finds a listed type the
  registry doesn't know, usually a typo.
- **Set a policy per grant**: `Dependencies.AuthorizationCodeRARPolicy`,
  `CIBARARPolicy` or `ClientCredentialsRARPolicy`. It sees each request
  as it arrives, before anyone is asked to approve it (for client
  credentials, there's no one to ask, so it decides alone).
  `server.AllowRequestedAuthorizationDetails{}`
  passes what a client's registered types allow; supply your own
  `RARPolicy` to check the details themselves, such as a payment limit.
  It is given the registered client, the grant and the details
  (`RARPolicyRequest`). To refuse, it returns nothing granted or an
  error wrapping `server.ErrAuthorizationDetailsNotAllowed`, which the
  client sees as `invalid_authorization_details`; any other error means
  it couldn't decide, and is `server_error`.
  A grant with no policy refuses `authorization_details`.
- **Approve at consent.** `InteractionRequest.AuthorizationDetails` holds
  the validated request. Read it with `extension.RARGet`, show it to the
  user, and pass what they approved back, re-encoded with
  `extension.RAREncode`:

```go
payments, err := extension.RARGet(interaction.AuthorizationDetails, paymentType)
// ... show payments[0].Fields to the user ...
approved, err := extension.RAREncode(paymentType, payments[0].Fields)
// ...
result := server.Authorize(subject, authCtx, server.GrantedAuthorization{
	Scope:                interaction.Scope,
	AuthorizationDetails: []json.RawMessage{approved},
})
```

`CompleteAuthorization` refuses a granted object that isn't an
acceptable narrowing of one that was requested (per `ValidateGrant`),
just as it refuses a scope that wasn't requested. CIBA works the same
way: `BackchannelInteractionRequest.AuthorizationDetails` holds the
request, and `CompleteBackchannelAuthentication` applies the same check.
The client credentials grant has no one to approve, so what the
`ClientCredentialsRARPolicy` returns is what's granted.

**Narrowing at the token endpoint.** A token request (code exchange,
refresh, CIBA poll) may carry its own `authorization_details` asking
for part of the grant (RFC 9396 §6). The server compares it with the
grant (`ValidateNarrowing`, else an exact match), issues the access token
with only what was asked for, and refuses anything malformed or wider with
`invalid_authorization_details`. Where an exact match decided, the token
carries the granted object the requested one matched, as granted, rather
than the client's copy of it; where a hook decided, it carries the
object the client sent. An empty array gets a token without
details; no parameter gets the whole grant. Each granted object a
request leaves out, every one for an empty array, goes to its type's
`ValidateOmission`, and a refusal is `invalid_authorization_details`
too. The refresh token always
keeps the whole grant, so a later refresh can ask for any of it.
Objects are matched greedily, in the order the client sends them: with a
hook that accepts more than an exact match, the client may be refused a
narrowing that it could have had by sending the same objects in another
order. Matching never accepts more than the grant allows.

**Issuing tokens yourself.** `Server.IssueAccessToken` and
`IssueRefreshToken` grant the `AuthorizationDetails` you pass them
after checking them with `Parse`, not `ParseRequest`: you decide what
to grant, so `ValidateRequest` doesn't run. If you forward details a
client sent you (an OpenID4VCI pre-authorized code token request, for
example), run `RARRegistry.ParseRequest` on them yourself first.

## Client: ask with the same definition

```go
detail, err := extension.RAREncode(paymentType, payment)
// ...
session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{
	Scope:                []string{"openid"},
	AuthorizationDetails: []json.RawMessage{detail},
})
```

`RAREncode` stamps the definition's `type` into each object, so your Go
type needn't carry one. The token response's granted details come back
as `TokenSet.AuthorizationDetails`. The same `AuthorizationDetails`
field is on `client.BeginBackchannelAuthenticationRequest`, for CIBA, and
on `client.ClientCredentialsTokenRequest`, whose result reports the
granted details as `ClientCredentialsTokenResult.AuthorizationDetails`.

## Resource server: read what was granted

```go
authz, err := verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
// ...
granted, err := extension.ParseGrantedRAR(authz.Claims[extension.AuthorizationDetailsClaim])
// ...
payments, err := extension.RARGet(granted, paymentType)
```

A token without the claim was granted none: the result is empty. A
malformed claim is an error, never an empty grant read as "nothing to
check". Reading doesn't validate the details again: your `Validate`
hook, the unknown-member check and the bounds ran when the authorization
server granted them. Refuse a request the granted details don't cover
with `resource.NewInsufficientScopeError(authz, "...")`, sent with
`resource.WriteError`: a 403 whose challenge uses the scheme the token
was presented with.

Details granted through the client credentials grant are the client's
own, approved by no user. Before acting on a user's account, take the
user from `authz.EndUser()`, which reports `ok` false for a client
credentials token: its subject is the client's own `client_id`, which
a client can choose to equal a user's identifier.

## Checked for you

- **Strict parsing:** a member the Go type doesn't declare is refused, and
  so is one spelled differently from its JSON tag (`ACTIONS` for
  `actions`), at any depth. Each object's `type` must be a registered
  one, and no member may appear twice.
- **Bounds:** the whole array's size and nesting depth, and each type's
  object count and object size.
- **Exact text:** details a client sends (at PAR, a CIBA request, a
  client credentials or other token request) are refused with
  `invalid_authorization_details` when they aren't valid UTF-8 or hold an
  unpaired surrogate escape such as `\ud800`, which Go's JSON decoder
  would silently read as U+FFFD. `RARRegistry.ParseRequest` refuses them;
  `Parse`, which reads details already granted or stored, doesn't.

## See it running

- [payment-consent](../../examples/payment-consent/README.md): a single
  `payment_initiation` approved exactly as asked. The type is in
  [`payment/rar.go`](../../examples/payment-consent/payment/rar.go), the
  consent step in [`payment/bank.go`](../../examples/payment-consent/payment/bank.go),
  and the resource server reads it in
  [`payment/api.go`](../../examples/payment-consent/payment/api.go).
- [linked-accounts](../../examples/linked-accounts/README.md): an
  `account_access` request naming no accounts, narrowed by the customer
  choosing which to share; its `ValidateGrant` is in
  [`linked/rar.go`](../../examples/linked-accounts/linked/rar.go).
- [decoupled-checkout](../../examples/decoupled-checkout/README.md): the
  same over CIBA, approved on the customer's phone.
- [payroll-run](../../examples/payroll-run/README.md): a `payroll_batch`
  requested through the client credentials grant, with no one to approve
  it: the bank's `ClientCredentialsRARPolicy` checks it against the
  company's mandate, in
  [`payroll/rar.go`](../../examples/payroll-run/payroll/rar.go).

[RFC 9396]: https://www.rfc-editor.org/rfc/rfc9396
