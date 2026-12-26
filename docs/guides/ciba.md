# CIBA in Go

CIBA (OpenID Connect Client-Initiated Backchannel Authentication,
[CIBA]) lets a client start an authorization with no browser redirect at
all. A till, a call-centre agent or a budgeting app sends the
authorization server a
request naming the user. The server asks the user on a device of their
own, typically a banking app on their phone, and the client collects the
tokens once they decide. The user never types credentials into the
client's device.

FAPI-CIBA ([FAPI-CIBA]) profiles it for high-value APIs: the request is
always a signed request object, the client authenticates strongly, and
the tokens are sender-constrained. FAPIgo implements both decision
delivery modes the profile allows, poll and ping.

## Client: begin, then poll or wait for a ping

```go
session, err := c.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
	Scope:          []string{"openid", "payments"},
	LoginHint:      "sam@example.com", // or LoginHintToken, or IDTokenHint: exactly one
	BindingMessage: "Order 1042",
})
// ... later, no sooner than session.Interval() apart:
result, err := c.PollBackchannelAuthentication(ctx, session)
switch r := result.(type) {
case client.BackchannelAuthenticationPending:
	session = r.Session // after slow_down (r.SlowDown), Interval() is 5 s longer
	retryLater(session.Interval())
case client.BackchannelAuthenticationApproved:
	useTokens(r.Tokens)
case client.BackchannelAuthenticationDenied:
	reportDenied(r.Code, r.Description)
case client.BackchannelAuthenticationExpired:
	// the user didn't decide in time: start again
}
```

Set `Config.Endpoints.BackchannelAuthentication` to the server's
backchannel authentication endpoint. `BeginBackchannelAuthentication`
signs the request, authenticates as the client and sends it, after
checking locally that exactly one hint is set. It signs with the
client's `keys.BackchannelAuthenticationRequestSigning` key, under
`Config.Algorithms.BackchannelAuthenticationRequest`, and the server
verifies that signature against the client's registered keys:
`Client.PublicJWKS` publishes the key beside the client's others, so
register what it returns. `PollBackchannelAuthentication`
makes exactly one attempt, so you poll on your own schedule (a job
queue, a ticker) rather than blocking a goroutine while a person
decides. Keep polling with the pending result's `Session`: after
`slow_down` its `Interval()` is 5 seconds longer, for that poll and
every later one, as CIBA §11 requires, and if you store sessions, store
that one. The session survives restarts: seal it with a
`client.BackchannelSessionSealer` (`NewBackchannelSessionSealer(c, keys)`,
then `Seal(session, owner)`), store the result keyed by its `AuthReqID`,
and `Open(sealed, owner)` it on any instance. The sealing is AES-256-GCM,
bound to the client's issuer and client ID and to the owner you name
(the user, account or connection the request is for), so a stored
session can't be edited, and one leaked from another user doesn't open
under this one's: it records whether the request asked for `openid`,
which decides whether an approval without an ID token is refused.

For ping delivery, set `Config.BackchannelTokenDeliveryMode` to
`storage.BackchannelTokenDeliveryModePing`, and register your
notification endpoint with the server (below). The server then calls it
once the user decides:

```go
func notify(w http.ResponseWriter, r *http.Request) {
	n, err := client.ParseBackchannelNotification(r)
	if err != nil {
		http.Error(w, "malformed notification", http.StatusBadRequest)
		return
	}
	session, ok := sessionFor(n.AuthReqID()) // your own lookup
	if !ok || !n.Authenticates(session) {
		http.Error(w, "unknown request or wrong token", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
	go collect(session) // PollBackchannelAuthentication, after answering
}
```

`Authenticates` checks the notification's bearer token against the
`client_notification_token` the client sent, in constant time; CIBA
requires that before a ping is trusted. A notification without exactly
one bearer token parses but never authenticates, so it too is answered
401, as CIBA §10.2 asks of a client whose bearer token is not valid.

## Authorization server: three calls around your user's decision

Setting `Config.Endpoints.BackchannelAuthentication` turns CIBA on, and
`server.New` then requires `Dependencies.Backchannel` and
`Dependencies.BackchannelNotifier` (below). A client may use CIBA only
if its registration says so:

- `storage.RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm`,
  the algorithm its signed requests use, is the opt-in. Left zero, the
  client is refused with `unauthorized_client`.
- `BackchannelTokenDeliveryMode` is poll (the default) or ping; a ping
  client also needs `BackchannelClientNotificationEndpoint`, which a poll
  client must leave unset.
- An automatically registered OpenID Federation client may use CIBA only
  with `AutomaticRegistration.AllowsCIBA`, and only when its metadata
  lists `urn:openid:params:grant-type:ciba` in `grant_types` and names
  its `backchannel_token_delivery_mode`, as CIBA §4 requires. Its
  delivery mode has no default: with `AllowsCIBA` on, one listing the
  grant and its signing algorithm without a delivery mode isn't
  registered.

A CIBA client's client assertions name the server's issuer identifier
as `aud`, as every client's must (RFC 10070 §4); FAPIgo's `client`
always does. CIBA Core 1.0 §7.1 also has the server accept the token
endpoint URL or the backchannel authentication endpoint URL at the
backchannel authentication endpoint, and some CIBA clients sign with
an endpoint URL, the OpenID Foundation's FAPI-CIBA conformance suite
among them. For those, set `Config.CIBAEndpointURLAudiences`:
CIBA clients may then name either URL at the backchannel
authentication endpoint, and the token endpoint URL in the CIBA token
request and to refresh a CIBA grant (each with its mTLS alias, for a
client registered `SenderConstrainMTLS`), but nowhere else, and not in
an assertion typed `client-authentication+jwt`. §7.1 covers only the
backchannel authentication endpoint: the token endpoint URL is
accepted at the token endpoint because the conformance suite signs its
token requests with it, refreshes included. An endpoint URL in `aud`
is what audience injection exploits, so leave it off unless your
clients need it.

```go
func backchannelAuthentication(w http.ResponseWriter, r *http.Request) {
	req, err := server.BeginBackchannelAuthenticationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	action, err := srv.BeginBackchannelAuthentication(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	switch a := action.(type) {
	case server.BackchannelAuthenticationLocalError:
		a.Error.WriteJSON(w)
	case server.BackchannelInteractionRequired:
		askTheUser(a.Handle, a.Interaction) // your app: notify the user's device
		a.WriteJSON(w)                      // auth_req_id, expires_in, interval
	}
}
```

1. **`BeginBackchannelAuthentication`** authenticates the client, refuses
   one not registered for CIBA (`unauthorized_client`), verifies the
   signed request, requires exactly one of `login_hint`,
   `login_hint_token` and `id_token_hint`, and stores the request.
   `a.Interaction` has what to show the user: the scope, the hints, the
   binding message and any Rich Authorization Request details.
   `LookupBackchannelInteraction` reads it back by handle later.
2. **`CompleteBackchannelAuthentication`** records the user's decision
   (`server.Authorize(...)`, `server.Deny(...)`, or
   `server.AuthenticationFailed(...)`, which the client sees as
   `access_denied`) against the handle, once, and refuses one made after
   the request expired (`expired_token`). `server.InteractionNeeded`
   answers a redirect's `prompt=none` only; CIBA refuses it. For a ping
   client it then calls `Dependencies.BackchannelNotifier`, once the
   decision is recorded, out of the user's inbox and audited, and waits
   for it: a client whose notification endpoint doesn't answer holds
   the call for the notifier's timeout (`backchannelhttp`'s
   `Config.Timeout`), so keep that to a few seconds.
3. **`ExchangeBackchannelAuthentication`** serves the token endpoint's
   CIBA grant (`TokenEndpointRequest.BackchannelTokenExchange()`):
   `authorization_pending` until a decision, `slow_down` for a poll
   sooner than `Limits.BackchannelAuthenticationPollInterval`,
   `access_denied`, `expired_token` after
   `Limits.BackchannelAuthenticationRequestLifetime` (or sooner, if the
   client asked for less with `requested_expiry`; a value that isn't a
   positive whole number is ignored), and on approval
   sender-constrained tokens, issued exactly once. Another client
   presenting the `auth_req_id` is refused by the server itself,
   whatever the store does. The store decides only whether that poll
   spends the approval: one that honours
   `storage.PollBackchannelAuthentication.ClientID`, as `memstore` and
   `sqlstore` do, refuses the poll without changing the request, so the
   client it was issued to can still redeem it; one that ignores the
   field spends an approval that poll observes, and that client's own
   poll then gets `invalid_grant`.
   `storage.TestBackchannelAuthenticationStoreContract` skips its check
   of the field, rather than failing, for a store that ignores it.

Set `Dependencies.Backchannel` (`memstore.NewBackchannelAuthenticationStore()`
to start) and `Dependencies.BackchannelNotifier`: `backchannelhttp.New`
sends pings through a hardened HTTP client, and `NoBackchannelNotifications{}`
declines them for a poll-only deployment: the metadata then advertises
only `poll`, and a client registered for ping is refused with
`unauthorized_client` (`Server.CheckClientRegistration` reports one when
you register it). The notification endpoint is
whatever the client registered, so under `AssuranceProduction` a
notifier of your own must implement `server.BackchannelNotifierAssurance`
and declare `OutboundHardened` — a promise to send as `backchannelhttp`
does (refusing non-public addresses, following no redirects, with
timeouts and a bounded response read) — or `server.New` refuses it.
`backchannelhttp.New` declares it only when its `Config.Transport` grants
no loopback exception (`AllowsLoopback`). `Dependencies.BackchannelHints`
can refuse a hint naming nobody (`unknown_user_id`) before the request is
stored. Without it, a `login_hint` or `login_hint_token` isn't checked
at all: the request is stored and acknowledged whatever it names, and
your application finds out only when it tries to reach that user. An
`id_token_hint` is always verified: one that isn't an ID token this
server issued to the client is refused with `invalid_request`, and only
the user it names can approve the request. A hint only says whose
device to ask: the user's approval there is what authenticates them.
The binding message is free text the client wrote, so show it as such,
beside what you describe from the request itself.

**The user's device: what's waiting for them.** The authentication
device has to find the requests awaiting its user, on whichever
instance it reaches. Set `Dependencies.BackchannelSubjects` to a
`server.BackchannelSubjectResolver` that maps a request's hint to the
user it names, and `Dependencies.BackchannelInbox` (`memstore.NewBackchannelInbox()`
to start, sqlstore's `db.BackchannelInbox()` in production, with a
Sealer). Each request is then filed under its user before it's
stored, and `srv.ListBackchannelInteractions(ctx, subject)` lists what
awaits them: each entry's `Interaction` to show, a page-safe `ID` to
link to, and the `Handle` to complete it with, which stays on your
server. A request leaves the inbox once decided, or when it expires.
Each request listed costs store reads, so pass the listing your
request's context: once it ends, the listing reads no more and fails
with the context's error, rather than returning part of the inbox. An
entry whose request is gone is left out: the backchannel store says so
by wrapping `storage.ErrBackchannelAuthenticationNotFound`, as `memstore`
does, and `sqlstore` from the release that wraps it, or its client is
no longer registered. An entry it can't read, one whose record won't
decode or whose request a store couldn't answer for or refused any
other way, doesn't hide the rest: it returns what it could read with an
error for each entry it couldn't, so treat any error as a possibly
incomplete list. With a store that doesn't wrap the sentinel, an entry
left behind for a request the store no longer holds is reported this
way until it expires.

The resolver also binds the request to that user: an `Authorize` for
anyone else is a failed authentication (`access_denied`). That matters
because the inbox holds handles: give it storage that encrypts at rest,
and the binding means a handle read from it still can't be approved by
another account. The resolver refuses a hint as `BackchannelHints`
does (`server.ErrUnknownUserID`), so it can stand in for it. For an
`id_token_hint` it must return the user the hint names: when the server
can tell who that is, always for a client with public subject
identifiers, a resolver naming someone else refuses the request with
`server_error`.
`srv.DenyBackchannelInteractions(ctx, subject, reason)` denies every
request awaiting a user at once, when their account closes, say: each
client gets `access_denied`, a ping client is notified, and the inbox
empties. Every denial is recorded before any client is notified, so a
client whose endpoint doesn't answer can't hold up the others; the
notifications then go out eight at a time, each taking up to the
notifier's timeout, and the call returns once they're done. Run it on a
context that isn't tied to an interactive request's deadline, such as
`context.WithoutCancel(r.Context())` or a background job's: with a
store that honours it, a context that ends early leaves the remaining
requests pending. To empty an inbox for good, have
`BackchannelSubjects` stop resolving the user's hints first, then call
it again until `ListBackchannelInteractions` lists nothing. A request
already decided (one left listed because its removal from the inbox
failed), expired, or gone from the store since it was listed is passed
over and its entry removed; any other refusal, or an entry the listing
couldn't read, is reported in the error and stays listed. A store says
a request was already decided by wrapping
`storage.ErrBackchannelAuthenticationAlreadyDecided`, as `memstore`
does, and `sqlstore` from the release that wraps it: with a store that
doesn't, such an entry is reported each time until it expires.

**How much an inbox holds.** Any registered CIBA client can name a user
whose hint it knows, so the inbox is capped. A user may have at most
`Limits.MaxPendingBackchannelAuthenticationRequests` requests pending
at once (32 when left zero), and at most
`Limits.MaxPendingBackchannelAuthenticationRequestsPerClient` of them
from any one client (8), so no single client can fill it alone. A
request past either cap is refused with `access_denied` and HTTP 403,
CIBA §13's answer for a request the provider itself denies, before
it's stored; the client can try again once the user has decided, or
some of its requests have expired. A request refused, or one the
server couldn't store, leaves the inbox again, even if its client has
hung up: neither the filing nor the removal ends with the request's
context, since a database client can return as soon as that ends
while the database goes on to commit the filing. Each has a 30-second
timeout of its own instead. Only a store that fails to remove an
entry, or that stalls on a filing past that timeout and commits it
later, leaves the entry behind, counted until the request expires. A
request counts from the moment it's filed, so requests filed at the
same moment can be refused together, but are never admitted together
past a cap. An inbox of your own must show each add at once for this
to hold, as `storage.BackchannelInbox` says.
`server.RecommendedLimits()` sets both caps to those defaults, and
`server.New` refuses a negative one. Without an inbox, nothing is
counted.

The caps bound what one user's inbox holds, not how fast a client
sends requests. So also:

- Rate-limit the backchannel authentication endpoint per client, in
  front of `BeginBackchannelAuthentication`: each request is verified,
  and written to the store, before a cap can refuse it.
- Keep `Limits.BackchannelAuthenticationRequestLifetime` short, minutes
  rather than an hour: a request counts against the caps, and is
  listed, until it's decided or expires. `AssuranceProduction` refuses
  more than an hour.
- With sqlstore, set `sqlstore.Options.ClientCacheTTL` (a few
  seconds), so a listing doesn't cost a client query for every request
  it shows.
- Prefer hints that work like a nonce, as FAPI-CIBA §7.2 recommends: a
  `login_hint` or `login_hint_token` the user is given to present, not
  an email address or account number anyone can learn. A client that
  can't learn a user's hint can't start an authentication they never
  asked for.

FAPI-CIBA §5.2.2 makes one more thing yours: the user must be able to
tell which request they're approving. Either each request carries a
unique authorization context you show them (a payment's amount and
payee in its authorization details, say), or you require a binding
message, which the consumption device shows too. This package can't
tell whether a request's details are unique to it, so by default it
accepts a request without `binding_message`. If yours can't be told
apart otherwise, set `Config.RequireBindingMessage`: a request without
one is then refused with `invalid_request`, and one whose
`binding_message` shows nothing (empty, only spaces, or only blank
Braille cells) with `invalid_binding_message`, before it's stored or
shown to anyone.

Whether or not it's required, a `binding_message` must be one the
authentication device can show as sent: at most 100 characters, with
no control or line-separator characters, no Unicode format
characters (bidi controls such as U+202E, zero-width characters such
as U+200B), which could reorder or hide part of it, and no other
default-ignorable characters, such as the Hangul fillers (U+3164),
which display as nothing. Anything else is refused with
`invalid_binding_message` (CIBA §13).

The request's other core parameters are bounded as a pushed request's
are: `login_hint` and `acr_values` at 4 KiB each, `scope` at the larger
of 4 KiB and the client's registered `AllowedScopes` joined with single
spaces, `id_token_hint` and `login_hint_token` at 16 KiB, `dpop_jkt` at
128 bytes and `requested_expiry` at 32, and `acr_values` may name at
most 32 values. A request over one of these bounds is refused with
`invalid_request`, before its hint is checked or anything is filed or
stored.

## Algorithms and TLS

The signed request and client assertions are verified against
`Config.Algorithms.BackchannelAuthenticationRequest` and
`Config.Algorithms.ClientAssertion`. `server.RecommendedAlgorithmSet()`
includes EdDSA (using Ed25519) alongside PS256 and ES256, and FAPIgo
deliberately allows it for CIBA too: FAPI 2.0 permits it, and FAPI-CIBA
ID1 §7.10, which names only PS256 and ES256, predates it. (`fapi.Ed25519`,
RFC 9864's name for the same algorithm, isn't in that set: list it to
accept it.) A deployment
that must match §7.10 exactly sets both allow-lists to
`server.FAPICIBAAlgorithmSet()`, PS256 and ES256; the metadata then
advertises only those. §7.10 binds what the server signs too, and a
CIBA client's ID tokens are signed with the algorithm its registration
(`IDTokenSigningAlgorithm`) chooses from `Config.Algorithms.IDToken`,
so such a deployment also limits that set to PS256 and ES256, or
registers each CIBA client for one of them. `ClientAssertion` and
`IDToken` apply to the redirect flow as well.

`server.FAPIRWTLSCipherSuites` and `fapihttp`'s client transport offer
the ECDHE AES-GCM TLS 1.2 suites. FAPI-CIBA §7.9 lists the RSA ones;
the ECDSA ones are there for ECDSA certificates, as FAPI 2.0's BCP 195
baseline permits, and a server with an RSA certificate never
negotiates them.

## See it running

[decoupled-checkout](../../examples/decoupled-checkout/README.md): a till
that pays by polling, and a budgeting app linked by ping.

- The server's endpoints are in
  [`checkout/bank.go`](../../examples/decoupled-checkout/checkout/bank.go);
  the polling till is
  [`checkout/till.go`](../../examples/decoupled-checkout/checkout/till.go),
  and the ping client is
  [`checkout/pocketwise.go`](../../examples/decoupled-checkout/checkout/pocketwise.go).
- Its tour tries to charge more than was approved or charge twice, use
  the till's token from another device, and collect tokens a second time
  with the same `auth_req_id`; it also shows a misleading binding
  message, and a client asking for more than it's allowed, refused
  before the request reaches the phone.

[FAPI-CIBA]: https://openid.net/specs/openid-financial-api-ciba-ID1.html
[CIBA]: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html
