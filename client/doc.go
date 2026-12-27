// Package client implements the FAPI 2.0 relying-party (RP) role: the
// public API a client application uses to drive an authorization-code
// flow against a FAPI-conformant authorization server.
//
// [GETTING_STARTED.md] (step 10) walks through wiring a Client, and the
// demos under [examples/] run relying parties against authorization
// servers of their own.
//
// The package exposes workflow methods (BeginAuthorization,
// HandleAuthorizationResponse, ExchangeCode, CompleteAuthorization, for
// CIBA BeginBackchannelAuthentication and PollBackchannelAuthentication,
// and RefreshTokens to redeem the refresh token either flow issued,
// with TokenSetSealer to keep the tokens between them,
// BackchannelSessionSealer to keep a CIBA session between polls, and RevokeToken to
// tell the server when they're no longer needed, and, for OpenID
// Federation, EntityConfiguration to publish this client's own signed
// Entity Configuration)
// rather than low-level JWT, PAR or DPoP primitives — those live under internal/
// and are composed here behind a state machine that a caller cannot drive
// out of order. In particular, only this package may construct request
// objects and PAR submissions; verifying them is the server package's
// responsibility.
//
// Give Dependencies.HTTP a client from fapihttp.NewHTTPClient: the
// endpoints this client calls can come from metadata it fetched
// (NewFromDiscovery, DiscoverViaFederation) rather than from you, and
// fapihttp's transport refuses private, loopback and link-local
// addresses at dial time, so a hostile or compromised metadata document
// can't point this client's requests at internal hosts.
//
// OpenID Connect identity (an ID token, Subject, IDTokenClaims) is
// optional, and follows what the client asked for: ExchangeCode,
// PollBackchannelAuthentication and RefreshTokens populate
// TokenSet.IDToken/Subject/IDTokenClaims only when the token response
// actually carried an id_token (RefreshTokens keeps the original's when
// a refresh returns none). For a request without "openid", no ID token
// is a normal outcome, not an error, and TokenSet.HasIDToken is false.
// For one that asked for "openid" (or set max_age, which only an ID
// token's auth_time can satisfy, and which BeginAuthorization refuses
// without "openid"), ExchangeCode and PollBackchannelAuthentication
// refuse a token response without an ID token, as OIDC Core §3.1.3.3
// requires — see server's own package doc comment for the server side
// of that contract. A caller that only needs access tokens — no
// identity layer at all — can omit "openid" from
// BeginAuthorizationRequest.Scope entirely and use this package as a
// plain OAuth 2.0 + FAPI 2.0 client; setting Config.OAuthOnly makes
// that a checked configuration rather than a convention, and lets such
// a client omit Dependencies.IssuerKeys.
//
// RequestClientCredentialsToken (RFC 6749 §4.4) is the third, unrelated
// flow this package drives, for a machine-to-machine client with no end
// user at all: no BeginAuthorization/PAR, no browser hop, no session,
// and no ID token or refresh token, ever — a Config with neither the
// browser flow's endpoints nor Endpoints.BackchannelAuthentication set
// is a legitimate client_credentials-only client, not an incomplete
// one. Such a client, like a CIBA-only one, refuses BeginAuthorization
// and a callback with ErrorInvalidRequest, so an application routing
// callbacks between several clients can't crash on one routed to it by
// mistake. ClientCredentialsResource sends its token to a protected
// resource. Such a client authenticating with a TLS client certificate
// and holding mTLS-bound tokens signs nothing, and needs no
// Dependencies.Keys.
//
// ExchangePreAuthorizedCode redeems an OpenID4VCI 1.0 pre-authorized
// code (§6.1): a wallet's Credential Offer stands in for the browser
// flow, so it too needs no BeginAuthorization or session. It
// authenticates the client as the other token requests do — a Wallet
// Attestation under HAIP 1.0 — and its TokenSet refreshes and revokes
// like theirs.
//
// PublicClient is the one client here that authenticates no one: an
// OpenID4VCI wallet's, at an authorization server that redeems
// pre-authorized codes anonymously, outside FAPI 2.0 and HAIP 1.0. It
// redeems a code, refreshes and revokes, with DPoP proofs, over a
// Client's own transport and nonce handling, and presents the access
// token to a resource server, such as the Credential Issuer's Credential
// Endpoint, with ProtectedResource, as a Client does, and
// NewPublicTokenSetSealer keeps its tokens between launches. It does
// nothing else: no browser flow, CIBA or client credentials. Whether it
// takes a Bearer access token is a choice NewPublicClient requires
// (BearerTokens); ProtectedResource sends one with no DPoP proof.
//
// NewResourceClient presents a stored access token with neither client,
// for an application that kept the token and its DPoP key but not the
// configuration of the server that issued it: a wallet polling after a
// restart for a deferred credential (OpenID4VCI 1.0 §9), say, which
// contacts only the Credential Issuer. It returns the ResourceClient a
// client's ProtectedResource does, except that it knows no issuer to hold
// the token to.
//
// FetchUserInfo, VerifyIssuerJWS and ProtectedResource (a Client's or a
// PublicClient's), ClientCredentialsResource or NewResourceClient (via
// ResourceClient.Do) are the deliberate exceptions: a caller that reaches
// a protected resource beyond token issuance (the UserInfo endpoint, most commonly,
// which FetchUserInfo covers directly) needs both to sign a DPoP proof
// bound to that request and to check something else the authorization
// server signed, and the alternative —
// forcing that caller to hand-roll its own DPoP proof construction and
// to re-fetch and re-parse the issuer's JWKS on its own — is exactly
// the unhardened, uncoordinated-cache duplication this package exists
// to avoid. PublicJWKS is the same idea applied to publishing this
// client's own keys — the mirror image of server.PublicJWKS — so an
// embedder registering with an authorization server (out of band; this
// package has no dynamic client registration flow) doesn't have to
// hand-roll RFC 7517 JWK encoding for whatever it configured
// Dependencies.Keys/Dependencies.Decryption with. ClientAttestationHeaders,
// likewise, hands an embedder the attestation-based client
// authentication headers for a request it sends itself, built by the
// same code as this package's own requests, rather than a second copy
// of the PoP format.
//
// client must not import server. Where both roles need the same wire
// format or cryptographic operation, that logic belongs in internal/ and
// is used asymmetrically (e.g. internal/jarm verifies here, but signs in
// server; internal/requestobject signs here, but verifies in server).
//
// It follows the same hardening rules as server and resource (see
// ARCHITECTURE.md, "Design rules"): AuthorizationSession is opaque with
// no public constructor, and a SessionHandle can only be recovered from
// its own String form (ParseSessionHandle) — the caller keeps it with
// the user agent that began the flow, where only the application can
// have put it (package client/sessioncookie seals it into a cookie), the
// authorization request carries only a one-way digest of it as "state",
// and HandleAuthorizationResponse
// rejects a callback that doesn't carry the matching one — unless
// Config.CallbackBinding is CallbackBindingDeviceLocalStore, for a
// native app whose session store is its own (see "Native apps" below);
// HandleAuthorizationResponse returns a closed sum type
// rather than one struct with optional fields, so a caller can't assume
// every callback carries a code; every DPoP proof, request-object
// signature and client assertion is produced through Dependencies.Keys'
// operation-based Sign, keyed by purpose (ClientAuthentication,
// RequestObjectSigning, DPoPProofSigning) and algorithm — this package
// never constructs, holds or is handed a crypto.PrivateKey, the same model
// server uses for its own signing keys; TokenSet fields that carry raw
// token values use fapi.Secret so they can't leak into a log line by
// accident, and so does every other result holding a code, PKCE
// verifier, pending nonce, token, auth_req_id, notification token or
// request_uri, which prints and logs it as [REDACTED] (a SessionHandle's
// String is its wire value, for a cookie or form, which log/slog's text
// handler prints for one in an exported field of a struct, though it
// logs one given as an attribute as [REDACTED]; IDTokenClaims.Nonce, the
// validated claim of a completed flow, is a plain string, which TokenSet
// and the results holding one print); and
// a failure is a
// typed Error — with the server's own
// error response, when there was one, available through
// Error.ServerResponse — not a bare error the caller has to
// string-match.
//
// # Native apps
//
// A mobile or desktop app — a wallet, say — uses this package as any
// client does, with these differences:
//
//   - Registration. The authorization server registers the client as a
//     native app (storage.ApplicationTypeNative), so it may use a
//     private-use scheme redirect, preferably written with a single
//     slash (com.example.wallet:/callback) but also with an authority
//     (com.example.wallet://callback), or loopback http to 127.0.0.1 or
//     [::1]. For loopback on a port the operating system picks per flow,
//     set Config.RedirectURI without a port and pass the port as
//     BeginAuthorizationRequest.RedirectPort. The app still
//     authenticates: give each installation its own credentials, as
//     attestation-based client authentication does.
//   - Keys. Hold the DPoP and attestation keys in the platform's key
//     store (the iOS Keychain or Secure Enclave, the Android Keystore)
//     behind crypto.Signer, through keys.NewKeyManagerFromSigners with
//     keys.DeclareCustody(keys.KeyCustody{Durable: true}) — see
//     KeyCustody.Durable. Keep each key until the tokens bound to it are
//     discarded. The Secure Enclave signs ES256 only.
//   - Sessions. Dependencies.Sessions is the app's own durable storage
//     (a file, SQLite) in its data container, declaring Durable and
//     AtomicConsume (storage.Capabilities). A mutex makes Consume
//     atomic for one process; an extension or widget sharing the
//     container needs a file lock or a transaction.
//   - Relaunch. If the operating system stops the app while the user is
//     at the authorization server, the callback reaches a fresh process.
//     Build the Client again from the same Config, keys and session
//     store, and call CompleteAuthorization with the callback's
//     RawQuery. Set Config.CallbackBinding to
//     CallbackBindingDeviceLocalStore so it needs no SessionHandle, or
//     save Handle().String() on the device when the flow begins and
//     pass it back.
//   - Tokens. Keep them between launches sealed, with a TokenSetSealer
//     (NewPublicTokenSetSealer for a PublicClient's). When the app no
//     longer needs a refresh token, call RevokeToken with its TokenSet
//     before deleting the key it is bound to, so the server ends the
//     grant too; ErrorRevocationNotSupported means the server offers no
//     revocation endpoint, and the token can only be forgotten. An app
//     that keeps an access token without its server's configuration
//     presents it with NewResourceClient, and seals it itself: a
//     TokenSetSealer is made from the client that obtained the tokens.
//   - Errors. Error() may include text the authorization server wrote.
//     An app that hands errors to platform code — gomobile turns a Go
//     error into an NSError with Error() as its message — should map an
//     *Error to Code() and ServerResponse() in its own Go layer instead.
//
// [GETTING_STARTED.md]: https://gitlab.com/idfoundry/fapigo/-/blob/main/GETTING_STARTED.md
// [examples/]: https://gitlab.com/idfoundry/fapigo/-/tree/main/examples
package client
