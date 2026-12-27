// Package server implements the FAPI 2.0 authorization-server (AS) role:
// pushed authorization requests, the authorization endpoint state
// machine, token issuance, and the server's own discovery metadata and
// published keys.
//
// [GETTING_STARTED.md] walks through wiring a Server end to end, and each
// demo under [examples/] runs one with the relying parties it serves.
//
// The package exposes workflow methods — PushAuthorizationRequest,
// BeginAuthorization, CompleteAuthorization, ExchangeAuthorizationCode,
// RefreshAccessToken, the CIBA methods BeginBackchannelAuthentication,
// LookupBackchannelInteraction (which reads a pending request back),
// CompleteBackchannelAuthentication and ExchangeBackchannelAuthentication,
// RequestClientCredentialsToken, RevokeToken (RFC 7009 token revocation),
// RevokeGrant, BuildAuthorizationErrorRedirect,
// SignUserInfoResponse, Metadata, PublicJWKS and (for OpenID Federation)
// EntityConfiguration and HistoricalKeys — that only ever consume client-generated
// artefacts and validate them against server-held state and policy.
// AuthenticateAttestedClient and VerifyTokenRequestBinding serve an
// embedder's own grant at the token endpoint (Config.AdditionalGrantTypes)
// — OpenID4VCI's pre-authorized_code, say — with exactly the checks,
// and the replay records, this package's own grants use
// (VerifyTokenRequestDPoP, for a grant without client authentication);
// IssueAccessToken issues its access token, as revocable as this
// package's own, and with it, when asked, a refresh token that
// RefreshAccessToken redeems like its own. They are
// scoped to one endpoint's client authentication and sender-constraint
// checks, not generic JWT primitives. CheckClientRegistration checks a
// client's registration against this server's configuration (a Rich
// Authorization Request type Config.RAR doesn't register), for an
// application to call when it registers a client. Metadata and PublicJWKS are the
// exceptions: Metadata describes the server itself rather than
// processing a request, and is derived from Config and from which
// Dependencies are set, with no dependency I/O; PublicJWKS reports this
// server's own current public keys rather than validating anything a
// caller supplied.
// SignUserInfoResponse is likewise not itself a protocol endpoint — it
// gives an embedder's own UserInfo HTTP handler (this package never
// implements one — see identity_claims.go) a ready-made signed, and
// optionally encrypted, artifact to serve, the same relationship
// issueIDToken already has with the token endpoint. The package must
// never expose the client
// package's request-building functionality, a generic
// HandleRequest(map[string]any), or a bare ValidateJWT(token string) —
// and must not import client. The two roles are independently usable
// and have distinct trust boundaries, state machines and failure modes.
//
// A TokenRequestDPoPVerifier (NewTokenRequestDPoPVerifier) is
// VerifyTokenRequestDPoP's check at a token endpoint no Server serves —
// a Credential Issuer that serves only the pre-authorized code grant,
// say — built from an assurance level and deployment, the token
// endpoint's URL, the DPoP algorithms and limits, replay and nonce
// stores, a clock, a random source and an audit sink alone.
// Where a Server serves the token endpoint, VerifyTokenRequestDPoP is
// the check.
//
// Shared wire formats and cryptographic primitives (JOSE parsing, JWK
// validation, DPoP proof verification, client assertion and request
// object verification) live under internal/ and are used here on the
// verification side only.
//
// Public API shape rules current code follows (see ARCHITECTURE.md rule
// 7 for the full target list):
//
//   - PushAuthorizationRequest carries a raw, lossless FormRequest
//     (ordered FormParameter list, not url.Values), so the server — not
//     an HTTP adapter — detects duplicate parameters.
//   - RequestURI and InteractionHandle are opaque: only Server issues
//     one (ParseInteractionHandle restores a handle from its String
//     form, a cookie's say). An InteractionHandle is
//     single-use — a second CompleteAuthorization with the same handle
//     fails — and a request_uri is single-use at the point of
//     authorization (FAPI 2.0 Security Profile §5.3.2.2 note 3):
//     BeginAuthorization may be called with it again, for a reload, up
//     to eight times, until one interaction begun from it completes,
//     after which it fails. Until then it is a bearer value; see BeginAuthorization. An authorization
//     code is likewise single-use: a second ExchangeAuthorizationCode
//     with the same code fails. Only an exchange presenting the
//     code_verifier, redirect_uri and DPoP key the code was issued for
//     finds it, so any other neither spends the code nor counts as its
//     reuse, which revokes what it issued. A refresh token is deliberately not
//     rotated — FAPI 2.0 Security Profile Final §5.3.2.1 says an
//     authorization server "shall not use refresh token rotation except
//     in extraordinary circumstances" — so it stays valid for repeated
//     use until it expires or is revoked, and is bound to the client it
//     was issued to — only that client, authenticating itself, can
//     redeem it.
//   - A grant can be revoked as a whole: an application that names it
//     when authorizing (GrantedAuthorization.GrantID) can later call
//     RevokeGrant, which stops its authorization code, its refresh
//     token, an approved CIBA auth_req_id, and — at a resource.Verifier
//     reading the same revocation store — every access token issued
//     from it.
//   - The client's authentication requirements reach the application
//     (InteractionRequest.ACRValues, EssentialACRValues, MaxAge,
//     HasMaxAge and Prompt), and max_age, prompt=login and an essential
//     acr request are enforced: CompleteAuthorization answers
//     login_required when the authentication time the application
//     reports is older than max_age allows, or, for prompt=login,
//     earlier than the request, or when its acr isn't one of the
//     essential values requested through the "claims" parameter (OIDC
//     Core §5.5.1.1). The "claims" parameter itself is bounded, at
//     16 KiB, 256 claims per location, 64 values per claim and 32
//     essential acr values;
//     beyond any of those, or when it isn't valid UTF-8 or holds an
//     unpaired surrogate escape, the request is invalid_request. A request
//     naming its end user, by an id_token_hint this server issued to
//     the client or a "claims" sub value
//     (InteractionRequest.RequiredSubject), is answered with
//     login_required when someone else authenticates (OIDC Core
//     §5.5.1). The client's presentation preferences reach it too
//     (InteractionRequest.UILocales, ClaimsLocales and Display), never
//     failing a request: malformed values are dropped (OIDC Core §15.1).
//     Server.VerifyIDTokenHint checks an id_token_hint the same way for
//     flows outside this package, such as RP-Initiated Logout. Every
//     grant records the sub its client gets for the user, derived once
//     when the grant is issued and reused by every ID token and access
//     token from it, refreshes included, and Server.ClientSubject gives
//     the same sub for comparing a user with one a client sent;
//     Server.ResolveClientSubject and ResolveIDTokenHint map a client's
//     sub back to its user wherever pairwise subs can be mapped back. A
//     pairwise client's access tokens never carry the internal subject
//     where the client can read it: OpaqueAccessTokens keeps it in the
//     server-side record, and with a reversible deriver (one that
//     implements pairwise.Lookup) a resource server maps a JWT access
//     token's pairwise sub back to it.
//   - AuthorizationAction (from BeginAuthorization) and AuthorizationResult
//     (from CompleteAuthorization) are closed sum types, not structs with
//     optional fields, so a caller can never mistake a local error for a
//     safe redirect. InteractionResult (the input to CompleteAuthorization)
//     is likewise closed, buildable only via Authorize, Deny,
//     DenyLocally, AuthenticationFailed or InteractionNeeded — never
//     assembled field-by-field.
//   - Error carries an OAuth ErrorCode and an HTTP status alongside a
//     PublicDescription safe to put in a response body; the underlying
//     cause is available via Unwrap for logs only.
//   - New fails unless every dependency (client lookup, transaction
//     store, grant store, replay store, client key resolution, this
//     server's own signing key manager, access-token issuer, revocation,
//     client-certificate trust, clock, randomness) is present, and
//     unless every configured limit, endpoint and algorithm is valid,
//     and Config.Subjects states the kind of sub each client sees
//     (PublicSubjects keeps every sub as before); with a one-way
//     deriver the access-token issuer must be OpaqueAccessTokens, unless
//     Dependencies.PairwiseSubjectResolver maps subs back.
//     Config.Profile additionally requires a JARM algorithm under
//     ProfileFAPISecurityWithMessageSigning. AssuranceProduction
//     additionally requires an AuditSink, stores and key sources that
//     declare production capabilities (storage.StoreAssurance,
//     keys.KeySourceAssurance, including the attester key source of
//     RegisteredAttesterKeys), signing keys, and a pairwise deriver's,
//     with declared durable custody (keys.KeyCustodyAssurance), a custom
//     AccessTokenIssuer that declares what it relies on
//     (AccessTokenIssuerAssurance), crypto/rand.Reader as
//     Dependencies.Random, a hardened CIBA notifier
//     (BackchannelNotifierAssurance) when CIBA is configured, a client
//     attestation status checker that checks its own configuration
//     (ClientAttestationStatusAssurance) with attestation-based client
//     authentication, no loopback exception on
//     Dependencies.FederationHTTP, and https issuer, endpoint and mTLS
//     alias URLs — see AssuranceProduction.
//   - Every access token this server issues is sender-constrained,
//     either by DPoP (RFC 9449) or by the client's mTLS certificate (RFC
//     8705 §3), per the client's registered SenderConstrain. Under DPoP,
//     ExchangeAuthorizationCode and RefreshAccessToken each require a
//     valid DPoP proof bound to the token endpoint and reject a replayed
//     proof jti the same way they reject a replayed client assertion or
//     request object. RefreshAccessToken does not require the proof to
//     come from the key the refresh token was first issued under: every
//     client here is confidential and authenticates at the token
//     endpoint, and RFC 9449 §5 binds a confidential client's refresh
//     token to that client authentication rather than to a DPoP key.
//     Each new access token is bound to the key of the proof presented
//     with it. Bearer
//     (non-sender-constrained) tokens are not supported.
//   - An ID token is issued alongside the access token exactly when the
//     (possibly refresh-narrowed) granted scope includes "openid";
//     nonce, auth_time, acr and amr come from what CompleteAuthorization
//     originally recorded — a refreshed ID token omits nonce, since that
//     claim only ever bound the *original* ID token to the authorization
//     request that requested it. A refresh token is issued exactly when
//     the granted scope includes "offline_access", matching common OIDC
//     practice: leave it out of the grant when the user hasn't consented
//     to it (see GrantedAuthorization.Scope). Config.OAuthOnly makes this server a pure OAuth 2.0 AS:
//     "openid" is refused as a requested scope at PAR and in the
//     client_credentials grant, and CIBA, whose requests must ask for
//     it, can't be enabled alongside, so it can never end up in a
//     granted scope for the above to act on, and Metadata omits every
//     field that would otherwise claim ID token support.
//   - RefreshAccessToken lets a client narrow, but never widen, the
//     scope it originally received — a widening request fails with
//     ErrorInvalidScope rather than silently clamping to the original
//     grant.
//   - Config.Profile controls whether a pushed authorization request may
//     submit its authorization parameters as a signed request object,
//     as plain form parameters, or (ProfileFAPISecurity) either —
//     ProfileFAPISecurityWithMessageSigning requires a request object at
//     PAR and produces a JARM-signed authorization response;
//     ProfileFAPISecurity produces a plain-query-parameter redirect.
//     Success and error redirects are built by the same code path, so an
//     error response gets the same integrity treatment a success
//     response does.
//   - Config.Algorithms is a server-wide algorithm allow-list, checked
//     in addition to each client's own registered algorithm — a
//     misregistered client cannot use an algorithm the operator has
//     disabled server-wide.
//   - Every non-JARM authorization response carries an "iss" parameter
//     identifying this server (RFC 9207), so a client can detect a
//     response mixed up between two authorization servers; a JARM
//     response's own "iss" claim serves the same purpose instead, so it
//     isn't duplicated as a query parameter.
//   - Metadata reports what this server actually enforces, not a fixed
//     capability list — e.g. RequirePushedAuthorizationRequests is
//     always true (BeginAuthorization never accepts anything but a
//     request_uri), while RequireSignedRequestObject and
//     AuthorizationSigningAlgValuesSupported are populated only under
//     ProfileFAPISecurityWithMessageSigning, matching what
//     PushAuthorizationRequest and CompleteAuthorization actually do
//     for the configured profile.
//   - PublicJWKS returns the union (a key published for several
//     purposes appears once; a kid naming two different keys is an
//     error) of
//     Dependencies.Keys' current public key for every signing purpose
//     Config declares active, plus an access-token signing key from
//     Dependencies.AccessTokens if it has one to publish (JWTAccessTokens
//     does, on its own KeyManager, independent of Dependencies.Keys;
//     OpaqueAccessTokens doesn't — nothing to verify a signature
//     against) — never a private key, and never a key for a purpose
//     (e.g. JARM under ProfileFAPISecurity) this server isn't actually
//     configured to use. PublicJWK exposes only KeyID and MarshalJSON;
//     there is no way to extract anything from it this package didn't
//     already treat as public.
//
// [GETTING_STARTED.md]: https://gitlab.com/idfoundry/fapigo/-/blob/main/GETTING_STARTED.md
// [examples/]: https://gitlab.com/idfoundry/fapigo/-/tree/main/examples
package server
