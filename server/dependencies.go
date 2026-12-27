package server

import (
	"io"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/storage"
)

// Dependencies are this server's injected collaborators. New rejects a
// nil value for every field whose comment calls it required; Audit's
// requirement depends on Config.Assurance. A field its comment calls
// optional may be nil, and the comment says what the server then does
// without it, which is never to install something in its place — there
// is no implicit fallback for any of them (no silently-installed
// in-memory store, no default clock, no default randomness source). A
// field added in a later release is optional. New also rejects, in
// every field, a typed nil: an
// interface holding a nil pointer (or nil map, slice or func), which
// isn't == nil but would fail on the first call.
type Dependencies struct {
	// Clients resolves a registered client by ID.
	Clients storage.ClientRepository

	// Transactions persists pushed-authorization-request and
	// interaction state.
	Transactions storage.TransactionStore

	// InteractionLookup, if set, reads an in-progress interaction back
	// from Transactions' storage without consuming it, for
	// LookupInteraction: give the lookup built on the same storage
	// (memstore.NewInteractionLookup for a memstore TransactionStore,
	// sqlstore's DB.InteractionLookup for sqlstore's).
	// Nil leaves LookupInteraction unavailable, and the login UI carries
	// the InteractionRequest itself, as server/interactioncookie does by
	// default. Under
	// AssuranceProduction it must declare storage.StoreAssurance like
	// Transactions (Durable, and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled).
	InteractionLookup storage.InteractionLookup

	// PushedRequestLookup, if set, reads a pushed authorization request
	// back from Transactions' storage without beginning an interaction
	// for it, so BeginAuthorization refuses a request_uri that is
	// unknown, expired, already used or presented with another client_id
	// before it writes anything: give the lookup built on the same
	// storage (memstore.NewPushedRequestLookup for a memstore
	// TransactionStore). A TransactionStore wrapper that changes how
	// references are keyed needs a lookup that keys them the same way,
	// or every request_uri is refused. Nil leaves BeginAuthorization as
	// it was: it claims an interaction slot in Replay for every
	// request_uri it's given, and only then does Transactions refuse the
	// unusable ones (see Replay). Under AssuranceProduction it must declare
	// storage.StoreAssurance like Transactions (Durable, and
	// CrossInstanceConsistent with DeploymentHorizontallyScaled).
	PushedRequestLookup storage.PushedRequestLookup

	// Grants persists issued authorization codes and refresh tokens. One
	// that is also a storage.GrantRefreshTokenRevoker (memstore's is, as
	// are sqlstore's DB.Grants and DB.BatchingGrants from sqlstore
	// v0.10) lets RevokeGrant, and the reuse of an authorization code,
	// revoke the grant's refresh tokens in the store as well (see
	// RevokeGrant). A store of your own must refuse a refresh token
	// stored up to an hour after its hash was revoked, and accept the
	// revocation of a hash it holds no token under, as
	// storage.GrantStore's RevokeRefreshToken requires: RevokeListedGrant
	// and RevokeSubjectGrants can revoke a refresh token before its
	// issuance has stored it, and the server revokes tokens already
	// revoked, or already gone, in the normal course.
	Grants storage.GrantStore

	// GrantRegistry, if set, records each grant the server issues a
	// refresh token for, by the end user who granted it, for ListGrants
	// and RevokeListedGrant: a "connected apps" page, or revoking a
	// user's grants when their account closes. Nil leaves both
	// unavailable. A grant is recorded before its refresh token is
	// stored, so a recording failure fails the token request rather than
	// issuing a refresh token the registry doesn't list. A
	// RevokeListedGrant or RevokeSubjectGrants racing the issuance, once
	// it has listed the grant, either fails the token request or revokes
	// the refresh token the request was issued. Grants must keep a
	// revocation that reaches it before the token does (see Grants), and
	// the server doesn't rely on that alone: the issuance confirms the
	// grant is still recorded once it has stored the token, and the
	// revocation revokes the token again once it has deleted the grant's
	// entry. Under AssuranceProduction it must declare
	// storage.StoreAssurance (Durable, and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled).
	GrantRegistry storage.GrantRegistry

	// Replay detects reuse of a client assertion's, request object's,
	// signed backchannel authentication request's, Client Attestation
	// PoP's or DPoP proof's jti. BeginAuthorization also counts there,
	// in the namespace "server:authorization-interaction", the
	// interactions each request_uri begins: one 32-byte record per
	// interaction, kept Limits.PushedRequestLifetime plus twice
	// Limits.MaxClockSkew. Those writes come before anyone has
	// authenticated, so without PushedRequestLookup a request with any
	// client_id and any request_uri of this server's form leaves one,
	// whether or not the request_uri exists. Size the store for the
	// authorization endpoint's request rate as well as for the jtis, and
	// rate-limit the endpoint.
	Replay storage.ReplayStore

	// ClientKeys resolves a registered client's verification keys.
	ClientKeys keys.ClientKeySource

	// ClientEncryptionKeys resolves a registered client's encryption
	// keys, for issuing it an encrypted ID token (OIDC Core §2) or
	// UserInfo response (§5.3.2).
	// Required exactly when Config.Algorithms.IDTokenEncryptionKeyManagement/
	// IDTokenEncryptionContentEncryption, or their UserInfo counterparts,
	// are non-empty; nil otherwise —
	// most deployments never enable this, so it stays an opt-in
	// dependency rather than a mandatory one every embedder has to wire
	// up.
	//
	// It resolves the statically registered clients' keys. With
	// automatic registration configured (Config.AutomaticRegistration),
	// New wraps it in a federation.AutomaticClientEncryptionKeySource:
	// an automatically registered (federated) Relying Party is encrypted
	// to a key of its own Trust Chain-resolved metadata (its jwks or
	// jwks_uri), and this source is never asked for one, while every
	// client Clients registers statically is still resolved here alone.
	// A statically registered client with no key for its registered
	// algorithm gets server_error when its response is encrypted; a
	// federated Relying Party with none isn't registered.
	ClientEncryptionKeys keys.ClientEncryptionKeySource

	// Keys performs this server's own signing operations: JARM response
	// signing (when Config.Profile requires it), ID token signing (unless
	// Config.OAuthOnly), signed UserInfo responses (SignUserInfoResponse),
	// each under every algorithm in its Config.Algorithms set, and, with
	// Config.Federation, its Entity Configuration. Access-token
	// signing, when AccessTokens is
	// JWTAccessTokens, is that type's own concern — see its doc
	// comment.
	Keys keys.KeyManager

	// AccessTokens issues this server's access tokens. Required — pass
	// JWTAccessTokens{...} (the default), OpaqueAccessTokens{...}, or
	// your own AccessTokenIssuer. Under AssuranceProduction, your own
	// issuer must implement AccessTokenIssuerAssurance, so New can check
	// its signing keys and store as it checks the built-in issuers'. An
	// issuer of your own that signs JWT access tokens implements
	// AccessTokenKeyPublisher, so PublicJWKS publishes its keys; one
	// embedding JWTAccessTokens must.
	AccessTokens AccessTokenIssuer

	// Audit records security-significant events. Required when
	// Config.Assurance is AssuranceProduction; optional otherwise.
	// Recording is best-effort unless the sink implements
	// FailClosedAuditSink.
	Audit AuditSink

	// Revocation lets this server revoke an access token it already
	// issued, on detected authorization-code reuse (RFC 6749 §4.1.2:
	// "the authorization server SHOULD revoke (when possible) all
	// tokens previously issued based on that authorization code"), and
	// records the grants RevokeGrant revokes. It is read as well as
	// written: the server checks a grant before redeeming its code or
	// refresh token. Required, like every field above except
	// ClientEncryptionKeys and Audit — pass a real
	// storage.RevocationStore, the one the resource servers read, or
	// NoRevocation{} to explicitly decline (see NoRevocation's own doc
	// comment for why declining must be a visible choice; RevokeGrant
	// then fails).
	Revocation storage.RevocationStore

	// Clock supplies the current time. Under AssuranceProduction it
	// must declare ClockAssurance, as SystemClock does.
	Clock Clock

	// Random is the source of randomness for request_uri, interaction
	// handle, authorization code and DPoP nonce generation. Under
	// AssuranceProduction it must be crypto/rand.Reader itself.
	Random io.Reader

	// IdentityClaims resolves identity claim values (e.g. "name",
	// "email") to embed in an ID token when the granted scope included
	// "openid". Optional — nil means no identity claims are ever added,
	// which is a permitted response to the "claims" request parameter
	// (see IdentityClaimsSource), not an error.
	IdentityClaims IdentityClaimsSource

	// Nonces persists DPoP nonces this server issues and checks for
	// requests to the PAR, token and backchannel authentication
	// endpoints (RFC 9449 §8). Set it (and Config.Limits.DPoPNonceLifetime)
	// to have this server challenge a DPoP proof carrying no valid
	// nonce with use_dpop_nonce, and hand out its current nonce on every
	// successful call. One shared store covers every endpoint — a nonce
	// issued from a PAR response is valid at the token endpoint and vice
	// versa, the same way resource.Dependencies.Nonces covers every
	// protected-resource endpoint uniformly rather than one store per
	// endpoint. A nonce stays valid until it expires, for any number of
	// proofs (see storage.NonceStore); the server stores a new one only
	// when half of Config.Limits.DPoPNonceLifetime has passed.
	//
	// A server nonce is what keeps a DPoP proof from being made ahead of
	// time: without one, a proof's freshness rests on the "iat" the
	// client chose, so an attacker able to have a client generate proofs
	// for later, or to capture them, can use one until it ages out (RFC
	// 9449 §11, the FAPI 2.0 attacker model's A5). The cost is one extra
	// round trip on a client's first request, and another when the nonce
	// it holds has expired: the client retries once with the nonce the
	// challenge carried.
	//
	// Required under AssuranceProduction: pass a store — shared by every
	// instance behind the same issuer, since a nonce one instance issues
	// must be valid at the next, and declaring storage.StoreAssurance
	// (Durable, and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled) — or NoDPoPNonces{} to explicitly
	// decline. Under AssuranceDevelopment nil also declines. Never share
	// it with a resource server's resource.Dependencies.Nonces (see
	// that field's own doc comment).
	Nonces storage.NonceStore

	// Backchannel persists CIBA backchannel authentication requests.
	// Required exactly when Config.Endpoints.BackchannelAuthentication
	// is set; nil otherwise — CIBA is an entirely optional capability,
	// like ID token encryption's ClientEncryptionKeys.
	Backchannel storage.BackchannelAuthenticationStore

	// BackchannelNotifier dispatches a CIBA §10.2 ping notification once
	// a backchannel authentication request reaches a decision. Required
	// exactly when Config.Endpoints.BackchannelAuthentication is set —
	// the same condition Backchannel itself is required under — pass a
	// real implementation, or NoBackchannelNotifications{} to explicitly
	// decline (see that type's own doc comment for why).
	BackchannelNotifier BackchannelNotifier

	// BackchannelHints, if set, checks each CIBA backchannel
	// authentication request's hint before the request is stored, so a
	// request naming nobody this server can ask is refused with CIBA
	// §13's unknown_user_id (or expired_login_hint_token) instead of
	// being stored and left for the embedder to deny — see
	// BackchannelHintChecker. It runs only after the client has
	// authenticated, so only a registered CIBA client can learn whether a
	// hint names a known user. Nil accepts every hint, as before: the
	// embedder resolves the hint from BackchannelInteractionRequest.Hints
	// and denies the request if it names nobody. Ignored unless
	// Config.Endpoints.BackchannelAuthentication is set.
	BackchannelHints BackchannelHintChecker

	// BackchannelSubjects, if set, resolves each CIBA request's hint to
	// the end user it names, after BackchannelHints, and binds the
	// request to them: only that user may approve it, and anyone else's
	// Authorize is a failed authentication. It's what
	// BackchannelInbox files a request under. Its errors refuse the
	// request as BackchannelHints' do. Ignored unless
	// Config.Endpoints.BackchannelAuthentication is set.
	BackchannelSubjects BackchannelSubjectResolver

	// BackchannelInbox, if set, keeps each pending CIBA request under the
	// end user BackchannelSubjects resolved it to, for
	// ListBackchannelInteractions: what the user's authentication device
	// shows, from any instance. It needs BackchannelSubjects. A request
	// is filed before it's stored, so a filing failure fails the
	// request, and one past a cap on its user's pending requests
	// (Limits.MaxPendingBackchannelAuthenticationRequests,
	// MaxPendingBackchannelAuthenticationRequestsPerClient) is refused
	// with access_denied. The server's writes to it, filing a request and
	// removing one decided, refused or not stored, don't end with the
	// caller's context, which net/http ends when a client hangs up, so a
	// client can't leave entries behind that count against those caps:
	// each has a 30-second timeout of its own instead, and a store that
	// stalls can hold the call that long for each write, even after its
	// context has ended. Its entries hold the requests' backchannel
	// authentication handles, so give it storage that encrypts at rest.
	// The subject binding means a handle read from it can still only be
	// approved by the user it was filed for; it can still end the
	// request, though, as any handle can: CompleteBackchannelAuthentication
	// records a Deny, or an approval by someone else, for whoever presents
	// the handle. Under AssuranceProduction it must declare
	// storage.StoreAssurance (Durable, and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled). At any level, an inbox of your own
	// must show each add at once, as storage.BackchannelInbox requires,
	// or requests filed at the same moment could be admitted together
	// past a cap.
	// Ignored unless Config.Endpoints.BackchannelAuthentication is set.
	BackchannelInbox storage.BackchannelInbox

	// ClientCredentialsRARPolicy decides which Rich Authorization
	// Requests (RFC 9396) detail objects a client_credentials token
	// request is entitled to receive — see RARPolicy's own doc comment.
	// Optional, like IdentityClaims, but unlike IdentityClaims its
	// absence is not permissive: a client_credentials request naming
	// authorization_details with no policy configured is refused, not
	// silently granted everything Config.RAR happens to have registered.
	ClientCredentialsRARPolicy RARPolicy

	// AuthorizationCodeRARPolicy and CIBARARPolicy are the Authorization
	// Code and CIBA grants' own request-time counterparts of
	// ClientCredentialsRARPolicy — a gate on the Rich Authorization
	// Requests (RFC 9396) details a client may put to a resource owner on
	// each grant, consulted before the request is ever stored or shown to
	// one. Which types it may request at all is its registration's
	// (storage.RegisteredClientConfig.AuthorizationDetailsTypes), checked
	// first. For Authorization Code, that
	// means at PAR submission time (checkExtensions) — FAPI 2 makes PAR
	// mandatory for this grant, so PAR is simply where its own request
	// arrives, not a distinct grant of its own; the field is named for
	// the grant it gates, not the endpoint. See RARPolicy's own doc
	// comment for the full contract, including why an unconfigured
	// policy refuses rather than falling back to "anything the client is
	// registered for is requestable" — the resource owner's own
	// approval (GrantedAuthorization.AuthorizationDetails) remains the
	// primary entitlement check for these two grants regardless of
	// whether either field is set; this only narrows what a client may
	// put in front of that resource owner in the first place.
	//
	// Deliberately two independent fields, not one shared between the
	// two grants: leaving one unset refuses authorization_details on
	// that grant while the other permits them. Pass the same value to
	// both when symmetric behavior is what's wanted; a policy that
	// treats them differently reads RARPolicyRequest.GrantType.
	AuthorizationCodeRARPolicy RARPolicy
	CIBARARPolicy              RARPolicy

	// FederationHTTP performs every outbound fetch OpenID Federation
	// 1.0 §12.1 "Automatic Registration" needs to resolve an
	// automatically-registered Relying Party's own Trust Chain —
	// through fapihttp's own hardened protections (ARCHITECTURE.md
	// design rule 6), the same primitive federation.Resolver itself
	// requires. Required exactly when
	// Config.AutomaticRegistration.TrustAnchors is set; nil otherwise —
	// like ClientEncryptionKeys/Backchannel, an opt-in dependency this
	// server never touches unless the corresponding Config capability
	// is enabled.
	//
	// Build it with fapihttp.NewFetcher over fapihttp.NewHTTPClient's client: the
	// Entity Identifiers it fetches come from Relying Parties, and only
	// that transport checks the address it actually dials, which is what
	// holds under DNS rebinding. Under AssuranceProduction, New refuses a
	// fetcher that isn't fapihttp.Fetcher.HardenedForProduction (one over
	// any other HTTPClient, a transport changed since NewClient built it,
	// or a loopback exception on either). Resolution runs for a client_id
	// before the client is authenticated, and fetches URLs the named
	// Entity Identifier's statements choose before any is trusted (see
	// federation.Resolver.Resolve), so every host this fetcher can reach,
	// any in its fapihttp.FetcherConfig.AllowedPrivateHosts included, can be
	// sent a GET by an unauthenticated caller. Its
	// fapihttp.FetcherConfig.RequestTimeout bounds each of those fetches, and
	// Config.AutomaticRegistration.MaxResolutionDuration all of one
	// client_id's together.
	FederationHTTP *fapihttp.Fetcher

	// ClientCertificateTrust decides how chain-of-trust for a client
	// certificate is established before every
	// ClientAuthMethodTLSClientAuth/SAN* field-match check (subject DN,
	// SAN DNS/URI/IP/email — see their own doc comments in
	// storage.ClientAuthMethod). There is no default: pass
	// NoPKIClientAuthentication{} when no client uses those methods
	// (they're then refused), TrustedClientCAs{Roots: ..., Revocation:
	// ...} to have this package verify the chain and check it for
	// revocation itself, ClientCertificateChainVerifiedUpstream{} to skip
	// the check because the deployment's own TLS termination verifies
	// the chain, or, outside AssuranceProduction,
	// NoClientCertificateChainTrust{} to accept these methods with no
	// chain trust at all — see each type's own doc comment.
	// ClientAuthMethodSelfSignedTLSClientAuth is unaffected either way:
	// its thumbprint match already cryptographically binds the exact
	// certificate, so it needs no chain trust to begin with.
	ClientCertificateTrust ClientCertificateTrust

	// AttesterTrust decides how the key verifying a client's attestation
	// is established, for storage.ClientAuthMethodAttestation clients.
	// Required exactly when Config.AttestationBasedClientAuthentication
	// is set, with no default: pass X5CAttesterChain{...} to verify the
	// attestation's "x5c" certificate chain against trust anchors (HAIP
	// 1.0 §4.4.1) — choosing its IssuerBinding, which decides what ties
	// the certificate to the client's attester, and its Revocation — or
	// RegisteredAttesterKeys{Keys: ...} to use keys registered for each
	// attester, never ClientKeys. See both types' own doc comments, and
	// ClientAttestationStatus for whether an attestation that verifies
	// has since been withdrawn.
	AttesterTrust AttesterTrust

	// ClientAttestationStatus decides whether a Client Attestation that
	// has verified, with its PoP, is still valid — whether its attester
	// has since withdrawn it, through the attestation's "status" claim
	// (a Token Status List, draft-ietf-oauth-status-list, as OpenID4VCI
	// 1.0 Appendix E gives a Wallet Attestation) or however else the
	// attesters this server trusts publish it. It's asked on every
	// attestation-authenticated request; an error wrapping
	// ErrClientAttestationRevoked refuses the request with
	// invalid_client, any other error with server_error. See
	// ClientAttestationStatusChecker for when it runs, what it's given,
	// and what an implementation fetching status lists must do.
	//
	// Used only when Config.AttestationBasedClientAuthentication is set.
	// A checker implementing ClientAttestationStatusAssurance then checks
	// its own configuration when New builds the server, at every
	// assurance level. Under AssuranceProduction it is required: pass
	// your own checker, which must implement
	// ClientAttestationStatusAssurance, or
	// NoClientAttestationStatusCheck{} when your attesters publish no
	// status. Otherwise nil means no attestation's status is checked.
	// Whether the attester's own signing certificate has been revoked is
	// X5CAttesterChain.Revocation's to decide, not this.
	ClientAttestationStatus ClientAttestationStatusChecker

	// PairwiseSubjects derives the body of each pairwise sub (see
	// Config.Subjects and package pairwise): pairwise.NewReversible or
	// pairwise.NewReversibleWith (recommended; reversible), pairwise.NewMapping
	// (reversible, store-backed), pairwise.NewHMAC or pairwise.NewHMACWith
	// (one-way), or a Deriver of the embedder's own (run
	// pairwisetest.TestDeriverContract against it). Whether pairwise subs can
	// be mapped back to their users is whether it implements
	// pairwise.Lookup. Required when Config.Subjects' Default is pairwise,
	// and nil otherwise means no client can have pairwise subjects. Set
	// under a public Default, it gives a client registered as pairwise
	// pairwise subs, so Config.Subjects then needs a Prefix too, which
	// PublicSubjects doesn't set. Under AssuranceProduction it must
	// declare Durable key custody (keys.KeyCustodyAssurance), and
	// CrossInstanceConsistent with DeploymentHorizontallyScaled, since
	// every instance and restart must derive the same sub.
	PairwiseSubjects pairwise.Deriver

	// PairwiseSubjectResolver maps a pairwise sub back to its end user
	// from the embedder's own mapping (see pairwise.SubjectResolver for
	// what it must guarantee; FAPIgo trusts it). It only applies when
	// PairwiseSubjects is one-way (doesn't implement pairwise.Lookup),
	// where a sub can't otherwise be mapped back: with it, New accepts
	// self-contained (JWT) access tokens, which it otherwise refuses
	// there, and the server uses it to resolve hints that name a user by
	// their pairwise sub (and in ResolveClientSubject and
	// ResolveIDTokenHint). serverresource.NewVerifier passes it to the
	// verifier it builds; a separate resource server must be given the
	// same one, and must be the OP's own.
	// Under AssuranceProduction it must declare Durable custody
	// (keys.KeyCustodyAssurance), and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled. Leave it nil otherwise.
	PairwiseSubjectResolver pairwise.SubjectResolver

	// ResourcePolicy decides RFC 8707 resource indicators
	// Config.Resources doesn't list (see ResourcePolicy). Optional:
	// leave it nil to accept exactly Config.Resources. Setting it alone,
	// with Config.Resources empty, also enables resource indicators.
	ResourcePolicy ResourcePolicy
}
