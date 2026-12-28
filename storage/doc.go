// Package storage defines the persistence contracts used by client and
// server, plus the replay-detection primitive they can both safely share.
//
// Client and server state have different semantics and must not be
// collapsed into one generic CRUD interface: client_repository.go
// defines the server's registered-client lookup, transaction.go defines
// the server's PAR transaction store — CreatePAR persists a pushed
// authorization request, BeginAuthorization retrieves one (repeatably,
// until an interaction for it completes) and associates it with a new
// interaction handle, and CompleteAuthorization atomically retrieves and
// consumes that interaction and, with it, the request — grant.go defines the server's authorization-code and
// refresh-token store — CreateAuthorizationCode/CreateRefreshToken each
// persist one, RedeemAuthorizationCode/RedeemRefreshToken each
// retrieve one (an authorization code single-use, a refresh token
// reusable until it expires or is revoked) — access_token.go
// defines AccessTokenStore, the storage-backed alternative to a
// self-contained JWT access token (CreateAccessToken/LookupAccessToken
// only — existence and expiry, never revocation, see that file's own
// doc comment for why) — and replay.go defines a single-use ReplayStore
// keyed by a namespaced identifier (e.g. "server:dpop", "resource:dpop")
// so that different roles and subsystems can never collide on the same
// use-once token. session.go defines the client's own SessionStore,
// nonce.go the DPoP NonceStore, backchannel.go the server's CIBA
// BackchannelAuthenticationStore, and pairwise_subject.go the
// PairwiseSubjectStore that keeps random pairwise subject identifiers,
// on the same per-role pattern. No
// store of protocol state exposes GetX/UpdateX/DeleteX-style CRUD —
// every method is a named operation (Create, Resolve, Lookup, Begin,
// Complete, Consume, Redeem, Record, Issue, Decide, Poll, Revoke,
// IsRevoked, UseOnce, GetOrCreate, Forget), and redemption-style operations verify and
// consume state atomically in one call rather than as separate
// check-then-act steps. Only the two optional listings, GrantRegistry
// and BackchannelInbox, record, list and delete single entries.
// ReplayStore persists only a digest and expiry per use, never a
// complete client assertion or DPoP proof, and must keep each until at
// least that expiry: one forgotten sooner can be replayed.
//
// The records the other stores keep carry bearer material and Sensitive
// values as they are: a client's session record holds its PKCE verifier
// and nonce, a pushed request's record its parameters (every extension
// value, Sensitive ones included), a CIBA record its auth_req_id and the
// client's notification token, and an inbox entry the handle that
// completes its request. These types have no redacting rendering: a
// store must not log a record, nor an error quoting one, and should keep
// them as confidential as the credentials they are.
//
// A server's stores (TransactionStore, GrantStore,
// BackchannelAuthenticationStore and the others) may be shared by every
// instance of one authorization server, but never by servers with
// different issuers, such as the tenants of one multi-tenant deployment
// on one database: keep each issuer's records apart (a separate table,
// schema or key prefix). The server stamps its issuer in the opaque
// records it writes and treats one another issuer wrote as unknown, so
// a tenant can't redeem another's authorization code, request_uri,
// refresh token or auth_req_id; server.OpaqueAccessTokens records the
// issuer with each access token too, and resource.OpaqueAccessTokens
// refuses another issuer's; and a revoked grant's key in the revocation
// store names its issuer, so one tenant revoking a grant ID can't revoke
// another's. That is a backstop, not a reason to share. A record written
// before records carried an issuer (v0.58.0 for request, grant and CIBA
// records, v0.61.0 for opaque access tokens) can't be told apart from
// another issuer's, and is refused. Operator-provisioned client registrations
// need their own issuer isolation. sqlstore.Options.ClientIssuer can bind
// registrations and their signing and encryption keys to the expected issuer.
//
// An error from a store means what its method's contract says (unknown,
// already used, refused). A store that couldn't answer at all — its
// backend unreachable, a timeout — may wrap ErrStoreUnavailable to say
// so, and the authorization server and a resource server then answer
// 500 server_error rather than telling the client its credentials,
// code, refresh token, request_uri, auth_req_id, token or DPoP proof is
// invalid: a client told its refresh token is invalid discards it. A
// store that never wraps it has every error read as its method's
// contract says, so an outage there is answered as unknown.
//
// Records keep as explicit fields only what a store itself acts on — a
// lookup hash, ClientID, ExpiresAt, a refresh token's GrantKeys (for a
// GrantRefreshTokenRevoker to index), and for CIBA the decision status
// and delivery state. An opaque access token's record is the exception:
// NewAccessToken carries its Subject, Scope, Thumbprint, SenderConstrain
// and Claims as fields, which a store persists and returns as they are.
// For the others, everything else server needs later (the original
// request's parameters, the granted scope, subject, authentication
// context, claims) travels as one opaque, versioned JSON value — the
// Request and Grant fields — that a store persists and returns as-is
// without interpreting it. Store it in any column type that returns
// equivalent JSON (bytes, text, or a JSON/JSONB column; key order and
// whitespace needn't be preserved). A server feature that changes what
// a grant carries changes only that value, never a store. The client's
// SessionStore follows the same rule: State and ExpiresAt, and the
// client's opaque Record.
//
// Because a backend's atomicity/durability guarantees are self-asserted,
// this package also defines a StoreAssurance.Capabilities interface
// (durable, atomic-consume, serializable-redemption,
// cross-instance-consistent, encrypted-at-rest) that server, client and
// resource check at construction time under their production assurance
// levels. Package storagetest holds a
// reusable contract test suite (e.g. storagetest.TestGrantStoreContract(t, factory))
// that exercises single-use redemption and its exactly-one-winner
// behavior under in-process concurrency, field round-tripping,
// unknown-key handling, revocation, and refusing another client's code
// or CIBA request without spending it, against any implementation —
// first-party or downstream. There is one per interface:
// storagetest.TestTransactionStoreContract, storagetest.TestGrantStoreContract,
// storagetest.TestReplayStoreContract, storagetest.TestSessionStoreContract,
// storagetest.TestNonceStoreContract, storagetest.TestAccessTokenStoreContract,
// storagetest.TestBackchannelAuthenticationStoreContract, storagetest.TestRevocationStoreContract
// (for the revocation store the server and
// resource.RevocationChecker share — see RevocationStore),
// storagetest.TestClientRepositoryContract and storagetest.TestPairwiseSubjectStoreContract, and
// for the optional stores storagetest.TestInteractionLookupContract,
// storagetest.TestPushedRequestLookupContract, storagetest.TestGrantRegistryContract,
// storagetest.TestBackchannelInboxContract and storagetest.TestPairwiseSubjectEraserContract.
// The suite runs one store instance in one
// process against context.Background(); it deliberately does not
// verify cross-instance/cross-connection atomicity, ExpiresAt-driven
// eviction, context-cancellation, or that the store deep-copies
// caller-supplied slices/maps. A production backend must establish
// those separately — see StoreAssurance.Capabilities for the
// atomicity/durability properties server requires under its production
// assurance level.
package storage
