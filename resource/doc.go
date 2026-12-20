// Package resource implements the FAPI 2.0 resource-server (RS) role:
// verifying incoming access tokens and their sender-constraint proofs on
// behalf of a protected API.
//
// [GETTING_STARTED.md] (step 7) walks through wiring a Verifier, and
// several of the demos under [examples/] protect their APIs with one.
//
// It is deliberately a third role rather than a mode of client or server,
// because token verification is inseparable from HTTP request context
// (method, URL, DPoP proof) — see AuthorizationContext and Verify. The
// package must not expose a bare VerifyJWT-style primitive as its main
// entry point, and symmetrically must not expose a bare VerifyDPoP
// either — a DPoP proof can't be judged valid without the request's
// method, target URI, access-token hash, expected nonce and JTI replay
// state alongside it. Verify is the primary API and takes the full
// request context needed for issuer/audience/expiry checks, DPoP proof
// validation, ath, method/URI binding, replay detection, and cnf
// binding (a DPoP key's jkt, or an mTLS certificate's x5t#S256).
//
// AuthorizationContext carries no raw token value — only what the
// verified token says, and its revocation key — so it can't leak a
// usable token into a log line, and Verify returns a typed Error tagged
// with what's safe to expose in a response, matching the pattern used by
// client and server — see ARCHITECTURE.md, "Design rules".
//
// A FAPIgo authorization server addresses an access token to the
// resource servers the client named in RFC 8707 resource indicators
// (server.Config.Resources), and to the authorization server itself
// ("aud" is its issuer identifier) when it named none. A resource server
// with its own identifier verifies with it as JWTAccessTokens.Audience
// (or OpaqueAccessTokens.Audience), and so refuses a token issued for
// another resource server, which could otherwise replay one it received;
// AdditionalAudiences keeps accepting issuer-addressed tokens while
// clients move to sending "resource". A token issued for several
// resources ("aud" an array) is accepted by each of them, as RFC 8707
// intends, so one of them that receives it could present it to another;
// FAPIgo tokens are sender-constrained (DPoP or mTLS), which keeps it
// useless without the client's key, and a client that wants each
// resource server's token to be its own narrows each token request to
// one resource. A token addressed to the issuer is
// accepted by every resource server verifying with that audience:
// decide what such a token may do at an endpoint from its scope,
// authorization_details and claims, never from its validity alone.
//
// Config.Assurance is required, as server.Config.Assurance is:
// AssuranceDevelopment accepts in-memory stores and key sources, and
// AssuranceProduction requires every store and key source the verifier
// relies on to declare its capabilities (see AssuranceProduction).
//
// For a client with pairwise subjects (OpenID Connect Core §8),
// AuthorizationContext.InternalSubject is the end user's internal
// subject and ClientSubject the pairwise sub the client knows them by:
// authorize by InternalSubject (through EndUser, which refuses a client
// credentials token: its subject is the client's own client_id, which
// may equal a user's identifier), but compare and return anything
// client-facing with ClientSubject. A self-contained access token's
// pairwise sub is mapped back through Dependencies.PairwiseSubjects (the
// authorization server's reversible deriver: pairwise.NewReversible,
// NewReversibleWith or NewMapping) or Dependencies.PairwiseSubjectResolver
// (the embedder's own mapping, for a server with a one-way deriver), and
// is refused rather than given as InternalSubject when neither can.
//
// Only the OpenID Provider may map a pairwise sub back (Core §8.1): a
// resource server given the keys, store or resolver that do is part of
// the OP, and as trusted as it. A resource server outside the OP sets
// Config.PairwiseResolution to PairwiseClientSubjectsOnly instead, and
// knows each end user only by ClientSubject, as the client does.
//
// A verifier for endpoints hosted in the authorization server's own
// process can be built from that server's configuration with
// serverresource.NewVerifier instead, so its access-token format and
// revocation store always match the server's.
//
// [GETTING_STARTED.md]: https://gitlab.com/idfoundry/fapigo/-/blob/main/GETTING_STARTED.md
// [examples/]: https://gitlab.com/idfoundry/fapigo/-/tree/main/examples
package resource
