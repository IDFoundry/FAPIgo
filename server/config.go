package server

import (
	"cmp"
	"context"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/storage"
)

// Profile selects which FAPI 2.0 security profile this server enforces.
type Profile uint8

const (
	_ Profile = iota

	// ProfileFAPISecurity is the FAPI 2.0 Security Profile baseline: PAR,
	// PKCE and sender-constrained tokens are always required, but a
	// pushed authorization request may carry either plain parameters or
	// a signed request object.
	ProfileFAPISecurity

	// ProfileFAPISecurityWithMessageSigning additionally requires every
	// pushed authorization request to carry a signed request object; a
	// plain-parameter submission is rejected.
	ProfileFAPISecurityWithMessageSigning
)

// AlgorithmSet is a closed, ordered allow-list of signature algorithms.
type AlgorithmSet []fapi.SignatureAlgorithm

// Contains reports whether alg is in the set.
func (s AlgorithmSet) Contains(alg fapi.SignatureAlgorithm) bool {
	for _, a := range s {
		if a == alg {
			return true
		}
	}
	return false
}

// Strings returns s's own elements' wire values, in order — the shape
// an "*_alg_values_supported" discovery-metadata field needs (RFC 8414
// §2, OIDC Discovery 1.0 §3). Go has no way to enumerate an iota-based
// constant's own closed set at runtime, so an embedder extending
// Metadata with its own additional algorithm-list field (see Metadata's
// own doc comment) needs exactly this conversion; Metadata's own
// generation uses it internally for every field of this shape already.
func (s AlgorithmSet) Strings() []string { return algorithmSetStrings(s) }

// KeyManagementAlgorithmSet is a closed, ordered allow-list of JWE
// key-management algorithms.
type KeyManagementAlgorithmSet []fapi.KeyManagementAlgorithm

// Contains reports whether alg is in the set.
func (s KeyManagementAlgorithmSet) Contains(alg fapi.KeyManagementAlgorithm) bool {
	for _, a := range s {
		if a == alg {
			return true
		}
	}
	return false
}

// Strings returns s's own elements' wire values, in order — see
// AlgorithmSet.Strings' own doc comment.
func (s KeyManagementAlgorithmSet) Strings() []string { return algorithmSetStrings(s) }

// ContentEncryptionAlgorithmSet is a closed, ordered allow-list of JWE
// content-encryption algorithms.
type ContentEncryptionAlgorithmSet []fapi.ContentEncryptionAlgorithm

// Contains reports whether alg is in the set.
func (s ContentEncryptionAlgorithmSet) Contains(alg fapi.ContentEncryptionAlgorithm) bool {
	for _, a := range s {
		if a == alg {
			return true
		}
	}
	return false
}

// Strings returns s's own elements' wire values, in order — see
// AlgorithmSet.Strings' own doc comment.
func (s ContentEncryptionAlgorithmSet) Strings() []string { return algorithmSetStrings(s) }

// AlgorithmPolicy is the server-wide allow-list of algorithms clients
// may use, independent of and in addition to each RegisteredClient's own
// configured algorithm. A client registered with an algorithm outside
// these sets is rejected even though its own registration is
// internally consistent — this is the operator's override, not the
// client's. That holds for what this server signs for a client too
// (JARM, IDToken, UserInfo): each set is what it may sign with, and a
// client's own choice must be in it.
type AlgorithmPolicy struct {
	// ClientAssertion and RequestObject are the algorithms this server
	// verifies a client's assertions and request objects under, each
	// client's own registered algorithm within them. They and IDToken
	// are the only sets that may list fapi.MLDSA65 or fapi.MLDSA87 (with
	// ExtensionAlgorithms): New refuses them in any other field.
	ClientAssertion AlgorithmSet
	RequestObject   AlgorithmSet

	// JARM is the set of algorithms this server may sign authorization
	// responses with, each client's chosen from it as IDToken describes,
	// by its storage.RegisteredClientConfig.AuthorizationResponseSigningAlgorithm.
	// Required (and validated) only when Profile is
	// ProfileFAPISecurityWithMessageSigning, the only profile whose
	// authorization responses are signed.
	JARM AlgorithmSet

	// IDToken is the set of algorithms this server may sign ID tokens
	// with, in the order discovery lists them
	// (id_token_signing_alg_values_supported). It may list fapi.MLDSA65
	// and fapi.MLDSA87, with ExtensionAlgorithms: a client registered for
	// one gets ID tokens signed with it, whose at_hash is SHAKE256 (the
	// OpenID Connect Token Hash Algorithm Implementer's Guide), and
	// PublicJWKS publishes the key as an AKP JWK.
	// Required unless Config.OAuthOnly is true, in which case this server
	// never issues an ID token at all and this field is ignored.
	//
	// Each client's ID tokens are signed with one algorithm from it,
	// chosen by its storage.RegisteredClientConfig.IDTokenSigningAlgorithm
	// (OpenID Connect Dynamic Client Registration 1.0 §2's
	// id_token_signed_response_alg):
	//
	//  1. a client that chose an algorithm gets it, which must be in this
	//     set;
	//  2. a client that chose none gets the set's only entry, which is
	//     how a server with one algorithm treats every client;
	//  3. a client that chose none, while the set holds more than one,
	//     gets none: it must choose, since the server can't tell which it
	//     accepts.
	//
	// When no algorithm can be chosen, the request fails with
	// server_error — at the pushed authorization request or CIBA
	// backchannel authentication request, before the end user is asked
	// anything, and again wherever an ID token is issued, since the
	// client's registration may have changed in between. Never another
	// algorithm in its place: a client gets its ID tokens signed the way
	// it registered for, or not at all. Offering a second algorithm to a
	// server with clients already registered therefore needs each of
	// them to choose one first (Server.CheckClientRegistration, called on
	// a server built with both, reports one that hasn't).
	// Dependencies.Keys needs a key for every
	// algorithm here (New checks each), and PublicJWKS publishes them
	// all: keys.NewKeyManagerFromSigners takes a SignerSpec per purpose
	// and algorithm, while keys/ephemeral holds one algorithm's key per
	// purpose. No algorithm may be listed twice.
	IDToken AlgorithmSet

	// IDTokenEncryptionKeyManagement/IDTokenEncryptionContentEncryption
	// are the server-wide allow-lists for encrypted ID tokens (OIDC Core
	// §2) — like ClientAssertion/RequestObject, a per-client choice
	// checked against this operator-controlled set. Unlike JARM/IDToken/
	// UserInfo, a client that chose no algorithm here isn't given the
	// set's only entry: it gets its ID tokens unencrypted. Both empty
	// (the default) means this server encrypts no ID tokens.
	//
	// A client that chose a pair
	// (storage.RegisteredClientConfig.IDTokenEncryptionKeyManagement and
	// IDTokenEncryptionContentEncryption) outside these sets is never
	// given an unencrypted ID token in its place: a request that would
	// lead to one fails with server_error — at the pushed authorization
	// request or CIBA backchannel authentication request, before the end
	// user is asked anything, and again when the ID token is issued,
	// since the client's registration may have changed in between.
	// Server.CheckClientRegistration reports such a client in advance.
	// The client's encryption key (Dependencies.ClientEncryptionKeys) is
	// resolved only when the ID token is issued, so a key that doesn't
	// resolve fails that token request with server_error, once its
	// authorization code or auth_req_id has been spent.
	IDTokenEncryptionKeyManagement     KeyManagementAlgorithmSet
	IDTokenEncryptionContentEncryption ContentEncryptionAlgorithmSet

	// UserInfo is the set of algorithms this server may sign UserInfo
	// responses with (OIDC Core §5.3.2), for an embedder's own UserInfo
	// handler to request via SignUserInfoResponse, each client's chosen
	// from it as IDToken describes, by its
	// storage.RegisteredClientConfig.UserInfoSigningAlgorithm — chosen
	// only when SignUserInfoResponse is called, since no earlier request
	// knows whether the handler will sign. Empty (the default) means this
	// server never signs UserInfo responses — most deployments return
	// plain JSON instead, the same "opt-in, no implicit default"
	// precedent already used for ID token encryption.
	UserInfo AlgorithmSet

	// UserInfoEncryptionKeyManagement/UserInfoEncryptionContentEncryption
	// are the server-wide allow-lists for encrypted UserInfo responses,
	// mirroring IDTokenEncryptionKeyManagement/ContentEncryption exactly
	// but independent of them — a client's UserInfo encryption
	// preference is its own separate OIDC registration
	// (userinfo_encrypted_response_alg/enc), not a reuse of its ID token
	// one. Both empty (the default) means this server never encrypts
	// UserInfo responses. SignUserInfoResponse fails with server_error,
	// rather than leave the response unencrypted, for a client that
	// chose a pair outside them, which Server.CheckClientRegistration
	// reports in advance.
	UserInfoEncryptionKeyManagement     KeyManagementAlgorithmSet
	UserInfoEncryptionContentEncryption ContentEncryptionAlgorithmSet

	// BackchannelAuthenticationRequest is the server-wide allow-list for
	// CIBA's client-signed backchannel authentication request — kept
	// distinct from RequestObject even though both verify through the
	// same internal/requestobject machinery, since a client could
	// reasonably want a different algorithm for each. Required (and
	// validated) only when Endpoints.BackchannelAuthentication is set.
	BackchannelAuthenticationRequest AlgorithmSet

	// ClientAttestation is the server-wide allow-list for a Client
	// Attestation JWT's signing algorithm (OAuth 2.0 Attestation-Based
	// Client Authentication draft-12 §4) — checked in addition to
	// each client's own registered ClientAttestationAlgorithm, the same
	// operator-override relationship ClientAssertion has with
	// storage.RegisteredClient.ClientAssertionAlgorithms(). Required
	// (and validated) only when Config.AttestationBasedClientAuthentication
	// is true.
	ClientAttestation AlgorithmSet

	// ClientAttestationPoP is the server-wide allow-list for a Client
	// Attestation PoP JWT's signing algorithm (draft-12 §5.1). Unlike
	// ClientAttestation, there is no per-client registered algorithm to
	// intersect with — a PoP is verified against the Client Instance
	// Key the already-verified Client Attestation names, not a
	// pre-registered one (see internal/clientattestation's package doc
	// comment), so this set is this server's sole algorithm policy for
	// it. Required (and validated) only when
	// Config.AttestationBasedClientAuthentication is true.
	ClientAttestationPoP AlgorithmSet

	// DPoPProof is the set of algorithms a DPoP proof (RFC 9449 §4.2)
	// may be signed with, at every endpoint that accepts one. A proof
	// under any other algorithm is refused with invalid_dpop_proof before
	// its signature is checked, and Metadata's
	// DPoPSigningAlgValuesSupported lists this set. Empty (the default)
	// means FAPI 2.0's three algorithms: ES256, PS256 and EdDSA, the last
	// under both of its names (EdDSA, and RFC 9864's Ed25519). That
	// default stays fixed when this module adds an algorithm: a new one
	// is accepted only once it's listed here.
	//
	// A resource server checks proofs against a list of its own
	// (resource.Config.DPoPProofAlgorithms, with the same default). Keep
	// the two the same: a proof this server accepts and a resource
	// server refuses leaves the client with a token it can't use. A
	// resource server built with a release before v0.105.0 has no
	// Ed25519 in its default, so upgrade it first, or list ES256, PS256
	// and EdDSA here until it is.
	DPoPProof AlgorithmSet
}

// Endpoints are this server's own endpoint URLs: the expected
// audience/target for artefacts bound to a specific endpoint (e.g. a
// DPoP proof's htu), and what Metadata advertises. They are not inferred
// from an incoming request's Host header — see fapihttp for why that
// matters.
type Endpoints struct {
	Authorization              fapi.URL
	Token                      fapi.URL
	PushedAuthorizationRequest fapi.URL
	JWKS                       fapi.URL

	// BackchannelAuthentication is this server's CIBA backchannel
	// authentication endpoint (OIDC CIBA §7). Optional — zero disables
	// CIBA entirely: BeginBackchannelAuthentication then always fails,
	// and Metadata omits every CIBA-related field, the same "zero
	// disables the feature" precedent client.Config.Endpoints.UserInfo
	// already uses.
	BackchannelAuthentication fapi.URL

	// Revocation is this server's token revocation endpoint (RFC 7009),
	// served by RevokeToken. Optional — zero disables it: RevokeToken
	// then always fails, and Metadata omits revocation_endpoint.
	Revocation fapi.URL
}

// MTLSEndpoints are the mTLS-requiring alternate URLs (RFC 8705 §5's
// "mtls_endpoint_aliases") this server advertises for whichever of its
// own endpoints actually need one — only relevant to a client whose
// storage.RegisteredClient.SenderConstrain() is SenderConstrainMTLS;
// a DPoP-bound client keeps using Config.Endpoints' own plain URLs.
// Purely advertisement: this package has no opinion on listener
// topology (a second TLS listener requiring a client certificate, or a
// single listener that merely requests one — that's the HTTP adapter's
// own concern, the same way it alone owns TLS termination for
// Config.Endpoints too), and does not itself enforce that a request to
// one of these URLs actually arrived over a connection that presented
// a certificate — every SenderConstrainMTLS check already happens
// per-request via PeerCertificate on the relevant request struct,
// regardless of which URL it arrived at. Which URL it arrived at
// matters for a DPoP proof sent with it, whose htu names one of the
// two (RFC 9449 §4.3): mark the alias listener's requests with
// WithEndpointRoute (see EndpointRoute). Zero value (every field zero)
// omits mtls_endpoint_aliases from Metadata entirely.
type MTLSEndpoints struct {
	Token                      fapi.URL
	PushedAuthorizationRequest fapi.URL
	BackchannelAuthentication  fapi.URL
	Revocation                 fapi.URL
}

// IsZero reports whether every field of e is zero — Metadata uses this
// to decide whether to advertise mtls_endpoint_aliases at all.
func (e MTLSEndpoints) IsZero() bool {
	return e.Token.IsZero() && e.PushedAuthorizationRequest.IsZero() && e.BackchannelAuthentication.IsZero() && e.Revocation.IsZero()
}

// Limits bounds the lifetimes, clock tolerances, sizes and counts this
// server enforces. The lifetimes and tolerances a deployment has to
// choose have no implicit default: New rejects a zero (or, for
// MaxClockSkew, negative) value. A field whose own comment says what
// zero means has that default instead, as MinRSAModulusBits and the
// two caps on pending CIBA requests do. RecommendedLimits returns a
// documented starting point for every field.
//
// A field added in a later release is of the second kind: its zero
// value means the default its comment gives, so that a Limits written
// for an earlier release keeps working. The defaults documented here
// don't change within a major version.
type Limits struct {
	// PushedRequestLifetime is how long a pushed authorization request's
	// request_uri remains valid, and is reported to the client as
	// expires_in, in whole seconds (RFC 9126 §2.2), so it must be at
	// least one second. Under AssuranceProduction it must be less than
	// 600 seconds (FAPI 2.0 Security Profile §5.3.2.2).
	PushedRequestLifetime time.Duration

	// MaxClientAssertionLifetime bounds how far in the future a client
	// assertion's exp claim may be, relative to the time it's verified.
	// Under AssuranceProduction it must be at most 5 minutes.
	MaxClientAssertionLifetime time.Duration

	// MaxRequestObjectLifetime bounds how far in the future a request
	// object's exp claim may be, relative to the time it's verified.
	// Under AssuranceProduction it must be at most 60 minutes.
	MaxRequestObjectLifetime time.Duration

	// InteractionLifetime bounds how long an InteractionHandle returned
	// by BeginAuthorization remains valid. Under AssuranceProduction it
	// must be at most an hour: signing in and consenting take minutes,
	// and a pushed request's interaction shouldn't stay completable for
	// days.
	//
	// It runs from BeginAuthorization, not from the pushed request, and
	// isn't cut short by PushedRequestLifetime: the request_uri's
	// lifetime bounds how long an interaction can be begun for it, and
	// a user who reaches the authorization endpoint just before it ends
	// still gets the whole InteractionLifetime to sign in. So a pushed
	// request can be completed up to PushedRequestLifetime plus
	// InteractionLifetime after it was pushed.
	InteractionLifetime time.Duration

	// AuthorizationCodeLifetime bounds how long an authorization code
	// issued by CompleteAuthorization remains redeemable. Under
	// AssuranceProduction it must be at most 60 seconds (FAPI 2.0
	// Security Profile §5.3.2.1).
	AuthorizationCodeLifetime time.Duration

	// JARMResponseLifetime bounds how long a signed authorization
	// response remains valid, when Profile requires one. Under
	// AssuranceProduction it must be at most 10 minutes (JARM §2.1).
	JARMResponseLifetime time.Duration

	// AccessTokenLifetime bounds how long an issued access token remains
	// valid. Under AssuranceProduction it must be at most 15 minutes when
	// Dependencies.Revocation is NoRevocation, since nothing then ends a
	// token sooner.
	AccessTokenLifetime time.Duration

	// IDTokenLifetime bounds how long an issued ID token remains valid.
	// Required unless Config.OAuthOnly is true — see
	// AlgorithmPolicy.IDToken's own doc comment.
	IDTokenLifetime time.Duration

	// MaxIDTokenClaimsBytes bounds the total size of the non-standard
	// claims in an issued ID token — every claim beyond iss, sub, aud,
	// exp, iat, nonce, auth_time, acr, amr and at_hash — measured as
	// each claim name's length plus its JSON-encoded value's. It covers
	// all three sources such claims come from:
	//
	//   - GrantedAuthorization.IDTokenClaims, supplied by the
	//     application at login;
	//   - Dependencies.IdentityClaims, for names the client requested
	//     via the OIDC "claims" parameter;
	//   - extension parameters registered with ReturnInTokenClaims.
	//
	// Nothing else bounds how large an ID token gets, and relying
	// parties cap what they'll accept — this module's own client
	// defaults to 16 KiB for a compact token, and an encrypted ID token
	// is about a third larger again. The limit is checked twice:
	// CompleteAuthorization and CompleteBackchannelAuthentication reject
	// IDTokenClaims that alone exceed it (invalid_request, before
	// anything is stored), and every ID token issuance — code exchange,
	// refresh, CIBA — rejects the merged total if identity or extension
	// claims push it over (server_error, since those are only resolved
	// then). Raise it only alongside every relying party's own limit.
	//
	// Required unless Config.OAuthOnly is true.
	MaxIDTokenClaimsBytes int

	// MaxAccessTokenClaimsBytes bounds the total size of the
	// non-standard claims handed to Dependencies.AccessTokens for an
	// access token — authorization_details, extension parameters
	// registered with ReturnInTokenClaims, and the requested userinfo
	// claim names (RequestedUserInfoClaimsKey) — measured, as
	// MaxIDTokenClaimsBytes is, as each claim name's length plus its
	// JSON-encoded value's. Nothing else bounds them: an
	// authorization_details registry and an extension definition each
	// cap only their own part. Every access token this server issues
	// (code exchange, refresh, CIBA, client credentials,
	// IssueAccessToken) refuses claims over it with server_error rather
	// than issue a token a resource server would refuse; see
	// MaxAccessTokenBytes for the size of token that guarantees. An
	// access token the embedder issues through Dependencies.AccessTokens
	// itself, for a grant without client authentication (see
	// AccessTokenIssuer), isn't checked: keeping it within both limits is
	// the embedder's.
	//
	// Required.
	MaxAccessTokenClaimsBytes int

	// RefreshTokenLifetime bounds how long a newly issued refresh token
	// remains redeemable. Refreshing doesn't extend it: the token isn't
	// rotated (see RefreshAccessToken), so it expires this long after it
	// was first issued.
	RefreshTokenLifetime time.Duration

	// MaxDPoPProofAge bounds how old (relative to verification time) a
	// DPoP proof's iat claim may be. Under AssuranceProduction it must
	// be at most 5 minutes (RFC 9449 §11.1: "a relatively brief period
	// on the order of seconds or minutes"); development assurance takes
	// any positive value.
	MaxDPoPProofAge time.Duration

	// MaxClockSkew bounds how far in the future an iat/nbf claim may be,
	// and extends how long past exp an artifact is still accepted.
	// Certificate client authentication allows it at both ends of a
	// certificate's validity period too, though TrustedClientCAs's own
	// chain verification allows none. Zero means no tolerance. Under
	// AssuranceProduction it must be from 10 to 60 seconds (FAPI 2.0
	// Security Profile §5.3.2.1: accept up to 10 seconds in the future,
	// refuse more than 60).
	//
	// Replay records are kept 2×MaxClockSkew past the window their
	// artifact is accepted in, so an instance whose clock runs up to
	// MaxClockSkew behind still finds them: a store may drop a record
	// once its ExpiresAt has passed. The record of one revoked access
	// token is kept at least two minutes past the token's lifetime, since
	// a resource server may allow 60 seconds where this server allows
	// less.
	MaxClockSkew time.Duration

	// DPoPNonceLifetime bounds how long an issued DPoP nonce remains
	// valid, for any number of proofs (RFC 9449 §8.2); the next nonce
	// is handed out once half of it has passed, so a client holding the
	// previous one keeps at least half of it. Required when
	// Dependencies.Nonces is a nonce store — see its own doc comment;
	// New rejects a zero value in that case, but leaves it unvalidated
	// when nonce challenges are declined (nil, or NoDPoPNonces{}).
	// A few minutes is typical: a shorter lifetime rotates more often,
	// costing clients a retry each time, and a longer one widens the
	// window a proof made with a captured nonce stays usable in.
	// Under AssuranceProduction it must be at most 15 minutes, set or
	// not.
	DPoPNonceLifetime time.Duration

	// BackchannelAuthenticationRequestLifetime bounds how long a
	// pending CIBA request remains pollable — reported to the client as
	// expires_in, mirroring PushedRequestLifetime's role for PAR.
	// Required only when Endpoints.BackchannelAuthentication is set,
	// and then New requires a whole number of seconds, at least one:
	// expires_in is an integer (CIBA §7.3), so any other value would be
	// advertised truncated. Under AssuranceProduction it must be at most
	// 60 minutes.
	BackchannelAuthenticationRequestLifetime time.Duration

	// MaxBackchannelAuthenticationRequestLifetime bounds how far in the
	// future a signed backchannel authentication request's own exp claim
	// may be — mirrors MaxRequestObjectLifetime's role for PAR's request
	// object. Required only when Endpoints.BackchannelAuthentication is
	// set. Under AssuranceProduction it must be at most 60 minutes
	// (FAPI-CIBA §5.2.2).
	MaxBackchannelAuthenticationRequestLifetime time.Duration

	// BackchannelAuthenticationPollInterval is the minimum time a client
	// must wait between two polls of the same auth_req_id — reported to
	// the client as "interval", and enforced server-side (a poll sooner
	// than this fails with ErrorSlowDown). Required only when
	// Endpoints.BackchannelAuthentication is set, and then New requires
	// a whole number of seconds, at least one: interval is an integer
	// (CIBA §7.3), and a truncated value would tell the client to poll
	// sooner than this enforces.
	BackchannelAuthenticationPollInterval time.Duration

	// MaxPendingBackchannelAuthenticationRequests bounds how many CIBA
	// requests may await one end user's decision at once, from all
	// clients together, when Dependencies.BackchannelInbox is set — and
	// so how much one ListBackchannelInteractions or
	// DenyBackchannelInteractions call reads. A request that would take
	// its end user past it is refused with access_denied (HTTP 403, CIBA
	// Core §13's code for a request the OpenID Provider itself denies),
	// and isn't stored. A request counts while its user's inbox holds it:
	// until it's decided or expires. Requests filed at the same moment
	// can be refused together, but are never admitted together past it:
	// storage.BackchannelInbox requires an add to show at once. Zero
	// means 32; New refuses a negative value.
	MaxPendingBackchannelAuthenticationRequests int

	// MaxPendingBackchannelAuthenticationRequestsPerClient bounds how
	// many of one end user's pending CIBA requests may come from any one
	// client, so that one client can't fill an end user's inbox alone: a
	// request past it is refused as one past
	// MaxPendingBackchannelAuthenticationRequests is. Zero means 8; New
	// refuses a negative value. At or above
	// MaxPendingBackchannelAuthenticationRequests, it has no effect.
	MaxPendingBackchannelAuthenticationRequestsPerClient int

	// MaxClientAttestationLifetime bounds how far in the future a
	// Client Attestation JWT's exp claim may be, relative to the time
	// it's verified (OAuth 2.0 Attestation-Based Client Authentication
	// draft-12 §4). Unlike MaxClientAssertionLifetime, a Client
	// Attestation is deliberately meant to be reused across many
	// requests (draft-12 §10.2), so this is ordinarily configured much
	// longer than a client assertion's own lifetime bound. Required
	// only when Config.AttestationBasedClientAuthentication is true.
	MaxClientAttestationLifetime time.Duration

	// MaxClientAttestationPoPAge bounds how old (relative to
	// verification time) a Client Attestation PoP JWT's iat claim may
	// be (draft-12 §7.2 rule 6) — mirrors MaxDPoPProofAge's role for a
	// DPoP proof, since a PoP JWT has no exp claim of its own and is
	// meant to be freshly created per request (§10.2 contrasts this
	// explicitly with the reusable Client Attestation). Required only
	// when Config.AttestationBasedClientAuthentication is true. With no
	// challenge issued, this window is a PoP's only freshness bound, so
	// AssuranceProduction holds it to at most 5 minutes, as it does
	// MaxDPoPProofAge; 60 seconds is a sensible value.
	MaxClientAttestationPoPAge time.Duration

	// MinRSAModulusBits is the shortest RSA modulus, in bits, this
	// server accepts in any RSA key it uses: a client's key for a client
	// assertion, request object, DPoP proof or Client Attestation PoP;
	// an attester's key; a client's RSA-OAEP-256 key it encrypts ID
	// tokens or UserInfo responses to; the key in the TLS client
	// certificate a client authenticates with, or its tokens are bound
	// to; and its own signing keys, which New checks. A key under it is
	// refused before any signature is checked with it, as if it weren't
	// there, and a certificate's with an error saying so. Zero means
	// 2048, FAPI 2.0
	// Security Profile §5.4.1's minimum; otherwise it must be from 2048
	// to 4096, the largest RSA key a client may present. Set 3072 or
	// 4096 to require stronger RSA keys with PS256. A floor for some
	// clients only is not offered: give those clients an algorithm with
	// a larger minimum instead.
	MinRSAModulusBits int
}

// Config is this server's immutable configuration. It is copied by New,
// the contents of its slices included; mutating a Config after passing
// it to New has no effect.
//
// New's errors name a field by its Go path from the struct it's in:
// Config.Limits.MaxClockSkew, Dependencies.Clients. A value set in an
// interface field is named by its own type from there on, as in
// "Dependencies.AccessTokens: JWTAccessTokens.Keys".
// NewTokenRequestDPoPVerifier's errors do the same from
// TokenRequestDPoPConfig and TokenRequestDPoPDependencies.
type Config struct {
	// Issuer is this server's issuer identifier — the audience client
	// assertions and request objects must be addressed to, and every
	// access token's audience unless the token is for resources (RFC
	// 8707 resource indicators; see Resources). Parse it with
	// fapi.ParseIssuerURL: New refuses one with a query, even an empty
	// one, which RFC 8414 §2 and OpenID Connect Core §2 rule out.
	Issuer fapi.URL

	Endpoints  Endpoints
	Profile    Profile
	Algorithms AlgorithmPolicy
	Limits     Limits
	Assurance  AssuranceLevel

	// ExtensionAlgorithms permits signature algorithms outside FAPI 2.0
	// Security Profile §5.4.1 (ES384, ES512; see
	// fapi.SignatureAlgorithm.InFAPIProfile) wherever this config names
	// an algorithm, and in a JWTAccessTokens Dependencies.AccessTokens.
	// False (the default) keeps the standard profile: New refuses any
	// such algorithm, in any field. Setting it enables nothing by
	// itself: an extension algorithm is used only where an allow-list
	// or set in Algorithms lists it, and for a client only when its
	// registration names it too.
	ExtensionAlgorithms bool

	// Deployment says whether this server runs as one instance or as a
	// fleet sharing the storage tier; see Deployment. Required under
	// AssuranceProduction: DeploymentHorizontallyScaled also requires
	// every store checkStoreAssurance covers, and key custody, to declare
	// CrossInstanceConsistent, while DeploymentSingleInstance doesn't, so
	// a single-instance deployment with a fully durable, atomic store
	// (e.g. a local SQLite file) isn't forced to declare a guarantee it
	// doesn't need. May be left zero under AssuranceDevelopment, where
	// it's ignored.
	Deployment Deployment

	// Subjects decides the kind of sub this server's end users get at
	// each client: the same everywhere (public) or derived per sector
	// (pairwise, OpenID Connect Core §8); see SubjectConfig. Required:
	// there is no default, so an existing deployment states
	// PublicSubjects() and keeps every sub it issues today. An OAuthOnly
	// server may leave it zero, which means public.
	Subjects SubjectConfig

	// MTLSEndpoints are this server's mTLS-requiring alternate URLs, if
	// any — see MTLSEndpoints' own doc comment. Optional; zero value
	// omits mtls_endpoint_aliases from Metadata.
	MTLSEndpoints MTLSEndpoints

	// MutualTLSAtEndpoints declares that the listener serving Endpoints
	// itself asks for a client certificate, so a client can do mutual
	// TLS (RFC 8705) there without MTLSEndpoints, which §5 makes
	// optional. Metadata then advertises
	// tls_client_certificate_bound_access_tokens and the certificate
	// client authentication methods, as it does with MTLSEndpoints set.
	// It doesn't make the listener ask: that's the deployment's TLS
	// configuration. False (the default) advertises mutual TLS only with
	// MTLSEndpoints.
	MutualTLSAtEndpoints bool

	// Extensions registers every custom authorization parameter this
	// server accepts, beyond the standard OAuth/OIDC/PKCE parameters it
	// already understands (response_type, client_id, redirect_uri,
	// scope, state, nonce, code_challenge, code_challenge_method). A
	// parameter with no registered Definition is ignored and stripped
	// from the request (RFC 6749 §3.1: an authorization server "MUST
	// ignore unrecognized request parameters"), so it never reaches
	// storage, an InteractionRequest or a token; only a registered one
	// is parsed, validated and kept. nil is equivalent to an empty
	// Registry: no custom parameter is kept. See ARCHITECTURE.md design
	// rules 10-11 and extension.Registry.Parse.
	//
	// A Definition whose AllowedSources permits SourcePlainParameter
	// must use a string-shaped T: this server's plain-parameter path
	// (Profile != ProfileFAPISecurityWithMessageSigning) always
	// represents a value as a form-encoded string and re-wraps it as a
	// JSON string claim, so only SourceRequestObject carries a value's
	// native JSON shape (object, array, number, bool) losslessly.
	Extensions *extension.Registry

	// RAR registers every Rich Authorization Requests (RFC 9396) detail
	// type this server accepts in an "authorization_details" parameter,
	// on PAR, CIBA backchannel authentication requests, and
	// client_credentials token requests (RFC 9396 §6). Unlike
	// Extensions, nil is not equivalent to an empty registry accepting
	// nothing extra: it means a request carrying "authorization_details"
	// at all is refused with invalid_authorization_details (RFC 9396
	// §5), rather than the parameter being ignored as an unregistered
	// Extensions parameter is. A registered RARRegistry's own bounds (total
	// size, nesting depth, per-type object count and size) apply
	// identically to both flows. Each client requests only the types its
	// registration lists (storage.RegisteredClientConfig.
	// AuthorizationDetailsTypes; none if empty), and only through a
	// RARPolicy (Dependencies.AuthorizationCodeRARPolicy, CIBARARPolicy,
	// ClientCredentialsRARPolicy).
	RAR *extension.RARRegistry

	// ClientCredentialsGrant enables the RFC 6749 §4.4 client_credentials
	// grant at the token endpoint — false (the zero value/default)
	// disables it entirely: RequestClientCredentialsToken always fails,
	// and Metadata omits "client_credentials" from
	// grant_types_supported, the same "zero value disables the feature"
	// stance Endpoints.BackchannelAuthentication/MTLSEndpoints/RAR
	// already take. Unlike those, there's no new endpoint or parameter
	// to gate on here — client_credentials arrives at the same token
	// endpoint authorization_code already uses, distinguished only by
	// its own grant_type value — so this is a bare deployment-wide
	// switch. Which individual clients may actually use the grant is a
	// separate, per-client decision
	// (storage.RegisteredClientConfig.AllowsClientCredentialsGrant);
	// enabling it here does not implicitly permit every registered
	// client to use it.
	ClientCredentialsGrant bool

	// RequireBindingMessage makes BeginBackchannelAuthentication refuse
	// a CIBA request without a binding_message, with ErrorInvalidRequest
	// (CIBA Core §13: a required parameter is missing), before anything
	// is stored or shown to the user, and one whose binding_message has
	// nothing visible in it (empty, only spaces) with
	// ErrorInvalidBindingMessage (CIBA §13). A binding_message carrying
	// a Unicode format character (bidi controls, zero-width characters)
	// is refused with ErrorInvalidBindingMessage whether or not this is
	// set. FAPI-CIBA §5.2.2 requires that the
	// user can tell which request they're approving: either each request
	// carries a unique authorization context you show them, or a binding
	// message the consumption device shows too. Set this when your
	// requests can't be told apart otherwise. False (the default)
	// accepts a request without one, leaving that decision to the
	// application. Only meaningful when Endpoints.BackchannelAuthentication
	// is set.
	RequireBindingMessage bool

	// CIBAEndpointURLAudiences lets a client registered for CIBA name an
	// endpoint URL, not only this server's issuer identifier, as a
	// client assertion's aud where CIBA uses client authentication: the
	// token or backchannel authentication endpoint URL at the
	// backchannel authentication endpoint, as CIBA Core 1.0 §7.1 has the
	// server accept, and the token endpoint URL in the CIBA token
	// request and when refreshing a grant recorded as a CIBA grant (one
	// from before v0.61.0 recorded no grant type, so refreshing it needs
	// the issuer identifier). §7.1 covers only the backchannel
	// authentication endpoint: the token endpoint URL is accepted at the
	// token endpoint because the OpenID Foundation's FAPI-CIBA
	// conformance suite signs its token requests with it, refreshes
	// included. Whether a client is registered for CIBA is read from its
	// registration when it makes the request. Some CIBA clients sign
	// with these URLs, among them that suite. For a client registered
	// SenderConstrainMTLS, each URL's MTLSEndpoints alias is accepted
	// too.
	//
	// False (the default) accepts only the issuer identifier, at every
	// endpoint and for every client, as RFC 10070 §4 requires: the
	// server "MUST reject any JWT that does not contain its issuer
	// identifier as its sole audience value". An endpoint URL in aud is
	// what audience injection exploits: a client that takes the URL
	// from a malicious server's metadata signs an assertion that server
	// can present here.
	//
	// Even when set, only the issuer identifier is accepted at PAR, the
	// authorization code exchange, the client_credentials grant and
	// revocation, and to refresh any grant but a CIBA one; and, at every
	// endpoint, from an assertion typed client-authentication+jwt
	// (compared as a media type), with which a client says it follows
	// RFC 10070. It has no effect unless Endpoints.BackchannelAuthentication
	// is set.
	CIBAEndpointURLAudiences bool

	// AdditionalGrantTypes are grant types the embedder serves itself at
	// Endpoints.Token, routing requests by grant_type — such as
	// OpenID4VCI's urn:ietf:params:oauth:grant-type:pre-authorized_code.
	// Metadata advertises them in grant_types_supported after this
	// server's own. New refuses a grant type this package serves, one
	// FAPI 2.0 forbids ("password", "implicit"), and duplicates. See
	// TokenEndpointRequest.Parameters, AuthenticateAttestedClient and
	// VerifyTokenRequestBinding (VerifyTokenRequestDPoP without client
	// authentication) for serving one, and IssueAccessToken
	// for its tokens, with a refresh token RefreshAccessToken redeems
	// when IssueAccessTokenRequest.IssueRefreshToken asks for one.
	AdditionalGrantTypes []string

	// Resources are the resource servers this server issues
	// audience-restricted access tokens for (RFC 8707 resource
	// indicators): each the identifier a client names in a "resource"
	// parameter, an absolute URI without a fragment, compared exactly.
	// A client may name one or more at PAR (or in a CIBA request), and
	// narrow them at the token endpoint (RFC 8707 §2.2); every access
	// token from the grant then carries them as its "aud" instead of
	// Issuer, so a resource server whose identifier isn't among them
	// refuses the token (resource.JWTAccessTokens.Audience).
	//
	// Resources is checked first, after the client's own
	// storage.RegisteredClientConfig.AllowedResources;
	// Dependencies.ResourcePolicy, if set, decides any resource it
	// doesn't list. A resource neither admits is invalid_target. With
	// neither set, the "resource" parameter is ignored, as any
	// unregistered parameter is, and every access token's audience is
	// Issuer — so a request from a client confined by AllowedResources
	// is then refused with server_error (New refuses
	// AutomaticRegistration.AllowedResources, and
	// Server.CheckClientRegistration reports a registered client's).
	// A request naming no resource also gets Issuer as its
	// audience — unless its client is confined by AllowedResources,
	// whose single entry it is then for, or which, listing several,
	// make naming one required (invalid_target otherwise).
	Resources []string

	// AttestationBasedClientAuthentication enables
	// storage.ClientAuthMethodAttestation (OAuth 2.0 Attestation-Based
	// Client Authentication draft-12, also accepting draft-07's shape) —
	// false (the zero value/default)
	// disables it entirely: authenticateClient never inspects the
	// OAuth-Client-Attestation/OAuth-Client-Attestation-PoP headers, no
	// client may be registered with ClientAuthMethodAttestation
	// (NewRegisteredClient still accepts the value; this switch is
	// enforced at the server that would authenticate such a client, not
	// at registration), and Metadata omits "attest_jwt_client_auth"
	// from token_endpoint_auth_methods_supported along with both
	// client_attestation_*_signing_alg_values_supported fields. The
	// same bare deployment-wide switch ClientCredentialsGrant is, for
	// the same reason: this mechanism needs its own required Limits
	// (MaxClientAttestationLifetime, MaxClientAttestationPoPAge) and
	// AlgorithmPolicy (ClientAttestation, ClientAttestationPoP) fields
	// that most deployments — which will never register an
	// attestation-authenticated client — shouldn't be forced to
	// configure. Enabling it also requires Dependencies.AttesterTrust,
	// which decides how the attesting key is trusted: by the
	// attestation's "x5c" certificate chain to trust anchors (HAIP 1.0
	// §4.4.1 — X5CAttesterChain) or by keys registered for each
	// attester (RegisteredAttesterKeys). Dependencies.ClientAttestationStatus
	// decides whether a verified attestation has since been withdrawn by
	// its attester (a Wallet Attestation's status list) — required under
	// AssuranceProduction, where NoClientAttestationStatusCheck{}
	// declines explicitly.
	//
	// Attestation-based client authentication is not a FAPI 2.0 client
	// authentication method: FAPI 2.0 Security Profile §5.3.2.1 allows
	// only private_key_jwt and mTLS. It's here for HAIP and OpenID4VCI
	// wallets; don't register a client that must be FAPI 2.0 compliant
	// for it.
	//
	// The attestation is supported only as the client authentication
	// method, not as the additional security signal beside another
	// method that draft-12 §7.6 allows: a request carrying attestation
	// headers together with a client_assertion or client_assertion_type
	// is refused with invalid_request (RFC 6749 §2.3: one method per
	// request), so an assertion naming another client can't be ignored
	// in favour of the attestation.
	AttestationBasedClientAuthentication bool

	// RequireClientAttestationIssuers requires both the Client Attestation and
	// its PoP to carry iss, as in draft-07. The attestation must name the
	// registered attester and the PoP must name the client. Later drafts omit
	// these claims. A nonempty issuer must match in either mode.
	RequireClientAttestationIssuers bool

	// RequireClientAttestationIssuedAt refuses a Client Attestation
	// without iat, which draft-12 §4 makes REQUIRED, with invalid_client
	// (401) and the description one missing sub, exp or cnf gets,
	// "malformed client attestation". False (the default) accepts one
	// without it, as draft-07 did; exp then bounds its freshness alone,
	// held to Limits.MaxClientAttestationLifetime, a check draft-12 §7.1
	// rule 6 also accepts ("by checking the iat or exp claims"). Either
	// way an iat that's present may be no further in the future than
	// Limits.MaxClockSkew, and the PoP's own iat is always required. Set
	// it only once every attester your clients trust issues iat: one
	// following draft-07 may not. New refuses it without
	// AttestationBasedClientAuthentication.
	RequireClientAttestationIssuedAt bool

	// OAuthOnly, if set, makes this server a pure OAuth 2.0 + FAPI 2.0
	// authorization server: it never issues an ID token and never
	// advertises OIDC-only Metadata fields (subject_types_supported,
	// id_token_signing_alg_values_supported,
	// id_token_encryption_alg_values_supported and _enc_values_supported,
	// userinfo_signing_alg_values_supported,
	// userinfo_encryption_alg_values_supported and _enc_values_supported,
	// claims_parameter_supported) — even when Algorithms configures the
	// ID token or UserInfo ones — regardless of what an
	// individual RegisteredClient's own AllowedScopes says. "openid" is
	// refused at PAR (or dropped with IgnoreUnregisteredPARScopes). Both
	// client_credentials and IssueAccessToken refuse it. It is checked again
	// when a refresh issues tokens from a stored grant, so a client can
	// never end up with "openid" in a granted scope for the openid-gated
	// branches (ID token issuance and friends) to act on; this is what lets Metadata's own claims and this
	// server's actual behavior never diverge. False (the default)
	// preserves this package's original behavior exactly: ID token
	// issuance remains driven purely by whether a request's granted
	// scope includes "openid", with no deployment-wide switch at all.
	//
	// Algorithms.IDToken and Limits.IDTokenLifetime are not required
	// when this is true — see their own doc comments. CIBA
	// (Endpoints.BackchannelAuthentication) can't be enabled with it:
	// every CIBA request must include "openid" (CIBA §7.1).
	OAuthOnly bool

	// IgnoreUnregisteredPARScopes narrows a pushed authorization request to
	// scopes permitted for its client, for OpenID4VCI 1.0 §5.1.2. Under
	// OAuthOnly it also drops openid. Consent and token issuance use the
	// narrowed scope. Other grants and subsequent checks of a stored grant
	// remain strict. A malformed scope value is still refused.
	//
	// A scope with no permitted value is refused with invalid_scope, unless
	// the request also carries authorization_details. Then the scope is
	// ignored whole, and the request goes on as one that sent no scope: the
	// details alone say what it asks for. The token response of such a
	// request has no scope member. RFC 6749 §5.1 has a client read that as
	// the scope it asked for, though none of it was granted; what was
	// granted is in the response's authorization_details (RFC 9396 §7).
	IgnoreUnregisteredPARScopes bool

	// Federation configures this server's OpenID Federation 1.0
	// self-issuance — see FederationConfig's own doc comment. Zero
	// value (EntityID empty) disables federation support entirely:
	// EntityConfiguration always fails, matching this package's
	// existing "zero disables the feature" precedent for
	// Endpoints.BackchannelAuthentication and friends.
	Federation FederationConfig

	// AutomaticRegistration configures OpenID Federation 1.0 §12.1
	// "Automatic Registration" — see AutomaticRegistrationConfig's own
	// doc comment. Zero value (TrustAnchors empty) disables it
	// entirely: New never wraps Dependencies.Clients/ClientKeys, and
	// this server behaves exactly as it always has, accepting only
	// statically registered clients. Independent of Federation — a
	// server can self-issue its own Entity Configuration without
	// accepting automatic registration, or vice versa.
	AutomaticRegistration AutomaticRegistrationConfig
}

// AutomaticRegistrationConfig configures this server to accept OpenID
// Federation 1.0 §12.1 "Automatic Registration": a Relying Party that
// presents its own Entity Identifier as client_id, with no prior
// registration step, is registered on demand. Its Trust Chain is
// resolved to one of TrustAnchors, and the openid_relying_party object
// of its resolved metadata (its own, after every superior's metadata
// and metadata policy) becomes the client's registration, as if an
// operator had built it with storage.NewRegisteredClient.
//
// New turns it on when TrustAnchors is non-empty, by putting it in
// front of Dependencies.Clients and Dependencies.ClientKeys, and of
// Dependencies.ClientEncryptionKeys when that is set. Every other part
// of the server (PAR, the token endpoint, CIBA, UserInfo) keeps calling
// those as before. Static registration always wins: Dependencies.Clients
// is asked first, and a client it knows is authenticated with, and
// encrypted to, its static keys only, never ones its federation metadata
// publishes. Only a client_id it doesn't know, and that is a well-formed
// https Entity Identifier of at most 2 KiB, is resolved: any other is an
// unknown client, with nothing fetched. A failure of
// Dependencies.Clients that wraps storage.ErrStoreUnavailable is
// returned as it is, and any other is read as "not statically
// registered".
//
// A client_id is resolved before its client is authenticated, since
// that is how the keys to authenticate it with are found. So any caller
// can name one, and the server then fetches the URLs that Entity
// Identifier's statements name, before any of them is trusted (see
// federation.Resolver.Resolve). Dependencies.FederationHTTP bounds which
// hosts that reaches: a host in its
// fapihttp.FetcherConfig.AllowedPrivateHosts is reachable by
// unauthenticated callers this way. MaxResolutionDuration,
// MaxConcurrentResolutions and FailureCacheAge bound the work such
// callers can cause. Each resolution runs on a goroutine of the
// library's own, which the requests naming that client_id wait on. A
// panic there (in a hook below, the fetcher's transport or the Clock) is
// recovered: those requests get 500 server_error, and no registration
// is cached.
//
// A Relying Party's metadata is its own claim about itself, so what it
// decides is limited:
//
//   - What it may do is the operator's to grant: AllowedScopes,
//     AuthorizationDetailsTypes, AllowedResources,
//     AllowsClientCredentialsGrant and AllowsCIBA. Its metadata, and its
//     superiors' metadata policy, can narrow these and never widen them.
//   - How it authenticates is its own choice among the methods
//     AllowedClientAuthMethods permits: private_key_jwt and every RFC
//     8705 mTLS method. Every permitted method its
//     token_endpoint_auth_method and
//     token_endpoint_auth_methods_supported declare is registered, and
//     the server accepts whichever it uses. For
//     self_signed_tls_client_auth its certificates are read from the
//     "x5c" members of its jwks or jwks_uri entries (RFC 8705 §2.2), and
//     one is accepted only if it holds its entry's own key (RFC 7517
//     §4.7). tls_client_auth and its SAN siblings read their own
//     parameter (RFC 8705 §2.1.2), and the certificate presented must
//     also carry one of the keys of the Relying Party's JWK Set: OpenID
//     Federation 1.0 §12.1.1.2 requires proof of possession of a key in
//     that set, and a matching subject or SAN under a trusted CA proves
//     possession only of whatever key that CA certified. Attestation-based
//     client authentication is never registered this way.
//   - Its algorithms are chosen from its metadata among the server's
//     own (Config.Algorithms), as OpenID Connect RP Metadata Choices 1.0
//     describes, within EntityRequirements and its superiors' metadata
//     policy. For its request objects and for what the server signs for
//     it, that is the algorithm it names when the server offers it, and
//     otherwise the first the server offers that it lists. Its client
//     assertions may use the algorithm it names, which the server must
//     accept, or those it lists that the server accepts. It fails to
//     register rather than being given an algorithm it didn't name, a
//     response encryption the server doesn't offer, or a subject type
//     outside SubjectTypes. docs/guides/openid-federation.md has the
//     parameters, purpose by purpose.
//
// A Relying Party that fails to register is answered invalid_client,
// like any unknown client: OnResolutionFailure is how the operator
// learns why.
type AutomaticRegistrationConfig struct {
	// TrustAnchors is every Trust Anchor this server is willing to
	// accept an automatically-registered Relying Party's Trust Chain
	// rooted at — see federation.TrustAnchor. Required (at least one)
	// to enable automatic registration at all.
	TrustAnchors []federation.TrustAnchor

	// AllowedScopes is the scope allowlist granted to every
	// automatically-registered client, uniformly. It deliberately never
	// comes from the Relying Party's own metadata: any federation member
	// publishes its own, so trusting a self-asserted list of scopes would
	// let an RP grant itself any scope. The federation can still narrow
	// it: when the RP's resolved metadata has a scope parameter, the
	// client gets only the AllowedScopes that also lists, and one leaving
	// scope out gets only those a superior's subset_of, one_of or value
	// on scope permits. It fails to register if that leaves none.
	// Required when TrustAnchors is set.
	AllowedScopes []string

	// AuthorizationDetailsTypes are the Rich Authorization Request types
	// every automatically-registered client may request, for the same
	// reason as AllowedScopes never a type only the RP's own metadata
	// names. The federation can narrow them, never widen them: by the
	// RP's resolved authorization_details_types (none, when it lists
	// none of them), and by a superior's metadata policy on it (subset_of,
	// one_of or a value) even when the RP leaves it out. A value null
	// removes the parameter rather than bounding it, so a superior
	// meaning to restrict the types uses subset_of or one_of. Empty means
	// none. Each must be registered in Config.RAR: New refuses one that
	// isn't.
	AuthorizationDetailsTypes []string

	// AllowedResources confines every automatically-registered client to
	// these RFC 8707 resource indicators, as
	// storage.RegisteredClientConfig.AllowedResources confines a
	// statically registered one. For the same reason as AllowedScopes it
	// never comes from an RP's own metadata: which resource servers a
	// client may get tokens for is the operator's decision. Each an absolute URI
	// without a fragment, none repeated. Empty (the default) leaves them
	// unconfined: any resource Config.Resources or the ResourcePolicy
	// accepts, and the issuer as audience when they name none. Set, it
	// needs resource indicators enabled (Config.Resources or a
	// ResourcePolicy): New refuses it otherwise.
	AllowedResources []string

	// MaxPathLength/MaxAuthorityHints/MaxStatementLifetime/MaxClockSkew
	// bound Trust Chain resolution itself — see federation.Limits, which these configure
	// directly. All required when TrustAnchors is set, but MaxClockSkew,
	// which may be zero.
	MaxPathLength        int
	MaxAuthorityHints    int
	MaxStatementLifetime time.Duration
	MaxClockSkew         time.Duration

	// MaxResolutionDuration is federation.Limits.MaxResolutionDuration:
	// how long one client_id's resolution and registration may take in
	// all. Past it the requests waiting on it are answered
	// invalid_client, as for any client_id that doesn't resolve, and its
	// place under MaxConcurrentResolutions frees. Zero means
	// federation.DefaultMaxResolutionDuration; negative is invalid.
	MaxResolutionDuration time.Duration

	// FederationAlgorithms is federation.Config.Algorithms for the Trust
	// Chains this server resolves: the algorithms an Entity Statement, a
	// Trust Mark or another signed federation JWT may use. Empty (the
	// default) means ES256, PS256 and EdDSA, the last under both of its
	// names (EdDSA and Ed25519).
	FederationAlgorithms AlgorithmSet

	// MaxCacheAge bounds how long a resolved client's registration is
	// reused before its Trust Chain is resolved again: for the shorter
	// of MaxCacheAge and the time until the Trust Chain itself expires.
	// Required when TrustAnchors is set, and positive.
	//
	// At most 4096 registrations are cached at once, and no one
	// federation member can fill that: the Relying Parties under any one
	// immediate superior share at most 512 places (that superior's
	// oldest is evicted for its newest), and those in any one branch of
	// a Trust Anchor (everything under one of its subordinates) at most
	// 2048. Relying Parties directly under a Trust Anchor count only
	// against the 4096. Past a branch's or the whole cache's limit,
	// expired registrations are dropped first; if none has expired, a
	// new registration is used but not cached, so it is resolved again
	// on its next use, rather than evicting another superior's
	// still-valid one.
	MaxCacheAge time.Duration

	// FailureCacheAge is how long a failed automatic registration is
	// remembered for the same client_id: until it lapses, another request
	// naming that client_id gets the same error without a new Trust
	// Chain resolution, so a client_id whose resolution fails can't make
	// every request repeat the outbound fetches. Zero means 10 seconds;
	// negative is invalid. It can be shortened but not turned off. Keep
	// it short: a failure can be transient (OpenID Federation 1.0
	// §10.5), and a client whose Trust Chain starts resolving waits up
	// to this long. At most 4096 failures are remembered at once.
	FailureCacheAge time.Duration

	// MaxConcurrentResolutions bounds how many Trust Chain resolutions
	// for distinct client_ids run at once. A client_id is resolved before
	// its client is authenticated, so any caller can start one by naming
	// an Entity Identifier, each costing outbound fetches: past this
	// bound a request needing a new one is answered with 500
	// server_error at once, and that failure isn't remembered against
	// the client_id. Cached registrations, requests joining a resolution
	// already running for their client_id, and client_ids that aren't
	// Entity Identifiers don't count.
	//
	// It is a count, not a time: each resolution holds its place until
	// it ends. Its fetches, at most 2 × MaxPathLength × MaxAuthorityHints
	// + 1 for the Trust Chain and one for the RP's jwks_uri, run one
	// after another, each taking up to the fetcher's
	// fapihttp.FetcherConfig.RequestTimeout. A resolution stops, and
	// frees its place, once every request waiting on it has gone, and at
	// the latest after MaxResolutionDuration, whether or not requests
	// still wait on it. Zero means 128; negative is invalid.
	MaxConcurrentResolutions int

	// AllowsClientCredentialsGrant permits automatically-registered
	// clients to use the client_credentials grant. It is a switch here,
	// never inferred from an RP's own metadata: whether a client may mint
	// a token representing itself, with no end user or authorization
	// code involved, is a capability the operator grants, and an RP's
	// metadata and the federation can withhold it, never add it. False
	// (the default) means no automatically-registered client may use it,
	// whatever it publishes. A client gets it only when its resolved metadata lists
	// client_credentials in grant_types and no superior's metadata policy
	// on grant_types (subset_of, or value) leaves it out: one leaving
	// grant_types out is registered for the authorization code flow alone,
	// Dynamic Client Registration's default. Its refresh tokens still
	// follow offline_access, as every client's do. Still also requires
	// Config.ClientCredentialsGrant to be enabled server-wide.
	AllowsClientCredentialsGrant bool

	// AllowsCIBA permits automatically-registered clients to use CIBA.
	// Like AllowsClientCredentialsGrant it is a switch here, never
	// inferred from an RP's own metadata: whether an RP may request
	// authentication of an end user out of band, with no browser
	// redirect to anchor consent to, is a capability the operator
	// grants. When false (the default) an RP's CIBA metadata is ignored.
	// When true, its backchannel_authentication_request_signing_alg,
	// backchannel_token_delivery_mode and
	// backchannel_client_notification_endpoint are read as it publishes
	// them: which algorithm and delivery mode it uses is its own choice.
	// A client gets it only when its grant_types lists
	// urn:openid:params:grant-type:ciba, exactly as for
	// AllowsClientCredentialsGrant, and it must name its
	// backchannel_token_delivery_mode (CIBA Core 1.0 §4): one that would
	// otherwise get CIBA but names none fails to register, so every
	// request from it gets invalid_client.
	AllowsCIBA bool

	// AllowedClientAuthMethods restricts which client authentication
	// methods an automatically-registered client may register. An RP
	// whose token_endpoint_auth_method is outside it fails to register,
	// like one with malformed metadata; a method outside it that the RP
	// only lists in token_endpoint_auth_methods_supported is skipped, and
	// the RP fails only if none of its listed methods remains. Set it to
	// hold federation RPs to fewer methods than statically registered
	// clients use.
	// Empty (the default) permits every method under
	// Dependencies.ClientCertificateTrust TrustedClientCAs, which
	// verifies every certificate's chain. Under any other trust, empty
	// permits every method but the CA-issued certificate ones
	// (tls_client_auth and its SAN* siblings): an RP's subject or SAN is
	// public in its metadata, so with no chain check anyone could present
	// a self-signed certificate naming it. Under
	// ClientCertificateChainVerifiedUpstream{} (or, outside production,
	// NoClientCertificateChainTrust{}), naming one of those methods here
	// registers it: do that only when your TLS termination verifies the
	// chain. Under NoPKIClientAuthentication{}, naming one is refused.
	// Naming storage.ClientAuthMethodAttestation is refused too: an
	// attestation-authenticated client is bound to an attester only an
	// operator can name, so no RP registers with it automatically.
	// Statically registered clients are unaffected.
	AllowedClientAuthMethods []storage.ClientAuthMethod

	// SubjectTypes, if set, narrows the kinds of sub automatically
	// registered Relying Parties are offered to a subset of what
	// Config.Subjects issues, without affecting statically registered
	// clients. For example, with a pairwise Default,
	// SubjectTypesPerClient, and legacy clients registered with
	// fapi.SubjectTypePublic, []fapi.SubjectType{fapi.SubjectTypePairwise}
	// gives every Relying Party registering through federation pairwise
	// subs: one whose metadata asks for public is refused registration
	// (OnResolutionFailure says why), and one asking for none gets
	// pairwise. An RP naming no subject_type gets Config.Subjects.Default
	// when it's in SubjectTypes, and otherwise SubjectTypes' only entry.
	// New refuses an entry Config.Subjects can't issue, a repeated entry,
	// or an invalid one. Empty (the default) offers pairwise only when
	// Config.Subjects.Default is pairwise, so a Relying Party registering
	// itself can't opt out of the deployment's pairwise default (list
	// fapi.SubjectTypePublic here to offer it), and otherwise everything
	// Config.Subjects issues.
	//
	// Discovery (Server.Metadata) still advertises what the server issues
	// to any client. An Entity Configuration's openid_provider metadata is
	// what federation Relying Parties read: Server.EntityConfiguration
	// sets its subject_types_supported to
	// Server.AutomaticRegistrationSubjectTypes itself.
	SubjectTypes []fapi.SubjectType

	// OnResolutionFailure, if set, is told why a would-be
	// automatically-registered client was refused: its Trust Chain
	// doesn't resolve to one of TrustAnchors, it has no
	// openid_relying_party metadata, or that metadata can't be used. The
	// client itself only sees invalid_client, so this is how an operator
	// finds out why. Where err names a storage.RegisteredClientConfig
	// field, the metadata parameter it was read from follows in
	// parentheses. It is called only for a client_id that is a
	// well-formed Entity Identifier and not statically registered.
	//
	// err can carry text from the RP's own statements and metadata: log
	// it, never return it to the client. It runs on the goroutine the
	// library resolves the client_id on, not on a request's: the
	// requests for that client_id made while it resolves share that one
	// resolution and this one call, which can come after the request
	// that started the resolution has returned. ctx keeps that first
	// request's values but not its cancellation, and is cancelled once
	// no request waits on the resolution any more, or once
	// MaxResolutionDuration has passed since it started: for a failure
	// that deadline caused, it has already ended. So don't block or
	// panic in it. A panic is recovered, and the requests waiting on
	// that resolution get 500 server_error.
	//
	// The failure is remembered, as FailureCacheAge sets out, before the
	// hook is called, so an RP that keeps retrying is reported once per
	// resolution attempted, not once per request, and resolving the same
	// client_id from the hook gets this failure at once. The requests
	// answered from that memory get the failure's message only, cut to
	// its first KiB. A resolution abandoned because every request
	// waiting on it went away isn't reported: it says nothing about the
	// client_id. One stopped by MaxResolutionDuration is reported and
	// remembered as any other failure. Optional.
	OnResolutionFailure func(ctx context.Context, clientID fapi.ClientID, err error)

	// EntityRequirements, if set, returns the algorithms an automatically
	// registered Relying Party is held to, by its Entity Identifier, each
	// time it is registered: a non-empty set for a purpose narrows the
	// algorithm chosen for it from the Relying Party's metadata, which
	// can't widen it, and a Relying Party left with none fails to
	// register. Keep the requirements in a store of your own, so they
	// survive re-registration and expired trust. An error fails the
	// registration, with no fallback to the unnarrowed choice, and like
	// every registration failure is remembered for FailureCacheAge and
	// reported to OnResolutionFailure; wrap storage.ErrStoreUnavailable
	// in one for an outage of your store, so the client gets
	// server_error rather than invalid_client for as long as it is
	// remembered. It is called after the Trust Chain resolves and before
	// the metadata is read, on the resolution's goroutine (see
	// OnResolutionFailure), so it must not block for long. Optional.
	EntityRequirements func(ctx context.Context, entityID string) (federation.EntityRequirements, error)

	// OnRegistered, if set, is told the algorithms each automatically
	// registered Relying Party's metadata names and those it was
	// registered with, each time it is registered: evidence of which
	// algorithms the federation is ready for. It changes no requirement
	// by itself. Like OnResolutionFailure, it runs on the resolution's
	// goroutine, once the registration is cached: the requests waiting on
	// the resolution wait for it too, so it must not block, and a panic
	// in it is recovered, answering those requests with server_error
	// while the registration stays cached. Optional.
	OnRegistered func(ctx context.Context, algorithms federation.RegisteredAlgorithms)
}

// FederationConfig configures this server's OpenID Federation 1.0
// self-issuance (EntityConfiguration) — the "thin, role-specific glue"
// federation/doc.go describes this server building over
// federation.SelfIssuer. Meaningless (and left unvalidated) when
// EntityID is empty.
type FederationConfig struct {
	// EntityID is this server's own Entity Identifier (OpenID
	// Federation 1.0 §1.2) — see federation.SelfIssueConfig.EntityID.
	// Conventionally the same origin EntityConfiguration's output is
	// served from, at federation.WellKnownPath.
	// Must equal Config.Issuer exactly (OpenID Federation 1.0 §5.1.3:
	// the openid_provider issuer "MUST match the Federation Entity
	// Identifier"); New refuses a mismatch.
	EntityID string

	// AuthorityHints is this server's own "authority_hints" claim — see
	// federation.SelfIssueConfig.AuthorityHints.
	AuthorityHints []string

	// Lifetime bounds how far in the future EntityConfiguration's own
	// "exp" claim is set, relative to Dependencies.Clock. Required when
	// EntityID is set.
	Lifetime time.Duration

	// Algorithm this server signs its Entity Configuration with.
	// Dependencies.Keys must have a key registered for
	// keys.FederationEntitySigning at this algorithm — a key distinct
	// from every other purpose this server's Keys already serves
	// (JARMSigning, IDTokenSigning, UserInfoSigning), since a
	// federation identity key is never reused as a protocol key.
	// Required when EntityID is set.
	Algorithm fapi.SignatureAlgorithm

	// AdditionalPublishedAlgorithms are further algorithms whose
	// keys.FederationEntitySigning keys EntityConfiguration also
	// publishes in its "jwks", after Algorithm's and in this order, and
	// HistoricalKeys counts as still published — see
	// federation.SelfIssueConfig.AdditionalPublishedAlgorithms. It is
	// for a change of Algorithm: list the algorithm to move to before
	// signing with it, and the one moved from afterwards. This server
	// signs with Algorithm only. Empty (the default) publishes
	// Algorithm's keys alone.
	//
	// New refuses an entry that isn't a defined algorithm, is Algorithm
	// itself, or is listed twice, and checks Dependencies.Keys has a
	// key for each, never a protocol key. It doesn't sign with one, as
	// it does with Algorithm's: the key manager need only publish it,
	// so the key moved from can be published after its private half is
	// gone.
	AdditionalPublishedAlgorithms []fapi.SignatureAlgorithm
}

// maxAccessTokenFixedBytes is what MaxAccessTokenBytes allows for an
// access token's header, signature and standard claims (iss, sub, aud,
// client_id, scope, cnf, exp, iat, jti and the like): 8 KiB, several
// times what they take with a long scope and several resource
// indicators.
const maxAccessTokenFixedBytes = 8 << 10

// defaultMaxAccessTokenBytes is the size of compact JWT access token
// resource.JWTAccessTokens parses by default (jose.DefaultMaxCompactBytes).
const defaultMaxAccessTokenBytes = 16 << 10

// MaxAccessTokenBytes is the largest access token this server issues
// under l: 8 KiB for the header, signature and standard claims plus the
// base64url encoding of MaxAccessTokenClaimsBytes, and never less than
// 16 KiB, the size resource.JWTAccessTokens accepts by default. With
// RecommendedLimits' MaxAccessTokenClaimsBytes it is exactly 16 KiB, so
// any resource server's default accepts every token. Issuance refuses a
// token over it with server_error; one the embedder issues through
// Dependencies.AccessTokens itself (see AccessTokenIssuer) is the
// embedder's to check. serverresource.NewVerifier sets its
// resource.JWTAccessTokens.MaxTokenBytes to it; a resource server
// elsewhere should set its own to at least this when
// MaxAccessTokenClaimsBytes is raised.
func (l Limits) MaxAccessTokenBytes() int {
	encoded := (l.MaxAccessTokenClaimsBytes*4 + 2) / 3
	return max(defaultMaxAccessTokenBytes, maxAccessTokenFixedBytes+encoded)
}

// defaultMaxPendingBackchannelAuthenticationRequests and
// defaultMaxPendingBackchannelAuthenticationRequestsPerClient are what
// the Limits fields of those names mean when left zero.
const (
	defaultMaxPendingBackchannelAuthenticationRequests          = 32
	defaultMaxPendingBackchannelAuthenticationRequestsPerClient = 8
)

// pendingBackchannelAuthenticationRequestCaps returns
// MaxPendingBackchannelAuthenticationRequests and
// MaxPendingBackchannelAuthenticationRequestsPerClient, each its default
// when zero.
func (l Limits) pendingBackchannelAuthenticationRequestCaps() (total, perClient int) {
	return cmp.Or(l.MaxPendingBackchannelAuthenticationRequests, defaultMaxPendingBackchannelAuthenticationRequests),
		cmp.Or(l.MaxPendingBackchannelAuthenticationRequestsPerClient, defaultMaxPendingBackchannelAuthenticationRequestsPerClient)
}
