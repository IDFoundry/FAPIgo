package client

import (
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// Profile selects which FAPI 2.0 security profile this client targets.
// It must match the authorization server's own configured profile — see
// server.Profile.
type Profile uint8

const (
	_ Profile = iota

	// ProfileFAPISecurity is the FAPI 2.0 Security Profile baseline: PAR,
	// PKCE and DPoP are always used; the pushed authorization request
	// carries plain parameters, and the authorization response is plain
	// query parameters.
	ProfileFAPISecurity

	// ProfileFAPISecurityWithMessageSigning additionally signs every
	// pushed authorization request as a request object, asks for a
	// signed JARM response with response_mode=jwt in it (FAPI 2.0
	// Message Signing §5.4.2), and requires the authorization response
	// to be one.
	ProfileFAPISecurityWithMessageSigning
)

// PARDPoPBinding selects how BeginAuthorization commits the eventual
// authorization code to this client's DPoP key at PAR time (RFC 9449
// §10.1 recognizes two mechanisms; an authorization server supporting
// both PAR and DPoP must accept either). Unlike Profile/Algorithms/
// Limits, whose zero value is deliberately invalid because there's no
// universally-preferable choice, this type's zero value is a real,
// meaningful default: of the two mechanisms RFC 9449 §10.1 has a server
// support, the DPoP header "provides a stronger binding", so a Config
// that never mentions this field gets PARDPoPBindingProof rather than a
// validation error.
type PARDPoPBinding uint8

const (
	// PARDPoPBindingProof (the default, zero value) sends an actual DPoP
	// proof — not just its key's thumbprint — as this pushed
	// authorization request's own "DPoP" header, binding the eventual
	// authorization code to whichever key demonstrated possession here.
	// RFC 9449 §10.1 notes it "provides a stronger binding" than
	// PARDPoPBindingJKT's dpop_jkt, and it reuses
	// the same proof-building this client already does at the token and
	// resource endpoints (no separate thumbprint computation or
	// parameter), and unlike a bare dpop_jkt claim, it's actual proof of
	// possession at PAR time, not just a key identifier.
	PARDPoPBindingProof PARDPoPBinding = iota

	// PARDPoPBindingJKT instead declares the key via the plain
	// "dpop_jkt" request parameter (RFC 9449 §10), without proving
	// possession of it until the token endpoint. Every authorization
	// server supporting DPoP at PAR must accept this mechanism too (RFC
	// 9449 §10.1's own MUST) — kept for interop with a deployment that
	// has a specific reason to prefer it.
	PARDPoPBindingJKT
)

// PushedRequestEncoding selects how BeginAuthorization encodes the
// authorization parameters it pushes to the PAR endpoint. Like
// PARDPoPBinding, its zero value is a real, meaningful default rather
// than a validation error.
type PushedRequestEncoding uint8

const (
	// PushedRequestEncodingProfileDefault (the default, zero value)
	// follows Profile: plain form parameters under ProfileFAPISecurity,
	// a signed request object under ProfileFAPISecurityWithMessageSigning.
	PushedRequestEncodingProfileDefault PushedRequestEncoding = iota

	// PushedRequestEncodingRequestObject always sends a signed request
	// object (RFC 9101), even under ProfileFAPISecurity. Unlike
	// ProfileFAPISecurityWithMessageSigning, it does not also switch the
	// authorization response to JARM — the response stays plain query
	// parameters. For an authorization server that requires signed
	// requests without supporting JARM, e.g. an OpenID Federation 1.0
	// OP using Automatic Registration (§12.1.1.1–§12.1.1.2), where a
	// request object is one of the two ways an RP may prove control of
	// its keys. Requires Algorithms.RequestObject and
	// Limits.RequestObjectLifetime.
	PushedRequestEncodingRequestObject
)

// Algorithms are the single algorithm this client uses for each signing
// operation it performs, and the algorithm it expects the authorization
// server to use for each of its own: a single one, or for ID tokens and
// JARM responses optionally a list (IDTokenAlgorithms, JARMAlgorithms)
// while the client's registration changes. A closed
// fapi.SignatureAlgorithm value, never a caller-suppliable string — see
// ARCHITECTURE.md design rule 2.
type Algorithms struct {
	// ClientAuthentication is the algorithm this client signs its
	// private_key_jwt client assertions with. It, RequestObject, IDToken
	// and IDTokenAlgorithms are the only fields that may name
	// fapi.MLDSA65 or fapi.MLDSA87 (with ExtensionAlgorithms): New
	// refuses them anywhere else. An ML-DSA ID token's at_hash is checked
	// with SHAKE256, as the OpenID Connect Token Hash Algorithm
	// Implementer's Guide gives.
	ClientAuthentication fapi.SignatureAlgorithm

	// RequestObject is the algorithm this client signs pushed
	// authorization request objects with. Required only when Profile is
	// ProfileFAPISecurityWithMessageSigning or PushedRequestEncoding is
	// PushedRequestEncodingRequestObject.
	RequestObject fapi.SignatureAlgorithm

	// DPoP is the algorithm this client signs DPoP proofs with.
	DPoP fapi.SignatureAlgorithm

	// JARM is the algorithm the authorization server is registered (or
	// discovered) to sign authorization responses with. Required only
	// when Profile is ProfileFAPISecurityWithMessageSigning.
	JARM fapi.SignatureAlgorithm

	// JARMAlgorithms, when set, is every algorithm this client accepts
	// an authorization response signed with, as IDTokenAlgorithms is for
	// ID tokens. JARM must be one of them. Optional.
	JARMAlgorithms []fapi.SignatureAlgorithm

	// IDToken is the algorithm the authorization server is registered (or
	// discovered) to sign ID tokens with.
	IDToken fapi.SignatureAlgorithm

	// IDTokenAlgorithms, when set, is every algorithm this client
	// accepts an ID token signed with; otherwise IDToken alone is.
	// IDToken must be one of them. It's for changing the
	// id_token_signed_response_alg this client is registered with: to
	// move from ES256 to ES384, list both, have the authorization server
	// switch the registration, then set IDToken to ES384 and drop ES256
	// from the list. The token's own "alg" header only selects among
	// these: one signed with an algorithm not listed is refused, whatever
	// keys the server publishes. Optional; no entry may repeat.
	IDTokenAlgorithms []fapi.SignatureAlgorithm

	// IDTokenKeyManagement, if set, declares that this client expects
	// (and can decrypt) an encrypted — or encrypted-then-signed nested
	// JWT (OIDC Core §10.2) — ID token, using this key-management
	// algorithm. Zero (the default) means this client expects an
	// ordinary signed-only ID token; a plain signed ID token arriving
	// when this is set is rejected outright, not silently accepted,
	// since the whole point of registering for encryption is that a
	// downgrade to plaintext must not go unnoticed. Whatever value is
	// set here reflects a registration this client made with the
	// authorization server out of band — this module has no dynamic
	// client registration flow of its own — and Dependencies must
	// supply a matching keys.Decrypter when it is non-zero.
	IDTokenKeyManagement fapi.KeyManagementAlgorithm

	// IDTokenContentEncryption is the content-encryption algorithm
	// paired with IDTokenKeyManagement. Required together: both zero, or
	// both set. Kept as its own field — separate from
	// IDTokenKeyManagement — so a future second
	// fapi.ContentEncryptionAlgorithm value doesn't change this field's
	// meaning or Config's shape, the same reasoning
	// jwe.EncryptRequest/DecryptRequest already apply.
	IDTokenContentEncryption fapi.ContentEncryptionAlgorithm

	// UserInfo is the algorithm the authorization server is registered
	// (or discovered) to sign an issuer-verified JWS with, for
	// VerifyIssuerJWS — most commonly the inner JWS of a signed (or
	// signed-then-encrypted) UserInfo response (OIDC Core §5.3.2). Set
	// it to the userinfo_signed_response_alg this client is registered
	// with: a server signs UserInfo only for a client registered with
	// one (OIDC Dynamic Client Registration §2), and FetchUserInfo then
	// refuses a signed response while this is zero. A client whose
	// UserInfo responses are plain JSON, and that never calls
	// VerifyIssuerJWS, leaves it zero.
	UserInfo fapi.SignatureAlgorithm

	// UserInfoKeyManagement, if set, declares that FetchUserInfo expects
	// (and can decrypt) a signed-then-encrypted nested JWT UserInfo
	// response (OIDC Core §5.3.2), using this key-management algorithm.
	// Zero (the default) means FetchUserInfo expects a plain JSON or
	// signed-only response; a response arriving encrypted when this is
	// zero — or unencrypted when this is set — is rejected outright, the
	// same downgrade protection Algorithms.IDTokenKeyManagement applies.
	// Whatever value is set here reflects a registration this client
	// made with the authorization server out of band, and Dependencies
	// must supply a matching keys.Decrypter when it is non-zero.
	UserInfoKeyManagement fapi.KeyManagementAlgorithm

	// UserInfoContentEncryption is the content-encryption algorithm
	// paired with UserInfoKeyManagement. Required together: both zero,
	// or both set.
	UserInfoContentEncryption fapi.ContentEncryptionAlgorithm

	// BackchannelAuthenticationRequest is the algorithm this client
	// signs its CIBA backchannel authentication requests with.
	// Required only when Endpoints.BackchannelAuthentication is set.
	// NewFromDiscovery keeps a discovered backchannel authentication
	// endpoint only when this or
	// Limits.BackchannelAuthenticationRequestLifetime is set.
	BackchannelAuthenticationRequest fapi.SignatureAlgorithm

	// ClientAttestationPoP is the algorithm this client signs its
	// Client Attestation PoP JWTs with
	// (draft-ietf-oauth-attestation-based-client-auth-12 §5.1) — must
	// match the Client Instance Key Dependencies.Keys holds under
	// keys.ClientAttestationPoPSigning. Required only when
	// ClientAuthMethod is storage.ClientAuthMethodAttestation. Unlike
	// ClientAuthentication, this carries no accompanying lifetime
	// field: the PoP has no "exp" claim of its own for this client to
	// choose — only a fresh "iat" the server bounds on its own side.
	ClientAttestationPoP fapi.SignatureAlgorithm
}

// Endpoints are the authorization server's endpoint URLs this client
// calls or redirects the user agent to.
type Endpoints struct {
	Authorization              fapi.URL
	Token                      fapi.URL
	PushedAuthorizationRequest fapi.URL

	// UserInfo is the server's UserInfo Endpoint (OpenID Connect
	// Discovery 1.0 §3), if this client calls FetchUserInfo. OPTIONAL —
	// zero means FetchUserInfo is unavailable (it returns an error
	// rather than assuming any particular URL). Discover populates this
	// automatically when the server advertises one; otherwise, set it
	// from a deployment's own out-of-band knowledge of the server.
	UserInfo fapi.URL

	// BackchannelAuthentication is the server's CIBA backchannel
	// authentication endpoint (OpenID Connect CIBA Core 1.0 §7), if
	// this client calls BeginBackchannelAuthentication. OPTIONAL —
	// zero means CIBA is unavailable. Discover populates this
	// automatically when the server advertises one; otherwise, set it
	// from a deployment's own out-of-band knowledge of the server.
	BackchannelAuthentication fapi.URL

	// Revocation is the server's token revocation endpoint (RFC 7009),
	// if this client calls RevokeToken. OPTIONAL — zero means the
	// server offers none: RevokeToken then fails with
	// ErrorRevocationNotSupported. Discover populates this automatically
	// when the server advertises one.
	Revocation fapi.URL
}

// isZero reports whether no endpoint is set at all.
func (e Endpoints) isZero() bool {
	return e.Authorization.IsZero() && e.Token.IsZero() && e.PushedAuthorizationRequest.IsZero() &&
		e.UserInfo.IsZero() && e.BackchannelAuthentication.IsZero() && e.Revocation.IsZero()
}

// MTLSEndpoints are the mTLS-requiring alternate URLs (RFC 8705 §5's
// "mtls_endpoint_aliases") a server may advertise for whichever of its
// own endpoints need one — only relevant to a client that does mutual
// TLS: one with Config.SenderConstrain == SenderConstrainMTLS
// (ApplyForSenderConstrain), or one authenticating with its
// certificate (ApplyForClientAuth).
// DiscoveredMetadata.MTLSEndpointAliases surfaces this from discovery.
type MTLSEndpoints struct {
	Token                      fapi.URL
	PushedAuthorizationRequest fapi.URL
	BackchannelAuthentication  fapi.URL
	Revocation                 fapi.URL
	// UserInfo is where FetchUserInfo presents a certificate-bound
	// access token over mutual TLS.
	UserInfo fapi.URL
}

// ApplyForSenderConstrain overrides endpoints' Token,
// BackchannelAuthentication, Revocation and UserInfo fields with m's own
// advertised aliases, wherever m advertises one, for a
// Config.SenderConstrain == SenderConstrainMTLS client (RFC 8705 §5).
//
// An alias applies to a request that itself does mutual TLS: here, the
// requests that bind or use a certificate-bound token. PAR is left at
// the conventional endpoint: a client that doesn't authenticate with its
// certificate does no mutual TLS there (certificate binding has no
// PAR-time step, RFC 8705 §3), and FAPI 2.0 conformance testing refuses
// a private_key_jwt client's PAR request over mutual TLS. A client that
// also authenticates with its certificate uses ApplyForClientAuth, which
// covers every endpoint this one does.
//
// m may be nil (the server never advertised mtls_endpoint_aliases at
// all); ApplyForSenderConstrain then leaves endpoints untouched and
// reports false. That's not an error: the aliases are optional, and a
// server that advertises none accepts mutual TLS at its ordinary
// endpoints.
func (m *MTLSEndpoints) ApplyForSenderConstrain(endpoints *Endpoints) bool {
	return m.apply(endpoints, false)
}

// ApplyForClientAuth is ApplyForSenderConstrain's counterpart for a
// client that authenticates with its certificate (Config.ClientAuthMethod
// is storage.ClientAuthMethodSelfSignedTLSClientAuth,
// ClientAuthMethodTLSClientAuth or one of its SAN variants, RFC 8705
// §2). Such a client does mutual TLS at every request that
// authenticates it, so ApplyForClientAuth overrides Token,
// PushedAuthorizationRequest, BackchannelAuthentication (where CIBA Core
// §7.1 requires the client to authenticate), Revocation and UserInfo,
// wherever m
// advertises an alias. It covers every endpoint ApplyForSenderConstrain
// does, so a client doing both needs only this call. A nil m leaves
// endpoints untouched and reports false.
func (m *MTLSEndpoints) ApplyForClientAuth(endpoints *Endpoints) bool {
	return m.apply(endpoints, true)
}

// ApplyForConfig applies the aliases cfg's use of mutual TLS calls
// for to cfg.Endpoints: ApplyForClientAuth's set when cfg authenticates
// with its certificate or sets UseMTLSEndpointAliases, and
// ApplyForSenderConstrain's when its tokens are only bound to its
// certificate (SenderConstrainMTLS). A client doing neither is left
// untouched. It reports whether any set applied: false for a nil m or
// a client that does no mutual TLS. NewFromDiscovery calls it when it
// fills Endpoints from discovery; call it yourself after setting
// Endpoints by hand:
//
//	cfg.Endpoints = myEndpoints
//	discovered.MTLSEndpointAliases.ApplyForConfig(&cfg)
func (m *MTLSEndpoints) ApplyForConfig(cfg *Config) bool {
	switch {
	case cfg.UseMTLSEndpointAliases || authenticatesWithCertificate(cfg.ClientAuthMethod):
		return m.ApplyForClientAuth(&cfg.Endpoints)
	case cfg.SenderConstrain == storage.SenderConstrainMTLS:
		return m.ApplyForSenderConstrain(&cfg.Endpoints)
	default:
		return false
	}
}

// apply overrides each endpoint m advertises an alias for — PAR only
// when par is set; see ApplyForSenderConstrain.
func (m *MTLSEndpoints) apply(endpoints *Endpoints, par bool) bool {
	if m == nil {
		return false
	}
	aliases := []struct {
		alias  fapi.URL
		target *fapi.URL
	}{
		{m.Token, &endpoints.Token},
		{m.BackchannelAuthentication, &endpoints.BackchannelAuthentication},
		{m.Revocation, &endpoints.Revocation},
		{m.UserInfo, &endpoints.UserInfo},
	}
	if par {
		aliases = append(aliases, struct {
			alias  fapi.URL
			target *fapi.URL
		}{m.PushedAuthorizationRequest, &endpoints.PushedAuthorizationRequest})
	}
	for _, a := range aliases {
		if !a.alias.IsZero() {
			*a.target = a.alias
		}
	}
	return true
}

// Limits bounds the lifetimes and clock tolerances this client enforces
// or sets. None of these have an implicit default: New rejects a zero
// (or, for MaxClockSkew, negative) value for each limit the Config
// uses — every one without a "Required only when" in its own doc, and
// each of the others when its condition holds.
type Limits struct {
	// ClientAssertionLifetime is how long a client assertion this client
	// signs remains valid for (exp = Now + ClientAssertionLifetime).
	// Required only when ClientAuthMethod is
	// storage.ClientAuthMethodPrivateKeyJWT. At most 5 minutes under
	// AssuranceProduction.
	ClientAssertionLifetime time.Duration

	// RequestObjectLifetime is how long a signed request object this
	// client produces remains valid for. Required only when Profile is
	// ProfileFAPISecurityWithMessageSigning or PushedRequestEncoding is
	// PushedRequestEncodingRequestObject, and then at most 60 minutes
	// (FAPI 2.0 Message Signing §5.3.2 item 4).
	RequestObjectLifetime time.Duration

	// SessionLifetime bounds how long between BeginAuthorization and a
	// completed HandleAuthorizationResponse a session remains valid. At
	// most an hour under AssuranceProduction, as
	// server.Limits.InteractionLifetime is bounded.
	SessionLifetime time.Duration

	// MaxJARMResponseLifetime bounds how far in the future a JARM
	// response's exp claim may be. Required only when Profile is
	// ProfileFAPISecurityWithMessageSigning. At most 10 minutes under
	// AssuranceProduction (JARM §2.1 recommends no more), with
	// MaxClockSkew allowed on top.
	MaxJARMResponseLifetime time.Duration

	// BackchannelAuthenticationRequestLifetime is how long this
	// client's own signed CIBA backchannel authentication request
	// remains valid for (exp = Now + BackchannelAuthenticationRequestLifetime),
	// mirroring RequestObjectLifetime's role for PAR. Required only
	// when Endpoints.BackchannelAuthentication is set, and then at most
	// 60 minutes (FAPI-CIBA §5.2.3, via FAPI 1.0 Advanced §5.2.3).
	BackchannelAuthenticationRequestLifetime time.Duration

	// MaxIDTokenLifetime bounds how far in the future an ID token's exp
	// claim may be. Required when Endpoints.Authorization or
	// Endpoints.BackchannelAuthentication is set — the only flows that
	// return an ID token — unless Config.OAuthOnly is set; unused, and
	// may be left zero, otherwise. At most 24 hours under
	// AssuranceProduction: no spec bounds it, and OpenID Providers
	// commonly issue ID tokens for an hour, some for several.
	MaxIDTokenLifetime time.Duration

	// MaxClockSkew bounds how far in the future an iat/nbf claim may be,
	// and extends how long past exp an artifact is still accepted. Zero
	// means no tolerance. Under AssuranceProduction it must be from 10
	// to 60 seconds, the FAPI 2.0 Security Profile §5.3.2.1 window
	// server.New and resource.NewVerifier also require.
	MaxClockSkew time.Duration

	// HTTPTimeout bounds how long a single call this client makes may
	// take: a PAR, token, CIBA or revocation request, or a
	// ResourceClient.Do (FetchUserInfo's included).
	HTTPTimeout time.Duration

	// MaxHTTPResponseBytes bounds how much of a response body this
	// client reads before failing, for the same calls as HTTPTimeout.
	MaxHTTPResponseBytes int64

	// MaxJOSECompactBytes bounds how large a JOSE compact serialization
	// (JWS or JWE) this client will parse for an ID token or a UserInfo
	// response — the two artifacts whose size scales with however many
	// scopes/claims this deployment's issuer was asked to grant, so a
	// fixed size can fit one user's response and not another's. This is
	// deliberately narrower than MaxHTTPResponseBytes, which still
	// bounds the outer HTTP read first: a DPoP proof, client assertion
	// or request object has no such variability and is not affected by
	// this field at all — those stay on jose.DefaultMaxCompactBytes.
	MaxJOSECompactBytes int

	// MinRSAModulusBits is the shortest RSA modulus, in bits, this
	// client accepts in any RSA key it uses: the authorization server's
	// keys it verifies ID tokens, JARM responses and signed UserInfo
	// responses (and VerifyIssuerJWS) with, which are passed over before
	// any signature is checked with them, and its own signing and
	// decryption keys, which New checks. Zero means 2048, FAPI 2.0
	// Security Profile §5.4.1's minimum; otherwise it must be from 2048
	// to 4096. Set 3072 or 4096 to require stronger RSA keys with
	// PS256 and RSA-OAEP-256.
	MinRSAModulusBits int
}

// AuthorizationResponseIssPolicy decides whether
// HandleAuthorizationResponse requires a plain-mode callback to carry
// an "iss" parameter at all, or only checks one that's present. RFC
// 9207 §2.4 mandates the latter half unconditionally either way — a
// present-but-wrong "iss" is always rejected — but "MUST reject
// authorization responses without the iss parameter" applies only
// "from authorization servers that do support the parameter", which
// this client can't determine on its own from Issuer/Endpoints alone.
// Unlike PARDPoPBinding, whose zero value is a real, meaningful
// default, there's no universally-safe default here: defaulting to
// "require" would break every authorization server that doesn't send
// iss, and defaulting to "tolerate" is the weaker RFC 9207 posture — so
// the zero value is deliberately invalid, forcing an explicit choice.
type AuthorizationResponseIssPolicy uint8

const (
	_ AuthorizationResponseIssPolicy = iota

	// RequireAuthorizationResponseIss rejects a plain-mode callback with
	// no "iss" parameter at all. Set this from
	// DiscoveredMetadata.AuthorizationResponseIssSupported (or a
	// deployment's own out-of-band knowledge that the server supports
	// RFC 9207) — or use NewFromDiscovery, which sets it automatically
	// whenever discovery confirms support, regardless of what this Config
	// otherwise declares: RFC 9207 support is a one-way ratchet here,
	// never something discovery should lower.
	RequireAuthorizationResponseIss

	// TolerateAbsentAuthorizationResponseIss accepts a plain-mode
	// callback missing "iss" — the weaker, pre-RFC-9207 posture. An
	// explicit opt-out for a server known not to support the parameter,
	// not a fallback for "haven't checked yet". AssuranceProduction
	// refuses it: FAPI 2.0 Security Profile §5.3.2.2 item 7 requires the
	// server to send iss.
	TolerateAbsentAuthorizationResponseIss
)

// Config is this client's immutable configuration. It is copied by New,
// the contents of its slices included; mutating a Config after passing
// it to New has no effect.
//
// New's errors name a field by its Go path from the struct it's in:
// Config.Endpoints.Token, Dependencies.HTTP. NewPublicClient's do the
// same from PublicClientConfig and PublicClientDependencies.
type Config struct {
	// Issuer is the authorization server this client talks to — the
	// audience client assertions and request objects are addressed to,
	// and the issuer authorization responses and ID tokens must come
	// from. Parse it with fapi.ParseIssuerURL: New refuses one with a
	// query, even an empty one, which RFC 8414 §2 and OpenID Connect
	// Core §2 rule out.
	Issuer fapi.URL

	// ClientID is this client's identifier at the authorization server:
	// the client_id it sends, and the audience its ID tokens must name.
	ClientID fapi.ClientID

	// RedirectURI is this client's registered redirect URI, sent on every
	// authorization request as is — or, for a native app's loopback
	// redirect URI, with the port a BeginAuthorizationRequest.RedirectPort
	// names.
	RedirectURI string

	// CallbackBinding is how an authorization callback is tied to the
	// user agent that began it (RFC 9700 §4.7) — see CallbackBinding.
	// The zero value, CallbackBindingSessionHandle, is right for every
	// browser-based client.
	CallbackBinding CallbackBinding

	Endpoints  Endpoints
	Profile    Profile
	Algorithms Algorithms
	Limits     Limits

	// ExtensionAlgorithms permits signature algorithms outside FAPI 2.0
	// Security Profile §5.4.1 (ES384, ES512; see
	// fapi.SignatureAlgorithm.InFAPIProfile) wherever this config names
	// an algorithm: what this client signs with, and what it accepts
	// from the authorization server. False (the default) keeps the
	// standard profile: New refuses any such algorithm, in any field.
	ExtensionAlgorithms bool

	// Assurance selects how strictly New checks Dependencies and this
	// Config — see AssuranceLevel. Required: New refuses the zero value.
	Assurance AssuranceLevel

	// AuthorizationResponseIssPolicy has no default — see its own type
	// doc comment for why.
	AuthorizationResponseIssPolicy AuthorizationResponseIssPolicy

	// TrustedIDTokenAudiences lists any other party this client trusts
	// to also be named alongside its own ClientID in a multi-valued
	// "aud" claim on a received ID token. OIDC Core §3.1.3.7 step 3
	// requires rejecting an ID token "if it contains additional
	// audiences not trusted by the Client" — by default (nil/empty)
	// this client trusts none, so any audience besides its own ClientID
	// causes rejection, exactly as before this field existed. Set only
	// to entries this client has an actual, specific reason to trust;
	// see internal/token.IDTokenValidatePolicy.TrustedAudiences, which
	// this configures.
	TrustedIDTokenAudiences []string

	// PARDPoPBinding selects how BeginAuthorization commits this
	// client's DPoP key at PAR time — see PARDPoPBinding's own doc
	// comment. Defaults to PARDPoPBindingProof, the stronger binding of
	// RFC 9449 §10.1's two. Only meaningful when SenderConstrain is
	// SenderConstrainDPoP; ignored entirely under SenderConstrainMTLS,
	// which has no PAR-time pre-commitment concept of its own (RFC 8705
	// binding is derived purely from whichever certificate authenticates
	// the eventual token-endpoint connection).
	PARDPoPBinding PARDPoPBinding

	// PushedRequestEncoding selects whether pushed authorization
	// requests carry plain parameters or a signed request object — see
	// PushedRequestEncoding's own doc comment. Defaults to
	// PushedRequestEncodingProfileDefault, which follows Profile.
	PushedRequestEncoding PushedRequestEncoding

	// SenderConstrain selects how this client's access tokens are
	// sender-constrained — storage.SenderConstrainDPoP (the default,
	// zero value) builds and presents a DPoP proof on every PAR/token/
	// backchannel call, exactly as this package has always done;
	// storage.SenderConstrainMTLS instead presents no DPoP proof at
	// all, relying entirely on Dependencies.HTTP's own configured
	// transport (an *http.Client whose Transport.TLSClientConfig.Certificates
	// is set) to present this client's certificate on the underlying
	// TLS connection. This package never holds or manages that
	// certificate itself — consistent with keeping raw credential
	// material behind an injected dependency rather than inside Config,
	// the same principle that keeps JWS signing keys behind
	// Dependencies.Keys instead of here.
	SenderConstrain storage.SenderConstrain

	// ClientAuthMethod selects how this client authenticates itself to
	// the authorization server — storage.ClientAuthMethodPrivateKeyJWT
	// (the default, zero value) signs and sends a client_assertion on
	// every client-authenticated call, exactly as this package has
	// always done. The certificate-based values
	// (storage.ClientAuthMethodSelfSignedTLSClientAuth,
	// storage.ClientAuthMethodTLSClientAuth, and the four
	// storage.ClientAuthMethodTLSClientAuthSAN* variants — RFC 8705 §2)
	// instead send a plain client_id form parameter and no assertion at
	// all — the TLS client certificate Dependencies.HTTP's own transport
	// presents on the connection (see SenderConstrain's own doc comment
	// for how that certificate gets there) is the credential.
	// storage.ClientAuthMethodAttestation sends the Client Attestation
	// from Dependencies.Attestation and a fresh Client Attestation PoP
	// signed with Dependencies.Keys
	// (draft-ietf-oauth-attestation-based-client-auth). Reuses
	// storage's enum type directly rather than duplicating it, the same
	// precedent SenderConstrain itself establishes.
	ClientAuthMethod storage.ClientAuthMethod

	// UseMTLSEndpointAliases sends every call to the server's mTLS
	// endpoint aliases (RFC 8705 §5), PAR included, whatever
	// ClientAuthMethod and SenderConstrain are — for a client that
	// presents a TLS client certificate on every connection, as an
	// ecosystem requiring mutual TLS for transport asks of a
	// private_key_jwt + DPoP client too. FAPI 2.0 Security Profile
	// §5.2.2.1 says such a client "shall use" the aliases where the
	// server advertises them. Dependencies.HTTP must then present the
	// certificate (see SenderConstrain).
	//
	// It decides which endpoints NewFromDiscovery and
	// MTLSEndpoints.ApplyForConfig take from the discovered aliases;
	// New itself uses Endpoints as given. False (the default) uses an
	// alias only where this client does mutual TLS anyway: every
	// endpoint for certificate client authentication, the token-bound
	// ones for SenderConstrainMTLS.
	UseMTLSEndpointAliases bool

	// BackchannelTokenDeliveryMode selects how this client expects to
	// learn a CIBA backchannel authentication request's decision —
	// storage.BackchannelTokenDeliveryModePoll (the default, zero
	// value) means this client polls the token endpoint itself
	// (PollBackchannelAuthentication), exactly as this package has
	// always done. storage.BackchannelTokenDeliveryModePing additionally
	// makes BeginBackchannelAuthentication generate and send a
	// client_notification_token, exposed on the returned
	// BackchannelAuthenticationSession for the caller to correlate an
	// incoming ping callback (CIBA §10.2) back to the right session —
	// this package has no HTTP server of its own to receive that
	// callback, but ParseBackchannelNotification reads it for the
	// caller's endpoint. Reuses storage's enum type directly, the
	// same precedent SenderConstrain/ClientAuthMethod establish.
	BackchannelTokenDeliveryMode storage.BackchannelTokenDeliveryMode

	// Federation configures this client's OpenID Federation 1.0
	// self-issuance — see FederationConfig's own doc comment. Zero
	// value (EntityID empty) disables federation support entirely:
	// EntityConfiguration always fails, matching this package's
	// existing "zero disables the feature" precedent for
	// Endpoints.BackchannelAuthentication and friends.
	Federation FederationConfig

	// OAuthOnly, if set, makes this a pure OAuth 2.0 + FAPI 2.0 client
	// that never handles an OpenID Connect ID token — for example a
	// Wallet obtaining access tokens from a Credential Issuer's
	// authorization server. It mirrors server.Config.OAuthOnly:
	//
	//   - BeginAuthorization and BeginBackchannelAuthentication refuse
	//     "openid" in the requested scope;
	//   - a token response carrying an id_token is rejected as
	//     invalid_response rather than verified;
	//   - Algorithms.IDToken and Limits.MaxIDTokenLifetime are not
	//     required, and ID token encryption
	//     (Algorithms.IDTokenKeyManagement/IDTokenContentEncryption)
	//     must not be configured;
	//   - Dependencies.IssuerKeys is only required if something else
	//     still verifies an issuer signature: a JARM response
	//     (ProfileFAPISecurityWithMessageSigning) or VerifyIssuerJWS/
	//     FetchUserInfo's signed responses (Algorithms.UserInfo).
	//     Otherwise leave it nil.
	//
	// False (the default) handles an ID token whenever the token
	// response carries one, and requires one for a request that asked
	// for "openid" (see the package doc).
	OAuthOnly bool

	// AllowUnsignedUserInfo has FetchUserInfo accept a plain JSON
	// UserInfo response although Algorithms.UserInfo is set. By
	// default, a client with Algorithms.UserInfo set accepts only a
	// signed response (or a signed-then-encrypted one, under
	// Algorithms.UserInfoKeyManagement): setting the algorithm means
	// it registered userinfo_signed_response_alg, so the server signs
	// every response (OIDC Dynamic Client Registration §2: "JWT
	// serialized, and signed using JWS"), and one arriving unsigned,
	// which anyone able to answer for the endpoint can produce, isn't
	// the server's. Set it only for a server that signs some responses
	// and not others. Requires Algorithms.UserInfo; without it, only a
	// plain JSON response is accepted anyway.
	AllowUnsignedUserInfo bool
}

// clone returns c with a copy of each of its slices
// (TrustedIDTokenAudiences, Federation.AuthorityHints,
// Federation.AdditionalPublishedAlgorithms,
// Algorithms.IDTokenAlgorithms and Algorithms.JARMAlgorithms), nil
// staying nil, so the Client New builds from it shares no backing array
// with the caller's Config.
func (c Config) clone() Config {
	c.TrustedIDTokenAudiences = slices.Clone(c.TrustedIDTokenAudiences)
	c.Federation.AuthorityHints = slices.Clone(c.Federation.AuthorityHints)
	c.Federation.AdditionalPublishedAlgorithms = slices.Clone(c.Federation.AdditionalPublishedAlgorithms)
	c.Algorithms.IDTokenAlgorithms = slices.Clone(c.Algorithms.IDTokenAlgorithms)
	c.Algorithms.JARMAlgorithms = slices.Clone(c.Algorithms.JARMAlgorithms)
	return c
}

// FederationConfig configures this client's OpenID Federation 1.0
// self-issuance (EntityConfiguration) — the "thin, role-specific glue"
// federation/doc.go describes this client building over
// federation.SelfIssuer. Meaningless (and left unvalidated) when
// EntityID is empty.
type FederationConfig struct {
	// EntityID is this client's own Entity Identifier (OpenID
	// Federation 1.0 §1.2) — see federation.SelfIssueConfig.EntityID.
	// Conventionally the same origin EntityConfiguration's output is
	// served from, at federation.WellKnownPath.
	// Must equal Config.ClientID exactly (OpenID Federation 1.0 §12.1:
	// "the RP employs its Entity Identifier as the Client ID"); New
	// refuses a mismatch.
	EntityID string

	// AuthorityHints is this client's own "authority_hints" claim — see
	// federation.SelfIssueConfig.AuthorityHints.
	AuthorityHints []string

	// Lifetime bounds how far in the future EntityConfiguration's own
	// "exp" claim is set, relative to Dependencies.Clock. Required when
	// EntityID is set.
	Lifetime time.Duration

	// Algorithm this client signs its Entity Configuration with.
	// Dependencies.Keys must have a key registered for
	// keys.FederationEntitySigning at this algorithm — a key distinct
	// from every other purpose this client's Keys already serves
	// (ClientAuthentication, RequestObjectSigning, DPoPProofSigning),
	// since a federation identity key is never reused as a protocol
	// key. Required when EntityID is set.
	Algorithm fapi.SignatureAlgorithm

	// AdditionalPublishedAlgorithms are further algorithms whose
	// keys.FederationEntitySigning keys EntityConfiguration also
	// publishes in its "jwks", after Algorithm's and in this order —
	// see federation.SelfIssueConfig.AdditionalPublishedAlgorithms. It
	// is for a change of Algorithm: list the algorithm to move to
	// before signing with it, and the one moved from afterwards. This
	// client signs with Algorithm only. Empty (the default) publishes
	// Algorithm's keys alone.
	//
	// New refuses an entry that isn't a defined algorithm, is Algorithm
	// itself, or is listed twice, and checks Dependencies.Keys has a
	// key for each, as for Algorithm.
	AdditionalPublishedAlgorithms []fapi.SignatureAlgorithm
}

// CallbackBinding is how HandleAuthorizationResponse ties a callback to
// the user agent that began its authorization, against login CSRF (RFC
// 9700 §4.7): the attacker starts a flow as themselves and delivers its
// callback to a victim, whose user agent would complete it.
type CallbackBinding uint8

const (
	// CallbackBindingSessionHandle requires AuthorizationCallback.Session:
	// the SessionHandle the application kept with the user agent that
	// began the flow (client/sessioncookie's sealed cookie, a MAC'd
	// cookie or a server-side record; see SessionHandle). A callback
	// whose state isn't the one derived from it is refused. The zero
	// value, and the only right choice wherever Dependencies.Sessions
	// holds more than one user agent's sessions — any server-side store —
	// since an attacker's own session is found there by its state too.
	CallbackBindingSessionHandle CallbackBinding = iota

	// CallbackBindingDeviceLocalStore is for a native app whose
	// Dependencies.Sessions is its own storage on the device, which
	// nothing but this app writes. A session found there by a callback's
	// state was begun by this app, so AuthorizationCallback.Session may
	// be left empty: the session is the callback's own state, taken from
	// the verified signed response under Message Signing. That lets an
	// app the operating system stopped mid-authorization complete it
	// after relaunching, with no handle kept. (An app may instead save
	// Handle().String() on the device and pass it back, as any client
	// does.) A Session that is given is still compared. Any authorization
	// still pending in the store can be completed this way, not only the
	// latest, so keep Limits.SessionLifetime short. Never set it for a
	// store a server shares between users: it would bring login CSRF
	// back. AssuranceProduction accepts it only for a native app: a
	// Config.RedirectURI that is loopback http to 127.0.0.1 or [::1], or
	// a private-use URI scheme, never https or empty (a client without
	// the authorization code flow, whether or not it has
	// Dependencies.Sessions), and a Dependencies.Sessions that doesn't
	// declare CrossInstanceConsistent, which only a shared store needs.
	CallbackBindingDeviceLocalStore
)

// IsValid reports whether b is one of this package's CallbackBinding
// values.
func (b CallbackBinding) IsValid() bool {
	return b == CallbackBindingSessionHandle || b == CallbackBindingDeviceLocalStore
}
