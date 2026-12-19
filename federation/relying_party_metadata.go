package federation

import "encoding/json"

// OpenIDRelyingPartyMetadata is the "openid_relying_party" Entity Type's
// metadata (OpenID Federation 1.0 §5.2: every parameter defined by
// OpenID Connect Dynamic Client Registration 1.0 §2 is applicable, plus
// this spec's own client_registration_types) — a caller's own declared
// client metadata, ready to embed under that key in
// SelfIssuer.EntityConfiguration's own metadata map.
//
// A plain, caller-filled struct: unlike server.Metadata (entirely
// derived from server.Config by Server.Metadata), this package has no
// owning type to auto-derive it from — an RP's own redirect_uris,
// response_types, and client_registration_types are business decisions
// this package has no way to infer. What this type buys a caller is
// still real: field names and JSON tags that can't be misspelled or
// silently mismatched against the spec, in a codebase where getting
// this exact metadata wrong has already caused one confirmed,
// hard-to-diagnose interoperability failure — the OIDF conformance
// suite's own structurally identical RP-metadata builder
// (AddOpenIDRelyingPartyMetadataToEntityConfiguration.java) never sets
// TokenEndpointAuthMethod at all, which FAPIgo's own PAR endpoint
// correctly refuses to auto-register a client without (no implicit
// client_secret_basic default — FAPI 2.0's own prohibition; see PR
// #319/#320's own investigation).
//
// Every field is optional (omitempty) — this type performs no
// validation of its own, matching a spec where most of these fields are
// RECOMMENDED or OPTIONAL rather than REQUIRED, and where "required for
// my deployment" varies by which registration type, client
// authentication method, and signing algorithms a specific RP actually
// uses. JWKS and JWKSURI are mutually exclusive, like every other
// jwks/jwks_uri pair this module models (server.Metadata's own
// JWKSURI, intfed's own subordinate/entity statement "jwks" claim): set
// at most one.
//
// An OP built on AutomaticClientRepository needs more than "optional"
// suggests, though: RedirectURIs; at least one client authentication
// method, via TokenEndpointAuthMethod and/or
// TokenEndpointAuthMethodsSupported (OpenID Federation 1.0 §12.1.4 — a
// FAPIgo OP accepts any of them the RP then uses); exactly one of JWKS
// or JWKSURI (SignedJWKSURI alone isn't read); and whatever each method
// depends on — an "x5c" certificate in the key set for
// self_signed_tls_client_auth, one of the TLSClientAuth* parameters for
// tls_client_auth, and for private_key_jwt either a signing
// algorithm or an OP that defaults to its own (a FAPIgo OP does). A
// method only listed that its metadata can't support is skipped; if none
// is usable, automatic registration fails — the RP only ever sees
// invalid_client, and the OP's operator sees the reason through
// AutomaticRegistrationConfig.OnResolutionFailure.
//
// Such an OP registers an RP for the client_credentials grant or CIBA
// only if GrantTypes lists it (and the OP's operator allows it): left
// out, GrantTypes means authorization_code alone (OpenID Connect Dynamic
// Client Registration 1.0 §2). For CIBA the RP also publishes
// BackchannelAuthenticationRequestSigningAlg, its opt-in, and the
// BackchannelTokenDeliveryMode CIBA Core 1.0 §4 requires: where the
// operator allows CIBA, an RP listing the grant and the algorithm
// without a delivery mode fails to register.
//
// Every parameter AutomaticClientRepository reads from an RP's metadata
// has a field here.
type OpenIDRelyingPartyMetadata struct {
	// ClientRegistrationTypes is RECOMMENDED (OpenID Federation 1.0
	// §5.2) — "automatic" and/or "explicit", or a federation-specific
	// extension value. Declare "automatic" to register automatically
	// (§12.1); AutomaticClientRepository doesn't itself check it.
	ClientRegistrationTypes []string `json:"client_registration_types,omitempty"`

	RedirectURIs  []string `json:"redirect_uris,omitempty"`
	ResponseTypes []string `json:"response_types,omitempty"`
	GrantTypes    []string `json:"grant_types,omitempty"`

	// Scope is the space-separated scopes this RP uses (RFC 7591 §2),
	// and AuthorizationDetailsTypes the Rich Authorization Requests
	// types (RFC 9396 §10). An OP may use them to narrow what it grants
	// the RP; a FAPIgo OP never grants more than its own
	// AutomaticRegistrationConfig allows, whatever they list. Optional:
	// left out, they narrow nothing.
	Scope                     string   `json:"scope,omitempty"`
	AuthorizationDetailsTypes []string `json:"authorization_details_types,omitempty"`

	// ApplicationType is OpenID Connect Dynamic Client Registration
	// 1.0 §2's own "web" or "native" — OPTIONAL, "web" if omitted.
	// Automatic registration doesn't act on it: an RP's own claim to be a
	// native app, which would admit private-use and loopback redirect
	// URIs, isn't one to take from its self-published metadata, so every
	// automatically registered client is storage.ApplicationTypeWeb.
	ApplicationType string `json:"application_type,omitempty"`

	// TokenEndpointAuthMethod is this RP's own declared client
	// authentication method at the token endpoint (and PAR, where
	// applicable) — see this type's own doc comment for why leaving it
	// unset is a real, previously-confirmed interoperability failure,
	// not just an incomplete declaration.
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`

	// TokenEndpointAuthSigningAlg is the JWS algorithm this RP signs its
	// private_key_jwt client assertions with (e.g. fapi.ES256.String()).
	// When set, it's the only one an OP accepts from this RP, and it must
	// be one the OP supports: a FAPIgo OP refuses to register an RP
	// naming one outside its own allowed set. Optional: Dynamic Client
	// Registration's default is any algorithm the OP and RP both support
	// (a FAPIgo OP uses its own allowed set).
	TokenEndpointAuthSigningAlg string `json:"token_endpoint_auth_signing_alg,omitempty"`

	// TokenEndpointAuthMethodsSupported and
	// TokenEndpointAuthSigningAlgValuesSupported are OpenID Connect RP
	// Metadata Choices 1.0's lists of every client authentication method
	// and assertion signing algorithm this RP supports — an OP may then
	// accept any of them it supports itself (a FAPIgo OP accepts those
	// it allows, and refuses to register an RP listing none of them).
	// TokenEndpointAuthMethod and TokenEndpointAuthSigningAlg, when also
	// set, must be among them.
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`

	// TLSClientAuthSubjectDN, TLSClientAuthSANDNS, TLSClientAuthSANURI,
	// TLSClientAuthSANIP and TLSClientAuthSANEmail identify the
	// certificate an RP authenticating with tls_client_auth presents
	// (RFC 8705 §2.1.2): its subject DN, or one subject alternative name.
	// Set exactly one. An RP using self_signed_tls_client_auth sets none:
	// its certificate is an "x5c" in its key set instead (§2.2).
	TLSClientAuthSubjectDN string `json:"tls_client_auth_subject_dn,omitempty"`
	TLSClientAuthSANDNS    string `json:"tls_client_auth_san_dns,omitempty"`
	TLSClientAuthSANURI    string `json:"tls_client_auth_san_uri,omitempty"`
	TLSClientAuthSANIP     string `json:"tls_client_auth_san_ip,omitempty"`
	TLSClientAuthSANEmail  string `json:"tls_client_auth_san_email,omitempty"`

	// TLSClientCertificateBoundAccessTokens asks for access tokens bound
	// to this RP's TLS client certificate (RFC 8705 §3.4). A FAPIgo OP
	// binds an automatically registered RP's access tokens with DPoP
	// unless it is set.
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`

	// JWKS is this RP's own operational key set (client authentication,
	// request-object signing, the keys an OP encrypts its ID tokens and
	// UserInfo responses to, ...) — set directly, or via JWKSURI below,
	// never both.
	JWKS    json.RawMessage `json:"jwks,omitempty"`
	JWKSURI string          `json:"jwks_uri,omitempty"`

	// SignedJWKSURI is OpenID Federation 1.0's own extension (common
	// across every role's metadata) — a JWKS served as a signed JWT
	// instead of plain JSON, for a caller whose deployment already has
	// a federation signing key it would rather reuse for this too.
	SignedJWKSURI string `json:"signed_jwks_uri,omitempty"`

	// IDTokenSignedResponseAlg, AuthorizationSignedResponseAlg and
	// UserinfoSignedResponseAlg are the algorithms this RP asks the OP to
	// sign its ID tokens, authorization responses (JARM §3) and UserInfo
	// responses with, and RequestObjectSigningAlg the one it signs its
	// request objects with (OpenID Connect Dynamic Client Registration
	// 1.0 §2). Optional: AutomaticRegistrationConfig sets out what a
	// FAPIgo OP registers an RP naming none with.
	IDTokenSignedResponseAlg       string `json:"id_token_signed_response_alg,omitempty"`
	AuthorizationSignedResponseAlg string `json:"authorization_signed_response_alg,omitempty"`
	UserinfoSignedResponseAlg      string `json:"userinfo_signed_response_alg,omitempty"`
	RequireSignedRequestObject     bool   `json:"require_signed_request_object,omitempty"`
	RequestObjectSigningAlg        string `json:"request_object_signing_alg,omitempty"`

	// IDTokenSigningAlgValuesSupported,
	// AuthorizationSigningAlgValuesSupported,
	// UserinfoSigningAlgValuesSupported and
	// RequestObjectSigningAlgValuesSupported are OpenID Connect RP
	// Metadata Choices 1.0's lists of every algorithm this RP supports
	// for each; the matching single value, when also set, must be among
	// them. An OP registering the RP automatically chooses one from each
	// list and doesn't say which, so the RP must accept any it lists:
	// for ID tokens, client.Algorithms.IDTokenAlgorithms. An RP listing
	// several request object algorithms should name the one it signs
	// with in RequestObjectSigningAlg too, as a FAPIgo OP then registers
	// that one when it can.
	IDTokenSigningAlgValuesSupported       []string `json:"id_token_signing_alg_values_supported,omitempty"`
	AuthorizationSigningAlgValuesSupported []string `json:"authorization_signing_alg_values_supported,omitempty"`
	UserinfoSigningAlgValuesSupported      []string `json:"userinfo_signing_alg_values_supported,omitempty"`
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitempty"`

	// IDTokenEncryptedResponseAlg and IDTokenEncryptedResponseEnc ask
	// for encrypted ID tokens, and UserinfoEncryptedResponseAlg and
	// UserinfoEncryptedResponseEnc for encrypted UserInfo responses: the
	// key management and content encryption algorithms (OpenID Connect
	// Dynamic Client Registration 1.0 §2), such as "RSA-OAEP-256" and
	// "A256GCM". Dynamic Client Registration lets the enc default, but a
	// FAPIgo OP refuses one without the other, so set both or neither. A
	// FAPIgo OP refuses to register this RP unless it encrypts that
	// response with both algorithms, and encrypts it to a key in JWKS
	// (or the set at JWKSURI) for the key management algorithm: one
	// whose "alg" names it, or with no "alg" but "use":"enc" and a key
	// of its type (RSA for RSA-OAEP-256, P-256 for ECDH-ES+A256KW).
	// Without such a key the RP is registered, but every request for a
	// response it asked to have encrypted fails with server_error.
	IDTokenEncryptedResponseAlg  string `json:"id_token_encrypted_response_alg,omitempty"`
	IDTokenEncryptedResponseEnc  string `json:"id_token_encrypted_response_enc,omitempty"`
	UserinfoEncryptedResponseAlg string `json:"userinfo_encrypted_response_alg,omitempty"`
	UserinfoEncryptedResponseEnc string `json:"userinfo_encrypted_response_enc,omitempty"`

	// BackchannelTokenDeliveryMode is how this RP gets its tokens from a
	// CIBA authentication (CIBA Core 1.0 §4): "poll" or "ping", which
	// FAPI-CIBA allows, or "push". BackchannelClientNotificationEndpoint
	// is where a ping (or push) is sent, left out for poll, and
	// BackchannelAuthenticationRequestSigningAlg the algorithm this RP
	// signs its backchannel authentication requests with. A FAPIgo OP
	// reads them only from an RP whose GrantTypes lists the CIBA grant,
	// where its AutomaticRegistrationConfig allows CIBA, and registers
	// poll and ping only.
	BackchannelTokenDeliveryMode               string `json:"backchannel_token_delivery_mode,omitempty"`
	BackchannelClientNotificationEndpoint      string `json:"backchannel_client_notification_endpoint,omitempty"`
	BackchannelAuthenticationRequestSigningAlg string `json:"backchannel_authentication_request_signing_alg,omitempty"`

	// SubjectType is the kind of sub this RP asks for (OpenID Connect
	// Dynamic Client Registration 1.0 §2): "public" or "pairwise"
	// (fapi.SubjectType's String). Optional: the OP's default otherwise.
	// An AutomaticClientRepository OP refuses a subject_type outside its
	// subject_types_supported, and doesn't support sector_identifier_uri
	// with pairwise (whether the RP or a superior's metadata policy sets
	// it): a pairwise RP's sector is its Entity Identifier's host, and
	// every one of its redirect URIs must be https on that host.
	// Relying Parties whose Entity Identifiers share a host (path-scoped
	// tenants of one platform, say) share a sector, and so see the same
	// sub for a user, as OpenID Connect Core §8.1 has clients on one host
	// do.
	SubjectType string `json:"subject_type,omitempty"`

	// SectorIdentifierURI is the https URL of a JSON array of this RP's
	// redirect URIs, naming the sector its pairwise subs are computed for
	// when they span several hosts (OpenID Connect Core §8.1). A FAPIgo
	// OP refuses it from a pairwise RP: see SubjectType.
	SectorIdentifierURI string `json:"sector_identifier_uri,omitempty"`

	// ClientName, LogoURI, PolicyURI and TOSURI are what an OP's
	// consent screen shows about this RP (storage.ClientDisplay). Keep
	// ClientName to storage.MaxClientNameBytes with no control
	// characters, and the URIs https: AutomaticClientRepository refuses
	// the registration otherwise.
	OrganizationName string   `json:"organization_name,omitempty"`
	ClientName       string   `json:"client_name,omitempty"`
	LogoURI          string   `json:"logo_uri,omitempty"`
	PolicyURI        string   `json:"policy_uri,omitempty"`
	TOSURI           string   `json:"tos_uri,omitempty"`
	Contacts         []string `json:"contacts,omitempty"`
}
