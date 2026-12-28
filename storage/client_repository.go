package storage

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
	"go.idfoundry.dev/fapigo/internal/querystring"
	"go.idfoundry.dev/fapigo/internal/resourceindicator"
	"go.idfoundry.dev/fapigo/internal/subjectdn"
)

// SenderConstrain is the closed set of mechanisms a registered
// client's access (and refresh) tokens are sender-constrained with.
type SenderConstrain uint8

const (
	// SenderConstrainDPoP binds a client's tokens to a DPoP proof key
	// (RFC 9449) — the zero value, so every registered client that
	// predates this field keeps behaving exactly as it did before.
	SenderConstrainDPoP SenderConstrain = iota

	// SenderConstrainMTLS binds a client's tokens to the TLS client
	// certificate presented on the connection that requested them
	// (RFC 8705 §3's "cnf.x5t#S256"), instead of a DPoP proof. Like
	// DPoP, this needs no client registration or CA trust store of its
	// own — sender-constraining only compares thumbprints, it never
	// authenticates the client by its certificate.
	SenderConstrainMTLS
)

// ApplicationType is what kind of application a client is, which
// decides the redirect URIs it may use (OpenID Connect Dynamic Client
// Registration 1.0 §2's application_type; RFC 8252 §8.4 asks a server
// to record it).
type ApplicationType uint8

const (
	// ApplicationTypeWeb is a web application — the zero value, so every
	// client registered before this field keeps behaving as it did. Its
	// redirect URIs are https, plus loopback http under development
	// assurance.
	ApplicationTypeWeb ApplicationType = iota

	// ApplicationTypeNative is a native app — a mobile or desktop
	// wallet, say — which receives its authorization response at one of
	// RFC 8252's native-app redirect URIs, in production as well:
	//
	//   - a private-use URI scheme (RFC 8252 §7.1), a domain name in
	//     reverse order, then a single slash, com.example.app:/callback,
	//     the form RFC 8252 prefers, or an authority,
	//     com.example.app://callback, which some deployed wallets
	//     register (see fapi.AllowPrivateUseScheme for the authority's
	//     form);
	//   - loopback http (§7.3) to the IP literal 127.0.0.1 or [::1], never
	//     "localhost" (§8.3), matched on any port at request time;
	//   - a claimed https URI (§7.2), as for a web application.
	//
	// NewRegisteredClient refuses a native client's redirect URI of any
	// other form. A native client still authenticates as every client
	// here does: give each app instance credentials of its own, as
	// attestation-based client authentication does.
	ApplicationTypeNative
)

// ClientAuthMethod is the closed set of mechanisms a registered client
// authenticates itself to this server with.
type ClientAuthMethod uint8

const (
	// ClientAuthMethodPrivateKeyJWT authenticates via a signed client
	// assertion (RFC 7523) — the zero value, so every registered client
	// that predates this field keeps behaving exactly as it did before.
	ClientAuthMethodPrivateKeyJWT ClientAuthMethod = iota

	// ClientAuthMethodSelfSignedTLSClientAuth authenticates by exact
	// match of the presented TLS client certificate's RFC 8705 §3.1
	// x5t#S256 thumbprint against ExpectedCertificateThumbprint (RFC
	// 8705 §2.2) — no CA trust required; the certificate need only be
	// the one previously registered out of band, presented within its
	// validity period at the server's clock (allowing
	// server.Limits.MaxClockSkew). Nothing else revokes a registered
	// certificate: remove a retired certificate's thumbprint from the
	// registration rather than waiting for it to expire.
	ClientAuthMethodSelfSignedTLSClientAuth

	// ClientAuthMethodTLSClientAuth authenticates by the presented
	// certificate's subject DN, which must be the one ExpectedSubjectDN
	// names — RFC 8705 §2.1's "tls_client_auth_subject_dn", one of the five
	// subject-matching rules §2.1 defines (see the four
	// ClientAuthMethodTLSClientAuthSAN* values below for the others).
	// This package does not itself validate the certificate against a CA
	// trust store — that's a deployment/adapter concern
	// (tls.Config.ClientCAs) — and neither does the field match alone:
	// unlike ClientAuthMethodSelfSignedTLSClientAuth's thumbprint (which
	// cryptographically binds the exact certificate), a subject-DN/SAN
	// match by itself proves nothing about who issued the certificate —
	// any self-signed certificate whose subject an attacker chooses to
	// match a registered value would pass unless something also checks
	// the certificate's chain. server.Dependencies.ClientCertificateTrust
	// is that something: server.TrustedClientCAs{...} has this server
	// independently verify the presented certificate before ever
	// comparing subject/SAN fields, for every
	// ClientAuthMethodTLSClientAuth*/SAN* method (not
	// ClientAuthMethodSelfSignedTLSClientAuth, which needs no chain
	// trust); server.NoPKIClientAuthentication{} refuses these methods
	// outright; server.ClientCertificateChainVerifiedUpstream{} instead
	// relies entirely on the deployment's own TLS termination to have
	// already required and verified the chain (tls.Config.ClientAuth:
	// RequireAndVerifyClientCert or VerifyClientCertIfGiven, with
	// ClientCAs set) before this server ever sees the request — get that
	// wrong, on either side, and any self-signed certificate with a
	// matching subject/SAN is accepted as this client. Outside
	// production, server.NoClientCertificateChainTrust{} accepts these
	// methods with no chain trust at all.
	ClientAuthMethodTLSClientAuth

	// ClientAuthMethodTLSClientAuthSANDNS authenticates by exact match
	// of ExpectedSANDNS against one of the presented certificate's
	// subjectAltName dNSName entries — RFC 8705 §2.1's
	// "tls_client_auth_san_dns". Same chain-trust posture as
	// ClientAuthMethodTLSClientAuth — see its own doc comment.
	ClientAuthMethodTLSClientAuthSANDNS

	// ClientAuthMethodTLSClientAuthSANURI authenticates by exact match
	// of ExpectedSANURI against one of the presented certificate's
	// subjectAltName uniformResourceIdentifier entries — RFC 8705
	// §2.1's "tls_client_auth_san_uri". Same chain-trust posture as
	// ClientAuthMethodTLSClientAuth — see its own doc comment. Where the
	// trusted CAs are shared, any CA under them that may issue a URI SAN
	// can name this client's value: only uniformResourceIdentifier name
	// constraints confine URI SANs (RFC 5280 §4.2.1.10), dNSName ones
	// don't.
	ClientAuthMethodTLSClientAuthSANURI

	// ClientAuthMethodTLSClientAuthSANIP authenticates by match of
	// ExpectedSANIP against one of the presented certificate's
	// subjectAltName iPAddress entries — RFC 8705 §2.1's
	// "tls_client_auth_san_ip". Compared as parsed net.IP values (not a
	// bare string), so equivalent representations of the same address
	// (e.g. an IPv4 address written in its IPv4-in-IPv6 form) still
	// match. Same chain-trust posture as ClientAuthMethodTLSClientAuth —
	// see its own doc comment.
	ClientAuthMethodTLSClientAuthSANIP

	// ClientAuthMethodTLSClientAuthSANEmail authenticates by exact
	// match of ExpectedSANEmail against one of the presented
	// certificate's subjectAltName rfc822Name entries — RFC 8705 §2.1's
	// "tls_client_auth_san_email". Same chain-trust posture as
	// ClientAuthMethodTLSClientAuth — see its own doc comment.
	ClientAuthMethodTLSClientAuthSANEmail

	// ClientAuthMethodAttestation authenticates via a pair of JWTs — a
	// Client Attestation, signed by a trusted Attester (ExpectedAttesterIssuer)
	// and vouching for this client, plus a Client Attestation PoP signed
	// by the Client Instance Key the Attestation names in its "cnf"
	// claim — per OAuth 2.0 Attestation-Based Client Authentication
	// (draft-ietf-oauth-attestation-based-client-auth-12). Unlike every
	// other ClientAuthMethod, the credential proving this client's
	// identity is issued by a third party (the Attester), not held
	// directly by the client or pre-registered with this server; only
	// the Attester's own trust relationship is registered
	// (ExpectedAttesterIssuer, ClientAttestationAlgorithm); how the
	// Attester's signing key is trusted — a certificate chain to trust
	// anchors, or a registered key — is server.Dependencies.AttesterTrust's
	// choice. Requires
	// server.Config.AttestationBasedClientAuthentication to be enabled
	// server-wide — this value alone does not activate the mechanism if
	// that deployment-wide switch is off, the same relationship
	// AllowsClientCredentialsGrant has with Config.ClientCredentialsGrant.
	ClientAuthMethodAttestation
)

// BackchannelTokenDeliveryMode is the closed set of mechanisms this
// server uses to tell a registered client that a CIBA backchannel
// authentication request has reached a decision (CIBA Core 1.0 §7–§10).
// FAPI-CIBA permits only poll and ping — push is not implemented.
type BackchannelTokenDeliveryMode uint8

const (
	// BackchannelTokenDeliveryModePoll means the client itself polls
	// the token endpoint on a schedule (CIBA §10.1) — the zero value,
	// so every registered client that predates this field keeps
	// behaving exactly as it did before.
	BackchannelTokenDeliveryModePoll BackchannelTokenDeliveryMode = iota

	// BackchannelTokenDeliveryModePing means this server proactively
	// notifies the client's own BackchannelClientNotificationEndpoint
	// once a decision is reached (CIBA §10.2), so the client can poll
	// immediately instead of on a fixed schedule. The client's backup
	// polling (CIBA §10.1) remains valid regardless — a missed or
	// failed notification is never itself an error condition.
	BackchannelTokenDeliveryModePing
)

// RegisteredClient is the exact, validated configuration of one
// registered OAuth client. It is immutable and can only be constructed
// through NewRegisteredClient — a caller cannot return arbitrary
// discovery or registration JSON in its place.
type RegisteredClient struct {
	id                               fapi.ClientID
	redirectURIs                     []fapi.RegisteredRedirectURI
	applicationType                  ApplicationType
	clientAssertionAlgorithm         fapi.SignatureAlgorithm
	clientAssertionAlgorithms        []fapi.SignatureAlgorithm
	requireSignedRequestObject       bool
	requestObjectAlgorithm           fapi.SignatureAlgorithm
	senderConstrain                  SenderConstrain
	clientAuthMethod                 ClientAuthMethod
	clientAuthMethods                []ClientAuthMethod
	expectedCertificateThumbprint    string
	additionalCertificateThumbprints []string
	certificateKeyThumbprints        []string
	expectedSubjectDN                string
	expectedSANDNS                   string
	expectedSANURI                   string
	expectedSANIP                    string
	expectedSANEmail                 string
	expectedAttesterIssuer           string
	clientAttestationAlgorithm       fapi.SignatureAlgorithm
	allowedScopes                    map[string]struct{}
	allowedScopesLength              int
	authorizationDetailsTypes        map[string]struct{}
	allowedResources                 map[string]struct{}

	idTokenSigningAlgorithm               fapi.SignatureAlgorithm
	authorizationResponseSigningAlgorithm fapi.SignatureAlgorithm
	userInfoSigningAlgorithm              fapi.SignatureAlgorithm

	idTokenEncryptionKeyManagement     fapi.KeyManagementAlgorithm
	idTokenEncryptionContentEncryption fapi.ContentEncryptionAlgorithm

	userInfoEncryptionKeyManagement     fapi.KeyManagementAlgorithm
	userInfoEncryptionContentEncryption fapi.ContentEncryptionAlgorithm

	backchannelAuthenticationRequestAlgorithm fapi.SignatureAlgorithm
	backchannelTokenDeliveryMode              BackchannelTokenDeliveryMode
	backchannelClientNotificationEndpoint     fapi.URL

	allowsClientCredentialsGrant    bool
	automaticFederationRegistration bool
	display                         ClientDisplay

	subjectType fapi.SubjectType
	sector      string
}

// RegisteredClientConfig is the input to NewRegisteredClient, whose
// errors name a field by its Go path from this struct, after the
// client's ID: RegisteredClientConfig.IDTokenSigningAlgorithm,
// RegisteredClientConfig.RedirectURIs[1], RegisteredClientConfig.Display.Name.
type RegisteredClientConfig struct {
	ID fapi.ClientID

	// RedirectURIs are where the authorization code grant may send its
	// response. Required, unless the client is registered only for
	// grants that never redirect — CIBA
	// (BackchannelAuthenticationRequestAlgorithm set) or client
	// credentials (AllowsClientCredentialsGrant) — in which case, left
	// empty, the client can't use the authorization code grant (see
	// RegisteredClient.AllowsAuthorizationCodeGrant). A URI's query is
	// kept byte for byte and the authorization response's parameters
	// added after it (RFC 6749 §3.1.2), so a query naming one of them —
	// code, state, iss, error, error_description, error_uri or
	// response — is refused, as is a URI with a fragment, even an empty
	// "#" (RFC 6749 §3.1.2). A URI must be written exactly as a redirect
	// to it is sent, its normalized form: scheme and host in lowercase,
	// and any character RFC 3986 doesn't allow in it percent-encoded
	// ("/c%20b", not "/c b"), in the query too; and it must have no "."
	// or ".." path segment and no empty or impossible port
	// (fapi.CheckRedirectURIForm).
	RedirectURIs []fapi.RegisteredRedirectURI

	// ApplicationType is ApplicationTypeWeb (the zero value) or
	// ApplicationTypeNative, which admits a native app's redirect URIs —
	// see ApplicationTypeNative.
	ApplicationType ApplicationType

	// ClientAuthMethod selects how this client authenticates —
	// ClientAuthMethodPrivateKeyJWT (the zero value/default),
	// ClientAuthMethodSelfSignedTLSClientAuth, or
	// ClientAuthMethodTLSClientAuth. Ignored when ClientAuthMethods is
	// set, unless it names a method that list doesn't include, which is
	// an error.
	ClientAuthMethod ClientAuthMethod

	// ClientAuthMethods, when set, is every method this client may
	// authenticate with — e.g. a relying party's own
	// token_endpoint_auth_methods_supported (OpenID Connect RP Metadata
	// Choices 1.0). The server accepts whichever of them a request
	// actually uses. Each listed method needs its own field below
	// (ClientAssertionAlgorithm(s) for private_key_jwt,
	// ExpectedCertificateThumbprint for self_signed_tls_client_auth, and
	// so on). Optional; the zero value means ClientAuthMethod alone.
	ClientAuthMethods []ClientAuthMethod

	// ClientAssertionAlgorithm is the algorithm this client's
	// private_key_jwt client assertions are accepted under. Required when
	// private_key_jwt is among its methods, unless
	// ClientAssertionAlgorithms is set.
	ClientAssertionAlgorithm fapi.SignatureAlgorithm

	// ClientAssertionAlgorithms, when set, is every algorithm this
	// client's private_key_jwt client assertions may be signed with. An
	// assertion's own header "alg" only selects among these — an
	// algorithm not listed here (or not allowed by the server) is
	// rejected, never inferred. ClientAssertionAlgorithm, if also set,
	// must be one of them. Optional.
	ClientAssertionAlgorithms []fapi.SignatureAlgorithm

	// ExpectedCertificateThumbprint is the RFC 8705 §3.1 x5t#S256 value
	// (base64url, no padding — the same shape internal/mtls.Thumbprint
	// produces) this client's TLS certificate must match. Required only
	// when ClientAuthMethod is ClientAuthMethodSelfSignedTLSClientAuth.
	ExpectedCertificateThumbprint string

	// AdditionalCertificateThumbprints are further x5t#S256 values, in
	// ExpectedCertificateThumbprint's shape, any one of which this
	// client's self-signed certificate may match instead: every
	// certificate a client publishes while it rolls its keys over, say,
	// removing the old certificate's once the rollover is done.
	// Optional; ExpectedCertificateThumbprint is still required.
	AdditionalCertificateThumbprints []string

	// CertificateKeyThumbprints, when set, further restricts the
	// CA-issued certificate methods (ClientAuthMethodTLSClientAuth and
	// its SAN siblings): besides matching the registered subject or SAN
	// and chaining to a trusted CA, the certificate must carry one of
	// these public keys, each the base64url SHA-256 of a DER
	// SubjectPublicKeyInfo (internal/mtls.PublicKeyThumbprint's shape).
	// The server's automatic registration
	// (server.Config.AutomaticRegistration) sets it to the keys of a
	// Relying Party's JWK Set, since OpenID Federation 1.0 §12.1.1.2
	// requires the key an automatically registered RP authenticates with
	// to be one of them. Optional.
	CertificateKeyThumbprints []string

	// ExpectedSubjectDN is the subject this client's certificate must
	// have, as RFC 4514 writes a distinguished name (RFC 8705 §2.1.2's
	// tls_client_auth_subject_dn): the certificate's last attribute
	// first, "CN=client-1,OU=Payments,O=Example\, Ltd,C=GB". Print it
	// for a certificate with
	//
	//	openssl x509 -in client.pem -noout -subject -nameopt RFC2253
	//
	// and leave out the "subject=" before it. NewRegisteredClient refuses
	// one that isn't in this form, saying what to change: one with spaces
	// around the "," or "=", say.
	//
	// The two are compared attribute by attribute, not as strings, so it
	// doesn't matter how the string spells one: "DC" or its OID, a
	// character as itself or escaped, a value as text or, with "#", as
	// the hexadecimal of its DER. An attribute type without a name here
	// is written as its OID. Everything else must be the certificate's:
	// every attribute, their order and grouping, and each value exactly,
	// case included. Required only when ClientAuthMethod is
	// ClientAuthMethodTLSClientAuth.
	ExpectedSubjectDN string

	// ExpectedSANDNS/ExpectedSANURI/ExpectedSANEmail are exact-string
	// matches against one of the client's certificate's subjectAltName
	// dNSName/uniformResourceIdentifier/rfc822Name entries (RFC 8705
	// §2.1's "tls_client_auth_san_dns"/"_san_uri"/"_san_email") —
	// required only when ClientAuthMethod is the corresponding
	// ClientAuthMethodTLSClientAuthSANDNS/SANURI/SANEmail. Compared via
	// Go's own crypto/x509.Certificate.URIs[i].String() for the URI
	// case, no further normalization for DNS/email.
	ExpectedSANDNS   string
	ExpectedSANURI   string
	ExpectedSANEmail string

	// ExpectedAttesterIssuer identifies the trusted Attester vouching
	// for this client's instances (OAuth 2.0 Attestation-Based Client
	// Authentication): the attester whose keys server.RegisteredAttesterKeys
	// verifies its Client Attestations with, or whose identifier
	// server.X5CAttesterChain requires in the signing certificate. A
	// Client Attestation's "iss" claim, which draft-07 required and
	// draft-08 removed, must equal it when present. Required only when
	// ClientAuthMethod is ClientAuthMethodAttestation. Compared by exact
	// string match, the same way ExpectedSubjectDN/ExpectedSAN* are.
	ExpectedAttesterIssuer string

	// ClientAttestationAlgorithm is the only algorithm this client's
	// Client Attestation JWTs are accepted under (draft-12 §4) —
	// never inferred from the Attestation's own header, the same
	// algorithm-confusion protection ClientAssertionAlgorithm provides
	// for private_key_jwt. Required only when ClientAuthMethod is
	// ClientAuthMethodAttestation. The accompanying Client Attestation
	// PoP JWT (draft-12 §5.1) needs no algorithm registered here: its
	// signing key is the Client Instance Key the already-verified
	// Attestation names in its own "cnf" claim, not a pre-registered
	// one — see internal/clientattestation's package doc comment.
	ClientAttestationAlgorithm fapi.SignatureAlgorithm

	// ExpectedSANIP is this client's certificate's expected
	// subjectAltName iPAddress entry (RFC 8705 §2.1's
	// "tls_client_auth_san_ip") — any string net.ParseIP accepts.
	// Compared as a parsed net.IP, not a bare string, so equivalent
	// representations of the same address still match. Required only
	// when ClientAuthMethod is ClientAuthMethodTLSClientAuthSANIP.
	ExpectedSANIP string

	// RequestObjectAlgorithm is the only algorithm this client's signed
	// request objects are accepted under. Leave zero if the client is
	// not permitted to submit request objects at all.
	RequestObjectAlgorithm fapi.SignatureAlgorithm

	// RequireSignedRequestObject requires a signed request object on every
	// PAR for this client (RFC 9101 §10.5). Set RequestObjectAlgorithm too.
	RequireSignedRequestObject bool

	// SenderConstrain selects how this client's tokens are
	// sender-constrained — SenderConstrainDPoP (the zero value) or
	// SenderConstrainMTLS. Every existing client config that never sets
	// this field keeps using DPoP, unchanged.
	SenderConstrain SenderConstrain

	// IDTokenSigningAlgorithm is the algorithm this client's ID tokens
	// are signed with: its id_token_signed_response_alg (OpenID Connect
	// Dynamic Client Registration 1.0 §2). Zero means the client chose
	// none, and the server signs with the one algorithm in
	// server.Config.Algorithms.IDToken — and issues this client no ID
	// token while that set holds more than one, since it can't tell which
	// the client accepts (that registration's own RS256 default doesn't
	// apply: FAPI 2.0 doesn't permit RS256, and this module doesn't
	// implement it). Like the encryption fields below, it's checked
	// against the server's set where it's used, not here: an algorithm
	// outside the set makes every request needing an ID token for this
	// client fail with server_error, never fall back to another
	// algorithm (server.Server.CheckClientRegistration reports it
	// beforehand).
	IDTokenSigningAlgorithm fapi.SignatureAlgorithm

	// AuthorizationResponseSigningAlgorithm is the algorithm this
	// client's JARM authorization responses are signed with: its
	// authorization_signed_response_alg (JWT Secured Authorization
	// Response Mode for OAuth 2.0 (JARM) §3), chosen from
	// server.Config.Algorithms.JARM exactly as IDTokenSigningAlgorithm is
	// from Algorithms.IDToken — zero takes the set's only entry, and
	// JARM's own RS256 default doesn't apply either. Only a server under
	// server.ProfileFAPISecurityWithMessageSigning signs authorization
	// responses at all.
	AuthorizationResponseSigningAlgorithm fapi.SignatureAlgorithm

	// UserInfoSigningAlgorithm is the algorithm this client's signed
	// UserInfo responses are signed with: its userinfo_signed_response_alg
	// (OpenID Connect Dynamic Client Registration 1.0 §2), chosen from
	// server.Config.Algorithms.UserInfo by
	// server.Server.SignUserInfoResponse exactly as
	// IDTokenSigningAlgorithm is from Algorithms.IDToken. Whether a
	// UserInfo response is signed at all is the embedder's UserInfo
	// handler's decision; that registration's own default, when the
	// client names no algorithm, is a plain JSON response.
	UserInfoSigningAlgorithm fapi.SignatureAlgorithm

	// IDTokenEncryptionKeyManagement/IDTokenEncryptionContentEncryption,
	// if set (together — both zero, or both set), mean every ID token
	// issued to this client is encrypted (OIDC Core §2) using these
	// algorithms — the local record of this client's own
	// id_token_encrypted_response_alg/enc registration. Leave both zero
	// if the client did not register for encrypted ID tokens. Checked
	// against server.Config.Algorithms' own allow-list by the server —
	// at the pushed authorization or CIBA request, before the end user
	// is asked anything, again at issuance, and by
	// server.Server.CheckClientRegistration — not here: this type
	// validates internal consistency only, not server-wide policy, the
	// same way ClientAssertionAlgorithm/RequestObjectAlgorithm are
	// validated for shape here and checked against server-wide policy
	// elsewhere.
	IDTokenEncryptionKeyManagement     fapi.KeyManagementAlgorithm
	IDTokenEncryptionContentEncryption fapi.ContentEncryptionAlgorithm

	// UserInfoEncryptionKeyManagement/UserInfoEncryptionContentEncryption
	// mirror IDTokenEncryptionKeyManagement/ContentEncryption exactly,
	// but for this client's own, independent
	// userinfo_encrypted_response_alg/enc registration (OIDC Core
	// §5.3.2) — a client may register for one without the other. Leave
	// both zero if the client did not register for encrypted UserInfo
	// responses.
	UserInfoEncryptionKeyManagement     fapi.KeyManagementAlgorithm
	UserInfoEncryptionContentEncryption fapi.ContentEncryptionAlgorithm

	// BackchannelAuthenticationRequestAlgorithm is the only algorithm
	// this client's signed CIBA backchannel authentication requests are
	// accepted under. Leave zero if the client is not permitted to use
	// CIBA at all — since FAPI-CIBA always requires a signed request
	// (unlike RequestObjectAlgorithm, whose signing is profile-dependent
	// for PAR), this single field doubles as this client's CIBA opt-in
	// flag.
	BackchannelAuthenticationRequestAlgorithm fapi.SignatureAlgorithm

	// BackchannelTokenDeliveryMode selects how this server tells this
	// client a CIBA decision was reached — BackchannelTokenDeliveryModePoll
	// (the zero value/default) or BackchannelTokenDeliveryModePing.
	// Meaningless (and must stay the zero value) for a client not
	// permitted to use CIBA at all — see
	// BackchannelAuthenticationRequestAlgorithm's own doc comment.
	BackchannelTokenDeliveryMode BackchannelTokenDeliveryMode

	// BackchannelClientNotificationEndpoint is where this server POSTs
	// a bearer-authenticated notification once a CIBA decision is
	// reached (CIBA §10.2). Required exactly when
	// BackchannelTokenDeliveryMode is BackchannelTokenDeliveryModePing;
	// must be left unset for poll mode, since nothing would ever use it.
	BackchannelClientNotificationEndpoint fapi.URL

	// AllowedScopes are the scopes this client may request. The server
	// checks a grant's scope against the client's current registration
	// again whenever it issues tokens from it, refresh included: after a
	// scope is removed, a refresh asking for it is refused, and the
	// client can still refresh with a narrower scope that leaves it out.
	// Removing "offline_access" instead stops the client refreshing any
	// grant that included it, whatever scope it asks for; the refresh
	// tokens work again if it is restored. To end a grant's refresh
	// tokens for good, revoke it (the server's RevokeGrant,
	// RevokeListedGrant or RevokeSubjectGrants).
	AllowedScopes []string

	// AuthorizationDetailsTypes are the Rich Authorization Request types
	// (RFC 9396 §2, the authorization_details "type" member) this client
	// may request, its "authorization_details_types" client metadata
	// (RFC 9396 §10). The server refuses any other type with
	// invalid_authorization_details before consulting its RARPolicy. Empty
	// means none: a client requesting authorization_details must list
	// every type it uses.
	AuthorizationDetailsTypes []string

	// AllowedResources narrows the RFC 8707 resource indicators this
	// client may name, among those the server accepts
	// (server.Config.Resources and its ResourcePolicy): set, a resource
	// outside it is invalid_target whatever the server would otherwise
	// accept. Empty, the client may name any resource the server
	// accepts, and a request naming none gets access tokens addressed
	// to the issuer. Each is an absolute URI without a fragment (RFC
	// 8707 §2), compared exactly.
	//
	// Set, it also confines the requests that name no resource, since a
	// token addressed to the issuer is accepted by every resource server
	// that accepts the issuer as an audience, whatever this list says.
	// With exactly one entry, such a request is treated as naming that
	// one: the grant records it, and its access tokens are addressed to
	// it. With more than one, the request must name which it is for, or
	// it's invalid_target. This holds wherever a resource can be named —
	// at PAR, a CIBA request, client_credentials and the embedder's
	// IssueAccessToken — and for a grant made
	// without resources before the list was set, at its code exchange,
	// refresh or CIBA token request. So a client confined here gets no
	// issuer-audience access token at all: one that also calls the
	// UserInfo endpoint, which accepts only those, must list the issuer
	// identifier here too (and the server must accept it as a resource,
	// in server.Config.Resources, say), and then, having more than one
	// entry, name a resource in every request. While the server accepts
	// no resource indicators (neither server.Config.Resources nor a
	// ResourcePolicy), every token would be addressed to the issuer, so
	// the server refuses each request from a client with this list set
	// with server_error rather than lift its confinement;
	// server.Server.CheckClientRegistration reports it beforehand.
	AllowedResources []string

	// AllowsClientCredentialsGrant permits this client to use the RFC
	// 6749 §4.4 client_credentials grant at the token endpoint —
	// false (the zero value/default) means it cannot, the same
	// explicit-per-client-capability stance
	// BackchannelAuthenticationRequestAlgorithm takes for CIBA. Having
	// AllowedScopes configured does not implicitly permit
	// client_credentials use; this is a separate opt-in. Also requires
	// server.Config.ClientCredentialsGrant to be enabled server-wide —
	// this field alone does not activate the grant if that deployment
	// -wide switch is off.
	AllowsClientCredentialsGrant bool

	// AutomaticFederationRegistration marks this client as resolved via
	// OpenID Federation 1.0 §12.1 ("Automatic Registration") rather than
	// statically configured — set only by the server's automatic
	// registration (server.Config.AutomaticRegistration), never by a
	// caller configuring a static client by hand. When true, server-side
	// request object handling applies §12.1.1's stricter Request Object
	// rules instead of the generic RFC 9101 ones: see
	// requestobject.VerifyPolicy.AutomaticFederationRegistration's own
	// doc comment for exactly what that changes.
	AutomaticFederationRegistration bool

	// Display is how a consent screen can present this client. Optional:
	// the zero value means nothing beyond ClientID is known.
	Display ClientDisplay

	// SubjectType is the kind of sub this client's end users get:
	// fapi.SubjectTypePublic or fapi.SubjectTypePairwise. The zero value
	// inherits the server's default (server.Config.Subjects), within its
	// enforcement. A pairwise client needs a Sector, set or derived.
	SubjectType fapi.SubjectType

	// Sector is the sector this client's pairwise subjects are derived
	// for (OpenID Connect Core §8.1): clients sharing a sector see the
	// same sub for a user. Optional: when empty, a web client whose
	// redirect URIs are all https on one host gets that host. A native
	// client, a client with redirect URIs on several hosts, one with no
	// redirect URIs, one permitted CIBA and one that may authenticate by
	// attestation (both receive tokens without a redirect proving they
	// control that host: CIBA, and an embedder's own grant) have no
	// derived sector, so a pairwise one must set it. A host name, as OpenID Connect
	// Core §8.1's sector is: up to 255 ASCII letters, digits, '-', '.'
	// and '_', with no empty label (no scheme, port, path or user info),
	// lowercased, so "RP.example" is the same sector as "rp.example".
	// Changing it (or the redirect URIs it's derived from) gives every
	// user a new sub at this client for new grants, so set it before the
	// client's first use.
	//
	// The operator sets it, never the client: two clients with the same
	// Sector get the same sub for every user, which is how §8.1 lets one
	// relying party's clients share one, and also how a client given
	// another relying party's sector would link users across them. Take
	// it from your own registration records, never from a client's
	// self-service registration or metadata (OpenID Connect gates a
	// client-supplied sector behind a verified sector_identifier_uri,
	// which FAPIgo doesn't support yet).
	Sector string
}

// MaxClientNameBytes bounds ClientDisplay.Name.
const MaxClientNameBytes = 200

// ClientDisplay is what a consent screen can show about a client — the
// OpenID Connect Dynamic Client Registration 1.0 §2 client_name,
// logo_uri, policy_uri and tos_uri. For a client registered
// automatically through OpenID Federation it comes from the client's
// own published metadata, as its superiors' metadata policies left it:
// the client chose it, so show it alongside the client ID, never
// instead of it, and escape it like any other untrusted text.
type ClientDisplay struct {
	// Name is at most MaxClientNameBytes of valid UTF-8, with no
	// control or bidirectional-formatting characters (which could make
	// it render as something other than what it is).
	Name string

	// LogoURI, PolicyURI and TermsOfServiceURI are https URLs (fapi.URL
	// guarantees the scheme, so none can be a javascript: or data: URL).
	// They point wherever the client chose: a consent page that loads
	// LogoURI straight from the user's browser tells the client's host
	// that, when and (by IP address) to whom its consent screen was shown,
	// and can aim the browser at an https address on the user's own
	// network. Fetch and cache the logo server-side, or leave it out.
	LogoURI           fapi.URL
	PolicyURI         fapi.URL
	TermsOfServiceURI fapi.URL
}

// IsZero reports whether nothing is known about the client beyond its ID.
func (d ClientDisplay) IsZero() bool {
	return d.Name == "" && d.LogoURI.IsZero() && d.PolicyURI.IsZero() && d.TermsOfServiceURI.IsZero()
}

// ValidateClientName reports whether name is acceptable as
// ClientDisplay.Name.
func ValidateClientName(name string) error {
	if len(name) > MaxClientNameBytes {
		return fmt.Errorf("client name is longer than %d bytes", MaxClientNameBytes)
	}
	if !utf8.ValidString(name) {
		return fmt.Errorf("client name is not valid UTF-8")
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return fmt.Errorf("client name contains control character %U", r)
		}
	}
	return nil
}

// NeedsJWKS reports whether a client configured this way needs a
// discoverable JWKS at all — true iff it does any JWS signing:
// ClientAuthMethodPrivateKeyJWT client assertions, signed request
// objects (RequestObjectAlgorithm set), or signed CIBA backchannel
// authentication requests (BackchannelAuthenticationRequestAlgorithm
// set). A client registered for certificate-based authentication that
// does neither of the latter two has no key material to publish.
//
// This only answers whether a JWKS is needed at all — not which of
// jwks/jwks_uri (or both, or neither) a specific wire format should
// carry for it; that's a caller's own config-format decision, the same
// division ParseClientAuthMethod's own doc comment draws between
// mechanism and policy.
func (cfg RegisteredClientConfig) NeedsJWKS() bool {
	usesPrivateKeyJWT := cfg.ClientAuthMethod == ClientAuthMethodPrivateKeyJWT && len(cfg.ClientAuthMethods) == 0 ||
		slices.Contains(cfg.ClientAuthMethods, ClientAuthMethodPrivateKeyJWT)
	return usesPrivateKeyJWT || cfg.RequestObjectAlgorithm != 0 || cfg.BackchannelAuthenticationRequestAlgorithm != 0
}

// NewRegisteredClient validates cfg and returns an immutable
// RegisteredClient. Its ID is a copy of cfg.ID, sharing no memory with
// it, so a ClientRepository may build a client under the id it was
// asked to resolve (see ClientRepository) and keep it. Each thematic
// group of checks is split into its own function purely to keep this
// constructor's own cognitive complexity manageable.
func NewRegisteredClient(cfg RegisteredClientConfig) (RegisteredClient, error) {
	if cfg.ID == "" {
		return RegisteredClient{}, fmt.Errorf("storage: RegisteredClientConfig.ID is required")
	}
	// Only the authorization code grant redirects: a client registered
	// only for CIBA or client credentials needs no redirect URI.
	if len(cfg.RedirectURIs) == 0 && cfg.BackchannelAuthenticationRequestAlgorithm == 0 && !cfg.AllowsClientCredentialsGrant {
		return RegisteredClient{}, fmt.Errorf("storage: client %q: RegisteredClientConfig.RedirectURIs is required unless RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm (CIBA) or RegisteredClientConfig.AllowsClientCredentialsGrant is set", cfg.ID)
	}
	methods, err := clientAuthMethods(cfg)
	if err != nil {
		return RegisteredClient{}, err
	}
	algs, err := clientAssertionAlgorithms(cfg)
	if err != nil {
		return RegisteredClient{}, err
	}
	for _, method := range methods {
		if err := validateClientAuthMethodFields(cfg, method, algs); err != nil {
			return RegisteredClient{}, err
		}
	}
	var primaryAlg fapi.SignatureAlgorithm
	if len(algs) > 0 {
		primaryAlg = algs[0]
	}
	if err := ValidateClientName(cfg.Display.Name); err != nil {
		return RegisteredClient{}, fmt.Errorf("storage: client %q: RegisteredClientConfig.Display.Name: %w", cfg.ID, err)
	}
	if err := validateRequestAndDeliveryFields(cfg); err != nil {
		return RegisteredClient{}, err
	}
	if err := validateResponseSigningFields(cfg); err != nil {
		return RegisteredClient{}, err
	}
	if err := validateIDTokenEncryptionFields(cfg); err != nil {
		return RegisteredClient{}, err
	}
	if err := validateUserInfoEncryptionFields(cfg); err != nil {
		return RegisteredClient{}, err
	}

	scopes, rarTypes, resources, err := allowedSets(cfg)
	if err != nil {
		return RegisteredClient{}, err
	}

	sector, err := checkApplicationTypeAndSector(cfg)
	if err != nil {
		return RegisteredClient{}, err
	}
	redirectURIs := make([]fapi.RegisteredRedirectURI, len(cfg.RedirectURIs))
	copy(redirectURIs, cfg.RedirectURIs)
	// cfg.ID may be the client_id a request named, passed through by the
	// repository resolving it: a client kept in a cache mustn't keep that
	// whole request alive with it.
	id := fapi.ClientID(strings.Clone(string(cfg.ID)))

	return RegisteredClient{
		id:                                        id,
		redirectURIs:                              redirectURIs,
		applicationType:                           cfg.ApplicationType,
		clientAssertionAlgorithm:                  primaryAlg,
		clientAssertionAlgorithms:                 algs,
		requireSignedRequestObject:                cfg.RequireSignedRequestObject,
		requestObjectAlgorithm:                    cfg.RequestObjectAlgorithm,
		senderConstrain:                           cfg.SenderConstrain,
		clientAuthMethod:                          methods[0],
		clientAuthMethods:                         methods,
		expectedCertificateThumbprint:             cfg.ExpectedCertificateThumbprint,
		additionalCertificateThumbprints:          slices.Clone(cfg.AdditionalCertificateThumbprints),
		certificateKeyThumbprints:                 slices.Clone(cfg.CertificateKeyThumbprints),
		expectedSubjectDN:                         cfg.ExpectedSubjectDN,
		expectedSANDNS:                            cfg.ExpectedSANDNS,
		expectedSANURI:                            cfg.ExpectedSANURI,
		expectedSANIP:                             cfg.ExpectedSANIP,
		expectedSANEmail:                          cfg.ExpectedSANEmail,
		expectedAttesterIssuer:                    cfg.ExpectedAttesterIssuer,
		clientAttestationAlgorithm:                cfg.ClientAttestationAlgorithm,
		allowedScopes:                             scopes,
		allowedScopesLength:                       joinedLength(scopes),
		authorizationDetailsTypes:                 rarTypes,
		allowedResources:                          resources,
		idTokenSigningAlgorithm:                   cfg.IDTokenSigningAlgorithm,
		authorizationResponseSigningAlgorithm:     cfg.AuthorizationResponseSigningAlgorithm,
		userInfoSigningAlgorithm:                  cfg.UserInfoSigningAlgorithm,
		idTokenEncryptionKeyManagement:            cfg.IDTokenEncryptionKeyManagement,
		idTokenEncryptionContentEncryption:        cfg.IDTokenEncryptionContentEncryption,
		userInfoEncryptionKeyManagement:           cfg.UserInfoEncryptionKeyManagement,
		userInfoEncryptionContentEncryption:       cfg.UserInfoEncryptionContentEncryption,
		backchannelAuthenticationRequestAlgorithm: cfg.BackchannelAuthenticationRequestAlgorithm,
		backchannelTokenDeliveryMode:              cfg.BackchannelTokenDeliveryMode,
		backchannelClientNotificationEndpoint:     cfg.BackchannelClientNotificationEndpoint,
		allowsClientCredentialsGrant:              cfg.AllowsClientCredentialsGrant,
		automaticFederationRegistration:           cfg.AutomaticFederationRegistration,
		display:                                   cfg.Display,
		subjectType:                               cfg.SubjectType,
		sector:                                    sector,
	}, nil
}

// clientFieldErrorf is NewRegisteredClient's refusal of client id over a
// field a client's own metadata can set wrong in federation's automatic
// registration, each field a fieldpath.Path among args, so federation
// can add the metadata parameter's name to it.
func clientFieldErrorf(id fapi.ClientID, format string, args ...any) error {
	return fieldpath.Errorf("storage", "client %q: "+format, append([]any{id}, args...)...)
}

// redirectURIPath names cfg.RedirectURIs[i] in clientFieldErrorf.
func redirectURIPath(i int) fieldpath.Path {
	return fieldpath.Path(fmt.Sprintf("RegisteredClientConfig.RedirectURIs[%d]", i))
}

// clientAuthMethods is every method cfg allows: ClientAuthMethods when
// set (which must include a non-default ClientAuthMethod), otherwise
// ClientAuthMethod alone. Duplicates are dropped.
func clientAuthMethods(cfg RegisteredClientConfig) ([]ClientAuthMethod, error) {
	if len(cfg.ClientAuthMethods) == 0 {
		return []ClientAuthMethod{cfg.ClientAuthMethod}, nil
	}
	if cfg.ClientAuthMethod != ClientAuthMethodPrivateKeyJWT && !slices.Contains(cfg.ClientAuthMethods, cfg.ClientAuthMethod) {
		return nil, fmt.Errorf("storage: client %q: RegisteredClientConfig.ClientAuthMethod is not among RegisteredClientConfig.ClientAuthMethods", cfg.ID)
	}
	var methods []ClientAuthMethod
	for _, m := range cfg.ClientAuthMethods {
		if !slices.Contains(methods, m) {
			methods = append(methods, m)
		}
	}
	return methods, nil
}

// clientAssertionAlgorithms is every algorithm cfg allows for
// private_key_jwt: ClientAssertionAlgorithms when set (which must include
// a set ClientAssertionAlgorithm), otherwise ClientAssertionAlgorithm
// alone, if set. Duplicates are dropped.
func clientAssertionAlgorithms(cfg RegisteredClientConfig) ([]fapi.SignatureAlgorithm, error) {
	if len(cfg.ClientAssertionAlgorithms) == 0 {
		if cfg.ClientAssertionAlgorithm == 0 {
			return nil, nil
		}
		return []fapi.SignatureAlgorithm{cfg.ClientAssertionAlgorithm}, nil
	}
	if cfg.ClientAssertionAlgorithm != 0 && !slices.Contains(cfg.ClientAssertionAlgorithms, cfg.ClientAssertionAlgorithm) {
		return nil, fmt.Errorf("storage: client %q: RegisteredClientConfig.ClientAssertionAlgorithm is not among RegisteredClientConfig.ClientAssertionAlgorithms", cfg.ID)
	}
	var algs []fapi.SignatureAlgorithm
	for _, a := range cfg.ClientAssertionAlgorithms {
		if !slices.Contains(algs, a) {
			algs = append(algs, a)
		}
	}
	return algs, nil
}

// validateClientAuthMethodFields checks the field(s) method requires of
// cfg — split out of NewRegisteredClient purely to keep that function's
// own cognitive complexity manageable. algs is cfg's resolved
// private_key_jwt algorithm list.
func validateClientAuthMethodFields(cfg RegisteredClientConfig, method ClientAuthMethod, algs []fapi.SignatureAlgorithm) error {
	switch method {
	case ClientAuthMethodPrivateKeyJWT:
		return validatePrivateKeyJWTAlgorithms(cfg, algs)
	case ClientAuthMethodSelfSignedTLSClientAuth:
		return requireField(cfg.ID, cfg.ExpectedCertificateThumbprint, "ExpectedCertificateThumbprint", method)
	case ClientAuthMethodTLSClientAuth:
		return validateSubjectDNField(cfg)
	case ClientAuthMethodTLSClientAuthSANDNS:
		return requireField(cfg.ID, cfg.ExpectedSANDNS, "ExpectedSANDNS", method)
	case ClientAuthMethodTLSClientAuthSANURI:
		return requireField(cfg.ID, cfg.ExpectedSANURI, "ExpectedSANURI", method)
	case ClientAuthMethodTLSClientAuthSANIP:
		return validateSANIPField(cfg)
	case ClientAuthMethodTLSClientAuthSANEmail:
		return requireField(cfg.ID, cfg.ExpectedSANEmail, "ExpectedSANEmail", method)
	case ClientAuthMethodAttestation:
		return validateAttestationFields(cfg)
	default:
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.%s is %d, not a ClientAuthMethod", cfg.ID, clientAuthMethodField(cfg, method), method)
	}
}

// clientAuthMethodField is the path from RegisteredClientConfig of the
// field method, one of the methods cfg allows, came from:
// ClientAuthMethods[i] when that is set, otherwise ClientAuthMethod.
func clientAuthMethodField(cfg RegisteredClientConfig, method ClientAuthMethod) string {
	if len(cfg.ClientAuthMethods) == 0 {
		return "ClientAuthMethod"
	}
	return fmt.Sprintf("ClientAuthMethods[%d]", slices.Index(cfg.ClientAuthMethods, method))
}

// validatePrivateKeyJWTAlgorithms checks that a private_key_jwt client
// has at least one client assertion algorithm, and only valid ones.
// algs is cfg's resolved list (clientAssertionAlgorithms), so an invalid
// one is named in ClientAssertionAlgorithms when that is set, otherwise
// as ClientAssertionAlgorithm.
func validatePrivateKeyJWTAlgorithms(cfg RegisteredClientConfig, algs []fapi.SignatureAlgorithm) error {
	if len(algs) == 0 {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.ClientAssertionAlgorithm or RegisteredClientConfig.ClientAssertionAlgorithms is required for %s", cfg.ID, ClientAuthMethodPrivateKeyJWT)
	}
	for _, a := range algs {
		if !a.IsValid() {
			field := "ClientAssertionAlgorithm"
			if len(cfg.ClientAssertionAlgorithms) > 0 {
				field = fmt.Sprintf("ClientAssertionAlgorithms[%d]", slices.Index(cfg.ClientAssertionAlgorithms, a))
			}
			return fmt.Errorf("storage: client %q: RegisteredClientConfig.%s is %d, not a fapi.SignatureAlgorithm", cfg.ID, field, a)
		}
	}
	return nil
}

// requireField checks that value, RegisteredClientConfig's field named
// field, is set, as method requires.
func requireField(id fapi.ClientID, value, field string, method ClientAuthMethod) error {
	if value == "" {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.%s is required for %s", id, field, method)
	}
	return nil
}

// validateSubjectDNField checks ClientAuthMethodTLSClientAuth's own
// required field parses: one that doesn't names no certificate's subject,
// so its client could never authenticate.
func validateSubjectDNField(cfg RegisteredClientConfig) error {
	if err := requireField(cfg.ID, cfg.ExpectedSubjectDN, "ExpectedSubjectDN", ClientAuthMethodTLSClientAuth); err != nil {
		return err
	}
	if _, err := subjectdn.Parse(cfg.ExpectedSubjectDN); err != nil {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.ExpectedSubjectDN: %w", cfg.ID, err)
	}
	return nil
}

// validateSANIPField checks ExpectedSANIP — split out of
// validateClientAuthMethodFields's own ClientAuthMethodTLSClientAuthSANIP
// case purely to keep that function's own cognitive complexity
// manageable (this case alone has two checks, unlike its siblings).
func validateSANIPField(cfg RegisteredClientConfig) error {
	if cfg.ExpectedSANIP == "" {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.ExpectedSANIP is required for %s", cfg.ID, ClientAuthMethodTLSClientAuthSANIP)
	}
	if net.ParseIP(cfg.ExpectedSANIP) == nil {
		return clientFieldErrorf(cfg.ID, "%v %q is not an IP address", fieldpath.Path("RegisteredClientConfig.ExpectedSANIP"), cfg.ExpectedSANIP)
	}
	return nil
}

// validateAttestationFields checks ExpectedAttesterIssuer and
// ClientAttestationAlgorithm — split out of
// validateClientAuthMethodFields's own ClientAuthMethodAttestation case
// for the same reason validateSANIPField is.
func validateAttestationFields(cfg RegisteredClientConfig) error {
	if cfg.ExpectedAttesterIssuer == "" {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.ExpectedAttesterIssuer is required for %s", cfg.ID, ClientAuthMethodAttestation)
	}
	if !cfg.ClientAttestationAlgorithm.IsValid() {
		if cfg.ClientAttestationAlgorithm == 0 {
			return fmt.Errorf("storage: client %q: RegisteredClientConfig.ClientAttestationAlgorithm is required for %s", cfg.ID, ClientAuthMethodAttestation)
		}
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.ClientAttestationAlgorithm is %d, not a fapi.SignatureAlgorithm", cfg.ID, cfg.ClientAttestationAlgorithm)
	}
	return nil
}

// validateRequestAndDeliveryFields checks the algorithms cfg's signed
// requests are verified under (its request objects', its CIBA
// backchannel authentication requests') and how its tokens are bound
// and delivered (its sender constraint, its CIBA token delivery mode)
// — split out of NewRegisteredClient for the same reason
// validateClientAuthMethodFields is.
func validateRequestAndDeliveryFields(cfg RegisteredClientConfig) error {
	if cfg.RequireSignedRequestObject && cfg.RequestObjectAlgorithm == 0 {
		return clientFieldErrorf(cfg.ID, "%v is required when %v is set", fieldpath.Path("RegisteredClientConfig.RequestObjectAlgorithm"), fieldpath.Path("RegisteredClientConfig.RequireSignedRequestObject"))
	}
	if cfg.RequestObjectAlgorithm != 0 && !cfg.RequestObjectAlgorithm.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.RequestObjectAlgorithm is %d, not a fapi.SignatureAlgorithm", cfg.ID, cfg.RequestObjectAlgorithm)
	}
	if cfg.SenderConstrain != SenderConstrainDPoP && cfg.SenderConstrain != SenderConstrainMTLS {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.SenderConstrain is %d, not a SenderConstrain", cfg.ID, cfg.SenderConstrain)
	}
	if cfg.BackchannelAuthenticationRequestAlgorithm != 0 && !cfg.BackchannelAuthenticationRequestAlgorithm.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm is %d, not a fapi.SignatureAlgorithm", cfg.ID, cfg.BackchannelAuthenticationRequestAlgorithm)
	}
	return validateBackchannelTokenDeliveryMode(cfg)
}

// validateBackchannelTokenDeliveryMode checks the field(s) each
// BackchannelTokenDeliveryMode requires of cfg — split out of
// NewRegisteredClient for the same reason
// validateClientAuthMethodFields is.
func validateBackchannelTokenDeliveryMode(cfg RegisteredClientConfig) error {
	switch cfg.BackchannelTokenDeliveryMode {
	case BackchannelTokenDeliveryModePoll:
		if !cfg.BackchannelClientNotificationEndpoint.IsZero() {
			return clientFieldErrorf(cfg.ID, "%v must not be set when %v is BackchannelTokenDeliveryModePoll", fieldpath.Path("RegisteredClientConfig.BackchannelClientNotificationEndpoint"), fieldpath.Path("RegisteredClientConfig.BackchannelTokenDeliveryMode"))
		}
	case BackchannelTokenDeliveryModePing:
		if cfg.BackchannelAuthenticationRequestAlgorithm == 0 {
			return fmt.Errorf("storage: client %q: RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm, which permits the client to use CIBA, is required when RegisteredClientConfig.BackchannelTokenDeliveryMode is BackchannelTokenDeliveryModePing", cfg.ID)
		}
		if cfg.BackchannelClientNotificationEndpoint.IsZero() {
			return clientFieldErrorf(cfg.ID, "%v is required when %v is BackchannelTokenDeliveryModePing", fieldpath.Path("RegisteredClientConfig.BackchannelClientNotificationEndpoint"), fieldpath.Path("RegisteredClientConfig.BackchannelTokenDeliveryMode"))
		}
	default:
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.BackchannelTokenDeliveryMode is %d, not a BackchannelTokenDeliveryMode", cfg.ID, cfg.BackchannelTokenDeliveryMode)
	}
	return nil
}

// validateResponseSigningFields checks that IDTokenSigningAlgorithm,
// AuthorizationResponseSigningAlgorithm and UserInfoSigningAlgorithm are
// each unset or valid — split out of NewRegisteredClient for the same
// reason validateClientAuthMethodFields is. Whether the server signs
// with one is the server's own check, where it's used.
func validateResponseSigningFields(cfg RegisteredClientConfig) error {
	if cfg.IDTokenSigningAlgorithm != 0 && !cfg.IDTokenSigningAlgorithm.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.IDTokenSigningAlgorithm is %d, not a fapi.SignatureAlgorithm", cfg.ID, cfg.IDTokenSigningAlgorithm)
	}
	if cfg.AuthorizationResponseSigningAlgorithm != 0 && !cfg.AuthorizationResponseSigningAlgorithm.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.AuthorizationResponseSigningAlgorithm is %d, not a fapi.SignatureAlgorithm", cfg.ID, cfg.AuthorizationResponseSigningAlgorithm)
	}
	if cfg.UserInfoSigningAlgorithm != 0 && !cfg.UserInfoSigningAlgorithm.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.UserInfoSigningAlgorithm is %d, not a fapi.SignatureAlgorithm", cfg.ID, cfg.UserInfoSigningAlgorithm)
	}
	return nil
}

// validateIDTokenEncryptionFields checks that
// IDTokenEncryptionKeyManagement/IDTokenEncryptionContentEncryption are
// both set or both empty, and valid when set — split out of
// NewRegisteredClient for the same reason
// validateClientAuthMethodFields is.
func validateIDTokenEncryptionFields(cfg RegisteredClientConfig) error {
	keyMgmtSet := cfg.IDTokenEncryptionKeyManagement != 0
	contentEncSet := cfg.IDTokenEncryptionContentEncryption != 0
	if keyMgmtSet != contentEncSet {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.IDTokenEncryptionKeyManagement and RegisteredClientConfig.IDTokenEncryptionContentEncryption must both be set, or both left zero", cfg.ID)
	}
	if !keyMgmtSet {
		return nil
	}
	if !cfg.IDTokenEncryptionKeyManagement.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.IDTokenEncryptionKeyManagement is %d, not a fapi.KeyManagementAlgorithm", cfg.ID, cfg.IDTokenEncryptionKeyManagement)
	}
	if !cfg.IDTokenEncryptionContentEncryption.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.IDTokenEncryptionContentEncryption is %d, not a fapi.ContentEncryptionAlgorithm", cfg.ID, cfg.IDTokenEncryptionContentEncryption)
	}
	return nil
}

// validateUserInfoEncryptionFields mirrors
// validateIDTokenEncryptionFields for the UserInfo encryption pair.
func validateUserInfoEncryptionFields(cfg RegisteredClientConfig) error {
	keyMgmtSet := cfg.UserInfoEncryptionKeyManagement != 0
	contentEncSet := cfg.UserInfoEncryptionContentEncryption != 0
	if keyMgmtSet != contentEncSet {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.UserInfoEncryptionKeyManagement and RegisteredClientConfig.UserInfoEncryptionContentEncryption must both be set, or both left zero", cfg.ID)
	}
	if !keyMgmtSet {
		return nil
	}
	if !cfg.UserInfoEncryptionKeyManagement.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.UserInfoEncryptionKeyManagement is %d, not a fapi.KeyManagementAlgorithm", cfg.ID, cfg.UserInfoEncryptionKeyManagement)
	}
	if !cfg.UserInfoEncryptionContentEncryption.IsValid() {
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.UserInfoEncryptionContentEncryption is %d, not a fapi.ContentEncryptionAlgorithm", cfg.ID, cfg.UserInfoEncryptionContentEncryption)
	}
	return nil
}

// ID returns the client's ID.
func (c RegisteredClient) ID() fapi.ClientID { return c.id }

// AllowsAuthorizationCodeGrant reports whether the client may use the
// authorization code grant: whether it has any registered redirect URI.
// A client registered only for CIBA or client credentials has none.
func (c RegisteredClient) AllowsAuthorizationCodeGrant() bool { return len(c.redirectURIs) > 0 }

// RedirectURIs returns a copy of the client's registered redirect URIs,
// in registration order — see RegisteredClientConfig.RedirectURIs. Use
// HasRedirectURI to check a candidate: it also admits a native app's
// loopback redirect URI on any port.
func (c RegisteredClient) RedirectURIs() []fapi.RegisteredRedirectURI {
	return slices.Clone(c.redirectURIs)
}

// HasRedirectURI reports whether candidate is exactly one of this
// client's registered redirect URIs (RegisteredRedirectURI.Equal
// semantics — exact match, no normalization), but for a native client's
// loopback redirect URI, which matches on any port (RFC 8252 §7.3).
func (c RegisteredClient) HasRedirectURI(candidate string) bool {
	for _, u := range c.redirectURIs {
		if u.Equal(candidate) {
			return true
		}
		// RFC 8252 §7.3, §8.4: a native app's loopback redirect URI
		// matches exactly except for the port, which the app picks when
		// it starts listening.
		if c.applicationType == ApplicationTypeNative && loopbackMatchesAnyPort(string(u), candidate) {
			return true
		}
	}
	return false
}

// ApplicationType returns whether this client is a web application or a
// native app — see RegisteredClientConfig.ApplicationType.
func (c RegisteredClient) ApplicationType() ApplicationType { return c.applicationType }

// authorizationResponseParameters are the parameters an authorization
// response adds to a redirect URI's query: RFC 6749 §4.1.2's code and
// state, §4.1.2.1's error, error_description and error_uri, RFC 9207's
// iss, and JARM's response.
var authorizationResponseParameters = []string{"code", "state", "iss", "error", "error_description", "error_uri", "response"}

// checkRedirectURIFragments refuses a redirect URI with a fragment
// component, even an empty one ("https://rp.example/cb#"): RFC 6749
// §3.1.2 says "The endpoint URI MUST NOT include a fragment component",
// and RFC 3986 §3.5 makes everything after the first "#" one.
func checkRedirectURIFragments(cfg RegisteredClientConfig) error {
	for i, uri := range cfg.RedirectURIs {
		if strings.Contains(string(uri), "#") {
			return clientFieldErrorf(cfg.ID, "%v %q has a fragment, which a redirect URI must not (RFC 6749 §3.1.2)", redirectURIPath(i), uri)
		}
	}
	return nil
}

// checkRedirectURIQueries refuses a redirect URI whose query names an
// authorization response parameter (authorizationResponseParameters).
// RFC 6749 §3.1.2 has the server retain the registered query and add
// the response's parameters after it, so such a URI would receive the
// parameter twice — or, rewritten, a registered "state" in place of the
// client's — and a client can't tell which one is the response's.
func checkRedirectURIQueries(cfg RegisteredClientConfig) error {
	for i, uri := range cfg.RedirectURIs {
		u, err := url.Parse(string(uri))
		if err != nil {
			continue // refused for what it is where it's parsed as a redirect URI
		}
		if name, found := querystring.FirstReserved(u.RawQuery, authorizationResponseParameters...); found {
			return clientFieldErrorf(cfg.ID, "%v %q: its query names %q, which the authorization response adds (RFC 6749 §3.1.2)", redirectURIPath(i), uri, name)
		}
	}
	return nil
}

// checkRedirectURIsWrittenAsSent refuses a redirect URI whose form
// fapi.CheckRedirectURIForm refuses, as fapi.ParseRedirectURL does: one
// not in the normalized form a redirect to it would be sent to (net/url's
// string form, with the host's ASCII letters lowercased), with a query
// RFC 3986 doesn't allow, a "." or ".." path segment or an impossible
// port. Whether a client may use the URI's scheme and host is left to
// the server, per request. A registered URI is matched exactly,
// so "https://rp.example/c b", sent as "https://rp.example/c%20b", or
// "https://RP.example/cb", sent as "https://rp.example/cb", would
// redirect somewhere other than the string registered. Checked here for
// every client, so a web client's is refused at registration, not first
// at a pushed authorization request.
func checkRedirectURIsWrittenAsSent(cfg RegisteredClientConfig) error {
	for i, uri := range cfg.RedirectURIs {
		if err := fapi.CheckRedirectURIForm(string(uri)); err != nil {
			return clientFieldErrorf(cfg.ID, "%v %q: %w", redirectURIPath(i), uri, err)
		}
	}
	return nil
}

// checkApplicationType refuses an unknown application type, and a native
// client's redirect URI that isn't one of the forms ApplicationTypeNative
// lists.
func checkApplicationType(cfg RegisteredClientConfig) error {
	switch cfg.ApplicationType {
	case ApplicationTypeWeb:
		return nil
	case ApplicationTypeNative:
	default:
		return fmt.Errorf("storage: client %q: RegisteredClientConfig.ApplicationType is %d, not an ApplicationType", cfg.ID, cfg.ApplicationType)
	}
	for i, uri := range cfg.RedirectURIs {
		parsed, err := fapi.ParseRedirectURL(string(uri), fapi.AllowLoopbackHTTP(), fapi.AllowPrivateUseScheme())
		if err != nil {
			return fmt.Errorf("storage: client %q: RegisteredClientConfig.RedirectURIs[%d] %q is not a native app's redirect URI: %w", cfg.ID, i, uri, err)
		}
		if u := parsed.URL(); u.Scheme == "http" {
			if !isLoopbackLiteral(u.Hostname()) {
				return fmt.Errorf("storage: client %q: RegisteredClientConfig.RedirectURIs[%d] %q: a native app's loopback redirect URI uses the IP literal 127.0.0.1 or [::1] (RFC 8252 §8.3)", cfg.ID, i, uri)
			}
			// Matched on any port, but the port written has to be one:
			// an empty, 0 or out-of-range port would never match.
			if !validRegisteredPort(u.Host, u.Port()) {
				return fmt.Errorf("storage: client %q: RegisteredClientConfig.RedirectURIs[%d] %q: a native app's loopback redirect URI gives a port from 1 to 65535, or none", cfg.ID, i, uri)
			}
		}
	}
	return nil
}

// validRegisteredPort reports whether a loopback redirect URI's host,
// with port as url.URL.Port gives it, names no port or one from 1 to
// 65535: "127.0.0.1:" names an empty one.
func validRegisteredPort(host, port string) bool {
	if port == "" {
		return !strings.HasSuffix(host, ":")
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// isLoopbackLiteral reports whether host is the IP literal 127.0.0.1 or
// ::1, the loopback addresses RFC 8252 §7.3 names.
func isLoopbackLiteral(host string) bool {
	// Spelled exactly: net.IP.Equal would also take the IPv4-mapped
	// ::ffff:127.0.0.1.
	return host == "127.0.0.1" || host == "::1"
}

// loopbackMatchesAnyPort reports whether candidate is the loopback http
// redirect URI registered, but for its port: the same string once the
// port is taken out of each, and a candidate port, if any, between 1 and
// 65535.
func loopbackMatchesAnyPort(registered, candidate string) bool {
	r, ok := withoutLoopbackPort(registered)
	if !ok {
		return false
	}
	c, ok := withoutLoopbackPort(candidate)
	return ok && r == c
}

// withoutLoopbackPort returns uri without its port, if uri is an http
// URI to a loopback IP literal, spelled exactly "http://".
func withoutLoopbackPort(uri string) (string, bool) {
	const prefix = "http://"
	if !strings.HasPrefix(uri, prefix) {
		return "", false
	}
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || strings.Contains(uri, "#") || !strings.HasPrefix(uri[len(prefix):], u.Host) {
		return "", false
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return "", false
	}
	host := u.Host
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		host = strings.TrimSuffix(host, ":"+port)
	}
	return prefix + host + uri[len(prefix)+len(u.Host):], true
}

// ClientAssertionAlgorithm returns the first of the algorithms this
// client's client assertions may be signed with — the only one, unless
// it was registered with ClientAssertionAlgorithms. See
// AllowsClientAssertionAlgorithm.
//
// Deprecated: it answers for the first algorithm only, so code deciding
// by it is wrong for a client registered with several. Use
// AllowsClientAssertionAlgorithm. It is removed in a later release.
func (c RegisteredClient) ClientAssertionAlgorithm() fapi.SignatureAlgorithm {
	return c.clientAssertionAlgorithm
}

// ClientAssertionAlgorithms returns every algorithm this client's
// private_key_jwt client assertions may be signed with.
func (c RegisteredClient) ClientAssertionAlgorithms() []fapi.SignatureAlgorithm {
	return slices.Clone(c.clientAssertionAlgorithms)
}

// AllowsClientAssertionAlgorithm reports whether this client's client
// assertions may be signed with alg.
func (c RegisteredClient) AllowsClientAssertionAlgorithm(alg fapi.SignatureAlgorithm) bool {
	return slices.Contains(c.clientAssertionAlgorithms, alg)
}

// RequireSignedRequestObject reports whether this client requires signed PAR parameters.
func (c RegisteredClient) RequireSignedRequestObject() bool { return c.requireSignedRequestObject }

// RequestObjectAlgorithm returns the algorithm this client's request
// objects must be signed with, and whether the client is permitted to
// submit request objects at all.
func (c RegisteredClient) RequestObjectAlgorithm() (algorithm fapi.SignatureAlgorithm, permitted bool) {
	return c.requestObjectAlgorithm, c.requestObjectAlgorithm != 0
}

// SenderConstrain returns how this client's tokens are
// sender-constrained.
func (c RegisteredClient) SenderConstrain() SenderConstrain {
	return c.senderConstrain
}

// ClientAuthMethod returns how this client authenticates itself — the
// first of its methods, and the only one unless it was registered with
// ClientAuthMethods. See AllowsClientAuthMethod.
//
// Deprecated: it answers for the first method only, so code deciding by
// it is wrong for a client registered with several. Use
// AllowsClientAuthMethod. It is removed in a later release.
func (c RegisteredClient) ClientAuthMethod() ClientAuthMethod {
	return c.clientAuthMethod
}

// ClientAuthMethods returns every method this client may authenticate
// with.
func (c RegisteredClient) ClientAuthMethods() []ClientAuthMethod {
	return slices.Clone(c.clientAuthMethods)
}

// AllowsClientAuthMethod reports whether this client may authenticate
// with method.
func (c RegisteredClient) AllowsClientAuthMethod(method ClientAuthMethod) bool {
	return slices.Contains(c.clientAuthMethods, method)
}

// ExpectedCertificateThumbprint returns the RFC 8705 §3.1 x5t#S256
// value this client's TLS certificate must match under
// ClientAuthMethodSelfSignedTLSClientAuth.
//
// Deprecated: it answers for one certificate only, where a client may be
// registered with several during a rotation. Use
// ExpectedCertificateThumbprints. It is removed in a later release.
func (c RegisteredClient) ExpectedCertificateThumbprint() string {
	return c.expectedCertificateThumbprint
}

// ExpectedCertificateThumbprints returns every x5t#S256 value this
// client's TLS certificate may match under
// ClientAuthMethodSelfSignedTLSClientAuth:
// ExpectedCertificateThumbprint, then
// RegisteredClientConfig.AdditionalCertificateThumbprints. Empty for a
// client with no self-signed certificate registered.
func (c RegisteredClient) ExpectedCertificateThumbprints() []string {
	if c.expectedCertificateThumbprint == "" {
		return nil
	}
	return append([]string{c.expectedCertificateThumbprint}, c.additionalCertificateThumbprints...)
}

// CertificateKeyThumbprints returns the public keys a CA-issued client
// certificate must carry one of — see
// RegisteredClientConfig.CertificateKeyThumbprints. Empty means no such
// restriction.
func (c RegisteredClient) CertificateKeyThumbprints() []string {
	return slices.Clone(c.certificateKeyThumbprints)
}

// ExpectedSubjectDN returns the subject DN this client's TLS
// certificate must match under ClientAuthMethodTLSClientAuth.
func (c RegisteredClient) ExpectedSubjectDN() string {
	return c.expectedSubjectDN
}

// ExpectedSANDNS returns the subjectAltName dNSName entry this client's
// TLS certificate must carry under ClientAuthMethodTLSClientAuthSANDNS.
func (c RegisteredClient) ExpectedSANDNS() string {
	return c.expectedSANDNS
}

// ExpectedSANURI returns the subjectAltName uniformResourceIdentifier
// entry this client's TLS certificate must carry under
// ClientAuthMethodTLSClientAuthSANURI.
func (c RegisteredClient) ExpectedSANURI() string {
	return c.expectedSANURI
}

// ExpectedSANIP returns the subjectAltName iPAddress entry this
// client's TLS certificate must carry under
// ClientAuthMethodTLSClientAuthSANIP.
func (c RegisteredClient) ExpectedSANIP() string {
	return c.expectedSANIP
}

// ExpectedSANEmail returns the subjectAltName rfc822Name entry this
// client's TLS certificate must carry under
// ClientAuthMethodTLSClientAuthSANEmail.
func (c RegisteredClient) ExpectedSANEmail() string {
	return c.expectedSANEmail
}

// ExpectedAttesterIssuer returns the trusted Attester "iss" value this
// client's Client Attestation JWTs must carry under
// ClientAuthMethodAttestation.
func (c RegisteredClient) ExpectedAttesterIssuer() string {
	return c.expectedAttesterIssuer
}

// ClientAttestationAlgorithm returns the algorithm this client's Client
// Attestation JWTs must be signed with under ClientAuthMethodAttestation.
func (c RegisteredClient) ClientAttestationAlgorithm() fapi.SignatureAlgorithm {
	return c.clientAttestationAlgorithm
}

// IDTokenSigningAlgorithm returns the algorithm this client's ID tokens
// are signed with, zero when it chose none — see
// RegisteredClientConfig.IDTokenSigningAlgorithm.
func (c RegisteredClient) IDTokenSigningAlgorithm() fapi.SignatureAlgorithm {
	return c.idTokenSigningAlgorithm
}

// AuthorizationResponseSigningAlgorithm returns the algorithm this
// client's JARM authorization responses are signed with, zero when it
// chose none — see
// RegisteredClientConfig.AuthorizationResponseSigningAlgorithm.
func (c RegisteredClient) AuthorizationResponseSigningAlgorithm() fapi.SignatureAlgorithm {
	return c.authorizationResponseSigningAlgorithm
}

// UserInfoSigningAlgorithm returns the algorithm this client's signed
// UserInfo responses are signed with, zero when it chose none — see
// RegisteredClientConfig.UserInfoSigningAlgorithm.
func (c RegisteredClient) UserInfoSigningAlgorithm() fapi.SignatureAlgorithm {
	return c.userInfoSigningAlgorithm
}

// IDTokenEncryption returns the algorithms this client's ID tokens must
// be encrypted with, and whether the client registered for encrypted ID
// tokens at all.
func (c RegisteredClient) IDTokenEncryption() (keyManagement fapi.KeyManagementAlgorithm, contentEncryption fapi.ContentEncryptionAlgorithm, enabled bool) {
	return c.idTokenEncryptionKeyManagement, c.idTokenEncryptionContentEncryption, c.idTokenEncryptionKeyManagement != 0
}

// UserInfoEncryption returns the algorithms this client's UserInfo
// responses must be encrypted with, and whether the client registered
// for encrypted UserInfo responses at all.
func (c RegisteredClient) UserInfoEncryption() (keyManagement fapi.KeyManagementAlgorithm, contentEncryption fapi.ContentEncryptionAlgorithm, enabled bool) {
	return c.userInfoEncryptionKeyManagement, c.userInfoEncryptionContentEncryption, c.userInfoEncryptionKeyManagement != 0
}

// BackchannelAuthenticationRequestAlgorithm returns the algorithm this
// client's signed CIBA backchannel authentication requests must be
// signed with, and whether the client is permitted to use CIBA at all.
func (c RegisteredClient) BackchannelAuthenticationRequestAlgorithm() (algorithm fapi.SignatureAlgorithm, permitted bool) {
	return c.backchannelAuthenticationRequestAlgorithm, c.backchannelAuthenticationRequestAlgorithm != 0
}

// BackchannelTokenDeliveryMode returns how this server tells this
// client a CIBA decision was reached.
func (c RegisteredClient) BackchannelTokenDeliveryMode() BackchannelTokenDeliveryMode {
	return c.backchannelTokenDeliveryMode
}

// BackchannelClientNotificationEndpoint returns where this server POSTs
// a bearer-authenticated notification once a CIBA decision is reached,
// under BackchannelTokenDeliveryModePing.
func (c RegisteredClient) BackchannelClientNotificationEndpoint() fapi.URL {
	return c.backchannelClientNotificationEndpoint
}

// AllowsClientCredentialsGrant reports whether this client may use the
// RFC 6749 §4.4 client_credentials grant.
func (c RegisteredClient) AllowsClientCredentialsGrant() bool {
	return c.allowsClientCredentialsGrant
}

// AutomaticFederationRegistration reports whether this client was
// resolved via OpenID Federation 1.0 §12.1 Automatic Registration —
// see RegisteredClientConfig.AutomaticFederationRegistration's own doc
// comment.
func (c RegisteredClient) AutomaticFederationRegistration() bool {
	return c.automaticFederationRegistration
}

// Display is how a consent screen can present this client — see
// ClientDisplay.
func (c RegisteredClient) Display() ClientDisplay { return c.display }

// AllowsScope reports whether scope is in this client's registered set
// of allowed scopes.
func (c RegisteredClient) AllowsScope(scope string) bool {
	_, ok := c.allowedScopes[scope]
	return ok
}

// AllowedScopesLength is the length in bytes of this client's allowed
// scopes, each counted once, joined with single spaces: the longest
// scope a request naming every one of them once can carry. It is 0 for
// a client with no allowed scopes. The server bounds a requested scope
// by the larger of this and 4 KiB, so a client registered for many
// fine-grained scopes can request all of them at once.
func (c RegisteredClient) AllowedScopesLength() int { return c.allowedScopesLength }

// AllowsResource reports whether this client may name resource as an
// RFC 8707 resource indicator: always when it registered no
// AllowedResources (the server's own acceptance then decides), and
// otherwise only for one of them.
func (c RegisteredClient) AllowsResource(resource string) bool {
	if len(c.allowedResources) == 0 {
		return true
	}
	_, ok := c.allowedResources[resource]
	return ok
}

// AllowedResources returns the RFC 8707 resource indicators this client
// is confined to, sorted, or nil when it registered none — see
// RegisteredClientConfig.AllowedResources.
func (c RegisteredClient) AllowedResources() []string {
	if len(c.allowedResources) == 0 {
		return nil
	}
	resources := make([]string, 0, len(c.allowedResources))
	for r := range c.allowedResources {
		resources = append(resources, r)
	}
	slices.Sort(resources)
	return resources
}

// AllowsAuthorizationDetailsType reports whether typ is one of the Rich
// Authorization Request types this client is registered for — see
// RegisteredClientConfig.AuthorizationDetailsTypes.
func (c RegisteredClient) AllowsAuthorizationDetailsType(typ string) bool {
	_, ok := c.authorizationDetailsTypes[typ]
	return ok
}

// AuthorizationDetailsTypes returns the Rich Authorization Request types
// this client is registered for, sorted — see
// RegisteredClientConfig.AuthorizationDetailsTypes.
func (c RegisteredClient) AuthorizationDetailsTypes() []string {
	types := make([]string, 0, len(c.authorizationDetailsTypes))
	for typ := range c.authorizationDetailsTypes {
		types = append(types, typ)
	}
	slices.Sort(types)
	return types
}

// stringSet builds the set values, RegisteredClientConfig's field named
// field, lists for client id, refusing an empty entry.
func stringSet(id fapi.ClientID, field string, values []string) (map[string]struct{}, error) {
	set := make(map[string]struct{}, len(values))
	for i, v := range values {
		if v == "" {
			return nil, fmt.Errorf("storage: client %q: RegisteredClientConfig.%s[%d] is empty", id, field, i)
		}
		set[v] = struct{}{}
	}
	return set, nil
}

// joinedLength is the length of set's members joined with single
// spaces, in any order: 0 for an empty set.
func joinedLength(set map[string]struct{}) int {
	n := 0
	for v := range set {
		n += len(v) + 1
	}
	return max(n-1, 0)
}

// allowedSets validates and collects cfg's AllowedScopes,
// AuthorizationDetailsTypes and AllowedResources.
func allowedSets(cfg RegisteredClientConfig) (scopes, rarTypes, resources map[string]struct{}, err error) {
	if scopes, err = stringSet(cfg.ID, "AllowedScopes", cfg.AllowedScopes); err != nil {
		return nil, nil, nil, err
	}
	if rarTypes, err = stringSet(cfg.ID, "AuthorizationDetailsTypes", cfg.AuthorizationDetailsTypes); err != nil {
		return nil, nil, nil, err
	}
	if resources, err = resourceSet(cfg.ID, cfg.AllowedResources); err != nil {
		return nil, nil, nil, err
	}
	return scopes, rarTypes, resources, nil
}

// resourceSet validates and collects a client's AllowedResources.
func resourceSet(id fapi.ClientID, values []string) (map[string]struct{}, error) {
	set := make(map[string]struct{}, len(values))
	for i, v := range values {
		if err := resourceindicator.Check(v); err != nil {
			return nil, fmt.Errorf("storage: client %q: RegisteredClientConfig.AllowedResources[%d] %q: %w", id, i, v, err)
		}
		set[v] = struct{}{}
	}
	return set, nil
}

// ClientRepository resolves a registered client by ID.
type ClientRepository interface {
	// ResolveClient returns the client registered as id, or an error if
	// there is none (or it's no longer registered). The server reads an
	// error as an unknown client: invalid_client at the token, PAR,
	// CIBA and revocation endpoints and in
	// Server.AuthenticateAttestedClient, unauthorized_client when an
	// authorization begins. An error wrapping ErrStoreUnavailable, or
	// one returned after the request's context ended, means the store
	// couldn't answer, and is answered with 500 server_error instead —
	// at those endpoints, and in Server.SignUserInfoResponse.
	// Return ErrStoreUnavailable (wrapped) for an outage, so a client
	// isn't told its credentials are wrong. The client returned must be
	// the one registered under exactly id, never another: run
	// storagetest.TestClientRepositoryContract against an implementation.
	//
	// id may share memory with the request it came from: a client_id
	// cut out of a request body, which anyone may send and which can be
	// far larger than the id. An implementation that keeps id beyond
	// the call, as a cache key say, should keep a copy of it
	// (strings.Clone): keeping id itself keeps that whole request in
	// memory too. NewRegisteredClient copies the ID it is given.
	ResolveClient(ctx context.Context, id fapi.ClientID) (RegisteredClient, error)
}
