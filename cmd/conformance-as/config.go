// Command conformance-as is a standalone FAPI 2.0 authorization server,
// exposing the server package's PAR/authorize/token/JWKS/metadata
// endpoints over real HTTPS with a minimal HTML consent page. It exists
// so the OpenID Foundation conformance suite — which drives real HTTPS
// traffic, not Go function calls — has something to test against. See
// ARCHITECTURE.md's conformance strategy section.
//
// Client authentication supports private_key_jwt (the default),
// self_signed_tls_client_auth, and tls_client_auth (subject_dn variant
// only — see storage.ClientAuthMethodTLSClientAuth's own doc comment);
// see ClientConfig.ClientAuthMethod. Set client_ca_pem to the dedicated
// test CA for PKI client authentication.
// mTLS sender-constrained access tokens (RFC 8705 §3, cnf.x5t#S256) are
// a separate, orthogonal capability, supported as an alternative to
// DPoP: see -mtls and ClientConfig.SenderConstrain.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// Config is this binary's on-disk configuration.
//
// Deliberately has no algorithms/limits fields: this AS's conformance
// testing runs on server.RecommendedAlgorithms()/server.RecommendedLimits()
// unconditionally (see Resolve) — those are the FAPI 2.0-grounded values
// conformance certification should actually be exercised against, not a
// hand-tunable knob that can drift from them. See GETTING_STARTED.md if
// you're building your own AS and want a different starting point;
// that's a legitimate choice for a real deployment in a way it isn't
// for this repo's own conformance testing. The one exception is
// Interop, which only the interop suites (interop/) set.
type Config struct {
	ClientCAPEM string `json:"client_ca_pem,omitempty"`
	ListenAddr  string `json:"listen_addr"`
	// MTLSListenAddr is the second listener's bind address, required
	// only when -mtls is passed — see main.go's own flag doc comment.
	// It reuses the same TLS.CertFile/KeyFile as the primary listener
	// (this server's own identity certificate doesn't change; only
	// whether a client certificate is requested does) and is advertised
	// via mtls_endpoint_aliases (RFC 8705 §5) at the same host as Issuer,
	// with this listener's own port.
	MTLSListenAddr string `json:"mtls_listen_addr,omitempty"`
	Issuer         string `json:"issuer"`
	Profile        string `json:"profile"` // "fapi2-security" | "fapi2-security-message-signing"
	DefaultSubject string `json:"default_subject"`

	// CIBAApprovalCertificateThumbprints lists the SHA-256 leaf certificate
	// thumbprints allowed to operate the local suite's approval endpoint.
	CIBAApprovalCertificateThumbprints []string `json:"ciba_approval_certificate_thumbprints,omitempty"`

	Clients []ClientConfig `json:"clients"`

	// Federation enables OpenID Federation 1.0 self-issuance
	// (.well-known/openid-federation) and automatic client registration
	// (§12.1) — see FederationConfig's own doc comment. Omit the
	// "federation" key entirely (nil) to disable both: this binary then
	// behaves exactly as it always has, serving no federation
	// well-known endpoint and accepting only the Clients registered
	// above.
	Federation *FederationConfig `json:"federation,omitempty"`

	// Interop holds options only the interop suites (interop/) set, to
	// try relying parties on what FAPI 2.0 doesn't cover. The
	// conformance runs leave it out, so they test FAPI 2.0's algorithms
	// alone.
	Interop InteropConfig `json:"interop,omitzero"`

	TLS struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"tls"`
}

// FederationConfig configures this binary's OpenID Federation 1.0
// support — see server.Config.Federation/AutomaticRegistration, which
// this maps directly onto.
type FederationConfig struct {
	// EntityID is this AS's own Entity Identifier — conventionally
	// equal to Issuer, since the federation well-known endpoint is
	// served from the same origin. Required.
	EntityID string `json:"entity_id"`

	// AuthorityHints is this AS's own "authority_hints" claim — see
	// federation.SelfIssueConfig.AuthorityHints. Optional.
	AuthorityHints []string `json:"authority_hints,omitempty"`

	// TrustAnchors is every Trust Anchor this AS accepts an
	// automatically-registered Relying Party's Trust Chain rooted at —
	// see server.AutomaticRegistrationConfig.TrustAnchors. Required —
	// at least one.
	TrustAnchors []TrustAnchorConfig `json:"trust_anchors"`

	// AllowedScopes is the scope allowlist granted to every
	// automatically-registered client — see
	// server.AutomaticRegistrationConfig.AllowedScopes. Required.
	AllowedScopes []string `json:"allowed_scopes"`
}

// TrustAnchorConfig is one federation.TrustAnchor, as JSON.
type TrustAnchorConfig struct {
	EntityID string          `json:"entity_id"`
	JWKS     json.RawMessage `json:"jwks"`
}

// AccessTokenFormat selects which server.AccessTokenIssuer/
// resource.AccessTokenResolver pair newServerMux wires up — see
// main.go's -access-token-format flag. Deliberately not a Config field
// (same reasoning as Config's own doc comment: this binary's
// conformance testing shouldn't grow a JSON-file knob for something
// that's a test-run dimension, not a deployment setting) — threaded
// through Resolve as an explicit parameter instead, the same way
// allowLoopbackHTTP already is.
type AccessTokenFormat string

const (
	AccessTokenFormatJWT    AccessTokenFormat = "jwt"
	AccessTokenFormatOpaque AccessTokenFormat = "opaque"
)

// ClientConfig registers one OIDF-suite-driven test client. Exactly one
// of JWKS or JWKSURI must be set — see conformance/server/oidf-config/
// for how each test plan's client config populates this.
type ClientConfig struct {
	ID                                        string   `json:"id"`
	RedirectURIs                              []string `json:"redirect_uris"`
	ClientAssertionAlgorithm                  string   `json:"client_assertion_algorithm"`
	RequireSignedRequestObject                bool     `json:"require_signed_request_object,omitempty"`
	RequestObjectAlgorithm                    string   `json:"request_object_algorithm,omitempty"`
	BackchannelAuthenticationRequestAlgorithm string   `json:"backchannel_authentication_request_algorithm,omitempty"`
	AllowedScopes                             []string `json:"allowed_scopes"`

	// IDTokenSigningAlgorithm is the client's id_token_signed_response_alg
	// (storage.RegisteredClientConfig.IDTokenSigningAlgorithm). Optional
	// with the server's one ID token algorithm; under
	// interop.extension_id_tokens or interop.fapi2_id_tokens, which
	// offer several, each client names the one it's signed for.
	IDTokenSigningAlgorithm string `json:"id_token_signing_algorithm,omitempty"`

	// SenderConstrain selects how this client's access tokens are
	// sender-constrained: "dpop" (the default, applied when empty) or
	// "mtls" (RFC 8705 §3 — requires this binary to be running with
	// -mtls). Independent of ClientAuthMethod — a client can be
	// sender-constrained either way regardless of how it authenticates.
	SenderConstrain string `json:"sender_constrain,omitempty"`

	// BackchannelTokenDeliveryMode selects how this server tells this
	// client a CIBA decision was reached: "poll" (the default, applied
	// when empty) or "ping" (CIBA §10.2 — requires
	// BackchannelClientNotificationEndpoint and this binary running with
	// -ciba). Independent of SenderConstrain and ClientAuthMethod.
	BackchannelTokenDeliveryMode string `json:"backchannel_token_delivery_mode,omitempty"`

	// BackchannelClientNotificationEndpoint is where this server POSTs
	// a bearer-authenticated ping notification once a CIBA decision is
	// reached. Required exactly when BackchannelTokenDeliveryMode is
	// "ping"; must be left unset for "poll".
	BackchannelClientNotificationEndpoint string `json:"backchannel_client_notification_endpoint,omitempty"`

	// ClientAuthMethod selects how this client authenticates:
	// "private_key_jwt" (the default, applied when empty),
	// "self_signed_tls_client_auth", or "tls_client_auth" (requires this
	// binary to be running with -mtls, same as SenderConstrain "mtls" —
	// either requires a client certificate to be presented, so both need
	// the mTLS listener).
	ClientAuthMethod string `json:"client_auth_method,omitempty"`

	// ExpectedCertificateThumbprint / ExpectedSubjectDN are required
	// exactly when ClientAuthMethod is self_signed_tls_client_auth /
	// tls_client_auth respectively — see
	// storage.RegisteredClientConfig's identically-named fields.
	ExpectedCertificateThumbprint string `json:"expected_certificate_thumbprint,omitempty"`
	ExpectedSubjectDN             string `json:"expected_subject_dn,omitempty"`

	JWKS    json.RawMessage `json:"jwks,omitempty"`
	JWKSURI string          `json:"jwks_uri,omitempty"`

	// AllowsClientCredentialsGrant permits this client to use the RFC
	// 6749 §4.4 client_credentials grant — false (the default, applied
	// when omitted) means it cannot, even when this binary is running
	// with -client-credentials-grant. See
	// storage.RegisteredClientConfig.AllowsClientCredentialsGrant's own
	// doc comment for why both this and -client-credentials-grant must
	// be set.
	AllowsClientCredentialsGrant bool `json:"allows_client_credentials_grant,omitempty"`
}

// LoadConfig reads and parses the JSON config file at path.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is the operator's own -config flag value, not untrusted input
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}

// ResolvedConfig is Config translated into the typed values server.Config,
// the storage/key implementations, and main's own listener setup need.
type ResolvedConfig struct {
	ClientCAs                          *x509.CertPool
	CIBAApprovalCertificateThumbprints []string
	ListenAddr                         string
	MTLSListenAddr                     string
	Issuer                             fapi.URL
	Profile                            server.Profile
	DefaultSubject                     string
	Algorithms                         server.AlgorithmPolicy
	Limits                             server.Limits
	AccessTokenFormat                  AccessTokenFormat

	// MTLSEndpoints is not populated by Resolve — it depends on
	// -mtls/-mtls-listen, runtime flags Resolve never sees (the same
	// reason AccessTokenFormat is threaded as an explicit Resolve
	// parameter rather than a Config field). main.go fills it in after
	// Resolve returns, once it knows whether -mtls was passed.
	MTLSEndpoints server.MTLSEndpoints

	// PairwiseSubjects is not populated by Resolve either: main.go sets
	// it from -pairwise-subjects. When true, every client gets pairwise
	// subject identifiers (OpenID Connect Core §8), derived by
	// pairwise.NewReversible under keys generated at startup — see
	// pairwiseSubjects in wiring.go.
	PairwiseSubjects bool

	// TokenRevocation is not populated by Resolve either: main.go sets
	// it from -token-revocation. When true, the server serves token
	// revocation (RFC 7009) at /revoke and advertises it, with an mTLS
	// alias under -mtls.
	TokenRevocation bool

	// Clients and ClientKeys are two parallel slices, joined by
	// ClientID: Clients feeds memstore.NewClientRepository (is this
	// client registered at all), ClientKeys feeds
	// ephemeral.NewClientKeySource (what verification keys does it
	// present) — deliberately separate, since those are two different
	// interfaces' concerns, not one combined "client config" concept.
	Clients    []storage.RegisteredClient
	ClientKeys []ephemeral.ClientKeySpec

	// AdvertisedScopes is the union of every registered client's allowed
	// scopes, published at the metadata endpoint's scopes_supported.
	AdvertisedScopes []string

	// Federation is non-nil exactly when Config.Federation was set —
	// see FederationConfig's own doc comment.
	Federation *ResolvedFederation

	// Interop is Config.Interop.
	Interop InteropConfig

	TLSCertFile string
	TLSKeyFile  string
}

// InteropConfig is Config.Interop: what an interop suite turns on that
// FAPI 2.0, and so the conformance runs, leave out.
type InteropConfig struct {
	// ExtensionIDTokens offers ES384, ES512, ML-DSA-65 and ML-DSA-87 ID
	// tokens beside ES256, with a key for each (an AKP JWK for ML-DSA) and
	// ExtensionAlgorithms on. Each client names the algorithm it's signed
	// for (id_token_signing_algorithm): with several on offer, one naming
	// none can't be served.
	ExtensionIDTokens bool `json:"extension_id_tokens,omitempty"`

	// UnusedAKPKey publishes, among the JWKS's keys, an ML-DSA-65 public
	// key (an AKP JWK, RFC 9964) that nothing is signed with. A relying
	// party fetching the JWKS meets a key type it may not know, which is
	// what the crypto-agility design's phase 3 gate checks before this
	// module's servers may publish one.
	UnusedAKPKey bool `json:"unused_akp_key,omitempty"`

	// ExtensionClientSignatures accepts ES384, ES512, ML-DSA-65 and
	// ML-DSA-87 client assertions and request objects beside FAPI 2.0's
	// algorithms, with ExtensionAlgorithms on. Each client names its own
	// (client_assertion_algorithm, request_object_algorithm) and
	// registers its key, an AKP JWK for ML-DSA.
	ExtensionClientSignatures bool `json:"extension_client_signatures,omitempty"`

	// FAPI2IDTokens offers PS256 and EdDSA ID tokens beside ES256, FAPI
	// 2.0's other two algorithms, and EdDSA under RFC 9864's name
	// Ed25519 too, with a key for each. Each client names the algorithm
	// it's signed for, as under ExtensionIDTokens. All of them are
	// within FAPI 2.0, so this needs no ExtensionAlgorithms.
	FAPI2IDTokens bool `json:"fapi2_id_tokens,omitempty"`

	// IssuerAudienceOnly leaves server.Config.CIBAEndpointURLAudiences
	// off under -ciba, so a CIBA client's assertions must name the
	// issuer alone (RFC 10070 §4), as every other client's must. The
	// conformance runs leave it out: the OIDF FAPI-CIBA suite's
	// assertions name endpoint URLs.
	IssuerAudienceOnly bool `json:"issuer_audience_only,omitempty"`

	// BackchannelNotifierCAPEM makes a -ciba server send its ping
	// notifications with backchannelhttp.Notifier, the notifier this
	// module ships, in place of this binary's own. It is the PEM of the
	// certificate authority the clients' notification endpoints'
	// certificates chain to, and the only one that notifier trusts; it
	// may reach loopback hosts, where an interop suite's client runs.
	// The conformance runs leave it out: the OIDF suite's notification
	// endpoint presents a self-signed certificate, which this binary's
	// notifier accepts and the shipped one refuses.
	BackchannelNotifierCAPEM string `json:"backchannel_notifier_ca_pem,omitempty"`
}

// idTokenAlgorithms are the ID token algorithms c offers beside the
// recommended one.
func (c InteropConfig) idTokenAlgorithms() []fapi.SignatureAlgorithm {
	var algs []fapi.SignatureAlgorithm
	if c.FAPI2IDTokens {
		algs = append(algs, fapi2IDTokenAlgorithms...)
	}
	if c.ExtensionIDTokens {
		algs = append(algs, extensionIDTokenAlgorithms...)
	}
	return algs
}

// extensionAlgorithms reports whether any option needs
// server.Config.ExtensionAlgorithms.
func (c InteropConfig) extensionAlgorithms() bool {
	return c.ExtensionIDTokens || c.ExtensionClientSignatures
}

// ResolvedFederation is FederationConfig translated into the typed
// values server.Config.Federation/AutomaticRegistration need.
type ResolvedFederation struct {
	EntityID       string
	AuthorityHints []string
	TrustAnchors   []federation.TrustAnchor
	AllowedScopes  []string
}

// Resolve validates cfg and converts it into a ResolvedConfig, or a
// descriptive error identifying the first problem found.
func (cfg Config) Resolve(allowLoopbackHTTP bool, accessTokenFormat AccessTokenFormat) (ResolvedConfig, error) {
	var out ResolvedConfig
	if cfg.ClientCAPEM != "" {
		out.ClientCAs = x509.NewCertPool()
		if !out.ClientCAs.AppendCertsFromPEM([]byte(cfg.ClientCAPEM)) {
			return ResolvedConfig{}, fmt.Errorf("client_ca_pem contains no certificate")
		}
	}
	for _, pin := range cfg.CIBAApprovalCertificateThumbprints {
		digest, err := base64.RawURLEncoding.Strict().DecodeString(pin)
		if err != nil || len(digest) != sha256.Size {
			return ResolvedConfig{}, fmt.Errorf("ciba_approval_certificate_thumbprints must contain base64url SHA-256 digests")
		}
		out.CIBAApprovalCertificateThumbprints = append(out.CIBAApprovalCertificateThumbprints, pin)
	}
	out.ListenAddr = cfg.ListenAddr
	out.MTLSListenAddr = cfg.MTLSListenAddr
	out.DefaultSubject = cfg.DefaultSubject
	out.Interop = cfg.Interop
	out.TLSCertFile = cfg.TLS.CertFile
	out.TLSKeyFile = cfg.TLS.KeyFile

	switch accessTokenFormat {
	case AccessTokenFormatJWT, AccessTokenFormatOpaque:
		out.AccessTokenFormat = accessTokenFormat
	default:
		return ResolvedConfig{}, fmt.Errorf("access token format must be %q or %q, got %q", AccessTokenFormatJWT, AccessTokenFormatOpaque, accessTokenFormat)
	}

	if out.ListenAddr == "" {
		return ResolvedConfig{}, fmt.Errorf("listen_addr is required")
	}
	if out.DefaultSubject == "" {
		return ResolvedConfig{}, fmt.Errorf("default_subject is required")
	}

	var issuerOpts []fapi.URLOption
	if allowLoopbackHTTP {
		issuerOpts = append(issuerOpts, fapi.AllowLoopbackHTTP())
	}
	issuer, err := fapi.ParseIssuerURL(cfg.Issuer, issuerOpts...)
	if err != nil {
		return ResolvedConfig{}, fmt.Errorf("issuer: %w", err)
	}
	out.Issuer = issuer

	switch cfg.Profile {
	case "fapi2-security":
		out.Profile = server.ProfileFAPISecurity
	case "fapi2-security-message-signing":
		out.Profile = server.ProfileFAPISecurityWithMessageSigning
	default:
		return ResolvedConfig{}, fmt.Errorf("profile must be %q or %q, got %q", "fapi2-security", "fapi2-security-message-signing", cfg.Profile)
	}

	// Not configurable from the JSON file — see Config's own doc
	// comment for why. RecommendedAlgorithms already sets JARM
	// regardless of profile (harmless where it goes unused), so there's
	// no profile-conditional parsing needed here the way the old
	// JSON-driven path required.
	out.Algorithms = server.RecommendedAlgorithms()
	out.Limits = server.RecommendedLimits()
	// The OIDF suite's AddExpToRequestObject condition hardcodes a
	// 300s exp-nbf window on every ordinary module's request object
	// under message signing. RecommendedLimits' MaxRequestObjectLifetime
	// (10 minutes) already has headroom above that, so no profile-
	// specific override is needed; FAPIgo 0.25.0's certification ran
	// with this same 600s value as an explicit override, from when the
	// recommendation was 60s. See oidf-config/README.md.

	if len(cfg.Clients) == 0 {
		return ResolvedConfig{}, fmt.Errorf("clients: at least one registered client is required")
	}
	seenScope := make(map[string]struct{})
	for _, c := range cfg.Clients {
		registered, keySpec, err := resolveClient(c)
		if err != nil {
			return ResolvedConfig{}, fmt.Errorf("clients[%s]: %w", c.ID, err)
		}
		out.Clients = append(out.Clients, registered)
		out.ClientKeys = append(out.ClientKeys, keySpec)
		for _, s := range c.AllowedScopes {
			if _, ok := seenScope[s]; !ok {
				seenScope[s] = struct{}{}
				out.AdvertisedScopes = append(out.AdvertisedScopes, s)
			}
		}
	}

	if out.TLSCertFile == "" || out.TLSKeyFile == "" {
		if !allowLoopbackHTTP {
			return ResolvedConfig{}, fmt.Errorf("tls.cert_file and tls.key_file are required unless -insecure-http is set")
		}
	}

	if cfg.Federation != nil {
		if cfg.Federation.EntityID == "" {
			return ResolvedConfig{}, fmt.Errorf("federation.entity_id is required")
		}
		if len(cfg.Federation.TrustAnchors) == 0 {
			return ResolvedConfig{}, fmt.Errorf("federation.trust_anchors: at least one is required")
		}
		if len(cfg.Federation.AllowedScopes) == 0 {
			return ResolvedConfig{}, fmt.Errorf("federation.allowed_scopes is required")
		}
		anchors := make([]federation.TrustAnchor, len(cfg.Federation.TrustAnchors))
		for i, a := range cfg.Federation.TrustAnchors {
			if a.EntityID == "" {
				return ResolvedConfig{}, fmt.Errorf("federation.trust_anchors[%d].entity_id is required", i)
			}
			if len(a.JWKS) == 0 {
				return ResolvedConfig{}, fmt.Errorf("federation.trust_anchors[%d].jwks is required", i)
			}
			anchors[i] = federation.TrustAnchor{EntityID: a.EntityID, JWKS: a.JWKS}
		}
		out.Federation = &ResolvedFederation{
			EntityID:       cfg.Federation.EntityID,
			AuthorityHints: cfg.Federation.AuthorityHints,
			TrustAnchors:   anchors,
			AllowedScopes:  cfg.Federation.AllowedScopes,
		}
	}

	return out, nil
}

// parseClientAuthMethod maps a config-file client_auth_method string to
// its storage.ClientAuthMethod via storage.ParseClientAuthMethod,
// defaulting to private_key_jwt when unset — an absent field's default
// is this config format's own policy decision, not
// ParseClientAuthMethod's (see its own doc comment).
func parseClientAuthMethod(raw string) (storage.ClientAuthMethod, error) {
	if raw == "" {
		return storage.ClientAuthMethodPrivateKeyJWT, nil
	}
	m, err := storage.ParseClientAuthMethod(raw)
	if err != nil {
		return 0, fmt.Errorf("client_auth_method: %w", err)
	}
	return m, nil
}

// parseSenderConstrain maps a config-file sender_constrain string to
// its storage.SenderConstrain via storage.ParseSenderConstrain,
// defaulting to dpop when unset — see parseClientAuthMethod's own doc
// comment for why that default lives here, not in Parse.
func parseSenderConstrain(raw string) (storage.SenderConstrain, error) {
	if raw == "" {
		return storage.SenderConstrainDPoP, nil
	}
	s, err := storage.ParseSenderConstrain(raw)
	if err != nil {
		return 0, fmt.Errorf("sender_constrain: %w", err)
	}
	return s, nil
}

// parseBackchannelTokenDeliveryMode maps a config-file
// backchannel_token_delivery_mode string to its
// storage.BackchannelTokenDeliveryMode via
// storage.ParseBackchannelTokenDeliveryMode, defaulting to poll when
// unset — see parseClientAuthMethod's own doc comment for why that
// default lives here, not in Parse.
func parseBackchannelTokenDeliveryMode(raw string) (storage.BackchannelTokenDeliveryMode, error) {
	if raw == "" {
		return storage.BackchannelTokenDeliveryModePoll, nil
	}
	m, err := storage.ParseBackchannelTokenDeliveryMode(raw)
	if err != nil {
		return 0, fmt.Errorf("backchannel_token_delivery_mode: %w", err)
	}
	return m, nil
}

func resolveClient(c ClientConfig) (storage.RegisteredClient, ephemeral.ClientKeySpec, error) {
	if c.ID == "" {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("id is required")
	}
	if len(c.RedirectURIs) == 0 {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("redirect_uris must not be empty")
	}
	clientAuthMethod, err := parseClientAuthMethod(c.ClientAuthMethod)
	if err != nil {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, err
	}

	var assertionAlg fapi.SignatureAlgorithm
	if clientAuthMethod == storage.ClientAuthMethodPrivateKeyJWT {
		assertionAlg, err = fapi.ParseSignatureAlgorithm(c.ClientAssertionAlgorithm)
		if err != nil {
			return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("client_assertion_algorithm: %w", err)
		}
	}
	if clientAuthMethod == storage.ClientAuthMethodSelfSignedTLSClientAuth && c.ExpectedCertificateThumbprint == "" {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("expected_certificate_thumbprint is required when client_auth_method is self_signed_tls_client_auth")
	}
	if clientAuthMethod == storage.ClientAuthMethodTLSClientAuth && c.ExpectedSubjectDN == "" {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("expected_subject_dn is required when client_auth_method is tls_client_auth")
	}

	var requestObjectAlg fapi.SignatureAlgorithm
	if c.RequestObjectAlgorithm != "" {
		requestObjectAlg, err = fapi.ParseSignatureAlgorithm(c.RequestObjectAlgorithm)
		if err != nil {
			return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("request_object_algorithm: %w", err)
		}
	}
	var backchannelAuthenticationRequestAlg fapi.SignatureAlgorithm
	if c.BackchannelAuthenticationRequestAlgorithm != "" {
		backchannelAuthenticationRequestAlg, err = fapi.ParseSignatureAlgorithm(c.BackchannelAuthenticationRequestAlgorithm)
		if err != nil {
			return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("backchannel_authentication_request_algorithm: %w", err)
		}
	}

	var idTokenAlg fapi.SignatureAlgorithm
	if c.IDTokenSigningAlgorithm != "" {
		idTokenAlg, err = fapi.ParseSignatureAlgorithm(c.IDTokenSigningAlgorithm)
		if err != nil {
			return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("id_token_signing_algorithm: %w", err)
		}
	}

	needsJWKS := storage.RegisteredClientConfig{
		ClientAuthMethod:                          clientAuthMethod,
		RequestObjectAlgorithm:                    requestObjectAlg,
		BackchannelAuthenticationRequestAlgorithm: backchannelAuthenticationRequestAlg,
	}.NeedsJWKS()
	hasJWKS := len(c.JWKS) > 0
	hasJWKSURI := c.JWKSURI != ""
	switch {
	case needsJWKS && hasJWKS == hasJWKSURI:
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("exactly one of jwks or jwks_uri must be set")
	case !needsJWKS && (hasJWKS || hasJWKSURI):
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("jwks/jwks_uri must not be set: this client does no JWS signing (client_auth_method is not private_key_jwt, and neither request_object_algorithm nor backchannel_authentication_request_algorithm is set)")
	}

	senderConstrain, err := parseSenderConstrain(c.SenderConstrain)
	if err != nil {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, err
	}

	backchannelTokenDeliveryMode, err := parseBackchannelTokenDeliveryMode(c.BackchannelTokenDeliveryMode)
	if err != nil {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, err
	}
	var backchannelClientNotificationEndpoint fapi.URL
	if c.BackchannelClientNotificationEndpoint != "" {
		backchannelClientNotificationEndpoint, err = fapi.ParseEndpointURL(c.BackchannelClientNotificationEndpoint)
		if err != nil {
			return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, fmt.Errorf("backchannel_client_notification_endpoint: %w", err)
		}
	}

	redirectURIs := make([]fapi.RegisteredRedirectURI, len(c.RedirectURIs))
	for i, u := range c.RedirectURIs {
		redirectURIs[i] = fapi.RegisteredRedirectURI(u)
	}

	clientID := fapi.ClientID(c.ID)
	registered, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                            clientID,
		RedirectURIs:                  redirectURIs,
		ClientAuthMethod:              clientAuthMethod,
		ClientAssertionAlgorithm:      assertionAlg,
		ExpectedCertificateThumbprint: c.ExpectedCertificateThumbprint,
		ExpectedSubjectDN:             c.ExpectedSubjectDN,
		RequireSignedRequestObject:    c.RequireSignedRequestObject,
		RequestObjectAlgorithm:        requestObjectAlg,
		BackchannelAuthenticationRequestAlgorithm: backchannelAuthenticationRequestAlg,
		AllowedScopes:                         c.AllowedScopes,
		SenderConstrain:                       senderConstrain,
		BackchannelTokenDeliveryMode:          backchannelTokenDeliveryMode,
		BackchannelClientNotificationEndpoint: backchannelClientNotificationEndpoint,
		AllowsClientCredentialsGrant:          c.AllowsClientCredentialsGrant,
		IDTokenSigningAlgorithm:               idTokenAlg,
		// Every client of this test AS may request the one RAR type its
		// sample registry defines (rar.go).
		AuthorizationDetailsTypes: []string{sampleRARDefinition.Type},
	})
	if err != nil {
		return storage.RegisteredClient{}, ephemeral.ClientKeySpec{}, err
	}

	return registered, ephemeral.ClientKeySpec{ClientID: clientID, JWKS: c.JWKS, JWKSURI: c.JWKSURI}, nil
}
