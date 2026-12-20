package client

import (
	"crypto"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/canonical"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/nofollow"
	"go.idfoundry.dev/fapigo/internal/querystring"
	"go.idfoundry.dev/fapigo/internal/validation"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// Client is a FAPI 2.0 relying-party engine. It is entirely unexported —
// construct one with New.
type Client struct {
	cfg  Config
	deps Dependencies

	// challenge is the most recent attestation Challenge the
	// authorization server provided (see ChallengeSource).
	challenge *latestChallenge

	// trustChainExpiresAt is when the authorization server's Trust
	// Chain expires, for a Client NewFromDiscovery built from
	// DiscoverViaFederation's metadata; zero otherwise. See
	// checkTrustChain.
	trustChainExpiresAt time.Time

	// issuerEntityKeys are the authorization server's federation entity
	// keys, for a Client NewFromDiscovery built from
	// DiscoverViaFederation's metadata; nil otherwise. None of them is
	// accepted as a protocol key: see refuseEntityKeys.
	issuerEntityKeys []crypto.PublicKey
}

// New validates cfg and deps and returns a Client. Construction fails
// unless every configuration value and dependency cfg requires — for
// its Profile, the flows its Endpoints enable, its ClientAuthMethod and
// SenderConstrain, and its Assurance level — is present and valid.
//
// New copies cfg before validating it, its slices included
// (TrustedIDTokenAudiences and Federation.AuthorityHints), and the
// Client keeps only that copy, so changing cfg or the contents of its
// slices afterwards, even while the Client is in use, changes neither
// the ID token audiences it trusts nor the authority_hints it publishes.
//
// New also resolves each key of the client's own cfg calls for — the
// client authentication, attestation PoP, DPoP, request object, CIBA
// request and federation signing keys from deps.Keys, and the ID token
// and UserInfo decryption keys from deps.Decryption — so a missing
// purpose or a key that doesn't suit the configured algorithm fails
// here rather than at the first request needing it. A KeyManager or
// Decrypter backed by a remote KMS is asked over the network: New
// allows that 10 seconds.
func New(cfg Config, deps Dependencies) (*Client, error) {
	// Copied before anything reads it, so what's validated is what's kept.
	cfg = cfg.clone()
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if !cfg.ExtensionAlgorithms {
		if path, alg, found := extalg.Find(cfg); found {
			return nil, extalg.Refused("client", "Config."+path, "Config.ExtensionAlgorithms", alg)
		}
	}
	// ML-DSA-65 and ML-DSA-87 sign this client's assertions and request
	// objects, and the ID tokens it accepts, only.
	if path, alg, found := extalg.FindRestricted(cfg, "Algorithms.ClientAuthentication", "Algorithms.RequestObject", "Algorithms.IDToken", "Algorithms.IDTokenAlgorithms"); found {
		return nil, extalg.RestrictedRefused("client", "Config."+path, alg)
	}
	if err := checkAlgorithmsAvailable(cfg.Algorithms); err != nil {
		return nil, err
	}
	if err := validateDependencies(cfg, deps); err != nil {
		return nil, err
	}
	if err := checkOwnKeys(cfg, deps); err != nil {
		return nil, err
	}
	deps.HTTP = nofollow.Client(deps.HTTP)
	if deps.DPoPNonceCache == nil {
		// RFC 9449 §8.2: the client "MUST use the new nonce value
		// supplied for the next token request".
		deps.DPoPNonceCache = NewInMemoryDPoPNonceCache()
	}
	return &Client{cfg: cfg, deps: deps, challenge: &latestChallenge{}}, nil
}

// NewFromDiscovery is New, with cfg completed and cross-checked from
// discovered:
//
//  1. cfg.Issuer, if zero, is set to discovered.Issuer(); if set, it
//     must equal it. A client pairing one issuer's metadata with another
//     issuer's identifier would send its requests to one server while
//     validating tokens as if from the other — easy to do by accident in
//     a relying party talking to several issuers.
//  2. cfg.Endpoints, if entirely zero, is set to discovered.Endpoints —
//     without the authorization and pushed authorization request
//     endpoints when cfg.RedirectURI is empty, since a client with no
//     redirect URI (one using only CIBA or client credentials) never
//     uses the redirect-based flow, and without the backchannel
//     authentication endpoint unless cfg sets
//     Algorithms.BackchannelAuthenticationRequest or
//     Limits.BackchannelAuthenticationRequestLifetime, the settings only
//     a CIBA client has a use for (New requires both once that endpoint
//     is set, so a code-flow or client credentials client would
//     otherwise be unbuildable against a server that also offers CIBA).
//     A client that does mutual TLS gets the server's
//     mtls_endpoint_aliases (RFC 8705 §5) where it does,
//     via discovered.MTLSEndpointAliases.ApplyForConfig: every endpoint
//     when it authenticates with its certificate or sets
//     cfg.UseMTLSEndpointAliases, the token-bound ones when its tokens
//     are only bound to its certificate. Set Endpoints yourself instead
//     when you need to adjust it first, and it's left as given — call
//     ApplyForConfig after setting it to keep the aliases.
//  3. It checks that the issuer advertises support for every algorithm
//     cfg declares (discovered.SupportsAlgorithms), turning a
//     declared-but-unadvertised algorithm into a startup error rather
//     than a signature or JWE failure at first use.
//  4. It sets cfg.AuthorizationResponseIssPolicy to
//     RequireAuthorizationResponseIss when
//     discovered.AuthorizationResponseIssSupported is — RFC 9207 §2.4
//     MUST-rejects a callback missing "iss" once the issuer is known to
//     always send one. It only ever raises the enforcement bar, never
//     lowers a value the caller explicitly set; plain New still requires
//     the caller to set this field, since there is no default.
//  5. cfg.Algorithms.IDToken, if zero for a client that can receive ID
//     tokens, is set to the issuer's ID token signing algorithm when it
//     advertises exactly one this client could accept: one this module
//     supports, and within FAPI 2.0 unless cfg.ExtensionAlgorithms is
//     set. When it advertises several, the one it uses for this client
//     is a matter of the client's registration, so it's left zero and
//     New asks for it.
//  6. For metadata DiscoverViaFederation resolved, the Client refuses
//     anything the issuer signed with one of its federation entity keys
//     (the Trust Chain's keys for it, and its Entity Configuration's
//     own "jwks"): an ID token, a JARM response, a signed UserInfo
//     response, or a JWS given to VerifyIssuerJWS. Entity keys vouch
//     for the issuer's Entity Configuration, its protocol keys
//     included, and are never protocol keys themselves, so a key
//     Dependencies.IssuerKeys returns that is also an entity key isn't
//     tried, and a JWS only such a key matches fails with
//     ErrorInvalidResponse.
//
// A DiscoveredMetadata assembled by hand (Issuer() zero) skips step 1:
// cfg.Issuer must then be set, exactly as for New.
func NewFromDiscovery(discovered DiscoveredMetadata, cfg Config, deps Dependencies) (*Client, error) {
	if iss := discovered.Issuer(); !iss.IsZero() {
		switch {
		case cfg.Issuer.IsZero():
			cfg.Issuer = iss
		case cfg.Issuer.String() != iss.String():
			return nil, fmt.Errorf("client: Config.Issuer %q doesn't match the discovered issuer %q", cfg.Issuer.String(), iss.String())
		}
	}
	if cfg.Endpoints.isZero() {
		cfg.Endpoints = discoveredEndpoints(discovered, cfg)
	}
	if cfg.Algorithms.IDToken == 0 && idTokensPossible(cfg) {
		if accepted := acceptableAlgorithms(discovered.IDTokenAlgorithms, cfg.ExtensionAlgorithms); len(accepted) == 1 {
			cfg.Algorithms.IDToken = accepted[0]
		}
	}
	if err := discovered.SupportsAlgorithms(cfg.Algorithms); err != nil {
		return nil, err
	}
	if discovered.AuthorizationResponseIssSupported {
		cfg.AuthorizationResponseIssPolicy = RequireAuthorizationResponseIss
	}
	c, err := New(cfg, deps)
	if err != nil {
		return nil, err
	}
	if resolved, ok := discovered.ResolvedEntity(); ok {
		c.trustChainExpiresAt = resolved.ExpiresAt
		c.issuerEntityKeys = federationEntityKeys(resolved)
	}
	return c, nil
}

// discoveredEndpoints is NewFromDiscovery's step 2: discovered's
// endpoints, less the ones cfg shows it has no use for, with the mTLS
// aliases applied. The unused endpoints are cleared again after
// ApplyForConfig, which would otherwise put an alias back in their place.
func discoveredEndpoints(discovered DiscoveredMetadata, cfg Config) Endpoints {
	cfg.Endpoints = discovered.Endpoints
	discovered.MTLSEndpointAliases.ApplyForConfig(&cfg)
	if cfg.RedirectURI == "" {
		cfg.Endpoints.Authorization, cfg.Endpoints.PushedAuthorizationRequest = fapi.URL{}, fapi.URL{}
	}
	if !wantsCIBA(cfg) {
		cfg.Endpoints.BackchannelAuthentication = fapi.URL{}
	}
	return cfg.Endpoints
}

// wantsCIBA reports whether cfg sets either of the two settings only a
// CIBA client has a use for, both of which New requires once
// Endpoints.BackchannelAuthentication is set. Either one is enough, so a
// caller who set one and forgot the other gets New's error naming the
// missing one rather than a client silently built without CIBA.
func wantsCIBA(cfg Config) bool {
	return cfg.Algorithms.BackchannelAuthenticationRequest != 0 || cfg.Limits.BackchannelAuthenticationRequestLifetime != 0
}

// validateConfig checks cfg as a whole. Each thematic group of checks
// is split into its own function purely to keep this dispatcher's own
// cognitive complexity manageable — the checks, their order and their
// error messages are unchanged.
func validateConfig(cfg Config) error {
	// Authorization and PushedAuthorizationRequest declare browser-flow
	// support as one coherent capability — required together, not
	// independently optional, mirroring the
	// IDTokenKeyManagement/IDTokenContentEncryption pairing below. A
	// CIBA-only client (Endpoints.BackchannelAuthentication set
	// instead) has no browser flow at all, so leaving both zero is
	// valid — and so is a client_credentials-only client with neither
	// the browser flow nor CIBA configured (RequestClientCredentialsToken
	// needs nothing beyond Endpoints.Token, already required above), so
	// unlike an earlier version of this check, there is no longer a
	// blanket "at least one flow must be configured" requirement here.
	authorizationFlowConfigured := !cfg.Endpoints.Authorization.IsZero()
	parConfigured := !cfg.Endpoints.PushedAuthorizationRequest.IsZero()
	cibaConfigured := !cfg.Endpoints.BackchannelAuthentication.IsZero()

	if err := validateRequiredConfig(cfg); err != nil {
		return err
	}
	if err := validateProductionURLs(cfg); err != nil {
		return err
	}
	if authorizationFlowConfigured != parConfigured {
		return fmt.Errorf("client: Config.Endpoints.Authorization and Config.Endpoints.PushedAuthorizationRequest must both be set, or both left zero")
	}
	// RedirectURI only means anything to the browser flow — BeginAuthorization
	// is the only place this module ever sends it.
	if authorizationFlowConfigured && cfg.RedirectURI == "" {
		return fmt.Errorf("client: Config.RedirectURI is required when Config.Endpoints.Authorization is set")
	}
	if err := validateRedirectURI(cfg); err != nil {
		return err
	}
	if err := validateEnumFields(cfg); err != nil {
		return err
	}
	if err := validateAuthMethodAlgorithms(cfg); err != nil {
		return err
	}
	// Only the browser flow and CIBA can ever return an ID token —
	// RequestClientCredentialsToken never does (RFC 6749 §4.4 has no end
	// user), so a client_credentials-only config has no use for this
	// algorithm at all and shouldn't be forced to set one.
	if idTokensPossible(cfg) && !cfg.Algorithms.IDToken.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.IDToken is required when Config.Endpoints.Authorization or Config.Endpoints.BackchannelAuthentication is set, unless Config.OAuthOnly is set")
	}
	if err := validateAcceptedAlgorithms(cfg.Algorithms); err != nil {
		return err
	}
	if cfg.OAuthOnly && (cfg.Algorithms.IDTokenKeyManagement != 0 || cfg.Algorithms.IDTokenContentEncryption != 0) {
		return fmt.Errorf("client: Config.Algorithms.IDTokenKeyManagement and Config.Algorithms.IDTokenContentEncryption must not be set when Config.OAuthOnly is set")
	}
	if err := validateIDTokenEncryptionFields(cfg); err != nil {
		return err
	}
	if err := validateUserInfoConfig(cfg); err != nil {
		return err
	}
	if err := validateClientLimits(cfg); err != nil {
		return err
	}
	if err := validateMessageSigningProfile(cfg); err != nil {
		return err
	}
	if err := validateCIBAConfig(cfg, cibaConfigured); err != nil {
		return err
	}
	return validateFederationConfig(cfg)
}

func validateRequiredConfig(cfg Config) error {
	if cfg.Issuer.IsZero() {
		return fmt.Errorf("client: Config.Issuer is required")
	}
	if err := checkIssuerHasNoQuery("Config", cfg.Issuer); err != nil {
		return err
	}
	if cfg.ClientID == "" {
		return fmt.Errorf("client: Config.ClientID is required")
	}
	if cfg.Endpoints.Token.IsZero() {
		return fmt.Errorf("client: Config.Endpoints.Token is required")
	}
	if cfg.Assurance != AssuranceDevelopment && cfg.Assurance != AssuranceProduction {
		return fmt.Errorf("client: Config.Assurance is invalid")
	}
	return nil
}

// checkIssuerHasNoQuery refuses an issuer with a query, which RFC 8414
// §2 rules out: fapi.ParseIssuerURL refuses one, but
// fapi.ParseEndpointURL doesn't. cfg names the struct the issuer is in
// (Config or PublicClientConfig).
func checkIssuerHasNoQuery(cfg string, issuer fapi.URL) error {
	if u := issuer.URL(); u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("client: %s.Issuer must not contain a query (RFC 8414 §2): parse it with fapi.ParseIssuerURL", cfg)
	}
	return nil
}

// validateProductionURLs refuses, under AssuranceProduction, an issuer
// or endpoint parsed with fapi.AllowLoopbackHTTP, or on a loopback
// host: see checkProductionURL. RedirectURI is not checked: a native
// app's loopback redirect (RFC 8252 §7.3) is http by definition and
// legitimate in production.
func validateProductionURLs(cfg Config) error {
	urls := []struct {
		name string
		u    fapi.URL
	}{
		{"Config.Issuer", cfg.Issuer},
		{"Config.Endpoints.Authorization", cfg.Endpoints.Authorization},
		{"Config.Endpoints.Token", cfg.Endpoints.Token},
		{"Config.Endpoints.PushedAuthorizationRequest", cfg.Endpoints.PushedAuthorizationRequest},
		{"Config.Endpoints.UserInfo", cfg.Endpoints.UserInfo},
		{"Config.Endpoints.BackchannelAuthentication", cfg.Endpoints.BackchannelAuthentication},
		{"Config.Endpoints.Revocation", cfg.Endpoints.Revocation},
	}
	for _, e := range urls {
		if err := checkProductionURL(cfg.Assurance, e.name, e.u.URL()); err != nil {
			return err
		}
	}
	return nil
}

// checkProductionURL is AssuranceProduction's rule for the issuer and
// an endpoint: checkProductionScheme's, then checkProductionHost's.
func checkProductionURL(assurance AssuranceLevel, name string, u url.URL) error {
	if err := checkProductionScheme(assurance, name, u); err != nil {
		return err
	}
	return checkProductionHost(assurance, name, u)
}

// checkProductionHost refuses, under AssuranceProduction, a URL on a
// loopback host (isLoopbackHost). Production requires Dependencies.HTTP
// to be fapihttp.NewClient's client with no loopback exception
// (checkHTTPHardening), whose dialer refuses every loopback address, so
// a client configured with one would fail at its first request there
// instead of here. The issuer and the authorization endpoint aren't
// dialed by that client, but name the authorization server its other
// endpoints belong to, and are held to the same rule. name identifies
// the URL in the error. An unset URL has no host and passes.
func checkProductionHost(assurance AssuranceLevel, name string, u url.URL) error {
	if assurance == AssuranceProduction && isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("client: %s's host %q is loopback, which is not permitted under AssuranceProduction: the transport production requires (fapihttp.NewClient's, with no loopback exception) never dials a loopback address; reach the authorization server at another address, listing a private one in fapihttp.TransportConfig.AllowedPrivateHosts", name, u.Hostname())
	}
	return nil
}

// isLoopbackHost reports whether hostname, a URL's Hostname(), names
// the loopback interface: "localhost" or a name under ".localhost",
// with a trailing dot or without, or a loopback IP literal (in
// 127.0.0.0/8, or ::1), IPv4-mapped or with an IPv6 zone included.
// Every name under ".localhost" counts: RFC 6761 §6.3 reserves them
// for loopback, has name resolution answer them with a loopback
// address and registries never delegate them, and fapihttp's loopback
// exceptions treat them as loopback hosts too.
func isLoopbackHost(hostname string) bool {
	name := strings.TrimSuffix(canonical.LowerASCII(hostname), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(hostname)
	return err == nil && addr.IsLoopback()
}

// checkProductionScheme is this client's rule for plain http, which
// fapi.AllowLoopbackHTTP permits only to a loopback host: a development
// convenience, refused under AssuranceProduction, the same rule
// server.New applies to its own issuer and endpoints. name identifies
// the URL in the error. An unset URL has no scheme and passes.
func checkProductionScheme(assurance AssuranceLevel, name string, u url.URL) error {
	if assurance == AssuranceProduction && u.Scheme == "http" {
		return fmt.Errorf("client: %s was parsed with fapi.AllowLoopbackHTTP, which is not permitted under AssuranceProduction", name)
	}
	return nil
}

func validateEnumFields(cfg Config) error {
	if cfg.Profile != ProfileFAPISecurity && cfg.Profile != ProfileFAPISecurityWithMessageSigning {
		return fmt.Errorf("client: Config.Profile is invalid")
	}
	if cfg.PARDPoPBinding != PARDPoPBindingProof && cfg.PARDPoPBinding != PARDPoPBindingJKT {
		return fmt.Errorf("client: Config.PARDPoPBinding is invalid")
	}
	if cfg.PushedRequestEncoding != PushedRequestEncodingProfileDefault && cfg.PushedRequestEncoding != PushedRequestEncodingRequestObject {
		return fmt.Errorf("client: Config.PushedRequestEncoding is invalid")
	}
	if cfg.AuthorizationResponseIssPolicy != RequireAuthorizationResponseIss && cfg.AuthorizationResponseIssPolicy != TolerateAbsentAuthorizationResponseIss {
		return fmt.Errorf("client: Config.AuthorizationResponseIssPolicy is required (RequireAuthorizationResponseIss or TolerateAbsentAuthorizationResponseIss)")
	}
	if cfg.Assurance == AssuranceProduction && cfg.AuthorizationResponseIssPolicy == TolerateAbsentAuthorizationResponseIss {
		// FAPI 2.0 Security Profile §5.3.2.2 item 7 has the
		// authorization server send iss (RFC 9207), and §5.3.3.2 item 5
		// has the client check it: its absence is the mix-up attack's
		// signature, not a server quirk to tolerate.
		return fmt.Errorf("client: Config.AuthorizationResponseIssPolicy TolerateAbsentAuthorizationResponseIss is refused under AssuranceProduction: FAPI 2.0 requires iss in the authorization response (RFC 9207)")
	}
	if cfg.SenderConstrain != storage.SenderConstrainDPoP && cfg.SenderConstrain != storage.SenderConstrainMTLS {
		return fmt.Errorf("client: Config.SenderConstrain is invalid")
	}
	switch cfg.ClientAuthMethod {
	case storage.ClientAuthMethodPrivateKeyJWT, storage.ClientAuthMethodSelfSignedTLSClientAuth,
		storage.ClientAuthMethodTLSClientAuth, storage.ClientAuthMethodTLSClientAuthSANDNS,
		storage.ClientAuthMethodTLSClientAuthSANURI, storage.ClientAuthMethodTLSClientAuthSANIP,
		storage.ClientAuthMethodTLSClientAuthSANEmail, storage.ClientAuthMethodAttestation:
	default:
		return fmt.Errorf("client: Config.ClientAuthMethod is invalid")
	}
	if cfg.BackchannelTokenDeliveryMode != storage.BackchannelTokenDeliveryModePoll &&
		cfg.BackchannelTokenDeliveryMode != storage.BackchannelTokenDeliveryModePing {
		return fmt.Errorf("client: Config.BackchannelTokenDeliveryMode is invalid")
	}
	return nil
}

// validateAuthMethodAlgorithms checks the algorithm(s) each
// ClientAuthMethod/SenderConstrain choice requires — split out of
// validateConfig for the same reason validateEnumFields is.
func validateAuthMethodAlgorithms(cfg Config) error {
	// Algorithms.ClientAuthentication and Limits.ClientAssertionLifetime
	// are required only under ClientAuthMethodPrivateKeyJWT — every
	// other RFC 8705 mTLS method sends no client_assertion at all, so
	// neither a signing algorithm nor an assertion lifetime means
	// anything for them.
	if cfg.ClientAuthMethod == storage.ClientAuthMethodPrivateKeyJWT {
		if !cfg.Algorithms.ClientAuthentication.IsValid() {
			return fmt.Errorf("client: Config.Algorithms.ClientAuthentication is required when Config.ClientAuthMethod is ClientAuthMethodPrivateKeyJWT")
		}
	}
	// Algorithms.ClientAttestationPoP is required only under
	// ClientAuthMethodAttestation — see its own doc comment for why
	// this method needs no accompanying lifetime field the way
	// ClientAuthMethodPrivateKeyJWT does.
	if cfg.ClientAuthMethod == storage.ClientAuthMethodAttestation && !cfg.Algorithms.ClientAttestationPoP.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.ClientAttestationPoP is required when Config.ClientAuthMethod is ClientAuthMethodAttestation")
	}
	// Algorithms.DPoP is required only under SenderConstrainDPoP (the
	// default) — an mTLS-sender-constrained client never builds a DPoP
	// proof at all, so it never needs a DPoP signing algorithm.
	if !cfg.CallbackBinding.IsValid() {
		return fmt.Errorf("client: Config.CallbackBinding %d is not a CallbackBinding", cfg.CallbackBinding)
	}
	if cfg.SenderConstrain == storage.SenderConstrainDPoP && !cfg.Algorithms.DPoP.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.DPoP is required when Config.SenderConstrain is SenderConstrainDPoP")
	}
	return nil
}

// validateAcceptedAlgorithms checks Algorithms.IDTokenAlgorithms and
// JARMAlgorithms: each, when set, lists only algorithms this module
// implements, none twice, and among them its single counterpart
// (IDToken, JARM), the algorithm this client is registered with.
func validateAcceptedAlgorithms(algs Algorithms) error {
	for _, f := range []struct {
		field, single string
		configured    fapi.SignatureAlgorithm
		accepted      []fapi.SignatureAlgorithm
	}{
		{"Config.Algorithms.IDTokenAlgorithms", "Config.Algorithms.IDToken", algs.IDToken, algs.IDTokenAlgorithms},
		{"Config.Algorithms.JARMAlgorithms", "Config.Algorithms.JARM", algs.JARM, algs.JARMAlgorithms},
	} {
		if len(f.accepted) == 0 {
			continue
		}
		for i, a := range f.accepted {
			if !a.IsValid() {
				return fmt.Errorf("client: %s[%d] is not a signature algorithm", f.field, i)
			}
			if slices.Index(f.accepted, a) < i {
				return fmt.Errorf("client: %s lists %v twice", f.field, a)
			}
		}
		if !slices.Contains(f.accepted, f.configured) {
			return fmt.Errorf("client: %s must be one of %s %v", f.single, f.field, f.accepted)
		}
	}
	return nil
}

// validateIDTokenEncryptionFields checks that
// IDTokenKeyManagement/IDTokenContentEncryption declare encrypted ID
// token support as one coherent capability — required together, not
// independently optional, so a config can't end up in a state that
// only half-describes what to expect. Split out of validateConfig for
// the same reason validateEnumFields is.
func validateIDTokenEncryptionFields(cfg Config) error {
	keyManagementSet := cfg.Algorithms.IDTokenKeyManagement != 0
	contentEncryptionSet := cfg.Algorithms.IDTokenContentEncryption != 0
	if keyManagementSet != contentEncryptionSet {
		return fmt.Errorf("client: Config.Algorithms.IDTokenKeyManagement and Config.Algorithms.IDTokenContentEncryption must both be set, or both left zero")
	}
	if !keyManagementSet {
		return nil
	}
	if !cfg.Algorithms.IDTokenKeyManagement.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.IDTokenKeyManagement is invalid")
	}
	if !cfg.Algorithms.IDTokenContentEncryption.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.IDTokenContentEncryption is invalid")
	}
	return nil
}

// validateUserInfoConfig mirrors validateIDTokenEncryptionFields for
// the UserInfo encryption pair, plus the endpoint check that pair (or
// a plain Algorithms.UserInfo) implies.
func validateUserInfoConfig(cfg Config) error {
	// UserInfoKeyManagement/UserInfoContentEncryption mirror
	// IDTokenKeyManagement/IDTokenContentEncryption's own coherent-pair
	// requirement, for the same reason.
	userInfoKeyManagementSet := cfg.Algorithms.UserInfoKeyManagement != 0
	userInfoContentEncryptionSet := cfg.Algorithms.UserInfoContentEncryption != 0
	if userInfoKeyManagementSet != userInfoContentEncryptionSet {
		return fmt.Errorf("client: Config.Algorithms.UserInfoKeyManagement and Config.Algorithms.UserInfoContentEncryption must both be set, or both left zero")
	}
	if userInfoKeyManagementSet {
		if !cfg.Algorithms.UserInfoKeyManagement.IsValid() {
			return fmt.Errorf("client: Config.Algorithms.UserInfoKeyManagement is invalid")
		}
		if !cfg.Algorithms.UserInfoContentEncryption.IsValid() {
			return fmt.Errorf("client: Config.Algorithms.UserInfoContentEncryption is invalid")
		}
	}
	// A UserInfo algorithm only ever matters to FetchUserInfo/VerifyIssuerJWS,
	// both of which need Endpoints.UserInfo — catching a declared
	// algorithm with no endpoint here, rather than at the first
	// FetchUserInfo call, turns a first-user-login failure into a
	// startup one. Unlike ClientAuthentication/DPoP/IDToken above, this
	// checks the declared-vs-configured direction rather than
	// endpoint-vs-required, since Algorithms.UserInfo has no other
	// field whose presence already implies it.
	if cfg.AllowUnsignedUserInfo && cfg.Algorithms.UserInfo == 0 {
		return fmt.Errorf("client: Config.AllowUnsignedUserInfo is set without Config.Algorithms.UserInfo, where a plain JSON UserInfo response is the only kind accepted anyway")
	}
	if (cfg.Algorithms.UserInfo != 0 || userInfoKeyManagementSet) && cfg.Endpoints.UserInfo.IsZero() {
		return fmt.Errorf("client: Config.Endpoints.UserInfo is required when Config.Algorithms.UserInfo or Config.Algorithms.UserInfoKeyManagement is set")
	}
	return nil
}

func validateClientLimits(cfg Config) error {
	if cfg.ClientAuthMethod == storage.ClientAuthMethodPrivateKeyJWT && cfg.Limits.ClientAssertionLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.ClientAssertionLifetime must be positive when Config.ClientAuthMethod is ClientAuthMethodPrivateKeyJWT")
	}
	if cfg.Limits.SessionLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.SessionLifetime must be positive")
	}
	if idTokensPossible(cfg) && cfg.Limits.MaxIDTokenLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.MaxIDTokenLifetime must be positive when Config.Endpoints.Authorization or Config.Endpoints.BackchannelAuthentication is set, unless Config.OAuthOnly is set")
	}
	if err := negativeClockSkewError("Config.Limits", cfg.Limits.MaxClockSkew); err != nil {
		return err
	}
	if cfg.Limits.HTTPTimeout <= 0 {
		return fmt.Errorf("client: Config.Limits.HTTPTimeout must be positive")
	}
	if cfg.Limits.MaxHTTPResponseBytes <= 0 {
		return fmt.Errorf("client: Config.Limits.MaxHTTPResponseBytes must be positive")
	}
	if cfg.Limits.MaxJOSECompactBytes <= 0 {
		return fmt.Errorf("client: Config.Limits.MaxJOSECompactBytes must be positive")
	}
	if _, err := jose.RSAModulusFloor(cfg.Limits.MinRSAModulusBits); err != nil {
		return fmt.Errorf("client: Config.Limits.MinRSAModulusBits %w", err)
	}
	if cfg.Assurance == AssuranceProduction {
		return errors.Join(productionLimitErrors(cfg.Limits)...)
	}
	return nil
}

// The bounds AssuranceProduction holds Limits to.
const (
	// FAPI 2.0 Security Profile §5.3.2.1 item 13's window, as server.New
	// and resource.NewVerifier require: it's this client's tolerance for
	// a server's iat and nbf, and how long past exp it still accepts an
	// ID token or JARM response.
	productionMinClockSkew = 10 * time.Second
	productionMaxClockSkew = 60 * time.Second
	// How long a user has to sign in and consent, as
	// server.Limits.InteractionLifetime is bounded.
	productionMaxSessionLifetime = time.Hour
	// A client assertion is used once, straight away.
	productionMaxClientAssertionLifetime = 5 * time.Minute
	// No spec bounds an ID token's lifetime, and widely used OpenID
	// Providers issue them for an hour, some for 10 hours by default: a
	// day refuses none of those, while refusing the "valid for a year"
	// misconfiguration that would let a stale ID token be accepted.
	productionMaxIDTokenLifetime = 24 * time.Hour
	// JARM §2.1: "a maximum JWT lifetime of 10 minutes is RECOMMENDED".
	// A server issuing exactly that still passes, since MaxClockSkew is
	// allowed on top.
	productionMaxJARMResponseLifetime = 10 * time.Minute
)

// productionLimitErrors checks l against AssuranceProduction's bounds,
// reporting every one exceeded.
func productionLimitErrors(l Limits) []error {
	var errs []error
	if err := productionClockSkewError("Config.Limits", l.MaxClockSkew); err != nil {
		errs = append(errs, err)
	}
	for _, bound := range []struct {
		name         string
		value, limit time.Duration
	}{
		{"SessionLifetime", l.SessionLifetime, productionMaxSessionLifetime},
		{"ClientAssertionLifetime", l.ClientAssertionLifetime, productionMaxClientAssertionLifetime},
		{"MaxIDTokenLifetime", l.MaxIDTokenLifetime, productionMaxIDTokenLifetime},
		{"MaxJARMResponseLifetime", l.MaxJARMResponseLifetime, productionMaxJARMResponseLifetime},
	} {
		if bound.value > bound.limit {
			errs = append(errs, fmt.Errorf("client: Config.Limits.%s must be at most %v under AssuranceProduction", bound.name, bound.limit))
		}
	}
	return errs
}

// negativeClockSkewError is Limits.MaxClockSkew's rule at every
// assurance level, and productionClockSkewError AssuranceProduction's
// bound on it: each nil when skew keeps to it. limits names the Limits
// in the error (Config.Limits or PublicClientConfig.Limits).
func negativeClockSkewError(limits string, skew time.Duration) error {
	if skew < 0 {
		return fmt.Errorf("client: %s.MaxClockSkew must not be negative", limits)
	}
	return nil
}

func productionClockSkewError(limits string, skew time.Duration) error {
	if skew < productionMinClockSkew || skew > productionMaxClockSkew {
		return fmt.Errorf("client: %s.MaxClockSkew must be between %v and %v under AssuranceProduction (FAPI 2.0 §5.3.2.1)", limits, productionMinClockSkew, productionMaxClockSkew)
	}
	return nil
}

func validateMessageSigningProfile(cfg Config) error {
	if cfg.Profile != ProfileFAPISecurityWithMessageSigning {
		return validateRequestObjectEncoding(cfg)
	}
	if !cfg.Algorithms.RequestObject.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.RequestObject is required under ProfileFAPISecurityWithMessageSigning")
	}
	if !cfg.Algorithms.JARM.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.JARM is required under ProfileFAPISecurityWithMessageSigning")
	}
	if cfg.Limits.RequestObjectLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.RequestObjectLifetime must be positive under ProfileFAPISecurityWithMessageSigning")
	}
	if cfg.Limits.RequestObjectLifetime > maxRequestObjectLifetime {
		return fmt.Errorf("client: Config.Limits.RequestObjectLifetime must be at most 60 minutes (FAPI 2.0 Message Signing §5.3.2 item 4)")
	}
	if cfg.Limits.MaxJARMResponseLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.MaxJARMResponseLifetime must be positive under ProfileFAPISecurityWithMessageSigning")
	}
	return nil
}

// maxRequestObjectLifetime is FAPI 2.0 Message Signing §5.3.2 item 4's
// bound: a client "shall send an exp claim in the request object that
// has a lifetime of no longer than 60 minutes". A server following
// §5.3.1 item 4 refuses a longer one.
const maxRequestObjectLifetime = 60 * time.Minute

// validateRequestObjectEncoding checks the fields
// PushedRequestEncodingRequestObject needs under ProfileFAPISecurity —
// the request-object half of validateMessageSigningProfile's checks,
// without JARM's.
func validateRequestObjectEncoding(cfg Config) error {
	if cfg.PushedRequestEncoding != PushedRequestEncodingRequestObject {
		return nil
	}
	if !cfg.Algorithms.RequestObject.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.RequestObject is required under PushedRequestEncodingRequestObject")
	}
	if cfg.Limits.RequestObjectLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.RequestObjectLifetime must be positive under PushedRequestEncodingRequestObject")
	}
	if cfg.Limits.RequestObjectLifetime > maxRequestObjectLifetime {
		return fmt.Errorf("client: Config.Limits.RequestObjectLifetime must be at most 60 minutes (FAPI 2.0 Message Signing §5.3.2 item 4)")
	}
	return nil
}

func validateCIBAConfig(cfg Config, cibaConfigured bool) error {
	if !cibaConfigured {
		return nil
	}
	if !cfg.Algorithms.BackchannelAuthenticationRequest.IsValid() {
		return fmt.Errorf("client: Config.Algorithms.BackchannelAuthenticationRequest is required when Config.Endpoints.BackchannelAuthentication is set")
	}
	if cfg.Limits.BackchannelAuthenticationRequestLifetime <= 0 {
		return fmt.Errorf("client: Config.Limits.BackchannelAuthenticationRequestLifetime must be positive when Config.Endpoints.BackchannelAuthentication is set")
	}
	// FAPI-CIBA §5.2.3 applies FAPI 1.0 Advanced §5.2.3's client rules
	// to the signed authentication request, among them item 13: an exp
	// "no longer than 60 minutes after the nbf claim" — the same bound
	// maxRequestObjectLifetime puts on PAR's request object.
	if cfg.Limits.BackchannelAuthenticationRequestLifetime > maxRequestObjectLifetime {
		return fmt.Errorf("client: Config.Limits.BackchannelAuthenticationRequestLifetime must be at most 60 minutes (FAPI-CIBA §5.2.3, FAPI 1.0 Advanced §5.2.3)")
	}
	return nil
}

func validateFederationConfig(cfg Config) error {
	if cfg.Federation.EntityID == "" {
		return nil
	}
	if err := federation.ValidEntityID(cfg.Federation.EntityID); err != nil {
		return fmt.Errorf("client: Config.Federation.EntityID: %w", err)
	}
	// OpenID Federation 1.0 §12.1: under Automatic Registration "the RP
	// employs its Entity Identifier as the Client ID", which is how the
	// OP finds the RP's Entity Configuration.
	if cfg.Federation.EntityID != string(cfg.ClientID) {
		return fmt.Errorf("client: Config.Federation.EntityID %q must equal Config.ClientID %q (OpenID Federation 1.0 §12.1)", cfg.Federation.EntityID, cfg.ClientID)
	}
	if cfg.Federation.Lifetime <= 0 {
		return fmt.Errorf("client: Config.Federation.Lifetime must be positive when Config.Federation.EntityID is set")
	}
	if !cfg.Federation.Algorithm.IsValid() {
		return fmt.Errorf("client: Config.Federation.Algorithm is required when Config.Federation.EntityID is set")
	}
	return nil
}

func validateDependencies(cfg Config, deps Dependencies) error {
	// A typed nil (a nil *memstore.SessionStore, say) isn't == nil, so it
	// would pass every check below and fail only on first use.
	if found, ok := depcheck.FindTypedNil(deps); ok {
		return fmt.Errorf("client: %s is a nil %s", found.Name, found.Type)
	}
	if err := validateSessionsDependency(cfg, deps); err != nil {
		return err
	}
	if err := validateKeysDependency(cfg, deps); err != nil {
		return err
	}
	if err := validateIssuerKeysDependency(cfg, deps); err != nil {
		return err
	}
	if deps.HTTP == nil {
		return fmt.Errorf("client: Dependencies.HTTP is required")
	}
	if deps.Clock == nil {
		return fmt.Errorf("client: Dependencies.Clock is required")
	}
	if deps.Random == nil {
		return fmt.Errorf("client: Dependencies.Random is required")
	}
	if err := validateConfigDrivenDependencies(cfg, deps); err != nil {
		return err
	}
	if cfg.Assurance == AssuranceProduction {
		return validateProductionDependencies(cfg, deps)
	}
	return nil
}

// validateProductionDependencies applies AssuranceProduction's checks to
// deps: the sessions store's capabilities, under
// CallbackBindingDeviceLocalStore that the client is a native app and the
// store, if any, isn't shared, crypto/rand as the random
// source, the custody of the keys deps.Keys and deps.Decryption hold, the
// issuer key source's hardening, and deps.HTTP's. It reports every one that falls
// short, joined (errors.Join), rather than only the first, so a
// deployment moving to production sees the whole list in one restart.
func validateProductionDependencies(cfg Config, deps Dependencies) error {
	var errs []error
	if deps.Sessions != nil {
		errs = append(errs, checkStoreAssurance("Dependencies.Sessions", deps.Sessions))
	}
	errs = append(errs, checkDeviceLocalSessions(cfg, deps.Sessions))
	errs = append(errs, checkRandom("Dependencies", deps.Random), checkClock("Dependencies", "Config.Limits", deps.Clock, cfg.Limits.MaxClockSkew))
	if deps.Keys != nil {
		errs = append(errs, checkKeyCustody("Dependencies.Keys", deps.Keys))
	}
	if deps.Decryption != nil {
		errs = append(errs, checkKeyCustody("Dependencies.Decryption", deps.Decryption))
	}
	if deps.IssuerKeys != nil {
		errs = append(errs, checkKeySourceAssurance("Dependencies.IssuerKeys", deps.IssuerKeys))
	}
	errs = append(errs, checkHTTPHardening("Dependencies", deps.HTTP), checkMTLSCertificate(cfg, deps.HTTP))
	return errors.Join(errs...)
}

// validateSessionsDependency checks deps.Sessions. It is only ever
// touched by the browser flow (Create in BeginAuthorization, Consume in
// HandleAuthorizationResponse) — CIBA correlates its own poll/ping state
// through BackchannelAuthenticationSession instead, and
// RequestClientCredentialsToken has no session concept at all, so
// neither needs this dependency wired up.
func validateSessionsDependency(cfg Config, deps Dependencies) error {
	if !cfg.Endpoints.Authorization.IsZero() && deps.Sessions == nil {
		return fmt.Errorf("client: Dependencies.Sessions is required when Config.Endpoints.Authorization is set")
	}
	return nil
}

// validateKeysDependency checks deps.Keys is set when cfg has this
// client sign anything.
func validateKeysDependency(cfg Config, deps Dependencies) error {
	if deps.Keys == nil && keysNeeded(cfg) {
		return fmt.Errorf("client: Dependencies.Keys is required (it may be left nil only when this client signs nothing: certificate-based client authentication, mTLS-bound tokens, no request objects, no CIBA and no federation)")
	}
	return nil
}

// keysNeeded reports whether cfg has this client sign anything with
// Dependencies.Keys — see Dependencies.Keys.
func keysNeeded(cfg Config) bool {
	return cfg.ClientAuthMethod == storage.ClientAuthMethodPrivateKeyJWT ||
		cfg.ClientAuthMethod == storage.ClientAuthMethodAttestation ||
		cfg.SenderConstrain == storage.SenderConstrainDPoP ||
		cfg.Profile == ProfileFAPISecurityWithMessageSigning ||
		cfg.PushedRequestEncoding == PushedRequestEncodingRequestObject ||
		!cfg.Endpoints.BackchannelAuthentication.IsZero() ||
		cfg.Federation.EntityID != ""
}

// validateIssuerKeysDependency checks deps.IssuerKeys.
func validateIssuerKeysDependency(cfg Config, deps Dependencies) error {
	if deps.IssuerKeys == nil && issuerKeysNeeded(cfg) {
		return fmt.Errorf("client: Dependencies.IssuerKeys is required (it may be left nil only when Config.OAuthOnly is set and neither a JARM response nor a signed UserInfo response is verified)")
	}
	return checkIssuerKeysBinding(cfg, deps.IssuerKeys)
}

// checkIssuerKeysBinding refuses an issuer key source bound (see
// keys.IssuerBound) to an issuer other than cfg.Issuer: it would refuse
// every lookup this client makes, so nothing the issuer signs could
// ever verify. Issuers are compared exactly, as a response's "iss" is.
// An unbound source, or one not implementing keys.IssuerBound, passes.
func checkIssuerKeysBinding(cfg Config, src keys.IssuerKeySource) error {
	bound, ok := src.(keys.IssuerBound)
	if !ok {
		return nil
	}
	if iss := bound.BoundIssuer(); iss != "" && iss != cfg.Issuer.String() {
		return fmt.Errorf("client: Dependencies.IssuerKeys is bound to issuer %q, not Config.Issuer %q", iss, cfg.Issuer.String())
	}
	return nil
}

// validateConfigDrivenDependencies checks the dependencies only some
// Config settings require — split out of validateDependencies purely to
// keep that function's own cognitive complexity manageable.
func validateConfigDrivenDependencies(cfg Config, deps Dependencies) error {
	if cfg.Algorithms.IDTokenKeyManagement != 0 && deps.Decryption == nil {
		return fmt.Errorf("client: Dependencies.Decryption is required when Config.Algorithms.IDTokenKeyManagement is set")
	}
	if cfg.Algorithms.UserInfoKeyManagement != 0 && deps.Decryption == nil {
		return fmt.Errorf("client: Dependencies.Decryption is required when Config.Algorithms.UserInfoKeyManagement is set")
	}
	if cfg.ClientAuthMethod == storage.ClientAuthMethodAttestation && deps.Attestation == nil {
		return fmt.Errorf("client: Dependencies.Attestation is required when Config.ClientAuthMethod is ClientAuthMethodAttestation")
	}
	return nil
}

// issuerKeysNeeded reports whether cfg verifies anything the
// authorization server signs — see Config.OAuthOnly for when it
// doesn't.
func issuerKeysNeeded(cfg Config) bool {
	return !cfg.OAuthOnly || cfg.Profile == ProfileFAPISecurityWithMessageSigning || cfg.Algorithms.UserInfo != 0
}

// checkScope refuses a Scope element that isn't one scope-token
// (checkScopeTokens), and "openid" in an OAuthOnly client's requested
// scope — see Config.OAuthOnly.
func (c *Client) checkScope(scope []string) *Error {
	if err := checkScopeTokens(scope); err != nil {
		return err
	}
	if !c.cfg.OAuthOnly {
		return nil
	}
	for _, s := range scope {
		if s == "openid" {
			return newError(ErrorInvalidRequest, `"openid" cannot be requested by an oauth_only client`, nil)
		}
	}
	return nil
}

// authenticatesWithCertificate reports whether method is RFC 8705 §2's
// mutual-TLS client authentication, PKI or self-signed.
func authenticatesWithCertificate(method storage.ClientAuthMethod) bool {
	switch method {
	case storage.ClientAuthMethodSelfSignedTLSClientAuth, storage.ClientAuthMethodTLSClientAuth,
		storage.ClientAuthMethodTLSClientAuthSANDNS, storage.ClientAuthMethodTLSClientAuthSANURI,
		storage.ClientAuthMethodTLSClientAuthSANIP, storage.ClientAuthMethodTLSClientAuthSANEmail:
		return true
	}
	return false
}

// checkDeviceLocalSessions refuses CallbackBindingDeviceLocalStore
// anywhere but a native app: one whose Config.RedirectURI is loopback
// http to an IP literal (RFC 8252 §7.3) or a private-use URI scheme
// (§7.1), and whose sessions store doesn't declare
// CrossInstanceConsistent, which only a store shared between instances
// needs. A web client's https redirect means a server-side store holding
// many user agents' sessions, single-instance or not, where finding a
// session by the callback's state alone brings login CSRF back (RFC 9700
// §4.7). A client with no redirect URI (no authorization code flow, and
// perhaps no sessions store: sessions may be nil) isn't a native app
// either, and is refused too.
func checkDeviceLocalSessions(cfg Config, sessions any) error {
	if cfg.CallbackBinding != CallbackBindingDeviceLocalStore {
		return nil
	}
	if !isNativeAppRedirectURI(cfg.RedirectURI) {
		return fmt.Errorf("client: Config.CallbackBinding CallbackBindingDeviceLocalStore is for a native app, whose redirect URI is loopback http (http://127.0.0.1/… or http://[::1]/…) or a private-use URI scheme, but Config.RedirectURI is neither: a web client binds each callback to its browser with CallbackBindingSessionHandle (client/sessioncookie)")
	}
	if asserter, ok := sessions.(storage.StoreAssurance); ok && asserter.Capabilities().CrossInstanceConsistent {
		return fmt.Errorf("client: Config.CallbackBinding CallbackBindingDeviceLocalStore is for a native app's own on-device sessions store, but Dependencies.Sessions declares CrossInstanceConsistent, which only a store shared between instances needs: use CallbackBindingSessionHandle")
	}
	return nil
}

// isNativeAppRedirectURI reports whether redirectURI is one only a native
// app receives: loopback http to the IP literal 127.0.0.1 or [::1] (RFC
// 8252 §7.3), or a private-use URI scheme (§7.1) — neither http nor
// https. validateRedirectURI has already parsed it.
func isNativeAppRedirectURI(redirectURI string) bool {
	u, err := url.Parse(redirectURI)
	if err != nil || redirectURI == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return false
	case "http":
		return u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	}
	return true
}

// checkScopeTokens refuses a Scope element that isn't one scope-token
// (RFC 6749 §3.3: 1*( %x21 / %x23-5B / %x5D-7E )). Elements are joined
// with spaces on the wire, so one holding a space would send scopes
// this client never sees in Scope: "profile openid" asks for openid
// while every check for "openid" in Scope finds none, and the ID token
// it then requires goes unrequired.
func checkScopeTokens(scope []string) *Error {
	for _, s := range scope {
		if s == "" {
			return newError(ErrorInvalidRequest, "a Scope element is empty", nil)
		}
		if !validation.ScopeToken(s) {
			return newError(ErrorInvalidRequest, fmt.Sprintf("Scope element %q isn't one scope-token (RFC 6749 §3.3): pass each scope as its own element", s), nil)
		}
	}
	return nil
}

// acceptableAlgorithms is algs less any outside FAPI 2.0, unless
// extensions (Config.ExtensionAlgorithms) permits those too.
func acceptableAlgorithms(algs []fapi.SignatureAlgorithm, extensions bool) []fapi.SignatureAlgorithm {
	var out []fapi.SignatureAlgorithm
	for _, a := range algs {
		if extensions || a.InFAPIProfile() {
			out = append(out, a)
		}
	}
	return out
}

// idTokensPossible reports whether cfg can ever receive an ID token:
// only the browser flow and CIBA return one, and never under
// Config.OAuthOnly. Every ID-token-only requirement (Algorithms.IDToken,
// Limits.MaxIDTokenLifetime) is conditioned on it, so none is demanded
// of a client that can't use it.
func idTokensPossible(cfg Config) bool {
	return !cfg.OAuthOnly && (!cfg.Endpoints.Authorization.IsZero() || !cfg.Endpoints.BackchannelAuthentication.IsZero())
}

// validateQueries refuses an Endpoints.Authorization whose query names
// client_id or request_uri, which BeginAuthorization adds after it, and
// a Config.RedirectURI whose query names a parameter an authorization
// response adds (code, state, iss, error, error_description, error_uri,
// response). RFC 6749 §3.1 and §3.1.2 have the query retained and the
// parameters added after it, so either would arrive twice.
func validateQueries(cfg Config) error {
	endpoint := cfg.Endpoints.Authorization.URL()
	if name, found := querystring.FirstReserved(endpoint.RawQuery, "client_id", "request_uri"); found {
		return fmt.Errorf("client: Config.Endpoints.Authorization: its query names %q, which the authorization request adds (RFC 6749 §3.1)", name)
	}
	if u, err := url.Parse(cfg.RedirectURI); err == nil {
		if name, found := querystring.FirstReserved(u.RawQuery, "code", "state", "iss", "error", "error_description", "error_uri", "response"); found {
			return fmt.Errorf("client: Config.RedirectURI: its query names %q, which the authorization response adds (RFC 6749 §3.1.2)", name)
		}
	}
	return nil
}

// validateRedirectURI refuses a Config.RedirectURI no authorization
// server following FAPI 2.0 §5.3.2.2 would accept, so the mistake shows
// at New rather than as an invalid_request from the server's pushed
// authorization endpoint: it must be https, a native app's loopback http
// (RFC 8252 §7.3) or a private-use scheme (§7.1), with no fragment or
// credentials. This client doesn't know whether it's a native app, so
// all three forms pass; under AssuranceProduction a loopback redirect
// must name the IP literal 127.0.0.1 or [::1], not localhost, as RFC
// 8252 §8.3 recommends and a server's native client registration
// requires. validateQueries runs first.
func validateRedirectURI(cfg Config) error {
	if err := validateQueries(cfg); err != nil {
		return err
	}
	if cfg.RedirectURI == "" {
		return nil
	}
	if _, err := fapi.ParseRedirectURL(cfg.RedirectURI, fapi.AllowLoopbackHTTP(), fapi.AllowPrivateUseScheme()); err != nil {
		return fmt.Errorf("client: Config.RedirectURI: %w", err)
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	if u, err := url.Parse(cfg.RedirectURI); err == nil && u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return fmt.Errorf("client: Config.RedirectURI: a loopback redirect URI uses the IP literal 127.0.0.1 or [::1], not a name, under AssuranceProduction (RFC 8252 §8.3)")
	}
	return nil
}

// checkAlgorithmsAvailable checks that this build can sign and verify
// every algorithm algs names (jose.CheckAlgorithmAvailable): a build on
// the FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA, so a
// client signing or accepting ML-DSA-65 or ML-DSA-87 fails here rather
// than at its first request.
func checkAlgorithmsAvailable(algs Algorithms) error {
	named := []struct {
		field string
		alg   fapi.SignatureAlgorithm
	}{
		{"Config.Algorithms.ClientAuthentication", algs.ClientAuthentication},
		{"Config.Algorithms.RequestObject", algs.RequestObject},
		{"Config.Algorithms.IDToken", algs.IDToken},
	}
	for i, alg := range algs.IDTokenAlgorithms {
		named = append(named, struct {
			field string
			alg   fapi.SignatureAlgorithm
		}{fmt.Sprintf("Config.Algorithms.IDTokenAlgorithms[%d]", i), alg})
	}
	for _, n := range named {
		if err := jose.CheckAlgorithmAvailable(n.alg); err != nil {
			return fmt.Errorf("client: %s: %w", n.field, err)
		}
	}
	return nil
}
