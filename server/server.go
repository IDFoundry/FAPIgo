package server

import (
	"errors"
	"fmt"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/dpopnonce"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
	"go.idfoundry.dev/fapigo/internal/issuerurl"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/validation"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// Server is a FAPI 2.0 authorization-server engine. It is entirely
// unexported — construct one with New.
type Server struct {
	cfg  Config
	deps Dependencies

	// dpop checks every DPoP proof this server is sent, and issues its
	// DPoP nonces.
	dpop *dpopProofCheck

	// tokenRequestDPoP is the token endpoint's: VerifyTokenRequestDPoP,
	// and the DPoP check of this server's own token requests.
	tokenRequestDPoP *TokenRequestDPoPVerifier

	// auditFailsClosed is deps.Audit's FailClosedAuditSink declaration,
	// read once by New.
	auditFailsClosed bool
}

// New validates cfg and deps and returns a Server. Construction fails
// unless every security-critical configuration value and dependency is
// present and valid; see Config, Limits and Dependencies for what "no
// implicit fallback" means for each field.
//
// New copies cfg before validating it, every slice it holds included:
// each AlgorithmPolicy set, AdditionalGrantTypes, Resources,
// Federation.AuthorityHints and AdditionalPublishedAlgorithms, and
// AutomaticRegistration's lists with each
// Trust Anchor's JWKS. The Server keeps only that copy, so changing cfg
// or the contents of its slices afterwards, even while the Server
// serves requests, changes nothing it does.
//
// New also resolves every signing key the server will use from its
// KeyManager(s) — ID token, JARM and UserInfo signing under every
// algorithm in their sets, access token and federation signing, as
// configured — and builds its published JWK Set once, so a missing
// purpose or algorithm, a key that doesn't suit the configured
// algorithm, an empty kid or a kid naming two keys fails here rather
// than at the first request. A KeyManager backed by a remote KMS is
// asked over the network: New allows that 10 seconds.
func New(cfg Config, deps Dependencies) (*Server, error) {
	// Copied before anything reads it, so what's validated is what's kept.
	cfg = cfg.clone()
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateDependencies(cfg, deps); err != nil {
		return nil, err
	}
	if err := checkExtensionAlgorithms(cfg, deps); err != nil {
		return nil, err
	}
	if err := checkRestrictedAlgorithms(cfg, deps); err != nil {
		return nil, err
	}
	// NoDPoPNonces declines nonces as nil does; every nonce check below
	// New tests deps.Nonces against nil.
	deps.Nonces = dpopnonce.Active[NoDPoPNonces](deps.Nonces)
	if cfg.Extensions == nil {
		// No implicit permissive fallback: an unconfigured registry
		// rejects every custom parameter, it does not accept anything —
		// see Config.Extensions.
		empty, err := extension.NewRegistry()
		if err != nil {
			return nil, fmt.Errorf("server: Config.Extensions is nil, and the empty registry it stands for can't be built: %w", err)
		}
		cfg.Extensions = empty
	}
	if err := checkExtensionClaimNames(cfg.Extensions); err != nil {
		return nil, err
	}
	if unknown := unknownRARTypes(cfg.RAR, cfg.AutomaticRegistration.AuthorizationDetailsTypes); len(unknown) > 0 {
		return nil, fmt.Errorf("server: Config.AutomaticRegistration.AuthorizationDetailsTypes %q aren't registered in Config.RAR", unknown)
	}
	if len(cfg.AutomaticRegistration.AllowedResources) > 0 && len(cfg.Resources) == 0 && deps.ResourcePolicy == nil {
		return nil, fmt.Errorf("server: Config.AutomaticRegistration.AllowedResources is set, but %w", errConfinedWithoutResourceIndicators)
	}
	deps, err := withAutomaticRegistration(cfg, deps)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, deps: deps, auditFailsClosed: auditFailsClosed(deps.Audit)}
	s.dpop = serverDPoPProofCheck(cfg, deps)
	s.tokenRequestDPoP = newTokenRequestDPoPVerifier(s.dpop, cfg.Endpoints.Token, cfg.MTLSEndpoints.Token, deps.Audit)
	if err := s.checkSigningKeys(); err != nil {
		return nil, err
	}
	return s, nil
}

// serverDPoPProofCheck is the dpopProofCheck a Server's cfg and deps
// configure, once New has checked them and turned NoDPoPNonces into nil.
func serverDPoPProofCheck(cfg Config, deps Dependencies) *dpopProofCheck {
	noAliasCause := ""
	if cfg.MTLSEndpoints.IsZero() {
		noAliasCause = "Config.MTLSEndpoints configures no alias"
	}
	return &dpopProofCheck{
		algorithms:        dpopProofAlgorithmsOr(cfg.Algorithms.DPoPProof),
		minRSAModulusBits: rsaModulusFloor(cfg.Limits.MinRSAModulusBits),
		maxProofAge:       cfg.Limits.MaxDPoPProofAge,
		maxClockSkew:      cfg.Limits.MaxClockSkew,
		replay:            deps.Replay,
		clock:             deps.Clock,
		nonces:            newDPoPNonces(deps.Nonces, deps.Random, cfg.Limits.DPoPNonceLifetime),
		noAliasCause:      noAliasCause,
	}
}

// withAutomaticRegistration returns deps with Clients, ClientKeys and,
// when set, ClientEncryptionKeys wrapped for OpenID Federation automatic
// registration when cfg configures it (Config.AutomaticRegistration has
// TrustAnchors), and deps unchanged otherwise. The wrapping is
// transparent — every other internal (PAR, the token endpoint, CIBA,
// UserInfo) keeps calling those same Dependencies fields exactly as
// before, unaware an automatically-registered client is now also
// possible. The original deps.Clients/ClientKeys/ClientEncryptionKeys
// (statically registered clients) are passed in as Underlying, so they
// always take priority — see AutomaticRegistrationConfig's own doc
// comment. Its errors name the fields of cfg and deps at fault, a
// federation constructor's included (federationRenames).
func withAutomaticRegistration(cfg Config, deps Dependencies) (Dependencies, error) {
	if len(cfg.AutomaticRegistration.TrustAnchors) == 0 {
		return deps, nil
	}
	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: cfg.AutomaticRegistration.TrustAnchors,
		Limits: federation.Limits{
			MaxPathLength:         cfg.AutomaticRegistration.MaxPathLength,
			MaxAuthorityHints:     cfg.AutomaticRegistration.MaxAuthorityHints,
			MaxStatementLifetime:  cfg.AutomaticRegistration.MaxStatementLifetime,
			MaxClockSkew:          cfg.AutomaticRegistration.MaxClockSkew,
			MaxResolutionDuration: cfg.AutomaticRegistration.MaxResolutionDuration,
		},
		Algorithms:          cfg.AutomaticRegistration.FederationAlgorithms,
		ExtensionAlgorithms: cfg.ExtensionAlgorithms,
	}, federation.Dependencies{HTTP: deps.FederationHTTP, Clock: deps.Clock})
	if err != nil {
		return Dependencies{}, fieldpath.Rename(err, "server", federationRenames)
	}
	// Checked by validateDependencies (validateSubjects).
	automaticSubjectTypes, automaticDefaultSubjectType, _ := automaticRegistrationSubjects(cfg, deps.PairwiseSubjects)
	automaticAuthMethods, err := automaticClientAuthMethods(cfg.AutomaticRegistration.AllowedClientAuthMethods, deps.ClientCertificateTrust)
	if err != nil {
		return Dependencies{}, err
	}
	automaticClients, err := fedregistration.NewAutomaticClientRepository(fedregistration.AutomaticRegistrationConfig{
		AllowedScopes:                          cfg.AutomaticRegistration.AllowedScopes,
		AuthorizationDetailsTypes:              cfg.AutomaticRegistration.AuthorizationDetailsTypes,
		AllowedResources:                       cfg.AutomaticRegistration.AllowedResources,
		MaxCacheAge:                            cfg.AutomaticRegistration.MaxCacheAge,
		FailureCacheAge:                        cfg.AutomaticRegistration.FailureCacheAge,
		MaxConcurrentResolutions:               cfg.AutomaticRegistration.MaxConcurrentResolutions,
		AllowsClientCredentialsGrant:           cfg.AutomaticRegistration.AllowsClientCredentialsGrant,
		AllowsCIBA:                             cfg.AutomaticRegistration.AllowsCIBA,
		AllowedClientAuthMethods:               automaticAuthMethods,
		OnResolutionFailure:                    cfg.AutomaticRegistration.OnResolutionFailure,
		EntityRequirements:                     cfg.AutomaticRegistration.EntityRequirements,
		OnRegistered:                           cfg.AutomaticRegistration.OnRegistered,
		ClientAssertionAlgorithms:              cfg.Algorithms.ClientAssertion,
		RequestObjectAlgorithms:                cfg.Algorithms.RequestObject,
		IDTokenSigningAlgorithms:               automaticIDTokenAlgorithms(cfg),
		AuthorizationResponseSigningAlgorithms: automaticJARMAlgorithms(cfg),
		UserInfoSigningAlgorithms:              cfg.Algorithms.UserInfo,
		SubjectTypes:                           automaticSubjectTypes,
		DefaultSubjectType:                     automaticDefaultSubjectType,

		IDTokenEncryptionKeyManagementAlgorithms:      cfg.Algorithms.IDTokenEncryptionKeyManagement,
		IDTokenEncryptionContentEncryptionAlgorithms:  cfg.Algorithms.IDTokenEncryptionContentEncryption,
		UserInfoEncryptionKeyManagementAlgorithms:     cfg.Algorithms.UserInfoEncryptionKeyManagement,
		UserInfoEncryptionContentEncryptionAlgorithms: cfg.Algorithms.UserInfoEncryptionContentEncryption,
		MinRSAModulusBits: cfg.Limits.MinRSAModulusBits,
	}, fedregistration.AutomaticRegistrationDependencies{Clients: deps.Clients, Resolver: resolver, HTTP: deps.FederationHTTP, Clock: deps.Clock})
	if err != nil {
		return Dependencies{}, fieldpath.Rename(err, "server", federationRenames)
	}
	automaticClientKeys, err := fedregistration.NewAutomaticClientKeySource(deps.ClientKeys, automaticClients)
	if err != nil {
		return Dependencies{}, fmt.Errorf("server: %w", err)
	}
	automaticEncryptionKeys, err := automaticClientEncryptionKeys(deps.ClientEncryptionKeys, automaticClients)
	if err != nil {
		return Dependencies{}, fmt.Errorf("server: %w", err)
	}
	deps.Clients = automaticClients
	deps.ClientKeys = automaticClientKeys
	deps.ClientEncryptionKeys = automaticEncryptionKeys
	return deps, nil
}

// federationRenames names the fields of the federation.Config,
// federation.Dependencies and fedregistration.AutomaticRegistrationConfig
// withAutomaticRegistration builds by the Config and Dependencies
// fields it builds them from, for the federation constructors' errors.
// A field built from more than one of them, or from none, isn't named:
// an error about one keeps federation's own names.
//
// G101 false positive: gosec reads these field names (ClientAssertion,
// IDTokenSigningAlgorithms) as credentials.
var federationRenames = fieldpath.Renames(map[fieldpath.Path]fieldpath.Path{ //nolint:gosec
	"Config.TrustAnchors":                 "Config.AutomaticRegistration.TrustAnchors",
	"Config.Limits.MaxPathLength":         "Config.AutomaticRegistration.MaxPathLength",
	"Config.Limits.MaxAuthorityHints":     "Config.AutomaticRegistration.MaxAuthorityHints",
	"Config.Limits.MaxStatementLifetime":  "Config.AutomaticRegistration.MaxStatementLifetime",
	"Config.Limits.MaxClockSkew":          "Config.AutomaticRegistration.MaxClockSkew",
	"Config.Limits.MaxResolutionDuration": "Config.AutomaticRegistration.MaxResolutionDuration",
	"Config.Algorithms":                   "Config.AutomaticRegistration.FederationAlgorithms",
	"Config.ExtensionAlgorithms":          "Config.ExtensionAlgorithms",
	"Dependencies.HTTP":                   "Dependencies.FederationHTTP",
	"Dependencies.Clock":                  "Dependencies.Clock",

	"AutomaticRegistrationConfig.AllowedScopes":             "Config.AutomaticRegistration.AllowedScopes",
	"AutomaticRegistrationConfig.AuthorizationDetailsTypes": "Config.AutomaticRegistration.AuthorizationDetailsTypes",
	"AutomaticRegistrationConfig.AllowedResources":          "Config.AutomaticRegistration.AllowedResources",
	"AutomaticRegistrationConfig.MaxCacheAge":               "Config.AutomaticRegistration.MaxCacheAge",
	"AutomaticRegistrationConfig.FailureCacheAge":           "Config.AutomaticRegistration.FailureCacheAge",
	"AutomaticRegistrationConfig.MaxConcurrentResolutions":  "Config.AutomaticRegistration.MaxConcurrentResolutions",
	"AutomaticRegistrationConfig.AllowedClientAuthMethods":  "Config.AutomaticRegistration.AllowedClientAuthMethods",
	"AutomaticRegistrationConfig.ClientAssertionAlgorithms": "Config.Algorithms.ClientAssertion",
	"AutomaticRegistrationConfig.RequestObjectAlgorithms":   "Config.Algorithms.RequestObject",
	"AutomaticRegistrationConfig.IDTokenSigningAlgorithms":  "Config.Algorithms.IDToken",
	"AutomaticRegistrationConfig.UserInfoSigningAlgorithms": "Config.Algorithms.UserInfo",

	"AutomaticRegistrationConfig.AuthorizationResponseSigningAlgorithms": "Config.Algorithms.JARM",
	"AutomaticRegistrationConfig.MinRSAModulusBits":                      "Config.Limits.MinRSAModulusBits",
})

// automaticClientEncryptionKeys is underlying, the source of statically
// registered clients' encryption keys, wrapped so an automatically
// registered client's keys are resolved from its own metadata
// (fedregistration.AutomaticClientEncryptionKeySource). It is nil when
// underlying is: the server then encrypts nothing
// (validateEncryptionDependencies), so automatic registration refuses
// every Relying Party asking for encryption, and no key is resolved.
func automaticClientEncryptionKeys(underlying keys.ClientEncryptionKeySource, clients *fedregistration.AutomaticClientRepository) (keys.ClientEncryptionKeySource, error) {
	if underlying == nil {
		return nil, nil
	}
	return fedregistration.NewAutomaticClientEncryptionKeySource(underlying, clients)
}

// validateConfig checks cfg as a whole. Each thematic group of checks
// (required endpoints, algorithms, limits, ...) is split into its own
// function purely to keep this dispatcher's own cognitive complexity
// manageable — the checks themselves, their order, and their error
// messages are unchanged, so which specific error a given invalid cfg
// produces is unaffected by this split.
func validateConfig(cfg Config) error {
	cibaEnabled := !cfg.Endpoints.BackchannelAuthentication.IsZero()

	if err := validateRequiredEndpoints(cfg); err != nil {
		return err
	}
	if err := validateAlgorithms(cfg); err != nil {
		return err
	}
	if err := validateCIBAAlgorithms(cfg, cibaEnabled); err != nil {
		return err
	}
	if err := validateAttestationAlgorithms(cfg); err != nil {
		return err
	}
	if err := validateResources(cfg.Resources); err != nil {
		return err
	}
	if err := validateLimits(cfg, cibaEnabled); err != nil {
		return err
	}
	if err := validateAssurance(cfg, cibaEnabled); err != nil {
		return err
	}
	if err := validateMessageSigningProfile(cfg); err != nil {
		return err
	}
	if err := validateFederationConfig(cfg); err != nil {
		return err
	}
	if err := validateAdditionalGrantTypes(cfg.AdditionalGrantTypes); err != nil {
		return err
	}
	return validateAutomaticRegistration(cfg)
}

func validateRequiredEndpoints(cfg Config) error {
	if cfg.Issuer.IsZero() {
		return fmt.Errorf("server: Config.Issuer is required")
	}
	if issuerurl.HasQuery(cfg.Issuer.URL()) {
		return fmt.Errorf("server: Config.Issuer %s", issuerurl.NoQuery)
	}
	if cfg.Endpoints.Token.IsZero() {
		return fmt.Errorf("server: Config.Endpoints.Token is required")
	}
	if cfg.Endpoints.Authorization.IsZero() {
		return fmt.Errorf("server: Config.Endpoints.Authorization is required")
	}
	if cfg.Endpoints.PushedAuthorizationRequest.IsZero() {
		return fmt.Errorf("server: Config.Endpoints.PushedAuthorizationRequest is required")
	}
	if cfg.Endpoints.JWKS.IsZero() {
		return fmt.Errorf("server: Config.Endpoints.JWKS is required")
	}
	if err := checkEndpointSchemes(cfg); err != nil {
		return err
	}
	if cfg.Profile != ProfileFAPISecurity && cfg.Profile != ProfileFAPISecurityWithMessageSigning {
		return fmt.Errorf("server: Config.Profile is invalid")
	}
	return nil
}

// checkEndpointSchemes applies checkEndpointScheme to the issuer, every
// Config.Endpoints URL and every Config.MTLSEndpoints one.
func checkEndpointSchemes(cfg Config) error {
	e, m := cfg.Endpoints, cfg.MTLSEndpoints
	return errors.Join(
		checkEndpointScheme("Config.Issuer", cfg.Issuer),
		checkEndpointScheme("Config.Endpoints.Authorization", e.Authorization),
		checkEndpointScheme("Config.Endpoints.Token", e.Token),
		checkEndpointScheme("Config.Endpoints.PushedAuthorizationRequest", e.PushedAuthorizationRequest),
		checkEndpointScheme("Config.Endpoints.JWKS", e.JWKS),
		checkEndpointScheme("Config.Endpoints.BackchannelAuthentication", e.BackchannelAuthentication),
		checkEndpointScheme("Config.Endpoints.Revocation", e.Revocation),
		checkEndpointScheme("Config.MTLSEndpoints.Token", m.Token),
		checkEndpointScheme("Config.MTLSEndpoints.PushedAuthorizationRequest", m.PushedAuthorizationRequest),
		checkEndpointScheme("Config.MTLSEndpoints.BackchannelAuthentication", m.BackchannelAuthentication),
		checkEndpointScheme("Config.MTLSEndpoints.Revocation", m.Revocation),
	)
}

// checkEndpointScheme returns an error if u is a native app's private-use
// redirect URI ("com.example.app:/token"): fapi.ParseRedirectURL returns
// the same type as fapi.ParseEndpointURL, whose URLs are https or, with
// fapi.AllowLoopbackHTTP, loopback http (rejectLoopbackURL). No client
// can reach such an endpoint, and no DPoP proof names it. An unset URL
// passes.
func checkEndpointScheme(name string, u fapi.URL) error {
	if scheme := u.URL().Scheme; !u.IsZero() && scheme != "https" && scheme != "http" {
		return fmt.Errorf("server: %s must be an https URL: parse it with fapi.ParseEndpointURL, not fapi.ParseRedirectURL", name)
	}
	return nil
}

func validateAlgorithms(cfg Config) error {
	if err := validateAlgorithmSet("Config.Algorithms.ClientAssertion", cfg.Algorithms.ClientAssertion); err != nil {
		return err
	}
	if err := validateAlgorithmSet("Config.Algorithms.RequestObject", cfg.Algorithms.RequestObject); err != nil {
		return err
	}
	if !cfg.OAuthOnly {
		if len(cfg.Algorithms.IDToken) == 0 {
			return fmt.Errorf("server: Config.Algorithms.IDToken is required unless Config.OAuthOnly is set")
		}
		if err := validateSigningAlgorithmSet("Config.Algorithms.IDToken", cfg.Algorithms.IDToken); err != nil {
			return err
		}
	}
	if err := validateEncryptionAlgorithmPair(
		"Config.Algorithms.IDTokenEncryptionKeyManagement", cfg.Algorithms.IDTokenEncryptionKeyManagement,
		"Config.Algorithms.IDTokenEncryptionContentEncryption", cfg.Algorithms.IDTokenEncryptionContentEncryption,
	); err != nil {
		return err
	}
	// Empty means this server never signs UserInfo responses.
	if len(cfg.Algorithms.UserInfo) > 0 {
		if err := validateSigningAlgorithmSet("Config.Algorithms.UserInfo", cfg.Algorithms.UserInfo); err != nil {
			return err
		}
	}
	if err := validateDPoPProofAlgorithms("Config.Algorithms.DPoPProof", cfg.Algorithms.DPoPProof); err != nil {
		return err
	}
	return validateEncryptionAlgorithmPair(
		"Config.Algorithms.UserInfoEncryptionKeyManagement", cfg.Algorithms.UserInfoEncryptionKeyManagement,
		"Config.Algorithms.UserInfoEncryptionContentEncryption", cfg.Algorithms.UserInfoEncryptionContentEncryption,
	)
}

// validateDPoPProofAlgorithms checks a DPoP proof allow-list, named
// field (Config.Algorithms.DPoPProof, or
// TokenRequestDPoPConfig.DPoPProofAlgorithms): it may be empty, for
// defaultDPoPProofAlgorithms, but each algorithm it lists must be valid.
func validateDPoPProofAlgorithms(field string, algs AlgorithmSet) error {
	for _, a := range algs {
		if !a.IsValid() {
			return fmt.Errorf("server: %s contains an invalid algorithm", field)
		}
	}
	return nil
}

// validateAlgorithmSet checks that algs is non-empty and every element
// is valid, naming fieldName (e.g. "Config.Algorithms.ClientAssertion") in its error
// message — shared by every AlgorithmPolicy field that is a plain
// required, non-empty algorithm list (unlike
// BackchannelAuthenticationRequest/ClientAttestation/
// ClientAttestationPoP, whose own empty-set error additionally names
// the condition that made them required, so those stay inline), and,
// through validateSigningAlgorithmSet, by IDToken/JARM/UserInfo once
// each is known to be required.
func validateAlgorithmSet(fieldName string, algs AlgorithmSet) error {
	if len(algs) == 0 {
		return fmt.Errorf("server: %s must not be empty", fieldName)
	}
	for _, a := range algs {
		if !a.IsValid() {
			return fmt.Errorf("server: %s contains an invalid algorithm", fieldName)
		}
	}
	return nil
}

// validateSigningAlgorithmSet checks one of the sets this server signs
// a client's responses from (IDToken, JARM, UserInfo) — non-empty,
// which each caller has already required in its own words, and every
// element valid, as validateAlgorithmSet checks — and that no algorithm
// is listed twice: a client that chose none is given the set's only
// entry (see AlgorithmPolicy.IDToken), so how many entries the set has
// decides how such a client is treated, and a repeated one would turn
// one algorithm into two.
func validateSigningAlgorithmSet(fieldName string, algs AlgorithmSet) error {
	if err := validateAlgorithmSet(fieldName, algs); err != nil {
		return err
	}
	for i, a := range algs {
		if slices.Contains(algs[:i], a) {
			return fmt.Errorf("server: %s lists %v more than once", fieldName, a)
		}
	}
	return nil
}

// validateEncryptionAlgorithmPair checks that keyMgmt/contentEnc are
// both set or both empty, and that every element of each is valid —
// shared by the IDToken and UserInfo encryption allow-list pairs,
// which are otherwise identical. keyMgmtField/contentEncField name the
// two fields (e.g. "Config.Algorithms.IDTokenEncryptionKeyManagement"),
// for error messages.
func validateEncryptionAlgorithmPair(keyMgmtField string, keyMgmt KeyManagementAlgorithmSet, contentEncField string, contentEnc ContentEncryptionAlgorithmSet) error {
	if (len(keyMgmt) > 0) != (len(contentEnc) > 0) {
		return fmt.Errorf("server: %s and %s must both be set, or neither", keyMgmtField, contentEncField)
	}
	for _, a := range keyMgmt {
		if !a.IsValid() {
			return fmt.Errorf("server: %s contains an invalid algorithm", keyMgmtField)
		}
	}
	for _, a := range contentEnc {
		if !a.IsValid() {
			return fmt.Errorf("server: %s contains an invalid algorithm", contentEncField)
		}
	}
	return nil
}

func validateCIBAAlgorithms(cfg Config, cibaEnabled bool) error {
	if !cibaEnabled {
		return nil
	}
	if cfg.OAuthOnly {
		// CIBA authenticates the end user: a request must ask for
		// "openid" (CIBA §7.1), which OAuthOnly refuses.
		return fmt.Errorf("server: Config.Endpoints.BackchannelAuthentication can't be set with Config.OAuthOnly: CIBA requests must include the openid scope")
	}
	if len(cfg.Algorithms.BackchannelAuthenticationRequest) == 0 {
		return fmt.Errorf("server: Config.Algorithms.BackchannelAuthenticationRequest must not be empty when Config.Endpoints.BackchannelAuthentication is set")
	}
	for _, a := range cfg.Algorithms.BackchannelAuthenticationRequest {
		if !a.IsValid() {
			return fmt.Errorf("server: Config.Algorithms.BackchannelAuthenticationRequest contains an invalid algorithm")
		}
	}
	return nil
}

func validateAttestationAlgorithms(cfg Config) error {
	if !cfg.AttestationBasedClientAuthentication {
		if cfg.RequireClientAttestationIssuers {
			return errors.New("server: Config.RequireClientAttestationIssuers requires Config.AttestationBasedClientAuthentication")
		}
		if cfg.RequireClientAttestationIssuedAt {
			return errors.New("server: Config.RequireClientAttestationIssuedAt requires Config.AttestationBasedClientAuthentication")
		}
		return nil
	}
	if len(cfg.Algorithms.ClientAttestation) == 0 {
		return fmt.Errorf("server: Config.Algorithms.ClientAttestation must not be empty when Config.AttestationBasedClientAuthentication is set")
	}
	for _, a := range cfg.Algorithms.ClientAttestation {
		if !a.IsValid() {
			return fmt.Errorf("server: Config.Algorithms.ClientAttestation contains an invalid algorithm")
		}
	}
	if len(cfg.Algorithms.ClientAttestationPoP) == 0 {
		return fmt.Errorf("server: Config.Algorithms.ClientAttestationPoP must not be empty when Config.AttestationBasedClientAuthentication is set")
	}
	for _, a := range cfg.Algorithms.ClientAttestationPoP {
		if !a.IsValid() {
			return fmt.Errorf("server: Config.Algorithms.ClientAttestationPoP contains an invalid algorithm")
		}
	}
	return nil
}

func validateLimits(cfg Config, cibaEnabled bool) error {
	// RFC 9126 §2.2 reports it as expires_in, a positive whole number of
	// seconds: under a second would be sent as 0.
	if cfg.Limits.PushedRequestLifetime < time.Second {
		return fmt.Errorf("server: Config.Limits.PushedRequestLifetime must be at least 1s, since it's reported as expires_in in whole seconds (RFC 9126 §2.2)")
	}
	if cfg.Limits.MaxClientAssertionLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxClientAssertionLifetime must be positive")
	}
	if cfg.Limits.MaxRequestObjectLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxRequestObjectLifetime must be positive")
	}
	if cfg.Limits.InteractionLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.InteractionLifetime must be positive")
	}
	if cfg.Limits.AuthorizationCodeLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.AuthorizationCodeLifetime must be positive")
	}
	if cfg.Limits.AccessTokenLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.AccessTokenLifetime must be positive")
	}
	if !cfg.OAuthOnly && cfg.Limits.IDTokenLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.IDTokenLifetime must be positive unless Config.OAuthOnly is set")
	}
	if !cfg.OAuthOnly && cfg.Limits.MaxIDTokenClaimsBytes <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxIDTokenClaimsBytes must be positive unless Config.OAuthOnly is set")
	}
	if cfg.Limits.MaxAccessTokenClaimsBytes <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxAccessTokenClaimsBytes must be positive")
	}
	if cfg.Limits.RefreshTokenLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.RefreshTokenLifetime must be positive")
	}
	if err := validateDPoPProofLimits(configLimits, cfg.Limits.MaxDPoPProofAge, cfg.Limits.MaxClockSkew, cfg.Limits.MinRSAModulusBits); err != nil {
		return err
	}
	if err := validateCIBALimits(cfg, cibaEnabled); err != nil {
		return err
	}
	if err := validateAttestationLimits(cfg); err != nil {
		return err
	}
	return nil
}

// validateDPoPProofLimits checks the limits every DPoP proof check
// needs, in a Config's Limits or a TokenRequestDPoPConfig's: a positive
// proof age, a clock skew that isn't negative, and an RSA floor
// jose.RSAModulusFloor accepts — a Server's floor for every RSA key it
// uses. limits names the struct they're in, Config.Limits or
// TokenRequestDPoPConfig.Limits.
func validateDPoPProofLimits(limits string, maxProofAge, maxClockSkew time.Duration, minRSAModulusBits int) error {
	if maxProofAge <= 0 {
		return fmt.Errorf("server: %s.MaxDPoPProofAge must be positive", limits)
	}
	if maxClockSkew < 0 {
		return fmt.Errorf("server: %s.MaxClockSkew must not be negative", limits)
	}
	if _, err := jose.RSAModulusFloor(minRSAModulusBits); err != nil {
		return fmt.Errorf("server: %s.MinRSAModulusBits %w", limits, err)
	}
	return nil
}

// validateDPoPNonceLifetime requires a positive lifetime when nonces is
// a nonce store rather than nil or NoDPoPNonces{}. limits and deps name
// the structs they're in: Config.Limits and Dependencies, or
// TokenRequestDPoPConfig.Limits and TokenRequestDPoPDependencies.
func validateDPoPNonceLifetime(limits, deps string, nonces storage.NonceStore, lifetime time.Duration) error {
	if dpopnonce.Active[NoDPoPNonces](nonces) != nil && lifetime <= 0 {
		return fmt.Errorf("server: %s.DPoPNonceLifetime must be positive when %s.Nonces is set", limits, deps)
	}
	return nil
}

func validateCIBALimits(cfg Config, cibaEnabled bool) error {
	// Checked whether or not CIBA is on: zero means a cap's default, and
	// a negative one means nothing.
	if cfg.Limits.MaxPendingBackchannelAuthenticationRequests < 0 {
		return fmt.Errorf("server: Config.Limits.MaxPendingBackchannelAuthenticationRequests must not be negative")
	}
	if cfg.Limits.MaxPendingBackchannelAuthenticationRequestsPerClient < 0 {
		return fmt.Errorf("server: Config.Limits.MaxPendingBackchannelAuthenticationRequestsPerClient must not be negative")
	}
	if !cibaEnabled {
		return nil
	}
	if !isWholePositiveSeconds(cfg.Limits.BackchannelAuthenticationRequestLifetime) {
		return fmt.Errorf("server: Config.Limits.BackchannelAuthenticationRequestLifetime must be a whole number of seconds, at least 1s, when Config.Endpoints.BackchannelAuthentication is set (CIBA §7.3 sends it as integer expires_in)")
	}
	if cfg.Limits.MaxBackchannelAuthenticationRequestLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxBackchannelAuthenticationRequestLifetime must be positive when Config.Endpoints.BackchannelAuthentication is set")
	}
	if !isWholePositiveSeconds(cfg.Limits.BackchannelAuthenticationPollInterval) {
		return fmt.Errorf("server: Config.Limits.BackchannelAuthenticationPollInterval must be a whole number of seconds, at least 1s, when Config.Endpoints.BackchannelAuthentication is set (CIBA §7.3 sends it as integer interval)")
	}
	return nil
}

// isWholePositiveSeconds reports whether d is at least one second and
// a whole number of seconds: CIBA §7.3's expires_in and interval are
// integers, so any other value would be advertised truncated — a
// lifetime the client sees as shorter than enforced, or an interval it
// sees as shorter than the one that answers slow_down.
func isWholePositiveSeconds(d time.Duration) bool {
	return d >= time.Second && d%time.Second == 0
}

func validateAttestationLimits(cfg Config) error {
	if !cfg.AttestationBasedClientAuthentication {
		return nil
	}
	if cfg.Limits.MaxClientAttestationLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxClientAttestationLifetime must be positive when Config.AttestationBasedClientAuthentication is set")
	}
	if cfg.Limits.MaxClientAttestationPoPAge <= 0 {
		return fmt.Errorf("server: Config.Limits.MaxClientAttestationPoPAge must be positive when Config.AttestationBasedClientAuthentication is set")
	}
	return nil
}

// validateDeployment refuses a Deployment (Config.Deployment, or
// TokenRequestDPoPConfig.Deployment: cfg names the struct) that isn't
// one of the two defined, and the zero value under AssuranceProduction,
// where it decides which stores must be consistent across instances.
func validateDeployment(cfg string, assurance AssuranceLevel, deployment Deployment) error {
	switch deployment {
	case DeploymentSingleInstance, DeploymentHorizontallyScaled:
		return nil
	case 0:
		if assurance != AssuranceProduction {
			return nil
		}
		return fmt.Errorf("server: %s.Deployment is required under AssuranceProduction (DeploymentSingleInstance or DeploymentHorizontallyScaled)", cfg)
	}
	return fmt.Errorf("server: %s.Deployment is invalid", cfg)
}

// The FAPI 2.0 Security Profile's fixed numbers for Limits, enforced
// under AssuranceProduction by validateFAPILimits.
const (
	// §5.3.2.1: authorization codes live at most 60 seconds.
	fapiMaxAuthorizationCodeLifetime = 60 * time.Second
	// §5.3.2.2: a request_uri's expires_in is less than 600 seconds.
	fapiPushedRequestLifetimeBound = 600 * time.Second
	// §5.3.2.1: JWTs with iat/nbf up to 10 seconds in the future are
	// accepted, and more than 60 seconds in the future refused.
	fapiMinClockSkew = 10 * time.Second
	fapiMaxClockSkew = 60 * time.Second
	// A request object lives at most 60 minutes.
	fapiMaxRequestObjectLifetime = 60 * time.Minute
	// FAPI-CIBA §5.2.2: a signed authentication request's nbf and exp
	// "limit the lifetime of the request to no more than 60 minutes".
	fapiMaxBackchannelAuthenticationRequestLifetime = 60 * time.Minute
	// RFC 9449 §11.1: a DPoP proof is accepted "only for a limited time
	// after [its] creation (preferably only for a relatively brief
	// period on the order of seconds or minutes)". Five minutes is the
	// top of that range; RecommendedLimits uses 60 seconds.
	fapiMaxDPoPProofAge = 5 * time.Minute
	// draft-ietf-oauth-attestation-based-client-auth §10.2: a Client
	// Attestation PoP JWT has no exp and is meant to be created fresh
	// for each request. With no challenge issued, its iat window is its
	// only freshness bound, so a long window lets a PoP made in advance
	// authenticate the client long after access to the key has ended.
	// It mirrors fapiMaxDPoPProofAge: five minutes is the top of RFC
	// 9449 §11.1's "seconds or minutes".
	fapiMaxClientAttestationPoPAge = 5 * time.Minute
	// RFC 7523 §3 and FAPI 2.0 give a client assertion no number, but
	// its exp is how long a captured assertion stays usable and how
	// long its jti must be remembered to refuse a replay. Five minutes
	// is the same bound this module's client puts on the assertions it
	// makes under AssuranceProduction; RecommendedLimits uses 60
	// seconds.
	fapiMaxClientAssertionLifetime = 5 * time.Minute
	// RFC 9449 §8 and §11.1 give a nonce no number: it limits how long
	// a proof made for it stays usable, so it's held to a few multiples
	// of the proof age.
	fapiMaxDPoPNonceLifetime = 15 * time.Minute
	// JARM §2.1: "a maximum JWT lifetime of 10 minutes is RECOMMENDED".
	fapiMaxJARMResponseLifetime = 10 * time.Minute
	// No spec numbers it: InteractionLifetime is how long a user has to
	// sign in and consent, which takes minutes. An hour leaves room for
	// a slow sign-in (a second factor, a password reset) while keeping a
	// pushed request's interaction from staying completable for days.
	fapiMaxInteractionLifetime = time.Hour
	// No spec numbers it either: BackchannelAuthenticationRequestLifetime
	// is how long a pending CIBA request can be approved and polled. An
	// hour matches the 60 minutes FAPI-CIBA §5.2.2 allows a signed
	// request's own lifetime, and InteractionLifetime's bound, so an
	// end user can't be asked to approve a request days after the
	// client made it.
	fapiMaxBackchannelRequestPendingLifetime = time.Hour
	// How long a stolen or withdrawn access token may stay usable when
	// nothing can revoke it (NoRevocation): the bound
	// resource.NoRevocationUntilExpiry holds a resource server that
	// doesn't check revocation to.
	maxUnrevocableAccessTokenLifetime = 15 * time.Minute
)

// validateFAPILimits refuses Limits outside the FAPI 2.0 Security
// Profile's fixed numbers, with CIBA enabled FAPI-CIBA's request
// lifetime, and with attestation-based client authentication enabled
// the Client Attestation PoP age, reporting every one (errors.Join), so a production
// deployment can't drift out of the profile by configuration.
// RecommendedLimits is within all of them.
func validateFAPILimits(l Limits, cibaEnabled, attestationEnabled bool) error {
	return errors.Join(fapiLimitErrors(l, cibaEnabled, attestationEnabled)...)
}

// fapiLimitErrors is validateFAPILimits' list of every limit out of
// bounds.
func fapiLimitErrors(l Limits, cibaEnabled, attestationEnabled bool) []error {
	var errs []error
	if l.AuthorizationCodeLifetime > fapiMaxAuthorizationCodeLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.AuthorizationCodeLifetime must be at most %v under AssuranceProduction (FAPI 2.0 §5.3.2.1)", fapiMaxAuthorizationCodeLifetime))
	}
	if l.PushedRequestLifetime >= fapiPushedRequestLifetimeBound {
		errs = append(errs, fmt.Errorf("server: Config.Limits.PushedRequestLifetime must be less than %v under AssuranceProduction (FAPI 2.0 §5.3.2.2)", fapiPushedRequestLifetimeBound))
	}
	errs = appendIfErr(errs, productionClockSkewError(configLimits, l.MaxClockSkew))
	if l.MaxRequestObjectLifetime > fapiMaxRequestObjectLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.MaxRequestObjectLifetime must be at most %v under AssuranceProduction", fapiMaxRequestObjectLifetime))
	}
	if cibaEnabled && l.MaxBackchannelAuthenticationRequestLifetime > fapiMaxBackchannelAuthenticationRequestLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.MaxBackchannelAuthenticationRequestLifetime must be at most %v under AssuranceProduction (FAPI-CIBA §5.2.2)", fapiMaxBackchannelAuthenticationRequestLifetime))
	}
	if cibaEnabled && l.BackchannelAuthenticationRequestLifetime > fapiMaxBackchannelRequestPendingLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.BackchannelAuthenticationRequestLifetime must be at most %v under AssuranceProduction", fapiMaxBackchannelRequestPendingLifetime))
	}
	return append(errs, validateProductionLifetimes(l, attestationEnabled)...)
}

// validateProductionLifetimes is validateFAPILimits' half for the
// limits no FAPI 2.0 number fixes, held under AssuranceProduction to
// the bounds RFC 9449, JARM, attestation-based client authentication
// and this module set (see the constants above). The Client Attestation
// PoP age is checked only with attestationEnabled, the only time it's
// used.
func validateProductionLifetimes(l Limits, attestationEnabled bool) []error {
	var errs []error
	if l.MaxClientAssertionLifetime > fapiMaxClientAssertionLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.MaxClientAssertionLifetime must be at most %v under AssuranceProduction", fapiMaxClientAssertionLifetime))
	}
	errs = appendIfErr(errs, productionDPoPProofAgeError(configLimits, l.MaxDPoPProofAge))
	errs = appendIfErr(errs, productionDPoPNonceLifetimeError(configLimits, l.DPoPNonceLifetime))
	if l.JARMResponseLifetime > fapiMaxJARMResponseLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.JARMResponseLifetime must be at most %v under AssuranceProduction (JARM §2.1)", fapiMaxJARMResponseLifetime))
	}
	if l.InteractionLifetime > fapiMaxInteractionLifetime {
		errs = append(errs, fmt.Errorf("server: Config.Limits.InteractionLifetime must be at most %v under AssuranceProduction", fapiMaxInteractionLifetime))
	}
	if attestationEnabled && l.MaxClientAttestationPoPAge > fapiMaxClientAttestationPoPAge {
		errs = append(errs, fmt.Errorf("server: Config.Limits.MaxClientAttestationPoPAge must be at most %v under AssuranceProduction (draft-ietf-oauth-attestation-based-client-auth §10.2)", fapiMaxClientAttestationPoPAge))
	}
	return errs
}

// productionClockSkewError, productionDPoPProofAgeError and
// productionDPoPNonceLifetimeError are AssuranceProduction's bounds on
// the limits a Config's Limits and a TokenRequestDPoPConfig's share
// (limits names which): nil when within.
func productionClockSkewError(limits string, skew time.Duration) error {
	if skew < fapiMinClockSkew || skew > fapiMaxClockSkew {
		return fmt.Errorf("server: %s.MaxClockSkew must be between %v and %v under AssuranceProduction (FAPI 2.0 §5.3.2.1)", limits, fapiMinClockSkew, fapiMaxClockSkew)
	}
	return nil
}

func productionDPoPProofAgeError(limits string, age time.Duration) error {
	if age > fapiMaxDPoPProofAge {
		return fmt.Errorf("server: %s.MaxDPoPProofAge must be at most %v under AssuranceProduction (RFC 9449 §11.1)", limits, fapiMaxDPoPProofAge)
	}
	return nil
}

func productionDPoPNonceLifetimeError(limits string, lifetime time.Duration) error {
	if lifetime > fapiMaxDPoPNonceLifetime {
		return fmt.Errorf("server: %s.DPoPNonceLifetime must be at most %v under AssuranceProduction", limits, fapiMaxDPoPNonceLifetime)
	}
	return nil
}

// appendIfErr is errs with err appended, unless err is nil.
func appendIfErr(errs []error, err error) []error {
	if err == nil {
		return errs
	}
	return append(errs, err)
}

// validateAssuranceLevel refuses an AssuranceLevel that isn't one of
// the two defined: Config.Assurance, or TokenRequestDPoPConfig.Assurance
// (cfg names which).
func validateAssuranceLevel(cfg string, assurance AssuranceLevel) error {
	if assurance != AssuranceDevelopment && assurance != AssuranceProduction {
		return fmt.Errorf("server: %s.Assurance is invalid", cfg)
	}
	return nil
}

func validateAssurance(cfg Config, cibaEnabled bool) error {
	if err := validateAssuranceLevel("Config", cfg.Assurance); err != nil {
		return err
	}
	if err := validateDeployment("Config", cfg.Assurance, cfg.Deployment); err != nil {
		return err
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	if err := validateFAPILimits(cfg.Limits, cibaEnabled, cfg.AttestationBasedClientAuthentication); err != nil {
		return err
	}
	if err := rejectLoopbackURL("Config.Issuer", cfg.Issuer); err != nil {
		return err
	}
	if err := rejectLoopbackURL("Config.Endpoints.Authorization", cfg.Endpoints.Authorization); err != nil {
		return err
	}
	if err := rejectLoopbackURL("Config.Endpoints.Token", cfg.Endpoints.Token); err != nil {
		return err
	}
	if err := rejectLoopbackURL("Config.Endpoints.PushedAuthorizationRequest", cfg.Endpoints.PushedAuthorizationRequest); err != nil {
		return err
	}
	if err := rejectLoopbackURL("Config.Endpoints.JWKS", cfg.Endpoints.JWKS); err != nil {
		return err
	}
	if cibaEnabled {
		if err := rejectLoopbackURL("Config.Endpoints.BackchannelAuthentication", cfg.Endpoints.BackchannelAuthentication); err != nil {
			return err
		}
	}
	if !cfg.Endpoints.Revocation.IsZero() {
		if err := rejectLoopbackURL("Config.Endpoints.Revocation", cfg.Endpoints.Revocation); err != nil {
			return err
		}
	}
	return rejectLoopbackMTLSEndpoints(cfg.MTLSEndpoints)
}

// rejectLoopbackMTLSEndpoints applies rejectLoopbackURL to each
// Config.MTLSEndpoints URL (an unset one has no scheme and passes): an alias is advertised in
// Metadata and used by mTLS clients just as Config.Endpoints are.
func rejectLoopbackMTLSEndpoints(e MTLSEndpoints) error {
	aliases := []struct {
		name string
		u    fapi.URL
	}{
		{"Config.MTLSEndpoints.Token", e.Token},
		{"Config.MTLSEndpoints.PushedAuthorizationRequest", e.PushedAuthorizationRequest},
		{"Config.MTLSEndpoints.BackchannelAuthentication", e.BackchannelAuthentication},
		{"Config.MTLSEndpoints.Revocation", e.Revocation},
	}
	for _, a := range aliases {
		if err := rejectLoopbackURL(a.name, a.u); err != nil {
			return err
		}
	}
	return nil
}

func validateMessageSigningProfile(cfg Config) error {
	if cfg.Profile != ProfileFAPISecurityWithMessageSigning {
		return nil
	}
	if len(cfg.Algorithms.JARM) == 0 {
		return fmt.Errorf("server: Config.Algorithms.JARM is required under ProfileFAPISecurityWithMessageSigning")
	}
	if err := validateSigningAlgorithmSet("Config.Algorithms.JARM", cfg.Algorithms.JARM); err != nil {
		return err
	}
	if cfg.Limits.JARMResponseLifetime <= 0 {
		return fmt.Errorf("server: Config.Limits.JARMResponseLifetime must be positive under ProfileFAPISecurityWithMessageSigning")
	}
	return nil
}

func validateFederationConfig(cfg Config) error {
	if cfg.Federation.EntityID == "" {
		return nil
	}
	if err := federation.ValidEntityID(cfg.Federation.EntityID); err != nil {
		return fmt.Errorf("server: Config.Federation.EntityID: %w", err)
	}
	// OpenID Federation 1.0 §5.1.3: "The issuer parameter value in the
	// openid_provider metadata MUST match the Federation Entity
	// Identifier". A federation RP also addresses its request objects
	// and client assertions to the OP's Entity Identifier (§12.1.1.1,
	// §12.1.1.2), which this server checks against Issuer.
	if cfg.Federation.EntityID != cfg.Issuer.String() {
		return fmt.Errorf("server: Config.Federation.EntityID %q must equal Config.Issuer %q (OpenID Federation 1.0 §5.1.3)", cfg.Federation.EntityID, cfg.Issuer.String())
	}
	if cfg.Federation.Lifetime <= 0 {
		return fmt.Errorf("server: Config.Federation.Lifetime must be positive when Config.Federation.EntityID is set")
	}
	if !cfg.Federation.Algorithm.IsValid() {
		return fmt.Errorf("server: Config.Federation.Algorithm is required when Config.Federation.EntityID is set")
	}
	if err := validation.AdditionalAlgorithms("Config.Federation.AdditionalPublishedAlgorithms", cfg.Federation.Algorithm, cfg.Federation.AdditionalPublishedAlgorithms); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}

// validateAutomaticRegistration checks the fields
// federation.NewResolver doesn't itself own — TrustAnchors/
// MaxPathLength/MaxStatementLifetime/MaxClockSkew are validated when
// federation.NewResolver actually constructs a Resolver from them in
// New(), the same "nested validating constructor invoked directly in
// New(), not re-validated here" precedent Config.Extensions already
// follows.
func validateAutomaticRegistration(cfg Config) error {
	if len(cfg.AutomaticRegistration.TrustAnchors) == 0 {
		return nil
	}
	if len(cfg.AutomaticRegistration.AllowedScopes) == 0 {
		return fmt.Errorf("server: Config.AutomaticRegistration.AllowedScopes is required when Config.AutomaticRegistration.TrustAnchors is set")
	}
	if cfg.AutomaticRegistration.MaxCacheAge <= 0 {
		return fmt.Errorf("server: Config.AutomaticRegistration.MaxCacheAge must be positive when Config.AutomaticRegistration.TrustAnchors is set")
	}
	return nil
}

// rejectLoopbackURL returns an error if u has an http scheme — which,
// per fapi.ParseIssuerURL/ParseEndpointURL, can only happen if
// fapi.AllowLoopbackHTTP() was passed when parsing it. That option
// exists for local development only (see its own doc comment); under
// AssuranceProduction it must not have been carried into a
// configuration that could reach a real deployment.
func rejectLoopbackURL(name string, u fapi.URL) error {
	if u.URL().Scheme == "http" {
		return fmt.Errorf("server: %s was parsed with fapi.AllowLoopbackHTTP, which is not permitted under AssuranceProduction", name)
	}
	return nil
}

// validateDependencies checks deps as a whole. Split into thematic
// groups for the same reason validateConfig is — the checks, their
// order and their error messages are unchanged.
func validateDependencies(cfg Config, deps Dependencies) error {
	if err := rejectTypedNilDependencies(deps); err != nil {
		return err
	}
	if err := validateRequiredDependencies(deps); err != nil {
		return err
	}
	if err := validateConditionalDependencies(cfg, deps); err != nil {
		return err
	}
	cibaEnabled := !cfg.Endpoints.BackchannelAuthentication.IsZero()
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	return validateProductionAssurance(cfg, deps, cibaEnabled)
}

// rejectTypedNilDependencies refuses an interface-typed Dependencies
// field holding a typed nil (a nil *memstore.GrantStore, say): it isn't
// == nil, so it would pass every check below and fail only on the first
// request, or panic inside New.
func rejectTypedNilDependencies(deps Dependencies) error {
	if found, ok := depcheck.FindTypedNil(deps); ok {
		return fmt.Errorf("server: %s is a nil %s", found.Name, found.Type)
	}
	return nil
}

func validateRequiredDependencies(deps Dependencies) error {
	if deps.Clients == nil {
		return fmt.Errorf("server: Dependencies.Clients is required")
	}
	if deps.Transactions == nil {
		return fmt.Errorf("server: Dependencies.Transactions is required")
	}
	if deps.Grants == nil {
		return fmt.Errorf("server: Dependencies.Grants is required")
	}
	if deps.Replay == nil {
		return fmt.Errorf("server: Dependencies.Replay is required")
	}
	if deps.ClientKeys == nil {
		return fmt.Errorf("server: Dependencies.ClientKeys is required (keys.StaticClientKeys or keys.NewClientJWKSSource)")
	}
	if deps.Keys == nil {
		return fmt.Errorf("server: Dependencies.Keys is required")
	}
	if deps.Clock == nil {
		return fmt.Errorf("server: Dependencies.Clock is required")
	}
	if deps.Random == nil {
		return fmt.Errorf("server: Dependencies.Random is required")
	}
	if deps.Revocation == nil {
		return fmt.Errorf("server: Dependencies.Revocation is required (pass NoRevocation{} to explicitly decline)")
	}
	if deps.ClientCertificateTrust == nil {
		return fmt.Errorf("server: Dependencies.ClientCertificateTrust is required (pass NoPKIClientAuthentication{} when no client uses tls_client_auth, TrustedClientCAs{...}, ClientCertificateChainVerifiedUpstream{} when your TLS termination verifies the chain, or NoClientCertificateChainTrust{} to explicitly decline chain trust outside production)")
	}
	if err := deps.ClientCertificateTrust.validate(); err != nil {
		return fmt.Errorf("server: Dependencies.ClientCertificateTrust: %w", err)
	}
	if deps.AccessTokens == nil {
		return fmt.Errorf("server: Dependencies.AccessTokens is required (pass JWTAccessTokens{...} or OpaqueAccessTokens{...})")
	}
	if err := checkBuiltInAccessTokens(deps.AccessTokens); err != nil {
		return err
	}
	return checkEmbeddedJWTAccessTokens(deps.AccessTokens)
}

// configLimits is Config.Limits as an error names it.
const configLimits = "Config.Limits"

func validateConditionalDependencies(cfg Config, deps Dependencies) error {
	if err := validateEncryptionDependencies(cfg, deps); err != nil {
		return err
	}
	if err := validateDPoPNonceLifetime(configLimits, "Dependencies", deps.Nonces, cfg.Limits.DPoPNonceLifetime); err != nil {
		return err
	}
	cibaEnabled := !cfg.Endpoints.BackchannelAuthentication.IsZero()
	if cibaEnabled && deps.Backchannel == nil {
		return fmt.Errorf("server: Dependencies.Backchannel is required when Config.Endpoints.BackchannelAuthentication is set")
	}
	if cibaEnabled && deps.BackchannelNotifier == nil {
		return fmt.Errorf("server: Dependencies.BackchannelNotifier is required when Config.Endpoints.BackchannelAuthentication is set")
	}
	if deps.BackchannelInbox != nil && deps.BackchannelSubjects == nil {
		return fmt.Errorf("server: Dependencies.BackchannelInbox needs Dependencies.BackchannelSubjects, to know whose inbox a request goes to")
	}
	if cfg.AttestationBasedClientAuthentication {
		if err := validateAttestationDependencies(deps, cfg.Assurance); err != nil {
			return err
		}
	}
	if len(cfg.AutomaticRegistration.TrustAnchors) > 0 && deps.FederationHTTP == nil {
		return fmt.Errorf("server: Dependencies.FederationHTTP is required when Config.AutomaticRegistration.TrustAnchors is set")
	}
	return validateSubjects(cfg, deps)
}

// validateEncryptionDependencies requires ClientEncryptionKeys when the
// server is configured to encrypt ID tokens or UserInfo responses.
func validateEncryptionDependencies(cfg Config, deps Dependencies) error {
	idTokenEncEnabled := len(cfg.Algorithms.IDTokenEncryptionKeyManagement) > 0 || len(cfg.Algorithms.IDTokenEncryptionContentEncryption) > 0
	if idTokenEncEnabled && deps.ClientEncryptionKeys == nil {
		return fmt.Errorf("server: Dependencies.ClientEncryptionKeys is required when Config.Algorithms.IDTokenEncryptionKeyManagement is set")
	}
	userInfoEncEnabled := len(cfg.Algorithms.UserInfoEncryptionKeyManagement) > 0 || len(cfg.Algorithms.UserInfoEncryptionContentEncryption) > 0
	if userInfoEncEnabled && deps.ClientEncryptionKeys == nil {
		return fmt.Errorf("server: Dependencies.ClientEncryptionKeys is required when Config.Algorithms.UserInfoEncryptionKeyManagement is set")
	}
	return nil
}

// validateAttestationDependencies checks the dependencies
// attestation-based client authentication uses: AttesterTrust, and
// ClientAttestationStatus when it's set, with the checker's own check of
// its configuration at level (ClientAttestationStatusAssurance). Under
// AssuranceProduction that check is left to checkProductionClientSources,
// with production's requirement of the checker, so its refusal joins
// the rest of production's.
func validateAttestationDependencies(deps Dependencies, level AssuranceLevel) error {
	if err := validateAttesterTrust(deps.AttesterTrust); err != nil {
		return err
	}
	if level != AssuranceProduction {
		if err := checkClientAttestationStatusConfiguration(deps.ClientAttestationStatus, level); err != nil {
			return err
		}
	}
	return validateClientAttestationStatus(deps.ClientAttestationStatus)
}

// validateAttesterTrust checks the AttesterTrust attestation-based
// client authentication requires.
func validateAttesterTrust(trust AttesterTrust) error {
	switch t := trust.(type) {
	case nil:
		return fmt.Errorf("server: Dependencies.AttesterTrust is required when Config.AttestationBasedClientAuthentication is set (pass X5CAttesterChain{...} or RegisteredAttesterKeys{Keys: ...})")
	case *RegisteredAttesterKeys:
		if t == nil {
			return fmt.Errorf("server: Dependencies.AttesterTrust is a nil *RegisteredAttesterKeys")
		}
	case *X5CAttesterChain:
		if t == nil {
			return fmt.Errorf("server: Dependencies.AttesterTrust is a nil *X5CAttesterChain")
		}
	}
	return trust.validate()
}

// validateProductionAssurance applies StoreAssurance/KeySourceAssurance
// to every dependency AssuranceProduction requires it of — split out of
// validateDependencies purely to keep that function's own cognitive
// complexity manageable. Only ever called once cfg.Assurance is
// already known to be AssuranceProduction.
//
// It reports every dependency that falls short, joined (errors.Join),
// rather than only the first, so a deployment moving to production
// sees the whole list in one restart.
func validateProductionAssurance(cfg Config, deps Dependencies, cibaEnabled bool) error {
	var errs []error
	if deps.Audit == nil {
		errs = append(errs, productionAuditRequired("Dependencies"))
	}
	errs = append(errs, checkRandom("Dependencies", deps.Random), checkClock("Dependencies", configLimits, deps.Clock, cfg.Limits.MaxClockSkew))
	scaled := cfg.Deployment == DeploymentHorizontallyScaled
	issuer, err := productionAccessTokenAssurance(deps.AccessTokens)
	errs = append(errs, err)
	errs = append(errs, checkProductionKeyCustody(deps, issuer, scaled)...)
	errs = append(errs, checkProductionClientSources(deps, scaled, cfg.AttestationBasedClientAuthentication)...)
	errs = append(errs, checkProductionStateStores(deps, scaled, cibaEnabled)...)
	errs = append(errs, checkProductionTokenStores(deps, issuer, scaled)...)
	errs = append(errs, checkProductionUnrevocableLifetime(cfg.Limits, deps.Revocation))
	errs = append(errs, checkProductionPairwiseSubjects(cfg, deps, scaled))
	return errors.Join(errs...)
}

// checkProductionKeyCustody checks the custody of the server's own
// signing keys, and of the access token issuer's when it signs tokens.
func checkProductionKeyCustody(deps Dependencies, issuer AccessTokenAssurance, scaled bool) []error {
	errs := []error{checkKeyCustody("Dependencies.Keys", deps.Keys, scaled)}
	if issuer.SigningKeys != nil {
		errs = append(errs, checkKeyCustody(accessTokenAssuranceField(deps.AccessTokens, "Keys", "AccessTokenAssurance().SigningKeys"), issuer.SigningKeys, scaled))
	}
	return errs
}

// checkProductionClientSources checks the client registry, the sources
// of clients' verification and encryption keys, when attestation is
// enabled the attester trust's key or trust-anchor source and the
// attestation status checker (present, and checking its own
// configuration unless it declines), and that client certificates'
// chains are trusted somehow (checkProductionClientCertificateTrust).
func checkProductionClientSources(deps Dependencies, scaled, attestation bool) []error {
	errs := []error{
		checkStoreAssurance("Dependencies.Clients", deps.Clients, "TestClientRepositoryContract", false, scaled),
		withClientKeySourceHint(checkKeySourceAssurance("Dependencies.ClientKeys", deps.ClientKeys), clientKeySourceContractHint),
	}
	if deps.ClientEncryptionKeys != nil {
		errs = append(errs, withClientKeySourceHint(checkKeySourceAssurance("Dependencies.ClientEncryptionKeys", deps.ClientEncryptionKeys), ""))
	}
	if attestation {
		for _, source := range attesterTrustSources(deps.AttesterTrust) {
			errs = append(errs, checkKeySourceAssurance(source.name, source.source))
		}
		errs = append(errs, checkProductionClientAttestationStatus(deps.ClientAttestationStatus))
	}
	if deps.FederationHTTP != nil && !deps.FederationHTTP.HardenedForProduction() {
		errs = append(errs, fmt.Errorf("server: Dependencies.FederationHTTP must be fapihttp.NewFetcher over fapihttp.NewHTTPClient's client, with that transport unchanged and no loopback exception, under AssuranceProduction"))
	}
	errs = append(errs, checkProductionClientCertificateTrust(deps.ClientCertificateTrust))
	return errs
}

// namedSource is a dependency AssuranceProduction checks, with the name
// its error messages use.
type namedSource struct {
	name   string
	source any
}

// attesterTrustSources returns the sources trust draws its trust from
// (see AttesterTrust's trustSources): nil for a nil trust. New has
// already refused a nil pointer (validateAttesterTrust).
func attesterTrustSources(trust AttesterTrust) []namedSource {
	if trust == nil {
		return nil
	}
	return trust.trustSources()
}

// checkProductionStateStores checks the stores holding flow state:
// transactions (and the interaction and pushed request lookups, when
// set), grants (and the grant registry, when set), replay records, the
// backchannel store when CIBA is in use, and the DPoP nonce store, which
// is required unless declined with NoDPoPNonces.
func checkProductionStateStores(deps Dependencies, scaled, cibaEnabled bool) []error {
	errs := []error{
		checkStoreAssurance("Dependencies.Transactions", deps.Transactions, "TestTransactionStoreContract", true, scaled),
		checkStoreAssurance("Dependencies.Grants", deps.Grants, "TestGrantStoreContract", true, scaled),
		checkProductionReplay("Dependencies", deps.Replay, scaled),
	}
	if deps.InteractionLookup != nil {
		errs = append(errs, checkStoreAssurance("Dependencies.InteractionLookup", deps.InteractionLookup, "TestInteractionLookupContract", false, scaled))
	}
	if deps.PushedRequestLookup != nil {
		errs = append(errs, checkStoreAssurance("Dependencies.PushedRequestLookup", deps.PushedRequestLookup, "TestPushedRequestLookupContract", false, scaled))
	}
	if deps.GrantRegistry != nil {
		errs = append(errs, checkStoreAssurance("Dependencies.GrantRegistry", deps.GrantRegistry, "TestGrantRegistryContract", false, scaled))
	}
	if cibaEnabled {
		errs = append(errs,
			checkStoreAssurance("Dependencies.Backchannel", deps.Backchannel, "TestBackchannelAuthenticationStoreContract", true, scaled),
			checkNotifierAssurance(deps.BackchannelNotifier))
		if deps.BackchannelInbox != nil {
			errs = append(errs, checkStoreAssurance("Dependencies.BackchannelInbox", deps.BackchannelInbox, "TestBackchannelInboxContract", false, scaled))
		}
	}
	return append(errs, checkProductionNonces("Dependencies", configLimits, deps.Nonces, scaled))
}

// checkProductionReplay is AssuranceProduction's check of a replay
// store, for New and NewTokenRequestDPoPVerifier (deps names whose
// Dependencies): declaring Durable and AtomicConsume, and
// CrossInstanceConsistent when scaled.
func checkProductionReplay(deps string, replay storage.ReplayStore, scaled bool) error {
	return checkStoreAssurance(deps+".Replay", replay, "TestReplayStoreContract", true, scaled)
}

// productionAuditRequired is AssuranceProduction's refusal of a nil
// audit sink, for New and NewTokenRequestDPoPVerifier (deps names whose
// Dependencies).
func productionAuditRequired(deps string) error {
	return fmt.Errorf("server: %s.Audit is required under AssuranceProduction: pass an AuditSink that writes each AuditEvent to your audit log", deps)
}

// checkProductionNonces is AssuranceProduction's check of a nonce store,
// for New and NewTokenRequestDPoPVerifier (deps and limits name whose
// Dependencies and Limits): present, and, unless it's the NoDPoPNonces{}
// decline, declaring Durable (and CrossInstanceConsistent when scaled).
func checkProductionNonces(deps, limits string, nonces storage.NonceStore, scaled bool) error {
	switch {
	case nonces == nil:
		return fmt.Errorf("server: %s.Nonces is required under AssuranceProduction (pass a storage.NonceStore, with %s.DPoPNonceLifetime, to challenge DPoP proofs for a server nonce, or NoDPoPNonces{} to explicitly decline)", deps, limits)
	case dpopnonce.Declined[NoDPoPNonces](nonces):
		return nil
	}
	return checkStoreAssurance(deps+".Nonces", nonces, "TestNonceStoreContract", false, scaled)
}

// checkProductionTokenStores checks the access token issuer's store,
// when it keeps tokens (opaque tokens), and the revocation store, unless
// revocation was declined.
func checkProductionTokenStores(deps Dependencies, issuer AccessTokenAssurance, scaled bool) []error {
	var errs []error
	if issuer.Store != nil {
		errs = append(errs, checkStoreAssurance(accessTokenAssuranceField(deps.AccessTokens, "Store", "AccessTokenAssurance().Store"), issuer.Store, "TestAccessTokenStoreContract", false, scaled))
	}
	if !declinedRevocation(deps.Revocation) {
		errs = append(errs, checkStoreAssurance("Dependencies.Revocation", deps.Revocation, "TestRevocationStoreContract", false, scaled))
	}
	return errs
}

// checkProductionUnrevocableLifetime holds Limits.AccessTokenLifetime to
// maxUnrevocableAccessTokenLifetime when revocation is NoRevocation:
// nothing else ends an access token.
func checkProductionUnrevocableLifetime(l Limits, revocation storage.RevocationStore) error {
	if declinedRevocation(revocation) && l.AccessTokenLifetime > maxUnrevocableAccessTokenLifetime {
		return fmt.Errorf("server: Config.Limits.AccessTokenLifetime must be at most %v under AssuranceProduction when Dependencies.Revocation is NoRevocation: an access token can't be ended before it expires", maxUnrevocableAccessTokenLifetime)
	}
	return nil
}

// declinedRevocation reports whether revocation is NoRevocation, by
// value or pointer.
func declinedRevocation(revocation storage.RevocationStore) bool {
	switch revocation.(type) {
	case NoRevocation, *NoRevocation:
		return true
	}
	return false
}

// automaticIDTokenAlgorithms is the algorithms automatic registration
// chooses a Relying Party's ID token algorithm from: Algorithms.IDToken,
// or none (its id_token_signed_response_alg unread) when this server
// issues no ID tokens.
func automaticIDTokenAlgorithms(cfg Config) []fapi.SignatureAlgorithm {
	if cfg.OAuthOnly {
		return nil
	}
	return cfg.Algorithms.IDToken
}

// automaticJARMAlgorithms is the algorithms automatic registration
// chooses a Relying Party's authorization response algorithm from:
// Algorithms.JARM under ProfileFAPISecurityWithMessageSigning, the only
// profile signing authorization responses, and none otherwise.
func automaticJARMAlgorithms(cfg Config) []fapi.SignatureAlgorithm {
	if cfg.Profile != ProfileFAPISecurityWithMessageSigning {
		return nil
	}
	return cfg.Algorithms.JARM
}
