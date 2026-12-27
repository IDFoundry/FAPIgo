package client

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// ResourceClientConfig configures the ResourceClient NewResourceClient
// returns.
type ResourceClientConfig struct {
	// Algorithms are this client's, as Config.Algorithms are. A
	// ResourceClient reads one: DPoP signs DPoP proofs, with
	// Dependencies.Keys' key for keys.DPoPProofSigning. Required to
	// present a DPoP-bound access token; a Bearer one goes with no
	// proof. An extension algorithm needs ExtensionAlgorithms; ML-DSA
	// doesn't sign DPoP proofs. The others are ignored.
	Algorithms Algorithms

	// BearerTokens is whether a Bearer access token is presented.
	// Required: see BearerTokensAccepted for what taking one risks.
	BearerTokens BearerTokens

	// Limits bounds each Do: HTTPTimeout and MaxHTTPResponseBytes are
	// required. MaxClockSkew must not be negative; under
	// AssuranceProduction it must be from 10 to 60 seconds, as for a
	// Client, and Dependencies.Clock must read within it of the system's
	// time. MinRSAModulusBits bounds an RSA DPoP key (PS256).
	// RecommendedLimits() suits all four; no other field is used.
	Limits Limits

	// ExtensionAlgorithms allows an extension algorithm as Algorithms.DPoP,
	// as Config.ExtensionAlgorithms does.
	ExtensionAlgorithms bool

	// Assurance is required. AssuranceProduction applies Config's
	// production checks to what the ResourceClient uses:
	// Limits.MaxClockSkew's bounds, crypto/rand, Dependencies.HTTP's
	// hardening, the clock and, to present a DPoP-bound token,
	// Dependencies.Keys' custody. Do then refuses a resource URL on a
	// loopback host.
	Assurance AssuranceLevel
}

// ResourceClientDependencies is what the ResourceClient NewResourceClient
// returns uses, as Dependencies is for a Client.
type ResourceClientDependencies struct {
	// Keys holds the DPoP key (keys.DPoPProofSigning) the access token is
	// bound to: the one the client that obtained the token signed its
	// proof with. Required to present a DPoP-bound token. A Bearer token
	// is bound to no key, so for one Keys isn't used, and may be nil.
	Keys keys.KeyManager

	// HTTP, Clock, Random and DPoPNonceCache are as Dependencies' fields
	// of the same names: all but DPoPNonceCache are required, whichever
	// type of token is presented, and a nil DPoPNonceCache is a
	// NewInMemoryDPoPNonceCache. It keeps a nonce per resource server, so
	// share one between the ResourceClients made for the same server.
	HTTP           fapihttp.HTTPClient
	Clock          Clock
	Random         io.Reader
	DPoPNonceCache DPoPNonceCache
}

// resourceClientNames names NewResourceClient's settings in the errors of
// the checks it shares with NewPublicClient.
var resourceClientNames = coreNames{config: "ResourceClientConfig", deps: "ResourceClientDependencies"}

// NewResourceClient returns a ResourceClient that presents tokens' access
// token without a client for the authorization server that issued it. It's
// for an application that stored an access token and resumes with that,
// its type and its DPoP key, but without the server's configuration: an
// OpenID4VCI wallet polling after a restart for a deferred credential
// (OpenID4VCI 1.0 §9), say, which contacts only the Credential Issuer. An
// application that has the Client or PublicClient that obtained the token,
// or can build it again, uses its ProtectedResource, which refuses another
// issuer's tokens too.
//
// Of tokens, only AccessToken and TokenType are used. A TokenType of
// "DPoP", or none, has Do sign a DPoP proof for each request with Keys'
// DPoP key, as for a Client's token. "Bearer" has it send a Bearer token
// with no proof, which needs no key, and only under BearerTokensAccepted.
// Any other is refused: a client mustn't use a token of a type it doesn't
// understand (RFC 6749 §7.1). The names match in any casing.
//
// NewResourceClient fails when it couldn't present the token: there is
// none, its type is refused, or it's DPoP-bound and Keys has no key for
// Algorithms.DPoP. It can't tell whether that key is the one the token is
// bound to, which the resource server checks, or whether the token is
// meant for the resource server Do sends it to: tokens.Issuer isn't
// checked, there being no issuer to compare it with. Store which resource
// server a token is for along with it, and present it only there.
func NewResourceClient(cfg ResourceClientConfig, deps ResourceClientDependencies, tokens TokenSet) (*ResourceClient, error) {
	core := Config{
		Algorithms:          Algorithms{DPoP: cfg.Algorithms.DPoP},
		SenderConstrain:     storage.SenderConstrainDPoP,
		Limits:              cfg.Limits,
		ExtensionAlgorithms: cfg.ExtensionAlgorithms,
		Assurance:           cfg.Assurance,
		OAuthOnly:           true,
	}
	if err := validateResourceClientConfig(cfg, core); err != nil {
		return nil, err
	}
	bearer, err := presentedAsBearer(tokens, cfg.BearerTokens)
	if err != nil {
		return nil, err
	}
	if found, ok := depcheck.FindTypedNil(deps); ok {
		return nil, fmt.Errorf("client: %s is a nil %s", found.Name, found.Type)
	}
	coreDeps := Dependencies{HTTP: deps.HTTP, Clock: deps.Clock, Random: deps.Random, DPoPNonceCache: deps.DPoPNonceCache}
	if !bearer {
		if err := checkProofSettings(cfg, deps); err != nil {
			return nil, err
		}
		coreDeps.Keys = deps.Keys
	}
	c, err := resourceClientNames.newCore(core, coreDeps, !bearer)
	if err != nil {
		return nil, err
	}
	return &ResourceClient{client: c, token: tokens.AccessToken, bearer: bearer}, nil
}

// validateResourceClientConfig makes New's checks of the settings a
// ResourceClient uses, whichever type of token it will present. core is
// the Config built from cfg.
func validateResourceClientConfig(cfg ResourceClientConfig, core Config) error {
	if err := resourceClientNames.checkChoices(cfg.BearerTokens, cfg.Limits, cfg.Assurance); err != nil {
		return err
	}
	if _, err := jose.RSAModulusFloor(cfg.Limits.MinRSAModulusBits); err != nil {
		return fmt.Errorf("client: %s.MinRSAModulusBits %w", resourceClientNames.limits(), err)
	}
	if err := resourceClientNames.checkClockSkew(core); err != nil {
		return err
	}
	if alg := cfg.Algorithms.DPoP; alg != 0 && !alg.IsValid() {
		return fmt.Errorf("client: ResourceClientConfig.Algorithms.DPoP is %d, not a fapi.SignatureAlgorithm", alg)
	}
	return resourceClientNames.checkDPoPAlgorithm(core)
}

// presentedAsBearer reports whether tokens' access token is sent as a
// Bearer token rather than with a DPoP proof. It refuses a set with no
// access token, one of a type that is neither, and a Bearer one unless
// choice is BearerTokensAccepted.
func presentedAsBearer(tokens TokenSet, choice BearerTokens) (bool, error) {
	switch {
	case tokens.AccessToken.Reveal() == "":
		return false, errors.New("client: TokenSet.AccessToken is required")
	case tokens.TokenType == "", strings.EqualFold(tokens.TokenType, "DPoP"):
		return false, nil
	case !strings.EqualFold(tokens.TokenType, "Bearer"):
		return false, fmt.Errorf("client: TokenSet.TokenType is %q, neither DPoP nor Bearer", tokens.TokenType)
	case choice != BearerTokensAccepted:
		return false, errors.New("client: TokenSet.TokenType is Bearer, which ResourceClientConfig.BearerTokens refuses (BearerTokensRefused)")
	}
	return true, nil
}

// checkProofSettings requires what a DPoP proof is signed with, saying
// why, since a caller who meant to present a Bearer token may have left
// out its TokenType.
func checkProofSettings(cfg ResourceClientConfig, deps ResourceClientDependencies) error {
	const why = "is required: TokenSet.TokenType isn't Bearer, so each request carries a DPoP proof"
	switch {
	case cfg.Algorithms.DPoP == 0:
		return errors.New("client: ResourceClientConfig.Algorithms.DPoP " + why)
	case deps.Keys == nil:
		return errors.New("client: ResourceClientDependencies.Keys " + why)
	}
	return nil
}
