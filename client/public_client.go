package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/nofollow"
	"go.idfoundry.dev/fapigo/internal/par"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// BearerTokens is whether a PublicClient takes a Bearer access token, an
// explicit choice: its zero value is none, which NewPublicClient refuses.
type BearerTokens uint8

const (
	_ BearerTokens = iota

	// BearerTokensRefused takes only DPoP-bound access tokens (RFC 9449
	// §5). A token response with any other token_type fails with
	// ErrorInvalidResponse, and its tokens are discarded: RFC 9449 §5 has
	// a client that relies on DPoP discard them.
	BearerTokensRefused

	// BearerTokensAccepted also takes a Bearer access token, which an
	// authorization server that doesn't support DPoP issues though the
	// request carried a proof (RFC 9449 §5): OpenID4VCI 1.0 §13.2
	// recommends sender-constrained tokens without requiring them. A
	// Bearer token works for whoever holds it. A wallet asks for one for
	// a Credential Issuer (PreAuthorizedCodeRequest.Resource), but only
	// the authorization server can restrict it to that issuer: where it
	// doesn't, and serves several issuers, one of them can use the token
	// the wallet sends it at another, for a credential about the
	// End-User. Choose it only for an authorization server you need
	// that doesn't support DPoP.
	BearerTokensAccepted
)

// PublicClientConfig configures a PublicClient.
type PublicClientConfig struct {
	// Issuer is the authorization server's issuer identifier, as the
	// Credential Issuer's metadata names it (authorization_servers).
	// Required, with no query (RFC 8414 §2): parse it with
	// fapi.ParseIssuerURL. The tokens record it (TokenSet.Issuer), and
	// RefreshTokens and RevokeToken refuse a TokenSet from another, so
	// one server's refresh token never reaches another's endpoints.
	Issuer fapi.URL

	// TokenEndpoint is that authorization server's token endpoint.
	// Required. A pre-authorized code and transaction code go only here.
	TokenEndpoint fapi.URL

	// RevocationEndpoint, if set, is its revocation endpoint (RFC 7009),
	// for RevokeToken.
	RevocationEndpoint fapi.URL

	// DPoPAlgorithm signs DPoP proofs, with Dependencies.Keys' key for
	// keys.DPoPProofSigning. Required. An extension algorithm needs
	// ExtensionAlgorithms; ML-DSA doesn't sign DPoP proofs.
	DPoPAlgorithm fapi.SignatureAlgorithm

	// BearerTokens is whether a Bearer access token is taken. Required:
	// see BearerTokensAccepted for what taking one risks.
	BearerTokens BearerTokens

	// Limits bounds each call: HTTPTimeout and MaxHTTPResponseBytes are
	// required. MaxClockSkew must not be negative; under
	// AssuranceProduction it must be from 10 to 60 seconds, as for a
	// Client, and Dependencies.Clock must read within it of the system's
	// time. RecommendedLimits() sets all three; a PublicClient uses no
	// other field.
	Limits Limits

	// ExtensionAlgorithms allows an extension algorithm as DPoPAlgorithm,
	// as Config.ExtensionAlgorithms does.
	ExtensionAlgorithms bool

	// Assurance is required. AssuranceProduction applies Config's
	// production checks to what a PublicClient uses: https for Issuer,
	// TokenEndpoint and RevocationEndpoint (one parsed with
	// fapi.AllowLoopbackHTTP is refused) on a host that isn't loopback
	// ("localhost", a name under ".localhost", or a loopback IP
	// literal, which the hardened transport never dials),
	// Limits.MaxClockSkew's bounds, crypto/rand, Dependencies.Keys'
	// custody, Dependencies.HTTP's hardening and the clock.
	Assurance AssuranceLevel
}

// PublicClientDependencies is what a PublicClient uses, as Dependencies
// is for a Client.
type PublicClientDependencies struct {
	// Keys holds the DPoP key (keys.DPoPProofSigning) the tokens are
	// bound to. Required. Keep the key for as long as the tokens: a
	// refresh token issued to a public client is bound to it too (RFC
	// 9449 §5).
	Keys keys.KeyManager

	// HTTP, Clock, Random and DPoPNonceCache are as Dependencies' fields
	// of the same names: all but DPoPNonceCache are required, and a nil
	// DPoPNonceCache is a NewInMemoryDPoPNonceCache. Share the cache with
	// a Client for the same authorization server, and a nonce it obtains
	// serves both.
	HTTP           fapihttp.HTTPClient
	Clock          Clock
	Random         io.Reader
	DPoPNonceCache DPoPNonceCache
}

// PublicClient redeems OpenID4VCI 1.0 pre-authorized codes, refreshes
// and revokes the tokens, and presents the access token to a protected
// resource, for a wallet that authenticates no client at the token
// endpoint: one using an authorization server that redeems a
// code anonymously (OpenID4VCI 1.0 §6.1, its
// pre-authorized_grant_anonymous_access_supported metadata). That is
// outside FAPI 2.0 and HAIP 1.0, which authenticate every client; a
// Client, which always does, redeems a code with a Wallet Attestation
// instead (Client.ExchangePreAuthorizedCode).
//
// Its requests carry DPoP proofs from Dependencies.Keys, retry once for
// a DPoP nonce challenge, and travel over the same hardened transport as
// a Client's. It's bound to one authorization server: create one per
// server, and per DPoP key. NewPublicTokenSetSealer seals its token sets
// for storage.
type PublicClient struct {
	cfg  PublicClientConfig
	core *Client // the transport, DPoP and nonce machinery a Client uses
}

// NewPublicClient validates cfg and deps and returns a PublicClient.
func NewPublicClient(cfg PublicClientConfig, deps PublicClientDependencies) (*PublicClient, error) {
	core, err := publicClientCore(cfg, deps)
	if err != nil {
		return nil, err
	}
	return &PublicClient{cfg: cfg, core: core}, nil
}

// publicClientCore is the Client whose machinery a PublicClient sends
// with: its issuer, endpoints, DPoP algorithm and limits, and no client
// authentication of its own (a PublicClient builds every form itself).
func publicClientCore(cfg PublicClientConfig, deps PublicClientDependencies) (*Client, error) {
	if err := validatePublicClientConfig(cfg); err != nil {
		return nil, err
	}
	core := Config{
		Issuer:              cfg.Issuer,
		Endpoints:           Endpoints{Token: cfg.TokenEndpoint, Revocation: cfg.RevocationEndpoint},
		Algorithms:          Algorithms{DPoP: cfg.DPoPAlgorithm},
		SenderConstrain:     storage.SenderConstrainDPoP,
		Limits:              cfg.Limits,
		ExtensionAlgorithms: cfg.ExtensionAlgorithms,
		Assurance:           cfg.Assurance,
		OAuthOnly:           true,
	}
	if err := validatePublicClientCore(core); err != nil {
		return nil, err
	}
	if !cfg.ExtensionAlgorithms {
		if path, alg, found := extalg.Find(core); found {
			return nil, extalg.Refused("client", publicClientConfigPath(path), "PublicClientConfig.ExtensionAlgorithms", alg)
		}
	}
	if path, alg, found := extalg.FindRestricted(core); found {
		return nil, extalg.RestrictedRefused("client", publicClientConfigPath(path), alg)
	}
	if err := jose.CheckAlgorithmAvailable(cfg.DPoPAlgorithm); err != nil {
		return nil, fmt.Errorf("client: PublicClientConfig.DPoPAlgorithm: %w", err)
	}
	if err := validatePublicClientDependencies(cfg, deps); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), keyCheckTimeout)
	defer cancel()
	if err := checkSigningKey(ctx, deps.Keys, signingKeyCheck{keys.DPoPProofSigning, cfg.DPoPAlgorithm}, minRSAModulusBits(core)); err != nil {
		return nil, fmt.Errorf("client: PublicClientDependencies.Keys has no usable %v key for %v: %w", keys.DPoPProofSigning, cfg.DPoPAlgorithm, err)
	}
	coreDeps := Dependencies{Keys: deps.Keys, HTTP: nofollow.Client(deps.HTTP), Clock: deps.Clock, Random: deps.Random, DPoPNonceCache: deps.DPoPNonceCache}
	if coreDeps.DPoPNonceCache == nil {
		coreDeps.DPoPNonceCache = NewInMemoryDPoPNonceCache()
	}
	return &Client{cfg: core, deps: coreDeps, challenge: &latestChallenge{}}, nil
}

// publicClientConfigPath names the PublicClientConfig field behind path,
// a field of the core Config publicClientCore builds (as extalg reports
// one): Algorithms.DPoP is PublicClientConfig.DPoPAlgorithm, and every
// other field the core takes keeps its name.
func publicClientConfigPath(path string) string {
	if path == "Algorithms.DPoP" {
		return "PublicClientConfig.DPoPAlgorithm"
	}
	return "PublicClientConfig." + path
}

func validatePublicClientConfig(cfg PublicClientConfig) error {
	switch {
	case cfg.Issuer.IsZero():
		return errors.New("client: PublicClientConfig.Issuer is required")
	case cfg.TokenEndpoint.IsZero():
		return errors.New("client: PublicClientConfig.TokenEndpoint is required")
	case !cfg.DPoPAlgorithm.IsValid():
		return errors.New("client: PublicClientConfig.DPoPAlgorithm is required")
	case cfg.BearerTokens != BearerTokensRefused && cfg.BearerTokens != BearerTokensAccepted:
		return errors.New("client: PublicClientConfig.BearerTokens must be BearerTokensRefused or BearerTokensAccepted")
	case cfg.Limits.HTTPTimeout <= 0:
		return errors.New("client: PublicClientConfig.Limits.HTTPTimeout must be positive")
	case cfg.Limits.MaxHTTPResponseBytes <= 0:
		return errors.New("client: PublicClientConfig.Limits.MaxHTTPResponseBytes must be positive")
	case cfg.Assurance != AssuranceDevelopment && cfg.Assurance != AssuranceProduction:
		return errors.New("client: PublicClientConfig.Assurance must be AssuranceDevelopment or AssuranceProduction")
	}
	return nil
}

// validatePublicClientCore makes New's checks of the Config fields a
// PublicClient sets: an issuer without a query, AssuranceProduction's
// https and non-loopback rules for the issuer and endpoints, and
// MaxClockSkew's bounds, before checkClock compares the clock with it.
// Its errors name PublicClientConfig's fields.
func validatePublicClientCore(core Config) error {
	if err := checkIssuerHasNoQuery("PublicClientConfig", core.Issuer); err != nil {
		return err
	}
	for _, e := range []struct {
		name string
		u    fapi.URL
	}{
		{"PublicClientConfig.Issuer", core.Issuer},
		{"PublicClientConfig.TokenEndpoint", core.Endpoints.Token},
		{"PublicClientConfig.RevocationEndpoint", core.Endpoints.Revocation},
	} {
		if err := checkProductionURL(core.Assurance, e.name, e.u.URL()); err != nil {
			return err
		}
	}
	if err := negativeClockSkewError(publicConfigLimits, core.Limits.MaxClockSkew); err != nil {
		return err
	}
	if core.Assurance == AssuranceProduction {
		return productionClockSkewError(publicConfigLimits, core.Limits.MaxClockSkew)
	}
	return nil
}

// publicConfigLimits is PublicClientConfig.Limits as an error names it.
const publicConfigLimits = "PublicClientConfig.Limits"

func validatePublicClientDependencies(cfg PublicClientConfig, deps PublicClientDependencies) error {
	if found, ok := depcheck.FindTypedNil(deps); ok {
		return fmt.Errorf("client: %s is a nil %s", found.Name, found.Type)
	}
	switch {
	case deps.Keys == nil:
		return errors.New("client: PublicClientDependencies.Keys is required")
	case deps.HTTP == nil:
		return errors.New("client: PublicClientDependencies.HTTP is required")
	case deps.Clock == nil:
		return errors.New("client: PublicClientDependencies.Clock is required")
	case deps.Random == nil:
		return errors.New("client: PublicClientDependencies.Random is required")
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	return errors.Join(
		checkRandom("PublicClientDependencies", deps.Random), checkClock("PublicClientDependencies", publicConfigLimits, deps.Clock, cfg.Limits.MaxClockSkew),
		checkKeyCustody("PublicClientDependencies.Keys", deps.Keys), checkHTTPHardening("PublicClientDependencies", deps.HTTP),
	)
}

// ExchangePreAuthorizedCode redeems an OpenID4VCI 1.0 pre-authorized
// code (§6.1) at PublicClientConfig.TokenEndpoint with no client
// authentication, presenting a DPoP proof the tokens are bound to, as
// Client.ExchangePreAuthorizedCode does for a client that
// authenticates: req is checked the same way, the result is a TokenSet
// for RefreshTokens and RevokeToken, and a refused code or transaction
// code is a *Error whose ServerResponse carries the server's error code
// and HTTP status. The result's TokenType is "DPoP", or "Bearer" under
// BearerTokensAccepted when the server issued one. An ID token in the
// response is refused: a PublicClient has no issuer keys to check it
// with, and this grant has no reason to issue one.
func (p *PublicClient) ExchangePreAuthorizedCode(ctx context.Context, req PreAuthorizedCodeRequest) (TokenSet, error) {
	params, reqErr := preAuthorizedCodeParameters(req)
	if reqErr != nil {
		return TokenSet{}, reqErr
	}
	result, err := p.redeem(ctx, params)
	if err != nil {
		return TokenSet{}, err
	}
	result.Resource = slices.Clone(req.Resource)
	return result, nil
}

// RefreshTokens redeems req.Tokens' refresh token (RFC 6749 §6) with no
// client authentication: the DPoP proof stands in for it, since the
// server bound the refresh token to the DPoP key when it issued it to a
// public client (RFC 9449 §5). req.Scope and req.Resource narrow the new
// access token as they do for Client.RefreshTokens, and req.Tokens must
// be from PublicClientConfig.Issuer. The result keeps req.Tokens'
// refresh token when the server returns none.
func (p *PublicClient) RefreshTokens(ctx context.Context, req RefreshTokenRequest) (TokenSet, error) {
	if !req.Tokens.HasRefreshToken || req.Tokens.RefreshToken.Reveal() == "" {
		return TokenSet{}, newError(ErrorInvalidRequest, "the token set has no refresh token", nil)
	}
	if issuerErr := p.core.checkTokenSetIssuer(req.Tokens); issuerErr != nil {
		return TokenSet{}, issuerErr
	}
	params, resources, paramsErr := refreshParameters(req)
	if paramsErr != nil {
		return TokenSet{}, paramsErr
	}
	result, err := p.redeem(ctx, params)
	if err != nil {
		return TokenSet{}, err
	}
	result.Resource = slices.Clone(resources)
	if len(req.Scope) > 0 {
		result.Scope = grantedScope(result.Scope, req.Scope)
	} else if result.Scope == "" {
		result.Scope = req.Tokens.Scope
	}
	if !result.HasRefreshToken {
		result.RefreshToken, result.HasRefreshToken = req.Tokens.RefreshToken, true
	}
	return result, nil
}

// RevokeToken revokes tokens' refresh token at
// PublicClientConfig.RevocationEndpoint (RFC 7009) with no client
// authentication, which RFC 7009 §5 lets a server accept from a public
// client. It fails with
// ErrorRevocationNotSupported when there is no revocation endpoint, and
// refuses a TokenSet without a refresh token or from another issuer, as
// Client.RevokeToken does.
func (p *PublicClient) RevokeToken(ctx context.Context, tokens TokenSet) error {
	if p.cfg.RevocationEndpoint.IsZero() {
		return newError(ErrorRevocationNotSupported, "the authorization server has no revocation endpoint", nil)
	}
	if !tokens.HasRefreshToken || tokens.RefreshToken.Reveal() == "" {
		return newError(ErrorInvalidRequest, "the token set has no refresh token", nil)
	}
	if issuerErr := p.core.checkTokenSetIssuer(tokens); issuerErr != nil {
		return issuerErr
	}
	form := par.EncodeForm(map[string]string{"token": tokens.RefreshToken.Reveal(), "token_type_hint": "refresh_token"})
	body, status, header, err := p.core.postForm(ctx, p.cfg.RevocationEndpoint.String(), form, nil)
	if err != nil {
		return newError(ErrorInternal, "token revocation request failed", err)
	}
	if status != http.StatusOK {
		return parErrorFromResponse(status, header, body)
	}
	return nil
}

// ProtectedResource returns a ResourceClient bound to tokens' access
// token, for requests to a protected resource such as a Credential
// Issuer's Credential Endpoint (OpenID4VCI 1.0 §8), as
// Client.ProtectedResource does for a Client. ResourceClient.Do sends
// each request with "Authorization: DPoP <token>" and a DPoP proof
// signed with Dependencies.Keys' DPoP key, the one the token is bound
// to, carrying "ath" for the token (RFC 9449 §7.1); it retries once for
// a use_dpop_nonce challenge, keeps the resource server's nonce in
// Dependencies.DPoPNonceCache, is bounded by Limits.HTTPTimeout and
// Limits.MaxHTTPResponseBytes, needs an https URL on a host that isn't
// loopback (loopback, over http or https, only under
// AssuranceDevelopment), and never follows a redirect.
//
// A Bearer token set (TokenType "Bearer", which ExchangePreAuthorizedCode
// and RefreshTokens return only under BearerTokensAccepted) is sent as
// "Authorization: Bearer <token>" with no DPoP proof, as a Client under
// SenderConstrainMTLS sends its tokens: the token is bound to no key, so
// the DPoP scheme, which presents a token bound to the proof's key,
// doesn't apply (RFC 9449 §7.1), and Do answers no nonce challenge.
// Under BearerTokensRefused a Bearer token set gives a ResourceClient
// whose every Do fails with ErrorInvalidRequest, sending nothing. Any
// other token set, including one built by hand with no TokenType, is
// sent with a DPoP proof.
//
// A token set that records another issuer than PublicClientConfig.Issuer,
// or that has no access token, gives a ResourceClient whose every Do
// fails with ErrorInvalidRequest, sending nothing, as
// Client.ProtectedResource's does; one built by hand that records no
// issuer is used as given.
func (p *PublicClient) ProtectedResource(tokens TokenSet) *ResourceClient {
	bearer := strings.EqualFold(tokens.TokenType, "Bearer")
	if bearer && p.cfg.BearerTokens != BearerTokensAccepted {
		return &ResourceClient{client: p.core, err: newError(ErrorInvalidRequest, "the token set holds a Bearer access token, which this client refuses (BearerTokensRefused)", nil)}
	}
	rc := p.core.ProtectedResource(tokens)
	rc.bearer = bearer
	return rc
}

// redeem sends a token request of params with a DPoP proof, retrying a
// DPoP nonce challenge once, and decodes the response.
func (p *PublicClient) redeem(ctx context.Context, params map[string]string) (TokenSet, error) {
	dpopSigner, _, err := p.core.newSigner(ctx, keys.DPoPProofSigning, p.cfg.DPoPAlgorithm)
	if err != nil {
		return TokenSet{}, newError(ErrorInternal, "failed to resolve DPoP signing key", err)
	}
	tokenURL := p.cfg.TokenEndpoint.URL()
	form := encodeForm(params)
	build := func() ([]byte, map[string]string, error) { return form, nil, nil }
	body, status, header, sendErr := p.core.postWithASChallenges(ctx, form, nil, build,
		func(form []byte, nonce string, headers map[string]string) ([]byte, int, http.Header, error) {
			return p.core.postTokenRequestWithDPoP(ctx, dpopSigner, &tokenURL, form, nonce, headers)
		}, errTokenRequestFailed, "failed to build token request")
	if sendErr != nil {
		return TokenSet{}, sendErr
	}
	if status != http.StatusOK {
		return TokenSet{}, parErrorFromResponse(status, header, body)
	}
	return p.tokenSet(body)
}

// tokenSet decodes a successful token response: a DPoP access token, or
// a Bearer one under BearerTokensAccepted, and no ID token.
func (p *PublicClient) tokenSet(body []byte) (TokenSet, error) {
	raw, err := decodeTokenResponse(body)
	if err != nil {
		return TokenSet{}, newError(ErrorInvalidResponse, "malformed token response", err)
	}
	var tokenType string
	switch {
	case strings.EqualFold(raw.TokenType, "DPoP"):
		tokenType = "DPoP"
	case strings.EqualFold(raw.TokenType, "Bearer") && p.cfg.BearerTokens == BearerTokensAccepted:
		tokenType = "Bearer"
	default:
		return TokenSet{}, newError(ErrorInvalidResponse, "token response token_type is not DPoP", nil)
	}
	if raw.IDToken != "" {
		return TokenSet{}, newError(ErrorInvalidResponse, "token response carries an id_token, which a public client has no keys to check", nil)
	}
	result := TokenSet{
		AccessToken:          fapi.NewSecret(raw.AccessToken),
		TokenType:            tokenType,
		Scope:                raw.Scope,
		AuthorizationDetails: raw.AuthorizationDetails,
		ObtainedAt:           p.core.deps.Clock.Now(),
		Issuer:               p.cfg.Issuer.String(),
	}
	if raw.ExpiresIn > 0 {
		result.ExpiresIn = expiresInDuration(raw.ExpiresIn)
		result.HasExpiresIn = true
	}
	if raw.RefreshToken != "" {
		result.RefreshToken = fapi.NewSecret(raw.RefreshToken)
		result.HasRefreshToken = true
	}
	return result, nil
}
