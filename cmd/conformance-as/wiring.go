package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/fapitest"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// federationSigningAlgorithm is the algorithm this binary self-issues
// its Entity Configuration with, and requires of an
// automatically-registered client's own openid_relying_party
// private_key_jwt registration — matches every other algorithm choice
// in this binary (server.RecommendedAlgorithms()'s own ES256 default).
const federationSigningAlgorithm = fapi.ES256

// federationStatementLifetime/federationMaxStatementLifetime/
// federationMaxPathLength/federationMaxCacheAge bound this binary's own
// federation.SelfIssuer/federation.Resolver — see server.FederationConfig/
// AutomaticRegistrationConfig for what each configures. Generous, fixed
// values: this binary's own federation posture isn't a conformance-run
// dimension the way -ciba/-mtls are, so unlike Algorithms/Limits (see
// Config's own doc comment) there's no server.Recommended* federation
// equivalent to defer to yet.
const (
	federationStatementLifetime    = time.Hour
	federationMaxStatementLifetime = 2 * time.Hour
	federationMaxPathLength        = 5
	federationMaxAuthorityHints    = 5
	federationMaxCacheAge          = 5 * time.Minute
)

// buildFederationFetcher builds this binary's own outbound TLS client
// for reaching another federation peer over docker-compose's private
// network (peerCertPool, pinned to the shared self-signed cert
// RootCAs when one is actually configured — resolved.TLSCertFile,
// empty under -insecure-http, where there's no TLS to verify at all —
// rather than InsecureSkipVerify), federationFetcherCfg (fapihttp.FetcherConfig's
// own shared template for every federation peer fetch this binary
// makes, AllowedPrivateHosts deliberately left unset here — see below
// for why), and, when appropriate, the static federationFetcher itself.
//
// federationFetcher is nil when resolved.Federation == nil (nothing
// needs it), or when federationTrustAnchorAdmin is set: in that case
// dynamicFederationClients builds its own fetcher fresh on every
// rebuild instead, with AllowedPrivateHosts computed from the
// *current* trust anchor set rather than a fixed one from startup —
// federation.Resolver's own outbound Trust Chain walk crosses
// container boundaries within docker-compose's own private network
// the same way cmd/conformance-federation-trust-anchor's own /resolve
// endpoint does; see that binary's own doc comment for the full
// reasoning, and dynamicFederationClients' own doc comment for why a
// fixed set isn't enough once a Trust Anchor can be added at runtime.
// Never shared with ephemeral.NewClientKeySource's own fetcher — that
// one resolves a registered client's own, potentially arbitrary
// jwks_uri, and keeps its narrower, unmodified SSRF posture: no reason
// to widen what that unrelated path accepts.
func buildFederationFetcher(resolved ResolvedConfig, allowLoopbackHTTP, federationTrustAnchorAdmin bool) (federationFetcher *fapihttp.Fetcher, federationFetcherCfg fapihttp.FetcherConfig, peerCertPool *x509.CertPool, err error) {
	var peerHTTPClient *http.Client
	if resolved.Federation != nil {
		peerHTTPClient = &http.Client{Timeout: httpFetchTimeout}
		if resolved.TLSCertFile != "" {
			certPEM, err := os.ReadFile(resolved.TLSCertFile) // #nosec G304 -- operator's own -cert/tls.cert_file config value, not untrusted input
			if err != nil {
				return nil, fapihttp.FetcherConfig{}, nil, fmt.Errorf("federation: read cert file for peer trust pool: %w", err)
			}
			peerCertPool = x509.NewCertPool()
			if !peerCertPool.AppendCertsFromPEM(certPEM) {
				return nil, fapihttp.FetcherConfig{}, nil, fmt.Errorf("federation: no certificates found in %s", resolved.TLSCertFile)
			}
			peerHTTPClient.Transport = &http.Transport{TLSClientConfig: fapitest.PeerTLSConfig(peerCertPool, nil)}
		}
	}

	federationFetcherCfg = fapihttp.FetcherConfig{
		MaxResponseBytes:  1 << 20,
		RequestTimeout:    httpFetchTimeout,
		MaxRedirects:      2,
		AllowLoopbackHTTP: allowLoopbackHTTP,
	}
	if resolved.Federation != nil && !federationTrustAnchorAdmin {
		allowedPrivateHosts := make([]string, 0, len(resolved.Federation.TrustAnchors))
		for _, ta := range resolved.Federation.TrustAnchors {
			u, err := url.Parse(ta.EntityID)
			if err != nil {
				return nil, fapihttp.FetcherConfig{}, nil, fmt.Errorf("federation: trust anchor entity id %q: %w", ta.EntityID, err)
			}
			allowedPrivateHosts = append(allowedPrivateHosts, u.Hostname())
		}
		cfg := federationFetcherCfg
		cfg.AllowedPrivateHosts = allowedPrivateHosts
		federationFetcher, err = fapihttp.NewFetcher(peerHTTPClient, cfg)
		if err != nil {
			return nil, fapihttp.FetcherConfig{}, nil, err
		}
	}
	return federationFetcher, federationFetcherCfg, peerCertPool, nil
}

// newServerMux builds the full server.Server + HTTP router wiring from a
// resolved config — everything main needs before it can start listening.
// Factored out so the end-to-end smoke test can stand up the exact same
// wiring main.go uses, against its own TLS listener, without going
// through flags or a config file on disk.
func newServerMux(resolved ResolvedConfig, allowLoopbackHTTP, dpopNonceChallenge, userinfoSigning, ciba, clientCredentialsGrant bool, cibaApprovalUIToken, federationTrustAnchorAdminToken string) (*http.ServeMux, error) {
	// The admin endpoint is on exactly when it has a token to check —
	// see federationTrustAnchorAdminHandler.
	federationTrustAnchorAdmin := federationTrustAnchorAdminToken != ""
	endpoints, err := buildEndpoints(resolved.Issuer, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	userinfoURL, err := buildUserInfoURL(resolved.Issuer, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	accountsURL, err := buildAccountsURL(resolved.Issuer, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	backchannelAuthenticationURL, err := buildBackchannelAuthenticationURL(resolved.Issuer, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	// Populated only under -mtls (resolved.MTLSEndpoints is the zero
	// value otherwise) — see buildMTLSUserInfoURL's own doc comment for
	// why this is computed here rather than folded into
	// server.MTLSEndpoints.
	var mtlsUserInfoURL *fapi.URL
	if !resolved.MTLSEndpoints.IsZero() {
		u, err := buildMTLSUserInfoURL(resolved.Issuer, resolved.MTLSListenAddr)
		if err != nil {
			return nil, err
		}
		mtlsUserInfoURL = &u
	}

	// server.RecommendedAlgorithms() (config.go) gives ID tokens and
	// JARM one algorithm each, ES256 — a single-entry set, which every
	// client is signed for without choosing one
	// (server.AlgorithmPolicy.IDToken) — and ephemeral.NewKeyManager
	// holds one key per purpose, under one algorithm.
	idTokenAlgorithm, err := onlyAlgorithm("id_token", resolved.Algorithms.IDToken)
	if err != nil {
		return nil, err
	}
	purposes := map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		// No Algorithms.AccessToken anymore — access-token signing is
		// JWTAccessTokens' own concern (see below), not Config's.
		// Reuses the same recommended value as IDToken (both ES256,
		// per server.RecommendedAlgorithms()) to keep PR #47's "one
		// official value, no override" intent intact.
		keys.AccessTokenSigning: idTokenAlgorithm,
		keys.IDTokenSigning:     idTokenAlgorithm,
	}
	if resolved.Profile == server.ProfileFAPISecurityWithMessageSigning {
		jarmAlgorithm, err := onlyAlgorithm("jarm", resolved.Algorithms.JARM)
		if err != nil {
			return nil, err
		}
		purposes[keys.JARMSigning] = jarmAlgorithm
	}
	if userinfoSigning {
		purposes[keys.UserInfoSigning] = idTokenAlgorithm
	}
	if resolved.Federation != nil {
		purposes[keys.FederationEntitySigning] = federationSigningAlgorithm
	}
	ephemeralKeys, err := ephemeral.NewKeyManager(purposes)
	if err != nil {
		return nil, err
	}
	var keyManager keys.KeyManager = ephemeralKeys
	interopIDTokenAlgorithms := resolved.Interop.idTokenAlgorithms()
	if len(interopIDTokenAlgorithms) > 0 {
		if keyManager, err = withIDTokenKeys(ephemeralKeys, interopIDTokenAlgorithms); err != nil {
			return nil, err
		}
	}

	fetcher, err := fapihttp.NewFetcher(&http.Client{Timeout: httpFetchTimeout}, fapihttp.FetcherConfig{
		MaxResponseBytes:  1 << 20,
		RequestTimeout:    httpFetchTimeout,
		MaxRedirects:      2,
		AllowLoopbackHTTP: allowLoopbackHTTP,
	})
	if err != nil {
		return nil, err
	}
	clientKeys, err := ephemeral.NewClientKeySource(fetcher, resolved.ClientKeys)
	if err != nil {
		return nil, err
	}

	federationFetcher, federationFetcherCfg, peerCertPool, err := buildFederationFetcher(resolved, allowLoopbackHTTP, federationTrustAnchorAdmin)
	if err != nil {
		return nil, err
	}

	algorithms := resolved.Algorithms
	// Interop runs only (InteropConfig.FAPI2IDTokens, ExtensionIDTokens):
	// PS256, EdDSA and Ed25519, or ES384, ES512, ML-DSA-65 and ML-DSA-87,
	// beside the recommended algorithm, each client naming its own.
	if len(interopIDTokenAlgorithms) > 0 {
		algorithms.IDToken = append(server.AlgorithmSet{idTokenAlgorithm}, interopIDTokenAlgorithms...)
	}
	// Interop runs only (InteropConfig.ExtensionClientSignatures): ES384,
	// ES512, ML-DSA-65 and ML-DSA-87 client assertions and request objects
	// beside FAPI 2.0's, each client naming its own.
	if resolved.Interop.ExtensionClientSignatures {
		algorithms.ClientAssertion = append(slices.Clone(algorithms.ClientAssertion), extensionClientSignatureAlgorithms...)
		algorithms.RequestObject = append(slices.Clone(algorithms.RequestObject), extensionClientSignatureAlgorithms...)
	}
	// Interop runs only (InteropConfig.Ed25519ClientSignatures): RFC
	// 9864's name for EdDSA's Ed25519 variant, for client assertions,
	// request objects and DPoP proofs, beside the recommended three.
	if resolved.Interop.Ed25519ClientSignatures {
		algorithms.ClientAssertion = append(slices.Clone(algorithms.ClientAssertion), fapi.Ed25519)
		algorithms.RequestObject = append(slices.Clone(algorithms.RequestObject), fapi.Ed25519)
		algorithms.DPoPProof = append(server.RecommendedAlgorithmSet(), fapi.Ed25519)
	}
	// Off by default (main.go's -userinfo-signing flag): the FAPI 2.0
	// Security Profile doesn't require signed UserInfo responses, so
	// this stays a worked-example opt-in rather than part of
	// RecommendedAlgorithms — reuses the same algorithm as ID tokens,
	// the same "one official value, no override" precedent as
	// AccessTokenSigning above.
	if userinfoSigning {
		algorithms.UserInfo = server.AlgorithmSet{idTokenAlgorithm}
	}
	limits := resolved.Limits
	// Off by default (main.go's -ciba flag): CIBA isn't part of the
	// FAPI 2.0 Security Profile itself, so this stays a worked-example
	// opt-in like -userinfo-signing above — reuses the same algorithm
	// as ID tokens for the same "one official value, no override"
	// reason.
	if ciba {
		endpoints.BackchannelAuthentication = backchannelAuthenticationURL
		// The full recommended set (ES256/PS256/EdDSA), not just
		// IDToken's single value: unlike UserInfo signing (this
		// server's own choice), this is a client-verification
		// allow-list — the same role ClientAssertion/RequestObject's
		// own algorithm sets play, including a PS256-registered test
		// client's own backchannel authentication requests.
		algorithms.BackchannelAuthenticationRequest = server.RecommendedAlgorithmSet()
		limits.BackchannelAuthenticationRequestLifetime = backchannelAuthenticationRequestLifetime
		limits.MaxBackchannelAuthenticationRequestLifetime = maxBackchannelAuthenticationRequestLifetime
		limits.BackchannelAuthenticationPollInterval = backchannelAuthenticationPollInterval
	}
	// Off by default (main.go's -token-revocation flag): RFC 7009 isn't
	// part of the FAPI 2.0 Security Profile itself, so this stays an
	// opt-in like -ciba above. The mTLS alias, when there is an mTLS
	// listener, is on it at the same path.
	mtlsEndpoints := resolved.MTLSEndpoints
	if resolved.TokenRevocation {
		if endpoints.Revocation, err = buildRevocationURL(resolved.Issuer, allowLoopbackHTTP); err != nil {
			return nil, err
		}
		if mtlsUserInfoURL != nil {
			if mtlsEndpoints.Revocation, err = fapi.ParseEndpointURL(strings.TrimSuffix(mtlsUserInfoURL.String(), "/userinfo") + "/revoke"); err != nil {
				return nil, err
			}
		}
	}
	rarRegistry, err := newSampleRARRegistry()
	if err != nil {
		return nil, err
	}
	subjects, pairwiseDeriver, err := pairwiseSubjects(resolved.PairwiseSubjects)
	if err != nil {
		return nil, err
	}
	srvCfg := server.Config{
		Subjects:      subjects,
		Issuer:        resolved.Issuer,
		Endpoints:     endpoints,
		MTLSEndpoints: mtlsEndpoints,
		Profile:       resolved.Profile,
		Algorithms:    algorithms,
		Limits:        limits,
		// These storage implementations are honestly non-durable
		// in-memory maps. AssuranceProduction would make server.New
		// reject them via checkStoreAssurance — do not change this to
		// AssuranceProduction without also implementing
		// storage.StoreAssurance on every store constructed below.
		Assurance:           server.AssuranceDevelopment,
		ExtensionAlgorithms: resolved.Interop.extensionAlgorithms(),
		RAR:                 rarRegistry,
		// Off by default (main.go's -client-credentials-grant flag) — RFC
		// 6749 §4.4 isn't part of the FAPI 2.0 Security Profile itself,
		// so this stays a worked-example opt-in like -ciba/-userinfo-signing
		// above.
		ClientCredentialsGrant: clientCredentialsGrant,
		// With -ciba, a CIBA client's assertion may name an endpoint URL
		// where CIBA uses client authentication, since the OIDF
		// FAPI-CIBA suite's assertions do, with no typ: the backchannel
		// authentication endpoint URL at that endpoint (the issuer for
		// the first client, and the token endpoint URL for the second,
		// in fapi-ciba-id1 and fapi-ciba-id1-refresh-token), as CIBA
		// Core 1.0 §7.1 allows there, and the token endpoint's mTLS
		// alias, or its URL where none is published, in every token
		// request, refresh included, which §7.1 doesn't cover. Every
		// other assertion must still name the issuer alone (RFC 10070
		// §4), and so must these under InteropConfig.IssuerAudienceOnly.
		CIBAEndpointURLAudiences: ciba && !resolved.Interop.IssuerAudienceOnly,
	}
	// autoRegLimits/autoRegCfg carry the values that would normally go
	// straight into srvCfg.AutomaticRegistration (letting server.New
	// build its own immutable AutomaticClientRepository internally) —
	// under federationTrustAnchorAdmin, srvCfg.AutomaticRegistration is
	// instead left at its zero value (server.New skips that internal
	// construction entirely) and these same values feed
	// newDynamicFederationClients below, once clientRepo/clientKeys
	// exist to use as its own Underlying. See
	// dynamicFederationClients' own doc comment for why.
	var autoRegLimits federation.Limits
	var autoRegCfg fedregistration.AutomaticRegistrationConfig
	if resolved.Federation != nil {
		srvCfg.Federation = server.FederationConfig{
			EntityID:       resolved.Federation.EntityID,
			AuthorityHints: resolved.Federation.AuthorityHints,
			Lifetime:       federationStatementLifetime,
			Algorithm:      federationSigningAlgorithm,
		}
		autoRegLimits = federation.Limits{
			MaxPathLength:        federationMaxPathLength,
			MaxAuthorityHints:    federationMaxAuthorityHints,
			MaxStatementLifetime: federationMaxStatementLifetime,
			MaxClockSkew:         resolved.Limits.MaxClockSkew,
		}
		autoRegCfg = fedregistration.AutomaticRegistrationConfig{
			AllowedScopes:             resolved.Federation.AllowedScopes,
			MaxCacheAge:               federationMaxCacheAge,
			ClientAssertionAlgorithms: srvCfg.Algorithms.ClientAssertion,
			RequestObjectAlgorithms:   srvCfg.Algorithms.RequestObject,
			IDTokenSigningAlgorithms:  srvCfg.Algorithms.IDToken,
			UserInfoSigningAlgorithms: srvCfg.Algorithms.UserInfo,

			IDTokenEncryptionKeyManagementAlgorithms:      srvCfg.Algorithms.IDTokenEncryptionKeyManagement,
			IDTokenEncryptionContentEncryptionAlgorithms:  srvCfg.Algorithms.IDTokenEncryptionContentEncryption,
			UserInfoEncryptionKeyManagementAlgorithms:     srvCfg.Algorithms.UserInfoEncryptionKeyManagement,
			UserInfoEncryptionContentEncryptionAlgorithms: srvCfg.Algorithms.UserInfoEncryptionContentEncryption,
		}
		if resolved.Profile == server.ProfileFAPISecurityWithMessageSigning {
			autoRegCfg.AuthorizationResponseSigningAlgorithms = srvCfg.Algorithms.JARM
		}
		if !federationTrustAnchorAdmin {
			srvCfg.AutomaticRegistration = server.AutomaticRegistrationConfig{
				TrustAnchors:         resolved.Federation.TrustAnchors,
				AllowedScopes:        resolved.Federation.AllowedScopes,
				MaxPathLength:        federationMaxPathLength,
				MaxAuthorityHints:    federationMaxAuthorityHints,
				MaxStatementLifetime: federationMaxStatementLifetime,
				MaxClockSkew:         resolved.Limits.MaxClockSkew,
				MaxCacheAge:          federationMaxCacheAge,
			}
		}
	}
	replayStore := memstore.NewReplayStore()
	revocationStore := memstore.NewRevocationStore()
	identityClaims := newStaticIdentityClaims(resolved.DefaultSubject, server.SystemClock{})
	clientRepo := memstore.NewClientRepository(resolved.Clients)

	// dynClients is non-nil only under federationTrustAnchorAdmin — see
	// dynamicFederationClients' own doc comment. It wraps clientRepo/
	// clientKeys as its own Underlying, exactly mirroring what
	// server.New would otherwise build internally from
	// srvCfg.AutomaticRegistration (left at its zero value in that
	// case, above, so server.New skips its own construction).
	var dynClients *dynamicFederationClients
	if resolved.Federation != nil && federationTrustAnchorAdmin {
		var err error
		dynClients, err = newDynamicFederationClients(resolved.Federation.TrustAnchors, clientRepo, clientKeys, dynamicFederationClientsConfig{
			PeerCertPool: peerCertPool, HTTPTimeout: httpFetchTimeout, FetcherCfg: federationFetcherCfg,
			Limits: autoRegLimits, AutoCfg: autoRegCfg, Clock: federation.SystemClock{},
		})
		if err != nil {
			return nil, fmt.Errorf("federation trust anchor admin: %w", err)
		}
	}

	// Which server.AccessTokenIssuer this run uses — see main.go's
	// -access-token-format flag. The protected-resource verifier built
	// below (serverresource.NewVerifier) mirrors it: the same
	// memstore.AccessTokenStore for opaque tokens, or keyManager itself
	// (via keys.LocalIssuerKeys) for JWTs — never looped back over HTTP
	// to this binary's own /jwks, whose self-signed cert a standard
	// net/http.Client doesn't trust. See resource.go's userinfoHandler
	// doc comment for why this conformance binary hosts its own
	// protected-resource verification alongside the AS itself.
	var srvAccessTokens server.AccessTokenIssuer
	switch resolved.AccessTokenFormat {
	case AccessTokenFormatJWT:
		jwtIssuer, err := server.NewJWTAccessTokens(keyManager, idTokenAlgorithm)
		if err != nil {
			return nil, err
		}
		srvAccessTokens = jwtIssuer
	case AccessTokenFormatOpaque:
		opaqueIssuer, err := server.NewOpaqueAccessTokens(memstore.NewAccessTokenStore())
		if err != nil {
			return nil, err
		}
		srvAccessTokens = opaqueIssuer
	default:
		return nil, fmt.Errorf("conformance-as: unknown access token format %q", resolved.AccessTokenFormat)
	}

	transactions := memstore.NewTransactionStore()
	var clientTrust server.ClientCertificateTrust = server.NoClientCertificateChainTrust{}
	if resolved.ClientCAs != nil {
		clientTrust = server.TrustedClientCAs{Roots: resolved.ClientCAs, Revocation: server.NoClientCertificateRevocationCheck{}}
	}

	srvDeps := server.Dependencies{
		Clients:                clientRepo,
		Transactions:           transactions,
		Grants:                 memstore.NewGrantStore(),
		Replay:                 replayStore,
		ClientKeys:             clientKeys,
		Keys:                   keyManager,
		AccessTokens:           srvAccessTokens,
		Revocation:             revocationStore,
		ClientCertificateTrust: clientTrust,
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
		IdentityClaims:         identityClaims,
		// Inert unless a request actually sends authorization_details,
		// same as RAR itself (srvCfg.RAR above) — see sampleRARPolicy's
		// own doc comment for why this reference binary always grants
		// everything requested rather than modeling a real per-client
		// policy. AuthorizationCodeRARPolicy/CIBARARPolicy are the
		// Authorization Code and CIBA grants' own independent
		// request-time gates; without them, every request naming
		// authorization_details on either grant would now be refused
		// outright (RARPolicy's own "unconfigured is not permissive"
		// stance).
		ClientCredentialsRARPolicy: sampleRARPolicy{},
		AuthorizationCodeRARPolicy: sampleRARPolicy{},
		CIBARARPolicy:              sampleRARPolicy{},
		// Only required when srvCfg.AutomaticRegistration.TrustAnchors
		// is set (above) — nil otherwise (resolved.Federation == nil),
		// matching AutomaticRegistration's own nil zero value. A
		// separate fetcher from ephemeral.NewClientKeySource's own —
		// see federationFetcher's own doc comment above for why.
		FederationHTTP: federationFetcher,
		// nil unless -pairwise-subjects; see pairwiseSubjects.
		PairwiseSubjects: pairwiseDeriver,
		// Read before /authorize writes anything, so a request_uri no
		// interaction can be begun for leaves no interaction slot in
		// replayStore.
		PushedRequestLookup: memstore.NewPushedRequestLookup(transactions),
	}
	if dynClients != nil {
		srvDeps.Clients = dynClients
		srvDeps.ClientKeys = dynClients
	}
	// On by default (main.go's -dpop-nonce-challenge flag), as a
	// production deployment's server.New requires: client.ExchangeCode
	// retries a use_dpop_nonce challenge, and so does the OIDF suite's
	// FAPI2 AS-plan client at PAR, the token endpoint and the protected
	// resource. -dpop-nonce-challenge=false declines with
	// server.NoDPoPNonces{}, as a production deployment without nonces
	// would have to. A separate nonce store from the resource side's:
	// PAR/token (this server's own role, RFC 9449 §8) and /userinfo
	// (the resource role, §9) are logically distinct nonce spaces, even
	// though this one demo binary happens to host both.
	srvDeps.Nonces = server.NoDPoPNonces{}
	if dpopNonceChallenge {
		srvCfg.Limits.DPoPNonceLifetime = dpopNonceLifetime
		srvDeps.Nonces = memstore.NewNonceStore()
	}
	if ciba {
		srvDeps.Backchannel = memstore.NewBackchannelAuthenticationStore()
		// A client registered storage.BackchannelTokenDeliveryModePoll
		// (config.go's own default) never triggers a Notify call at
		// all, so wiring the real notifier unconditionally here is safe
		// regardless of which delivery mode any given registered client
		// actually uses.
		srvDeps.BackchannelNotifier = newHTTPBackchannelNotifier()
	}
	srv, err := server.New(srvCfg, srvDeps)
	if err != nil {
		return nil, err
	}

	// The protected-resource verifier mirrors srv's own access-token
	// format, revocation store, replay store, clock and DPoP limits.
	// Nonce challenges follow -dpop-nonce-challenge (on by default),
	// with a store of the resource side's own; with it off,
	// serverresource.NewVerifier follows the server's
	// server.NoDPoPNonces{} and declines too.
	resourceURLs, err := protectedResourceURLs(userinfoURL, accountsURL, mtlsUserInfoURL)
	if err != nil {
		return nil, err
	}
	resourceOpts := serverresource.Options{ResourceURLs: resourceURLs}
	if dpopNonceChallenge {
		resourceOpts.Nonces = memstore.NewNonceStore()
		resourceOpts.NonceLifetime = dpopNonceLifetime
	}
	resourceVerifier, err := serverresource.NewVerifier(srvCfg, srvDeps, resourceOpts)
	if err != nil {
		return nil, err
	}

	consent := newConsentHandler(srv, clientRepo, server.SystemClock{}, resolved.DefaultSubject)
	backchannel := newBackchannelHandler(srv, server.SystemClock{}, resolved.DefaultSubject)
	userinfoURLValue := userinfoURL.URL()
	if ciba {
		backchannel.approverPins = resolved.CIBAApprovalCertificateThumbprints
	}
	// Interop runs only (InteropConfig.UnusedAKPKey): a key nothing is
	// signed with, published beside the server's own.
	var extraJWKS []json.RawMessage
	if resolved.Interop.UnusedAKPKey {
		akp, err := unusedAKPKey()
		if err != nil {
			return nil, err
		}
		extraJWKS = append(extraJWKS, akp)
	}
	return newRouter(srv, consent, backchannel, resolved.AdvertisedScopes, resourceVerifier, &userinfoURLValue, mtlsUserInfoURL, identityClaims, userinfoSigning, cibaApprovalUIToken, resolved.Federation != nil, dynClients, federationTrustAnchorAdminToken, extraJWKS), nil
}

// pairwisePrefix is put in front of every pairwise sub this binary
// issues under -pairwise-subjects, so a pairwise sub is recognisable in
// the suite's logs.
const pairwisePrefix = "ppid:"

// pairwiseSubjects returns the server.SubjectConfig and
// Dependencies.PairwiseSubjects for -pairwise-subjects: public subjects
// when it's off; otherwise pairwise ones for every client, derived by
// pairwise.NewReversible (the deriver the docs recommend), so JWT access
// tokens keep working and the resource side (serverresource) maps a sub
// back to its user. Every client's sector is the one host its redirect
// URIs share, so the suite's clients all share one sector.
//
// The keys are generated at startup and kept only in memory: a sub is
// stable for as long as this process runs, which is all one conformance
// leg needs, and a restart gives every user new subs, which is fine for
// a throwaway test server and never for a real deployment.
func pairwiseSubjects(enabled bool) (server.SubjectConfig, pairwise.Deriver, error) {
	if !enabled {
		return server.PublicSubjects(), nil, nil
	}
	var macKey, encKey [32]byte
	if _, err := rand.Read(macKey[:]); err != nil {
		return server.SubjectConfig{}, nil, fmt.Errorf("pairwise subjects: %w", err)
	}
	if _, err := rand.Read(encKey[:]); err != nil {
		return server.SubjectConfig{}, nil, fmt.Errorf("pairwise subjects: %w", err)
	}
	deriver, err := pairwise.NewReversible(macKey[:], encKey[:])
	if err != nil {
		return server.SubjectConfig{}, nil, fmt.Errorf("pairwise subjects: %w", err)
	}
	prefix, err := pairwise.NewPrefix(pairwisePrefix)
	if err != nil {
		return server.SubjectConfig{}, nil, fmt.Errorf("pairwise subjects: %w", err)
	}
	return server.SubjectConfig{
		Default:     fapi.SubjectTypePairwise,
		Enforcement: server.SubjectTypesPerClient,
		Prefix:      prefix,
	}, deriver, nil
}

// protectedResourceURLs are the resource verifier's URLs: the two
// protected endpoints', and both again at the mTLS alias origin when
// there is one (mtlsUserInfoURL non-nil), since the alias listener
// serves the same mux. A DPoP proof names the URL its client called,
// never one taken from the request's Host header: each listener marks
// its origin (listenerHandler).
func protectedResourceURLs(userinfoURL, accountsURL fapi.URL, mtlsUserInfoURL *fapi.URL) ([]fapi.URL, error) {
	urls := []fapi.URL{userinfoURL, accountsURL}
	if mtlsUserInfoURL == nil {
		return urls, nil
	}
	aliasAccounts, err := fapi.ParseEndpointURL(strings.TrimSuffix(mtlsUserInfoURL.String(), "/userinfo") + "/accounts")
	if err != nil {
		return nil, err
	}
	return append(urls, *mtlsUserInfoURL, aliasAccounts), nil
}

// onlyAlgorithm is set's one algorithm, refusing a set with none or
// several: this binary signs each purpose under one algorithm, which
// ephemeral.NewKeyManager takes as a single value. name is the set's
// AlgorithmPolicy field, for the error.
func onlyAlgorithm(name string, set server.AlgorithmSet) (fapi.SignatureAlgorithm, error) {
	if len(set) != 1 {
		return 0, fmt.Errorf("algorithms.%s must hold exactly one algorithm, not %d", name, len(set))
	}
	return set[0], nil
}
