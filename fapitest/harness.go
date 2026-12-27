package fapitest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// Fixed identities the harness wires in, for a test to assert against.
const (
	// Issuer is the harness server's issuer identifier, the "iss" of
	// everything it signs. Its endpoints are served at the
	// httptest.Server's own address instead (Harness.ServerURL): on
	// loopback, or at a private address under Config.PrivateNetwork.
	Issuer = "https://as.fapitest.internal"

	// ClientID is the one client the harness registers and its client
	// authenticates as.
	ClientID = fapi.ClientID("fapitest-client")

	// RedirectURI is the client's redirect URI when Config.RedirectURI is
	// empty.
	RedirectURI = "https://rp.fapitest.internal/callback"

	// Subject is the end-user every authorization is approved for.
	Subject = "end-user-1"

	// ResourceServer is the origin of the protected resources a test
	// calls through Harness.Resource, and through a verifier from
	// Harness.NewResourceVerifier given no ResourceURLs: those verifiers'
	// resource.Config.ResourceURLs are it and the harness server's own
	// address (Harness.ServerURL), where its UserInfo endpoint is
	// served.
	ResourceServer = "https://rs.fapitest.internal"
)

// Config selects which FAPI 2.0 profile the harness's client and server
// both run under — they must always agree, exactly like a real
// deployment's client and AS configuration must.
type Config struct {
	Profile server.Profile

	// Extensions, if set, is registered on the harness's server.Server —
	// a test can then attach values via BeginAuthorizationRequest.Extensions
	// (only under ProfileFAPISecurityWithMessageSigning — see
	// client.BeginAuthorizationRequest.Extensions) and observe whether a
	// ReturnInTokenClaims value round-trips into the issued tokens.
	Extensions *extension.Registry

	// IdentityClaims, if set, is the harness's server Dependencies.IdentityClaims.
	// The harness's consent step approves every identity claim a request
	// asks for with the "claims" parameter, so a test can observe them
	// arrive in the ID token.
	IdentityClaims server.IdentityClaimsSource

	// EncryptIDTokens, if set, registers the harness's client for
	// encrypted ID tokens (OIDC Core §2) on both sides — the client's
	// own Algorithms.IDTokenKeyManagement/ContentEncryption, the
	// server's per-client RegisteredClient fields, and the server-wide
	// AlgorithmPolicy allow-list all agree, exactly like a real
	// deployment's client and AS configuration must — using
	// RSA-OAEP-256 as the key-management algorithm, the same way every
	// other algorithm choice in this harness is a fixed one (ES256),
	// not configurable per test.
	EncryptIDTokens bool

	// IDTokenContentEncryption selects which content-encryption
	// algorithm EncryptIDTokens uses. Zero (the default) means
	// fapi.A256GCM — set explicitly to exercise fapi.A256CBCHS512
	// instead. Ignored unless EncryptIDTokens is set.
	IDTokenContentEncryption fapi.ContentEncryptionAlgorithm

	// SignatureAlgorithm selects which fapi.SignatureAlgorithm every
	// signing purpose in the harness uses — the client's own client
	// assertions/request objects/DPoP proofs, and the server's own
	// JARM/ID token/access token signing — and so the one algorithm
	// the server's allow-lists (DPoP proofs included) and the
	// client's registration accept. Zero (the default) means
	// fapi.ES256; set explicitly (e.g. fapi.EdDSA, or fapi.Ed25519,
	// which no default allow-list includes) to exercise a full
	// authorization_code flow under a different algorithm end to end.
	// An algorithm outside FAPI 2.0 (fapi.ES384, fapi.ES512) also sets
	// the server's and client's ExtensionAlgorithms, and through the
	// server's, the resource verifier's.
	SignatureAlgorithm fapi.SignatureAlgorithm

	// ClientSignatureAlgorithm, if set, is the algorithm the harness's
	// client signs its client assertions and request objects with, and
	// the server's ClientAssertion and RequestObject sets and the
	// client's registration accept, in place of SignatureAlgorithm,
	// which every other purpose keeps. It is how a flow exercises
	// fapi.MLDSA65 and fapi.MLDSA87, which this module accepts for those
	// two purposes and ID tokens only. One outside FAPI 2.0 sets ExtensionAlgorithms as
	// SignatureAlgorithm does.
	ClientSignatureAlgorithm fapi.SignatureAlgorithm

	// IDTokenSignatureAlgorithm, if set, is the algorithm the server
	// signs ID tokens with and the client expects them signed with, in
	// place of SignatureAlgorithm, which every other purpose keeps. It is
	// how a flow exercises ML-DSA ID tokens. One outside FAPI 2.0
	// sets ExtensionAlgorithms as SignatureAlgorithm does.
	IDTokenSignatureAlgorithm fapi.SignatureAlgorithm

	// SenderConstrain selects how the harness's client's tokens are
	// sender-constrained — storage.SenderConstrainDPoP (the default,
	// zero value) or storage.SenderConstrainMTLS. Under MTLS, the
	// harness's own httptest.Server switches to a real TLS listener
	// requesting a client certificate, and the client presents a fresh
	// throwaway one (Harness.MTLSCertificate) on every connection — the
	// only place in this repo a real client.Client and real
	// server.Server prove mTLS sender-constraining works against each
	// other over an actual TLS connection, rather than with one side
	// faked (server/mtls_test.go, client/mtls_test.go) or via the live
	// OIDF suite.
	SenderConstrain storage.SenderConstrain

	// ClientAuthMethod selects how the harness's client authenticates
	// itself — storage.ClientAuthMethodPrivateKeyJWT (the default, zero
	// value) or one of the two RFC 8705 §2 mTLS methods,
	// storage.ClientAuthMethodSelfSignedTLSClientAuth or
	// storage.ClientAuthMethodTLSClientAuth. Under either mTLS method,
	// the harness's own httptest.Server switches to a real TLS listener
	// requesting a client certificate (the same listener SenderConstrain
	// storage.SenderConstrainMTLS would switch on — one certificate
	// serves both purposes if a test sets both), and the client presents
	// a fresh throwaway one (Harness.MTLSCertificate) on every
	// connection — proving a real client.Client and real server.Server
	// authenticate each other over an actual TLS connection, rather than
	// with one side faked (server/client_auth_mtls_test.go) or via the
	// live OIDF suite. That certificate is valid for an hour from New:
	// advance Harness.Clock further and the server refuses it for client
	// authentication with invalid_client.
	ClientAuthMethod storage.ClientAuthMethod

	// ClientCredentialsGrant, if set, enables the RFC 6749 §4.4
	// client_credentials grant on the harness's server (Config.ClientCredentialsGrant)
	// and permits the harness's own registered client to use it
	// (storage.RegisteredClientConfig.AllowsClientCredentialsGrant) — see
	// both fields' own doc comments for why enabling the grant
	// server-wide and permitting a specific client to use it are two
	// separate opt-ins.
	ClientCredentialsGrant bool

	// OAuthOnly, if set, builds the harness's server with
	// Config.OAuthOnly (Algorithms.IDToken and Limits.IDTokenLifetime
	// left empty, valid only because of it) — a pure OAuth 2.0 AS that
	// refuses "openid" as a requested scope and never issues an ID
	// token. The harness's registered client keeps "openid" in its own
	// AllowedScopes regardless, so a test using this proves OAuthOnly's
	// server-wide refusal, not merely an unregistered scope.
	OAuthOnly bool

	// ClientOAuthOnly additionally makes the harness's client
	// client.Config.OAuthOnly, with no Algorithms.IDToken or
	// Limits.MaxIDTokenLifetime and — unless
	// the profile verifies JARM responses — no Dependencies.IssuerKeys.
	// Requires OAuthOnly: the server must not issue ID tokens either.
	ClientOAuthOnly bool

	// RedirectURI, if set, replaces the package-level RedirectURI as the
	// harness's client's registered and requested redirect URI — e.g. a
	// loopback http one ("http://127.0.0.1:8080/callback"), which the
	// harness's server accepts per RFC 8252 §7.3 (under
	// AssuranceProduction, which Config.Server can set, from a native
	// client only): matched exactly for a web client, on any port for a
	// native one (ApplicationType), which must also use the IP literal
	// rather than "localhost". The harness never dereferences it over the network; it only
	// reads the query string back off the authorization endpoint's
	// redirect, so it needn't be listening.
	RedirectURI string

	// ApplicationType registers the harness's client as a web
	// application (storage.ApplicationTypeWeb, the zero value) or a
	// native app (storage.ApplicationTypeNative), whose RedirectURI may
	// be a private-use scheme, or loopback http matched on any port.
	ApplicationType storage.ApplicationType

	// IDTokenClaims, if set, is what the harness's auto-approving
	// authorization endpoint grants as
	// server.GrantedAuthorization.IDTokenClaims — application-supplied
	// claims for the ID token only.
	IDTokenClaims map[string]json.RawMessage

	// GrantID, if set, names every grant the harness approves
	// (server.GrantedAuthorization.GrantID), for Harness.RevokeGrant.
	GrantID string

	// Resources and ResourcePolicy, if set, are the harness's server
	// Config.Resources and Dependencies.ResourcePolicy, enabling RFC
	// 8707 resource indicators; AllowedResources is its registered
	// client's storage.RegisteredClientConfig.AllowedResources. Build a
	// resource.Verifier for one of them with Harness.NewResourceVerifier.
	Resources        []string
	ResourcePolicy   server.ResourcePolicy
	AllowedResources []string

	// OpaqueAccessTokens, if set, makes the harness's server issue
	// server.OpaqueAccessTokens backed by an in-memory store instead of
	// JWT access tokens; the harness's verifiers look them up there.
	OpaqueAccessTokens bool

	// DPoPNonces, if set, makes the harness's server require DPoP nonces
	// (RFC 9449 §8) at its PAR and token endpoints, from an in-memory
	// server.Dependencies.Nonces with a one-minute
	// Limits.DPoPNonceLifetime. The harness's resource verifiers don't
	// require them unless given a nonce store of their own
	// (serverresource.Options.Nonces, through ResourceVerifier for
	// Harness.Resource).
	DPoPNonces bool

	// Server, if set, is called with the server.Config and
	// server.Dependencies the harness built, just before server.New, and
	// may change any of them: to run the server under
	// server.AssuranceProduction with an embedding's own stores, keys,
	// audit sink and clock, say. What it leaves is what the harness
	// keeps: Harness.Resource and NewResourceVerifier are built from it,
	// the harness's client takes its Issuer and Endpoints and verifies
	// against its Keys (keys.LocalIssuerKeys over them), and the
	// harness's authorization endpoint stamps auth_time from its Clock.
	//
	// The harness's defaults suit server.AssuranceDevelopment only.
	// Under AssuranceProduction, server.New refuses, listing them all at
	// once: the unset Deployment; Limits.MaxClockSkew of 5 seconds
	// (production takes 10 to 60); stores that declare no
	// storage.StoreAssurance (memstore's, the ClientRepository holding
	// the harness's one client, and without DPoPNonces a nil Nonces);
	// keys/ephemeral keys, which declare no keys.KeyCustodyAssurance, as
	// Keys and as the JWTAccessTokens' Keys, which are the same; no
	// Audit; the manual Clock; and NoClientCertificateChainTrust{}. Wrap
	// or replace them, and set PrivateNetwork too: New fails the test
	// when a hook puts any role under production without it. The
	// ClientKeys source, which resolves the harness's client keys from
	// memory and fetches nothing, declares
	// keys.KeySourceCapabilities.LiveFetchHardened, so production
	// accepts it; a Client hook that replaces the client's Keys, rather
	// than wrapping them, needs this hook to replace ClientKeys to match.
	//
	// Replacing Clock with server.SystemClock{}, as production requires,
	// leaves Harness.Clock driving nothing the server checks: Advance
	// then moves neither the server's time nor Harness.Resource's.
	Server func(cfg *server.Config, deps *server.Dependencies)

	// Client, if set, is called with the client.Config and
	// client.Dependencies the harness built for Harness.Client, just
	// before client.New, and may change any of them, as Server does for
	// the server. Under client.AssuranceProduction, client.New refuses
	// the harness's defaults for AuthorizationResponseIssPolicy (it
	// takes RequireAuthorizationResponseIss), Limits.MaxClockSkew (10 to
	// 60 seconds), Sessions (memstore's, which declares no
	// storage.StoreAssurance), Keys (and Decryption under
	// EncryptIDTokens: keys/ephemeral's, which declare no
	// keys.KeyCustodyAssurance) and Clock (the manual one; take
	// client.SystemClock{}, which leaves Harness.Clock driving nothing
	// the client checks). Its HTTP client and IssuerKeys already pass
	// under PrivateNetwork. What it leaves is what the harness keeps:
	// NewResourceRequestDPoPProof signs with its Keys at its Clock's
	// time.
	Client func(cfg *client.Config, deps *client.Dependencies)

	// ResourceVerifier, if set, is called with the serverresource.Options
	// Harness.Resource is built with, its ResourceURLs already set, just
	// before serverresource.NewVerifier. Under
	// server.AssuranceProduction with a server nonce store (DPoPNonces),
	// NewVerifier requires Options.Nonces: a nonce store of the
	// verifier's own, or resource.NoDPoPNonces{} to decline. The harness's
	// UserInfo endpoint, which Harness.Resource guards, relays the
	// nonces it issues in DPoP-Nonce headers. NewResourceVerifier doesn't
	// call it.
	ResourceVerifier func(opts *serverresource.Options)

	// PrivateNetwork, if set, serves the harness over TLS at one of this
	// machine's private, non-loopback IPv4 interface addresses (RFC 1918),
	// instead of plain HTTP on loopback, with a throwaway self-signed
	// certificate for that address. The harness's client then sends its
	// requests through fapihttp.NewHTTPClient's hardened transport
	// (client.Dependencies.HTTP), with that certificate in
	// TransportConfig.RootCAs and the address in
	// TransportConfig.AllowedPrivateHosts. That is what a client or
	// fetcher under AssuranceProduction needs: its transport never dials
	// a loopback address, and refuses a private one not listed. A
	// fapihttp.Fetcher fetcher built over that transport (fapihttp.NewFetcher)
	// checks the address before dialing too, so it needs the address in
	// its own fapihttp.FetcherConfig.AllowedPrivateHosts as well: both layers
	// must list it. ServerURL and RootCAs give a test what it needs to
	// build one.
	//
	// New skips the test (t.Skip) when the machine has no such
	// address. While the test runs, the harness is reachable from that
	// network, like any listener on the address: it serves only
	// throwaway keys and test identities.
	PrivateNetwork bool
}

// Harness wires a real client.Client, server.Server and resource.Verifier
// together over an httptest.Server, so a test exercises genuine wire
// encoding and HTTP semantics — see doc.go. It is entirely unexported
// apart from its exported methods; construct one with New.
type Harness struct {
	t        *testing.T
	Client   *client.Client
	Resource *resource.Verifier
	Clock    *manualClock

	// MTLSCertificate is the client certificate the harness's own
	// client.Client presents on every connection, when
	// Config.SenderConstrain is storage.SenderConstrainMTLS or
	// Config.ClientAuthMethod is one of the two RFC 8705 §2 mTLS
	// methods — nil otherwise. Exposed so a test can pass it straight
	// into resource.VerifyRequest.PeerCertificate to confirm an issued
	// access token is genuinely bound to it.
	MTLSCertificate *x509.Certificate

	authServer         *authServer
	httpClient         *http.Client
	clientKeys         keys.KeyManager
	signatureAlgorithm fapi.SignatureAlgorithm

	// clientConfig and clientDeps built Client: a test rebuilds a
	// client from them to stand in for an app relaunched with the same
	// on-device storage.
	clientConfig client.Config
	clientDeps   client.Dependencies

	// serverConfig and serverDeps built the server, for
	// NewResourceVerifier, and resourceURLs are its verifiers' default
	// ResourceURLs.
	serverConfig server.Config
	serverDeps   server.Dependencies
	resourceURLs []fapi.URL
}

// New builds a Harness: an in-memory-backed server.Server exposed over a
// real httptest.Server, a client.Client pointed at it, and a
// resource.Verifier able to check the access tokens it issues.
func New(t *testing.T, cfg Config) *Harness {
	t.Helper()
	validateConfig(t, cfg)
	clientProfile := clientProfileFor(cfg.Profile)

	clock := &manualClock{now: time.Now()}

	// sigAlg resolves Config.SignatureAlgorithm's zero-means-ES256
	// default; every signing purpose below uses this one algorithm, so
	// the client and server always agree, exactly like Config.Profile.
	sigAlg := signatureAlgorithmOrDefault(cfg)
	// clientAlg is what the client signs its assertions and request
	// objects with: Config.ClientSignatureAlgorithm, or sigAlg.
	clientAlg := clientSignatureAlgorithmOrDefault(cfg)
	// idTokenAlg is what the server signs ID tokens with:
	// Config.IDTokenSignatureAlgorithm, or sigAlg.
	idTokenAlg := cfg.IDTokenSignatureAlgorithm
	if idTokenAlg == 0 {
		idTokenAlg = sigAlg
	}
	extensions := !sigAlg.InFAPIProfile() || !clientAlg.InFAPIProfile() || !idTokenAlg.InFAPIProfile()

	asKeys := newKeyManager(t, map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.JARMSigning: sigAlg, keys.AccessTokenSigning: sigAlg, keys.IDTokenSigning: idTokenAlg,
	})
	clientKeys := newKeyManager(t, map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.ClientAuthentication: clientAlg, keys.RequestObjectSigning: clientAlg, keys.DPoPProofSigning: sigAlg,
	})

	// contentEncryption resolves Config.IDTokenContentEncryption's
	// zero-means-A256GCM default; only meaningful when EncryptIDTokens
	// is set.
	contentEncryption := contentEncryptionOrDefault(cfg)

	// clientDecryption is only generated (and only wired into the
	// client/server configs below) when EncryptIDTokens is set — a
	// separate keys.Decrypter from clientKeys (an RSA key, unrelated to
	// clientKeys' own sigAlg-keyed signing keys), the same way
	// client.Dependencies itself keeps Decryption separate from Keys.
	clientDecryption := newIDTokenDecrypter(t, cfg)

	issuer, err := fapi.ParseIssuerURL(Issuer)
	if err != nil {
		t.Fatalf("fapitest: ParseIssuerURL: %v", err)
	}

	// tlsClientCert is true whenever a client certificate plays any role
	// over the wire — sender-constraining, certificate-based client
	// authentication, or (in principle) both at once, one certificate
	// serving both purposes, the same as a real deployment presenting
	// one connection-level client certificate regardless of how many
	// things it's used to prove.
	tlsClientCert := usesTLSClientCert(cfg)
	// Generated once, up front, when tlsClientCert: the same certificate
	// is presented on every connection the harness's httpClient makes
	// (below) and registered here as this client's expected identity —
	// exactly one real client certificate for the lifetime of the
	// harness, the same as a real deployment's own client would use.
	var mtlsCert *x509.Certificate
	var mtlsTLSCert tls.Certificate
	if tlsClientCert {
		mtlsTLSCert, mtlsCert = newMTLSClientCertificate(t)
	}
	// private is nil unless Config.PrivateNetwork, which skips the test
	// here when the machine has no address to serve it on.
	private := newPrivateNetwork(t, cfg)

	registeredClient, err := storage.NewRegisteredClient(registeredClientConfig(cfg, clientAlg, contentEncryption, mtlsCert))
	if err != nil {
		t.Fatalf("fapitest: NewRegisteredClient: %v", err)
	}

	replay := memstore.NewReplayStore()

	// Start the HTTP listener before building server.Config: its endpoint
	// URLs must be the httptest.Server's real, assigned-port URL (DPoP's
	// htu binding and the JARM/request-object audience checks compare
	// against them), which isn't known until the listener exists. The
	// handlers only dereference the *server.Server at request time, so
	// attaching it afterward — before any test code makes a request — is
	// safe; see newAuthServer.
	as := newAuthServer(t, clock, AutoApprove{Subject: Subject, ACR: "urn:mace:incommon:iap:silver", AMR: []string{"pwd"}, IDTokenClaims: cfg.IDTokenClaims, GrantID: cfg.GrantID}, tlsClientCert, private)

	srvCfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: loopbackEndpoints(as.ts.URL),
		Profile:   cfg.Profile,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{clientAlg},
			RequestObject:   server.AlgorithmSet{clientAlg},
			JARM:            server.AlgorithmSet{sigAlg},
			IDToken:         server.AlgorithmSet{idTokenAlg},
			DPoPProof:       server.AlgorithmSet{sigAlg},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			JARMResponseLifetime:       time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			IDTokenLifetime:            5 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		Assurance:              server.AssuranceDevelopment,
		Extensions:             cfg.Extensions,
		ClientCredentialsGrant: cfg.ClientCredentialsGrant,
		OAuthOnly:              cfg.OAuthOnly,
		Resources:              cfg.Resources,
	}
	applyServerIDTokenOptions(&srvCfg, cfg, contentEncryption)
	revocation := memstore.NewRevocationStore()
	srvDeps := server.Dependencies{
		Clients:                &memClientRepository{client: registeredClient},
		Transactions:           memstore.NewTransactionStore(),
		Grants:                 memstore.NewGrantStore(),
		Replay:                 replay,
		ClientKeys:             &memClientKeySource{clientID: ClientID, manager: clientKeys},
		Keys:                   asKeys,
		AccessTokens:           newAccessTokenIssuer(t, cfg, asKeys, sigAlg),
		Revocation:             revocation,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  clock,
		Random:                 rand.Reader,
	}
	srvDeps.IdentityClaims = cfg.IdentityClaims
	if cfg.DPoPNonces {
		srvDeps.Nonces = memstore.NewNonceStore()
		srvCfg.Limits.DPoPNonceLifetime = time.Minute
	}
	srvDeps.ResourcePolicy = cfg.ResourcePolicy
	if cfg.EncryptIDTokens {
		srvDeps.ClientEncryptionKeys = &memClientEncryptionKeySource{clientID: ClientID, decrypter: clientDecryption}
	}
	srvCfg.ExtensionAlgorithms = extensions
	as.srv = newServer(t, cfg, &srvCfg, &srvDeps)
	as.clock = srvDeps.Clock

	// Under tlsClientCert, as.ts.Client() (not a bare &http.Client{}) is
	// the starting point — it already trusts the httptest.Server's own
	// self-signed TLS certificate; mutating its own Transport to also
	// present mtlsTLSCert keeps exactly one InsecureSkipVerify site in
	// the whole codebase (httptest's own), rather than constructing a
	// second one here, mirroring cmd/conformance-client/mtls.go's own
	// mtlsSuiteHTTPClient. Under PrivateNetwork it is
	// fapihttp.NewHTTPClient's instead.
	httpClient := harnessHTTPClient(t, as, tlsClientCert, mtlsTLSCert, private)

	userInfoURL, err := fapi.ParseEndpointURL(as.ts.URL+"/userinfo", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("fapitest: ParseEndpointURL(userinfo): %v", err)
	}
	clientCfg := client.Config{
		Issuer:      srvCfg.Issuer,
		ClientID:    ClientID,
		RedirectURI: redirectURIOrDefault(cfg),
		Endpoints: client.Endpoints{
			Authorization:              srvCfg.Endpoints.Authorization,
			Token:                      srvCfg.Endpoints.Token,
			PushedAuthorizationRequest: srvCfg.Endpoints.PushedAuthorizationRequest,
			UserInfo:                   userInfoURL,
			Revocation:                 srvCfg.Endpoints.Revocation,
		},
		Profile:                        clientProfile,
		Assurance:                      client.AssuranceDevelopment,
		AuthorizationResponseIssPolicy: client.TolerateAbsentAuthorizationResponseIss,
		Algorithms: client.Algorithms{
			ClientAuthentication: clientAlg,
			RequestObject:        clientAlg,
			DPoP:                 sigAlg,
			JARM:                 sigAlg,
			IDToken:              idTokenAlg,
		},
		Limits: client.Limits{
			ClientAssertionLifetime: time.Minute,
			RequestObjectLifetime:   time.Minute,
			SessionLifetime:         5 * time.Minute,
			MaxJARMResponseLifetime: time.Minute,
			MaxIDTokenLifetime:      5 * time.Minute,
			MaxClockSkew:            5 * time.Second,
			HTTPTimeout:             5 * time.Second,
			MaxHTTPResponseBytes:    1 << 16,
			MaxJOSECompactBytes:     16 * 1024,
		},
		SenderConstrain:  cfg.SenderConstrain,
		ClientAuthMethod: cfg.ClientAuthMethod,
	}
	applyClientIDTokenOptions(&clientCfg, cfg, contentEncryption)
	// One process hosts the AS, client and RS, so both verify against
	// the AS's own KeyManager directly: the one Config.Server left.
	issuerKeys, err := keys.NewLocalIssuerKeys(srvCfg.Issuer, srvDeps.Keys)
	if err != nil {
		t.Fatalf("fapitest: keys.NewLocalIssuerKeys: %v", err)
	}
	clientDeps := client.Dependencies{
		Sessions:   memstore.NewSessionStore(),
		Keys:       clientKeys,
		IssuerKeys: issuerKeys,
		HTTP:       httpClient,
		Clock:      clock,
		Random:     rand.Reader,
	}
	if cfg.EncryptIDTokens {
		clientDeps.Decryption = clientDecryption
	}
	if cfg.ClientOAuthOnly {
		clientCfg.OAuthOnly = true
		clientCfg.Algorithms.IDToken = 0
		clientCfg.Limits.MaxIDTokenLifetime = 0
		if cfg.Profile != server.ProfileFAPISecurityWithMessageSigning {
			clientDeps.IssuerKeys = nil
		}
	}
	clientCfg.ExtensionAlgorithms = extensions
	c := newClient(t, cfg, &clientCfg, &clientDeps)

	resourceURLs := harnessResourceURLs(t, as.ts.URL)
	rs := newResourceVerifier(t, cfg, srvCfg, srvDeps, resourceURLs)
	as.resource = rs

	return &Harness{
		t: t, Client: c, Resource: rs, Clock: clock, authServer: as, httpClient: httpClient,
		clientKeys: clientDeps.Keys, signatureAlgorithm: sigAlg, MTLSCertificate: mtlsCert,
		clientConfig: clientCfg, clientDeps: clientDeps,
		serverConfig: srvCfg, serverDeps: srvDeps, resourceURLs: resourceURLs,
	}
}

// newServer applies Config.Server to srvCfg and srvDeps, leaving what
// the hook left in them, and builds the harness's server from that.
func newServer(t *testing.T, cfg Config, srvCfg *server.Config, srvDeps *server.Dependencies) *server.Server {
	t.Helper()
	if cfg.Server != nil {
		cfg.Server(srvCfg, srvDeps)
	}
	if err := checkPrivateNetwork(cfg, "Server", srvCfg.Assurance == server.AssuranceProduction); err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(*srvCfg, *srvDeps)
	if err != nil {
		t.Fatalf("fapitest: server.New: %v", err)
	}
	return srv
}

// newClient applies Config.Client to clientCfg and clientDeps, leaving
// what the hook left in them, and builds the harness's client from
// that.
func newClient(t *testing.T, cfg Config, clientCfg *client.Config, clientDeps *client.Dependencies) *client.Client {
	t.Helper()
	if cfg.Client != nil {
		cfg.Client(clientCfg, clientDeps)
	}
	if err := checkPrivateNetwork(cfg, "Client", clientCfg.Assurance == client.AssuranceProduction); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(*clientCfg, *clientDeps)
	if err != nil {
		t.Fatalf("fapitest: client.New: %v", err)
	}
	return c
}

// newResourceVerifier builds Harness.Resource for the server srvCfg and
// srvDeps describe, with resourceURLs and whatever else
// Config.ResourceVerifier sets.
func newResourceVerifier(t *testing.T, cfg Config, srvCfg server.Config, srvDeps server.Dependencies, resourceURLs []fapi.URL) *resource.Verifier {
	t.Helper()
	opts := serverresource.Options{ResourceURLs: resourceURLs}
	if cfg.ResourceVerifier != nil {
		cfg.ResourceVerifier(&opts)
	}
	rs, err := serverresource.NewVerifier(srvCfg, srvDeps, opts)
	if err != nil {
		t.Fatalf("fapitest: serverresource.NewVerifier: %v", err)
	}
	return rs
}

// harnessResourceURLs are ResourceServer and the harness server's own
// URL, as resource.Config.ResourceURLs.
func harnessResourceURLs(t *testing.T, serverURL string) []fapi.URL {
	t.Helper()
	rs, err := fapi.ParseEndpointURL(ResourceServer)
	if err != nil {
		t.Fatalf("fapitest: ParseEndpointURL(ResourceServer): %v", err)
	}
	local, err := fapi.ParseEndpointURL(serverURL, fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("fapitest: ParseEndpointURL(server URL): %v", err)
	}
	return []fapi.URL{rs, local}
}

// newAccessTokenIssuer returns the harness server's access-token
// issuer: server.OpaqueAccessTokens under Config.OpaqueAccessTokens,
// JWT access tokens signed with asKeys otherwise.
func newAccessTokenIssuer(t *testing.T, cfg Config, asKeys keys.KeyManager, sigAlg fapi.SignatureAlgorithm) server.AccessTokenIssuer {
	t.Helper()
	if cfg.OpaqueAccessTokens {
		opaque, err := server.NewOpaqueAccessTokens(memstore.NewAccessTokenStore())
		if err != nil {
			t.Fatalf("fapitest: server.NewOpaqueAccessTokens: %v", err)
		}
		return opaque
	}
	jwtAccessTokens, err := server.NewJWTAccessTokens(asKeys, sigAlg)
	if err != nil {
		t.Fatalf("fapitest: server.NewJWTAccessTokens: %v", err)
	}
	return jwtAccessTokens
}

// NewResourceVerifier builds a resource.Verifier for the access tokens
// the harness's server issues, as serverresource.NewVerifier does with
// opts — Options.Resource set, say, for a resource server that accepts
// only tokens issued for it (RFC 8707). Harness.Resource is the one
// built with no options, accepting tokens addressed to the issuer.
// Without opts.ResourceURLs, the verifier's are Harness.Resource's:
// ResourceServer and the harness server's own address.
func (h *Harness) NewResourceVerifier(opts serverresource.Options) (*resource.Verifier, error) {
	if len(opts.ResourceURLs) == 0 {
		opts.ResourceURLs = h.resourceURLs
	}
	return serverresource.NewVerifier(h.serverConfig, h.serverDeps, opts)
}

// ServerURL returns the base URL of the harness's server, under which
// it serves its endpoints ("/par", "/authorize", "/token", "/revoke",
// "/jwks", "/userinfo" and "/.well-known/openid-configuration"): the
// httptest.Server's own URL, an https one at the private address under
// Config.PrivateNetwork.
func (h *Harness) ServerURL() string {
	return h.authServer.ts.URL
}

// RootCAs returns a pool trusting the certificate the harness's server
// presents over TLS (under Config.PrivateNetwork, or when a client
// certificate plays a role: see Config.SenderConstrain), for a
// fapihttp.TransportConfig.RootCAs of a test's own; nil when it serves
// plain HTTP.
func (h *Harness) RootCAs() *x509.CertPool {
	if h.authServer.ts.TLS == nil {
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(h.authServer.ts.Certificate())
	return roots
}

// validateConfig rejects a Config whose enum fields hold values the
// harness can't wire up — split out of New purely to keep that
// function's own cognitive complexity manageable.
func validateConfig(t *testing.T, cfg Config) {
	t.Helper()
	if cfg.ClientOAuthOnly && !cfg.OAuthOnly {
		t.Fatalf("fapitest: Config.ClientOAuthOnly requires OAuthOnly")
	}
	if cfg.Profile != server.ProfileFAPISecurity && cfg.Profile != server.ProfileFAPISecurityWithMessageSigning {
		t.Fatalf("fapitest: Config.Profile is invalid")
	}
	if cfg.SenderConstrain != storage.SenderConstrainDPoP && cfg.SenderConstrain != storage.SenderConstrainMTLS {
		t.Fatalf("fapitest: Config.SenderConstrain is invalid")
	}
	if cfg.ClientAuthMethod != storage.ClientAuthMethodPrivateKeyJWT &&
		cfg.ClientAuthMethod != storage.ClientAuthMethodSelfSignedTLSClientAuth &&
		cfg.ClientAuthMethod != storage.ClientAuthMethodTLSClientAuth {
		t.Fatalf("fapitest: Config.ClientAuthMethod is invalid")
	}
}

// clientProfileFor maps the server profile under test to the matching
// client profile, so both sides of the harness always agree.
func clientProfileFor(profile server.Profile) client.Profile {
	if profile == server.ProfileFAPISecurityWithMessageSigning {
		return client.ProfileFAPISecurityWithMessageSigning
	}
	return client.ProfileFAPISecurity
}

// applyServerIDTokenOptions adjusts srvCfg for Config.OAuthOnly (no ID
// tokens at all) and Config.EncryptIDTokens.
func applyServerIDTokenOptions(srvCfg *server.Config, cfg Config, contentEncryption fapi.ContentEncryptionAlgorithm) {
	if cfg.OAuthOnly {
		srvCfg.Algorithms.IDToken = nil
		srvCfg.Limits.IDTokenLifetime = 0
		srvCfg.Limits.MaxIDTokenClaimsBytes = 0
	}
	if cfg.EncryptIDTokens {
		srvCfg.Algorithms.IDTokenEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}
		srvCfg.Algorithms.IDTokenEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{contentEncryption}
	}
}

// applyClientIDTokenOptions is applyServerIDTokenOptions' client-side
// counterpart for Config.EncryptIDTokens.
func applyClientIDTokenOptions(clientCfg *client.Config, cfg Config, contentEncryption fapi.ContentEncryptionAlgorithm) {
	if cfg.EncryptIDTokens {
		clientCfg.Algorithms.IDTokenKeyManagement = fapi.RSAOAEP256
		clientCfg.Algorithms.IDTokenContentEncryption = contentEncryption
	}
}

// signatureAlgorithmOrDefault resolves Config.SignatureAlgorithm's
// zero-means-ES256 default.
func signatureAlgorithmOrDefault(cfg Config) fapi.SignatureAlgorithm {
	if cfg.SignatureAlgorithm == 0 {
		return fapi.ES256
	}
	return cfg.SignatureAlgorithm
}

// clientSignatureAlgorithmOrDefault resolves Config.ClientSignatureAlgorithm's
// zero-means-SignatureAlgorithm default.
func clientSignatureAlgorithmOrDefault(cfg Config) fapi.SignatureAlgorithm {
	if cfg.ClientSignatureAlgorithm == 0 {
		return signatureAlgorithmOrDefault(cfg)
	}
	return cfg.ClientSignatureAlgorithm
}

// redirectURIOrDefault resolves Config.RedirectURI's zero-means-
// RedirectURI default.
func redirectURIOrDefault(cfg Config) string {
	if cfg.RedirectURI == "" {
		return RedirectURI
	}
	return cfg.RedirectURI
}

// contentEncryptionOrDefault resolves Config.IDTokenContentEncryption's
// zero-means-A256GCM default.
func contentEncryptionOrDefault(cfg Config) fapi.ContentEncryptionAlgorithm {
	if cfg.IDTokenContentEncryption == 0 {
		return fapi.A256GCM
	}
	return cfg.IDTokenContentEncryption
}

// newIDTokenDecrypter returns the client's ID token decryption key
// manager when Config.EncryptIDTokens is set, nil otherwise.
func newIDTokenDecrypter(t *testing.T, cfg Config) *ephemeral.KeyManager {
	t.Helper()
	if !cfg.EncryptIDTokens {
		return nil
	}
	clientDecryption, err := ephemeral.NewKeyManagerWithDecryption(nil, map[keys.DecryptionPurpose]fapi.KeyManagementAlgorithm{
		keys.IDTokenDecryption: fapi.RSAOAEP256,
	})
	if err != nil {
		t.Fatalf("fapitest: ephemeral.NewKeyManagerWithDecryption: %v", err)
	}
	return clientDecryption
}

// usesTLSClientCert reports whether cfg needs a client certificate over
// the wire, for sender-constraining, certificate-based client
// authentication, or both — see New's own comment at its call site.
func usesTLSClientCert(cfg Config) bool {
	return cfg.SenderConstrain == storage.SenderConstrainMTLS ||
		cfg.ClientAuthMethod == storage.ClientAuthMethodSelfSignedTLSClientAuth ||
		cfg.ClientAuthMethod == storage.ClientAuthMethodTLSClientAuth
}

// mtlsClientName is the common name, and the whole subject, of the
// harness's client certificate.
const mtlsClientName = "fapitest-mtls-client"

// newMTLSClientCertificate generates the harness's one self-signed
// client certificate, returning both its tls.Certificate (presented on
// the wire) and parsed *x509.Certificate (registered as the client's
// expected identity).
func newMTLSClientCertificate(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	tlsCert, err := SelfSignedClientCert(mtlsClientName)
	if err != nil {
		t.Fatalf("fapitest: generate mtls client certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("fapitest: parse mtls client certificate: %v", err)
	}
	return tlsCert, cert
}

// registeredClientConfig builds the harness's one registered client,
// binding it to mtlsCert under the certificate-based client
// authentication methods (mtlsCert is nil otherwise) and registering
// for encrypted ID tokens when Config.EncryptIDTokens is set.
func registeredClientConfig(cfg Config, clientAlg fapi.SignatureAlgorithm, contentEncryption fapi.ContentEncryptionAlgorithm, mtlsCert *x509.Certificate) storage.RegisteredClientConfig {
	registeredClientCfg := storage.RegisteredClientConfig{
		ID:                           ClientID,
		RedirectURIs:                 []fapi.RegisteredRedirectURI{fapi.RegisteredRedirectURI(redirectURIOrDefault(cfg))},
		ClientAssertionAlgorithm:     clientAlg,
		RequestObjectAlgorithm:       clientAlg,
		SenderConstrain:              cfg.SenderConstrain,
		ApplicationType:              cfg.ApplicationType,
		ClientAuthMethod:             cfg.ClientAuthMethod,
		AllowedScopes:                []string{"openid", "accounts", "offline_access"},
		AllowsClientCredentialsGrant: cfg.ClientCredentialsGrant,
		AllowedResources:             cfg.AllowedResources,
	}
	switch cfg.ClientAuthMethod {
	case storage.ClientAuthMethodSelfSignedTLSClientAuth:
		registeredClientCfg.ExpectedCertificateThumbprint = mtls.Thumbprint(mtlsCert)
	case storage.ClientAuthMethodTLSClientAuth:
		registeredClientCfg.ExpectedSubjectDN = "CN=" + mtlsClientName
	}
	if cfg.EncryptIDTokens {
		registeredClientCfg.IDTokenEncryptionKeyManagement = fapi.RSAOAEP256
		registeredClientCfg.IDTokenEncryptionContentEncryption = contentEncryption
	}
	return registeredClientCfg
}

// harnessHTTPClient builds the client-side HTTP client — presenting
// mtlsTLSCert when tlsClientCert, see New's own comment at its call
// site — that never follows redirects, so authorization redirects come
// back to the harness instead. Under Config.PrivateNetwork (private
// non-nil) it is fapihttp.NewHTTPClient's, which never follows one either,
// trusting the harness's certificate and allowed to dial its address.
func harnessHTTPClient(t *testing.T, as *authServer, tlsClientCert bool, mtlsTLSCert tls.Certificate, private *privateNetwork) *http.Client {
	t.Helper()
	if private != nil {
		tc := fapihttp.RecommendedTransportConfig()
		tc.RootCAs = private.roots
		tc.AllowedPrivateHosts = []string{private.host}
		if tlsClientCert {
			tc.Certificates = []tls.Certificate{mtlsTLSCert}
		}
		httpClient, err := fapihttp.NewHTTPClient(tc)
		if err != nil {
			t.Fatalf("fapitest: fapihttp.NewHTTPClient: %v", err)
		}
		return httpClient
	}
	var httpClient *http.Client
	if tlsClientCert {
		httpClient = as.ts.Client()
		httpClient.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{mtlsTLSCert}
	} else {
		httpClient = &http.Client{}
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return httpClient
}

func loopbackEndpoints(base string) server.Endpoints {
	mustURL := func(path string) fapi.URL {
		u, err := fapi.ParseEndpointURL(base+path, fapi.AllowLoopbackHTTP())
		if err != nil {
			panic(fmt.Sprintf("fapitest: %v", err))
		}
		return u
	}
	return server.Endpoints{
		Authorization:              mustURL("/authorize"),
		Token:                      mustURL("/token"),
		PushedAuthorizationRequest: mustURL("/par"),
		JWKS:                       mustURL("/jwks"),
		Revocation:                 mustURL("/revoke"),
	}
}

// RunAuthorizationCodeFlow drives a complete authorization_code flow
// over real HTTP for the given scope, with no extension parameters — see
// RunAuthorizationCodeFlowWithRequest for the general form.
func (h *Harness) RunAuthorizationCodeFlow(ctx context.Context, scope []string) (client.TokenSet, error) {
	h.t.Helper()
	return h.RunAuthorizationCodeFlowWithRequest(ctx, client.BeginAuthorizationRequest{Scope: scope})
}

// RunAuthorizationCodeFlowWithRequest drives a complete authorization_code
// flow over real HTTP: BeginAuthorization pushes req, a real GET to the
// resulting URL exercises the harness's auto-approving authorization
// endpoint, and the redirect it returns is fed to CompleteAuthorization
// exactly as an embedding application's own redirect_uri handler would
// receive it.
func (h *Harness) RunAuthorizationCodeFlowWithRequest(ctx context.Context, req client.BeginAuthorizationRequest) (client.TokenSet, error) {
	h.t.Helper()

	session, err := h.Client.BeginAuthorization(ctx, req)
	if err != nil {
		return client.TokenSet{}, fmt.Errorf("fapitest: BeginAuthorization: %w", err)
	}

	rawQuery, err := h.CaptureCallback(ctx, session)
	if err != nil {
		return client.TokenSet{}, err
	}
	return h.RunAuthorizationCodeFlowWithCallback(ctx, session.Handle(), rawQuery)
}

// CaptureCallback drives session's authorization URL through the
// harness's auto-approving authorization endpoint and returns the raw
// query of the redirect back to the client — the callback, without
// completing it — so a test can deliver it however it likes (e.g. to a
// different session; see RunAuthorizationCodeFlowWithCallback).
func (h *Harness) CaptureCallback(ctx context.Context, session client.AuthorizationSession) (string, error) {
	h.t.Helper()
	// Built directly from the already-validated session URL: unlike
	// http.NewRequestWithContext there is no parse step left to fail.
	authorizeURL := session.URL().URL()
	authorizeReq := (&http.Request{Method: http.MethodGet, URL: &authorizeURL, Header: http.Header{}}).WithContext(ctx)
	res, err := h.httpClient.Do(authorizeReq)
	if err != nil {
		return "", fmt.Errorf("fapitest: GET authorize: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusFound {
		return "", fmt.Errorf("fapitest: authorize endpoint returned status %d, want %d", res.StatusCode, http.StatusFound)
	}
	redirectURL, err := url.Parse(res.Header.Get("Location"))
	if err != nil || redirectURL.RawQuery == "" {
		return "", fmt.Errorf("fapitest: authorize endpoint redirect has no usable Location header (%q): %v", res.Header.Get("Location"), err)
	}
	return redirectURL.RawQuery, nil
}

// RunAuthorizationCodeFlowWithCallback completes an authorization
// attempt from a caller-supplied raw callback query string directly,
// skipping BeginAuthorization and the authorization-endpoint HTTP round
// trip — for exercising CompleteAuthorization's own error paths (e.g. a
// callback referencing a session that was never started).
//
// session is the SessionHandle BeginAuthorization returned — what a real
// application recovers from the cookie it bound the flow to (see
// client.SessionHandle) — so a test can also exercise a callback bound
// to the wrong session.
func (h *Harness) RunAuthorizationCodeFlowWithCallback(ctx context.Context, session client.SessionHandle, rawQuery string) (client.TokenSet, error) {
	h.t.Helper()
	result, err := h.Client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session})
	if err != nil {
		return client.TokenSet{}, fmt.Errorf("fapitest: CompleteAuthorization: %w", err)
	}
	switch r := result.(type) {
	case client.CompletionSuccess:
		return r.Tokens, nil
	case client.CompletionDenied:
		return client.TokenSet{}, fmt.Errorf("fapitest: authorization denied: %s: %s", r.Code, r.Description)
	default:
		return client.TokenSet{}, fmt.Errorf("fapitest: unrecognized CompletionResult %T", result)
	}
}

// harnessSigner adapts a keys.KeyManager to crypto.Signer, the same
// pattern client and server each use internally — see
// client/signer.go. Like that adapter, it routes crypto.Signer.Sign's
// incoming bytes through keys.NewSigningRequest rather than always
// assuming a pre-hashed digest, since EdDSA needs the raw message
// instead (see keys.SigningRequest's own doc comment).
type harnessSigner struct {
	// ctx is stored, not threaded through as a Sign parameter, because
	// crypto.Signer.Sign's signature is fixed by the standard library —
	// it has no context.Context parameter to pass one through, so a
	// struct field is the only way to carry it from construction to
	// Sign.
	ctx       context.Context
	manager   keys.KeyManager
	purpose   keys.SigningPurpose
	algorithm fapi.SignatureAlgorithm
	publicKey crypto.PublicKey
}

func (s harnessSigner) Public() crypto.PublicKey { return s.publicKey }

func (s harnessSigner) Sign(_ io.Reader, digestOrMessage []byte, _ crypto.SignerOpts) ([]byte, error) {
	sig, err := s.manager.Sign(s.ctx, keys.NewSigningRequest(s.purpose, s.algorithm, digestOrMessage))
	if err != nil {
		return nil, err
	}
	return sig.Value, nil
}

// NewResourceRequestDPoPProof signs a DPoP proof for a simulated
// protected-resource request, bound to accessToken and using the same
// DPoP key the client used at token exchange (its Dependencies.Keys, as
// Config.Client left them), timed by the client's Dependencies.Clock. An
// application presents its tokens with client.Client.ProtectedResource
// (or client.PublicClient.ProtectedResource), whose ResourceClient.Do
// signs a proof for each HTTP request it sends; this method hands a
// fapitest-based test the proof itself instead, to pass to
// resource.Verify directly, against a genuinely client-issued key,
// without serving the resource over HTTP.
func (h *Harness) NewResourceRequestDPoPProof(ctx context.Context, method string, target *url.URL, accessToken string) (string, error) {
	h.t.Helper()
	info, err := h.clientKeys.PublicKey(ctx, keys.DPoPProofSigning, h.signatureAlgorithm)
	if err != nil {
		return "", fmt.Errorf("fapitest: resolve dpop key: %w", err)
	}
	signer := harnessSigner{
		ctx: ctx, manager: h.clientKeys, purpose: keys.DPoPProofSigning,
		algorithm: h.signatureAlgorithm, publicKey: info.PublicKey,
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: signer, Algorithm: h.signatureAlgorithm,
		Method: method, URL: target, AccessToken: accessToken,
		Now: h.clientDeps.Clock.Now(), Random: rand.Reader,
	})
	if err != nil {
		return "", fmt.Errorf("fapitest: create dpop proof: %w", err)
	}
	return proof, nil
}

// RevokeGrant revokes the grant AutoApprove.GrantID named, through the
// harness's own server.Server — see server.Server.RevokeGrant.
func (h *Harness) RevokeGrant(ctx context.Context, grantID string) error {
	return h.authServer.srv.RevokeGrant(ctx, grantID)
}
