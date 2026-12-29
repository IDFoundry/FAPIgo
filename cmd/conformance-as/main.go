package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
)

// httpFetchTimeout bounds a single outbound client-JWKS fetch.
const httpFetchTimeout = 10 * time.Second

// dpopNonceLifetime bounds how long a DPoP nonce issued under
// -dpop-nonce-challenge (on by default) remains valid.
const dpopNonceLifetime = time.Minute

// backchannelAuthenticationRequestLifetime, maxBackchannelAuthenticationRequestLifetime
// and backchannelAuthenticationPollInterval configure CIBA under
// -ciba. The max must stay comfortably above 300s: the OIDF
// FAPI-CIBA-ID1 suite's own AddRequestedExp300SToAuthorizationEndpointRequest
// condition sends requested_expiry=300 on one of its modules, to check
// the server doesn't reject a fairly standard value.
const (
	backchannelAuthenticationRequestLifetime    = 5 * time.Minute
	maxBackchannelAuthenticationRequestLifetime = 10 * time.Minute
	backchannelAuthenticationPollInterval       = 2 * time.Second
)

// readHeaderTimeout bounds how long the server waits to receive a
// request's headers — without it, a client that trickles headers one
// byte at a time can hold a connection (and its goroutine) open
// indefinitely (a Slowloris-style DoS).
const readHeaderTimeout = 10 * time.Second

func main() {
	log.SetFlags(0)

	configPath := flag.String("config", "", "path to JSON config file (required)")
	listenOverride := flag.String("listen", "", "override listen_addr from the config file")
	certOverride := flag.String("cert", "", "override tls.cert_file from the config file")
	keyOverride := flag.String("key", "", "override tls.key_file from the config file")
	insecureHTTP := flag.Bool("insecure-http", false, "serve plaintext HTTP instead of TLS (loopback listen_addr only)")
	accessTokenFormat := flag.String("access-token-format", string(AccessTokenFormatJWT), "access token format to issue/verify: jwt or opaque")
	dpopNonceChallenge := flag.Bool("dpop-nonce-challenge", true, "require and rotate a DPoP nonce on /par, /token and /userinfo (RFC 9449 §8/§9) — on by default, as a production server.New requires a nonce store unless declined; the OIDF suite's FAPI2 AS-plan client retries on the use_dpop_nonce challenge. -dpop-nonce-challenge=false turns it off")
	userinfoSigning := flag.Bool("userinfo-signing", false, "sign /userinfo responses as a JWS (OIDC Core §5.3.2), using the same algorithm as ID tokens — off by default; the FAPI 2.0 Security Profile doesn't require this")
	ciba := flag.Bool("ciba", false, "enable the CIBA backchannel authentication endpoint (poll and ping delivery) — off by default; not part of the FAPI 2.0 Security Profile itself")
	clientCredentialsGrant := flag.Bool("client-credentials-grant", false, "enable the RFC 6749 §4.4 client_credentials grant at the token endpoint — off by default; not part of the FAPI 2.0 Security Profile itself. Only clients registered allows_client_credentials_grant may use it.")
	cibaApprovalUIToken := flag.String("ciba-approval-ui-token", "", "if set, serve a token-gated manual approve/deny page at GET/POST /ciba-approve?token=<value> for driving pending CIBA backchannel authentication requests by hand — off by default")
	mtls := flag.Bool("mtls", false, "enable a second TLS listener (mtls_listen_addr in the config file, or -mtls-listen) that requests but does not require a client certificate, advertised via mtls_endpoint_aliases (RFC 8705 §5) for a client registered sender_constrain=mtls — off by default; requires real TLS, incompatible with -insecure-http")
	mtlsListenOverride := flag.String("mtls-listen", "", "override mtls_listen_addr from the config file")
	tokenRevocation := flag.Bool("token-revocation", false, "serve token revocation (RFC 7009) at /revoke, advertised as revocation_endpoint and, under -mtls, among mtls_endpoint_aliases — off by default; not part of the FAPI 2.0 Security Profile itself")
	pairwiseSubjects := flag.Bool("pairwise-subjects", false, "give every client pairwise subject identifiers (OpenID Connect Core §8) instead of public ones, derived by pairwise.NewReversible under keys generated at startup — off by default; the OIDF suite's FAPI plans run the same against either, which is what this leg checks")
	federationTrustAnchorAdmin := flag.Bool("federation-trust-anchor-admin", false, "serve POST /internal/federation/trust-anchors, letting a caller add a Trust Anchor to this binary's own federation.Resolver at runtime without restarting — off by default; see dynamicFederationClients' own doc comment (federation_trust_anchor_admin.go) for why this exists and its security posture. Requires -config to set federation, and -federation-trust-anchor-admin-token")
	federationTrustAnchorAdminToken := flag.String("federation-trust-anchor-admin-token", "", "the bearer token POST /internal/federation/trust-anchors requires (\"Authorization: Bearer <token>\"); required with -federation-trust-anchor-admin, which is refused without it")
	flag.Parse()

	if *configPath == "" {
		log.Fatal("conformance-as: -config is required")
	}

	rawCfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("conformance-as: %v", err)
	}
	if *listenOverride != "" {
		rawCfg.ListenAddr = *listenOverride
	}
	if *certOverride != "" {
		rawCfg.TLS.CertFile = *certOverride
	}
	if *keyOverride != "" {
		rawCfg.TLS.KeyFile = *keyOverride
	}
	if *mtlsListenOverride != "" {
		rawCfg.MTLSListenAddr = *mtlsListenOverride
	}

	resolved, err := rawCfg.Resolve(*insecureHTTP, AccessTokenFormat(*accessTokenFormat))
	if err != nil {
		log.Fatalf("conformance-as: config: %v", err)
	}
	if *insecureHTTP && !isLoopbackAddr(resolved.ListenAddr) {
		log.Fatal("conformance-as: -insecure-http requires a loopback listen_addr (e.g. 127.0.0.1:8443)")
	}
	if *mtls {
		resolved.MTLSEndpoints, err = resolveMTLSEndpoints(*insecureHTTP, resolved, *ciba)
		if err != nil {
			log.Fatalf("conformance-as: %v", err)
		}
	}

	resolved.PairwiseSubjects = *pairwiseSubjects
	resolved.TokenRevocation = *tokenRevocation

	if *federationTrustAnchorAdmin && resolved.Federation == nil {
		log.Fatal("conformance-as: -federation-trust-anchor-admin requires the config file to set federation")
	}
	adminToken := ""
	switch {
	case *federationTrustAnchorAdmin && *federationTrustAnchorAdminToken == "":
		log.Fatal("conformance-as: -federation-trust-anchor-admin requires -federation-trust-anchor-admin-token (docker-compose passes $FEDERATION_TRUST_ANCHOR_ADMIN_TOKEN; set it, e.g. to a random value)")
	case !*federationTrustAnchorAdmin && *federationTrustAnchorAdminToken != "":
		log.Fatal("conformance-as: -federation-trust-anchor-admin-token is set but -federation-trust-anchor-admin isn't")
	case *federationTrustAnchorAdmin:
		adminToken = *federationTrustAnchorAdminToken
	}

	mux, err := newServerMux(resolved, *insecureHTTP, *dpopNonceChallenge, *userinfoSigning, *ciba, *clientCredentialsGrant, *cibaApprovalUIToken, adminToken)
	if err != nil {
		log.Fatalf("conformance-as: %v", err)
	}

	httpServer := &http.Server{
		Addr:              resolved.ListenAddr,
		Handler:           listenerHandler(mux, server.PrimaryEndpoint, resolved.Issuer),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: server.FAPIRWTLSCipherSuites()},
		ReadHeaderTimeout: readHeaderTimeout,
	}

	if *mtls {
		mtlsServer, err := newMTLSServer(resolved, mux)
		if err != nil {
			log.Fatalf("conformance-as: mtls: %v", err)
		}
		go func() {
			log.Printf("conformance-as: mtls listener on %s", resolved.MTLSListenAddr)
			if err := mtlsServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatalf("conformance-as: mtls: %v", err)
			}
		}()
	}

	log.Printf("conformance-as: listening on %s (issuer %s)", resolved.ListenAddr, resolved.Issuer.String())
	if *insecureHTTP {
		err = httpServer.ListenAndServe()
	} else {
		err = httpServer.ListenAndServeTLS(resolved.TLSCertFile, resolved.TLSKeyFile)
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatalf("conformance-as: %v", err)
	}
}

// resolveMTLSEndpoints validates the -mtls/-insecure-http/mtls_listen_addr
// combination and, if valid, derives the mtls_endpoint_aliases this
// run should advertise — split out from main so this validation is
// testable without invoking main itself (which calls log.Fatal/blocks
// on a real listener).
func resolveMTLSEndpoints(insecureHTTP bool, resolved ResolvedConfig, ciba bool) (server.MTLSEndpoints, error) {
	if insecureHTTP {
		return server.MTLSEndpoints{}, fmt.Errorf("-mtls cannot be combined with -insecure-http (a client certificate requires a real TLS connection)")
	}
	if resolved.MTLSListenAddr == "" {
		return server.MTLSEndpoints{}, fmt.Errorf("-mtls requires mtls_listen_addr in the config file, or -mtls-listen")
	}
	return buildMTLSEndpoints(resolved.Issuer, resolved.MTLSListenAddr, ciba)
}

// newMTLSServer builds the -mtls listener's *http.Server — same mux as
// the primary listener, same cipher list, but requesting
// (RequestClientCert, not RequireAndVerifyClientCert) a client
// certificate: this listener still serves non-mTLS clients too (same
// mux, same server.Server) — only a client actually registered
// storage.SenderConstrainMTLS is rejected for presenting none, and
// that check happens inside server/resource, not here. Split out from
// main so the TLS/cert-loading wiring is testable without actually
// serving.
func newMTLSServer(resolved ResolvedConfig, mux http.Handler) (*http.Server, error) {
	mtlsCert, err := tls.LoadX509KeyPair(resolved.TLSCertFile, resolved.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load cert: %w", err)
	}
	return &http.Server{
		Addr:    resolved.MTLSListenAddr,
		Handler: listenerHandler(mux, server.MTLSEndpointAlias, resolved.MTLSEndpoints.Token),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			CipherSuites: server.FAPIRWTLSCipherSuites(),
			Certificates: []tls.Certificate{mtlsCert},
			ClientAuth:   tls.RequestClientCert,
		},
		ReadHeaderTimeout: readHeaderTimeout,
	}, nil
}

// buildMTLSEndpoints derives the RFC 8705 §5 mtls_endpoint_aliases URLs
// from issuer and mtlsListenAddr: same host as issuer, mtlsListenAddr's
// own port. ciba gates whether a backchannel-authentication alias is
// included, mirroring buildEndpoints/newServerMux's own -ciba gating.
func buildMTLSEndpoints(issuer fapi.URL, mtlsListenAddr string, ciba bool) (server.MTLSEndpoints, error) {
	_, mtlsPort, err := net.SplitHostPort(mtlsListenAddr)
	if err != nil {
		return server.MTLSEndpoints{}, fmt.Errorf("mtls_listen_addr: %w", err)
	}
	parsedIssuer, err := url.Parse(issuer.String())
	if err != nil {
		return server.MTLSEndpoints{}, fmt.Errorf("issuer: %w", err)
	}
	base := *parsedIssuer
	base.Host = net.JoinHostPort(parsedIssuer.Hostname(), mtlsPort)

	build := func(path string) (fapi.URL, error) {
		return fapi.ParseEndpointURL(base.String() + path)
	}
	token, err := build("/token")
	if err != nil {
		return server.MTLSEndpoints{}, fmt.Errorf("mtls token endpoint: %w", err)
	}
	par, err := build("/par")
	if err != nil {
		return server.MTLSEndpoints{}, fmt.Errorf("mtls par endpoint: %w", err)
	}
	out := server.MTLSEndpoints{Token: token, PushedAuthorizationRequest: par}
	if ciba {
		backchannel, err := build("/backchannel-authenticate")
		if err != nil {
			return server.MTLSEndpoints{}, fmt.Errorf("mtls backchannel authentication endpoint: %w", err)
		}
		out.BackchannelAuthentication = backchannel
	}
	return out, nil
}

// buildMTLSUserInfoURL derives this binary's own "/userinfo" endpoint's
// RFC 8705 §5 mTLS alias — same host/port-substitution construction as
// buildMTLSEndpoints, just for the one path server.MTLSEndpoints
// doesn't carry (userinfo is a resource-role, not server-role, concern
// — see server/metadata.go's own doc comment for why the server
// package itself never advertises this). Confirmed live: without this,
// a resource call following the bare (non-alias) discovered
// userinfo_endpoint with an mTLS-bound access token's certificate
// still presented gets rejected — the plain listener never asks for
// one, so the certificate binding check has nothing to compare against
// and returns 401 invalid_token
// (fapi2-security-profile-final-test-claims-parameter-identity-claims
// is the module that actually resolves userinfo_endpoint this way,
// rather than using the plan's own resource.resourceUrl override).
func buildMTLSUserInfoURL(issuer fapi.URL, mtlsListenAddr string) (fapi.URL, error) {
	_, mtlsPort, err := net.SplitHostPort(mtlsListenAddr)
	if err != nil {
		return fapi.URL{}, fmt.Errorf("mtls_listen_addr: %w", err)
	}
	parsedIssuer, err := url.Parse(issuer.String())
	if err != nil {
		return fapi.URL{}, fmt.Errorf("issuer: %w", err)
	}
	base := *parsedIssuer
	base.Host = net.JoinHostPort(parsedIssuer.Hostname(), mtlsPort)
	return fapi.ParseEndpointURL(base.String() + "/userinfo")
}

// buildEndpoints derives this server's four endpoint URLs from issuer by
// appending fixed paths — the common convention of treating the issuer
// identifier as the deployment's own origin.
func buildEndpoints(issuer fapi.URL, allowLoopbackHTTP bool) (server.Endpoints, error) {
	var opts []fapi.URLOption
	if allowLoopbackHTTP {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	build := func(path string) (fapi.URL, error) {
		return fapi.ParseEndpointURL(issuer.String()+path, opts...)
	}
	authorization, err := build("/authorize")
	if err != nil {
		return server.Endpoints{}, fmt.Errorf("authorization endpoint: %w", err)
	}
	token, err := build("/token")
	if err != nil {
		return server.Endpoints{}, fmt.Errorf("token endpoint: %w", err)
	}
	par, err := build("/par")
	if err != nil {
		return server.Endpoints{}, fmt.Errorf("par endpoint: %w", err)
	}
	jwks, err := build("/jwks")
	if err != nil {
		return server.Endpoints{}, fmt.Errorf("jwks endpoint: %w", err)
	}
	return server.Endpoints{
		Authorization:              authorization,
		Token:                      token,
		PushedAuthorizationRequest: par,
		JWKS:                       jwks,
	}, nil
}

// buildUserInfoURL derives this binary's protected-resource endpoint
// URL ("/userinfo") from issuer, the same way buildEndpoints derives
// the four protocol endpoints. See resource.go's userinfoHandler doc
// comment for why this exists.
func buildUserInfoURL(issuer fapi.URL, allowLoopbackHTTP bool) (fapi.URL, error) {
	var opts []fapi.URLOption
	if allowLoopbackHTTP {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	return fapi.ParseEndpointURL(issuer.String()+"/userinfo", opts...)
}

// buildAccountsURL derives this binary's non-OIDC protected-resource
// endpoint URL ("/accounts") from issuer, the same way buildUserInfoURL
// derives "/userinfo" — see accountsHandler's own doc comment
// (resource.go) for why this binary needs a second resource endpoint
// at all.
func buildAccountsURL(issuer fapi.URL, allowLoopbackHTTP bool) (fapi.URL, error) {
	var opts []fapi.URLOption
	if allowLoopbackHTTP {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	return fapi.ParseEndpointURL(issuer.String()+"/accounts", opts...)
}

// buildBackchannelAuthenticationURL derives this binary's CIBA
// backchannel authentication endpoint URL ("/backchannel-authenticate")
// from issuer, the same way buildUserInfoURL derives "/userinfo".
func buildBackchannelAuthenticationURL(issuer fapi.URL, allowLoopbackHTTP bool) (fapi.URL, error) {
	var opts []fapi.URLOption
	if allowLoopbackHTTP {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	return fapi.ParseEndpointURL(issuer.String()+"/backchannel-authenticate", opts...)
}

// buildRevocationURL derives this binary's token revocation endpoint
// URL ("/revoke") from issuer, the same way buildUserInfoURL derives
// "/userinfo".
func buildRevocationURL(issuer fapi.URL, allowLoopbackHTTP bool) (fapi.URL, error) {
	var opts []fapi.URLOption
	if allowLoopbackHTTP {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	return fapi.ParseEndpointURL(issuer.String()+"/revoke", opts...)
}

// isLoopbackAddr reports whether addr's host (net.Listen-style
// "host:port") is loopback-only. An empty host (":8443") is not
// loopback-only — it binds every interface — so -insecure-http must be
// refused for it.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
