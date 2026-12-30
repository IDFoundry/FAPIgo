package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// This is the go/no-go gate before ever pointing a real OIDF conformance
// suite instance at this binary: it drives a full PAR -> authorize ->
// consent -> token flow, over a real TLS listener running the exact
// production wiring (newServerMux), using the existing client package
// rather than a hand-rolled HTTP script.

const smokeSubject = "conformance-smoke-test-user"

// selfSignedCert generates a throwaway ECDSA P-256 self-signed
// certificate for 127.0.0.1, entirely in-memory (no shelling out to
// openssl/mkcert, no temp files) — a hermetic substitute for the real
// cert/key an operator supplies via -cert/-key for an actual conformance
// run.
func selfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

// memSessionStore is a minimal storage.SessionStore for the smoke test's
// own client.Client — the conformance-as binary itself never needs a
// SessionStore (that's a client-side concept), so there's no production
// implementation to reuse here.
type memSessionStore struct {
	mu       sync.Mutex
	sessions map[string]storage.NewSession
}

func newMemSessionStore() *memSessionStore {
	return &memSessionStore{sessions: make(map[string]storage.NewSession)}
}

func (s *memSessionStore) Create(_ context.Context, session storage.NewSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session.State] = session
	return nil
}

func (s *memSessionStore) Consume(_ context.Context, c storage.SessionConsumption) (storage.ConsumedSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[c.State]
	if !ok {
		return storage.ConsumedSession{}, fmt.Errorf("unknown or already-consumed state")
	}
	delete(s.sessions, c.State)
	return storage.ConsumedSession{Record: session.Record, ExpiresAt: session.ExpiresAt}, nil
}

// smokeHarness bundles everything the smoke test's subtests share: the
// live AS, a client.Client pointed at it, and an HTTP client trusting the
// AS's self-signed cert (for driving the consent form directly).
type smokeHarness struct {
	t      *testing.T
	client *client.Client

	// session is the client SessionHandle of the flow runToConsent last
	// began — what a real relying party would keep in a cookie and pass
	// back as AuthorizationCallback.Session.
	session      client.SessionHandle
	approvalHTTP *http.Client
	httpClient   *http.Client
	authorize    string // base authorize endpoint URL, for building decision requests
	token        string // base token endpoint URL, for tests that POST to it directly
	par          string // base PAR endpoint URL, for tests that POST to it directly
	userinfo     string // UserInfo endpoint URL, for tests that call it directly

	// backchannelApprove is the base "/backchannel-approve" URL —
	// populated only when newSmokeHarnessWithOptions was built with
	// ciba true — for driving backchannelHandler.handleApprove
	// directly, standing in for the OIDF suite's own
	// CallAutomatedCibaApprovalEndpoint condition.
	backchannelApprove string

	// backchannelAuthenticate is the base "/backchannel-authenticate"
	// URL — populated only when newSmokeHarnessWithOptions was built
	// with ciba true — for tests that POST to it directly.
	backchannelAuthenticate string

	// cibaApproveUI is the base "/ciba-approve" URL — populated only
	// when newSmokeHarnessWithOptions was built with a non-empty
	// cibaApprovalUIToken — for tests driving the manual approve/deny
	// UI directly (backchannel_ui_test.go).
	cibaApproveUI string
}

func newSmokeHarness(t *testing.T, format AccessTokenFormat) *smokeHarness {
	return newSmokeHarnessWithOptions(t, format, false, false, false, "")
}

// newSmokeHarnessWithNonceChallenge is newSmokeHarnessWithOptions with
// userinfoSigning/ciba/cibaApprovalUIToken left off, for the (much more
// common) nonce-challenge-only callers below.
func newSmokeHarnessWithNonceChallenge(t *testing.T, format AccessTokenFormat, dpopNonceChallenge bool) *smokeHarness {
	return newSmokeHarnessWithOptions(t, format, dpopNonceChallenge, false, false, "")
}

// newSmokeHarnessWithOptions builds the harness; each of mutate, if
// any, adjusts the ResolvedConfig before the server is built, for the
// runtime flags main.go sets there itself (-pairwise-subjects, say).
func newSmokeHarnessWithOptions(t *testing.T, format AccessTokenFormat, dpopNonceChallenge, userinfoSigning, ciba bool, cibaApprovalUIToken string, mutate ...func(*ResolvedConfig)) *smokeHarness {
	t.Helper()

	cert, pool := selfSignedCert(t)
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	approverCert, _ := selfSignedCert(t)
	tlsListener := tls.NewListener(tcpListener, &tls.Config{
		ClientAuth:   tls.RequestClientCert,
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})

	issuer, err := fapi.ParseIssuerURL(fmt.Sprintf("https://%s", tcpListener.Addr().String()))
	if err != nil {
		t.Fatalf("parse issuer: %v", err)
	}
	endpoints, err := buildEndpoints(issuer, false)
	if err != nil {
		t.Fatalf("build endpoints: %v", err)
	}
	userinfoURL, err := buildUserInfoURL(issuer, false)
	if err != nil {
		t.Fatalf("build userinfo url: %v", err)
	}

	clientKeyPurposes := map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.ClientAuthentication: fapi.ES256,
		keys.DPoPProofSigning:     fapi.ES256,
	}
	if ciba {
		clientKeyPurposes[keys.BackchannelAuthenticationRequestSigning] = fapi.ES256
	}
	clientKeyManager, err := ephemeral.NewKeyManager(clientKeyPurposes)
	if err != nil {
		t.Fatalf("build client key manager: %v", err)
	}
	clientAuthKey, err := clientKeyManager.PublicKey(context.Background(), keys.ClientAuthentication, fapi.ES256)
	if err != nil {
		t.Fatalf("resolve client auth public key: %v", err)
	}
	jwk, err := jose.NewJWK(clientAuthKey.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("build client jwk: %v", err)
	}
	jwkJSON, err := jwk.WithKeyID(clientAuthKey.KeyID).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal client jwk: %v", err)
	}
	jwksKeys := jwkJSON
	if ciba {
		// The server verifies a CIBA backchannel authentication request
		// against BackchannelAuthenticationRequestVerification, a
		// distinct purpose from ClientAuthentication — see
		// keys.SigningPurpose's own doc comment for why — so this
		// client's second key must be published to the server's known
		// JWKS too, or resolveClientKey finds no matching kid.
		cibaKey, err := clientKeyManager.PublicKey(context.Background(), keys.BackchannelAuthenticationRequestSigning, fapi.ES256)
		if err != nil {
			t.Fatalf("resolve client backchannel authentication public key: %v", err)
		}
		cibaJWK, err := jose.NewJWK(cibaKey.PublicKey, fapi.ES256)
		if err != nil {
			t.Fatalf("build client backchannel authentication jwk: %v", err)
		}
		cibaJWKJSON, err := cibaJWK.WithKeyID(cibaKey.KeyID).MarshalJSON()
		if err != nil {
			t.Fatalf("marshal client backchannel authentication jwk: %v", err)
		}
		jwksKeys = append(append(jwksKeys[:len(jwksKeys):len(jwksKeys)], ','), cibaJWKJSON...)
	}
	inlineJWKS := json.RawMessage(fmt.Sprintf(`{"keys":[%s]}`, jwksKeys))

	// clientUserInfoAlg mirrors wiring.go's own reuse of Algorithms.IDToken
	// for UserInfo signing when -userinfo-signing is on — zero (unset)
	// otherwise, matching client.Algorithms.UserInfo's own "required to
	// call FetchUserInfo" contract.
	var clientUserInfoAlg fapi.SignatureAlgorithm
	if userinfoSigning {
		clientUserInfoAlg = fapi.ES256
	}

	const testClientID = fapi.ClientID("smoke-test-client")
	const testRedirectURI = "https://rp.smoketest.internal/callback"

	// clientCIBAAlg mirrors clientUserInfoAlg above, for -ciba.
	var clientCIBAAlg fapi.SignatureAlgorithm
	if ciba {
		clientCIBAAlg = fapi.ES256
	}

	registered, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: clientCIBAAlg,
		AuthorizationDetailsTypes:                 []string{sampleRARDefinition.Type},
	})
	if err != nil {
		t.Fatalf("build registered client: %v", err)
	}

	resolved := ResolvedConfig{
		ListenAddr:        tcpListener.Addr().String(),
		Issuer:            issuer,
		Profile:           server.ProfileFAPISecurity,
		DefaultSubject:    smokeSubject,
		Algorithms:        server.RecommendedAlgorithms(),
		Limits:            server.RecommendedLimits(),
		AccessTokenFormat: format,
		Clients:           []storage.RegisteredClient{registered},
		ClientKeys:        []ephemeral.ClientKeySpec{{ClientID: testClientID, JWKS: inlineJWKS}},
		AdvertisedScopes:  []string{"openid", "accounts", "offline_access"},
	}

	if ciba {
		resolved.CIBAApprovalCertificateThumbprints = []string{mtls.Thumbprint(approverCert.Leaf)}
	}
	for _, m := range mutate {
		m(&resolved)
	}

	mux, err := newServerMux(resolved, false, dpopNonceChallenge, userinfoSigning, ciba, false, cibaApprovalUIToken, "")
	if err != nil {
		t.Fatalf("build server mux: %v", err)
	}
	httpServer := &http.Server{Handler: mux}
	go httpServer.Serve(tlsListener)
	t.Cleanup(func() { httpServer.Close() })

	httpClient := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16,
		RequestTimeout:   10 * time.Second,
		MaxRedirects:     0,
		// tlsListener is bound to 127.0.0.1; opt in to fapihttp's SSRF
		// pre-check allowing loopback, same as a real deployment
		// pointing at a loopback issuer would.
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("build fetcher: %v", err)
	}
	issuerKeys, err := keys.NewJWKSIssuerKeySource(fetcher, issuer, endpoints.JWKS, time.Minute)
	if err != nil {
		t.Fatalf("build issuer key source: %v", err)
	}

	clientCfg := client.Config{
		Issuer:      issuer,
		ClientID:    testClientID,
		RedirectURI: testRedirectURI,
		Endpoints: client.Endpoints{
			Authorization:              endpoints.Authorization,
			Token:                      endpoints.Token,
			PushedAuthorizationRequest: endpoints.PushedAuthorizationRequest,
			UserInfo:                   userinfoURL,
		},
		Profile:                        client.ProfileFAPISecurity,
		Assurance:                      client.AssuranceDevelopment,
		AuthorizationResponseIssPolicy: client.TolerateAbsentAuthorizationResponseIss,
		Algorithms: client.Algorithms{
			ClientAuthentication: fapi.ES256,
			DPoP:                 fapi.ES256,
			IDToken:              fapi.ES256,
			UserInfo:             clientUserInfoAlg,
		},
		Limits: client.Limits{
			ClientAssertionLifetime: time.Minute,
			SessionLifetime:         10 * time.Minute,
			// Must be >= server.RecommendedLimits().IDTokenLifetime
			// (the server config this test's AS actually runs under,
			// as of switching to it unconditionally) or the client
			// side rejects its own AS's legitimately-issued token.
			MaxIDTokenLifetime:   10 * time.Minute,
			MaxClockSkew:         10 * time.Second,
			HTTPTimeout:          10 * time.Second,
			MaxHTTPResponseBytes: 1 << 16,
			MaxJOSECompactBytes:  16 * 1024,
		},
	}
	if resolved.TokenRevocation {
		if clientCfg.Endpoints.Revocation, err = buildRevocationURL(issuer, false); err != nil {
			t.Fatalf("build revocation url: %v", err)
		}
	}
	var backchannelApprove, backchannelAuthenticate string
	if ciba {
		backchannelAuthenticationURL, err := buildBackchannelAuthenticationURL(issuer, false)
		if err != nil {
			t.Fatalf("build backchannel authentication url: %v", err)
		}
		clientCfg.Endpoints.BackchannelAuthentication = backchannelAuthenticationURL
		clientCfg.Algorithms.BackchannelAuthenticationRequest = clientCIBAAlg
		clientCfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute
		backchannelApprove = issuer.String() + "/backchannel-approve"
		backchannelAuthenticate = backchannelAuthenticationURL.String()
	}
	var cibaApproveUI string
	if cibaApprovalUIToken != "" {
		cibaApproveUI = issuer.String() + "/ciba-approve"
	}
	clientDeps := client.Dependencies{
		Sessions:   newMemSessionStore(),
		Keys:       clientKeyManager,
		IssuerKeys: issuerKeys,
		HTTP:       httpClient,
		Clock:      client.SystemClock{},
		Random:     rand.Reader,
	}
	c, err := client.New(clientCfg, clientDeps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	return &smokeHarness{
		t: t, client: c, httpClient: httpClient,
		approvalHTTP:            &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{approverCert}, MinVersion: tls.VersionTLS12}}},
		authorize:               endpoints.Authorization.String(),
		token:                   endpoints.Token.String(),
		par:                     endpoints.PushedAuthorizationRequest.String(),
		userinfo:                userinfoURL.String(),
		backchannelApprove:      backchannelApprove,
		backchannelAuthenticate: backchannelAuthenticate,
		cibaApproveUI:           cibaApproveUI,
	}
}

// postFormExpectingOAuthError POSTs body (already form-encoded) to url
// and decodes the response as an RFC 6749 §5.2 OAuth JSON error —
// shared by TestSmokeTokenEndpointOAuthErrorResponses,
// TestSmokePAREndpointOAuthErrorResponses, and
// TestSmokeBackchannelAuthenticationEndpointOAuthErrorResponses, all of
// which exercise the same writeRawOAuthError/server.NewError/
// (*server.Error).WriteJSON path from a different endpoint. extraHeaders
// is applied after Content-Type, for the multiple-DPoP-header case
// (http.Header.Add, not Set — a second call adds a second value rather
// than replacing the first).
func postFormExpectingOAuthError(t *testing.T, httpClient *http.Client, url, body string, extraHeaders map[string][]string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for name, values := range extraHeaders {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	res, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	t.Cleanup(func() { res.Body.Close() })
	var decoded map[string]any
	if err := json.NewDecoder(res.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return res, decoded
}

// TestSmokeTokenEndpointOAuthErrorResponses exercises /token's own raw
// OAuth-error paths (writeRawOAuthError, server.NewError/(*server.Error).WriteJSON)
// for an unrecognized grant_type and a malformed form body — failures
// this binary detects itself before ever calling a Server method, so no
// *server.Error exists yet — plus multiple DPoP headers, which since
// internal/dpop.ResolveHeaderValues moved that rejection into the
// server package itself is now a *server.Error produced by whichever
// Server method grant_type dispatches to (server.errors_test.go covers
// this at the unit level; this confirms the same shape reaches the wire
// unchanged, via writeOAuthJSONError this time). Confirms the JSON
// body/status/Content-Type WriteJSON produces is correct over real
// HTTP, not just against a httptest.ResponseRecorder.
func TestSmokeTokenEndpointOAuthErrorResponses(t *testing.T) {
	h := newSmokeHarness(t, AccessTokenFormatJWT)

	t.Run("unsupported grant_type", func(t *testing.T) {
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.token, url.Values{"grant_type": {"not-a-real-grant-type"}}.Encode(), nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if ct := res.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want %q", ct, "application/json")
		}
		if body["error"] != string(server.ErrorUnsupportedGrantType) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorUnsupportedGrantType)
		}
	})

	t.Run("malformed form body", func(t *testing.T) {
		// An invalid percent-escape ("%zz" isn't valid hex) is rejected by
		// server.FormRequestFromHTTP itself, before any grant_type
		// dispatch — unlike a duplicated parameter, which
		// FormRequestFromHTTP deliberately preserves rather than
		// rejecting (see its own doc comment), so that the *server*
		// method it's eventually routed to detects it instead (a
		// different, already-covered code path, via writeOAuthJSONError
		// rather than writeRawOAuthError).
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.token, "grant_type=%zz", nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if body["error"] != string(server.ErrorInvalidRequest) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorInvalidRequest)
		}
	})

	t.Run("multiple DPoP headers", func(t *testing.T) {
		// refresh_token, not client_credentials: RequestClientCredentialsToken
		// rejects outright with unsupported_grant_type before ever reaching
		// resolveDPoPProof when Config.ClientCredentialsGrant is unset (as
		// on this plain smoke harness), which would mask the check this
		// subtest means to exercise — RefreshAccessToken has no such gate
		// ahead of its own resolveDPoPProof call.
		form := url.Values{"grant_type": {"refresh_token"}}.Encode()
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.token, form, map[string][]string{"DPoP": {"proof-1", "proof-2"}})
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if body["error"] != string(server.ErrorInvalidDPoPProof) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorInvalidDPoPProof)
		}
	})
}

// TestSmokePAREndpointOAuthErrorResponses is
// TestSmokeTokenEndpointOAuthErrorResponses' /par counterpart — no
// grant_type concept there, so only the two raw-error paths every
// FormRequest-consuming endpoint shares: a malformed form body and
// multiple DPoP headers.
func TestSmokePAREndpointOAuthErrorResponses(t *testing.T) {
	h := newSmokeHarness(t, AccessTokenFormatJWT)

	t.Run("malformed form body", func(t *testing.T) {
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.par, "client_id=%zz", nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if body["error"] != string(server.ErrorInvalidRequest) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorInvalidRequest)
		}
	})

	t.Run("multiple DPoP headers", func(t *testing.T) {
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.par, url.Values{}.Encode(), map[string][]string{"DPoP": {"proof-1", "proof-2"}})
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if body["error"] != string(server.ErrorInvalidDPoPProof) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorInvalidDPoPProof)
		}
	})
}

// TestSmokeBackchannelAuthenticationEndpointOAuthErrorResponses is
// TestSmokeTokenEndpointOAuthErrorResponses' /backchannel-authenticate
// counterpart — requires a harness built with ciba true, unlike /token
// and /par which are always active.
func TestSmokeBackchannelAuthenticationEndpointOAuthErrorResponses(t *testing.T) {
	h := newSmokeHarnessWithOptions(t, AccessTokenFormatJWT, false, false, true, "")

	t.Run("malformed form body", func(t *testing.T) {
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.backchannelAuthenticate, "client_id=%zz", nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if body["error"] != string(server.ErrorInvalidRequest) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorInvalidRequest)
		}
	})

	t.Run("multiple DPoP headers", func(t *testing.T) {
		res, body := postFormExpectingOAuthError(t, h.httpClient, h.backchannelAuthenticate, url.Values{}.Encode(), map[string][]string{"DPoP": {"proof-1", "proof-2"}})
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
		}
		if body["error"] != string(server.ErrorInvalidDPoPProof) {
			t.Errorf("error = %v, want %q", body["error"], server.ErrorInvalidDPoPProof)
		}
	})
}

// runToConsent begins an authorization attempt and GETs the resulting
// authorize URL, returning the interaction handle (read from the
// debug-only X-Interaction-Handle response header — see authorize.go)
// and the redirect-URI/query the client will eventually need.
func (h *smokeHarness) runToConsent(ctx context.Context, scope []string) (handle string) {
	h.t.Helper()
	session, err := h.client.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: scope})
	if err != nil {
		h.t.Fatalf("BeginAuthorization: %v", err)
	}
	h.session = session.Handle()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, session.URL().String(), nil)
	if err != nil {
		h.t.Fatalf("build authorize request: %v", err)
	}
	res, err := h.httpClient.Do(req)
	if err != nil {
		h.t.Fatalf("GET authorize: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		h.t.Fatalf("GET authorize returned status %d, want %d", res.StatusCode, http.StatusOK)
	}
	handle = res.Header.Get("X-Interaction-Handle")
	if handle == "" {
		h.t.Fatalf("authorize response carried no X-Interaction-Handle")
	}
	return handle
}

// runToConsentWithAuthorizationDetails mirrors runToConsent, additionally
// carrying authorizationDetails on the pushed authorization request — for
// exercising Config.RAR (wiring.go's newSampleRARRegistry) end-to-end
// through this binary's real HTTP wiring, not just the server package's
// own in-process tests.
func (h *smokeHarness) runToConsentWithAuthorizationDetails(ctx context.Context, scope []string, authorizationDetails []json.RawMessage) (handle string) {
	h.t.Helper()
	session, err := h.client.BeginAuthorization(ctx, client.BeginAuthorizationRequest{
		Scope: scope, AuthorizationDetails: authorizationDetails,
	})
	if err != nil {
		h.t.Fatalf("BeginAuthorization: %v", err)
	}
	h.session = session.Handle()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, session.URL().String(), nil)
	if err != nil {
		h.t.Fatalf("build authorize request: %v", err)
	}
	res, err := h.httpClient.Do(req)
	if err != nil {
		h.t.Fatalf("GET authorize: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		h.t.Fatalf("GET authorize returned status %d, want %d", res.StatusCode, http.StatusOK)
	}
	handle = res.Header.Get("X-Interaction-Handle")
	if handle == "" {
		h.t.Fatalf("authorize response carried no X-Interaction-Handle")
	}
	return handle
}

// submitDecision POSTs the consent form's decision and returns the
// resulting redirect's raw query string.
func (h *smokeHarness) submitDecision(ctx context.Context, handle, decision string, scope []string) string {
	h.t.Helper()
	form := url.Values{"handle": {handle}, "subject": {smokeSubject}, "decision": {decision}}
	for _, s := range scope {
		form.Add("scope", s)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.authorize+"/decision", strings.NewReader(form.Encode()))
	if err != nil {
		h.t.Fatalf("build decision request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := h.httpClient.Do(req)
	if err != nil {
		h.t.Fatalf("POST decision: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		h.t.Fatalf("POST decision returned status %d, want %d", res.StatusCode, http.StatusSeeOther)
	}
	location := res.Header.Get("Location")
	if location == "" {
		h.t.Fatalf("decision response carried no Location header")
	}
	redirectURL, err := url.Parse(location)
	if err != nil {
		h.t.Fatalf("parse redirect location: %v", err)
	}
	return redirectURL.RawQuery
}

func TestSmokeAuthorizationCodeFlow(t *testing.T) {
	for _, format := range []AccessTokenFormat{AccessTokenFormatJWT, AccessTokenFormatOpaque} {
		t.Run(string(format), func(t *testing.T) {
			testSmokeAuthorizationCodeFlow(t, format)
		})
	}
}

func testSmokeAuthorizationCodeFlow(t *testing.T, format AccessTokenFormat) {
	h := newSmokeHarness(t, format)
	ctx := context.Background()
	scope := []string{"openid", "accounts", "offline_access"}

	handle := h.runToConsent(ctx, scope)
	rawQuery := h.submitDecision(ctx, handle, "approve", scope)

	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}
	if success.Tokens.AccessToken.Reveal() == "" {
		t.Fatalf("access token is empty")
	}
	if !success.Tokens.HasIDToken {
		t.Fatalf("HasIDToken = false, want true (openid was granted)")
	}
	if !success.Tokens.HasRefreshToken {
		t.Fatalf("HasRefreshToken = false, want true (offline_access was granted)")
	}

	// The consent handle is single-use at the HTTP layer (authorize.go's
	// pending map) on top of the protocol-level single-use guarantee
	// TransactionStore.CompleteAuthorization already provides (exercised
	// directly by storagetest.TestTransactionStoreContract) — reusing it here
	// must fail.
	form := url.Values{"handle": {handle}, "subject": {smokeSubject}, "decision": {"approve"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.authorize+"/decision", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := h.httpClient.Do(req)
	if err != nil {
		t.Fatalf("replay POST decision: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed decision returned status %d, want %d", res.StatusCode, http.StatusBadRequest)
	}

	// The authorization code is single-use end-to-end: replaying the same
	// callback query a second time must fail too (the client's own
	// session is already consumed, which is itself only possible because
	// the first CompleteAuthorization call succeeded — AS-side code
	// single-use is exercised directly by
	// storagetest.TestGrantStoreContract/RedeemAuthorizationCodeIsSingleUse).
	if _, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session}); err == nil {
		t.Fatalf("replayed CompleteAuthorization succeeded, want an error")
	}
}

// TestSmokeAuthorizationCodeFlowWithAuthorizationDetails drives a full
// PAR -> authorize -> consent -> token flow carrying a Rich Authorization
// Requests (RFC 9396) authorization_details array, over the plain
// (non-request-object) parameter path ProfileFAPISecurity permits — the
// same wire shape most exercises this binary's newSampleRARRegistry
// wiring (wiring.go/rar.go) end-to-end: PAR's own plain-parameter JSON
// array-text carve-out, the consent handler's auto-approval, and the
// token response/JWT claim echo.
func TestSmokeAuthorizationCodeFlowWithAuthorizationDetails(t *testing.T) {
	h := newSmokeHarness(t, AccessTokenFormatJWT)
	ctx := context.Background()
	scope := []string{"openid", "accounts"}
	detail, err := extension.RAREncode(sampleRARDefinition, sampleTransactionApprovalDetail{Actions: []string{"approve"}, Amount: "SGD 500.00"})
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	authorizationDetails := []json.RawMessage{detail}

	handle := h.runToConsentWithAuthorizationDetails(ctx, scope, authorizationDetails)
	rawQuery := h.submitDecision(ctx, handle, "approve", scope)

	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}
	if success.Tokens.AccessToken.Reveal() == "" {
		t.Fatalf("access token is empty")
	}
	if len(success.Tokens.AuthorizationDetails) == 0 {
		t.Fatalf("TokenSet.AuthorizationDetails is empty, want the granted transaction_approval echoed back")
	}
	var got []sampleTransactionApprovalDetail
	if err := json.Unmarshal(success.Tokens.AuthorizationDetails, &got); err != nil {
		t.Fatalf("unmarshal TokenSet.AuthorizationDetails: %v", err)
	}
	if len(got) != 1 || got[0].Amount != "SGD 500.00" {
		t.Fatalf("TokenSet.AuthorizationDetails = %s, want one SGD 500.00 transaction_approval", success.Tokens.AuthorizationDetails)
	}
}

// TestSmokeUserInfoWithDPoPNonceChallenge confirms this binary's
// -dpop-nonce-challenge wiring actually interoperates with the client
// package's own nonce-retry logic, not just each side's own unit tests
// in isolation. The flag now gates nonce-challenge on every DPoP proof
// this binary verifies — PAR and the token endpoint (server package,
// RFC 9449 §8) as well as /accounts and /userinfo (resource package,
// §9) — so CompleteAuthorization's own internal PAR/token exchange
// already exercises client.ExchangeCode's token-endpoint nonce retry
// (client/exchange_code.go's sendTokenRequest) before FetchUserInfo
// separately exercises ResourceClient.Do's. FetchUserInfo must succeed
// transparently even though the very first call is challenged and
// retried entirely inside the client, with no special handling from
// this test.
func TestSmokeUserInfoWithDPoPNonceChallenge(t *testing.T) {
	h := newSmokeHarnessWithNonceChallenge(t, AccessTokenFormatJWT, true)
	ctx := context.Background()
	scope := []string{"openid", "accounts"}

	handle := h.runToConsent(ctx, scope)
	rawQuery := h.submitDecision(ctx, handle, "approve", scope)

	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}

	info, err := h.client.FetchUserInfo(ctx, success.Tokens)
	if err != nil {
		t.Fatalf("FetchUserInfo (should retry the nonce challenge transparently): %v", err)
	}
	if info.Subject != smokeSubject {
		t.Fatalf("UserInfo.Subject = %q, want %q", info.Subject, smokeSubject)
	}

	// A second, independent call must succeed too — confirming the
	// server's single-use nonce store doesn't end up in some broken
	// state after one full challenge/consume/reissue cycle. (client
	// itself has no cross-call nonce cache — ResourceClient.Do only
	// reacts to a challenge within the one call it's already making —
	// so this still exercises its own full challenge/retry round trip,
	// same as the first call above; the server's proactive
	// NextDPoPNonce only benefits a caller that tracks and reuses it
	// itself, which this client doesn't do.)
	if _, err := h.client.FetchUserInfo(ctx, success.Tokens); err != nil {
		t.Fatalf("FetchUserInfo (second call): %v", err)
	}
	checkUserInfoNotStored(ctx, t, h, success.Tokens, "application/json")
}

// checkUserInfoNotStored requests UserInfo directly, for the response
// headers FetchUserInfo doesn't return: a successful response, of the
// content type the harness was built to answer with, that no cache may
// store.
func checkUserInfoNotStored(ctx context.Context, t *testing.T, h *smokeHarness, tokens client.TokenSet, contentType string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.userinfo, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.client.ProtectedResource(tokens).Do(ctx, req)
	if err != nil {
		t.Fatalf("GET userinfo: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != contentType || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("GET userinfo = %d, Content-Type %q, Cache-Control %q, want 200, %s and no-store",
			res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("Cache-Control"), contentType)
	}
}

// TestSmokeSignedUserInfo confirms this binary's -userinfo-signing
// wiring (resource.go's userinfoHandler calling server.SignUserInfoResponse)
// actually interoperates with client.FetchUserInfo's own JWS
// verification (client.Algorithms.UserInfo) — the "prove both sides
// actually interoperate" shape TestSmokeUserInfoWithDPoPNonceChallenge
// already uses for the nonce-challenge wiring above.
func TestSmokeSignedUserInfo(t *testing.T) {
	h := newSmokeHarnessWithOptions(t, AccessTokenFormatJWT, false, true, false, "")
	ctx := context.Background()
	scope := []string{"openid", "accounts"}

	handle := h.runToConsent(ctx, scope)
	rawQuery := h.submitDecision(ctx, handle, "approve", scope)

	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}

	info, err := h.client.FetchUserInfo(ctx, success.Tokens)
	if err != nil {
		t.Fatalf("FetchUserInfo (server signs, client must verify the JWS): %v", err)
	}
	if info.Subject != smokeSubject {
		t.Fatalf("UserInfo.Subject = %q, want %q", info.Subject, smokeSubject)
	}
	checkUserInfoNotStored(ctx, t, h, success.Tokens, "application/jwt")
}

func TestSmokeAuthorizationDenied(t *testing.T) {
	h := newSmokeHarness(t, AccessTokenFormatJWT)
	ctx := context.Background()
	scope := []string{"accounts"}

	handle := h.runToConsent(ctx, scope)
	rawQuery := h.submitDecision(ctx, handle, "deny", scope)

	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	denied, ok := result.(client.CompletionDenied)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionDenied", result)
	}
	if denied.Code != "access_denied" {
		t.Fatalf("denied.Code = %q, want %q", denied.Code, "access_denied")
	}
}

// TestSmokeTokenRevocation: under -token-revocation, the client revokes
// its refresh token at /revoke (RFC 7009), and a refresh with it is then
// refused with invalid_grant.
func TestSmokeTokenRevocation(t *testing.T) {
	h := newSmokeHarnessWithOptions(t, AccessTokenFormatJWT, false, false, false, "", func(r *ResolvedConfig) {
		r.TokenRevocation = true
	})
	ctx := context.Background()
	scope := []string{"openid", "accounts", "offline_access"}

	handle := h.runToConsent(ctx, scope)
	rawQuery := h.submitDecision(ctx, handle, "approve", scope)
	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}

	if err := h.client.RevokeToken(ctx, success.Tokens); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	_, err = h.client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: success.Tokens})
	var clientErr *client.Error
	if !errors.As(err, &clientErr) {
		t.Fatalf("RefreshTokens after revocation: %v, want a *client.Error", err)
	}
	if response, ok := clientErr.ServerResponse(); !ok || response.Code != "invalid_grant" {
		t.Fatalf("RefreshTokens after revocation: %v, want the server's invalid_grant", err)
	}
}

// callBackchannelApprove drives h.backchannelApprove exactly like the
// OIDF suite's own CallAutomatedCibaApprovalEndpoint condition would
// (see backchannel.go's own doc comment) — standing in for the human on
// the out-of-band device an automated conformance run has no way to
// model.
func (h *smokeHarness) callBackchannelApprove(ctx context.Context, authReqID, action string) {
	h.t.Helper()
	if h.backchannelApprove == "" {
		h.t.Fatalf("callBackchannelApprove: harness was not built with ciba=true")
	}
	q := url.Values{"auth_req_id": {authReqID}, "action": {action}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.backchannelApprove+"?"+q.Encode(), nil)
	if err != nil {
		h.t.Fatalf("build backchannel-approve request: %v", err)
	}
	res, err := h.approvalHTTP.Do(req)
	if err != nil {
		h.t.Fatalf("POST backchannel-approve: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		h.t.Fatalf("POST backchannel-approve returned status %d, want %d", res.StatusCode, http.StatusOK)
	}
}

// TestSmokeCIBAFlow drives client.BeginBackchannelAuthentication and
// client.PollBackchannelAuthentication (Phase 2, the client/RP side)
// against a real -ciba-enabled server (Phase 1), proving the two
// independently-implemented sides actually agree on the wire — the
// same "prove interop, not just each side's own unit tests in
// isolation" pattern TestSmokeUserInfoWithDPoPNonceChallenge already
// applies to UserInfo.
func TestSmokeCIBAFlow(t *testing.T) {
	h := newSmokeHarnessWithOptions(t, AccessTokenFormatJWT, false, false, true, "")
	ctx := context.Background()
	scope := []string{"openid", "accounts", "offline_access"}

	session, err := h.client.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
		Scope: scope, LoginHint: smokeSubject,
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if session.AuthReqID() == "" {
		t.Fatalf("AuthReqID() is empty")
	}

	// Before the embedder's own out-of-band authentication component has
	// decided, polling must report Pending, not an error.
	result, err := h.client.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		t.Fatalf("PollBackchannelAuthentication (before approval): %v", err)
	}
	if _, ok := result.(client.BackchannelAuthenticationPending); !ok {
		t.Fatalf("PollBackchannelAuthentication (before approval) = %T, want client.BackchannelAuthenticationPending", result)
	}

	h.callBackchannelApprove(ctx, session.AuthReqID(), "allow")

	// The server enforces its own poll interval (CIBA §10.3's
	// "interval") between polls for the same auth_req_id, even across
	// a status change — wait it out so this second poll isn't itself
	// rejected as slow_down.
	time.Sleep(session.Interval())

	result, err = h.client.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		t.Fatalf("PollBackchannelAuthentication (after approval): %v", err)
	}
	approved, ok := result.(client.BackchannelAuthenticationApproved)
	if !ok {
		t.Fatalf("PollBackchannelAuthentication (after approval) = %T, want client.BackchannelAuthenticationApproved", result)
	}
	if approved.Tokens.AccessToken.Reveal() == "" {
		t.Fatalf("access token is empty")
	}
	if !approved.Tokens.HasIDToken {
		t.Fatalf("HasIDToken = false, want true (openid was granted)")
	}
	if approved.Tokens.Subject != smokeSubject {
		t.Fatalf("Subject = %q, want %q", approved.Tokens.Subject, smokeSubject)
	}
	if !approved.Tokens.HasRefreshToken {
		t.Fatalf("HasRefreshToken = false, want true (offline_access was granted)")
	}

	// auth_req_id is single-use end to end, mirroring
	// TestSmokeAuthorizationCodeFlow's own authorization-code
	// single-use check: polling again after a successful exchange must
	// fail.
	if _, err := h.client.PollBackchannelAuthentication(ctx, session); err == nil {
		t.Fatalf("PollBackchannelAuthentication (replay after approval) = nil error, want error")
	}
}

// TestSmokeCIBAFlowWithAuthorizationDetails mirrors
// TestSmokeAuthorizationCodeFlowWithAuthorizationDetails for the CIBA
// backchannel flow — this is the use case the RAR+CIBA combination is
// specifically good for: a transaction-approval screen backed by a
// structured description of what's being authorized, rather than a bare
// scope string. Exercises newSampleRARRegistry's wiring through CIBA's
// always-signed request object path (backchannel.go), not PAR's plain-
// parameter path.
func TestSmokeCIBAFlowWithAuthorizationDetails(t *testing.T) {
	h := newSmokeHarnessWithOptions(t, AccessTokenFormatJWT, false, false, true, "")
	ctx := context.Background()

	detail, err := extension.RAREncode(sampleRARDefinition, sampleTransactionApprovalDetail{Actions: []string{"approve"}, Amount: "SGD 500.00"})
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	session, err := h.client.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
		Scope: []string{"openid", "accounts"}, LoginHint: smokeSubject,
		AuthorizationDetails: []json.RawMessage{detail},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}

	h.callBackchannelApprove(ctx, session.AuthReqID(), "allow")
	time.Sleep(session.Interval())

	result, err := h.client.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		t.Fatalf("PollBackchannelAuthentication (after approval): %v", err)
	}
	approved, ok := result.(client.BackchannelAuthenticationApproved)
	if !ok {
		t.Fatalf("PollBackchannelAuthentication (after approval) = %T, want client.BackchannelAuthenticationApproved", result)
	}
	if len(approved.Tokens.AuthorizationDetails) == 0 {
		t.Fatalf("TokenSet.AuthorizationDetails is empty, want the granted transaction_approval echoed back")
	}
	var got []sampleTransactionApprovalDetail
	if err := json.Unmarshal(approved.Tokens.AuthorizationDetails, &got); err != nil {
		t.Fatalf("unmarshal TokenSet.AuthorizationDetails: %v", err)
	}
	if len(got) != 1 || got[0].Amount != "SGD 500.00" {
		t.Fatalf("TokenSet.AuthorizationDetails = %s, want one SGD 500.00 transaction_approval", approved.Tokens.AuthorizationDetails)
	}
}

func TestSmokeCIBADenied(t *testing.T) {
	h := newSmokeHarnessWithOptions(t, AccessTokenFormatJWT, false, false, true, "")
	ctx := context.Background()

	session, err := h.client.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
		Scope: []string{"openid", "accounts"}, LoginHint: smokeSubject,
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}

	h.callBackchannelApprove(ctx, session.AuthReqID(), "deny")

	result, err := h.client.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		t.Fatalf("PollBackchannelAuthentication: %v", err)
	}
	denied, ok := result.(client.BackchannelAuthenticationDenied)
	if !ok {
		t.Fatalf("PollBackchannelAuthentication result = %T, want client.BackchannelAuthenticationDenied", result)
	}
	if denied.Code != "access_denied" {
		t.Fatalf("denied.Code = %q, want %q", denied.Code, "access_denied")
	}
}

// TestSmokeUserInfoRefusesATokenWithoutOpenID covers the UserInfo
// endpoint's 403 insufficient_scope for an access token that wasn't
// granted the openid scope (OIDC Core §5.3).
func TestSmokeUserInfoRefusesATokenWithoutOpenID(t *testing.T) {
	h := newSmokeHarness(t, AccessTokenFormatJWT)
	ctx := context.Background()
	scope := []string{"accounts"}

	handle := h.runToConsent(ctx, scope)
	rawQuery := h.submitDecision(ctx, handle, "approve", scope)
	result, err := h.client.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: h.session})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}
	// Called directly: FetchUserInfo itself refuses tokens without an ID
	// token to check the response's subject against.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.userinfo, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.client.ProtectedResource(success.Tokens).Do(ctx, req)
	if err != nil {
		t.Fatalf("GET userinfo: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !strings.Contains(res.Header.Get("WWW-Authenticate"), "insufficient_scope") {
		t.Errorf("GET userinfo (no openid scope) = %d %q, want 403 insufficient_scope", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
}
