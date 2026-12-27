package client_test

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// testAttestationJWT stands in for the opaque, pre-issued Client
// Attestation JWT fakeAttestationSource hands back — this package
// never inspects its content (see client.AttestationSource's own doc
// comment), so a fixed opaque string is enough to assert it's
// forwarded verbatim as the OAuth-Client-Attestation header value.
const testAttestationJWT = "opaque-client-attestation-jwt"

// fakeAttestationSource is a minimal client.AttestationSource that
// always returns the same held Client Attestation JWT (or, if err is
// set, always fails) — this package never refreshes or inspects the
// held value itself, so a fixed value is sufficient to exercise every
// call site that resolves one.
type fakeAttestationSource struct {
	attestation string
	err         error
}

func (f fakeAttestationSource) CurrentAttestation(context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.attestation, nil
}

// fakeAttestationSourceWithChallenge additionally implements
// client.ChallengeSource, opting in to sending a "challenge" claim on
// every PoP — exercising the opt-in path plain fakeAttestationSource
// deliberately doesn't.
type fakeAttestationSourceWithChallenge struct {
	fakeAttestationSource
	challenge    string
	challengeErr error
}

func (f fakeAttestationSourceWithChallenge) CurrentChallenge(context.Context) (string, error) {
	if f.challengeErr != nil {
		return "", f.challengeErr
	}
	return f.challenge, nil
}

// mustConfirmationJWK builds the raw JWK bytes internal/clientattestation's
// own PoP.Verify expects as its confirmation key — the same shape
// server/client_auth_attestation.go extracts from an Attestation's own
// "cnf.jwk" claim. These tests never build a full Attestation JWT of
// their own (see fakeAttestationSource's own doc comment), so pub is
// supplied directly from the fake key manager's own public half
// instead.
func mustConfirmationJWK(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	jwk, err := jose.NewJWK(pub, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	raw, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	return raw
}

// fakeAttestationAuthAS is a minimal fixture for a client
// authenticating via ClientAuthMethodAttestation: it captures both the
// request form (to assert no client_id/client_assertion* field is
// present — see addClientAuthentication's own doc comment) and the two
// Attestation-Based Client Authentication headers (to assert they
// carry a verifiable PoP), across PAR, token, client-credentials and
// CIBA backchannel-authentication requests.
type fakeAttestationAuthAS struct {
	t               *testing.T
	confirmationJWK []byte
	// pollPending answers the token endpoint authorization_pending, for
	// a CIBA poll: its openid request would need an ID token otherwise.
	pollPending bool

	lastPARForm, lastTokenForm, lastBCForm          url.Values
	lastPARHeaders, lastTokenHeaders, lastBCHeaders http.Header
	lastRevokeForm                                  url.Values
	lastRevokeHeaders                               http.Header
}

func (a *fakeAttestationAuthAS) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/par", a.handlePAR)
	mux.HandleFunc("/token", a.handleToken)
	mux.HandleFunc("/backchannel-authenticate", a.handleBackchannel)
	mux.HandleFunc("/revoke", a.handleRevoke)
	return mux
}

// checkAttestationAuthShape asserts form carries no client_assertion*
// (never sent under Attestation-Based Client Authentication — see
// addClientAuthentication's own doc comment) and that headers carry a
// well-formed, cryptographically verifiable Attestation-Based Client
// Authentication pair — the held Attestation JWT verbatim, plus a PoP
// whose signature, issuer (client_id) and audience (this AS's own
// issuer identifier) all check out against confirmationJWK. It
// deliberately does not check for an absent client_id: PAR's own form
// always carries one as a normal RFC 6749 §4.1.1 authorization
// parameter (see BeginAuthorization's own params map), independent of
// how the client authenticates — the PAR-specific test below checks
// that field for its own, different reason.
func (a *fakeAttestationAuthAS) checkAttestationAuthShape(t *testing.T, form url.Values, headers http.Header, label string) {
	t.Helper()
	if form.Get("client_assertion") != "" {
		t.Errorf("%s: unexpected client_assertion form field under Attestation-Based Client Authentication", label)
	}
	if form.Get("client_assertion_type") != "" {
		t.Errorf("%s: unexpected client_assertion_type form field under Attestation-Based Client Authentication", label)
	}
	if got := headers.Get("OAuth-Client-Attestation"); got != testAttestationJWT {
		t.Errorf("%s: OAuth-Client-Attestation header = %q, want %q", label, got, testAttestationJWT)
	}
	popCompact := headers.Get("OAuth-Client-Attestation-PoP")
	if popCompact == "" {
		t.Fatalf("%s: OAuth-Client-Attestation-PoP header missing", label)
	}
	pop, err := clientattestation.ParsePoP(popCompact)
	if err != nil {
		t.Fatalf("%s: ParsePoP: %v", label, err)
	}
	verified, err := pop.Verify(context.Background(), a.confirmationJWK, clientattestation.PoPVerifyPolicy{
		ClientID: testClientID, ExpectedAudience: testIssuer,
		Now: time.Now(), MaxAge: time.Minute,
	})
	if err != nil {
		t.Fatalf("%s: PoP.Verify: %v", label, err)
	}
	if verified.ClientID != testClientID {
		t.Errorf("%s: PoP ClientID = %q, want %q", label, verified.ClientID, testClientID)
	}
}

func (a *fakeAttestationAuthAS) handlePAR(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Fatalf("PAR: parse form: %v", err)
	}
	a.lastPARForm = r.PostForm
	a.lastPARHeaders = r.Header.Clone()
	a.checkAttestationAuthShape(a.t, r.PostForm, r.Header, "PAR")

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"request_uri": "urn:ietf:params:oauth:request_uri:abc123",
		"expires_in":  60,
	})
}

func (a *fakeAttestationAuthAS) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Fatalf("token: parse form: %v", err)
	}
	a.lastTokenForm = r.PostForm
	a.lastTokenHeaders = r.Header.Clone()
	a.checkAttestationAuthShape(a.t, r.PostForm, r.Header, "token")

	w.Header().Set("Content-Type", "application/json")
	if a.pollPending {
		writePendingResponse(w)
		return
	}
	// SenderConstrain stays the default (DPoP) in every test below, so
	// the expected token_type is "DPoP" — ClientAuthMethod and
	// SenderConstrain are independent concerns, mirroring
	// fakeCertAuthAS's identical reasoning.
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "opaque-access-token",
		"token_type":   "DPoP",
		"expires_in":   300,
		"scope":        "openid accounts",
	})
}

func (a *fakeAttestationAuthAS) handleBackchannel(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Fatalf("backchannel-authenticate: parse form: %v", err)
	}
	a.lastBCForm = r.PostForm
	a.lastBCHeaders = r.Header.Clone()
	a.checkAttestationAuthShape(a.t, r.PostForm, r.Header, "backchannel-authenticate")

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"auth_req_id": "test-auth-req-id",
		"expires_in":  120,
		"interval":    5,
	})
}

// handleRevoke answers an RFC 7009 revocation request with 200.
func (a *fakeAttestationAuthAS) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Fatalf("revoke: parse form: %v", err)
	}
	a.lastRevokeForm, a.lastRevokeHeaders = r.PostForm, r.Header.Clone()
	a.checkAttestationAuthShape(a.t, r.PostForm, r.Header, "revoke")
	w.WriteHeader(http.StatusOK)
}

// newTestClientWithAttestationAuth builds a client configured for
// ClientAuthMethodAttestation (browser flow only — authorization + PAR
// + token, plus client_credentials since it shares the token
// endpoint). SenderConstrain stays the default (DPoP).
func newTestClientWithAttestationAuth(t *testing.T) (*client.Client, *fakeAttestationAuthAS) {
	t.Helper()
	return newTestClientWithAttestationSource(t, client.StaticAttestation(testAttestationJWT))
}

// newTestClientWithAttestationSource is newTestClientWithAttestationAuth's
// own underlying builder, parameterized on the AttestationSource so
// TestExchangeCodeAttestationSendsChallengeInPoP can supply one that
// also implements ChallengeSource without duplicating this setup.
func newTestClientWithAttestationSource(t *testing.T, source client.AttestationSource) (*client.Client, *fakeAttestationAuthAS) {
	t.Helper()
	km := newFakeKeyManager(t, keys.ClientAttestationPoPSigning, keys.DPoPProofSigning)
	info, err := km.PublicKey(context.Background(), keys.ClientAttestationPoPSigning, fapi.ES256)
	if err != nil {
		t.Fatalf("PublicKey(ClientAttestationPoPSigning): %v", err)
	}

	as := &fakeAttestationAuthAS{t: t, confirmationJWK: mustConfirmationJWK(t, info.PublicKey)}
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	revokeURL, err := fapi.ParseEndpointURL(ts.URL+"/revoke", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(revoke): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL
	cfg.Endpoints.Revocation = revokeURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.Keys = km
	deps.Attestation = source

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c, as
}

// TestBeginAuthorizationAttestationSendsHeaders confirms PAR carries
// the two Attestation headers and no client_assertion — client_id
// itself is expected here regardless of ClientAuthMethod (PAR conveys
// the whole authorization request, and client_id is a normal RFC 6749
// §4.1.1 authorization parameter, not specific to authentication).
func TestBeginAuthorizationAttestationSendsHeaders(t *testing.T) {
	c, as := newTestClientWithAttestationAuth(t)
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if as.lastPARForm.Get("client_id") != testClientID {
		t.Errorf("PAR: client_id = %q, want %q", as.lastPARForm.Get("client_id"), testClientID)
	}
	if as.lastPARHeaders.Get("OAuth-Client-Attestation") == "" {
		t.Errorf("PAR: missing OAuth-Client-Attestation header")
	}
}

func TestExchangeCodeAttestationSendsHeadersNoClientAssertion(t *testing.T) {
	c, as := newTestClientWithAttestationAuth(t)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"accounts"} /* no openid: this fixture returns no ID token */})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	rawQuery := mtlsCallbackFor(testIssuer, as.lastPARForm.Get("state"), "auth-code-123")
	if _, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	if as.lastTokenForm.Get("client_assertion") != "" {
		t.Errorf("token: unexpected client_assertion")
	}
	if as.lastTokenHeaders.Get("OAuth-Client-Attestation-PoP") == "" {
		t.Errorf("token: missing OAuth-Client-Attestation-PoP header")
	}
}

func TestRequestClientCredentialsTokenAttestationSendsHeaders(t *testing.T) {
	c, as := newTestClientWithAttestationAuth(t)
	if _, err := c.RequestClientCredentialsToken(context.Background(), client.ClientCredentialsTokenRequest{Scope: []string{"accounts"}}); err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}
	if as.lastTokenForm.Get("client_id") != "" {
		t.Errorf("token: unexpected client_id")
	}
	if as.lastTokenHeaders.Get("OAuth-Client-Attestation") == "" {
		t.Errorf("token: missing OAuth-Client-Attestation header")
	}
}

// TestRequestClientCredentialsTokenAttestationSendsChallengeInPoP
// confirms attestationHeaders embeds a ChallengeSource's own value as
// the PoP's "challenge" claim — the opt-in path a plain
// AttestationSource (every other test in this file) doesn't exercise.
func TestRequestClientCredentialsTokenAttestationSendsChallengeInPoP(t *testing.T) {
	const wantChallenge = "server-issued-challenge-value"
	source := fakeAttestationSourceWithChallenge{
		fakeAttestationSource: fakeAttestationSource{attestation: testAttestationJWT},
		challenge:             wantChallenge,
	}
	c, as := newTestClientWithAttestationSource(t, source)
	if _, err := c.RequestClientCredentialsToken(context.Background(), client.ClientCredentialsTokenRequest{Scope: []string{"accounts"}}); err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}

	popCompact := as.lastTokenHeaders.Get("OAuth-Client-Attestation-PoP")
	if popCompact == "" {
		t.Fatalf("token: missing OAuth-Client-Attestation-PoP header")
	}
	pop, err := clientattestation.ParsePoP(popCompact)
	if err != nil {
		t.Fatalf("ParsePoP: %v", err)
	}
	if _, err := pop.Verify(context.Background(), as.confirmationJWK, clientattestation.PoPVerifyPolicy{
		ClientID: testClientID, ExpectedAudience: testIssuer,
		ExpectedChallenge: wantChallenge,
		Now:               time.Now(), MaxAge: time.Minute,
	}); err != nil {
		t.Fatalf("Verify(ExpectedChallenge=%q): %v", wantChallenge, err)
	}
}

// TestRequestClientCredentialsTokenAttestationPropagatesChallengeSourceError
// confirms attestationHeaders surfaces a failing
// ChallengeSource.CurrentChallenge call as an error, the same way a
// failing AttestationSource.CurrentAttestation call already is.
func TestRequestClientCredentialsTokenAttestationPropagatesChallengeSourceError(t *testing.T) {
	source := fakeAttestationSourceWithChallenge{
		fakeAttestationSource: fakeAttestationSource{attestation: testAttestationJWT},
		challengeErr:          fmt.Errorf("challenge endpoint unavailable"),
	}
	c, _ := newTestClientWithAttestationSource(t, source)
	if _, err := c.RequestClientCredentialsToken(context.Background(), client.ClientCredentialsTokenRequest{Scope: []string{"accounts"}}); err == nil {
		t.Fatalf("RequestClientCredentialsToken(failing ChallengeSource) = nil error, want error")
	}
}

// TestRequestClientCredentialsTokenAttestationPropagatesAttestationSourceError
// confirms attestationHeaders surfaces a failing
// Dependencies.Attestation.CurrentAttestation call as an error, rather
// than sending a request with a missing or empty header.
func TestRequestClientCredentialsTokenAttestationPropagatesAttestationSourceError(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256

	deps := validDependencies(t)
	deps.Keys = newFakeKeyManager(t, keys.ClientAttestationPoPSigning, keys.DPoPProofSigning)
	deps.Attestation = fakeAttestationSource{err: fmt.Errorf("attestation source unavailable")}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	if _, err := c.RequestClientCredentialsToken(context.Background(), client.ClientCredentialsTokenRequest{Scope: []string{"accounts"}}); err == nil {
		t.Fatalf("RequestClientCredentialsToken(failing attestation source) = nil error, want error")
	}
}

// TestRequestClientCredentialsTokenAttestationPropagatesInstanceKeyError
// confirms attestationHeaders surfaces a failure resolving the Client
// Instance Key (Dependencies.Keys has no key under
// keys.ClientAttestationPoPSigning) as an error.
func TestRequestClientCredentialsTokenAttestationPropagatesInstanceKeyError(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256

	deps := validDependencies(t)
	// deps.Keys carries no keys.ClientAttestationPoPSigning key at all.
	deps.Keys = newFakeKeyManager(t, keys.DPoPProofSigning)
	deps.Attestation = fakeAttestationSource{attestation: testAttestationJWT}

	// New resolves the Client Instance Key, so its absence is refused at
	// startup rather than at the first token request.
	if _, err := client.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "client_attestation_pop_signing") {
		t.Fatalf("client.New(no Client Instance Key) = %v, want it refused naming client_attestation_pop_signing", err)
	}
}

// TestBeginBackchannelAuthenticationAndPollAttestationSendsHeaders
// mirrors TestBeginBackchannelAuthenticationSelfSignedTLSClientAuthSendsClientIDNoAssertion's
// shape for ClientAuthMethodAttestation: the CIBA backchannel
// authentication request object is still signed unconditionally
// (FAPI-CIBA always requires one), but both it and the later
// token-endpoint poll must carry the two Attestation headers instead
// of any client_id/client_assertion.
func TestBeginBackchannelAuthenticationAndPollAttestationSendsHeaders(t *testing.T) {
	km := newFakeKeyManager(t, keys.ClientAttestationPoPSigning, keys.DPoPProofSigning, keys.BackchannelAuthenticationRequestSigning)
	info, err := km.PublicKey(context.Background(), keys.ClientAttestationPoPSigning, fapi.ES256)
	if err != nil {
		t.Fatalf("PublicKey(ClientAttestationPoPSigning): %v", err)
	}

	as := &fakeAttestationAuthAS{t: t, confirmationJWK: mustConfirmationJWK(t, info.PublicKey), pollPending: true}
	ts := httptest.NewServer(as.handler())
	defer ts.Close()

	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256
	bcURL, err := fapi.ParseEndpointURL(ts.URL+"/backchannel-authenticate", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(backchannel-authenticate): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.Token = tokenURL
	cfg.Endpoints.BackchannelAuthentication = bcURL
	cfg.Algorithms.BackchannelAuthenticationRequest = fapi.ES256
	cfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.Keys = km
	deps.Attestation = fakeAttestationSource{attestation: testAttestationJWT}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()
	session, err := c.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
		Scope: []string{"openid", "accounts"}, LoginHint: "user@example.com",
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if as.lastBCForm.Get("client_id") != "" {
		t.Errorf("backchannel-authenticate: unexpected client_id")
	}
	if as.lastBCHeaders.Get("OAuth-Client-Attestation") == "" {
		t.Errorf("backchannel-authenticate: missing OAuth-Client-Attestation header")
	}

	if _, err := c.PollBackchannelAuthentication(ctx, session); err != nil {
		t.Fatalf("PollBackchannelAuthentication: %v", err)
	}
	if as.lastTokenHeaders.Get("OAuth-Client-Attestation-PoP") == "" {
		t.Errorf("poll: missing OAuth-Client-Attestation-PoP header")
	}
}

// TestNewAcceptsClientAuthMethodAttestation confirms a fully configured
// ClientAuthMethodAttestation client (algorithm + Dependencies.Attestation,
// no Algorithms.ClientAuthentication/Limits.ClientAssertionLifetime)
// constructs successfully.
func TestNewAcceptsClientAuthMethodAttestation(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256

	deps := validDependencies(t)
	deps.Attestation = fakeAttestationSource{attestation: testAttestationJWT}

	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(ClientAuthMethodAttestation, fully configured): %v", err)
	}
}

func TestNewRejectsClientAuthMethodAttestationWithoutAlgorithm(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0

	deps := validDependencies(t)
	deps.Attestation = fakeAttestationSource{attestation: testAttestationJWT}

	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(ClientAuthMethodAttestation, no algorithms.client_attestation_pop) = nil error, want error")
	}
}

func TestNewRejectsClientAuthMethodAttestationWithoutAttestationDependency(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256

	deps := validDependencies(t)

	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(ClientAuthMethodAttestation, no Dependencies.Attestation) = nil error, want error")
	}
}

// TestPublicJWKSOmitsAnyKeyUnderAttestationAuth confirms PublicJWKS
// publishes no key at all under ClientAuthMethodAttestation — the
// Client Instance Key is vouched for inline via the held Attestation's
// own "cnf.jwk" claim, never via discovery (see
// PoPCreateRequest.Signer's own doc comment), so there is nothing for
// PublicJWKS to publish here, the same as under any RFC 8705 mTLS
// method (TestPublicJWKSOmitsClientAuthenticationKeyUnderCertBasedAuth).
func TestPublicJWKSOmitsAnyKeyUnderAttestationAuth(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256

	deps := validDependencies(t)
	deps.Attestation = fakeAttestationSource{attestation: testAttestationJWT}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	set, err := c.PublicJWKS(context.Background())
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	if len(set.Keys) != 0 {
		t.Fatalf("len(Keys) = %d, want 0", len(set.Keys))
	}
}

func TestStaticAttestation(t *testing.T) {
	got, err := client.StaticAttestation(testAttestationJWT).CurrentAttestation(context.Background())
	if err != nil || got != testAttestationJWT {
		t.Fatalf("CurrentAttestation() = %q, %v; want %q, nil", got, err, testAttestationJWT)
	}
	if _, err := client.StaticAttestation("").CurrentAttestation(context.Background()); err == nil || err.Error() != "client: StaticAttestation: jwt is empty" {
		t.Fatalf("StaticAttestation(\"\").CurrentAttestation() = %v, want jwt named", err)
	}
}

// TestClientAttestationHeaders covers the headers for a request the
// embedder sends itself: the held attestation, and a PoP that verifies
// against the instance key for this client and issuer — fresh each call,
// with the attestation challenge when the source has one.
func TestClientAttestationHeaders(t *testing.T) {
	const wantChallenge = "server-issued-challenge-value"
	c, as := newTestClientWithAttestationSource(t, fakeAttestationSourceWithChallenge{
		fakeAttestationSource: fakeAttestationSource{attestation: testAttestationJWT},
		challenge:             wantChallenge,
	})
	replay := &recordingPoPReplay{seen: map[string]bool{}}
	for range 2 {
		headers, err := c.ClientAttestationHeaders(context.Background())
		if err != nil {
			t.Fatalf("ClientAttestationHeaders: %v", err)
		}
		if len(headers) != 2 {
			t.Errorf("headers = %v, want the attestation and its PoP only", headers)
		}
		attestation, popCompact := headers.Get("OAuth-Client-Attestation"), headers.Get("OAuth-Client-Attestation-PoP")
		if attestation != testAttestationJWT {
			t.Errorf("attestation = %q, want %q", attestation, testAttestationJWT)
		}
		pop, err := clientattestation.ParsePoP(popCompact)
		if err != nil {
			t.Fatalf("ParsePoP: %v", err)
		}
		// The replay check refuses a jti it has seen: a fresh PoP each
		// call passes it both times.
		if _, err := pop.Verify(context.Background(), as.confirmationJWK, clientattestation.PoPVerifyPolicy{
			ClientID: testClientID, ExpectedAudience: testIssuer, ExpectedChallenge: wantChallenge,
			Now: time.Now(), MaxAge: time.Minute, Replay: replay,
		}); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	}
}

// recordingPoPReplay refuses a PoP jti it has already seen.
type recordingPoPReplay struct{ seen map[string]bool }

func (r *recordingPoPReplay) UseOnce(_ context.Context, instanceKey jose.Thumbprint, jti string, _ time.Time) error {
	key := instanceKey.String() + jti
	if r.seen[key] {
		return errors.New("jti reused")
	}
	r.seen[key] = true
	return nil
}

func TestClientAttestationHeadersRequiresAttestation(t *testing.T) {
	c, err := client.New(validConfig(t), validDependencies(t))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	_, err = c.ClientAttestationHeaders(context.Background())
	var cerr *client.Error
	if !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidRequest {
		t.Fatalf("ClientAttestationHeaders(private_key_jwt client) = %v, want invalid_request", err)
	}
}

func TestClientAttestationHeadersPropagatesSourceError(t *testing.T) {
	c, _ := newTestClientWithAttestationSource(t, fakeAttestationSource{err: errors.New("attester unavailable")})
	_, err := c.ClientAttestationHeaders(context.Background())
	var cerr *client.Error
	if !errors.As(err, &cerr) || cerr.Code() != client.ErrorInternal {
		t.Fatalf("ClientAttestationHeaders(failing source) = %v, want internal", err)
	}
}
