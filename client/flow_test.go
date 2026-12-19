package client_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
)

// fakeAS simulates just enough of an authorization server's PAR and
// token endpoints to exercise client's wire format end to end: it does
// not verify the client's DPoP proof or client assertion signatures
// (server's own tests already cover that verification logic
// exhaustively) — it exists to prove client builds a well-formed
// request and correctly verifies what comes back, particularly JARM and
// ID token validation.
type fakeAS struct {
	t             *testing.T
	jarmKey       *ecdsa.PrivateKey
	idTokenKey    *ecdsa.PrivateKey
	issuer        string
	messageSigned bool

	// requestObjectPAR makes handlePAR expect a signed request object
	// without messageSigned's JARM callbacks — the
	// PushedRequestEncodingRequestObject shape.
	requestObjectPAR bool

	// idTokenAuthTime, if not zero, is the issued ID token's auth_time.
	idTokenAuthTime time.Time
	// idTokenACR, if not empty, is the issued ID token's acr.
	idTokenACR string
	// idTokenAudience, if not empty, is the issued ID token's aud in
	// place of testClientID alone, with its first entry as azp (OpenID
	// Connect Core §3.1.3.7 steps 3 and 9-10).
	idTokenAudience []string

	lastPARForm        url.Values
	lastPARDPoPProof   string
	lastTokenForm      url.Values
	lastTokenDPoPProof string
	lastNonce          string
	// lastState is the "state" the most recent pushed authorization
	// request carried, as a plain parameter or in its request object:
	// what a callback for that flow echoes back.
	lastState string

	// challengeDPoPNonce, if non-empty, makes handleToken reject every
	// token request whose DPoP proof doesn't carry this exact "nonce"
	// claim with RFC 9449 §8's use_dpop_nonce challenge - the same shape
	// a real DPoP-nonce-requiring authorization server uses.
	challengeDPoPNonce   string
	tokenCallCount       int
	seenClientAssertions map[string]bool

	// challengeParDPoPNonce mirrors challengeDPoPNonce, but for
	// handlePAR — RFC 9449 §8's nonce challenge applies to any DPoP
	// proof the authorization server verifies, not just the token
	// endpoint's, and PARDPoPBindingProof means PAR now presents one.
	challengeParDPoPNonce string
	parCallCount          int

	// nextDPoPNonce, if non-empty, makes both handlePAR and handleToken
	// set a "DPoP-Nonce" response header on every successful response —
	// the proactive-refresh behavior RFC 9449 §8 recommends and
	// server's own NextDPoPNonce implements — so a test can check that
	// client actually reuses it on its next, independent call.
	nextDPoPNonce string

	// tokenTypeOverride, if non-empty, replaces the token response's
	// token_type value (e.g. "dpop" lowercase, to test RFC 6749 §7.1's
	// "Values are case insensitive").
	tokenTypeOverride string

	// omitExpiresIn drops expires_in from the token response entirely,
	// to test that a client tolerates its absence (RFC 6749 §5.1:
	// RECOMMENDED, not REQUIRED).
	omitExpiresIn bool
	// omitScope leaves "scope" out of the token response.
	omitScope bool

	// rejectTokenRequestPlain, if true, makes handleToken respond to
	// every token request with an ordinary (non-DPoP-nonce) error —
	// exercising ExchangeCode's non-retryable error path, as opposed to
	// the use_dpop_nonce challenge/retry path challengeDPoPNonce covers.
	rejectTokenRequestPlain bool

	// alwaysChallengeDPoPNonce, if true, makes handleToken challenge for
	// a DPoP nonce on every token request, including a retry that
	// already carries one — exercising the path where the retry itself
	// still fails, as opposed to challengeDPoPNonce's "succeeds once
	// resubmitted with the right nonce" case.
	alwaysChallengeDPoPNonce bool

	// encryptIDTokenTo, if non-nil, wraps the issued ID token as a
	// signed-then-encrypted Nested JWT (OIDC Core §2) to this public
	// key under encryptIDTokenAlg before putting it in the token
	// response — exercising the real client.ExchangeCode -> decrypt ->
	// verify path end to end, not just validateIDToken in isolation.
	encryptIDTokenTo  crypto.PublicKey
	encryptIDTokenAlg fapi.KeyManagementAlgorithm
	// encryptIDTokenEnc is the content encryption it uses: A256GCM if
	// zero.
	encryptIDTokenEnc fapi.ContentEncryptionAlgorithm

	// omitIDToken drops id_token from the token response and "openid"
	// from its scope — an OAuth-only authorization server.
	omitIDToken bool
}

func newFakeAS(t *testing.T, issuer string, messageSigned bool) *fakeAS {
	t.Helper()
	jarmKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate jarm key: %v", err)
	}
	idKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate id token key: %v", err)
	}
	return &fakeAS{t: t, jarmKey: jarmKey, idTokenKey: idKey, issuer: issuer, messageSigned: messageSigned}
}

func (a *fakeAS) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/par", a.handlePAR)
	mux.HandleFunc("/token", a.handleToken)
	return mux
}

func (a *fakeAS) handlePAR(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Fatalf("PAR: parse form: %v", err)
	}
	a.lastPARForm = r.PostForm
	a.parCallCount++
	proof := r.Header.Get("DPoP")
	a.lastPARDPoPProof = proof
	if r.PostForm.Get("client_assertion") == "" {
		a.t.Errorf("PAR: missing client_assertion")
	}

	if a.challengeParDPoPNonce != "" && dpopProofNonce(a.t, proof) != a.challengeParDPoPNonce {
		w.Header().Set("DPoP-Nonce", a.challengeParDPoPNonce)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{
			"error":             "use_dpop_nonce",
			"error_description": "resubmit with the DPoP-Nonce value",
		})
		return
	}
	a.recordPARParameters(r.PostForm)

	if a.nextDPoPNonce != "" {
		w.Header().Set("DPoP-Nonce", a.nextDPoPNonce)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{
		"request_uri": "urn:ietf:params:oauth:request_uri:abc123",
		"expires_in":  60,
	})
}

// recordPARParameters checks the pushed request carries its parameters
// the way this fake AS expects (a signed request object, or plain form
// parameters) and records the nonce and state it was sent.
func (a *fakeAS) recordPARParameters(form url.Values) {
	if !a.messageSigned && !a.requestObjectPAR {
		if form.Get("code_challenge") == "" {
			a.t.Errorf("PAR: missing code_challenge under baseline profile")
		}
		a.lastNonce = form.Get("nonce")
		a.lastState = form.Get("state")
		return
	}
	requestJWT := form.Get("request")
	if requestJWT == "" {
		a.t.Errorf("PAR: missing signed request object")
		return
	}
	obj, err := requestobject.Parse(requestJWT)
	if err != nil {
		a.t.Errorf("PAR: parse request object: %v", err)
		return
	}
	if nonceRaw, ok := obj.Parameter("nonce"); ok {
		json.Unmarshal(nonceRaw, &a.lastNonce)
	}
	if stateRaw, ok := obj.Parameter("state"); ok {
		json.Unmarshal(stateRaw, &a.lastState)
	}
}

// callbackFor builds the query string a real authorization server would
// redirect back with, for the given outcome, echoing state: the one the
// flow's pushed authorization request carried (lastState, read right
// after its BeginAuthorization). code == "" produces an error response
// instead of a success one.
func (a *fakeAS) callbackFor(t *testing.T, state, code, errCode string) string {
	t.Helper()
	params := map[string]string{"state": state}
	if code != "" {
		params["code"] = code
	} else {
		params["error"] = errCode
		params["error_description"] = "denied by test"
	}

	if !a.messageSigned {
		q := url.Values{}
		for k, v := range params {
			q.Set(k, v)
		}
		q.Set("iss", a.issuer)
		return q.Encode()
	}

	jsonParams := make(map[string]json.RawMessage, len(params))
	for k, v := range params {
		encoded, _ := json.Marshal(v)
		jsonParams[k] = encoded
	}
	responseJWT, err := jarm.Create(jarm.CreateParams{
		Signer: a.jarmKey, Algorithm: fapi.ES256, KeyID: "as-jarm-kid",
		Issuer: a.issuer, Audience: testClientID,
		Now: time.Now(), Lifetime: time.Minute, Parameters: jsonParams,
	})
	if err != nil {
		t.Fatalf("sign jarm response: %v", err)
	}
	q := url.Values{}
	q.Set("response", responseJWT)
	return q.Encode()
}

// completeFlow begins an authorization on c with req, has the fake AS
// answer it with code for the state its pushed request carried, and
// completes it, failing t unless the flow completes; it returns the
// tokens.
func completeFlow(t *testing.T, c *client.Client, as *fakeAS, req client.BeginAuthorizationRequest, code string) client.TokenSet {
	t.Helper()
	ctx := context.Background()
	session, err := c.BeginAuthorization(ctx, req)
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: as.callbackFor(t, as.lastState, code, ""), Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
	return success.Tokens
}

func (a *fakeAS) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.t.Fatalf("token: parse form: %v", err)
	}
	a.lastTokenForm = r.PostForm
	a.tokenCallCount++
	proof := r.Header.Get("DPoP")
	if proof == "" {
		a.t.Errorf("token: missing DPoP header")
	}
	a.lastTokenDPoPProof = proof
	a.checkClientAssertionNotReused(r)
	if r.PostForm.Get("code_verifier") == "" {
		a.t.Errorf("token: missing code_verifier")
	}

	switch {
	case a.rejectTokenRequestPlain:
		a.writeTokenRejectedPlain(w)
	case a.mustChallengeDPoPNonce(proof):
		a.writeTokenDPoPNonceChallenge(w)
	default:
		a.writeTokenIssued(w)
	}
}

// checkClientAssertionNotReused: a client assertion is exactly as
// single-use as a DPoP proof — reject reuse the same way a real
// jti-tracking authorization server (this module's own server package
// included) would, so a retry that forgets to sign a fresh assertion
// fails this test the same way it fails against the real suite.
func (a *fakeAS) checkClientAssertionNotReused(r *http.Request) {
	assertion := r.PostForm.Get("client_assertion")
	if assertion == "" {
		return
	}
	if a.seenClientAssertions == nil {
		a.seenClientAssertions = make(map[string]bool)
	}
	if a.seenClientAssertions[assertion] {
		a.t.Errorf("token: client_assertion reused across requests")
	}
	a.seenClientAssertions[assertion] = true
}

func (a *fakeAS) writeTokenRejectedPlain(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]any{
		"error":             "invalid_grant",
		"error_description": "test: rejected without a DPoP-nonce challenge",
	})
}

func (a *fakeAS) mustChallengeDPoPNonce(proof string) bool {
	return a.alwaysChallengeDPoPNonce ||
		(a.challengeDPoPNonce != "" && dpopProofNonce(a.t, proof) != a.challengeDPoPNonce)
}

func (a *fakeAS) writeTokenDPoPNonceChallenge(w http.ResponseWriter) {
	nonce := a.challengeDPoPNonce
	if nonce == "" {
		nonce = "test-dpop-nonce"
	}
	w.Header().Set("DPoP-Nonce", nonce)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]any{
		"error":             "use_dpop_nonce",
		"error_description": "resubmit with the DPoP-Nonce value",
	})
}

func (a *fakeAS) writeTokenIssued(w http.ResponseWriter) {
	idToken, err := token.IssueIDToken(token.IDTokenParams{
		Signer: a.idTokenKey, Algorithm: fapi.ES256, KeyID: "as-id-kid",
		Issuer: a.issuer, Subject: "end-user-1", Audience: testClientID,
		Nonce: a.lastNonce, Now: time.Now(), Lifetime: time.Minute,
		AuthTime: a.idTokenAuthTime, ACR: a.idTokenACR,
	})
	if err != nil {
		a.t.Fatalf("issue id token: %v", err)
	}
	if len(a.idTokenAudience) > 0 {
		idToken = a.multiAudienceIDToken()
	}
	if a.encryptIDTokenTo != nil {
		enc := a.encryptIDTokenEnc
		if enc == 0 {
			enc = fapi.A256GCM
		}
		idToken, err = jwe.Encrypt(jwe.EncryptRequest{
			Algorithm: a.encryptIDTokenAlg, Encryption: enc,
			RecipientKey: a.encryptIDTokenTo, ContentType: "JWT", Plaintext: []byte(idToken),
		})
		if err != nil {
			a.t.Fatalf("encrypt id token: %v", err)
		}
	}

	tokenType := "DPoP"
	if a.tokenTypeOverride != "" {
		tokenType = a.tokenTypeOverride
	}
	resp := map[string]any{
		"access_token":  "opaque-access-token",
		"token_type":    tokenType,
		"scope":         "openid accounts",
		"id_token":      idToken,
		"refresh_token": "opaque-refresh-token",
	}
	if !a.omitExpiresIn {
		resp["expires_in"] = 300
	}
	if a.omitIDToken {
		delete(resp, "id_token")
		resp["scope"] = "accounts"
	}
	if a.omitScope {
		delete(resp, "scope")
	}

	if a.nextDPoPNonce != "" {
		w.Header().Set("DPoP-Nonce", a.nextDPoPNonce)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// multiAudienceIDToken is the ID token writeTokenIssued issues with
// idTokenAudience set: signed as IssueIDToken signs one, for those
// audiences, the first as azp.
func (a *fakeAS) multiAudienceIDToken() string {
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss": a.issuer, "sub": "end-user-1", "aud": a.idTokenAudience, "azp": a.idTokenAudience[0],
		"nonce": a.lastNonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	})
	if err != nil {
		a.t.Fatalf("marshal id token claims: %v", err)
	}
	idToken, err := jose.Sign(a.idTokenKey, jose.Header{Algorithm: fapi.ES256, KeyID: "as-id-kid"}, payload)
	if err != nil {
		a.t.Fatalf("sign id token: %v", err)
	}
	return idToken
}

func newTestClient(t *testing.T, messageSigned bool) (*client.Client, *fakeAS, *httptest.Server) {
	t.Helper()
	return newTestClientWith(t, messageSigned, nil)
}

// newTestClientWith is newTestClient with mutate applied to the config
// and dependencies before client.New.
func newTestClientWith(t *testing.T, messageSigned bool, mutate func(*client.Config, *client.Dependencies)) (*client.Client, *fakeAS, *httptest.Server) {
	t.Helper()
	as := newFakeAS(t, testIssuer, messageSigned)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.JARMVerification:    &as.jarmKey.PublicKey,
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}

	if messageSigned {
		cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
		cfg.Algorithms.RequestObject = fapi.ES256
		cfg.Algorithms.JARM = fapi.ES256
		cfg.Limits.RequestObjectLifetime = time.Minute
		cfg.Limits.MaxJARMResponseLifetime = time.Minute
	}
	if mutate != nil {
		mutate(&cfg, &deps)
	}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c, as, ts
}

// newTestClientWithRequestObjectEncoding is newTestClient (baseline
// profile) with Config.PushedRequestEncoding set to
// PushedRequestEncodingRequestObject: signed request objects at PAR,
// plain (non-JARM) authorization responses.
func newTestClientWithRequestObjectEncoding(t *testing.T) (*client.Client, *fakeAS) {
	t.Helper()
	as := newFakeAS(t, testIssuer, false)
	as.requestObjectPAR = true
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL
	cfg.PushedRequestEncoding = client.PushedRequestEncodingRequestObject
	cfg.Algorithms.RequestObject = fapi.ES256
	cfg.Limits.RequestObjectLifetime = time.Minute

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c, as
}

// newTestClientWithPARBinding is newTestClient (baseline profile only)
// with an explicit Config.PARDPoPBinding, for tests that care which of
// the two RFC 9449 §10.1 mechanisms BeginAuthorization uses at PAR.
func newTestClientWithPARBinding(t *testing.T, binding client.PARDPoPBinding) (*client.Client, *fakeAS, *httptest.Server) {
	t.Helper()
	as := newFakeAS(t, testIssuer, false)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	cfg.PARDPoPBinding = binding
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.JARMVerification:    &as.jarmKey.PublicKey,
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c, as, ts
}

// newTestClientWithNonceCache is newTestClientWithPARBinding
// (PARDPoPBindingProof, so PAR presents a DPoP proof and is
// nonce-challengeable) plus a wired-in DPoPNonceCache, for tests
// checking that a cached nonce is proactively reused across
// independent calls.
func newTestClientWithNonceCache(t *testing.T) (*client.Client, *fakeAS, *httptest.Server) {
	t.Helper()
	as := newFakeAS(t, testIssuer, false)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	cfg.PARDPoPBinding = client.PARDPoPBindingProof
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.DPoPNonceCache = client.NewInMemoryDPoPNonceCache()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.JARMVerification:    &as.jarmKey.PublicKey,
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c, as, ts
}

// newTestClientWithEncryptedIDToken is newTestClient (baseline profile
// only) plus a configured Decryption dependency and a fakeAS that
// encrypts every ID token it issues to that same key under alg — for
// proving the full ExchangeCode -> decrypt -> verify path end to end,
// not just validateIDToken in isolation.
func newTestClientWithEncryptedIDToken(t *testing.T, alg fapi.KeyManagementAlgorithm) (*client.Client, *fakeAS, *ephemeral.KeyManager) {
	t.Helper()
	as := newFakeAS(t, testIssuer, false)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	decrypter, err := ephemeral.NewKeyManagerWithDecryption(nil, map[keys.DecryptionPurpose]fapi.KeyManagementAlgorithm{
		keys.IDTokenDecryption: alg,
	})
	if err != nil {
		t.Fatalf("NewKeyManagerWithDecryption: %v", err)
	}
	info, err := decrypter.EncryptionPublicKey(context.Background(), keys.IDTokenDecryption, alg)
	if err != nil {
		t.Fatalf("EncryptionPublicKey: %v", err)
	}
	as.encryptIDTokenTo = info.PublicKey
	as.encryptIDTokenAlg = alg

	cfg := validConfig(t)
	cfg.Algorithms.IDTokenKeyManagement = alg
	cfg.Algorithms.IDTokenContentEncryption = fapi.A256GCM
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.JARMVerification:    &as.jarmKey.PublicKey,
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}
	deps.Decryption = decrypter

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c, as, decrypter
}

// dpopProofNonce extracts the "nonce" claim from a DPoP proof's payload
// without verifying its signature — this test only needs to observe
// what the client sent, not re-validate cryptography internal/dpop's
// own tests already cover.
func dpopProofNonce(t *testing.T, proof string) string {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("DPoP proof is not a 3-part JWT: %q", proof)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode DPoP proof payload: %v", err)
	}
	var claims struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal DPoP proof claims: %v", err)
	}
	return claims.Nonce
}

// dpopProofJKT extracts the embedded "jwk" from a DPoP proof's header
// and returns its RFC 7638 thumbprint — the same value a server would
// compare against an authorization request's "dpop_jkt" parameter
// (RFC 9449 §10) — without verifying the proof's signature, for the
// same reason dpopProofNonce doesn't.
func dpopProofJKT(t *testing.T, proof string) string {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("DPoP proof is not a 3-part JWT: %q", proof)
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode DPoP proof header: %v", err)
	}
	var parsed struct {
		JWK json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(header, &parsed); err != nil {
		t.Fatalf("unmarshal DPoP proof header: %v", err)
	}
	jwk, err := jose.ParseJWK(parsed.JWK, fapi.ES256)
	if err != nil {
		t.Fatalf("parse DPoP proof jwk: %v", err)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("compute DPoP proof jwk thumbprint: %v", err)
	}
	return thumbprint.String()
}

// RFC 9449 §8: an authorization server that requires a DPoP nonce
// rejects a proof lacking one with use_dpop_nonce and a DPoP-Nonce
// response header naming the value to use; the client is expected to
// retry once with a fresh proof carrying it.
func TestExchangeCodeRetriesOnDPoPNonceChallenge(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	as.challengeDPoPNonce = "server-issued-nonce-1"
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-123", "")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
	if success.Tokens.AccessToken.Reveal() != "opaque-access-token" {
		t.Errorf("AccessToken = %q", success.Tokens.AccessToken.Reveal())
	}
	if as.tokenCallCount != 2 {
		t.Errorf("token endpoint called %d times, want 2 (initial + nonce retry)", as.tokenCallCount)
	}
}

// RFC 6749 §7.1: "The type of the token issued... Value is case
// insensitive."
func TestExchangeCodeAcceptsCaseInsensitiveTokenType(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	as.tokenTypeOverride = "dpop"
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	rawQuery := as.callbackFor(t, as.lastState, "auth-code-123", "")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
	if success.Tokens.TokenType != "DPoP" {
		t.Errorf("TokenType = %q, want canonical %q regardless of the server's casing", success.Tokens.TokenType, "DPoP")
	}
}

// RFC 6749 §5.1 marks expires_in RECOMMENDED, not REQUIRED, and
// explicitly permits an authorization server to omit it and document a
// default lifetime out of band instead.
func TestExchangeCodeToleratesMissingExpiresIn(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	as.omitExpiresIn = true
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	rawQuery := as.callbackFor(t, as.lastState, "auth-code-123", "")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
	if success.Tokens.HasExpiresIn {
		t.Errorf("HasExpiresIn = true, want false when the server omitted expires_in")
	}
}

func TestCompleteAuthorizationHappyPathBaseline(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	tokens := completeFlow(t, c, as, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}}, "auth-code-123")
	if tokens.AccessToken.Reveal() != "opaque-access-token" {
		t.Errorf("AccessToken = %q", tokens.AccessToken.Reveal())
	}
	if !tokens.HasIDToken || tokens.Subject != "end-user-1" {
		t.Errorf("HasIDToken=%v Subject=%q, want true/end-user-1", tokens.HasIDToken, tokens.Subject)
	}
	if !tokens.HasRefreshToken {
		t.Errorf("HasRefreshToken = false, want true")
	}
	checkBaselineIDTokenClaims(t, tokens.IDTokenClaims, as.lastNonce)
}

// checkBaselineIDTokenClaims checks TestCompleteAuthorizationHappyPathBaseline's
// IDTokenClaims, from an ID token for end-user-1 issued with nonce.
func checkBaselineIDTokenClaims(t *testing.T, claims client.IDTokenClaims, nonce string) {
	t.Helper()
	// IDTokenClaims must be populated from the same validated ID token
	// as Subject, not left at its zero value — confirms ExchangeCode
	// actually wires validateIDToken's full result into TokenSet, not
	// just the Subject string.
	if claims.Subject != "end-user-1" {
		t.Errorf("IDTokenClaims.Subject = %q, want end-user-1", claims.Subject)
	}
	if claims.ExpiresAt.IsZero() {
		t.Errorf("IDTokenClaims.ExpiresAt is zero, want the ID token's actual exp claim")
	}
	if claims.IssuedAt.IsZero() {
		t.Errorf("IDTokenClaims.IssuedAt is zero, want the ID token's actual iat claim")
	}
	if !claims.IssuedAt.Before(claims.ExpiresAt) {
		t.Errorf("IssuedAt (%v) is not before ExpiresAt (%v)", claims.IssuedAt, claims.ExpiresAt)
	}
	// Issuer/Audience/Nonce round-trip from the same validated ID token
	// too — a caller (e.g. a multi-issuer relying party) needs these for
	// its own audit/telemetry, not just Subject/ExpiresAt/IssuedAt.
	if claims.Issuer != testIssuer {
		t.Errorf("IDTokenClaims.Issuer = %q, want %q", claims.Issuer, testIssuer)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != testClientID {
		t.Errorf("IDTokenClaims.Audience = %v, want [%s]", claims.Audience, testClientID)
	}
	if claims.Nonce == "" || claims.Nonce != nonce {
		t.Errorf("IDTokenClaims.Nonce = %q, want the request's own nonce %q", claims.Nonce, nonce)
	}
	// AZP is only required/set for a multi-audience token (OIDC Core
	// §3.1.3.7 step 9) — this flow's ID token names only testClientID.
	if claims.AZP != "" {
		t.Errorf("IDTokenClaims.AZP = %q, want empty (single-audience token)", claims.AZP)
	}
}

func TestCompleteAuthorizationHappyPathMessageSigning(t *testing.T) {
	c, as, _ := newTestClient(t, true)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-456", "")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
	if success.Tokens.Subject != "end-user-1" {
		t.Errorf("Subject = %q, want end-user-1", success.Tokens.Subject)
	}
	assertRequestObjectResponseMode(t, as.lastPARForm, `"jwt"`)
}

// assertRequestObjectResponseMode checks the response_mode a PAR request
// carried: want is its JSON value inside the signed request object, or
// "" for none. A plain response_mode alongside the request object is
// never expected.
func assertRequestObjectResponseMode(t *testing.T, form url.Values, want string) {
	t.Helper()
	if _, present := form["response_mode"]; present {
		t.Errorf("PAR form carries a plain response_mode %q", form.Get("response_mode"))
	}
	obj, err := requestobject.Parse(form.Get("request"))
	if err != nil {
		t.Fatalf("parse request object: %v", err)
	}
	raw, ok := obj.Parameter("response_mode")
	switch {
	case want == "" && ok:
		t.Errorf("request object response_mode = %s, want none", raw)
	case want != "" && string(raw) != want:
		t.Errorf("request object response_mode = %s (present %v), want %s", raw, ok, want)
	}
}

// FAPI 2.0 Message Signing §5.4.2: only a client that expects a JARM
// response sets response_mode; the baseline profile's plain query
// response is the code flow's default, so it sends none, whether its
// PAR carries plain parameters or a request object.
func TestBeginAuthorizationSendsResponseModeOnlyUnderMessageSigning(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization (baseline): %v", err)
	}
	if _, present := as.lastPARForm["response_mode"]; present {
		t.Errorf("baseline PAR form response_mode = %q, want none", as.lastPARForm.Get("response_mode"))
	}

	ro, roAS := newTestClientWithRequestObjectEncoding(t)
	if _, err := ro.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization (request object encoding): %v", err)
	}
	assertRequestObjectResponseMode(t, roAS.lastPARForm, "")
}

// PushedRequestEncodingRequestObject under the baseline profile: PAR
// carries only a signed request object (no plain authorization
// parameters alongside it), while the authorization response stays
// plain query parameters — no JARM, unlike
// ProfileFAPISecurityWithMessageSigning.
func TestCompleteAuthorizationRequestObjectEncodingWithoutJARM(t *testing.T) {
	c, as := newTestClientWithRequestObjectEncoding(t)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	obj, err := requestobject.Parse(as.lastPARForm.Get("request"))
	if err != nil {
		t.Fatalf("parse request object: %v", err)
	}
	if _, ok := obj.Parameter("code_challenge"); !ok {
		t.Errorf("request object is missing code_challenge")
	}
	for _, plain := range []string{"code_challenge", "scope", "redirect_uri", "state"} {
		if _, present := as.lastPARForm[plain]; present {
			t.Errorf("PAR form carries plain %q alongside the request object, want it only inside the request object", plain)
		}
	}

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-ro", "")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization (plain response): %v", err)
	}
	if _, ok := result.(client.CompletionSuccess); !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
}

// End-to-end proof (not just validateIDToken in isolation) that
// ExchangeCode correctly decrypts a signed-then-encrypted Nested JWT ID
// token (OIDC Core §2) the authorization server actually returns over
// the wire, for both key-management algorithms this module supports.
func TestCompleteAuthorizationDecryptsEncryptedIDToken(t *testing.T) {
	for _, alg := range []fapi.KeyManagementAlgorithm{fapi.RSAOAEP256, fapi.ECDHESA256KW} {
		t.Run(alg.String(), func(t *testing.T) {
			c, as, _ := newTestClientWithEncryptedIDToken(t, alg)
			tokens := completeFlow(t, c, as, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}}, "auth-code-encrypted")
			if !tokens.HasIDToken || tokens.Subject != "end-user-1" {
				t.Errorf("HasIDToken=%v Subject=%q, want true/end-user-1", tokens.HasIDToken, tokens.Subject)
			}
			// The id_token actually carried over the wire must be the
			// encrypted (5-segment) form — this is what proves the
			// server's response really was encrypted, not that the
			// test accidentally sent a plain token through a path that
			// happens to still work.
			if segments := strings.Count(tokens.IDToken.Reveal(), ".") + 1; segments != 5 {
				t.Errorf("wire id_token has %d segments, want 5 (encrypted)", segments)
			}
		})
	}
}

// ACRValues is opt-in and off by default (many authorization servers
// reject acr_values outright for a client not specifically provisioned
// for it) — sent as the standard OIDC Core §3.1.2.1 space-separated
// list only when the caller actually sets it.
func TestBeginAuthorizationOmitsACRValuesByDefault(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if _, present := as.lastPARForm["acr_values"]; present {
		t.Errorf("PAR form contains acr_values %q, want it omitted when not requested", as.lastPARForm.Get("acr_values"))
	}
}

func TestBeginAuthorizationSendsRequestedACRValues(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	req := client.BeginAuthorizationRequest{Scope: []string{"openid"}, ACRValues: []string{"urn:mace:incommon:iap:silver", "urn:mace:incommon:iap:bronze"}}
	if _, err := c.BeginAuthorization(context.Background(), req); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	want := "urn:mace:incommon:iap:silver urn:mace:incommon:iap:bronze"
	if got := as.lastPARForm.Get("acr_values"); got != want {
		t.Errorf("PAR form acr_values = %q, want %q", got, want)
	}
}

// RFC 9126 §2 requires client_id on a pushed authorization request even
// though this client also authenticates via client_assertion — a strict
// authorization server may reject a PAR body that omits it.
func TestBeginAuthorizationSendsClientIDOnPlainPath(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if got := as.lastPARForm.Get("client_id"); got != testClientID {
		t.Errorf("PAR form client_id = %q, want %q", got, testClientID)
	}
}

// client_id belongs in the request object on the signing path (it
// already did before this change); this pins that it still does now
// that both paths build client_id from the same shared params map.
func TestBeginAuthorizationSendsClientIDInSignedRequestObject(t *testing.T) {
	c, as, _ := newTestClient(t, true)
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	obj, err := requestobject.Parse(as.lastPARForm.Get("request"))
	if err != nil {
		t.Fatalf("parse request object: %v", err)
	}
	if obj.ClaimedIssuer() != testClientID {
		t.Errorf("request object client_id (iss) = %q, want %q", obj.ClaimedIssuer(), testClientID)
	}
}

// RFC 9449 §10: committing the DPoP key binding at PAR time (rather
// than leaving it to whichever key first shows up at the token
// endpoint) closes an authorization-code-injection window. This is the
// full round trip under PARDPoPBindingJKT: the "dpop_jkt" sent at PAR
// must be the thumbprint of the exact key this client later presents a
// DPoP proof with at the token endpoint for the same authorization.
func TestBeginAuthorizationCommitsDPoPKeyAtPARMatchingTokenEndpointProofJKT(t *testing.T) {
	c, as, _ := newTestClientWithPARBinding(t, client.PARDPoPBindingJKT)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	parJKT := as.lastPARForm.Get("dpop_jkt")
	if parJKT == "" {
		t.Fatalf("PAR form is missing dpop_jkt")
	}
	if as.lastPARDPoPProof != "" {
		t.Errorf("PAR request carried a DPoP header %q, want none under PARDPoPBindingJKT", as.lastPARDPoPProof)
	}

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-dpop-jkt", "")
	if _, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}

	tokenJKT := dpopProofJKT(t, as.lastTokenDPoPProof)
	if tokenJKT != parJKT {
		t.Errorf("token endpoint DPoP proof key thumbprint = %q, want it to match PAR's dpop_jkt %q", tokenJKT, parJKT)
	}
}

// The same commitment property as above, but for PARDPoPBindingProof
// (the default, RFC 9449 §10.1's recommended mechanism): PAR presents
// an actual DPoP proof instead of dpop_jkt, and that proof's own key
// must match the one later presented at the token endpoint.
func TestBeginAuthorizationCommitsDPoPKeyAtPARMatchingTokenEndpointProofDefault(t *testing.T) {
	c, as, _ := newTestClientWithPARBinding(t, client.PARDPoPBindingProof)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if as.lastPARForm.Get("dpop_jkt") != "" {
		t.Errorf("PAR form carried dpop_jkt %q, want none under the default PARDPoPBindingProof", as.lastPARForm.Get("dpop_jkt"))
	}
	if as.lastPARDPoPProof == "" {
		t.Fatalf("PAR request is missing a DPoP header")
	}
	parJKT := dpopProofJKT(t, as.lastPARDPoPProof)

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-dpop-proof", "")
	if _, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}

	tokenJKT := dpopProofJKT(t, as.lastTokenDPoPProof)
	if tokenJKT != parJKT {
		t.Errorf("token endpoint DPoP proof key thumbprint = %q, want it to match PAR proof's key %q", tokenJKT, parJKT)
	}
}

// RFC 9449 §8: an authorization server that requires a DPoP nonce can
// challenge any DPoP proof it verifies, not just the token endpoint's —
// PARDPoPBindingProof means PAR now presents one for the first time, so
// it needs the same retry BeginAuthorization already gets from
// ExchangeCode at the token endpoint.
// RFC 9449 §8's own proactive-refresh recommendation only helps a
// client that actually tracks and reuses the nonce a response handed
// it. With a DPoPNonceCache configured, a second, independent
// authorization flow through the same Client must need no
// challenge/retry round trip at either PAR or the token endpoint,
// since both share one cached nonce (Dependencies.DPoPNonceCache,
// asNonceScope) seeded by the first flow's own successful responses.
func TestBeginAuthorizationAndExchangeCodeReuseCachedNonceOnSecondFlow(t *testing.T) {
	c, as, _ := newTestClientWithNonceCache(t)
	as.challengeParDPoPNonce = "server-nonce-1"
	as.challengeDPoPNonce = "server-nonce-1"
	as.nextDPoPNonce = "server-nonce-1"
	ctx := context.Background()

	// First flow: PAR has no cached nonce yet, so it must be challenged
	// once — but that challenge's own successful retry response caches
	// a nonce into the *shared* "as" scope before ExchangeCode ever
	// calls the token endpoint, so the token endpoint's very first
	// attempt already succeeds. PAR priming the token call this way is
	// exactly the point of sharing one scope between them.
	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization (first): %v", err)
	}
	if as.parCallCount != 2 {
		t.Fatalf("first flow PAR call count = %d, want 2 (challenge + retry)", as.parCallCount)
	}
	rawQuery := as.callbackFor(t, as.lastState, "auth-code-1", "")
	if _, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err != nil {
		t.Fatalf("CompleteAuthorization (first): %v", err)
	}
	if as.tokenCallCount != 1 {
		t.Fatalf("first flow token call count = %d, want 1 (already primed by PAR's own cached nonce)", as.tokenCallCount)
	}

	// Second, independent flow: both must succeed on the very first
	// attempt, since the client proactively sends the nonce it cached
	// from the first flow's own successful responses.
	session, err = c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization (second): %v", err)
	}
	if as.parCallCount != 3 {
		t.Fatalf("PAR call count after second BeginAuthorization = %d, want 3 (no retry needed)", as.parCallCount)
	}
	rawQuery = as.callbackFor(t, as.lastState, "auth-code-2", "")
	if _, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err != nil {
		t.Fatalf("CompleteAuthorization (second): %v", err)
	}
	if as.tokenCallCount != 2 {
		t.Fatalf("token call count after second exchange = %d, want 2 (no retry needed)", as.tokenCallCount)
	}
}

// A cached nonce that turns out to be stale must still recover via the
// existing challenge/retry logic — caching only ever removes a round
// trip, it never introduces a new failure mode.
func TestBeginAuthorizationRecoversFromStaleCachedNonce(t *testing.T) {
	c, as, _ := newTestClientWithNonceCache(t)
	ctx := context.Background()

	// Seed the cache with "first-nonce" via one real flow.
	as.challengeParDPoPNonce = "first-nonce"
	as.nextDPoPNonce = "first-nonce"
	if _, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization (seed): %v", err)
	}
	if as.parCallCount != 2 {
		t.Fatalf("PAR call count after seed flow = %d, want 2 (challenge + retry)", as.parCallCount)
	}

	// The server has since rotated its nonce — the client's cached
	// value ("first-nonce") is now stale, but the flow must still
	// succeed via its own challenge/retry.
	as.challengeParDPoPNonce = "rotated-nonce"
	as.nextDPoPNonce = "rotated-nonce"
	if _, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization (stale cache): %v", err)
	}
	if as.parCallCount != 4 {
		t.Fatalf("PAR call count = %d, want 4 (2 from the seed flow + 2 more: the second flow still needed its own challenge/retry)", as.parCallCount)
	}
}

func TestBeginAuthorizationRetriesOnPARDPoPNonceChallenge(t *testing.T) {
	c, as, _ := newTestClientWithPARBinding(t, client.PARDPoPBindingProof)
	as.challengeParDPoPNonce = "server-issued-par-nonce-1"
	ctx := context.Background()

	if _, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if as.parCallCount != 2 {
		t.Errorf("PAR endpoint called %d times, want 2 (initial + nonce retry)", as.parCallCount)
	}
}

// A JARM response carries no top-level "iss" query parameter — iss
// lives inside the signed JWT claims instead, verified as part of
// jarm.Verify — so RequireAuthorizationResponseIss must not reject a
// legitimate JARM callback as "missing iss" the way it would a plain
// one. Regression test for the bug where internal/jarm's Claims parsing
// pops "iss" out of Parameters entirely, making the RFC 9207 plain-mode
// check in HandleAuthorizationResponse see every JARM response as
// missing iss regardless of the token's actual, verified claims.
func TestCompleteAuthorizationMessageSigningSucceedsWithRequireAuthorizationResponseIss(t *testing.T) {
	as := newFakeAS(t, testIssuer, true)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
	cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
	cfg.Algorithms.RequestObject = fapi.ES256
	cfg.Algorithms.JARM = fapi.ES256
	cfg.Limits.RequestObjectLifetime = time.Minute
	cfg.Limits.MaxJARMResponseLifetime = time.Minute
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.JARMVerification:    &as.jarmKey.PublicKey,
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-jarm-iss-required", "")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	if _, ok := result.(client.CompletionSuccess); !ok {
		t.Fatalf("result type = %T, want client.CompletionSuccess", result)
	}
}

// keys.JWKSIssuerKeySource's rate-limited unknown-kid path can return
// zero keys with no error (see keys/jwksissuer.go's
// ResolveIssuerKeys). Unlike the ID-token path (exchange_code.go),
// which rejects this explicitly, the JARM path used to have no
// equivalent guard: the verification loop over zero candidates never
// ran, verifyErr stayed nil, and parseCallbackParams returned a nil
// Parameters map — fail-closed only because a distant downstream check
// (HandleAuthorizationResponse reading "state" from nil params) happened
// to reject it as "callback is missing state". This test pins the fix:
// an explicit, correctly-typed ErrorInvalidResponse naming the actual
// problem, not a misleading error about a missing parameter.
func TestHandleAuthorizationResponseRejectsEmptyIssuerKeySetForJARM(t *testing.T) {
	as := newFakeAS(t, testIssuer, true)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
	cfg.Algorithms.RequestObject = fapi.ES256
	cfg.Algorithms.JARM = fapi.ES256
	cfg.Limits.RequestObjectLifetime = time.Minute
	cfg.Limits.MaxJARMResponseLifetime = time.Minute
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = emptyIssuerKeySource{}

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	rawQuery := as.callbackFor(t, as.lastState, "auth-code-empty-keyset", "")
	_, err = c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err == nil {
		t.Fatalf("HandleAuthorizationResponse(empty issuer keyset) = nil error, want error")
	}
	cerr, ok := err.(*client.Error)
	if !ok {
		t.Fatalf("error type = %T, want *client.Error", err)
	}
	if cerr.Code() != client.ErrorInvalidResponse {
		t.Fatalf("Code() = %q, want %q", cerr.Code(), client.ErrorInvalidResponse)
	}
	const want = "no matching issuer key for authorization response"
	if cerr.PublicDescription() != want {
		t.Fatalf("PublicDescription() = %q, want %q", cerr.PublicDescription(), want)
	}
}

// Each JARM response here is well formed and carries a valid code and
// state, but fails one of jarm.Verify's checks: the client must refuse
// it rather than proceed with the parameters it carries.
func TestHandleAuthorizationResponseRejectsUnverifiableJARM(t *testing.T) {
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tests := []struct {
		name    string
		mutate  func(p *jarm.CreateParams)
		wantErr error
	}{
		{"wrong signing key", func(p *jarm.CreateParams) { p.Signer = otherKey }, jose.ErrInvalidSignature},
		{"wrong issuer", func(p *jarm.CreateParams) { p.Issuer = "https://other-as.example" }, jarm.ErrIssuerMismatch},
		{"wrong audience", func(p *jarm.CreateParams) { p.Audience = "other-client" }, jarm.ErrAudienceMismatch},
		{"expired", func(p *jarm.CreateParams) { p.Now = time.Now().Add(-10 * time.Minute) }, jarm.ErrExpired},
		{"exp beyond MaxJARMResponseLifetime", func(p *jarm.CreateParams) { p.Lifetime = 10 * time.Minute }, jarm.ErrLifetimeExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handleMutatedJARM(t, tt.mutate)
			cerr, ok := err.(*client.Error)
			if !ok {
				t.Fatalf("HandleAuthorizationResponse error = %v (%T), want *client.Error", err, err)
			}
			if cerr.Code() != client.ErrorInvalidResponse {
				t.Fatalf("Code() = %q, want %q", cerr.Code(), client.ErrorInvalidResponse)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("HandleAuthorizationResponse error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// handleMutatedJARM begins an authorization on a message-signing test
// client and hands it a JARM response carrying a code and that flow's
// state, built from params mutate changes, returning
// HandleAuthorizationResponse's error.
func handleMutatedJARM(t *testing.T, mutate func(*jarm.CreateParams)) error {
	t.Helper()
	c, as, _ := newTestClient(t, true)
	ctx := context.Background()
	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	state, _ := json.Marshal(as.lastState)
	params := jarm.CreateParams{
		Signer: as.jarmKey, Algorithm: fapi.ES256, KeyID: "as-jarm-kid",
		Issuer: as.issuer, Audience: testClientID,
		Now: time.Now(), Lifetime: time.Minute,
		Parameters: map[string]json.RawMessage{"code": json.RawMessage(`"auth-code-jarm-bad"`), "state": state},
	}
	mutate(&params)
	responseJWT, err := jarm.Create(params)
	if err != nil {
		t.Fatalf("jarm.Create: %v", err)
	}
	q := url.Values{}
	q.Set("response", responseJWT)
	_, err = c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: q.Encode(), Session: session.Handle()})
	return err
}

// TestHandleAuthorizationResponseRejectsMalformedJARM: a "response"
// parameter that isn't a compact JWS at all is refused as malformed,
// before any issuer key is looked up for it.
func TestHandleAuthorizationResponseRejectsMalformedJARM(t *testing.T) {
	for _, response := range []string{"not-a-jwt", "two.segments", "a.b.c.d"} {
		t.Run(response, func(t *testing.T) {
			c, _, _ := newTestClient(t, true)
			ctx := context.Background()
			session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
			if err != nil {
				t.Fatalf("BeginAuthorization: %v", err)
			}
			q := url.Values{}
			q.Set("response", response)
			_, err = c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: q.Encode(), Session: session.Handle()})
			var cerr *client.Error
			if !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidResponse || cerr.PublicDescription() != "malformed authorization response" {
				t.Fatalf("HandleAuthorizationResponse(response=%s) = %v, want invalid_response: malformed authorization response", response, err)
			}
		})
	}
}

func TestCompleteAuthorizationDenied(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	rawQuery := as.callbackFor(t, as.lastState, "", "access_denied")
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	denied, ok := result.(client.CompletionDenied)
	if !ok {
		t.Fatalf("result type = %T, want client.CompletionDenied", result)
	}
	if denied.Code != "access_denied" {
		t.Errorf("Code = %q, want access_denied", denied.Code)
	}
}

func TestHandleAuthorizationResponseRejectsReplayedState(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	rawQuery := as.callbackFor(t, as.lastState, "auth-code-789", "")

	if _, err := c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err != nil {
		t.Fatalf("first HandleAuthorizationResponse: %v", err)
	}
	if _, err := c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}); err == nil {
		t.Fatalf("second HandleAuthorizationResponse (replay) = nil error, want error")
	}
}

func TestHandleAuthorizationResponseRejectsResponseModeDowngrade(t *testing.T) {
	// Client configured for message signing, but callback arrives as a
	// plain query response — must be rejected, not silently accepted.
	c, as, _ := newTestClient(t, true)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	q := url.Values{}
	q.Set("state", as.lastState)
	q.Set("code", "downgrade-attempt")
	q.Set("iss", testIssuer)

	if _, err := c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: q.Encode(), Session: session.Handle()}); err == nil {
		t.Fatalf("HandleAuthorizationResponse(plain callback under message-signing profile) = nil error, want error")
	}
}

// RFC 9207 §2.4: a present "iss" must equal this client's configured
// issuer exactly; a mismatch must be rejected regardless of
// RequireAuthorizationResponseIss (that setting only governs what
// happens when "iss" is absent, not when it's present and wrong).
func TestHandleAuthorizationResponseRejectsIssMismatch(t *testing.T) {
	c, as, _ := newTestClient(t, false)
	ctx := context.Background()

	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	q := url.Values{}
	q.Set("state", as.lastState)
	q.Set("code", "auth-code-iss-mismatch")
	q.Set("iss", "https://attacker.example")

	if _, err := c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: q.Encode(), Session: session.Handle()}); err == nil {
		t.Fatalf("HandleAuthorizationResponse(wrong iss) = nil error, want error")
	}
}

// RFC 9207 §2.4: "Clients MUST reject authorization responses without
// the iss parameter from authorization servers that do support the
// parameter" - this client can't know that on its own, so it's gated on
// Config.AuthorizationResponseIssPolicy.
func TestHandleAuthorizationResponseRejectsMissingIssWhenRequired(t *testing.T) {
	as := newFakeAS(t, testIssuer, false)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)

	cfg := validConfig(t)
	cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()
	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	q := url.Values{}
	q.Set("state", as.lastState)
	q.Set("code", "auth-code-no-iss")
	// deliberately no "iss"

	if _, err := c.HandleAuthorizationResponse(ctx, client.AuthorizationCallback{RawQuery: q.Encode(), Session: session.Handle()}); err == nil {
		t.Fatalf("HandleAuthorizationResponse(missing iss, required) = nil error, want error")
	}
}

func TestBeginAuthorizationRejectsPARError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
	}))
	defer ts.Close()

	cfg := validConfig(t)
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()

	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err == nil {
		t.Fatalf("BeginAuthorization(PAR error) = nil error, want error")
	}
}

// failingReader always fails, simulating an exhausted or broken entropy
// source.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("failingReader: entropy source unavailable")
}

// trackingHTTPClient records whether Do was ever called, without
// performing any real I/O.
type trackingHTTPClient struct{ called bool }

func (c *trackingHTTPClient) Do(*http.Request) (*http.Response, error) {
	c.called = true
	return nil, fmt.Errorf("trackingHTTPClient: unexpectedly called")
}

// TestBeginAuthorizationPropagatesRandomFailure proves BeginAuthorization
// fails closed — returning a client.Error rather than proceeding with
// weak or partial randomness, or reaching the network at all — when
// Dependencies.Random is broken. Asserting the HTTP client was never
// called (rather than just that some error came back) is what makes
// this pinned to the state/nonce/PKCE-verifier generation failing, not
// some later, incidental failure.
func TestBeginAuthorizationPropagatesRandomFailure(t *testing.T) {
	deps := validDependencies(t)
	deps.Random = failingReader{}
	tracker := &trackingHTTPClient{}
	deps.HTTP = tracker

	c, err := client.New(validConfig(t), deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	_, err = c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err == nil {
		t.Fatalf("BeginAuthorization(failing random) = nil error, want error")
	}
	cerr, ok := err.(*client.Error)
	if !ok {
		t.Fatalf("error type = %T, want *client.Error", err)
	}
	if cerr.Code() != client.ErrorInternal {
		t.Fatalf("Code() = %q, want %q", cerr.Code(), client.ErrorInternal)
	}
	if tracker.called {
		t.Fatalf("BeginAuthorization(failing random) made an HTTP call, want fail-closed before any I/O")
	}
}

// TestBeginAuthorizationSendsClaimsParameter checks the OIDC "claims"
// parameter's encoding under both PAR shapes: JSON object text as a
// plain parameter, and a native JSON object — not a string — inside a
// request object; and that it's omitted when nothing is requested.
func TestBeginAuthorizationSendsClaimsParameter(t *testing.T) {
	claims := client.RequestedClaims{IDToken: []string{"email"}, UserInfo: []string{"address"}}
	const want = `{"id_token":{"email":null},"userinfo":{"address":null}}`

	c, as, _ := newTestClient(t, false)
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}, Claims: claims}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if got := as.lastPARForm.Get("claims"); got != want {
		t.Errorf("plain claims = %s, want %s", got, want)
	}
	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}); err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	if _, present := as.lastPARForm["claims"]; present {
		t.Errorf("claims sent with nothing requested")
	}

	ro, roAS := newTestClientWithRequestObjectEncoding(t)
	if _, err := ro.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}, Claims: claims}); err != nil {
		t.Fatalf("BeginAuthorization (request object): %v", err)
	}
	obj, err := requestobject.Parse(roAS.lastPARForm.Get("request"))
	if err != nil {
		t.Fatalf("parse request object: %v", err)
	}
	raw, ok := obj.Parameter("claims")
	if !ok || string(raw) != want {
		t.Errorf("request object claims = %s, want the native object %s", raw, want)
	}

	if _, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{
		Scope: []string{"openid"}, Claims: client.RequestedClaims{IDToken: []string{""}},
	}); err == nil {
		t.Error("BeginAuthorization(empty claim name) = nil error, want error")
	}
}
