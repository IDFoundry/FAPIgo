package client_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// preAuthAttester is the attester issuer the Credential Issuer's
// authorization server trusts for wallets.
const preAuthAttester = "https://attester.example.com"

// preAuthIssuer is an authorization server built on server.Server
// serving OpenID4VCI's pre-authorized code grant
// (Config.AdditionalGrantTypes) at its own token endpoint, over a real
// HTTP listener, as GETTING_STARTED.md's "Serving a grant this package
// doesn't" describes: a request carrying a Wallet Attestation is
// authenticated with AuthenticateAttestedClient, its DPoP proof checked
// with VerifyTokenRequestBinding, and its tokens issued with
// IssueAccessToken and IssueRefreshToken; one carrying none is redeemed
// anonymously, its proof checked with VerifyTokenRequestDPoP and its
// access token minted by the embedder. Refresh and revocation are the
// server's own; a resource endpoint verifies its access tokens with
// serverresource.NewVerifier. DPoP nonces are required at the token
// and resource endpoints.
type preAuthIssuer struct {
	ts          *httptest.Server
	srv         *server.Server
	attesterKey *ecdsa.PrivateKey

	mu sync.Mutex
	// anonymous records, for each access token minted for an anonymous
	// redemption, the DPoP key thumbprint it's bound to.
	anonymous map[string]string
}

// preAuthCode and preAuthTxCode are the offer the issuer redeems: its
// code, and the transaction code the End-User was given.
const (
	preAuthCode   = "offer-code"
	preAuthTxCode = "493536"
)

func newPreAuthIssuer(t *testing.T) *preAuthIssuer {
	t.Helper()
	attesterKey := newECKey(t)
	iss := &preAuthIssuer{attesterKey: attesterKey, anonymous: map[string]string{}}
	mux := http.NewServeMux()
	iss.ts = httptest.NewServer(mux)
	t.Cleanup(iss.ts.Close)
	endpoint := func(path string) fapi.URL {
		u, err := fapi.ParseEndpointURL(iss.ts.URL+path, fapi.AllowLoopbackHTTP())
		if err != nil {
			t.Fatalf("ParseEndpointURL(%s): %v", path, err)
		}
		return u
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	wallet, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                         testClientID,
		RedirectURIs:               []fapi.RegisteredRedirectURI{testRedirect},
		ClientAuthMethod:           storage.ClientAuthMethodAttestation,
		ExpectedAttesterIssuer:     preAuthAttester,
		ClientAttestationAlgorithm: fapi.ES256,
		AllowedScopes:              []string{"pid"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	asKeys, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256, keys.IDTokenSigning: fapi.ES256, keys.JARMSigning: fapi.ES256,
	})
	if err != nil {
		t.Fatal(err)
	}
	clientKeys, err := keys.NewStaticClientKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	limits := server.RecommendedLimits()
	limits.MaxClientAttestationLifetime = time.Hour
	limits.MaxClientAttestationPoPAge = time.Minute
	cfg := server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer,
		Endpoints: server.Endpoints{
			Authorization: endpoint("/authorize"), Token: endpoint("/token"),
			PushedAuthorizationRequest: endpoint("/par"), JWKS: endpoint("/jwks"), Revocation: endpoint("/revoke"),
		},
		Profile: server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256},
			JARM: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256},
			ClientAttestation: server.AlgorithmSet{fapi.ES256}, ClientAttestationPoP: server.AlgorithmSet{fapi.ES256},
		},
		Limits:                               limits,
		Assurance:                            server.AssuranceDevelopment,
		AttestationBasedClientAuthentication: true,
		AdditionalGrantTypes:                 []string{client.PreAuthorizedCodeGrantType},
	}
	deps := server.Dependencies{
		Clients:                memstore.NewClientRepository([]storage.RegisteredClient{wallet}),
		Transactions:           memstore.NewTransactionStore(),
		Grants:                 memstore.NewGrantStore(),
		Replay:                 memstore.NewReplayStore(),
		Nonces:                 memstore.NewNonceStore(),
		ClientKeys:             clientKeys,
		Keys:                   asKeys,
		AccessTokens:           server.JWTAccessTokens{Keys: asKeys, Algorithm: fapi.ES256},
		Revocation:             memstore.NewRevocationStore(),
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		AttesterTrust: server.RegisteredAttesterKeys{Keys: keys.StaticAttesterKeys{
			preAuthAttester: {{Algorithm: fapi.ES256, PublicKey: &attesterKey.PublicKey}},
		}},
		Clock:  server.SystemClock{},
		Random: rand.Reader,
	}
	iss.srv, err = server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	rs, err := serverresource.NewVerifier(cfg, deps, serverresource.Options{
		ResourceURLs: []fapi.URL{endpoint("/credential")}, Nonces: memstore.NewNonceStore(),
	})
	if err != nil {
		t.Fatalf("serverresource.NewVerifier: %v", err)
	}
	mux.HandleFunc("POST /token", iss.serveToken)
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		req, err := server.TokenRevocationRequestFromHTTP(r)
		if err == nil {
			_, err = iss.srv.RevokeToken(r.Context(), req)
		}
		if err != nil {
			server.WriteError(w, err)
		}
	})
	mux.HandleFunc("POST /credential", func(w http.ResponseWriter, r *http.Request) {
		authz, err := rs.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
		if err != nil {
			resource.WriteError(w, err)
			return
		}
		authz.SetDPoPNonce(w.Header())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": authz.InternalSubject})
	})
	return iss
}

// serveToken is the token endpoint: the pre-authorized code grant,
// attested or anonymous, and the server's own refresh_token grant.
func (iss *preAuthIssuer) serveToken(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	var result server.TokenResult
	switch req.GrantType() {
	case client.PreAuthorizedCodeGrantType:
		if auth := req.AttestedClientAuthentication(); len(auth.ClientAttestations)+len(auth.ClientAttestationPoPs) == 0 {
			iss.redeemAnonymously(w, r, req)
			return
		}
		result, err = iss.redeemAttested(r.Context(), req)
	case "refresh_token":
		result, err = iss.srv.RefreshAccessToken(r.Context(), req.RefreshToken())
	default:
		err = server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "")
	}
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// redeemOffer is the embedder's own check of the grant: the offer's
// code with its transaction code, or invalid_grant (OpenID4VCI 1.0
// §6.3).
func redeemOffer(req server.TokenEndpointRequest) error {
	params, err := req.Parameters()
	if err != nil {
		return err
	}
	if params["pre-authorized_code"] != preAuthCode || params["tx_code"] != preAuthTxCode {
		return server.NewError(server.ErrorInvalidGrant, http.StatusBadRequest, "")
	}
	return nil
}

// redeemAttested serves a redemption by an attested wallet with the
// server's own client authentication, binding check and token issuance,
// a refresh token included, under a grant ID of its own.
func (iss *preAuthIssuer) redeemAttested(ctx context.Context, req server.TokenEndpointRequest) (server.TokenResult, error) {
	attested, err := iss.srv.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
	if err != nil {
		return server.TokenResult{}, err
	}
	binding, err := iss.srv.VerifyTokenRequestBinding(ctx, attested.Client(), req)
	if err != nil {
		return server.TokenResult{}, err
	}
	if err := redeemOffer(req); err != nil {
		return server.TokenResult{}, err
	}
	subject, err := server.NewSubjectID("holder-1")
	if err != nil {
		return server.TokenResult{}, err
	}
	grantID := "grant-" + rand.Text()
	result, err := iss.srv.IssueAccessToken(ctx, server.IssueAccessTokenRequest{
		GrantType: client.PreAuthorizedCodeGrantType, Client: attested, Binding: binding,
		Subject: subject, Scope: []string{"pid"}, GrantID: grantID,
	})
	if err != nil {
		return server.TokenResult{}, err
	}
	result.RefreshToken, err = iss.srv.IssueRefreshToken(ctx, server.IssueRefreshTokenRequest{
		GrantType: client.PreAuthorizedCodeGrantType, Client: attested, Binding: binding,
		Subject: subject, Scope: []string{"pid"}, GrantID: grantID,
	})
	if err != nil {
		return server.TokenResult{}, err
	}
	result.HasRefreshToken = true
	return result, nil
}

// redeemAnonymously serves a redemption without client authentication:
// its DPoP proof checked by the server (VerifyTokenRequestDPoP), and an
// access token the embedder mints itself, bound to the proof's key.
func (iss *preAuthIssuer) redeemAnonymously(w http.ResponseWriter, r *http.Request, req server.TokenEndpointRequest) {
	binding, err := iss.srv.VerifyTokenRequestDPoP(r.Context(), req)
	if err == nil {
		err = redeemOffer(req)
	}
	if err != nil {
		var srvErr *server.Error
		if errors.As(err, &srvErr) && srvErr.Nonce() == "" && binding.NextDPoPNonce != "" {
			w.Header().Set("DPoP-Nonce", binding.NextDPoPNonce)
		}
		server.WriteError(w, err)
		return
	}
	accessToken := "anonymous-" + rand.Text()
	iss.mu.Lock()
	iss.anonymous[accessToken] = binding.Thumbprint
	iss.mu.Unlock()
	server.TokenResult{
		AccessToken: fapi.NewSecret(accessToken), TokenType: "DPoP", ExpiresIn: 5 * time.Minute,
		NextDPoPNonce: binding.NextDPoPNonce,
	}.WriteJSON(w)
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	signer, err := ephemeral.GenerateSigner(fapi.ES256)
	if err != nil {
		t.Fatal(err)
	}
	return signer.(*ecdsa.PrivateKey)
}

// walletAttestation is a Wallet Attestation the issuer's attester signs
// for testClientID, confirming instanceKey.
func (iss *preAuthIssuer) walletAttestation(t *testing.T, instanceKey *ecdsa.PublicKey) string {
	t.Helper()
	jwk, err := jose.NewJWK(instanceKey, fapi.ES256)
	if err != nil {
		t.Fatal(err)
	}
	jwkJSON, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"sub": testClientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": json.RawMessage(jwkJSON)},
	})
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := jose.Sign(iss.attesterKey, jose.Header{Algorithm: fapi.ES256, Type: clientattestation.TypHeader}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return attestation
}

// attestedWallet is one installation of a wallet: a client.Client
// authenticating to iss by its own Wallet Attestation, with a Client
// Instance Key of its own.
func (iss *preAuthIssuer) attestedWallet(t *testing.T) *client.Client {
	t.Helper()
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	cfg.Algorithms.ClientAttestationPoP = fapi.ES256
	for path, target := range map[string]*fapi.URL{"/token": &cfg.Endpoints.Token, "/revoke": &cfg.Endpoints.Revocation} {
		u, err := fapi.ParseEndpointURL(iss.ts.URL+path, fapi.AllowLoopbackHTTP())
		if err != nil {
			t.Fatal(err)
		}
		*target = u
	}
	deps := validDependencies(t)
	km := newFakeKeyManager(t, keys.ClientAttestationPoPSigning, keys.DPoPProofSigning)
	deps.Keys = km
	deps.HTTP = iss.ts.Client()
	deps.Attestation = client.StaticAttestation(iss.walletAttestation(t, &km.keys[keys.ClientAttestationPoPSigning].PublicKey))
	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c
}

// credential calls the resource endpoint with tokens, as wallet,
// returning the status.
func (iss *preAuthIssuer) credential(t *testing.T, wallet *client.Client, tokens client.TokenSet) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, iss.ts.URL+"/credential", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := wallet.ProtectedResource(tokens).Do(context.Background(), req)
	if err != nil {
		t.Fatalf("ProtectedResource.Do: %v", err)
	}
	res.Body.Close()
	return res.StatusCode
}

// requireServerError checks err is a *client.Error carrying the
// server's code and HTTP status.
func requireServerError(t *testing.T, what string, err error, status int, code string) {
	t.Helper()
	var clientErr *client.Error
	if resp, ok := serverResponse(err, &clientErr); !ok || resp.Code != code || resp.HTTPStatus != status {
		t.Fatalf("%s: %v, want %s (%d) from the server", what, err, code, status)
	}
}

// TestExchangePreAuthorizedCodeAgainstAFAPIgoIssuer runs an attested
// wallet's client.Client against a token endpoint served by
// server.Server for the pre-authorized code grant (AuthenticateAttestedClient,
// VerifyTokenRequestBinding, IssueAccessToken, IssueRefreshToken), with
// DPoP nonces required: a wrong transaction code is refused with
// invalid_grant (OpenID4VCI 1.0 §6.3), the right one redeemed after the
// nonce challenge, and the DPoP-bound access token accepted at the
// resource endpoint after its own nonce challenge. The server's own
// refresh grant redeems the embedder-issued refresh token for this
// installation, and not for another installation of the same wallet
// (draft-ietf-oauth-attestation-based-client-auth-12 §10.3). Revoking
// the refresh token (RFC 7009) ends the grant: the refresh token is
// refused and the access tokens issued under it, at the resource
// endpoint.
func TestExchangePreAuthorizedCodeAgainstAFAPIgoIssuer(t *testing.T) {
	iss := newPreAuthIssuer(t)
	wallet := iss.attestedWallet(t)
	ctx := context.Background()

	_, err := wallet.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{
		PreAuthorizedCode: fapi.NewSecret(preAuthCode), HasTxCode: true, TxCode: fapi.NewSecret("000000"),
	})
	requireServerError(t, "a wrong transaction code", err, http.StatusBadRequest, "invalid_grant")

	tokens, err := wallet.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{
		PreAuthorizedCode: fapi.NewSecret(preAuthCode), HasTxCode: true, TxCode: fapi.NewSecret(preAuthTxCode),
	})
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	if tokens.TokenType != "DPoP" || !tokens.HasRefreshToken || tokens.HasIDToken || tokens.Scope != "pid" || tokens.Issuer != testIssuer {
		t.Fatalf("tokens = %+v, want DPoP tokens for pid with a refresh token and no ID token", tokens)
	}
	if status := iss.credential(t, wallet, tokens); status != http.StatusOK {
		t.Fatalf("credential request with the redeemed access token: status %d, want 200", status)
	}

	refreshed, err := wallet.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	if err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}
	if refreshed.AccessToken.Reveal() == tokens.AccessToken.Reveal() || refreshed.TokenType != "DPoP" || refreshed.Scope != "pid" {
		t.Fatalf("refreshed = %+v, want a new DPoP access token for pid", refreshed)
	}
	if status := iss.credential(t, wallet, refreshed); status != http.StatusOK {
		t.Fatalf("credential request with the refreshed access token: status %d, want 200", status)
	}

	// Another installation, attested for its own instance key, can't
	// redeem this one's refresh token.
	_, err = iss.attestedWallet(t).RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: refreshed})
	requireServerError(t, "refreshing from another installation", err, http.StatusBadRequest, "invalid_grant")

	if err := wallet.RevokeToken(ctx, refreshed); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	_, err = wallet.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: refreshed})
	requireServerError(t, "refreshing a revoked refresh token", err, http.StatusBadRequest, "invalid_grant")
	for name, set := range map[string]client.TokenSet{"redeemed": tokens, "refreshed": refreshed} {
		if status := iss.credential(t, wallet, set); status != http.StatusUnauthorized {
			t.Errorf("credential request with the %s access token after revocation: status %d, want 401", name, status)
		}
	}
}

// TestPublicClientRedeemsAtAFAPIgoIssuer runs a client.PublicClient
// against the same token endpoint, redeeming anonymously as
// GETTING_STARTED.md has a grant served without client authentication
// do: the server's VerifyTokenRequestDPoP checks the proof, challenging
// it first for a DPoP nonce from the server's own nonce store, and the
// access token the embedder mints is bound to the PublicClient's DPoP
// key. The request names no client and carries no Wallet Attestation;
// a wrong transaction code is invalid_grant here too.
func TestPublicClientRedeemsAtAFAPIgoIssuer(t *testing.T) {
	iss := newPreAuthIssuer(t)
	var (
		mu      sync.Mutex
		headers []http.Header
		forms   []string
	)
	cfg, deps := publicClientSetup(t, iss.ts)
	deps.HTTP = recordingHTTP{next: iss.ts.Client(), record: func(r *http.Request, body string) {
		mu.Lock()
		defer mu.Unlock()
		headers = append(headers, r.Header.Clone())
		forms = append(forms, body)
	}}
	wallet, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	ctx := context.Background()

	wrong := preAuthorizedRequest()
	wrong.Resource = nil
	wrong.TxCode = fapi.NewSecret("000000")
	_, err = wallet.ExchangePreAuthorizedCode(ctx, wrong)
	requireServerError(t, "a wrong transaction code", err, http.StatusBadRequest, "invalid_grant")

	req := preAuthorizedRequest()
	req.Resource = nil
	tokens, err := wallet.ExchangePreAuthorizedCode(ctx, req)
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	if tokens.TokenType != "DPoP" || tokens.HasRefreshToken {
		t.Fatalf("tokens = %+v, want a DPoP access token alone", tokens)
	}
	dpopKey := deps.Keys.(*fakeKeyManager).keys[keys.DPoPProofSigning]
	jwk, err := jose.NewJWK(&dpopKey.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	iss.mu.Lock()
	bound := iss.anonymous[tokens.AccessToken.Reveal()]
	iss.mu.Unlock()
	if bound != thumbprint.String() {
		t.Fatalf("access token bound to %q, want the PublicClient's DPoP key %q", bound, thumbprint)
	}

	mu.Lock()
	defer mu.Unlock()
	// The first redemption was challenged for a nonce and retried; the
	// second presented the nonce kept from the first's answers.
	if len(headers) != 3 {
		t.Fatalf("%d token requests, want 3 (a nonce challenge, its retry, and the redemption)", len(headers))
	}
	for i, h := range headers {
		if h.Get("DPoP") == "" || h.Get("OAuth-Client-Attestation") != "" || h.Get("Authorization") != "" {
			t.Errorf("request %d headers %v, want a DPoP proof and no client authentication", i, h)
		}
	}
	for i, form := range forms {
		for _, name := range []string{"client_id=", "client_assertion"} {
			if strings.Contains(form, name) {
				t.Errorf("request %d form %q names a client", i, form)
			}
		}
	}
}

// recordingHTTP records each request's headers and form body before
// sending it with next. It reads the body once and sends what it read:
// the client never lets a request's body be read twice (GetBody).
type recordingHTTP struct {
	next   *http.Client
	record func(r *http.Request, body string)
}

func (h recordingHTTP) Do(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	h.record(r, string(body))
	return h.next.Do(r)
}
