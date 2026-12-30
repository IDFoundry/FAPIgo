package fapitest

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/metadata"
	"go.idfoundry.dev/fapigo/internal/par"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
)

const contentTypeJSON = "application/json"

// contentTypeHeader is the HTTP header name every JSON response this
// harness writes sets.
const contentTypeHeader = "Content-Type"

// autoApprove is what the harness's authorization endpoint grants for
// every interaction, standing in for the real login/consent UI a
// production embedding application would render — fapitest exists to
// catch wire-protocol bugs, not to re-test the interaction UI server's
// own tests already cover in isolation.
type autoApprove struct {
	Subject  string
	ACR      string
	AMR      []string
	AuthTime time.Time

	// IDTokenClaims, if set, is granted as
	// server.GrantedAuthorization.IDTokenClaims on every approval.
	IDTokenClaims map[string]json.RawMessage

	// GrantID, if set, is granted as server.GrantedAuthorization.GrantID
	// on every approval, for Harness.RevokeGrant to revoke.
	GrantID string
}

// authServer wires a server.Server to real HTTP handlers over an
// httptest.Server, including the raw-request-boundary adapter
// (server.FormRequestFromHTTP) and the interaction-auto-approval
// authorization endpoint autoApprove describes.
type authServer struct {
	t        reporter
	srv      *server.Server
	resource *resource.Verifier
	approve  autoApprove
	ts       *httptest.Server

	// clock stamps auth_time: the harness's manual clock, or the
	// server's own Dependencies.Clock once New has applied Config.Server.
	clock server.Clock
}

// reporter is what a handler needs of the test: a way to mark it failed
// from the HTTP server's goroutine. *testing.T is one.
type reporter interface {
	Errorf(format string, args ...any)
}

// harnessFailed marks the test failed for a failure of the harness
// itself, as opposed to an answer the server gave: one the test's own
// code didn't cause and can't assert on. A handler runs on the HTTP
// server's goroutine, where t.Fatalf must not be called: it ends that
// goroutine, not the test, and leaves the request without a response.
// Errorf may be called from any goroutine.
func (a *authServer) harnessFailed(format string, args ...any) {
	a.t.Errorf("fapitest: "+format, args...)
}

// failRequest is harnessFailed for a failure before anything of the
// response was written: it also answers 500, so that the request the
// test is waiting on returns, and the test ends as failed rather than
// hanging until its deadline.
func (a *authServer) failRequest(w http.ResponseWriter, format string, args ...any) {
	a.harnessFailed(format, args...)
	http.Error(w, "fapitest: the harness failed: see the test's log", http.StatusInternalServerError)
}

// newAuthServer starts the HTTP listener before srv exists — its
// endpoint URLs (needed to construct srv) aren't known until the
// listener is bound to a real port. The handlers only dereference srv
// (and resource, once attached — see Harness.New) at request time, so
// it's safe to attach both afterward, before any test code makes a
// request; see Harness.attachServer.
//
// tlsClientCert selects a real TLS listener requesting (not requiring —
// every test that doesn't need one still uses this same server, just
// never presents a certificate) a client certificate, instead of the
// plain-HTTP httptest.Server every other Config uses. Needed whenever a
// certificate plays any role over the wire — sender-constraining
// (Config.SenderConstrain storage.SenderConstrainMTLS, checked only at
// token-issuance time — see server.PeerCertificateFromHTTP's own doc
// comment) or
// certificate-based client authentication (Config.ClientAuthMethod's two
// RFC 8705 §2 values, checked at every endpoint that authenticates a
// client, including PAR).
//
// private, when non-nil (Config.PrivateNetwork), serves TLS on its
// address with its certificate instead, still requesting a client
// certificate under tlsClientCert.
func newAuthServer(t *testing.T, clock server.Clock, approve autoApprove, tlsClientCert bool, private *privateNetwork) *authServer {
	t.Helper()
	a := &authServer{t: t, clock: clock, approve: approve}
	mux := http.NewServeMux()
	mux.HandleFunc("/par", a.handlePAR)
	mux.HandleFunc("/authorize", a.handleAuthorize)
	mux.HandleFunc("/token", a.handleToken)
	mux.HandleFunc("/revoke", a.handleRevoke)
	mux.HandleFunc("/.well-known/openid-configuration", a.handleMetadata)
	mux.HandleFunc("/jwks", a.handleJWKS)
	mux.HandleFunc("/userinfo", a.handleUserInfo)
	switch {
	case private != nil:
		a.ts = private.newServer(t, mux, tlsClientCert)
	case tlsClientCert:
		a.ts = httptest.NewUnstartedServer(mux)
		a.ts.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
		a.ts.StartTLS()
	default:
		a.ts = httptest.NewServer(mux)
	}
	t.Cleanup(a.ts.Close)
	return a
}

// handleMetadata serves this authorization server's own metadata
// document — converting server.Metadata (a plain Go struct; server
// itself never owns HTTP or JSON wire encoding, see ARCHITECTURE.md
// design rule 6) into internal/metadata.Document's wire shape, the same
// conversion a real embedder's own discovery-endpoint handler would
// perform.
func (a *authServer) handleMetadata(w http.ResponseWriter, r *http.Request) {
	md := a.srv.Metadata(r.Context())
	doc := metadata.Document{
		Issuer:                                     md.Issuer.String(),
		AuthorizationEndpoint:                      md.AuthorizationEndpoint.String(),
		TokenEndpoint:                              md.TokenEndpoint.String(),
		PushedAuthorizationRequestEndpoint:         md.PushedAuthorizationRequestEndpoint.String(),
		JWKSURI:                                    md.JWKSURI.String(),
		ResponseTypesSupported:                     md.ResponseTypesSupported,
		ResponseModesSupported:                     md.ResponseModesSupported,
		GrantTypesSupported:                        md.GrantTypesSupported,
		SubjectTypesSupported:                      md.SubjectTypesSupported,
		CodeChallengeMethodsSupported:              md.CodeChallengeMethodsSupported,
		TokenEndpointAuthMethodsSupported:          md.TokenEndpointAuthMethodsSupported,
		TokenEndpointAuthSigningAlgValuesSupported: md.TokenEndpointAuthSigningAlgValuesSupported,
		RequestObjectSigningAlgValuesSupported:     md.RequestObjectSigningAlgValuesSupported,
		IDTokenSigningAlgValuesSupported:           md.IDTokenSigningAlgValuesSupported,
		AuthorizationSigningAlgValuesSupported:     md.AuthorizationSigningAlgValuesSupported,
		RequirePushedAuthorizationRequests:         md.RequirePushedAuthorizationRequests,
		RequireSignedRequestObject:                 md.RequireSignedRequestObject,
		AuthorizationResponseIssParameterSupported: md.AuthorizationResponseIssParameterSupported,
	}
	if md.RevocationEndpoint != nil {
		doc.RevocationEndpoint = md.RevocationEndpoint.String()
	}
	w.Header().Set(contentTypeHeader, contentTypeJSON)
	if err := json.NewEncoder(w).Encode(doc); err != nil {
		a.harnessFailed("encode metadata: %v", err)
	}
}

// handleJWKS serves this authorization server's own published keys.
func (a *authServer) handleJWKS(w http.ResponseWriter, r *http.Request) {
	set, err := a.srv.PublicJWKS(r.Context())
	if err != nil {
		a.failRequest(w, "PublicJWKS: %v", err)
		return
	}
	w.Header().Set(contentTypeHeader, contentTypeJSON)
	if err := json.NewEncoder(w).Encode(set); err != nil {
		a.harnessFailed("encode JWKS: %v", err)
	}
}

// handlePAR serves RFC 9126 pushed authorization requests. It reads the
// request with server.PushAuthorizationRequestFromHTTP, as an embedding
// application's own endpoint does, rather than filling the struct field
// by field: that reads the DPoP proof along with the form and the client
// certificate, so the server verifies the proof here, asks for a nonce
// under Config.DPoPNonces, and binds the authorization code to the
// proof's key (RFC 9449 §10).
func (a *authServer) handlePAR(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		a.writeServerError(w, err)
		return
	}
	result, pushErr := a.srv.PushAuthorizationRequest(r.Context(), req)
	if pushErr != nil {
		a.writeServerError(w, pushErr)
		return
	}
	body, err := par.EncodeResult(par.PushResult{RequestURI: result.RequestURI.String(), ExpiresIn: result.ExpiresIn})
	if err != nil {
		a.failRequest(w, "encode PAR result: %v", err)
		return
	}
	setDPoPNonce(w, result.NextDPoPNonce)
	w.Header().Set(contentTypeHeader, contentTypeJSON)
	w.WriteHeader(http.StatusCreated)
	if _, err := w.Write(body); err != nil {
		a.harnessFailed("write PAR result: %v", err)
	}
}

func (a *authServer) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()

	action, err := a.srv.BeginAuthorization(ctx, server.BeginAuthorizationRequest{
		RequestURI: q.Get("request_uri"),
		ClientID:   clientIDFromQuery(q),
	})
	if err != nil {
		a.failRequest(w, "BeginAuthorization: %v", err)
		return
	}

	interaction, ok := action.(server.InteractionRequired)
	if !ok {
		a.writeAuthorizationAction(w, action)
		return
	}

	subjectID, err := server.NewSubjectID(a.approve.Subject)
	if err != nil {
		a.failRequest(w, "NewSubjectID: %v", err)
		return
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		a.failRequest(w, "NewAuthenticatedSubject: %v", err)
		return
	}
	authTime := a.approve.AuthTime
	if authTime.IsZero() {
		authTime = a.clock.Now()
	}
	authCtx, err := server.NewAuthenticationContext(authTime, a.approve.ACR, a.approve.AMR)
	if err != nil {
		a.failRequest(w, "NewAuthenticationContext: %v", err)
		return
	}

	result, err := a.srv.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: interaction.Handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{
			Scope: interaction.Interaction.Scope, IDTokenClaims: a.approve.IDTokenClaims, GrantID: a.approve.GrantID,
			ApprovedIdentityClaims: interaction.Interaction.RequestedClaims.Names(),
		}),
	})
	if err != nil {
		a.failRequest(w, "CompleteAuthorization: %v", err)
		return
	}
	a.writeAuthorizationResult(w, result)
}

// handleRevoke serves RFC 7009 token revocation: 200 with an empty body,
// or the error.
func (a *authServer) handleRevoke(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenRevocationRequestFromHTTP(r)
	if err == nil {
		_, err = a.srv.RevokeToken(r.Context(), req)
	}
	if err != nil {
		a.writeServerError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *authServer) handleToken(w http.ResponseWriter, r *http.Request) {
	form, err := server.FormRequestFromHTTP(r)
	if err != nil {
		a.writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	grantType := formValue(form, "grant_type")
	dpopProofs := r.Header.Values("DPoP")
	peerCert := server.PeerCertificateFromHTTP(r)

	var (
		result   server.TokenResult
		tokenErr error
	)
	switch grantType {
	case "authorization_code":
		result, tokenErr = a.srv.ExchangeAuthorizationCode(r.Context(), server.AuthorizationCodeExchangeRequest{HTTP: form, DPoPProofs: dpopProofs, PeerCertificate: peerCert})
	case "refresh_token":
		result, tokenErr = a.srv.RefreshAccessToken(r.Context(), server.RefreshTokenRequest{HTTP: form, DPoPProofs: dpopProofs, PeerCertificate: peerCert})
	case "client_credentials":
		result, tokenErr = a.srv.RequestClientCredentialsToken(r.Context(), server.ClientCredentialsTokenRequest{HTTP: form, DPoPProofs: dpopProofs, PeerCertificate: peerCert})
	default:
		a.writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code, refresh_token, or client_credentials")
		return
	}
	if tokenErr != nil {
		a.writeServerError(w, tokenErr)
		return
	}

	resp := map[string]any{
		"access_token": result.AccessToken.Reveal(),
		"token_type":   result.TokenType,
		"expires_in":   int64(result.ExpiresIn / time.Second),
		"scope":        result.Scope,
	}
	if result.HasIDToken {
		resp["id_token"] = result.IDToken.Reveal()
	}
	if result.HasRefreshToken {
		resp["refresh_token"] = result.RefreshToken.Reveal()
	}
	if len(result.AuthorizationDetails) > 0 {
		resp["authorization_details"] = result.AuthorizationDetails
	}
	setDPoPNonce(w, result.NextDPoPNonce)
	w.Header().Set(contentTypeHeader, contentTypeJSON)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		a.harnessFailed("encode token response: %v", err)
	}
}

// handleUserInfo serves a real, over-the-wire UserInfo endpoint backed
// by resource.Verifier — the same DPoP-proof and access-token
// verification a genuine resource server would apply, not a stand-in
// that trusts whatever client presents. It exists so a fapitest-based
// test can exercise client.FetchUserInfo's produced DPoP proof and
// Authorization header against real, independent verification, the way
// harness_test.go's own verifyAccessToken already does for a
// hand-built request — catching a wire-format bug FetchUserInfo's own
// unit tests (which never verify the proof at all) cannot see. The
// response is always plain, unsigned JSON: signed and encrypted
// UserInfo responses are already covered at the unit level in
// client/userinfo_test.go, and this handler's job is the transport, not
// re-proving that. A DPoP nonce the verifier issues (given a nonce
// store of its own: Config.ResourceVerifier) goes out in a DPoP-Nonce
// header, with its use_dpop_nonce challenge and on success alike.
func (a *authServer) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	req := resource.VerifyRequestFromHTTP(r)
	target, err := url.Parse(a.ts.URL + r.URL.EscapedPath())
	if err != nil {
		a.failRequest(w, "build UserInfo target: %v", err)
		return
	}
	req.URL = target
	authz, err := a.resource.Verify(r.Context(), req)
	if err != nil {
		a.writeResourceError(w, err)
		return
	}
	authz.SetDPoPNonce(w.Header())
	// As an integrator's UserInfo endpoint answers (GETTING_STARTED.md):
	// no cache keeps the user's claims.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(contentTypeHeader, contentTypeJSON)
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]any{"sub": authz.ClientSubject}); err != nil {
		a.harnessFailed("encode userinfo response: %v", err)
	}
}

func (a *authServer) writeResourceError(w http.ResponseWriter, err error) {
	rerr, ok := err.(*resource.Error)
	if !ok {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP error=%q`, rerr.Code()))
	setDPoPNonce(w, rerr.NextDPoPNonce())
	a.writeOAuthError(w, rerr.HTTPStatus(), string(rerr.Code()), rerr.PublicDescription())
}

func (a *authServer) writeAuthorizationAction(w http.ResponseWriter, action server.AuthorizationAction) {
	switch v := action.(type) {
	case server.LocalErrorResponse:
		a.writeServerError(w, v.Error)
	default:
		a.failRequest(w, "unrecognized AuthorizationAction %T", action)
		return
	}
}

func (a *authServer) writeAuthorizationResult(w http.ResponseWriter, result server.AuthorizationResult) {
	switch v := result.(type) {
	case server.AuthorizationRedirect:
		w.Header().Set("Location", v.Destination().String())
		w.WriteHeader(http.StatusFound)
	case server.AuthorizationLocalError:
		a.writeServerError(w, v.Error)
	default:
		a.failRequest(w, "unrecognized AuthorizationResult %T", result)
		return
	}
}

func (a *authServer) writeServerError(w http.ResponseWriter, err error) {
	srvErr, ok := asServerError(err)
	if !ok {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	setDPoPNonce(w, srvErr.NextDPoPNonce())
	a.writeOAuthError(w, srvErr.HTTPStatus(), string(srvErr.Code()), srvErr.PublicDescription())
}

// setDPoPNonce sets the DPoP-Nonce header (RFC 9449 §8) when the server
// handed out a nonce.
func setDPoPNonce(w http.ResponseWriter, nonce string) {
	if nonce != "" {
		w.Header().Set("DPoP-Nonce", nonce)
	}
}

func (a *authServer) writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	body, err := par.EncodeErrorResponse(par.ErrorResponse{Code: code, Description: description})
	if err != nil {
		a.failRequest(w, "encode error response: %v", err)
		return
	}
	w.Header().Set(contentTypeHeader, contentTypeJSON)
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		a.harnessFailed("write error response: %v", err)
	}
}

func asServerError(err error) (*server.Error, bool) {
	srvErr, ok := err.(*server.Error)
	return srvErr, ok
}

func clientIDFromQuery(q url.Values) fapi.ClientID {
	return fapi.ClientID(q.Get("client_id"))
}

func formValue(form server.FormRequest, name string) string {
	for _, p := range form.Parameters {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// manualClock lets the harness advance time deterministically; both the
// simulated authorization server and, if the test wants, assertions
// about token lifetimes can rely on it instead of wall-clock time.
type manualClock struct {
	now time.Time
}

func (c *manualClock) Now() time.Time { return c.now }

func (c *manualClock) Advance(d time.Duration) { c.now = c.now.Add(d) }
