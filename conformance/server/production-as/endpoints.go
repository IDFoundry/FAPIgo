package main

import (
	"encoding/json"
	"errors"
	"html/template"
	"maps"
	"net/http"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
	"go.idfoundry.dev/fapigo/serverresource"
)

const (
	authorizePath = "/authorize"
	decisionPath  = "/authorize/decision"
	tokenPath     = "/token"
	parPath       = "/par"
	jwksPath      = "/jwks"
	userInfoPath  = "/userinfo"
)

func (i *instance) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.metadata)
	mux.HandleFunc("GET "+jwksPath, i.jwks)
	mux.HandleFunc("POST "+parPath, i.par)
	mux.HandleFunc("POST "+tokenPath, i.token)
	mux.HandleFunc("GET "+userInfoPath, i.userInfo)
	mux.HandleFunc("POST "+userInfoPath, i.userInfo)
	// Pages a browser shows: never framed, cached or leaked in a Referer.
	page := func(pattern string, h http.Handler) { mux.Handle(pattern, server.AuthorizationPageHeaders(h)) }
	// OIDC Core §3.1.2.1: GET and POST both.
	page("GET "+authorizePath, http.HandlerFunc(i.authorize))
	page("POST "+authorizePath, http.HandlerFunc(i.authorize))
	page("POST "+decisionPath, http.NewCrossOriginProtection().Handler(http.HandlerFunc(i.decide)))
	return mux
}

// discovery is the server's metadata with what only the application knows.
type discovery struct {
	server.Metadata
	ScopesSupported  []string `json:"scopes_supported"`
	ClaimsSupported  []string `json:"claims_supported"`
	UserInfoEndpoint fapi.URL `json:"userinfo_endpoint"`
}

func (i *instance) metadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(discovery{
		Metadata:        i.srv.Metadata(r.Context()),
		ScopesSupported: []string{"openid", "accounts", "offline_access"},
		ClaimsSupported: append([]string{"sub", "aud", "exp", "iat", "iss", "nonce", "auth_time", "acr", "amr"},
			slices.Sorted(maps.Keys(identityClaims))...),
		UserInfoEndpoint: i.userInfoURL,
	})
}

func (i *instance) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := i.srv.PublicJWKS(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	set.WriteJSON(w)
}

func (i *instance) par(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result, err := i.srv.PushAuthorizationRequest(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

func (i *instance) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	var result server.TokenResult
	switch req.GrantType() {
	case "authorization_code":
		result, err = i.srv.ExchangeAuthorizationCode(r.Context(), req.AuthorizationCodeExchange())
	case "refresh_token":
		result, err = i.srv.RefreshAccessToken(r.Context(), req.RefreshToken())
	default:
		err = server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "grant_type must be authorization_code or refresh_token")
	}
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// userInfo is the UserInfo endpoint (OIDC Core §5.3), and the protected
// resource the suite calls with each access token.
func (i *instance) userInfo(w http.ResponseWriter, r *http.Request) {
	interactionID, err := resource.ResolveInteractionID(r.Header.Get(resource.InteractionIDHeader), nil)
	if err != nil {
		resource.WriteError(w, err)
		return
	}
	w.Header().Set(resource.InteractionIDHeader, interactionID)
	authz, err := i.verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
	if err != nil {
		resource.WriteError(w, err)
		return
	}
	claims, err := serverresource.UserInfoClaims(r.Context(), authz, user{})
	if err != nil {
		resource.WriteError(w, err)
		return
	}
	authz.SetDPoPNonce(w.Header())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(claims)
}

// authorize begins an authorization and shows the sign-in and consent
// page. A request it can't begin gets an error page, never a redirect:
// nobody has signed in, and nothing says where it may be sent (RFC 9700
// §4.11.2).
func (i *instance) authorize(w http.ResponseWriter, r *http.Request) {
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		showError(w, http.StatusBadRequest, "The sign-in request is malformed.")
		return
	}
	action, err := i.srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		showError(w, http.StatusInternalServerError, "The sign-in couldn't be started.")
		return
	}
	switch a := action.(type) {
	case server.InteractionRequired:
		tag, err := i.interaction.Set(w, a, time.Now())
		if err != nil {
			showError(w, http.StatusInternalServerError, "The sign-in couldn't be started.")
			return
		}
		show(w, http.StatusOK, signInPage, map[string]any{
			"Client": a.Interaction.ClientID, "Scopes": a.Interaction.Scope, "Claims": a.Interaction.RequestedClaims.Names(),
			"Action": decisionPath, "Field": interactioncookie.FormField, "Tag": tag,
			"Username": username, "PIN": pin,
		})
	case server.RedirectResponse:
		http.Redirect(w, r, a.Destination.String(), http.StatusFound)
	case server.LocalErrorResponse:
		showError(w, a.Error.HTTPStatus(), string(a.Error.Code())+": "+a.Error.PublicDescription())
	}
}

// decide signs the user in, and gives the client what they decided.
func (i *instance) decide(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		showError(w, http.StatusBadRequest, "The form couldn't be read.")
		return
	}
	handle, request, err := i.interaction.Read(r, time.Now(), r.PostForm.Get(interactioncookie.FormField))
	if errors.Is(err, interactioncookie.ErrNoInteraction) {
		showError(w, http.StatusBadRequest, "This browser has no sign-in in progress.")
		return
	}
	if err != nil {
		showError(w, http.StatusInternalServerError, "The sign-in couldn't be read back.")
		return
	}
	if !signedIn(r.PostForm.Get("username"), r.PostForm.Get("pin")) {
		showError(w, http.StatusForbidden, "That username and PIN don't match.")
		return
	}
	result, err := decision(r.PostForm.Get("decision"), request)
	if err != nil {
		showError(w, http.StatusBadRequest, "The decision couldn't be read.")
		return
	}
	i.interaction.Clear(w)
	outcome, err := i.srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: handle, Result: result})
	if err != nil {
		showError(w, http.StatusInternalServerError, "The sign-in couldn't be completed.")
		return
	}
	switch o := outcome.(type) {
	case server.AuthorizationRedirect:
		http.Redirect(w, r, o.Destination().String(), http.StatusSeeOther) // after a form POST: never 307
	case server.AuthorizationLocalError:
		showError(w, o.Error.HTTPStatus(), string(o.Error.Code())+": "+o.Error.PublicDescription())
	}
}

// decision is what the signed-in user decided about request: everything it
// asks for, as the page listed it, or nothing. Both go back to the client,
// a refusal too, since the user has signed in.
func decision(value string, request server.InteractionRequest) (server.InteractionResult, error) {
	switch value {
	case "deny":
		return server.Deny("the user declined"), nil
	case "approve":
	default:
		return nil, errors.New("decision must be approve or deny")
	}
	id, err := server.NewSubjectID(username)
	if err != nil {
		return nil, err
	}
	subject, err := server.NewAuthenticatedSubject(id)
	if err != nil {
		return nil, err
	}
	// The PIN was checked just now, so this is when they
	// authenticated.
	auth, err := server.NewAuthenticationContext(time.Now(), "urn:mace:incommon:iap:silver", []string{"pin"})
	if err != nil {
		return nil, err
	}
	return server.Authorize(subject, auth, server.GrantedAuthorization{
		Scope: request.Scope, ApprovedIdentityClaims: request.RequestedClaims.Names(),
	}), nil
}

var signInPage = template.Must(template.New("sign-in").Parse(`<!doctype html>
<html lang="en">
<head><title>Sign in</title></head>
<body>
<h1>Sign in</h1>
<p><strong>{{.Client}}</strong> asks for access to: {{range .Scopes}}{{.}} {{end}}</p>
{{if .Claims}}<p>It will be told your: {{range .Claims}}{{.}} {{end}}</p>{{end}}
<form method="POST" action="{{.Action}}">
  <input type="hidden" name="{{.Field}}" value="{{.Tag}}">
  <p><label>Username <input type="text" name="username" value="{{.Username}}"></label></p>
  <p><label>PIN <input type="password" name="pin" value="{{.PIN}}"></label></p>
  <button type="submit" name="decision" value="approve">Approve</button>
  <button type="submit" name="decision" value="deny">Deny</button>
</form>
</body>
</html>
`))

var errorPage = template.Must(template.New("error").Parse(`<!doctype html>
<html lang="en">
<head><title>Sign-in error</title></head>
<body><h1>Sign-in error</h1><p>{{.}}</p></body>
</html>
`))

func show(w http.ResponseWriter, status int, page *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = page.Execute(w, data)
}

func showError(w http.ResponseWriter, status int, message string) {
	show(w, status, errorPage, message)
}
