package linked

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
	"net/http"
	"slices"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

const (
	bankKeyID         = "alder-1"
	authorizePath     = "/authorize"
	connectedAppsPath = "/connected-apps"
	approvalFailed    = "Approval failed"
)

// bank is Alder Bank's authorization server, with its own sign-in and
// consent page and its Connected apps page.
type bank struct {
	w   *World
	srv *server.Server
	// cfg and deps are what srv was built with, for the API's verifier.
	cfg  server.Config
	deps server.Dependencies
	// interaction carries the consent page's state in an encrypted
	// cookie: every instance would share its key.
	interaction *interactioncookie.Cookie
}

func (w *World) newBank(ctx context.Context, apps apps) (*bank, error) {
	issuer, err := fapi.ParseIssuerURL(w.URL(bankHost, ""))
	if err != nil {
		return nil, err
	}
	var endpoints server.Endpoints
	for _, e := range []struct {
		dst  *fapi.URL
		path string
	}{
		{&endpoints.Authorization, authorizePath}, {&endpoints.PushedAuthorizationRequest, "/par"},
		{&endpoints.Token, "/token"}, {&endpoints.JWKS, "/jwks"},
	} {
		if *e.dst, err = fapi.ParseEndpointURL(w.URL(bankHost, e.path)); err != nil {
			return nil, err
		}
	}
	signer, err := ephemeral.GenerateSigner(fapi.ES256)
	if err != nil {
		return nil, err
	}
	manager, err := keys.NewKeyManagerFromSigners(
		[]keys.SignerSpec{
			{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signer), KeyID: bankKeyID},
			{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signer), KeyID: bankKeyID},
		},
	)
	if err != nil {
		return nil, err
	}
	accessTokens, err := server.NewJWTAccessTokens(manager, fapi.ES256)
	if err != nil {
		return nil, err
	}
	registry, err := newRARRegistry()
	if err != nil {
		return nil, err
	}
	// The bank's stores, in its own tables (stores.bank).
	store := w.stores.bank
	var registered []storage.RegisteredClient
	var specs []ephemeral.ClientKeySpec
	for _, a := range []app{apps.pocketwise, apps.thriftly} {
		cfg := storage.RegisteredClientConfig{
			ID:                       a.clientID,
			RedirectURIs:             []fapi.RegisteredRedirectURI{a.redirectURI(w)},
			ClientAuthMethod:         storage.ClientAuthMethodPrivateKeyJWT,
			ClientAssertionAlgorithm: fapi.ES256,
			SenderConstrain:          storage.SenderConstrainDPoP,
			AllowedScopes:            []string{"openid", "accounts", "offline_access"},
			// RFC 9396 §10: the apps may ask for account access only.
			AuthorizationDetailsTypes: []string{accountAccessType.Type},
			Display:                   storage.ClientDisplay{Name: a.name},
		}
		client, err := storage.NewRegisteredClient(cfg)
		if err != nil {
			return nil, err
		}
		// The clients table is the bank's to manage: Put registers (or
		// replaces) a client, as an operator's tooling would.
		if err := store.Clients().Put(ctx, cfg); err != nil {
			return nil, err
		}
		registered = append(registered, client)
		specs = append(specs, ephemeral.ClientKeySpec{ClientID: a.clientID, JWKS: a.authJWKS})
	}
	clientKeys, err := ephemeral.NewClientKeySource(nil, specs)
	if err != nil {
		return nil, err
	}
	cookieKey := make([]byte, 32)
	if _, err := rand.Read(cookieKey); err != nil {
		return nil, err
	}

	limits := server.RecommendedLimits()
	// The customer approves once for 90 days: the refresh token lasts
	// that long, and isn't rotated (FAPI 2.0), so the consent ends when it
	// does.
	limits.RefreshTokenLifetime = consentLifetime

	b := &bank{w: w}
	b.cfg = server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer, Endpoints: endpoints, Profile: server.ProfileFAPISecurity,
		Algorithms: server.RecommendedAlgorithms(), Limits: limits,
		// Development only, and so not FAPI 2.0 conformant: a deployment
		// sets AssuranceProduction (docs/PRODUCTION_CHECKLIST.md).
		Assurance: server.AssuranceDevelopment,
		RAR:       registry,
	}
	b.deps = server.Dependencies{
		Clients:      store.Clients(),
		Transactions: store.Transactions(),
		// The consent page reads the request back from the database
		// (Server.LookupInteraction), so the browser's cookie carries
		// only the interaction handle, and any instance sharing the
		// database can show it.
		InteractionLookup: store.InteractionLookup(),
		// Read before /authorize writes anything, so a request_uri that's
		// unknown, expired, used or another client's leaves no record in
		// Replay (docs/guides/par.md).
		PushedRequestLookup: store.PushedRequestLookup(),
		// Authorization codes and the 90-day refresh tokens.
		Grants: store.BatchingGrants(),
		// Each grant a customer approved, by customer, in the database:
		// what Connected apps lists (Server.ListGrants) and revokes
		// (Server.RevokeListedGrant), on any instance.
		GrantRegistry: store.GrantRegistry(),
		Replay:        store.Replay(),
		ClientKeys:    clientKeys,
		Keys:          manager,
		AccessTokens:  accessTokens,
		// The revocation store the bank and its API share: RevokeGrant
		// writes to it, and both read it.
		Revocation: store.BatchingRevocation(),
		// DPoP server nonces (RFC 9449 §8): a DPoP proof at PAR or the
		// token endpoint must carry a nonce the bank handed out, so a
		// proof made ahead of time, or captured, is refused. A client's
		// first call is answered use_dpop_nonce with one; it retries
		// once and reuses it. (A production server.New requires this, or
		// server.NoDPoPNonces{} to decline.)
		Nonces: store.Nonces(),
		// No client authenticates with a CA-issued certificate
		// (tls_client_auth), so refuse that method outright.
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		Clock:                  w.clock,
		Random:                 rand.Reader,
		// Each client's types are its registration's; no further rule.
		AuthorizationCodeRARPolicy: server.AllowRequestedAuthorizationDetails{},
	}
	if b.srv, err = server.New(b.cfg, b.deps); err != nil {
		return nil, err
	}
	if b.interaction, err = interactioncookie.New([][]byte{cookieKey}, interactioncookie.Options{Lookup: b.srv.LookupInteraction}); err != nil {
		return nil, err
	}
	// A registration naming a detail type the bank doesn't register (a
	// typo, say) fails here, not at the first request for it.
	for _, c := range registered {
		if err := b.srv.CheckClientRegistration(context.Background(), c); err != nil {
			return nil, err
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", b.discovery)
	mux.HandleFunc("GET /jwks", b.jwks)
	mux.HandleFunc("POST /par", b.par)
	// The sign-in and consent page: never framed (clickjacking), cached,
	// or leaked in a Referer (server.AuthorizationPageHeaders).
	mux.Handle("GET "+authorizePath, server.AuthorizationPageHeaders(http.HandlerFunc(b.authorize)))
	protect := http.NewCrossOriginProtection()
	// The interaction cookie is SameSite, but a sibling *.localhost host
	// is the same site; refusing cross-origin POSTs is the CSRF defence
	// server.InteractionHandle's doc comment asks for.
	mux.Handle("POST "+authorizePath, server.AuthorizationPageHeaders(protect.Handler(http.HandlerFunc(b.decide))))
	mux.HandleFunc("POST /token", b.token)
	mux.HandleFunc("GET "+connectedAppsPath, b.connectedApps)
	mux.Handle("POST "+connectedAppsPath, protect.Handler(http.HandlerFunc(b.revoke)))
	w.router[bankHost] = mux
	return b, nil
}

// redirectURI is where the app's authorization responses go: Pocketwise's
// callback, or Thriftly's own site, which isn't part of the demo.
func (a app) redirectURI(w *World) fapi.RegisteredRedirectURI {
	if a.clientID == pocketwiseClientID {
		return fapi.RegisteredRedirectURI(w.URL(pocketwiseHost, callbackPath))
	}
	return "https://thriftly.example/callback"
}

func (b *bank) discovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b.srv.Metadata(r.Context()))
}

func (b *bank) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := b.srv.PublicJWKS(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	set.WriteJSON(w)
}

func (b *bank) par(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result, err := b.srv.PushAuthorizationRequest(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// token redeems an authorization code, or a refresh token.
func (b *bank) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	var result server.TokenResult
	switch req.GrantType() {
	case "authorization_code":
		result, err = b.srv.ExchangeAuthorizationCode(r.Context(), req.AuthorizationCodeExchange())
	case "refresh_token":
		result, err = b.srv.RefreshAccessToken(r.Context(), req.RefreshToken())
	default:
		server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "authorization_code or refresh_token").WriteJSON(w)
		return
	}
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// authorize starts the interaction and shows the sign-in and consent
// page. The interaction goes with the browser in a cookie the bank
// encrypts, so any instance of the bank can finish it, and the page's
// form carries the tag that ties it to this interaction.
func (b *bank) authorize(w http.ResponseWriter, r *http.Request) {
	// Local, never a redirect: an unreadable request names no
	// redirect URI it can be trusted with.
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		b.w.renderError(w, bankHost, http.StatusBadRequest, signInFailedToStart, publicMessage(err, "The sign-in request is malformed."))
		return
	}
	action, err := b.srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		b.w.renderError(w, bankHost, http.StatusInternalServerError, signInFailedToStart, publicMessage(err, tryAgain))
		return
	}
	switch a := action.(type) {
	case server.InteractionRequired:
		tag, err := b.interaction.Set(w, a, b.w.clock.Now())
		if err != nil {
			b.w.renderError(w, bankHost, http.StatusInternalServerError, signInFailedToStart, publicMessage(err, tryAgain))
			return
		}
		b.w.render(w, "consent", b.consentPage(a.Interaction, tag, ""))
	case server.RedirectResponse:
		http.Redirect(w, r, a.Destination.String(), http.StatusFound)
	case server.LocalErrorResponse:
		b.w.renderError(w, bankHost, a.Error.HTTPStatus(), "Alder Bank refused the request", string(a.Error.Code())+": "+a.Error.PublicDescription())
	}
}

// consentPage lists the signed-in customer's accounts to choose from.
// The demo has one customer, so it shows Sam's.
func (b *bank) consentPage(in server.InteractionRequest, tag, problem string) consentPage {
	page := consentPage{Interaction: tag, Page: b.w.page("Alder Bank", bankHost), ClientName: in.ClientDisplay.Name, Problem: problem}
	if page.ClientName == "" {
		page.ClientName = string(in.ClientID)
	}
	access, _ := accessOf(in.AuthorizationDetails)
	page.Actions = strings.ReplaceAll(strings.Join(access.Actions, ", "), "_", " ")
	page.Until = b.w.clock.Now().Add(consentLifetime).Format("2 January 2006")
	sam, _ := customerByName("sam")
	for _, a := range sam.accounts {
		if len(access.Accounts) == 0 || slices.Contains(access.Accounts, a.IBAN) {
			page.Accounts = append(page.Accounts, a)
		}
	}
	return page
}

// decide signs the customer in and records which accounts they chose
// to share, under a grant ID the bank keeps on its Connected apps page.
func (b *bank) decide(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		b.w.renderError(w, bankHost, http.StatusBadRequest, "Malformed form", formUnreadable)
		return
	}
	tag := r.PostForm.Get(interactioncookie.FormField)
	handle, in, err := b.interaction.Read(r, b.w.clock.Now(), tag)
	if errors.Is(err, interactioncookie.ErrNoInteraction) {
		b.w.renderError(w, bankHost, http.StatusBadRequest, "Session expired", "This browser has no sign-in in progress.")
		return
	}
	if err != nil {
		// The database couldn't answer: not the customer's session.
		b.w.renderError(w, bankHost, http.StatusInternalServerError, approvalFailed, publicMessage(err, tryAgain))
		return
	}
	c, signedIn := signIn(r)
	result := refusal(signedIn)
	if r.PostForm.Get("decision") == "approve" {
		if !signedIn {
			b.w.render(w, "consent", b.consentPage(in, tag, "That username and PIN don't match."))
			return
		}
		var chosen []string
		for _, iban := range r.PostForm["account"] {
			if _, mine := c.account(iban); mine && !slices.Contains(chosen, iban) {
				chosen = append(chosen, iban)
			}
		}
		if len(chosen) == 0 {
			b.w.render(w, "consent", b.consentPage(in, tag, "Choose at least one account to share."))
			return
		}
		if result, err = b.approve(c, in, chosen); err != nil {
			b.w.renderError(w, bankHost, http.StatusInternalServerError, approvalFailed, publicMessage(err, tryAgain))
			return
		}
	}
	b.interaction.Clear(w)
	outcome, err := b.srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: handle, Result: result})
	if err != nil {
		b.w.renderError(w, bankHost, http.StatusInternalServerError, approvalFailed, publicMessage(err, tryAgain))
		return
	}
	switch o := outcome.(type) {
	case server.AuthorizationRedirect:
		http.Redirect(w, r, o.Destination().String(), http.StatusSeeOther) // after a form POST: never 307
	case server.AuthorizationLocalError:
		if o.Error.Code() == server.ErrorAccessDenied {
			b.w.renderError(w, bankHost, o.Error.HTTPStatus(), "Sharing cancelled", "Nothing was shared, and Alder Bank sent nothing back to the app: you hadn't signed in. You can close this page.")
			return
		}
		b.w.renderError(w, bankHost, o.Error.HTTPStatus(), approvalFailed, string(o.Error.Code())+": "+o.Error.PublicDescription())
	}
}

// signIn checks the form's username and PIN, reporting whether they
// name a customer.
func signIn(r *http.Request) (customer, bool) {
	c, ok := customerByName(r.PostForm.Get("username"))
	return c, ok && hmac.Equal([]byte(c.pin), []byte(r.PostForm.Get("pin")))
}

// refusal is how a cancellation ends. A customer who cancels before
// signing in isn't sent back to the app: the bank redirects only once
// it knows who it's talking to (RFC 9700 §4.11.2), so the app can't use
// it to bounce anyone to a page of its choosing. Signed in, the refusal
// goes back to the app.
func refusal(signedIn bool) server.InteractionResult {
	if signedIn {
		return server.Deny("the customer declined")
	}
	return server.DenyLocally("you cancelled before signing in")
}

// approve grants c's chosen accounts to the app, naming the grant so
// the bank can revoke it from Connected apps.
func (b *bank) approve(c customer, in server.InteractionRequest, chosen []string) (server.InteractionResult, error) {
	access, _ := accessOf(in.AuthorizationDetails)
	detail, err := extension.RAREncode(accountAccessType, accountAccess{Accounts: chosen, Actions: access.Actions})
	if err != nil {
		return nil, err
	}
	subjectID, err := server.NewSubjectID(c.username)
	if err != nil {
		return nil, err
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		return nil, err
	}
	auth, err := server.NewAuthenticationContext(b.w.clock.Now(), "urn:alder-bank:acr:pin", []string{"pin"})
	if err != nil {
		return nil, err
	}
	return server.Authorize(subject, auth, server.GrantedAuthorization{
		Scope: in.Scope, AuthorizationDetails: []json.RawMessage{detail}, GrantID: randomCode(16),
	}), nil
}

// signedInCustomer is who the Connected apps page is for: the demo has
// one customer, signed in already.
func signedInCustomer() (customer, server.SubjectID, error) {
	c, _ := customerByName("sam")
	subject, err := server.NewSubjectID(c.username)
	return c, subject, err
}

// connectedApps is the customer's list of apps with access to their
// accounts: the grants the server lists for them, each still holding a
// refresh token. One revoked, or past its 90 days, is gone from it.
func (b *bank) connectedApps(w http.ResponseWriter, r *http.Request) {
	c, subject, err := signedInCustomer()
	if err != nil {
		b.w.renderError(w, bankHost, http.StatusInternalServerError, "Connected apps unavailable", publicMessage(err, tryAgain))
		return
	}
	grants, err := b.srv.ListGrants(r.Context(), subject)
	if err != nil {
		b.w.renderError(w, bankHost, http.StatusInternalServerError, "Connected apps unavailable", publicMessage(err, tryAgain))
		return
	}
	page := connectedAppsPage{Page: b.w.page("Alder Bank: Connected apps", bankHost)}
	for _, g := range grants {
		view := connectionView{ID: g.ID, GrantID: g.GrantID, App: string(g.ClientID),
			ApprovedAt: g.IssuedAt.Format("2 Jan 2006 15:04"), Until: g.ExpiresAt.Format("2 Jan 2006")}
		if client, err := b.deps.Clients.ResolveClient(r.Context(), g.ClientID); err == nil && client.Display().Name != "" {
			view.App = client.Display().Name
		}
		for _, raw := range g.AuthorizationDetails {
			var access accountAccess
			if json.Unmarshal(raw, &access) != nil {
				continue
			}
			for _, iban := range access.Accounts {
				a, _ := c.account(iban)
				view.Accounts = append(view.Accounts, a.Name+" ····"+iban[len(iban)-4:])
			}
		}
		page.Connections = append(page.Connections, view)
	}
	slices.Reverse(page.Connections) // newest first
	b.w.render(w, "connected-apps", page)
}

// revoke withdraws a connected app's access: server.RevokeListedGrant
// stops its refresh token and every access token issued from the grant.
// It takes the customer as well as the grant, so a grant from the form
// can only be one of theirs.
func (b *bank) revoke(w http.ResponseWriter, r *http.Request) {
	_, subject, err := signedInCustomer()
	if err == nil {
		err = b.srv.RevokeListedGrant(r.Context(), subject, r.FormValue("grant"))
	}
	switch {
	case errors.Is(err, server.ErrGrantNotListed):
		b.w.renderError(w, bankHost, http.StatusNotFound, "No such connection", "This app isn't connected.")
		return
	case err != nil:
		b.w.renderError(w, bankHost, http.StatusInternalServerError, "Revoking failed", publicMessage(err, tryAgain))
		return
	}
	http.Redirect(w, r, connectedAppsPath, http.StatusSeeOther)
}
