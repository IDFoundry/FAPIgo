package union

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// citizen is one person an identity provider can sign in.
type citizen struct {
	sub, given, family, birthdate, email, address string
}

// claims is c's identity claims, JSON-encoded, with nationality set to
// the issuing country.
func (c citizen) claims(nationality string) map[string]json.RawMessage {
	enc := func(v string) json.RawMessage { raw, _ := json.Marshal(v); return raw }
	return map[string]json.RawMessage{
		"given_name": enc(c.given), "family_name": enc(c.family), "birthdate": enc(c.birthdate),
		"email": enc(c.email), "address": json.RawMessage(fmt.Sprintf(`{"formatted":%s}`, enc(c.address))),
		"nationality": enc(nationality),
	}
}

// identityProvider is a country's national identity provider: a FAPI
// 2.0 authorization server that registers foreign services automatically
// through the Union's federation.
type identityProvider struct {
	entity   *entity
	country  country
	srv      *server.Server
	fedKey   signingKey
	forgedBy *federation.TrustMarkIssuer // EastID signing its own mark, for the forge scene
	w        *World

	// interaction carries the consent page's state in an encrypted
	// cookie: every instance would share its key.
	interaction *interactioncookie.Cookie
}

const (
	authorizePath = "/authorize"
	signInFailed  = "Sign-in failed"
)

func (w *World) newIdentityProvider(c country, ta *entity) (*identityProvider, error) {
	host := countryHost("id", c.key)
	id := w.entityID(host)
	issuer, err := fapi.ParseIssuerURL(id)
	if err != nil {
		return nil, err
	}
	endpoints, err := identityProviderEndpoints(id)
	if err != nil {
		return nil, err
	}

	fedKey, err := newSigningKey(c.key+"-id-fed-1", keys.FederationEntitySigning)
	if err != nil {
		return nil, err
	}
	idTokenAlgorithms := c.idTokenAlgorithms
	if len(idTokenAlgorithms) == 0 {
		idTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256}
	}
	manager, err := identityProviderKeys(c, fedKey, idTokenAlgorithms)
	if err != nil {
		return nil, err
	}
	accessTokens, err := server.NewJWTAccessTokens(manager, fapi.ES256)
	if err != nil {
		return nil, err
	}
	clientKeys, err := ephemeral.NewClientKeySource(nil, nil)
	if err != nil {
		return nil, err
	}
	fetcher, err := w.fetcher(host)
	if err != nil {
		return nil, err
	}

	// Each service gets its own sub for a citizen (OpenID Connect Core
	// §8.1): services can't link a citizen across one another by sub.
	// The two keys are generated each run here; a real provider keeps
	// them wrapped by a KMS, since changing them changes every sub.
	pairwiseSubjects, err := newPairwiseSubjects()
	if err != nil {
		return nil, err
	}
	prefix, err := pairwise.NewPrefix("ppid:")
	if err != nil {
		return nil, err
	}

	algorithms := server.RecommendedAlgorithms()
	// Each service registered automatically gets one of these, chosen
	// from those its metadata lists: the first it lists, in this order,
	// or ES256 when it lists none.
	algorithms.IDToken = idTokenAlgorithms
	cfg := server.Config{
		// Pairwise by default, which also offers federation services
		// pairwise subs alone: one asking for public is refused
		// registration.
		Subjects:   server.SubjectConfig{Default: fapi.SubjectTypePairwise, Enforcement: server.SubjectTypesPerClient, Prefix: prefix},
		Issuer:     issuer,
		Endpoints:  endpoints,
		Profile:    server.ProfileFAPISecurity,
		Algorithms: algorithms,
		// ES512 is outside FAPI 2.0's algorithms, so a provider signing
		// with it opts in.
		ExtensionAlgorithms: slices.ContainsFunc(idTokenAlgorithms, func(alg fapi.SignatureAlgorithm) bool { return !alg.InFAPIProfile() }),
		Limits:              server.RecommendedLimits(),
		// Development only, and so not FAPI 2.0 conformant: a deployment
		// sets AssuranceProduction (docs/PRODUCTION_CHECKLIST.md).
		Assurance: server.AssuranceDevelopment,
		Federation: server.FederationConfig{
			EntityID: id, AuthorityHints: []string{ta.id}, Lifetime: statementLifetime, Algorithm: fapi.ES256,
		},
		// Services register themselves on first use: trusted through the
		// Union, or directly through this country's own authority.
		AutomaticRegistration: server.AutomaticRegistrationConfig{
			TrustAnchors:  []federation.TrustAnchor{anchor(w.union), anchor(ta)},
			AllowedScopes: []string{"openid"},
			MaxPathLength: 4, MaxAuthorityHints: 5,
			MaxStatementLifetime: statementLifetime + time.Hour, MaxClockSkew: 30 * time.Second,
			// Short, so suspending a country takes effect within the
			// demo rather than after a real deployment's caching period.
			MaxCacheAge: 10 * time.Second,
			// What this provider holds each service to, looked up by its
			// Entity Identifier each time it is registered, so a
			// requirement stays in force when a registration lapses and is
			// made again. A service's metadata can narrow it, never widen
			// it: one listing nothing it allows isn't registered.
			EntityRequirements: func(_ context.Context, entityID string) (federation.EntityRequirements, error) {
				return w.requirements(c, entityID), nil
			},
			// Which algorithms each service lists, and which it was
			// registered with, for the console: how an operator sees a
			// service is ready for an algorithm before requiring it.
			OnRegistered: func(_ context.Context, algs federation.RegisteredAlgorithms) {
				w.registrations.registered(w, c, algs)
			},
			// A refused service only sees invalid_client; the reason is
			// for the identity provider's operator.
			OnResolutionFailure: func(_ context.Context, clientID fapi.ClientID, err error) {
				log.Printf("%s refused automatic registration of %q: %q", c.idpName, clientID, err)
				w.registrations.refused(w, c, string(clientID), err)
			},
		},
	}
	cookieKey := make([]byte, 32)
	if _, err := rand.Read(cookieKey); err != nil {
		return nil, err
	}
	idp := &identityProvider{country: c, fedKey: fedKey, w: w}
	transactions := memstore.NewTransactionStore()
	deps := server.Dependencies{
		Clients:      memstore.NewClientRepository(nil),
		Transactions: transactions,
		// The consent page reads the request back from this identity
		// provider's own store (Server.LookupInteraction), so the
		// browser's cookie carries only the interaction handle, not the
		// claims a service asked for.
		InteractionLookup: memstore.NewInteractionLookup(transactions),
		// Read before /authorize writes anything, so a request_uri that's
		// unknown, expired, used or another client's leaves no record in
		// Replay (docs/guides/par.md).
		PushedRequestLookup: memstore.NewPushedRequestLookup(transactions),
		Grants:              memstore.NewGrantStore(),
		Replay:              memstore.NewReplayStore(),
		ClientKeys:          clientKeys,
		Keys:                manager,
		AccessTokens:        accessTokens,
		Revocation:          memstore.NewRevocationStore(),
		// DPoP server nonces (RFC 9449 §8): a service's DPoP proof at
		// PAR or the token endpoint must carry a nonce this identity
		// provider handed out, so a proof made ahead of time, or
		// captured, is refused. A service's first call is answered
		// use_dpop_nonce with one; it retries once and reuses it. (A
		// production server.New requires this, or server.NoDPoPNonces{}
		// to decline.)
		Nonces: memstore.NewNonceStore(),
		// No client authenticates with a CA-issued certificate
		// (tls_client_auth), so refuse that method outright.
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
		IdentityClaims:         idp,
		FederationHTTP:         fetcher,
		PairwiseSubjects:       pairwiseSubjects,
	}
	idp.srv, err = server.New(cfg, deps)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	if idp.interaction, err = interactioncookie.New([][]byte{cookieKey}, interactioncookie.Options{Lookup: idp.srv.LookupInteraction}); err != nil {
		return nil, err
	}
	idp.forgedBy, err = federation.NewTrustMarkIssuer(federation.TrustMarkIssueConfig{EntityID: id},
		federation.TrustMarkIssueDependencies{Signer: keys.HoldSigner(fedKey.signer), Algorithm: fapi.ES256, KeyID: fedKey.kid, Clock: federation.SystemClock{}})
	if err != nil {
		return nil, err
	}

	idp.entity = &entity{
		id: id, host: host, name: c.idpName, role: "national identity provider", country: c.key,
		key: fedKey, authorityHints: []string{ta.id},
		entityConfiguration: idp.entityConfiguration,
	}
	if err := w.add(idp.entity); err != nil {
		return nil, err
	}
	mux := idp.entity.mux
	mux.HandleFunc("GET /jwks", idp.jwks)
	mux.HandleFunc("POST /par", idp.par)
	// The sign-in page: never framed (clickjacking), cached, or leaked in
	// a Referer (server.AuthorizationPageHeaders).
	mux.Handle("GET "+authorizePath, server.AuthorizationPageHeaders(http.HandlerFunc(idp.authorize)))
	// The interaction handle cookie is SameSite, but a sibling host on the
	// same site (bank.southport.localhost next to id.southport.localhost)
	// still sends it. Refusing cross-origin POSTs is the CSRF defence
	// server.InteractionHandle's doc comment asks for.
	mux.Handle("POST "+authorizePath, server.AuthorizationPageHeaders(http.NewCrossOriginProtection().Handler(http.HandlerFunc(idp.decide))))
	mux.HandleFunc("POST /token", idp.token)
	return idp, nil
}

// identityProviderKeys holds the signing keys of c's identity provider:
// fedKey for its federation statements, and generated ones for its
// tokens.
func identityProviderKeys(c country, fedKey signingKey, idTokenAlgorithms []fapi.SignatureAlgorithm) (keys.KeyManager, error) {
	tokenSigner, err := ephemeral.GenerateSigner(fapi.ES256)
	if err != nil {
		return nil, err
	}
	specs := []keys.SignerSpec{
		{Purpose: keys.FederationEntitySigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(fedKey.signer), KeyID: fedKey.kid},
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(tokenSigner), KeyID: c.key + "-id-token-1"},
		{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(tokenSigner), KeyID: c.key + "-id-token-1"},
	}
	// A key for each other algorithm it signs ID tokens with: EastID's
	// P-521 key for ES512.
	for _, alg := range idTokenAlgorithms {
		if alg == fapi.ES256 {
			continue
		}
		signer, err := ephemeral.GenerateSigner(alg)
		if err != nil {
			return nil, err
		}
		specs = append(specs, keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: alg, Signer: keys.HoldSigner(signer), KeyID: c.key + "-id-token-" + strings.ToLower(alg.String())})
	}
	return keys.NewKeyManagerFromSigners(specs)
}

// identityProviderEndpoints is the authorization server endpoints of the
// identity provider whose entity ID is id.
func identityProviderEndpoints(id string) (server.Endpoints, error) {
	endpoint := func(path string) (fapi.URL, error) { return fapi.ParseEndpointURL(id + path) }
	authz, err := endpoint(authorizePath)
	if err != nil {
		return server.Endpoints{}, err
	}
	tokenURL, err := endpoint("/token")
	if err != nil {
		return server.Endpoints{}, err
	}
	parURL, err := endpoint("/par")
	if err != nil {
		return server.Endpoints{}, err
	}
	jwksURL, err := endpoint("/jwks")
	if err != nil {
		return server.Endpoints{}, err
	}
	return server.Endpoints{Authorization: authz, Token: tokenURL, PushedAuthorizationRequest: parURL, JWKS: jwksURL}, nil
}

// trustMark is the level-of-assurance mark this provider publishes: its
// accreditation body's, or — in the forge scene — one it signed itself.
func (p *identityProvider) trustMark(ctx context.Context) (federation.RawTrustMark, error) {
	if p.country.key == "eastmark" && p.w.scenes.ForgeEastmarkMark.Load() {
		jwt, err := p.forgedBy.TrustMark(ctx, federation.TrustMarkParams{Subject: p.entity.id, TrustMarkType: p.w.loaHighType, Lifetime: time.Hour})
		if err != nil {
			return federation.RawTrustMark{}, err
		}
		return federation.RawTrustMark{TrustMarkType: p.w.loaHighType, TrustMark: jwt}, nil
	}
	return p.w.accreditors[p.country.key].certify(ctx, p.entity.id)
}

// providerMetadata is the server's own metadata plus what only this
// provider knows: the scopes and identity claims it offers.
type providerMetadata struct {
	server.Metadata
	ScopesSupported []string `json:"scopes_supported"`
	ClaimsSupported []string `json:"claims_supported"`
}

// entityConfiguration is the provider's Entity Configuration: its OpenID
// Provider metadata, taken from the server, and its Trust Mark.
func (p *identityProvider) entityConfiguration(ctx context.Context) (string, error) {
	op, err := json.Marshal(providerMetadata{
		Metadata:        p.srv.Metadata(ctx),
		ScopesSupported: []string{"openid"},
		ClaimsSupported: []string{"sub", "given_name", "family_name", "birthdate", "email", "address", "nationality"},
	})
	if err != nil {
		return "", err
	}
	mark, err := p.trustMark(ctx)
	if err != nil {
		return "", err
	}
	return p.srv.EntityConfiguration(ctx, federation.EntityConfigurationParams{
		Metadata: map[string]json.RawMessage{
			"openid_provider":   op,
			"federation_entity": p.entity.federationEntityMetadata(),
		},
		TrustMarks: []federation.RawTrustMark{mark},
	})
}

// ResolveIdentityClaims implements server.IdentityClaimsSource: the
// approved claims of the citizen who signed in.
func (p *identityProvider) ResolveIdentityClaims(_ context.Context, request server.IdentityClaimsRequest) (map[string]json.RawMessage, error) {
	subject, names := request.Subject, request.Names
	for _, c := range p.country.citizens {
		if c.sub != subject {
			continue
		}
		all := c.claims(p.country.name)
		out := map[string]json.RawMessage{}
		for _, n := range names {
			if v, ok := all[n]; ok {
				out[n] = v
			}
		}
		return out, nil
	}
	return nil, nil
}

func (p *identityProvider) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := p.srv.PublicJWKS(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	set.WriteJSON(w)
}

func (p *identityProvider) par(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result, err := p.srv.PushAuthorizationRequest(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

func (p *identityProvider) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	if req.GrantType() != "authorization_code" {
		server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "only authorization_code is supported").WriteJSON(w)
		return
	}
	result, err := p.srv.ExchangeAuthorizationCode(r.Context(), req.AuthorizationCodeExchange())
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// authorize starts the interaction: it keeps the interaction handle in a
// cookie bound to this browser — never in the form — and renders the
// sign-in and consent page.
func (p *identityProvider) authorize(w http.ResponseWriter, r *http.Request) {
	// Local, never a redirect: an unreadable request names no
	// redirect URI it can be trusted with.
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		p.w.renderError(w, http.StatusBadRequest, signInFailedToStart, publicMessage(err, "The sign-in request is malformed."))
		return
	}
	action, err := p.srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		p.w.renderError(w, http.StatusInternalServerError, signInFailedToStart, publicMessage(err, tryAgain))
		return
	}
	switch a := action.(type) {
	case server.InteractionRequired:
		// The consent page's state goes with the browser, encrypted, not
		// into this process; the page's form carries the tag that ties it
		// to this interaction.
		tag, err := p.interaction.Set(w, a, time.Now())
		if err != nil {
			p.w.renderError(w, http.StatusInternalServerError, signInFailedToStart, publicMessage(err, tryAgain))
			return
		}
		p.w.render(w, "consent", consentPage{
			Interaction: tag,
			Page:        p.w.page(p.country.idpName, p.country), Provider: p.country.idpName,
			// The name the service published about itself, from its Trust
			// Chain; shown with its entity ID, since the service chose it.
			Client: string(a.Interaction.ClientID), ClientName: clientName(a.Interaction),
			Scope: a.Interaction.Scope, Citizens: p.country.citizens,
			Claims: claimRows(a.Interaction.RequestedClaims),
			// Where the citizen will be sent: a service registered
			// automatically chose it, so the page says so.
			ReturnTo: a.Interaction.RedirectURI.URL().Host,
		})
	case server.RedirectResponse:
		http.Redirect(w, r, a.Destination.String(), http.StatusFound)
	case server.LocalErrorResponse:
		p.w.renderError(w, a.Error.HTTPStatus(), "The sign-in request was rejected", string(a.Error.Code())+": "+a.Error.PublicDescription())
	}
}

// decide completes the interaction with the citizen chosen and the
// claims they agreed to share.
func (p *identityProvider) decide(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		p.w.renderError(w, http.StatusBadRequest, "Malformed form", formUnreadable)
		return
	}
	tag := r.PostForm.Get(interactioncookie.FormField)
	handle, interaction, err := p.interaction.Read(r, time.Now(), tag)
	if errors.Is(err, interactioncookie.ErrNoInteraction) {
		p.w.renderError(w, http.StatusBadRequest, "Session expired", "This browser has no sign-in in progress.")
		return
	}
	if err != nil {
		// The store couldn't answer: not the citizen's session.
		p.w.renderError(w, http.StatusInternalServerError, signInFailed, publicMessage(err, tryAgain))
		return
	}

	var result server.InteractionResult
	var approvedSubject server.AuthenticatedSubject
	var approvedCitizen citizen
	if r.PostForm.Get("decision") != "approve" {
		// Nobody has signed in, so the citizen isn't sent back to the
		// service: a provider redirects only once it knows who it's
		// talking to (RFC 9700 §4.11.2). Any Trust Chain member is
		// registered automatically, so otherwise any of them could
		// bounce citizens through this provider to a page of its own.
		result = server.DenyLocally("you cancelled before signing in")
	} else {
		sub := r.PostForm.Get("citizen")
		i := slices.IndexFunc(p.country.citizens, func(c citizen) bool { return c.sub == sub })
		if i < 0 {
			p.w.renderError(w, http.StatusBadRequest, "No citizen chosen", "Choose one of "+p.country.idpName+"'s citizens.")
			return
		}
		approvedCitizen = p.country.citizens[i]
		subjectID, err := server.NewSubjectID(sub)
		if err != nil {
			p.w.renderError(w, http.StatusBadRequest, "No citizen chosen", publicMessage(err, tryAgain))
			return
		}
		subject, err := server.NewAuthenticatedSubject(subjectID)
		if err != nil {
			p.w.renderError(w, http.StatusInternalServerError, signInFailed, publicMessage(err, tryAgain))
			return
		}
		authCtx, err := server.NewAuthenticationContext(time.Now(), p.w.loaHighType, []string{"hwk"})
		if err != nil {
			p.w.renderError(w, http.StatusInternalServerError, signInFailed, publicMessage(err, tryAgain))
			return
		}
		var approved []string
		for _, name := range r.PostForm["claim"] {
			if slices.Contains(interaction.RequestedClaims.Names(), name) {
				approved = append(approved, name)
			}
		}
		result = server.Authorize(subject, authCtx, server.GrantedAuthorization{
			Scope: interaction.Scope, ApprovedIdentityClaims: approved,
		})
		approvedSubject = subject
	}

	p.interaction.Clear(w)
	outcome, err := p.srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: handle, Result: result})
	if err != nil {
		p.w.renderError(w, http.StatusInternalServerError, signInFailed, publicMessage(err, tryAgain))
		return
	}
	switch o := outcome.(type) {
	case server.AuthorizationRedirect:
		if approvedCitizen.sub != "" {
			p.recordIssued(r.Context(), interaction, approvedCitizen, approvedSubject)
		}
		http.Redirect(w, r, o.Destination().String(), http.StatusSeeOther) // after a form POST: never 307
	case server.AuthorizationLocalError:
		if o.Error.Code() == server.ErrorAccessDenied {
			p.w.renderError(w, o.Error.HTTPStatus(), "Sign-in declined", "Nothing was shared, and "+p.country.idpName+" sent nothing back to "+clientName(interaction)+": you cancelled before signing in. You can close this page.")
			return
		}
		p.w.renderError(w, o.Error.HTTPStatus(), signInFailed, string(o.Error.Code())+": "+o.Error.PublicDescription())
	}
}

// clientName is what the consent page calls the service: its published
// client_name, or its entity ID if it published none.
func clientName(in server.InteractionRequest) string {
	if in.ClientDisplay.Name != "" {
		return in.ClientDisplay.Name
	}
	return string(in.ClientID)
}

// claimRow is one requested claim on the consent page.
type claimRow struct {
	Name, Label string
}

var claimLabels = map[string]string{
	"given_name": "Given name", "family_name": "Family name", "birthdate": "Date of birth",
	"email": "Email address", "address": "Home address", "nationality": "Nationality",
}

func claimRows(requested server.RequestedClaims) []claimRow {
	var rows []claimRow
	for _, name := range requested.Names() {
		label := claimLabels[name]
		if label == "" {
			label = name
		}
		rows = append(rows, claimRow{Name: name, Label: label})
	}
	return rows
}

// newPairwiseSubjects is the reversible pairwise deriver over two fresh
// random keys.
func newPairwiseSubjects() (*pairwise.ReversibleDeriver, error) {
	macKey, encKey := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(macKey) // never fails: it crashes the program instead (Go 1.24+)
	_, _ = rand.Read(encKey)
	return pairwise.NewReversible(macKey, encKey)
}

// recordIssued notes, for the console, the sub the service behind
// interaction was given for citizen. Only the console sees both sides.
func (p *identityProvider) recordIssued(ctx context.Context, interaction server.InteractionRequest, c citizen, subject server.AuthenticatedSubject) {
	sub, err := p.srv.ClientSubject(ctx, interaction.ClientID, subject)
	if err != nil {
		log.Printf("%s: the sub issued to %q: %q", p.country.idpName, interaction.ClientID, err)
		return
	}
	p.w.issued.record(issuedSub{
		Citizen: c.given + " " + c.family, CitizenSub: c.sub, Provider: p.country.idpName,
		Service: clientName(interaction), Sub: sub,
	})
}
