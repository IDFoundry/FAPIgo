package checkout

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// Client IDs Alder Bank has registered.
const (
	tillClientID       fapi.ClientID = "harbour-coffee-till"
	pocketwiseClientID fapi.ClientID = "pocketwise"
)

// CIBA timings: short enough to watch in a demo.
const (
	requestLifetime = 3 * time.Minute
	pollInterval    = 2 * time.Second
)

// bank is Alder Bank's authorization server: it receives backchannel
// authentication requests, holds them until the customer decides on
// their phone, and issues tokens.
type bank struct {
	w   *World
	srv *server.Server
	// cfg and deps are what srv was built with, for the APIs' verifier
	// (serverresource.NewVerifier).
	cfg  server.Config
	deps server.Dependencies
}

func (w *World) newBank(till, pocketwise clientKeys) (*bank, error) {
	endpoint := func(path string) (fapi.URL, error) { return fapi.ParseEndpointURL(w.URL(bankHost, path)) }
	issuer, err := fapi.ParseIssuerURL(w.URL(bankHost, ""))
	if err != nil {
		return nil, err
	}
	var endpoints server.Endpoints
	for _, e := range []struct {
		dst  *fapi.URL
		path string
	}{
		{&endpoints.Token, "/token"}, {&endpoints.JWKS, "/jwks"},
		{&endpoints.BackchannelAuthentication, "/backchannel-authentication"},
		// CIBA needs neither, but the server's metadata publishes both.
		{&endpoints.Authorization, "/authorize"}, {&endpoints.PushedAuthorizationRequest, "/par"},
	} {
		if *e.dst, err = endpoint(e.path); err != nil {
			return nil, err
		}
	}

	signer, err := ephemeral.GenerateSigner(fapi.ES256)
	if err != nil {
		return nil, err
	}
	manager, err := keys.NewKeyManagerFromSigners(
		[]keys.SignerSpec{
			{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signer), KeyID: "alder-1"},
			{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signer), KeyID: "alder-1"},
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
	clients, err := w.registeredClients()
	if err != nil {
		return nil, err
	}
	clientKeySource, err := ephemeral.NewClientKeySource(nil, []ephemeral.ClientKeySpec{
		{ClientID: tillClientID, JWKS: till.authJWKS},
		{ClientID: pocketwiseClientID, JWKS: pocketwise.authJWKS},
	})
	if err != nil {
		return nil, err
	}

	limits := server.RecommendedLimits()
	limits.BackchannelAuthenticationRequestLifetime = requestLifetime
	limits.MaxBackchannelAuthenticationRequestLifetime = 10 * time.Minute
	limits.BackchannelAuthenticationPollInterval = pollInterval
	algorithms := server.RecommendedAlgorithms()
	algorithms.BackchannelAuthenticationRequest = server.RecommendedAlgorithmSet()

	b := &bank{w: w}
	b.cfg = server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer, Endpoints: endpoints, Profile: server.ProfileFAPISecurity,
		Algorithms: algorithms, Limits: limits,
		// Development only, and so not FAPI 2.0 conformant: a deployment
		// sets AssuranceProduction (docs/PRODUCTION_CHECKLIST.md).
		Assurance: server.AssuranceDevelopment,
		RAR:       registry,
	}
	b.deps = server.Dependencies{
		Clients:      memstore.NewClientRepository(clients),
		Transactions: memstore.NewTransactionStore(),
		Grants:       memstore.NewGrantStore(),
		Replay:       memstore.NewReplayStore(),
		ClientKeys:   clientKeySource,
		Keys:         manager,
		AccessTokens: accessTokens,
		Revocation:   memstore.NewRevocationStore(),
		// DPoP server nonces (RFC 9449 §8): a DPoP proof at the
		// backchannel authentication or token endpoint must carry a
		// nonce the bank handed out, so a proof made ahead of time, or
		// captured, is refused. A client's first call is answered
		// use_dpop_nonce with one; it retries once and reuses it, polls
		// included. (A production server.New requires this, or
		// server.NoDPoPNonces{} to decline.)
		Nonces: memstore.NewNonceStore(),
		// No client authenticates with a CA-issued certificate
		// (tls_client_auth), so refuse that method outright.
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
		Backchannel:            memstore.NewBackchannelAuthenticationStore(),
		BackchannelNotifier:    demoNotifier{client: w.net.Client(bankHost)},
		// Each request is for the customer its login hint names: one
		// naming nobody is refused with unknown_user_id before it's
		// stored, and only that customer may approve it.
		BackchannelSubjects: customerDirectory{},
		// Which requests await which customer's decision, kept with the
		// server's own state, so any instance can show a customer's
		// phone what's waiting (Server.ListBackchannelInteractions).
		BackchannelInbox: memstore.NewBackchannelInbox(),
		// Each client's types are its registration's; no further rule.
		CIBARARPolicy: server.AllowRequestedAuthorizationDetails{},
	}
	if b.srv, err = server.New(b.cfg, b.deps); err != nil {
		return nil, err
	}
	// A registration naming a detail type the bank doesn't register (a
	// typo, say) fails here, not at the first request for it.
	for _, c := range clients {
		if err := b.srv.CheckClientRegistration(context.Background(), c); err != nil {
			return nil, err
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", b.discovery)
	mux.HandleFunc("GET /jwks", b.jwks)
	mux.HandleFunc("POST /backchannel-authentication", b.backchannelAuthentication)
	mux.HandleFunc("POST /token", b.token)
	w.router[bankHost] = mux
	return b, nil
}

// registeredClients is the two clients Alder Bank has onboarded: the
// till, which polls, and Pocketwise, which is pinged.
func (w *World) registeredClients() ([]storage.RegisteredClient, error) {
	notify, err := fapi.ParseEndpointURL(w.URL(pocketwiseHost, notifyPath))
	if err != nil {
		return nil, err
	}
	var out []storage.RegisteredClient
	for _, cfg := range []storage.RegisteredClientConfig{
		{
			ID: tillClientID, Display: storage.ClientDisplay{Name: tillName},
			BackchannelTokenDeliveryMode: storage.BackchannelTokenDeliveryModePoll,
			// RFC 9396 §10: a merchant till may initiate payments only.
			AuthorizationDetailsTypes: []string{paymentInitiationType.Type},
		},
		{
			ID: pocketwiseClientID, Display: storage.ClientDisplay{Name: "Pocketwise"},
			BackchannelTokenDeliveryMode:          storage.BackchannelTokenDeliveryModePing,
			BackchannelClientNotificationEndpoint: notify,
			// A budgeting app may only read accounts.
			AuthorizationDetailsTypes: []string{accountInformationType.Type},
		},
	} {
		// Registered only for CIBA, so no redirect URIs: neither client
		// can use the authorization code grant.
		cfg.ClientAuthMethod = storage.ClientAuthMethodPrivateKeyJWT
		cfg.ClientAssertionAlgorithm = fapi.ES256
		cfg.RequestObjectAlgorithm = fapi.ES256
		cfg.BackchannelAuthenticationRequestAlgorithm = fapi.ES256
		cfg.SenderConstrain = storage.SenderConstrainDPoP
		cfg.AllowedScopes = []string{"openid"}
		c, err := storage.NewRegisteredClient(cfg)
		if err != nil {
			return nil, fmt.Errorf("register %s: %w", cfg.ID, err)
		}
		out = append(out, c)
	}
	return out, nil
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

// backchannelAuthentication is the CIBA endpoint. The server verifies
// the client, its signed request and the authorization_details against
// the client's entitlements; a request that passes waits here for the
// customer to decide on their phone.
func (b *bank) backchannelAuthentication(w http.ResponseWriter, r *http.Request) {
	req, err := server.BeginBackchannelAuthenticationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	action, err := b.srv.BeginBackchannelAuthentication(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	switch a := action.(type) {
	case server.BackchannelAuthenticationLocalError:
		a.Error.WriteJSON(w)
	case server.BackchannelInteractionRequired:
		// The login hint is only a hint: it says whose phone to ask, and
		// the customer's approval there is what authenticates them. The
		// server has filed the request in that customer's inbox.
		a.WriteJSON(w)
	}
}

func (b *bank) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	if req.GrantType() != "urn:openid:params:grant-type:ciba" {
		server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "only the CIBA grant is supported").WriteJSON(w)
		return
	}
	result, err := b.srv.ExchangeBackchannelAuthentication(r.Context(), req.BackchannelTokenExchange())
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// pendingFor is c's requests awaiting a decision, soonest to expire
// first.
func (b *bank) pendingFor(ctx context.Context, c customer) ([]server.PendingBackchannelInteraction, error) {
	subject, err := server.NewSubjectID(c.loginHint)
	if err != nil {
		return nil, err
	}
	return b.srv.ListBackchannelInteractions(ctx, subject)
}

// lookup is c's pending request id (PendingBackchannelInteraction.ID).
func (b *bank) lookup(ctx context.Context, c customer, id string) (server.PendingBackchannelInteraction, bool, error) {
	pending, err := b.pendingFor(ctx, c)
	if err != nil {
		return server.PendingBackchannelInteraction{}, false, err
	}
	for _, p := range pending {
		if p.ID == id {
			return p, true, nil
		}
	}
	return server.PendingBackchannelInteraction{}, false, nil
}

// decide records the customer's decision on p, which asked for scope:
// approve with granted, or deny.
func (b *bank) decide(ctx context.Context, c customer, p server.PendingBackchannelInteraction, approve bool, granted []json.RawMessage) error {
	result := server.Deny("the customer declined")
	if approve {
		subjectID, err := server.NewSubjectID(c.loginHint)
		if err != nil {
			return err
		}
		subject, err := server.NewAuthenticatedSubject(subjectID)
		if err != nil {
			return err
		}
		// The customer unlocked Alder Bank's app on their own phone.
		auth, err := server.NewAuthenticationContext(time.Now(), "urn:alder-bank:acr:app", []string{"user", "hwk"})
		if err != nil {
			return err
		}
		result = server.Authorize(subject, auth, server.GrantedAuthorization{
			Scope: p.Interaction.Scope, AuthorizationDetails: granted,
		})
	}
	return b.srv.CompleteBackchannelAuthentication(ctx, server.CompleteBackchannelAuthenticationRequest{Handle: p.Handle, Result: result})
}

// customerDirectory is Alder Bank's server.BackchannelSubjectResolver: a
// backchannel request must name one of its customers by login hint.
type customerDirectory struct{}

func (customerDirectory) ResolveBackchannelSubject(_ context.Context, _ fapi.ClientID, hints server.BackchannelAuthenticationHints) (server.SubjectID, error) {
	c, ok := customerByHint(string(hints.LoginHint))
	if !ok {
		return server.SubjectID{}, server.ErrUnknownUserID
	}
	return server.NewSubjectID(c.loginHint)
}

// demoNotifier sends CIBA ping notifications (§10.2) through the demo
// network. A real deployment uses backchannelhttp.New, whose hardened
// client refuses loopback and private addresses; the demo's hosts are
// all loopback, reached through its own listener.
type demoNotifier struct{ client *http.Client }

func (n demoNotifier) Notify(ctx context.Context, notification server.BackchannelNotification) error {
	req, err := server.NewBackchannelNotificationRequest(ctx, notification)
	if err != nil {
		return err
	}
	res, err := n.client.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode/100 != 2 {
		log.Printf("ping to %s: %s", notification.Endpoint, res.Status)
		return fmt.Errorf("notification endpoint answered %s", res.Status)
	}
	return nil
}

// paymentsOf is the payment_initiation details among values.
func paymentsOf(values extension.RARValues) []paymentInitiation {
	details, _ := extension.RARGet(values, paymentInitiationType)
	out := make([]paymentInitiation, len(details))
	for i, d := range details {
		out[i] = d.Fields
	}
	return out
}

// accountAccessOf is the account_information details among values.
func accountAccessOf(values extension.RARValues) []accountInformation {
	details, _ := extension.RARGet(values, accountInformationType)
	out := make([]accountInformation, len(details))
	for i, d := range details {
		out[i] = d.Fields
	}
	return out
}
