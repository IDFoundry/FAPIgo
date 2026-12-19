package agility

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// The authorization server's key IDs, one per ID token algorithm.
const (
	kidES256   = "as-es256"
	kidES384   = "as-es384"
	kidMLDSA65 = "as-mldsa65"
	kidMLDSA87 = "as-mldsa87"
)

// subject is the end user every authorization approves.
const subject = "user-1"

// authServer is the authorization server: a server.Server rebuilt for
// each step from that step's configuration, behind HTTP endpoints on a
// loopback listener. Its stores, its client records and its keys outlive
// the rebuilds, as a deployment's do across a configuration change.
type authServer struct {
	ts     *httptest.Server
	issuer fapi.URL

	keys    *asKeys
	records *clientRecords
	audit   *auditLog

	clientKeys   keys.ClientKeySource
	transactions *memstore.TransactionStore
	grants       *memstore.GrantStore
	replay       *memstore.ReplayStore
	revocation   *memstore.RevocationStore

	mu  sync.Mutex
	srv *server.Server
}

// newAuthServer starts the authorization server's listener. Configure
// builds its first server.Server.
func newAuthServer(clientKeys keys.ClientKeySource) (*authServer, error) {
	ak, err := newASKeys()
	if err != nil {
		return nil, err
	}
	a := &authServer{
		keys: ak, records: newClientRecords(), audit: &auditLog{}, clientKeys: clientKeys,
		transactions: memstore.NewTransactionStore(), grants: memstore.NewGrantStore(),
		replay: memstore.NewReplayStore(), revocation: memstore.NewRevocationStore(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/par", a.par)
	mux.HandleFunc("/authorize", a.authorize)
	mux.HandleFunc("/token", a.token)
	mux.HandleFunc("/jwks", a.jwks)
	a.ts = httptest.NewServer(mux)
	if a.issuer, err = fapi.ParseIssuerURL(a.ts.URL, fapi.AllowLoopbackHTTP()); err != nil {
		a.ts.Close()
		return nil, err
	}
	return a, nil
}

// Close stops the listener.
func (a *authServer) Close() { a.ts.Close() }

// endpoint is path on the listener, as a URL.
func (a *authServer) endpoint(path string) fapi.URL {
	u, err := fapi.ParseEndpointURL(a.ts.URL+path, fapi.AllowLoopbackHTTP())
	if err != nil {
		panic(err) // a fixed path on a URL httptest built
	}
	return u
}

// config is the server's configuration for a step: idToken is
// Algorithms.IDToken, and clientSigning both Algorithms.ClientAssertion
// and Algorithms.RequestObject, what a client may sign with. Either
// holding an algorithm outside FAPI 2.0's list (ES384, ML-DSA-65,
// ML-DSA-87) sets ExtensionAlgorithms, the switch that list needs to be
// widened.
func (a *authServer) config(idToken, clientSigning []fapi.SignatureAlgorithm) server.Config {
	return server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   a.issuer,
		Endpoints: server.Endpoints{
			Authorization: a.endpoint("/authorize"), PushedAuthorizationRequest: a.endpoint("/par"),
			Token: a.endpoint("/token"), JWKS: a.endpoint("/jwks"),
		},
		Profile: server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: clientSigning,
			RequestObject:   clientSigning,
			IDToken:         idToken,
			DPoPProof:       server.AlgorithmSet{fapi.ES256},
		},
		ExtensionAlgorithms: anyExtension(idToken) || anyExtension(clientSigning),
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			IDTokenLifetime:            5 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		// Development only, and so not FAPI 2.0 conformant: a deployment
		// sets AssuranceProduction (docs/PRODUCTION_CHECKLIST.md).
		Assurance: server.AssuranceDevelopment,
	}
}

// build makes a server.Server from cfg over the authorization server's
// stores and keys, without serving it.
func (a *authServer) build(cfg server.Config) (*server.Server, error) {
	accessTokens, err := server.NewJWTAccessTokens(a.keys, fapi.ES256)
	if err != nil {
		return nil, err
	}
	return server.New(cfg, server.Dependencies{
		Clients:      a.records,
		Transactions: a.transactions,
		// Read before /authorize writes anything, so a request_uri that's
		// unknown, expired, used or another client's leaves no record in
		// Replay (docs/guides/par.md).
		PushedRequestLookup:    memstore.NewPushedRequestLookup(a.transactions),
		Grants:                 a.grants,
		Replay:                 a.replay,
		ClientKeys:             a.clientKeys,
		Keys:                   a.keys,
		AccessTokens:           accessTokens,
		Revocation:             a.revocation,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  a.audit,
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
	})
}

// serve builds a server.Server from cfg and serves it from now on.
func (a *authServer) serve(cfg server.Config) error {
	srv, err := a.build(cfg)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.srv = srv
	a.mu.Unlock()
	return nil
}

func (a *authServer) current() *server.Server {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.srv
}

func (a *authServer) par(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result, err := a.current().PushAuthorizationRequest(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// authorize stands in for the authorization server's login and consent
// pages: it approves every request as subject, at once.
func (a *authServer) authorize(w http.ResponseWriter, r *http.Request) {
	srv := a.current()
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	action, err := srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	switch act := action.(type) {
	case server.RedirectResponse:
		http.Redirect(w, r, act.Destination.String(), http.StatusFound)
		return
	case server.LocalErrorResponse:
		server.WriteError(w, act.Error)
		return
	case server.InteractionRequired:
		result, err := a.approve(r.Context(), srv, act)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		switch res := result.(type) {
		case server.AuthorizationRedirect:
			// The client's registered redirect URI, which the server
			// checked, with the code: nothing the request chose.
			http.Redirect(w, r, res.Destination().String(), http.StatusFound) //nolint:gosec // G710: see above
		case server.AuthorizationLocalError:
			server.WriteError(w, res.Error)
		default:
			http.Error(w, fmt.Sprintf("unexpected authorization result %T", result), http.StatusInternalServerError)
		}
	default:
		http.Error(w, fmt.Sprintf("unexpected authorization action %T", action), http.StatusInternalServerError)
	}
}

// approve completes interaction for subject, granting what it asked.
func (a *authServer) approve(ctx context.Context, srv *server.Server, interaction server.InteractionRequired) (server.AuthorizationResult, error) {
	id, err := server.NewSubjectID(subject)
	if err != nil {
		return nil, err
	}
	who, err := server.NewAuthenticatedSubject(id)
	if err != nil {
		return nil, err
	}
	authn, err := server.NewAuthenticationContext(time.Now(), "", []string{"pwd"})
	if err != nil {
		return nil, err
	}
	return srv.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: interaction.Handle,
		Result: server.Authorize(who, authn, server.GrantedAuthorization{Scope: interaction.Interaction.Scope}),
	})
}

func (a *authServer) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	if req.GrantType() != "authorization_code" {
		server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "only authorization_code is supported").WriteJSON(w)
		return
	}
	result, err := a.current().ExchangeAuthorizationCode(r.Context(), req.AuthorizationCodeExchange())
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

func (a *authServer) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := a.current().PublicJWKS(r.Context())
	if err != nil {
		server.WriteError(w, err)
		return
	}
	set.WriteJSON(w)
}

// asKeys is the authorization server's KeyManager: an ES256 key for
// access tokens and ID tokens, from the Prepare step a P-384 key for
// ES384 ID tokens, from the Post-quantum ID tokens step an ML-DSA-65 key,
// and from the ML-DSA-87 step an ML-DSA-87 key. Withdraw takes the P-384
// key away, as a KMS losing it would, to show the server failing rather
// than falling back.
type asKeys struct {
	es256, es384, mldsa65, mldsa87 crypto.Signer
	tokens                         keys.KeyManager

	mu        sync.Mutex
	idTokens  keys.KeyManager
	withdrawn bool
}

func newASKeys() (*asKeys, error) {
	es256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	es384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	tokens, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(es256), KeyID: kidES256},
	})
	if err != nil {
		return nil, err
	}
	return &asKeys{es256: es256, es384: es384, mldsa65: mldsa65, mldsa87: mldsa87, tokens: tokens}, nil
}

// hold sets which ID token algorithms the server has a key for.
func (k *asKeys) hold(algs ...fapi.SignatureAlgorithm) error {
	var specs []keys.SignerSpec
	for _, alg := range algs {
		switch alg {
		case fapi.ES256:
			specs = append(specs, keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(k.es256), KeyID: kidES256})
		case fapi.ES384:
			specs = append(specs, keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES384, Signer: keys.HoldSigner(k.es384), KeyID: kidES384})
		case fapi.MLDSA65:
			specs = append(specs, keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: fapi.MLDSA65, Signer: keys.HoldSigner(k.mldsa65), KeyID: kidMLDSA65})
		case fapi.MLDSA87:
			specs = append(specs, keys.SignerSpec{Purpose: keys.IDTokenSigning, Algorithm: fapi.MLDSA87, Signer: keys.HoldSigner(k.mldsa87), KeyID: kidMLDSA87})
		default:
			return fmt.Errorf("no key for %v", alg)
		}
	}
	manager, err := keys.NewKeyManagerFromSigners(specs)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.idTokens, k.withdrawn = manager, false
	k.mu.Unlock()
	return nil
}

// withdraw takes the P-384 key away, or gives it back.
func (k *asKeys) withdraw(gone bool) {
	k.mu.Lock()
	k.withdrawn = gone
	k.mu.Unlock()
}

// errKeyUnavailable is what a withdrawn key's signing fails with.
var errKeyUnavailable = errors.New("the P-384 key is unavailable")

func (k *asKeys) manager(purpose keys.SigningPurpose, alg fapi.SignatureAlgorithm) (keys.KeyManager, error) {
	if purpose == keys.AccessTokenSigning {
		return k.tokens, nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if alg == fapi.ES384 && k.withdrawn {
		return nil, errKeyUnavailable
	}
	return k.idTokens, nil
}

// Sign implements keys.KeyManager.
func (k *asKeys) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	m, err := k.manager(req.Purpose, req.Algorithm)
	if err != nil {
		return keys.Signature{}, err
	}
	return m.Sign(ctx, req)
}

// PublicKey implements keys.KeyManager.
func (k *asKeys) PublicKey(ctx context.Context, purpose keys.SigningPurpose, alg fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	m, err := k.manager(purpose, alg)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	return m.PublicKey(ctx, purpose, alg)
}

// clientRecords is the client store: a storage.ClientRepository whose
// records each step rewrites, as an operator would.
type clientRecords struct {
	mu      sync.Mutex
	clients map[fapi.ClientID]storage.RegisteredClient
}

func newClientRecords() *clientRecords {
	return &clientRecords{clients: map[fapi.ClientID]storage.RegisteredClient{}}
}

// set replaces a client's record.
func (c *clientRecords) set(client storage.RegisteredClient) {
	c.mu.Lock()
	c.clients[client.ID()] = client
	c.mu.Unlock()
}

// get is a client's record.
func (c *clientRecords) get(id fapi.ClientID) storage.RegisteredClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clients[id]
}

// ResolveClient implements storage.ClientRepository.
func (c *clientRecords) ResolveClient(_ context.Context, id fapi.ClientID) (storage.RegisteredClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	client, ok := c.clients[id]
	if !ok {
		return storage.RegisteredClient{}, fmt.Errorf("unknown client %q", id)
	}
	return client, nil
}

// auditLog keeps the server's audit events, from which each flow reads
// the algorithms the server signed with and the client authenticated
// with.
type auditLog struct {
	mu     sync.Mutex
	events []server.AuditEvent
}

// Record implements server.AuditSink.
func (l *auditLog) Record(_ context.Context, e server.AuditEvent) error {
	l.mu.Lock()
	l.events = append(l.events, e)
	l.mu.Unlock()
	return nil
}

// lastExchange is client's latest successful code exchange.
func (l *auditLog) lastExchange(client fapi.ClientID) (server.AuditEvent, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.events) - 1; i >= 0; i-- {
		e := l.events[i]
		if e.ClientID == client && e.Type == server.AuditEventExchangeAuthorizationCode && e.Outcome == server.AuditOutcomeSuccess {
			return e, true
		}
	}
	return server.AuditEvent{}, false
}

// anyExtension reports whether algs holds an algorithm outside FAPI 2.0's
// list, which needs ExtensionAlgorithms. An unset algorithm is none.
func anyExtension(algs []fapi.SignatureAlgorithm) bool {
	return slices.ContainsFunc(algs, func(a fapi.SignatureAlgorithm) bool { return a.IsValid() && !a.InFAPIProfile() })
}
