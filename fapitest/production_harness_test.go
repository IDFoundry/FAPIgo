package fapitest_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapitest"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// The production tests declare what memstore's stores and
// keys/ephemeral's keys never do — durability and key custody — so the
// production gates accept them. The declarations are these tests' own
// and untrue: an in-memory store survives nothing. What the tests prove
// is the composition of the three roles over real HTTPS, not the
// stores; an embedding passes its own durable ones.

// declaredStore is the tests' declaration for an in-memory store.
type declaredStore struct{}

func (declaredStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, AtomicConsume: true}
}

type declaredClients struct {
	storage.ClientRepository
	declaredStore
}

type declaredTransactions struct {
	*memstore.TransactionStore
	declaredStore
}

type declaredGrants struct {
	*memstore.GrantStore
	declaredStore
}

type declaredReplay struct {
	*memstore.ReplayStore
	declaredStore
}

type declaredRevocation struct {
	*memstore.RevocationStore
	declaredStore
}

type declaredSessions struct {
	*memstore.SessionStore
	declaredStore
}

// countingNonces is a declared in-memory nonce store counting the
// nonces it issues and the lookups that find one.
type countingNonces struct {
	declaredStore
	store         *memstore.NonceStore
	issued, found atomic.Int64
}

func newCountingNonces() *countingNonces {
	return &countingNonces{store: memstore.NewNonceStore()}
}

func (n *countingNonces) Issue(ctx context.Context, issuance storage.NonceIssuance) error {
	n.issued.Add(1)
	return n.store.Issue(ctx, issuance)
}

func (n *countingNonces) Lookup(ctx context.Context, lookup storage.NonceLookup) (storage.NonceRecord, error) {
	record, err := n.store.Lookup(ctx, lookup)
	if err == nil {
		n.found.Add(1)
	}
	return record, err
}

// custodyKeys declares durable custody of the harness's ephemeral keys.
type custodyKeys struct{ keys.KeyManager }

func (custodyKeys) KeyCustody() keys.KeyCustody { return keys.KeyCustody{Durable: true} }

// recordingAudit records every event the server reports.
type recordingAudit struct {
	mu     sync.Mutex
	events []server.AuditEvent
}

func (a *recordingAudit) Record(_ context.Context, event server.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
	return nil
}

// succeeded reports whether a successful event of type typ was
// recorded.
func (a *recordingAudit) succeeded(typ server.AuditEventType) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if e.Type == typ && e.Outcome == server.AuditOutcomeSuccess {
			return true
		}
	}
	return false
}

// productionServer is a Config.Server hook putting the harness's server
// under AssuranceProduction: declared stores (nonces, or the explicit
// decline when nil), the harness's keys with a custody declaration,
// audit, the system clock, and a client certificate trust production
// accepts.
func productionServer(audit server.AuditSink, nonces storage.NonceStore) func(*server.Config, *server.Dependencies) {
	return func(cfg *server.Config, deps *server.Dependencies) {
		cfg.Assurance = server.AssuranceProduction
		cfg.Deployment = server.DeploymentSingleInstance
		cfg.Limits.MaxClockSkew = 10 * time.Second
		deps.Clients = declaredClients{ClientRepository: deps.Clients}
		deps.Transactions = declaredTransactions{TransactionStore: memstore.NewTransactionStore()}
		deps.Grants = declaredGrants{GrantStore: memstore.NewGrantStore()}
		deps.Replay = declaredReplay{ReplayStore: memstore.NewReplayStore()}
		deps.Revocation = declaredRevocation{RevocationStore: memstore.NewRevocationStore()}
		deps.Nonces = nonces
		if nonces == nil {
			deps.Nonces = server.NoDPoPNonces{}
		}
		signing := custodyKeys{deps.Keys}
		deps.Keys = signing
		accessTokens := deps.AccessTokens.(server.JWTAccessTokens)
		accessTokens.Keys = signing
		deps.AccessTokens = accessTokens
		deps.Audit = audit
		deps.Clock = server.SystemClock{}
		deps.ClientCertificateTrust = server.NoPKIClientAuthentication{}
	}
}

// productionClient is a Config.Client hook putting the harness's client
// under AssuranceProduction: a declared session store, the harness's
// keys with a custody declaration, and the system clock. Its HTTP
// client and issuer keys already pass under Config.PrivateNetwork.
func productionClient(cfg *client.Config, deps *client.Dependencies) {
	cfg.Assurance = client.AssuranceProduction
	cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
	cfg.Limits.MaxClockSkew = 10 * time.Second
	deps.Sessions = declaredSessions{SessionStore: memstore.NewSessionStore()}
	deps.Keys = custodyKeys{deps.Keys}
	deps.Clock = client.SystemClock{}
}

// TestProductionHarness runs the harness's server, client and resource
// verifier under AssuranceProduction through Config.Server and
// Config.Client, over Config.PrivateNetwork's HTTPS: server.New,
// client.New and serverresource.NewVerifier accept the wiring, and a
// flow completes with an access token the production verifier accepts.
func TestProductionHarness(t *testing.T) {
	audit := &recordingAudit{}
	h := fapitest.New(t, fapitest.Config{
		Profile:        server.ProfileFAPISecurity,
		PrivateNetwork: true,
		Server:         productionServer(audit, nil),
		Client:         productionClient,
	})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, offlineScope)
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	verifyAccessToken(t, h, tokens)
	if !audit.succeeded(server.AuditEventExchangeAuthorizationCode) {
		t.Error("the hook's audit sink recorded no successful code exchange")
	}

	// NewResourceVerifier builds from the configuration the hook left:
	// a production verifier, which refuses a nonce store that declares
	// nothing.
	if _, err := h.NewResourceVerifier(serverresource.Options{Nonces: memstore.NewNonceStore()}); err == nil {
		t.Error("NewResourceVerifier accepted an undeclared nonce store: it isn't built under the hook's AssuranceProduction")
	}
}

// TestServerHookShapesTheServer covers Config.Server under development:
// what the hook leaves is what the server runs with, and what
// Harness.Resource and NewResourceVerifier are built from — here opaque
// access tokens in the hook's store, which only a verifier looking them
// up there accepts.
func TestServerHookShapesTheServer(t *testing.T) {
	audit := &recordingAudit{}
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurity,
		Server: func(_ *server.Config, deps *server.Dependencies) {
			opaque, err := server.NewOpaqueAccessTokens(memstore.NewAccessTokenStore())
			if err != nil {
				t.Fatalf("NewOpaqueAccessTokens: %v", err)
			}
			deps.AccessTokens = opaque
			deps.Audit = audit
		},
	})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, offlineScope)
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	if strings.Count(tokens.AccessToken.Reveal(), ".") == 2 {
		t.Fatal("the server issued a JWT access token, not the hook's opaque one")
	}
	verifyAccessToken(t, h, tokens)
	if !audit.succeeded(server.AuditEventExchangeAuthorizationCode) {
		t.Error("the hook's audit sink recorded no successful code exchange")
	}
}

// countingSessions counts the sessions the client creates.
type countingSessions struct {
	*memstore.SessionStore
	created atomic.Int64
}

func (s *countingSessions) Create(ctx context.Context, session storage.NewSession) error {
	s.created.Add(1)
	return s.SessionStore.Create(ctx, session)
}

// countingKeys counts the signatures made with the keys it wraps.
type countingKeys struct {
	keys.KeyManager
	signed atomic.Int64
}

func (k *countingKeys) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	k.signed.Add(1)
	return k.KeyManager.Sign(ctx, req)
}

// TestClientHookShapesTheClient covers Config.Client: the client runs
// with what the hook leaves, and NewResourceRequestDPoPProof signs with
// the Keys it left.
func TestClientHookShapesTheClient(t *testing.T) {
	sessions := &countingSessions{SessionStore: memstore.NewSessionStore()}
	var signing *countingKeys
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurity,
		Client: func(_ *client.Config, deps *client.Dependencies) {
			deps.Sessions = sessions
			signing = &countingKeys{KeyManager: deps.Keys}
			deps.Keys = signing
		},
	})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, offlineScope)
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	if got := sessions.created.Load(); got != 1 {
		t.Errorf("the hook's session store created %d sessions, want 1", got)
	}
	before := signing.signed.Load()
	verifyAccessToken(t, h, tokens)
	if signing.signed.Load() == before {
		t.Error("NewResourceRequestDPoPProof didn't sign with the Keys the hook left")
	}
}

// TestResourceVerifierHookNonces covers Config.ResourceVerifier: given a
// nonce store of its own, Harness.Resource challenges for a DPoP nonce
// at the harness's UserInfo endpoint, which relays it in a DPoP-Nonce
// header, and the client's resource request retries with it.
func TestResourceVerifierHookNonces(t *testing.T) {
	nonces := newCountingNonces()
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurity,
		ResourceVerifier: func(opts *serverresource.Options) {
			opts.Nonces = nonces
			opts.NonceLifetime = time.Minute
		},
	})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, offlineScope)
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	status, body := callUserInfo(ctx, t, h, tokens)
	if status != http.StatusOK {
		t.Fatalf("UserInfo through ProtectedResource: %d %s, want 200", status, body)
	}
	if nonces.issued.Load() == 0 || nonces.found.Load() == 0 {
		t.Errorf("the verifier's nonce store issued %d and found %d nonces, want the challenge's nonce issued and found on the retry", nonces.issued.Load(), nonces.found.Load())
	}
}

// callUserInfo sends GET /userinfo through the client's ResourceClient,
// returning the status and the body with any WWW-Authenticate challenge.
func callUserInfo(ctx context.Context, t *testing.T, h *fapitest.Harness, tokens client.TokenSet) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ServerURL()+"/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.Client.ProtectedResource(tokens).Do(ctx, req)
	if err != nil {
		t.Fatalf("ProtectedResource Do: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body) + " " + res.Header.Get("WWW-Authenticate")
}

// TestPrivateNetworkServesHTTPS covers Config.PrivateNetwork under
// development: the harness serves https at a private, non-loopback
// address, with a certificate only RootCAs trusts, and flows complete
// under both sender constraints.
func TestPrivateNetworkServesHTTPS(t *testing.T) {
	for name, cfg := range map[string]fapitest.Config{
		"dpop": {Profile: server.ProfileFAPISecurity, PrivateNetwork: true},
		"mtls": {Profile: server.ProfileFAPISecurity, PrivateNetwork: true, SenderConstrain: storage.SenderConstrainMTLS, ClientAuthMethod: storage.ClientAuthMethodSelfSignedTLSClientAuth},
	} {
		t.Run(name, func(t *testing.T) {
			h := fapitest.New(t, cfg)
			ctx := context.Background()

			base, err := url.Parse(h.ServerURL())
			if err != nil {
				t.Fatal(err)
			}
			ip := net.ParseIP(base.Hostname())
			if base.Scheme != "https" || ip == nil || !ip.IsPrivate() || ip.IsLoopback() {
				t.Fatalf("ServerURL() = %s, want https at a private, non-loopback address", base)
			}
			checkServerCertificate(t, h)

			tokens, err := h.RunAuthorizationCodeFlow(ctx, offlineScope)
			if err != nil {
				t.Fatalf("RunAuthorizationCodeFlow: %v", err)
			}
			verifyBoundAccessToken(t, h, tokens)
		})
	}
}

// checkServerCertificate checks the harness's certificate verifies
// against RootCAs and not against the system's roots.
func checkServerCertificate(t *testing.T, h *fapitest.Harness) {
	t.Helper()
	get := func(roots bool) error {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if roots {
			tlsConfig.RootCAs = h.RootCAs()
		}
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}}
		res, err := c.Get(h.ServerURL() + "/jwks")
		if err != nil {
			return err
		}
		return res.Body.Close()
	}
	if err := get(true); err != nil {
		t.Errorf("GET /jwks trusting RootCAs: %v", err)
	}
	if err := get(false); err == nil {
		t.Error("GET /jwks trusting the system's roots succeeded: the harness's certificate is a throwaway one")
	}
}
