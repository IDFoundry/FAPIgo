package server_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

const testBackchannelAuthenticationEndpoint = "https://as.example/backchannel-authenticate"
const testNotPermittedClientID = fapi.ClientID("not-ciba-permitted-client")

// backchannelAction is BeginBackchannelAuthentication's outcome as these
// tests read it: a server.BackchannelInteractionRequired, or a
// backchannelLocalError for a request it refused.
type backchannelAction any

// backchannelLocalError is a refused backchannel authentication
// request: the *server.Error BeginBackchannelAuthentication returned.
type backchannelLocalError struct{ Error *server.Error }

// beginBackchannelAuthentication is srv.BeginBackchannelAuthentication,
// with its outcome as a backchannelAction. An error that isn't a
// *server.Error, which the method doesn't return, is returned as it is.
func beginBackchannelAuthentication(ctx context.Context, srv *server.Server, req server.BeginBackchannelAuthenticationRequest) (backchannelAction, error) {
	required, err := srv.BeginBackchannelAuthentication(ctx, req)
	var refused *server.Error
	switch {
	case err == nil:
		return required, nil
	case errors.As(err, &refused):
		return backchannelLocalError{Error: refused}, nil
	default:
		return nil, err
	}
}

// newHarnessWithBackchannel mirrors newHarnessWithNonces' shape: a
// valid harness with CIBA fully configured (endpoint, algorithm
// allow-list, limits, a real memstore.BackchannelAuthenticationStore)
// and the registered client opted in via
// BackchannelAuthenticationRequestAlgorithm.
func newHarnessWithBackchannel(t *testing.T) (harness, *memstore.BackchannelAuthenticationStore) {
	t.Helper()
	backchannel := memstore.NewBackchannelAuthenticationStore()
	return newHarnessWithBackchannelStore(t, backchannel), backchannel
}

// newHarnessWithBackchannelStore is newHarnessWithBackchannel over a
// caller-supplied store.
func newHarnessWithBackchannelStore(t *testing.T, backchannel storage.BackchannelAuthenticationStore) harness {
	t.Helper()
	return newHarnessWithBackchannelConfig(t, backchannel, nil)
}

// newHarnessWithBackchannelConfig is newHarnessWithBackchannelStore with
// mutate applied to the server config before server.New.
func newHarnessWithBackchannelConfig(t *testing.T, backchannel storage.BackchannelAuthenticationStore, mutate func(*server.Config)) harness {
	t.Helper()
	return newHarnessWithBackchannelOptions(t, backchannel, mutate, nil)
}

// newHarnessWithBackchannelOptions is newHarnessWithBackchannelConfig
// with mutateDeps also applied to the dependencies.
func newHarnessWithBackchannelOptions(t *testing.T, backchannel storage.BackchannelAuthenticationStore, mutate func(*server.Config), mutateDeps func(*server.Dependencies)) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	// Registered but not opted into CIBA (BackchannelAuthenticationRequestAlgorithm
	// left zero) — for TestBeginBackchannelAuthenticationRejectsClientNotPermitted.
	notPermittedClient, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testNotPermittedClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	endpoints := testEndpoints(t)
	endpoints.BackchannelAuthentication = backchannelEndpoint

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: endpoints,
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion:                  server.AlgorithmSet{fapi.ES256},
			RequestObject:                    server.AlgorithmSet{fapi.ES256},
			JARM:                             server.AlgorithmSet{fapi.ES256},
			IDToken:                          server.AlgorithmSet{fapi.ES256},
			BackchannelAuthenticationRequest: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:                       90 * time.Second,
			MaxClientAssertionLifetime:                  time.Minute,
			MaxRequestObjectLifetime:                    time.Minute,
			InteractionLifetime:                         5 * time.Minute,
			AuthorizationCodeLifetime:                   time.Minute,
			JARMResponseLifetime:                        time.Minute,
			AccessTokenLifetime:                         5 * time.Minute,
			IDTokenLifetime:                             5 * time.Minute,
			MaxIDTokenClaimsBytes:                       4096,
			MaxAccessTokenClaimsBytes:                   6144,
			RefreshTokenLifetime:                        5 * time.Minute,
			MaxDPoPProofAge:                             time.Minute,
			MaxClockSkew:                                5 * time.Second,
			BackchannelAuthenticationRequestLifetime:    2 * time.Minute,
			MaxBackchannelAuthenticationRequestLifetime: time.Minute,
			BackchannelAuthenticationPollInterval:       time.Second,
		},
		Assurance: server.AssuranceDevelopment,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	deps := server.Dependencies{
		Clients: &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{
			testClientID:             client,
			testNotPermittedClientID: notPermittedClient,
		}},
		Transactions: &fakeTransactionStore{},
		Grants:       &fakeGrantStore{},
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID:             {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
			testNotPermittedClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             server.NoRevocation{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
		Backchannel:            backchannel,
		BackchannelNotifier:    server.NoBackchannelNotifications{},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if mutateDeps != nil {
		mutateDeps(&deps)
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	clients, _ := deps.Clients.(*fakeClientRepository)
	return harness{server: srv, clients: clients, key: key, serverKey: serverKey, now: now, cfg: cfg, deps: deps}
}

// newBackchannelOAuthOnlyServer mirrors newHarnessWithBackchannel with
// Config.OAuthOnly set (Algorithms.IDToken/Limits.IDTokenLifetime left
// zero, valid only because of it), returning server.New's error.
func newBackchannelOAuthOnlyServer(t *testing.T) error {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	endpoints := testEndpoints(t)
	endpoints.BackchannelAuthentication = backchannelEndpoint

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: endpoints,
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion:                  server.AlgorithmSet{fapi.ES256},
			RequestObject:                    server.AlgorithmSet{fapi.ES256},
			BackchannelAuthenticationRequest: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:                       90 * time.Second,
			MaxClientAssertionLifetime:                  time.Minute,
			MaxRequestObjectLifetime:                    time.Minute,
			InteractionLifetime:                         5 * time.Minute,
			AuthorizationCodeLifetime:                   time.Minute,
			AccessTokenLifetime:                         5 * time.Minute,
			RefreshTokenLifetime:                        5 * time.Minute,
			MaxDPoPProofAge:                             time.Minute,
			MaxClockSkew:                                5 * time.Second,
			BackchannelAuthenticationRequestLifetime:    2 * time.Minute,
			MaxBackchannelAuthenticationRequestLifetime: time.Minute,
			BackchannelAuthenticationPollInterval:       time.Second,
		},
		Assurance: server.AssuranceDevelopment,
		OAuthOnly: true,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	backchannel := memstore.NewBackchannelAuthenticationStore()
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{},
		Grants:       &fakeGrantStore{},
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             server.NoRevocation{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
		Backchannel:            backchannel,
		BackchannelNotifier:    server.NoBackchannelNotifications{},
	}
	_, err = server.New(cfg, deps)
	return err
}

// newHarnessWithBackchannelMTLS mirrors newHarnessWithBackchannel
// exactly, except testClientID is registered with SenderConstrain:
// storage.SenderConstrainMTLS instead of the default DPoP. Client
// *authentication* (client_assertion, via h.clientAssertion) is
// unaffected either way — SenderConstrain only governs how the
// eventual access token is bound, not how the client authenticates —
// so beginBackchannel is reused unchanged; only
// ExchangeBackchannelAuthentication needs a peer certificate instead
// of a DPoP proof, mirroring newHarnessWithSenderConstrainMTLS's own
// PAR/token-flow precedent (mtls_test.go).
func newHarnessWithBackchannelMTLS(t *testing.T) harness {
	t.Helper()
	return newHarnessWithBackchannelMTLSConfig(t, nil)
}

// newHarnessWithBackchannelMTLSConfig is newHarnessWithBackchannelMTLS
// with mutate applied to the server config before server.New.
func newHarnessWithBackchannelMTLSConfig(t *testing.T, mutate func(*server.Config)) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		SenderConstrain:          storage.SenderConstrainMTLS,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	mtlsBackchannelEndpoint, err := fapi.ParseEndpointURL(testMTLSBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	endpoints := testEndpoints(t)
	endpoints.BackchannelAuthentication = backchannelEndpoint

	cfg := server.Config{
		Subjects:      server.PublicSubjects(),
		Issuer:        issuer,
		Endpoints:     endpoints,
		MTLSEndpoints: server.MTLSEndpoints{BackchannelAuthentication: mtlsBackchannelEndpoint},
		Profile:       server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion:                  server.AlgorithmSet{fapi.ES256},
			RequestObject:                    server.AlgorithmSet{fapi.ES256},
			JARM:                             server.AlgorithmSet{fapi.ES256},
			IDToken:                          server.AlgorithmSet{fapi.ES256},
			BackchannelAuthenticationRequest: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:                       90 * time.Second,
			MaxClientAssertionLifetime:                  time.Minute,
			MaxRequestObjectLifetime:                    time.Minute,
			InteractionLifetime:                         5 * time.Minute,
			AuthorizationCodeLifetime:                   time.Minute,
			JARMResponseLifetime:                        time.Minute,
			AccessTokenLifetime:                         5 * time.Minute,
			IDTokenLifetime:                             5 * time.Minute,
			MaxIDTokenClaimsBytes:                       4096,
			MaxAccessTokenClaimsBytes:                   6144,
			RefreshTokenLifetime:                        5 * time.Minute,
			MaxDPoPProofAge:                             time.Minute,
			MaxClockSkew:                                5 * time.Second,
			BackchannelAuthenticationRequestLifetime:    2 * time.Minute,
			MaxBackchannelAuthenticationRequestLifetime: time.Minute,
			BackchannelAuthenticationPollInterval:       time.Second,
		},
		Assurance: server.AssuranceDevelopment,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{},
		Grants:       &fakeGrantStore{},
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             server.NoRevocation{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
		Backchannel:            memstore.NewBackchannelAuthenticationStore(),
		BackchannelNotifier:    server.NoBackchannelNotifications{},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, key: key, serverKey: serverKey, now: now}
}

// testMTLSBackchannelAuthenticationEndpoint is the RFC 8705 §5 mTLS
// alias of the backchannel authentication endpoint
// newHarnessWithBackchannelMTLS configures.
const testMTLSBackchannelAuthenticationEndpoint = "https://mtls.as.example/backchannel-authenticate"

// TestBeginBackchannelAuthenticationAcceptsMTLSAliasAsClientAssertionAudience:
// for a CIBA client registered SenderConstrainMTLS, the backchannel
// endpoint's mTLS alias identifies the endpoint it is calling just as
// the plain URL does, so under Config.CIBAEndpointURLAudiences CIBA Core
// §7.1's endpoint-URL audience extends to it (see
// acceptableClientAssertionAudiences, and
// TestCIBAEndpointURLAudiencesAtBackchannelEndpoint for the default).
func TestBeginBackchannelAuthenticationAcceptsMTLSAliasAsClientAssertionAudience(t *testing.T) {
	h := newHarnessWithBackchannelMTLSConfig(t, withCIBAEndpointURLAudiences)
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testMTLSBackchannelAuthenticationEndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(assertion, requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

const testBackchannelClientNotificationEndpoint = "https://rp.example/ciba/notify"

// fakeBackchannelNotifier records every Notify call it receives — used
// to confirm CompleteBackchannelAuthentication dispatches exactly one
// ping notification, with the right endpoint/token, and to inject a
// failure to confirm it never fails the decision itself.
type fakeBackchannelNotifier struct {
	mu    sync.Mutex
	calls []server.BackchannelNotification
	err   error
}

func (f *fakeBackchannelNotifier) Notify(_ context.Context, notification server.BackchannelNotification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, notification)
	return f.err
}

func (f *fakeBackchannelNotifier) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeBackchannelNotifier) lastCall() server.BackchannelNotification {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

// newHarnessWithBackchannelPing mirrors newHarnessWithBackchannel
// exactly, except testClientID is registered
// storage.BackchannelTokenDeliveryModePing (with a notification
// endpoint) instead of the default Poll, and Dependencies.BackchannelNotifier
// is a *fakeBackchannelNotifier a test can inspect directly, rather
// than the usual NoBackchannelNotifications{} no-op.
func newHarnessWithBackchannelPing(t *testing.T) (harness, *memstore.BackchannelAuthenticationStore, *fakeBackchannelNotifier) {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	notificationEndpoint, err := fapi.ParseEndpointURL(testBackchannelClientNotificationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		BackchannelTokenDeliveryMode:              storage.BackchannelTokenDeliveryModePing,
		BackchannelClientNotificationEndpoint:     notificationEndpoint,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	endpoints := testEndpoints(t)
	endpoints.BackchannelAuthentication = backchannelEndpoint

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: endpoints,
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion:                  server.AlgorithmSet{fapi.ES256},
			RequestObject:                    server.AlgorithmSet{fapi.ES256},
			JARM:                             server.AlgorithmSet{fapi.ES256},
			IDToken:                          server.AlgorithmSet{fapi.ES256},
			BackchannelAuthenticationRequest: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:                       90 * time.Second,
			MaxClientAssertionLifetime:                  time.Minute,
			MaxRequestObjectLifetime:                    time.Minute,
			InteractionLifetime:                         5 * time.Minute,
			AuthorizationCodeLifetime:                   time.Minute,
			JARMResponseLifetime:                        time.Minute,
			AccessTokenLifetime:                         5 * time.Minute,
			IDTokenLifetime:                             5 * time.Minute,
			MaxIDTokenClaimsBytes:                       4096,
			MaxAccessTokenClaimsBytes:                   6144,
			RefreshTokenLifetime:                        5 * time.Minute,
			MaxDPoPProofAge:                             time.Minute,
			MaxClockSkew:                                5 * time.Second,
			BackchannelAuthenticationRequestLifetime:    2 * time.Minute,
			MaxBackchannelAuthenticationRequestLifetime: time.Minute,
			BackchannelAuthenticationPollInterval:       time.Second,
		},
		Assurance: server.AssuranceDevelopment,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	backchannel := memstore.NewBackchannelAuthenticationStore()
	notifier := &fakeBackchannelNotifier{}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{},
		Grants:       &fakeGrantStore{},
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             server.NoRevocation{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
		Backchannel:            backchannel,
		BackchannelNotifier:    notifier,
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, key: key, serverKey: serverKey, now: now, cfg: cfg, deps: deps}, backchannel, notifier
}

// backchannelRequestObject builds a signed CIBA backchannel
// authentication request object, mirroring harness.requestObject.
func (h harness) backchannelRequestObject(t *testing.T, params map[string]json.RawMessage) string {
	t.Helper()
	obj, err := requestobject.Create(requestobject.CreateParams{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second, Parameters: params,
	})
	if err != nil {
		t.Fatalf("requestobject.Create: %v", err)
	}
	return obj
}

func backchannelFormParams(assertion, requestObj string) []server.FormParameter {
	return []server.FormParameter{
		formParam("client_assertion", assertion),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("request", requestObj),
	}
}

func standardBackchannelParams(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	return map[string]json.RawMessage{
		"scope":      jsonRaw(t, "openid accounts"),
		"login_hint": jsonRaw(t, "user-1"),
	}
}

// --- Config/Dependencies validation ---------------------------------

// TestNewRejectsInvalidBackchannelAuthenticationConfig mirrors
// TestNewRejectsInvalidIDTokenEncryptionConfig's shape: every
// CIBA-specific requirement is conditional on
// Endpoints.BackchannelAuthentication being set, the same pattern
// JARMResponseLifetime already uses for
// ProfileFAPISecurityWithMessageSigning.
func TestNewRejectsInvalidBackchannelAuthenticationConfig(t *testing.T) {
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	cases := map[string]func(*server.Config){
		"empty algorithm allow-list": func(c *server.Config) {
			c.Endpoints.BackchannelAuthentication = backchannelEndpoint
		},
		"invalid algorithm in allow-list": func(c *server.Config) {
			c.Endpoints.BackchannelAuthentication = backchannelEndpoint
			c.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.SignatureAlgorithm(99)}
		},
		"zero request lifetime": func(c *server.Config) {
			c.Endpoints.BackchannelAuthentication = backchannelEndpoint
			c.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
			c.Limits.MaxBackchannelAuthenticationRequestLifetime = time.Minute
			c.Limits.BackchannelAuthenticationPollInterval = time.Second
			c.Limits.BackchannelAuthenticationRequestLifetime = 0
		},
		"zero max request lifetime": func(c *server.Config) {
			c.Endpoints.BackchannelAuthentication = backchannelEndpoint
			c.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
			c.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
			c.Limits.BackchannelAuthenticationPollInterval = time.Second
			c.Limits.MaxBackchannelAuthenticationRequestLifetime = 0
		},
		"zero poll interval": func(c *server.Config) {
			c.Endpoints.BackchannelAuthentication = backchannelEndpoint
			c.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
			c.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
			c.Limits.MaxBackchannelAuthenticationRequestLifetime = time.Minute
			c.Limits.BackchannelAuthenticationPollInterval = 0
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			mutate(&cfg)
			deps := validDependencies()
			deps.Backchannel = memstore.NewBackchannelAuthenticationStore()
			if _, err := server.New(cfg, deps); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

// TestNewRequiresBackchannelDependencyWhenConfigured mirrors
// TestNewRequiresClientEncryptionKeysWhenIDTokenEncryptionConfigured.
func TestNewRequiresBackchannelDependencyWhenConfigured(t *testing.T) {
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	cfg := validConfig(t)
	cfg.Endpoints.BackchannelAuthentication = backchannelEndpoint
	cfg.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
	cfg.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
	cfg.Limits.MaxBackchannelAuthenticationRequestLifetime = time.Minute
	cfg.Limits.BackchannelAuthenticationPollInterval = time.Second
	deps := validDependencies()

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatalf("New(backchannel authentication configured, no Backchannel dependency) = nil error, want error")
	}

	deps.Backchannel = memstore.NewBackchannelAuthenticationStore()
	if _, err := server.New(cfg, deps); err == nil {
		t.Fatalf("New(backchannel authentication configured, no BackchannelNotifier dependency) = nil error, want error")
	}

	deps.BackchannelNotifier = server.NoBackchannelNotifications{}
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(backchannel authentication configured, with Backchannel/BackchannelNotifier dependencies): %v", err)
	}
}

func TestBeginBackchannelAuthenticationSuccess(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	required, ok := action.(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
	if required.AuthReqID.String() == "" {
		t.Fatalf("AuthReqID is empty")
	}
	if required.Handle.String() == "" {
		t.Fatalf("Handle is empty")
	}
	if required.ExpiresIn != 2*time.Minute {
		t.Fatalf("ExpiresIn = %v, want 2m", required.ExpiresIn)
	}
	if required.Interaction.ClientID != testClientID {
		t.Fatalf("Interaction.ClientID = %q, want %q", required.Interaction.ClientID, testClientID)
	}
	if required.Interaction.Hints.LoginHint != "user-1" {
		t.Fatalf("Interaction.Hints.LoginHint = %q, want %q", required.Interaction.Hints.LoginHint, "user-1")
	}
}

// TestBeginBackchannelAuthenticationAcceptsBackchannelAuthenticationEndpointURLAsClientAssertionAudience
// covers CIBA Core 1.0 §7.1's URL-audience widening, under
// Config.CIBAEndpointURLAudiences, as scoped to the backchannel
// authentication endpoint specifically — confirmed live against the
// OIDF conformance suite's own CIBA client, which signs "aud" as
// whichever endpoint URL it is actually calling. See
// acceptableClientAssertionAudiences's own doc comment for why this
// scoping is per endpoint, not a blanket accept-any-of-our-own-endpoints
// policy (that blanket approach broke
// fapi2-security-profile-final-par-test-{par,token}-endpoint-url-as-audience-fails
// at the PAR endpoint), and
// TestCIBAEndpointURLAudiencesAtBackchannelEndpoint for the default.
func TestBeginBackchannelAuthenticationAcceptsBackchannelAuthenticationEndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), withCIBAEndpointURLAudiences)
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testBackchannelAuthenticationEndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(assertion, requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

// TestBeginBackchannelAuthenticationAcceptsTokenEndpointURLAsClientAssertionAudience
// covers CIBA Core 1.0 §7.1's own explicit widening of the backchannel
// authentication endpoint's accepted audiences, which
// Config.CIBAEndpointURLAudiences turns on: "the OP MUST accept its
// Issuer Identifier, Token Endpoint URL, or Backchannel Authentication
// Endpoint URL as values that identify it as an intended audience" —
// confirmed live via the OIDF conformance suite's own
// fapi-ciba-id1/-refresh-token modules, which deliberately sign "aud"
// as the token endpoint's URL on a request sent to the backchannel
// authentication endpoint and require it to succeed.
func TestBeginBackchannelAuthenticationAcceptsTokenEndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), withCIBAEndpointURLAudiences)
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testTokenEndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(assertion, requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

// TestBeginBackchannelAuthenticationRejectsPAREndpointURLAsClientAssertionAudience
// proves the audience scoping actually excludes an unrelated endpoint,
// not just that BackchannelAuthentication's own widened set (its own
// URL plus Token's, per CIBA §7.1) still works — PAR is never named by
// either RFC 7523 or CIBA Core 1.0 §7.1's own carve-out, so it's refused
// even under Config.CIBAEndpointURLAudiences.
func TestBeginBackchannelAuthenticationRejectsPAREndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), withCIBAEndpointURLAudiences)
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testPAREndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(assertion, requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidClient {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidClient)
	}
}

func TestBeginBackchannelAuthenticationRejectsMissingRequest(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
		}},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

// TestBeginBackchannelAuthenticationRejectsMultipleDPoPProofs mirrors
// TestExchangeAuthorizationCodeRejectsMultipleDPoPProofs (see its own
// doc comment), except BeginBackchannelAuthentication surfaces its
// failures through the returned action, not through err — see
// TestBeginBackchannelAuthenticationRejectsMissingRequest for the same
// shape.
func TestBeginBackchannelAuthenticationRejectsMultipleDPoPProofs(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	dpopKey := generateKey(t)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
		}},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now), createDPoPProof(t, dpopKey, h.now)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidDPoPProof {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidDPoPProof)
	}
}

func TestBeginBackchannelAuthenticationRejectsClientNotPermitted(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)

	// CIBA Core 1.0 §13: unauthorized_client, regardless of whether a
	// request object was sent — the client itself isn't permitted.
	for _, tc := range []struct {
		name           string
		includeRequest bool
	}{
		{"with request object", true},
		{"without request object", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh assertion per subtest — the harness's replay cache
			// would reject a reused jti as invalid_client.
			assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
				Signer: h.key, Algorithm: fapi.ES256,
				ClientID: testNotPermittedClientID.String(), Audience: testIssuer,
				Now: h.now, Lifetime: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("CreateAssertion: %v", err)
			}
			params := []server.FormParameter{
				formParam("client_assertion", assertion),
				formParam("client_assertion_type", clientassertion.AssertionType),
			}
			if tc.includeRequest {
				requestObj, err := requestobject.Create(requestobject.CreateParams{
					Signer: h.key, Algorithm: fapi.ES256,
					ClientID: testNotPermittedClientID.String(), Audience: testIssuer,
					Now: h.now, Lifetime: 30 * time.Second, Parameters: standardBackchannelParams(t),
				})
				if err != nil {
					t.Fatalf("requestobject.Create: %v", err)
				}
				params = backchannelFormParams(assertion, requestObj)
			}

			action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
				HTTP: server.FormRequest{Parameters: params},
			})
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			localErr, ok := action.(backchannelLocalError)
			if !ok {
				t.Fatalf("action = %T, want backchannelLocalError", action)
			}
			if localErr.Error.Code() != server.ErrorUnauthorizedClient {
				t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorUnauthorizedClient)
			}
		})
	}
}

func TestBeginBackchannelAuthenticationRejectsMalformedRequestObject(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), "not-a-valid-jwt")},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

// TestBeginBackchannelAuthenticationRejectsAlgorithmNotEnabledServerWide
// guards Algorithms.BackchannelAuthenticationRequest: a client registered
// for ES256 signed requests is refused when the operator has enabled only
// PS256, even though its key and signature would otherwise verify.
func TestBeginBackchannelAuthenticationRejectsAlgorithmNotEnabledServerWide(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), func(cfg *server.Config) {
		cfg.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.PS256}
	})
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestBeginBackchannelAuthenticationRejectsNoMatchingClientKey(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	decoyKey := generateKey(t)
	requestObj, err := requestobject.Create(requestobject.CreateParams{
		Signer: decoyKey, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second, Parameters: standardBackchannelParams(t),
	})
	if err != nil {
		t.Fatalf("requestobject.Create: %v", err)
	}

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestBeginBackchannelAuthenticationRejectsInvalidScope(t *testing.T) {
	cases := map[string]struct {
		params map[string]json.RawMessage
		want   server.ErrorCode
	}{
		"missing scope": {map[string]json.RawMessage{
			"login_hint": jsonRaw(t, "user-1"),
		}, server.ErrorInvalidRequest},
		"scope is not a string": {map[string]json.RawMessage{
			"scope": jsonRaw(t, 123), "login_hint": jsonRaw(t, "user-1"),
		}, server.ErrorInvalidRequest},
		"scope not allowed for this client": {map[string]json.RawMessage{
			"scope": jsonRaw(t, "openid unregistered_scope"), "login_hint": jsonRaw(t, "user-1"),
		}, server.ErrorInvalidScope},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h, _ := newHarnessWithBackchannel(t)
			requestObj := h.backchannelRequestObject(t, tc.params)

			action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
				HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
			})
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			localErr, ok := action.(backchannelLocalError)
			if !ok {
				t.Fatalf("action = %T, want backchannelLocalError", action)
			}
			if localErr.Error.Code() != tc.want {
				t.Fatalf("Code = %q, want %q", localErr.Error.Code(), tc.want)
			}
		})
	}
}

// TestNewRefusesCIBAWithOAuthOnly: a CIBA request must include
// "openid" (CIBA §7.1), which OAuthOnly refuses, so the two can't be
// configured together.
func TestNewRefusesCIBAWithOAuthOnly(t *testing.T) {
	err := newBackchannelOAuthOnlyServer(t)
	if err == nil || !strings.Contains(err.Error(), "Config.OAuthOnly") {
		t.Fatalf("server.New = %v, want CIBA with OAuthOnly refused", err)
	}
}

// TestBeginBackchannelAuthenticationRequiresOpenIDScope covers CIBA
// §7.1: an authentication request without the openid scope is refused.
func TestBeginBackchannelAuthenticationRequiresOpenIDScope(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	requestObj := h.backchannelRequestObject(t, map[string]json.RawMessage{
		"scope": jsonRaw(t, "accounts"), "login_hint": jsonRaw(t, "user-1"),
	})
	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidScope {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidScope)
	}
}

// TestBeginBackchannelAuthenticationRefusesMalformedNotificationToken
// covers CIBA §7.1's client_notification_token rules: at most 1024
// characters, with RFC 6750 §2.1 Bearer credential syntax, and this
// server's floor of 22 characters before any '=' padding
// (TestNotificationTokenFloorExcludesPadding covers the padding).
func TestBeginBackchannelAuthenticationRefusesMalformedNotificationToken(t *testing.T) {
	for name, tc := range map[string]struct {
		token any
		ok    bool
	}{
		"b64token":        {"aZ09-._~+/aZ09-._~+/aZ==", true},
		"21 characters":   {strings.Repeat("a", 21), false},
		"22 characters":   {strings.Repeat("a", 22), true},
		"1024 characters": {strings.Repeat("a", 1024), true},
		"1025 characters": {strings.Repeat("a", 1025), false},
		"empty":           {"", false},
		"padding only":    {"==", false},
		"space":           {"notify me", false},
		"CRLF":            {"notify\r\nX-Injected: 1", false},
		"inner padding":   {"ab=cd", false},
		"not a string":    {42, false},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _ := newHarnessWithBackchannelPing(t)
			params := standardBackchannelParams(t)
			params["client_notification_token"] = jsonRaw(t, tc.token)
			action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
				HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, params))},
			})
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			assertNotificationTokenOutcome(t, action, tc.token, tc.ok)
		})
	}
}

// assertNotificationTokenOutcome checks how a request carrying token as
// its client_notification_token was answered: an interaction when ok,
// otherwise invalid_request, saying so for a token that isn't a string.
func assertNotificationTokenOutcome(t *testing.T, action backchannelAction, token any, ok bool) {
	t.Helper()
	if ok {
		if _, isInteraction := action.(server.BackchannelInteractionRequired); !isInteraction {
			t.Fatalf("action = %T (%+v), want server.BackchannelInteractionRequired", action, action)
		}
		return
	}
	localErr, isLocal := action.(backchannelLocalError)
	if !isLocal || localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("action = %+v, want invalid_request", action)
	}
	if _, isString := token.(string); !isString && !strings.Contains(localErr.Error.PublicDescription(), "must be a string") {
		t.Errorf("description = %q, want the token refused as not a string", localErr.Error.PublicDescription())
	}
}

// checkBackchannelExtensions shares checkExtensions'/Registry.Parse's
// mechanism (see server/par.go's own doc comments): RFC 6749 §3.1 / RFC
// 9126 §2.1 require an unrecognized parameter to be ignored, not to fail
// an otherwise-valid request — an OIDF HAIP conformance run against this
// package caught the previous reject-on-unregistered behavior as a spec
// violation.
func TestBeginBackchannelAuthenticationIgnoresUnregisteredExtensionParameter(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["bogus_extension_parameter"] = jsonRaw(t, "value")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

func TestBeginBackchannelAuthenticationRejectsMultipleHints(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["id_token_hint"] = jsonRaw(t, "some-id-token")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestBeginBackchannelAuthenticationRejectsNoHints(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	requestObj := h.backchannelRequestObject(t, map[string]json.RawMessage{
		"scope": jsonRaw(t, "openid accounts"),
	})

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

// TestBeginBackchannelAuthenticationIgnoresNotificationTokenForPollClient
// covers a poll-mode client (newHarnessWithBackchannel's own default
// registration) sending client_notification_token anyway: CIBA §7.1
// requires it only for ping and push and doesn't forbid it for poll,
// so it's ignored, as an unused parameter is.
func TestBeginBackchannelAuthenticationIgnoresNotificationTokenForPollClient(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["client_notification_token"] = jsonRaw(t, "notify-me-0123456789abcdef")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

// TestBeginBackchannelAuthenticationRejectsMissingNotificationTokenForPingClient
// covers the opposite shape mismatch: a client registered for ping
// delivery (newHarnessWithBackchannelPing) omitting
// client_notification_token entirely.
func TestBeginBackchannelAuthenticationRejectsMissingNotificationTokenForPingClient(t *testing.T) {
	h, _, _ := newHarnessWithBackchannelPing(t)
	requestObj := h.backchannelRequestObject(t, standardBackchannelParams(t))

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestBeginBackchannelAuthenticationAcceptsNotificationTokenForPingClient(t *testing.T) {
	h, _, _ := newHarnessWithBackchannelPing(t)
	params := standardBackchannelParams(t)
	params["client_notification_token"] = jsonRaw(t, "notify-me-0123456789abcdef")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

// TestCompleteBackchannelAuthenticationDispatchesPingNotification covers
// the actual dispatch: a ping-registered client's decision, regardless
// of outcome (Approved here; TestCompleteBackchannelAuthenticationDispatchesPingNotificationOnDenied
// covers Denied), fires exactly one Notify call carrying the client's
// own registered endpoint and the token it sent with its original
// request.
func TestCompleteBackchannelAuthenticationDispatchesPingNotification(t *testing.T) {
	h, _, notifier := newHarnessWithBackchannelPing(t)
	params := standardBackchannelParams(t)
	params["client_notification_token"] = jsonRaw(t, "notify-me-0123456789abcdef-123")
	requestObj := h.backchannelRequestObject(t, params)
	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	required, ok := action.(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}

	if notifier.callCount() != 1 {
		t.Fatalf("Notify call count = %d, want 1", notifier.callCount())
	}
	call := notifier.lastCall()
	if call.Endpoint.String() != testBackchannelClientNotificationEndpoint {
		t.Fatalf("Endpoint = %v, want %q", call.Endpoint, testBackchannelClientNotificationEndpoint)
	}
	if call.ClientNotificationToken.Reveal() != "notify-me-0123456789abcdef-123" {
		t.Fatalf("ClientNotificationToken = %q, want %q", call.ClientNotificationToken.Reveal(), "notify-me-0123456789abcdef-123")
	}
	if call.AuthReqID != required.AuthReqID.String() {
		t.Fatalf("AuthReqID = %q, want %q (CIBA §10.2 requires the notification body carry it)", call.AuthReqID, required.AuthReqID.String())
	}
}

// TestCompleteBackchannelAuthenticationDispatchesPingNotificationOnDenied
// confirms dispatch is unconditional on decision outcome — a client
// registered for ping delivery needs to know "go poll now" whether the
// end user approved or denied the request.
func TestCompleteBackchannelAuthenticationDispatchesPingNotificationOnDenied(t *testing.T) {
	h, _, notifier := newHarnessWithBackchannelPing(t)
	params := standardBackchannelParams(t)
	params["client_notification_token"] = jsonRaw(t, "notify-me-0123456789abcdef-456")
	requestObj := h.backchannelRequestObject(t, params)
	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	required, ok := action.(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}

	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Deny("user declined"),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}

	if notifier.callCount() != 1 {
		t.Fatalf("Notify call count = %d, want 1", notifier.callCount())
	}
	if notifier.lastCall().ClientNotificationToken.Reveal() != "notify-me-0123456789abcdef-456" {
		t.Fatalf("ClientNotificationToken = %q, want %q", notifier.lastCall().ClientNotificationToken.Reveal(), "notify-me-0123456789abcdef-456")
	}
}

// TestCompleteBackchannelAuthenticationIgnoresNotifierError confirms a
// failed ping dispatch never fails the decision itself — CIBA §10.3's
// backup-polling guarantee means the client is never left stuck even
// when this call fails outright.
func TestCompleteBackchannelAuthenticationIgnoresNotifierError(t *testing.T) {
	h, _, notifier := newHarnessWithBackchannelPing(t)
	notifier.err = fmt.Errorf("simulated network failure")
	params := standardBackchannelParams(t)
	params["client_notification_token"] = jsonRaw(t, "notify-me-0123456789abcdef-789")
	requestObj := h.backchannelRequestObject(t, params)
	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	required, ok := action.(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication returned an error even though only the notifier failed: %v", err)
	}
	if notifier.callCount() != 1 {
		t.Fatalf("Notify call count = %d, want 1", notifier.callCount())
	}
}

func TestBeginBackchannelAuthenticationAcceptsOrdinaryBindingMessage(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["binding_message"] = jsonRaw(t, "1234")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

// TestBeginBackchannelAuthenticationAcceptsNonLatinAndEmojiBindingMessage
// confirms the acceptability check is about length and
// control/line-separator/format characters only — ordinary punctuation, emoji,
// and non-Latin scripts are all legitimate human-readable content and
// must not be rejected just because they aren't ASCII.
func TestBeginBackchannelAuthenticationAcceptsNonLatinAndEmojiBindingMessage(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["binding_message"] = jsonRaw(t, "1234 \U0001F44D\U0001F3FF 品川")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	if _, ok := action.(server.BackchannelInteractionRequired); !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
}

// TestBeginBackchannelAuthenticationRejectsOverlongBindingMessage covers
// CIBA §13's invalid_binding_message: a binding_message far longer than
// any real display surface can show at a glance is rejected outright,
// rather than accepted and handed to an out-of-band consent UI that may
// not be able to render it faithfully.
func TestBeginBackchannelAuthenticationRejectsOverlongBindingMessage(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["binding_message"] = jsonRaw(t, strings.Repeat("a", 101))
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidBindingMessage {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidBindingMessage)
	}
}

func TestBeginBackchannelAuthenticationRejectsBindingMessageWithControlCharacter(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["binding_message"] = jsonRaw(t, "1234\n5678")
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidBindingMessage {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidBindingMessage)
	}
}

func TestBeginBackchannelAuthenticationRejectsNonStringBindingMessage(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["binding_message"] = jsonRaw(t, 1234)
	requestObj := h.backchannelRequestObject(t, params)

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorInvalidRequest {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidRequest)
	}
}

func TestBeginBackchannelAuthenticationRejectsWhenCIBADisabled(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true) // CIBA not configured

	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), "irrelevant")},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok {
		t.Fatalf("action = %T, want backchannelLocalError", action)
	}
	if localErr.Error.Code() != server.ErrorServerError {
		t.Fatalf("Code = %q, want %q", localErr.Error.Code(), server.ErrorServerError)
	}
}

// beginBackchannel is a small helper that drives BeginBackchannelAuthentication
// to a successful BackchannelInteractionRequired, for tests that need to
// go on to CompleteBackchannelAuthentication/ExchangeBackchannelAuthentication.
func beginBackchannel(t *testing.T, h harness, params map[string]json.RawMessage) server.BackchannelInteractionRequired {
	t.Helper()
	requestObj := h.backchannelRequestObject(t, params)
	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), requestObj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	required, ok := action.(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.BackchannelInteractionRequired", action)
	}
	return required
}

// TestBeginBackchannelAuthenticationRefusalIsItsError: the method
// returns the request to decide and a nil error, or, for a request it
// refuses, nothing to decide and the *server.Error to answer with, so
// an endpoint needs one error branch and no switch.
func TestBeginBackchannelAuthenticationRefusalIsItsError(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	begin := func(params map[string]json.RawMessage) (server.BackchannelInteractionRequired, error) {
		return h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
			HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, params))},
		})
	}
	required, err := begin(standardBackchannelParams(t))
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication = %v (%T), want no error", err, err)
	}
	if required.AuthReqID.String() == "" || required.Handle.String() == "" {
		t.Errorf("result = %+v, want an auth_req_id and a handle", required)
	}

	refused := standardBackchannelParams(t)
	delete(refused, "scope")
	required, err = begin(refused)
	var srvErr *server.Error
	if !errors.As(err, &srvErr) || srvErr.HTTPStatus() != 400 {
		t.Fatalf("BeginBackchannelAuthentication without a scope = %v, want a 400 *server.Error", err)
	}
	if required.AuthReqID.String() != "" || required.Handle.String() != "" {
		t.Errorf("a refused request returned %+v, want nothing to decide", required)
	}
	w := httptest.NewRecorder()
	server.WriteError(w, err)
	if w.Code != 400 || !strings.Contains(w.Body.String(), string(srvErr.Code())) {
		t.Errorf("WriteError wrote %d %s, want the refusal's 400 and code", w.Code, w.Body.String())
	}
}

func TestCIBAFullFlowApproved(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}

	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}

	result, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err != nil {
		t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
	}
	if result.AccessToken.Reveal() == "" {
		t.Fatalf("AccessToken is empty")
	}
	if !result.HasIDToken || result.IDToken.Reveal() == "" {
		t.Fatalf("expected an ID token since scope included openid")
	}

	// A second poll for the same auth_req_id must fail — tokens are
	// issued exactly once.
	_, err = h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("second ExchangeBackchannelAuthentication = nil error, want error")
	}
}

// TestCompleteBackchannelAuthenticationRejectsGrantedScopeExceedingRequested
// mirrors TestCompleteAuthorizationRejectsGrantedScopeExceedingRequested
// for the CIBA flow — the request only ever asks for "openid accounts"
// (standardBackchannelParams), so granting "offline_access" alongside
// them must be rejected the same way PAR already rejects it.
func TestCompleteBackchannelAuthenticationRejectsGrantedScopeExceedingRequested(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}

	err = h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts", "offline_access"}}),
	})
	if err == nil {
		t.Fatalf("CompleteBackchannelAuthentication = nil error, want error")
	}
	if serverErrorCode(t, err) != server.ErrorInvalidRequest {
		t.Fatalf("error code = %v, want %v", serverErrorCode(t, err), server.ErrorInvalidRequest)
	}
}

// TestCompleteBackchannelAuthenticationRejectsUnknownHandle covers the
// LookupBackchannelAuthentication failure path CompleteBackchannelAuthentication
// now consults unconditionally (for scope validation) before ever
// deciding anything — triggered here with a handle from an entirely
// different harness's own Backchannel store, standing in for a stale or
// otherwise-nonexistent handle a caller might present in production.
func TestCompleteBackchannelAuthenticationRejectsUnknownHandle(t *testing.T) {
	h1, _ := newHarnessWithBackchannel(t)
	h2, _ := newHarnessWithBackchannel(t)
	required := beginBackchannel(t, h1, standardBackchannelParams(t))

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h2.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}

	err = h2.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	})
	if err == nil {
		t.Fatalf("CompleteBackchannelAuthentication = nil error, want error (handle is unknown to this server's own Backchannel store)")
	}
	if serverErrorCode(t, err) != server.ErrorInvalidRequest {
		t.Fatalf("error code = %v, want %v", serverErrorCode(t, err), server.ErrorInvalidRequest)
	}
}

func TestCIBAFullFlowDenied(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))

	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Deny("user declined"),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}

	_, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeBackchannelAuthentication(denied) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorAccessDenied {
		t.Fatalf("error code = %q, want %q", code, server.ErrorAccessDenied)
	}
}

// TestCIBAFullFlowApprovedWithMTLSBinding is TestCIBAFullFlowApproved's
// SenderConstrainMTLS counterpart — the AS-side gap this test was
// specifically added to close: nothing previously exercised a CIBA
// token issued under mTLS sender-constraining at all (confirmed absent
// by grepping every server/*_test.go for SenderConstrainMTLS alongside
// Backchannel before adding this). Client *authentication* still uses
// h.clientAssertion(t) unchanged — only the token-exchange step's
// binding mechanism differs (PeerCertificate instead of DPoPProof).
func TestCIBAFullFlowApprovedWithMTLSBinding(t *testing.T) {
	h := newHarnessWithBackchannelMTLS(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))
	cert := selfSignedTestClientCert(t)

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}

	result, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		PeerCertificate: cert,
	})
	if err != nil {
		t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
	}
	if result.TokenType != "Bearer" {
		t.Fatalf("TokenType = %q, want %q (RFC 8705 §3)", result.TokenType, "Bearer")
	}

	parsedAT, err := token.ParseAccessToken(result.AccessToken.Reveal())
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	validatedAT, err := parsedAT.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer,
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	if validatedAT.X5TS256 != mtls.Thumbprint(cert) {
		t.Fatalf("access token X5TS256 = %q, want %q", validatedAT.X5TS256, mtls.Thumbprint(cert))
	}
	if validatedAT.JKT != "" {
		t.Fatalf("access token JKT = %q, want empty (mTLS-bound, not DPoP-bound)", validatedAT.JKT)
	}
}

// TestExchangeBackchannelAuthenticationMTLSRequiresPeerCertificate
// covers the negative counterpart: an mTLS-sender-constrained client
// polling the token endpoint with no client certificate presented must
// be rejected, mirroring TestExchangeAuthorizationCodeMTLSRequiresPeerCertificate
// (mtls_test.go) for the authorization-code flow.
func TestExchangeBackchannelAuthenticationMTLSRequiresPeerCertificate(t *testing.T) {
	h := newHarnessWithBackchannelMTLS(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))

	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}

	_, err = h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		// PeerCertificate intentionally omitted.
	})
	if err == nil {
		t.Fatalf("ExchangeBackchannelAuthentication(no peer certificate) = nil error, want error")
	}
}

func TestCompleteBackchannelAuthenticationIsSingleUse(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))

	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Deny(""),
	}); err != nil {
		t.Fatalf("first CompleteBackchannelAuthentication: %v", err)
	}
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Deny(""),
	}); err == nil {
		t.Fatalf("second CompleteBackchannelAuthentication = nil error, want error")
	}
}

func TestExchangeBackchannelAuthenticationBeforeDecisionIsPending(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	required := beginBackchannel(t, h, standardBackchannelParams(t))

	_, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeBackchannelAuthentication(pending) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorAuthorizationPending {
		t.Fatalf("error code = %q, want %q", code, server.ErrorAuthorizationPending)
	}
}

// TestExchangeBackchannelAuthenticationAcceptsTokenEndpointURLAsClientAssertionAudience
// confirms that under Config.CIBAEndpointURLAudiences a CIBA-registered
// client keeps CIBA Core 1.0 §7.1's widened audiences in the CIBA token
// request, even though RFC 10070 and FAPI 2.0 Final make it
// issuer-only otherwise: the OIDF FAPI-CIBA-ID1 suite signs every
// token-endpoint assertion (polling and refresh alike) with the token
// endpoint URL. Reaching authorization_pending proves client
// authentication succeeded.
func TestExchangeBackchannelAuthenticationAcceptsTokenEndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), withCIBAEndpointURLAudiences)
	required := beginBackchannel(t, h, standardBackchannelParams(t))
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testTokenEndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	_, err = h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", assertion),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorAuthorizationPending {
		t.Fatalf("error code = %q, want %q (client authentication should have succeeded)", code, server.ErrorAuthorizationPending)
	}
}

// TestExchangeBackchannelAuthenticationDescribesClientAssertionAudienceMismatch:
// under Config.CIBAEndpointURLAudiences, a CIBA client's aud mismatch
// names the endpoint URL as well as the issuer, since both are accepted
// there (CIBA Core 1.0 §7.1). Without it, the description names the
// issuer alone (TestCIBAEndpointURLAudiencesAtCIBATokenRequest).
func TestExchangeBackchannelAuthenticationDescribesClientAssertionAudienceMismatch(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), withCIBAEndpointURLAudiences)
	required := beginBackchannel(t, h, standardBackchannelParams(t))
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: "https://other.example",
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	_, err = h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", assertion),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
	const wantDescription = "client assertion aud must be the authorization server's issuer identifier or this endpoint's URL"
	if got := serverErrorDescription(t, err); got != wantDescription {
		t.Fatalf("error_description = %q, want %q", got, wantDescription)
	}
}

// TestExchangeAuthorizationCodeKeepsCIBAClientIssuerOnly: CIBA's widened
// audiences (Config.CIBAEndpointURLAudiences) are for the CIBA grant
// and its refresh. The authorization code grant is FAPI 2.0's, so a
// CIBA-registered client's assertion there must name the issuer (FAPI
// 2.0 Security Profile §5.3.2.1), with the widening on too. Client
// authentication runs before the code is looked up, so invalid_grant
// for the made-up code proves it succeeded.
func TestExchangeAuthorizationCodeKeepsCIBAClientIssuerOnly(t *testing.T) {
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), withCIBAEndpointURLAudiences)
	for aud, want := range map[string]server.ErrorCode{
		testTokenEndpoint: server.ErrorInvalidClient,
		testIssuer:        server.ErrorInvalidGrant,
	} {
		assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
			Signer: h.key, Algorithm: fapi.ES256,
			ClientID: testClientID.String(), Audience: aud,
			Now: h.now, Lifetime: 30 * time.Second,
		})
		if err != nil {
			t.Fatalf("CreateAssertion: %v", err)
		}
		_, err = h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
			HTTP: server.FormRequest{Parameters: []server.FormParameter{
				formParam("client_assertion", assertion),
				formParam("client_assertion_type", clientassertion.AssertionType),
				formParam("grant_type", "authorization_code"),
				formParam("code", "made-up-code"),
				formParam("redirect_uri", testRedirectURI),
				formParam("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
			}},
			DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
		})
		if code := serverErrorCode(t, err); code != want {
			t.Errorf("aud %s: error code = %q, want %q", aud, code, want)
		}
	}
}

func TestExchangeBackchannelAuthenticationRejectsUnknownAuthReqID(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)

	_, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", "never-issued"),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeBackchannelAuthentication(unknown auth_req_id) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidGrant {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidGrant)
	}
}

func TestExchangeBackchannelAuthenticationRejectsWrongGrantType(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)

	_, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", "authorization_code"),
			formParam("auth_req_id", "whatever"),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeBackchannelAuthentication(wrong grant_type) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorUnsupportedGrantType {
		t.Fatalf("error code = %q, want %q", code, server.ErrorUnsupportedGrantType)
	}
}

// TestExchangeBackchannelAuthenticationRejectsMultipleDPoPProofs mirrors
// TestExchangeAuthorizationCodeRejectsMultipleDPoPProofs (see its own
// doc comment) for this grant.
func TestExchangeBackchannelAuthenticationRejectsMultipleDPoPProofs(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	dpopKey := generateKey(t)

	_, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", "whatever"),
		}},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now), createDPoPProof(t, dpopKey, h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidDPoPProof {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidDPoPProof)
	}
}

func TestMetadataOmitsBackchannelAuthenticationWhenNotConfigured(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	md := h.server.Metadata(context.Background())

	if md.BackchannelAuthenticationEndpoint != nil {
		t.Fatalf("BackchannelAuthenticationEndpoint = %v, want nil", md.BackchannelAuthenticationEndpoint)
	}
	if len(md.BackchannelTokenDeliveryModesSupported) != 0 {
		t.Fatalf("BackchannelTokenDeliveryModesSupported = %v, want empty", md.BackchannelTokenDeliveryModesSupported)
	}
	for _, grantType := range md.GrantTypesSupported {
		if grantType == server.CIBAGrantType {
			t.Fatalf("GrantTypesSupported = %v, want no CIBA grant type", md.GrantTypesSupported)
		}
	}

	// The actual regression this guards: a plain (non-pointer) fapi.URL
	// field's "omitempty" json tag is silently inert (encoding/json
	// never treats a struct-kind field as empty), so this used to
	// marshal as "backchannel_authentication_endpoint":"" instead of
	// omitting the key entirely — confirmed live against the OIDF
	// conformance suite's own OpenID Federation "deployed entity" test,
	// whose CheckDiscEndpointAllEndpointsAreHttps module flags exactly
	// that as "backchannel_authentication_endpoint is not a valid URL".
	raw, err := json.Marshal(md)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if _, present := doc["backchannel_authentication_endpoint"]; present {
		t.Errorf("marshaled metadata contains %q, want the key omitted entirely: %s", "backchannel_authentication_endpoint", raw)
	}
}

func TestMetadataAdvertisesBackchannelAuthenticationWhenConfigured(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	md := h.server.Metadata(context.Background())

	if md.BackchannelAuthenticationEndpoint.String() != testBackchannelAuthenticationEndpoint {
		t.Fatalf("BackchannelAuthenticationEndpoint = %q, want %q", md.BackchannelAuthenticationEndpoint.String(), testBackchannelAuthenticationEndpoint)
	}
	if !containsString(md.BackchannelTokenDeliveryModesSupported, "poll") {
		t.Fatalf("BackchannelTokenDeliveryModesSupported = %v, want to contain poll", md.BackchannelTokenDeliveryModesSupported)
	}
	if !containsString(md.BackchannelAuthenticationRequestSigningAlgValuesSupported, "ES256") {
		t.Fatalf("BackchannelAuthenticationRequestSigningAlgValuesSupported = %v, want to contain ES256", md.BackchannelAuthenticationRequestSigningAlgValuesSupported)
	}
	found := false
	for _, grantType := range md.GrantTypesSupported {
		if grantType == server.CIBAGrantType {
			found = true
		}
	}
	if !found {
		t.Fatalf("GrantTypesSupported = %v, want to contain %q", md.GrantTypesSupported, server.CIBAGrantType)
	}
}

// TestBeginBackchannelAuthenticationRequiresStringHint: the one identity
// hint must be a non-empty JSON string. A number, an object, an array or
// "" would otherwise count as the hint but reach the application as no
// hint at all.
func TestBeginBackchannelAuthenticationRequiresStringHint(t *testing.T) {
	for name, hint := range map[string]map[string]json.RawMessage{
		"login_hint number":     {"login_hint": jsonRaw(t, 12345)},
		"login_hint object":     {"login_hint": jsonRaw(t, map[string]string{"sub": "victim"})},
		"login_hint empty":      {"login_hint": jsonRaw(t, "")},
		"id_token_hint array":   {"id_token_hint": jsonRaw(t, []string{"x"})},
		"login_hint_token null": {"login_hint_token": json.RawMessage("null")},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHarnessWithBackchannel(t)
			params := map[string]json.RawMessage{"scope": jsonRaw(t, "openid accounts")}
			for k, v := range hint {
				params[k] = v
			}
			action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
				HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, params))},
			})
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			localErr, ok := action.(backchannelLocalError)
			if !ok {
				t.Fatalf("action = %T, want backchannelLocalError", action)
			}
			if localErr.Error.Code() != server.ErrorInvalidRequest {
				t.Fatalf("Code = %q, want invalid_request", localErr.Error.Code())
			}
		})
	}

	t.Run("string hint reaches the application", func(t *testing.T) {
		h, _ := newHarnessWithBackchannel(t)
		required := beginBackchannel(t, h, standardBackchannelParams(t))
		if required.Interaction.Hints.LoginHint != "user-1" {
			t.Fatalf("Hints.LoginHint = %q, want user-1", required.Interaction.Hints.LoginHint)
		}
	})
}

// TestBeginBackchannelAuthenticationAcceptsDPoPProofForTheMTLSAlias: a
// client that calls the backchannel authentication endpoint's mTLS
// alias (RFC 8705 §5) names that URL in its DPoP proof's htu, which is
// accepted as at PAR and the token endpoint; any other URL isn't.
func TestBeginBackchannelAuthenticationAcceptsDPoPProofForTheMTLSAlias(t *testing.T) {
	const alias = "https://mtls.as.example/backchannel-authenticate"
	h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), func(cfg *server.Config) {
		u, err := fapi.ParseEndpointURL(alias)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MTLSEndpoints.BackchannelAuthentication = u
	})
	for htu, wantOK := range map[string]bool{alias: true, testBackchannelAuthenticationEndpoint: false, "https://other.example/backchannel-authenticate": false} {
		target, err := url.Parse(htu)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := dpop.CreateProof(dpop.ProofRequest{Signer: generateKey(t), Algorithm: fapi.ES256, Method: "POST", URL: target, Now: h.now})
		if err != nil {
			t.Fatal(err)
		}
		action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
			HTTP:       server.FormRequest{EndpointRoute: server.MTLSEndpointAlias, Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, standardBackchannelParams(t)))},
			DPoPProofs: []string{proof},
		})
		if err != nil {
			t.Fatalf("htu %q: BeginBackchannelAuthentication: %v", htu, err)
		}
		_, ok := action.(server.BackchannelInteractionRequired)
		if ok != wantOK {
			t.Errorf("htu %q: action = %T, want accepted %v", htu, action, wantOK)
		}
	}
}

// TestBeginBackchannelAuthenticationRefusesMalformedAuthorizationDetails:
// RFC 9396 §5 answers malformed authorization_details, or any on a
// server without RAR, with invalid_authorization_details.
func TestBeginBackchannelAuthenticationRefusesMalformedAuthorizationDetails(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	params := standardBackchannelParams(t)
	params["authorization_details"] = json.RawMessage(`{"type":"payment"}`)
	action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, params))},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	localErr, ok := action.(backchannelLocalError)
	if !ok || localErr.Error.Code() != server.ErrorInvalidAuthorizationDetails {
		t.Fatalf("action = %#v, want invalid_authorization_details", action)
	}
}
