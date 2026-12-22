package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// Races between calls of Server's own API on a server whose stores are
// all memstore's: concurrent exchanges of one authorization code, and a
// reuse of the code landing while the exchange that redeemed it issues;
// a grant revocation racing a refresh, and landing between the
// refresh's checks and its access token; two interactions of one
// request_uri, completed one after the other and concurrently; and
// concurrent pushes of one jti. memstore_ciba_race_test.go has a CIBA
// request's decisions racing its polls and a bulk denial, and an
// inbox's cap under concurrent requests. sqlstore's
// server_concurrency_test.go and server_ciba_race_test.go run the same
// races on SQLite and PostgreSQL.
//
// A test that pins an order holds one call at a store or key call of
// its own (raceHook) and runs the other there to completion, rather
// than sleeping; one that can only race runs memRaceIterations races
// and checks what must hold once every call has returned, whatever
// order the stores serialized them in, never how long anything took.

// memRaceCallers is how many calls a race below makes at once.
const memRaceCallers = 8

// memRaceIterations is how many races each racing test below runs.
const memRaceIterations = 10

// raceHookPoint is a store or key call a raceHook runs at.
type raceHookPoint int

const (
	// afterCodeRedeemed: GrantStore.RedeemAuthorizationCode redeemed
	// the code.
	afterCodeRedeemed raceHookPoint = iota + 1
	// afterAccessTokenRecorded: GrantStore.RecordIssuedAccessToken
	// recorded the exchange's access token against its code.
	afterAccessTokenRecorded
	// afterRefreshTokenStored: GrantStore.CreateRefreshToken stored the
	// refresh token.
	afterRefreshTokenStored
	// afterRefreshTokenRecorded: GrantStore.RecordIssuedRefreshToken
	// recorded the exchange's refresh token against its code.
	afterRefreshTokenRecorded
	// beforeAccessTokenSigned: the access token's signature is asked
	// of the key manager, every check on its grant passed.
	beforeAccessTokenSigned
	// beforeDenialRecorded: a denial is about to be recorded in the
	// backchannel store.
	beforeDenialRecorded
)

// raceHook runs another call to completion at a point of the call whose
// context carries it, the first time that call reaches the point.
type raceHook struct {
	at    raceHookPoint
	run   func()
	once  sync.Once
	fired atomic.Bool
}

type raceHookKey struct{}

// withRaceHook is ctx carrying a hook that runs run at at, and the hook,
// which reports whether it ran.
func withRaceHook(ctx context.Context, at raceHookPoint, run func()) (context.Context, *raceHook) {
	hook := &raceHook{at: at, run: run}
	return context.WithValue(ctx, raceHookKey{}, hook), hook
}

// fireRaceHook runs the hook ctx carries for at, if any, the first time.
// The call it runs has a context of its own, so it doesn't reach the
// hook again.
func fireRaceHook(ctx context.Context, at raceHookPoint) {
	if hook, ok := ctx.Value(raceHookKey{}).(*raceHook); ok && hook.at == at {
		hook.once.Do(func() {
			hook.fired.Store(true)
			hook.run()
		})
	}
}

// hookedGrants is a memstore GrantStore that fires its caller's
// raceHook after the calls an authorization code's issuance makes.
type hookedGrants struct{ *memstore.GrantStore }

func (g hookedGrants) RedeemAuthorizationCode(ctx context.Context, redemption storage.AuthorizationCodeRedemption) (storage.RedeemedAuthorizationCode, error) {
	redeemed, err := g.GrantStore.RedeemAuthorizationCode(ctx, redemption)
	if err == nil {
		fireRaceHook(ctx, afterCodeRedeemed)
	}
	return redeemed, err
}

func (g hookedGrants) RecordIssuedAccessToken(ctx context.Context, codeHash [32]byte, key string, expiresAt time.Time) error {
	err := g.GrantStore.RecordIssuedAccessToken(ctx, codeHash, key, expiresAt)
	fireRaceHook(ctx, afterAccessTokenRecorded)
	return err
}

func (g hookedGrants) CreateRefreshToken(ctx context.Context, token storage.NewRefreshToken) error {
	err := g.GrantStore.CreateRefreshToken(ctx, token)
	if err == nil {
		fireRaceHook(ctx, afterRefreshTokenStored)
	}
	return err
}

func (g hookedGrants) RecordIssuedRefreshToken(ctx context.Context, codeHash, refreshTokenHash [32]byte, expiresAt time.Time) error {
	err := g.GrantStore.RecordIssuedRefreshToken(ctx, codeHash, refreshTokenHash, expiresAt)
	fireRaceHook(ctx, afterRefreshTokenRecorded)
	return err
}

// hookedKeys is a key manager that fires its caller's raceHook before
// signing an access token.
type hookedKeys struct{ *fakeKeyManager }

func (k hookedKeys) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	if req.Purpose == keys.AccessTokenSigning {
		fireRaceHook(ctx, beforeAccessTokenSigned)
	}
	return k.fakeKeyManager.Sign(ctx, req)
}

// hookedBackchannel is a memstore backchannel store that fires its
// caller's raceHook before recording a denial.
type hookedBackchannel struct {
	*memstore.BackchannelAuthenticationStore
}

func (b hookedBackchannel) DecideBackchannelAuthentication(ctx context.Context, decision storage.DecideBackchannelAuthentication) (storage.DecidedBackchannelAuthentication, error) {
	if decision.Status == storage.BackchannelAuthenticationDenied {
		fireRaceHook(ctx, beforeDenialRecorded)
	}
	return b.BackchannelAuthenticationStore.DecideBackchannelAuthentication(ctx, decision)
}

// countingTransactions is a memstore TransactionStore counting the
// pushed requests it stores.
type countingTransactions struct {
	*memstore.TransactionStore
	pushes *atomic.Int32
}

func (s countingTransactions) CreatePAR(ctx context.Context, record storage.NewPARRecord) error {
	s.pushes.Add(1)
	return s.TransactionStore.CreatePAR(ctx, record)
}

// memRaceConfig is how newMemRace builds its server.
type memRaceConfig struct {
	// ping registers testClientID for CIBA ping delivery.
	ping bool
	// noRevocation declines revocation (server.NoRevocation): only the
	// grant registry's revocation of a refresh token ends a grant.
	noRevocation bool
	// pendingCap is the cap on an end user's pending CIBA requests, in
	// all and from testClientID; zero leaves the defaults.
	pendingCap int
}

// memRace is a server whose stores are all memstore's, wrapped to fire
// a call's raceHook (hookedGrants, hookedKeys, hookedBackchannel), its
// client testClientID (private_key_jwt, DPoP-bound, and a CIBA client
// filing requests for user-1 in a memstore inbox), and a resource
// server reading the server's revocation store.
type memRace struct {
	t        *testing.T
	h        harness
	clock    *settableClock
	dpopKey  *ecdsa.PrivateKey
	ping     bool
	pushes   atomic.Int32
	notifier *fakeBackchannelNotifier
	verifier *resource.Verifier
}

func newMemRace(t *testing.T, rc memRaceConfig) *memRace {
	t.Helper()
	now := time.Now()
	r := &memRace{t: t, clock: &settableClock{now: now}, dpopKey: generateKey(t), ping: rc.ping, notifier: &fakeBackchannelNotifier{}}
	key, serverKey := generateKey(t), generateKey(t)
	cfg := memRaceServerConfig(t, rc)
	clientConfig := storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
	}
	if rc.ping {
		endpoint, err := fapi.ParseEndpointURL(testBackchannelClientNotificationEndpoint)
		if err != nil {
			t.Fatal(err)
		}
		clientConfig.BackchannelTokenDeliveryMode = storage.BackchannelTokenDeliveryModePing
		clientConfig.BackchannelClientNotificationEndpoint = endpoint
	}
	client, err := storage.NewRegisteredClient(clientConfig)
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	revocation := memstore.NewRevocationStore()
	serverKeys := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	audit := &fakeAuditSink{}
	deps := server.Dependencies{
		Clients:       memstore.NewClientRepository([]storage.RegisteredClient{client}),
		Transactions:  countingTransactions{memstore.NewTransactionStore(), &r.pushes},
		Grants:        hookedGrants{memstore.NewGrantStore()},
		GrantRegistry: memstore.NewGrantRegistry(),
		Replay:        memstore.NewReplayStore(),
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   hookedKeys{serverKeys},
		AccessTokens:           server.JWTAccessTokens{Keys: hookedKeys{serverKeys}, Algorithm: fapi.ES256},
		Revocation:             revocation,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  audit,
		Clock:                  r.clock,
		Random:                 rand.Reader,
		Backchannel:            hookedBackchannel{memstore.NewBackchannelAuthenticationStore()},
		BackchannelNotifier:    r.notifier,
		BackchannelSubjects:    hintSubjects{known: map[string]bool{"user-1": true}},
		BackchannelInbox:       memstore.NewBackchannelInbox(),
	}
	if rc.noRevocation {
		deps.Revocation = server.NoRevocation{}
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	r.h = harness{server: srv, key: key, serverKey: serverKey, audit: audit, now: now, cfg: cfg, deps: deps}
	r.verifier = memRaceVerifier(t, cfg, serverKeys, revocation, r.clock)
	return r
}

// memRaceServerConfig is newMemRace's server configuration: the
// backchannel harness's, with a revocation endpoint and rc's caps.
func memRaceServerConfig(t *testing.T, rc memRaceConfig) server.Config {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	endpoints := testEndpoints(t)
	if endpoints.BackchannelAuthentication, err = fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint); err != nil {
		t.Fatal(err)
	}
	if endpoints.Revocation, err = fapi.ParseEndpointURL(testRevocationEndpoint); err != nil {
		t.Fatal(err)
	}
	return server.Config{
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
			PushedRequestLifetime:                                90 * time.Second,
			MaxClientAssertionLifetime:                           time.Minute,
			MaxRequestObjectLifetime:                             time.Minute,
			InteractionLifetime:                                  5 * time.Minute,
			AuthorizationCodeLifetime:                            time.Minute,
			JARMResponseLifetime:                                 time.Minute,
			AccessTokenLifetime:                                  5 * time.Minute,
			IDTokenLifetime:                                      5 * time.Minute,
			MaxIDTokenClaimsBytes:                                4096,
			MaxAccessTokenClaimsBytes:                            6144,
			RefreshTokenLifetime:                                 5 * time.Minute,
			MaxDPoPProofAge:                                      time.Minute,
			MaxClockSkew:                                         5 * time.Second,
			BackchannelAuthenticationRequestLifetime:             2 * time.Minute,
			MaxBackchannelAuthenticationRequestLifetime:          time.Minute,
			BackchannelAuthenticationPollInterval:                time.Second,
			MaxPendingBackchannelAuthenticationRequests:          rc.pendingCap,
			MaxPendingBackchannelAuthenticationRequestsPerClient: rc.pendingCap,
		},
		Assurance: server.AssuranceDevelopment,
	}
}

// memRaceVerifier is a resource server accepting the server's JWT access
// tokens while revocation, the server's revocation store, doesn't list
// them.
func memRaceVerifier(t *testing.T, cfg server.Config, serverKeys keys.KeyManager, revocation *memstore.RevocationStore, clock server.Clock) *resource.Verifier {
	t.Helper()
	issuerKeys, err := keys.NewLocalIssuerKeys(cfg.Issuer, serverKeys)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := resource.NewJWTAccessTokens(issuerKeys, cfg.Issuer, testIssuer, fapi.ES256, 10*time.Minute, 4)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := resource.NewVerifier(resource.Config{
		Limits:       resource.Limits{MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second},
		Assurance:    resource.AssuranceDevelopment,
		ResourceURLs: testResourceServerURLs(t),
	}, resource.Dependencies{
		AccessTokens: jwt, Replay: memstore.NewReplayStore(), Revocation: revocation, Clock: clock,
	})
	if err != nil {
		t.Fatalf("resource.NewVerifier: %v", err)
	}
	return verifier
}

// advance moves r's clock, and the time its client's assertions, request
// objects and DPoP proofs are issued at, on by d.
func (r *memRace) advance(d time.Duration) {
	r.clock.set(r.clock.Now().Add(d))
	r.h.now = r.clock.Now()
}

// user is user-1, the end user of every grant below.
func (r *memRace) user() server.SubjectID {
	r.t.Helper()
	return mustSubjectID(r.t, "user-1")
}

// authenticated is user-1, authenticated now by r's clock.
func (r *memRace) authenticated() (server.AuthenticatedSubject, server.AuthenticationContext) {
	r.t.Helper()
	subject, err := server.NewAuthenticatedSubject(r.user())
	if err != nil {
		r.t.Fatal(err)
	}
	authn, err := server.NewAuthenticationContext(r.clock.Now(), "acr-1", []string{"pwd"})
	if err != nil {
		r.t.Fatal(err)
	}
	return subject, authn
}

// approval is user-1's approval of "openid accounts offline_access",
// with grantID.
func (r *memRace) approval(grantID string) server.InteractionResult {
	r.t.Helper()
	subject, authn := r.authenticated()
	return server.Authorize(subject, authn, server.GrantedAuthorization{Scope: []string{"openid", "accounts", "offline_access"}, GrantID: grantID})
}

// push pushes an authorization request for "openid accounts
// offline_access", returning its request_uri.
func (r *memRace) push() string {
	r.t.Helper()
	pushed, err := r.h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", r.h.clientAssertion(r.t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("response_type", "code"),
			formParam("redirect_uri", testRedirectURI),
			formParam("scope", "openid accounts offline_access"),
			formParam("code_challenge", testCodeChallenge),
			formParam("code_challenge_method", "S256"),
		}},
	})
	if err != nil {
		r.t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	return pushed.RequestURI.String()
}

// begin begins an interaction for requestURI.
func (r *memRace) begin(requestURI string) (server.AuthorizationAction, error) {
	return r.h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{RequestURI: requestURI, ClientID: testClientID})
}

// interaction begins an interaction for requestURI, which must begin.
func (r *memRace) interaction(requestURI string) server.InteractionRequired {
	r.t.Helper()
	action, err := r.begin(requestURI)
	if err != nil {
		r.t.Fatalf("BeginAuthorization: %v", err)
	}
	required, ok := action.(server.InteractionRequired)
	if !ok {
		r.t.Fatalf("BeginAuthorization = %T, want server.InteractionRequired", action)
	}
	return required
}

// complete completes the interaction handle with result.
func (r *memRace) complete(handle server.InteractionHandle, result server.InteractionResult) (server.AuthorizationResult, error) {
	return r.h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{Handle: handle, Result: result})
}

// codeOf is the authorization code result redirects with, or "".
func codeOf(result server.AuthorizationResult) string {
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		return ""
	}
	destination := redirect.Destination().URL()
	return destination.Query().Get("code")
}

// code is a new authorization code for "openid accounts
// offline_access", approved by user-1 with grantID.
func (r *memRace) code(grantID string) string {
	r.t.Helper()
	result, err := r.complete(r.interaction(r.push()).Handle, r.approval(grantID))
	if err != nil {
		r.t.Fatalf("CompleteAuthorization: %v", err)
	}
	code := codeOf(result)
	if code == "" {
		r.t.Fatalf("CompleteAuthorization = %+v, want a redirect with a code", result)
	}
	return code
}

// exchangeRequest is the client's exchange of code, made ahead of time so
// a goroutine can send it.
func (r *memRace) exchangeRequest(code string) server.AuthorizationCodeExchangeRequest {
	r.t.Helper()
	return server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(r.h.clientAssertion(r.t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(r.t, r.dpopKey, r.h.now)},
	}
}

// refreshRequest is the client's refresh with refreshToken, made ahead of
// time.
func (r *memRace) refreshRequest(refreshToken string) server.RefreshTokenRequest {
	r.t.Helper()
	return server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(r.h.clientAssertion(r.t), refreshToken, "")},
		DPoPProofs: []string{createDPoPProof(r.t, r.dpopKey, r.h.now)},
	}
}

// refresh is the client's refresh with refreshToken.
func (r *memRace) refresh(refreshToken string) error {
	r.t.Helper()
	_, err := r.h.server.RefreshAccessToken(context.Background(), r.refreshRequest(refreshToken))
	return err
}

// tokens exchanges a new code, approved with grantID, which must issue a
// refresh token.
func (r *memRace) tokens(grantID string) server.TokenResult {
	r.t.Helper()
	issued, err := r.h.server.ExchangeAuthorizationCode(context.Background(), r.exchangeRequest(r.code(grantID)))
	if err != nil {
		r.t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if !issued.HasRefreshToken {
		r.t.Fatal("the code exchange issued no refresh token")
	}
	return issued
}

// verify presents accessToken to r's resource server.
func (r *memRace) verify(accessToken string) error {
	r.t.Helper()
	return verifyWithDPoP(r.t, r.verifier, r.dpopKey, accessToken, r.h.now)
}

// wantAccessTokenRefused fails r's test unless the resource server
// refuses accessToken as invalid_token.
func (r *memRace) wantAccessTokenRefused(what, accessToken string) {
	r.t.Helper()
	var rerr *resource.Error
	if err := r.verify(accessToken); !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidToken {
		r.t.Errorf("%s: the resource server answered %v, want invalid_token", what, err)
	}
}

// wantRefreshTokenRefused fails r's test unless a refresh with
// refreshToken is invalid_grant.
func (r *memRace) wantRefreshTokenRefused(what, refreshToken string) {
	r.t.Helper()
	if err := r.refresh(refreshToken); !isInvalidGrant(err) {
		r.t.Errorf("%s: a refresh with the refresh token = %v, want invalid_grant", what, err)
	}
}

// wantNoGrants fails r's test unless user-1 has no grant listed.
func (r *memRace) wantNoGrants(what string) {
	r.t.Helper()
	if left := listGrants(r.t, r.h, "user-1"); len(left) != 0 {
		r.t.Errorf("%s: ListGrants = %d grants, want none", what, len(left))
	}
}

// isInvalidGrant reports whether err is the server's invalid_grant.
func isInvalidGrant(err error) bool {
	return raceErrorCode(err) == server.ErrorInvalidGrant
}

// raceErrorCode is err's server error code, or "" for another error or
// none.
func raceErrorCode(err error) server.ErrorCode {
	var e *server.Error
	if errors.As(err, &e) {
		return e.Code()
	}
	return ""
}

// oneIf is 1 if yes, else 0.
func oneIf(yes bool) int {
	if yes {
		return 1
	}
	return 0
}

// concurrently runs call n times at once, returning their errors.
func concurrently(n int, call func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// --- Two interactions of one request_uri, one after the other ----------

// TestCompletingAnInteractionAfterAnotherOfItsRequestURICompleted: two
// interactions begun for one request_uri, completed one after the other
// through CompleteAuthorization on memstore, in either order: the first
// completion issues the one authorization code, and the second, an
// approval or a denial, is an AuthorizationLocalError (invalid_request),
// never a redirect, so the client gets one response to its request. The
// code still exchanges, and the request_uri begins nothing more.
func TestCompletingAnInteractionAfterAnotherOfItsRequestURICompleted(t *testing.T) {
	seconds := map[string]func(*memRace) server.InteractionResult{
		"approval": func(r *memRace) server.InteractionResult { return r.approval("") },
		"denial":   func(*memRace) server.InteractionResult { return server.Deny("the user declined") },
	}
	for name, second := range seconds {
		for _, laterFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/later handle first %v", name, laterFirst), func(t *testing.T) { testSecondCompletionRefused(t, second, laterFirst) })
		}
	}
}

// testSecondCompletionRefused begins two interactions of one request_uri
// and completes both, the later-begun one first if laterFirst: the first
// by an approval, the second by the result second returns.
func testSecondCompletionRefused(t *testing.T, second func(*memRace) server.InteractionResult, laterFirst bool) {
	r := newMemRace(t, memRaceConfig{})
	requestURI := r.push()
	handles := []server.InteractionHandle{r.interaction(requestURI).Handle, r.interaction(requestURI).Handle}
	if laterFirst {
		handles[0], handles[1] = handles[1], handles[0]
	}
	first, err := r.complete(handles[0], r.approval(""))
	if err != nil {
		t.Fatalf("the first CompleteAuthorization: %v", err)
	}
	code := codeOf(first)
	if code == "" {
		t.Fatalf("the first CompleteAuthorization = %+v, want a redirect with a code", first)
	}
	result, err := r.complete(handles[1], second(r))
	if err != nil {
		t.Fatalf("the second CompleteAuthorization: %v", err)
	}
	local, ok := result.(server.AuthorizationLocalError)
	if !ok {
		t.Fatalf("the second CompleteAuthorization = %+v, want an AuthorizationLocalError", result)
	}
	if local.Error.Code() != server.ErrorInvalidRequest {
		t.Errorf("the second CompleteAuthorization's error = %s, want invalid_request", local.Error.Code())
	}
	if _, err := r.h.server.ExchangeAuthorizationCode(context.Background(), r.exchangeRequest(code)); err != nil {
		t.Errorf("exchange of the first completion's code: %v", err)
	}
	action, err := r.begin(requestURI)
	if refused, ok := action.(server.LocalErrorResponse); err != nil || !ok || refused.Error.Code() != server.ErrorInvalidRequestURI {
		t.Errorf("BeginAuthorization after a completion = %+v, %v, want invalid_request_uri", action, err)
	}
}

// --- Concurrent begins and completions of one request_uri --------------

// memInteractionsPerRequestURI is how many interactions BeginAuthorization
// lets one request_uri begin (server's maxInteractionsPerRequestURI).
const memInteractionsPerRequestURI = 8

// Concurrent BeginAuthorization calls for one request_uri on memstore
// begin exactly memInteractionsPerRequestURI interactions, refusing the
// rest with invalid_request_uri; concurrent completions of those
// interactions, each handle twice and racing further begins, issue
// exactly one authorization code, which exchanges, and every other
// completion is a local error; afterwards the request_uri begins
// nothing.
func TestConcurrentInteractionsOfOneRequestURIOnMemstore(t *testing.T) {
	r := newMemRace(t, memRaceConfig{})
	for range memRaceIterations {
		r.raceInteractions()
	}
}

// memInteractions are what a race of begins and completions of one
// request_uri's interactions returned.
type memInteractions struct {
	mu                   sync.Mutex
	handles              []server.InteractionHandle
	refused, localErrors int
	codes                []string
	unexpected           []string
}

func (o *memInteractions) add(f func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	f()
}

// raceInteractions runs one race of begins, then of completions and
// begins, of one request_uri, and checks what they returned.
func (r *memRace) raceInteractions() {
	r.t.Helper()
	requestURI := r.push()
	var out memInteractions
	r.concurrentBegins(&out, requestURI, 2*memInteractionsPerRequestURI)
	for _, problem := range out.unexpected {
		r.t.Error(problem)
	}
	if len(out.handles) != memInteractionsPerRequestURI || out.refused != memInteractionsPerRequestURI {
		r.t.Fatalf("%d concurrent begins of one request_uri: %d began and %d refused, want %d and %d",
			2*memInteractionsPerRequestURI, len(out.handles), out.refused, memInteractionsPerRequestURI, memInteractionsPerRequestURI)
	}
	handles := append(out.handles, out.handles...)
	approval := r.approval("")
	out = memInteractions{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, handle := range handles {
		wg.Go(func() {
			<-start
			r.completeInto(&out, handle, approval)
		})
	}
	wg.Go(func() {
		<-start
		r.concurrentBegins(&out, requestURI, memRaceCallers)
	})
	close(start)
	wg.Wait()
	for _, problem := range out.unexpected {
		r.t.Error(problem)
	}
	if len(out.codes) != 1 || out.localErrors != len(handles)-1 || len(out.handles) != 0 {
		r.t.Fatalf("%d concurrent completions of one request_uri's interactions: %d codes, %d local errors, %d more begun; want 1, %d, 0",
			len(handles), len(out.codes), out.localErrors, len(out.handles), len(handles)-1)
	}
	if _, err := r.h.server.ExchangeAuthorizationCode(context.Background(), r.exchangeRequest(out.codes[0])); err != nil {
		r.t.Errorf("exchange of the one code the completions issued: %v", err)
	}
	out = memInteractions{}
	r.concurrentBegins(&out, requestURI, 1)
	if len(out.handles) != 0 {
		r.t.Error("the request_uri began an interaction after one completed")
	}
}

// concurrentBegins runs n BeginAuthorization calls for requestURI at
// once, adding what they returned to out.
func (r *memRace) concurrentBegins(out *memInteractions, requestURI string, n int) {
	concurrently(n, func(int) error {
		action, err := r.begin(requestURI)
		out.add(func() {
			switch a := action.(type) {
			case server.InteractionRequired:
				out.handles = append(out.handles, a.Handle)
			case server.LocalErrorResponse:
				if a.Error.Code() == server.ErrorInvalidRequestURI {
					out.refused++
					return
				}
				out.unexpected = append(out.unexpected, fmt.Sprintf("a concurrent BeginAuthorization refused with %s", a.Error.Code()))
			default:
				out.unexpected = append(out.unexpected, fmt.Sprintf("a concurrent BeginAuthorization = %T, %v", action, err))
			}
		})
		return nil
	})
}

// completeInto completes handle with result, adding what it returned to
// out: a code, or a local error, never an error redirect.
func (r *memRace) completeInto(out *memInteractions, handle server.InteractionHandle, result server.InteractionResult) {
	completed, err := r.complete(handle, result)
	out.add(func() {
		local, isLocal := completed.(server.AuthorizationLocalError)
		switch {
		case codeOf(completed) != "":
			out.codes = append(out.codes, codeOf(completed))
		case isLocal && local.Error.Code() == server.ErrorInvalidRequest:
			out.localErrors++
		default:
			out.unexpected = append(out.unexpected, fmt.Sprintf("a concurrent CompleteAuthorization = %+v, %v, want a code or invalid_request", completed, err))
		}
	})
}

// --- Concurrent pushes of one jti ---------------------------------------

// Concurrent pushed authorization requests sharing one jti, on memstore's
// replay store: exactly one is accepted, and stored, and the others are
// refused as a replay before anything is stored, whether the jti is the
// request object's (invalid_request_object) or the client assertion's
// (invalid_client). The one accepted begins an interaction.
func TestConcurrentPushesOfOneJTI(t *testing.T) {
	pushes := map[string]struct {
		lost    server.ErrorCode
		request func(r *memRace, requestObject, assertion string) server.PushAuthorizationRequest
	}{
		"request object": {server.ErrorInvalidRequestObject, func(r *memRace, requestObject, _ string) server.PushAuthorizationRequest {
			return jarPush(r.h.clientAssertion(r.t), requestObject)
		}},
		"client assertion": {server.ErrorInvalidClient, func(r *memRace, _, assertion string) server.PushAuthorizationRequest {
			return jarPush(assertion, r.h.requestObject(r.t, standardAuthParams(r.t)))
		}},
	}
	for name, push := range pushes {
		t.Run(name, func(t *testing.T) {
			r := newMemRace(t, memRaceConfig{})
			for range memRaceIterations {
				requestObject, assertion := r.h.requestObject(t, standardAuthParams(t)), r.h.clientAssertion(t)
				requests := make([]server.PushAuthorizationRequest, memRaceCallers)
				for i := range requests {
					requests[i] = push.request(r, requestObject, assertion)
				}
				before := r.pushes.Load()
				results := make([]server.PushAuthorizationResult, memRaceCallers)
				errs := concurrently(memRaceCallers, func(i int) error {
					var err error
					results[i], err = r.h.server.PushAuthorizationRequest(context.Background(), requests[i])
					return err
				})
				r.checkPushes(results, errs, push.lost, r.pushes.Load()-before)
			}
		})
	}
}

// jarPush is a pushed authorization request carrying requestObject,
// authenticated by assertion.
func jarPush(assertion, requestObject string) server.PushAuthorizationRequest {
	return server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: []server.FormParameter{
		formParam("client_assertion", assertion),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("request", requestObject),
	}}}
}

// checkPushes checks a race of pushes sharing a jti: one accepted, the
// others lost, and stored pushed requests stored.
func (r *memRace) checkPushes(results []server.PushAuthorizationResult, errs []error, lost server.ErrorCode, stored int32) {
	r.t.Helper()
	accepted := -1
	for i, err := range errs {
		switch {
		case err == nil && accepted < 0:
			accepted = i
		case err == nil:
			r.t.Errorf("two concurrent pushes sharing a jti were accepted")
		case raceErrorCode(err) != lost:
			r.t.Errorf("a concurrent push sharing a jti = %v, want %s", err, lost)
		}
	}
	if accepted < 0 {
		r.t.Fatalf("none of %d concurrent pushes sharing a jti was accepted: %v", len(errs), errs)
	}
	if stored != 1 {
		r.t.Errorf("%d concurrent pushes sharing a jti stored %d pushed requests, want 1", len(errs), stored)
	}
	r.interaction(results[accepted].RequestURI.String())
}

// --- Concurrent exchanges of one authorization code ---------------------

// Concurrent exchanges of one authorization code on memstore: at most
// one issues tokens, every other is invalid_grant, and the others'
// reuse of the code revokes what the one issued (RFC 6749 §4.1.2): its
// access token at the resource server and its refresh token at the
// server. Unraced, the tokens of one exchange are good until a reuse,
// so a refusal after a race is the race's doing.
func TestConcurrentExchangesOfOneCodeOnMemstore(t *testing.T) {
	r := newMemRace(t, memRaceConfig{})
	r.checkUnracedExchange()
	won := 0
	for range memRaceIterations {
		code := r.code("")
		requests := make([]server.AuthorizationCodeExchangeRequest, memRaceCallers)
		for i := range requests {
			requests[i] = r.exchangeRequest(code)
		}
		results := make([]server.TokenResult, memRaceCallers)
		errs := concurrently(memRaceCallers, func(i int) error {
			var err error
			results[i], err = r.h.server.ExchangeAuthorizationCode(context.Background(), requests[i])
			return err
		})
		won += r.checkExchanges(results, errs)
	}
	t.Logf("%d races: %d exchanges issued tokens", memRaceIterations, won)
}

// checkUnracedExchange checks the tokens of a code exchanged once are
// good, and that a later reuse of the code, unraced, revokes them.
func (r *memRace) checkUnracedExchange() {
	r.t.Helper()
	code := r.code("")
	issued, err := r.h.server.ExchangeAuthorizationCode(context.Background(), r.exchangeRequest(code))
	if err != nil {
		r.t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if err := r.verify(issued.AccessToken.Reveal()); err != nil {
		r.t.Fatalf("the resource server refused an unraced exchange's access token: %v", err)
	}
	if err := r.refresh(issued.RefreshToken.Reveal()); err != nil {
		r.t.Fatalf("refresh with an unraced exchange's refresh token: %v", err)
	}
	if _, err := r.h.server.ExchangeAuthorizationCode(context.Background(), r.exchangeRequest(code)); !isInvalidGrant(err) {
		r.t.Fatalf("an unraced reuse of the code = %v, want invalid_grant", err)
	}
	r.wantAccessTokenRefused("an unraced exchange's access token after the code's reuse", issued.AccessToken.Reveal())
	r.wantRefreshTokenRefused("an unraced exchange's refresh token after the code's reuse", issued.RefreshToken.Reveal())
}

// checkExchanges checks a race of exchanges of one code, returning how
// many issued tokens.
func (r *memRace) checkExchanges(results []server.TokenResult, errs []error) int {
	r.t.Helper()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
			r.wantAccessTokenRefused("the winning exchange's access token after the code's reuse", results[i].AccessToken.Reveal())
			r.wantRefreshTokenRefused("the winning exchange's refresh token after the code's reuse", results[i].RefreshToken.Reveal())
		case !isInvalidGrant(err):
			r.t.Errorf("a concurrent exchange of one code = %v, want invalid_grant", err)
		}
	}
	if won > 1 {
		r.t.Errorf("%d of %d concurrent exchanges of one code issued tokens, want at most 1", won, len(errs))
	}
	r.wantNoGrants("after concurrent exchanges of one code")
	return won
}

// A reuse of an authorization code landing at each point of the
// issuance of the exchange that redeemed it, on memstore: the reuse is
// invalid_grant, and the exchange is refused (invalid_grant, the grant
// revoked) or, once its refresh token is recorded against the code, issues
// tokens the reuse has already revoked: whichever, nothing it issued is
// good, and its grant isn't listed.
func TestCodeReuseLandingDuringTheExchangeThatRedeemedIt(t *testing.T) {
	points := []struct {
		name    string
		at      raceHookPoint
		refused bool
	}{
		{"once the code is redeemed", afterCodeRedeemed, true},
		{"once the access token is recorded", afterAccessTokenRecorded, true},
		{"once the refresh token is stored", afterRefreshTokenStored, true},
		{"once the refresh token is recorded", afterRefreshTokenRecorded, false},
	}
	for _, point := range points {
		t.Run(point.name, func(t *testing.T) {
			r := newMemRace(t, memRaceConfig{})
			code := r.code("")
			winner, reuse := r.exchangeRequest(code), r.exchangeRequest(code)
			var reuseErr error
			ctx, hook := withRaceHook(context.Background(), point.at, func() {
				_, reuseErr = r.h.server.ExchangeAuthorizationCode(context.Background(), reuse)
			})
			issued, err := r.h.server.ExchangeAuthorizationCode(ctx, winner)
			if !hook.fired.Load() {
				t.Fatalf("the exchange (%v) never reached the point the reuse lands at", err)
			}
			if !isInvalidGrant(reuseErr) {
				t.Errorf("the reuse = %v, want invalid_grant", reuseErr)
			}
			switch {
			case point.refused && (!isInvalidGrant(err) || serverErrorDescription(t, err) != "the grant has been revoked"):
				t.Errorf("the exchange = %v, want invalid_grant: the grant has been revoked", err)
			case !point.refused && err != nil:
				t.Errorf("the exchange = %v, want its tokens issued", err)
			case err == nil:
				r.wantAccessTokenRefused("the exchange's access token", issued.AccessToken.Reveal())
				r.wantRefreshTokenRefused("the exchange's refresh token", issued.RefreshToken.Reveal())
			}
			r.wantNoGrants("after the reuse")
		})
	}
}

// --- A grant revocation and a refresh ------------------------------------

// memRevocation revokes the grant of r's client's refresh token
// refreshToken, approved with grantID, returning the revocation's
// failure. It's made ahead of time, so a goroutine or a raceHook can
// run it.
type memRevocation func(r *memRace, grantID, refreshToken string) func() error

// memRevocations are the ways a grant is revoked: by the application,
// by its grant ID, by its end user's or one listed grant; and by the
// client, revoking its refresh token (RFC 7009).
var memRevocations = map[string]memRevocation{
	"RevokeGrant": func(r *memRace, grantID, _ string) func() error {
		return func() error { return r.h.server.RevokeGrant(context.Background(), grantID) }
	},
	"RevokeSubjectGrants": func(r *memRace, _, _ string) func() error {
		user := r.user()
		return func() error {
			n, err := r.h.server.RevokeSubjectGrants(context.Background(), user)
			if err == nil && n != 1 {
				return fmt.Errorf("revoked %d grants, want 1", n)
			}
			return err
		}
	},
	"RevokeListedGrant": func(r *memRace, _, _ string) func() error {
		user := r.user()
		return func() error {
			grants, err := r.h.server.ListGrants(context.Background(), user)
			if err != nil {
				return err
			}
			if len(grants) != 1 {
				return fmt.Errorf("ListGrants = %d grants, want 1", len(grants))
			}
			return r.h.server.RevokeListedGrant(context.Background(), user, grants[0].ID)
		}
	},
	"RevokeToken": func(r *memRace, _, refreshToken string) func() error {
		req := server.TokenRevocationRequest{HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", r.h.clientAssertion(r.t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("token", refreshToken),
		}}}
		return func() error {
			result, err := r.h.server.RevokeToken(context.Background(), req)
			if err == nil && !result.Revoked {
				return errors.New("RevokeToken revoked no refresh token")
			}
			return err
		}
	},
}

// revocationModes are how a grant can be revoked: with a revocation
// store, which ends the grant's access tokens too, or by the grant
// registry alone (server.NoRevocation), which ends its refresh token,
// leaving an access token good until it expires, by design. RevokeGrant
// needs a revocation store.
var revocationModes = map[string]memRaceConfig{
	"Revocation":   {},
	"RegistryOnly": {noRevocation: true},
}

// forEachRevocation runs test for each revocation in each mode it works
// in, with the grant ID a grant must have for it.
func forEachRevocation(t *testing.T, test func(t *testing.T, rc memRaceConfig, revoke memRevocation, grantID string)) {
	for mode, rc := range revocationModes {
		for name, revoke := range memRevocations {
			if rc.noRevocation && name == "RevokeGrant" {
				continue
			}
			grantID := "grant-1"
			if rc.noRevocation {
				grantID = ""
			}
			t.Run(mode+"/"+name, func(t *testing.T) { test(t, rc, revoke, grantID) })
		}
	}
}

// A revocation of a grant completing between a refresh's checks of the
// grant and the signing of the access token it issues, on memstore: the
// revocation succeeds, and the refresh is refused or issues an access
// token, which, with a revocation store, the resource server refuses,
// as it carries the revoked grant's IDs (registry only, it's good until
// it expires, by design: see revocationModes). Either way the refresh
// token is refused from then on, and the grant isn't listed.
func TestRevocationBetweenARefreshsChecksAndItsAccessToken(t *testing.T) {
	forEachRevocation(t, func(t *testing.T, rc memRaceConfig, revoke memRevocation, grantID string) {
		r := newMemRace(t, rc)
		issued := r.tokens(grantID)
		refreshToken := issued.RefreshToken.Reveal()
		revocation, refresh := revoke(r, grantID, refreshToken), r.refreshRequest(refreshToken)
		var revokeErr error
		ctx, hook := withRaceHook(context.Background(), beforeAccessTokenSigned, func() { revokeErr = revocation() })
		refreshed, err := r.h.server.RefreshAccessToken(ctx, refresh)
		if !hook.fired.Load() {
			t.Fatalf("the refresh (%v) never signed an access token", err)
		}
		if revokeErr != nil {
			t.Fatalf("the revocation: %v", revokeErr)
		}
		r.checkRefreshRevoked(rc, issued, refreshed, err)
		t.Logf("the refresh = %v", err)
	})
}

// A revocation of a grant racing a refresh of its refresh token, on
// memstore: the revocation succeeds; the refresh issues an access token
// or is invalid_grant; and once both have returned, what checkRefreshRevoked
// requires holds.
func TestRevocationRacingRefreshOnMemstore(t *testing.T) {
	forEachRevocation(t, func(t *testing.T, rc memRaceConfig, revoke memRevocation, grantID string) {
		r := newMemRace(t, rc)
		refreshed := 0
		for i := range memRaceIterations {
			id := grantID
			if id != "" {
				id = fmt.Sprintf("grant-%d", i)
			}
			issued := r.tokens(id)
			refreshToken := issued.RefreshToken.Reveal()
			revocation, refresh := revoke(r, id, refreshToken), r.refreshRequest(refreshToken)
			var result server.TokenResult
			var refreshErr error
			errs := concurrently(2, func(i int) error {
				if i == 0 {
					return revocation()
				}
				result, refreshErr = r.h.server.RefreshAccessToken(context.Background(), refresh)
				return nil
			})
			if errs[0] != nil {
				t.Fatalf("a revocation racing a refresh: %v", errs[0])
			}
			r.checkRefreshRevoked(rc, issued, result, refreshErr)
			refreshed += oneIf(refreshErr == nil)
		}
		t.Logf("%d races, %d refreshes issued an access token", memRaceIterations, refreshed)
	})
}

// checkRefreshRevoked checks what a refresh (refreshed, err) of issued's
// refresh token left once a revocation of its grant has returned: the
// refresh was invalid_grant, or issued an access token that, with a
// revocation store, the resource server refuses, as it refuses issued's;
// the refresh token is invalid_grant; and the grant isn't listed.
func (r *memRace) checkRefreshRevoked(rc memRaceConfig, issued, refreshed server.TokenResult, err error) {
	r.t.Helper()
	switch {
	case err != nil && !isInvalidGrant(err):
		r.t.Errorf("the refresh = %v, want an access token or invalid_grant", err)
	case err == nil && !rc.noRevocation:
		r.wantAccessTokenRefused("the refresh's access token", refreshed.AccessToken.Reveal())
	}
	if !rc.noRevocation {
		r.wantAccessTokenRefused("the code exchange's access token", issued.AccessToken.Reveal())
	}
	r.wantRefreshTokenRefused("the grant's refresh token after the revocation", issued.RefreshToken.Reveal())
	r.wantNoGrants("after the revocation")
}
