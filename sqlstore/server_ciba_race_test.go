package sqlstore_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
)

// A CIBA request's decisions racing each other, the client's polls and
// a bulk denial, and its end user's inbox cap under concurrent
// requests, through server.Server's API on this package's stores (see
// server_concurrency_test.go).

// cibaClientID is the CIBA client of cibaRace's server: it
// authenticates with a self-signed certificate, as the flow's client
// does, and signs its backchannel authentication requests with a key
// registered in the clients table.
const cibaClientID = fapi.ClientID("ciba-app")

// cibaGrantType is the CIBA grant's grant_type (CIBA Core §10.1).
const cibaGrantType = "urn:openid:params:grant-type:ciba"

// cibaNotificationEndpoint is a ping client's notification endpoint.
const cibaNotificationEndpoint = "https://app.example/ciba/notify"

// cibaRaceConfig is how newCIBARace builds its server.
type cibaRaceConfig struct {
	// ping registers the client for ping delivery.
	ping bool
	// pendingCap is the cap on the end user's pending requests, in all
	// and from the client; zero leaves the defaults.
	pendingCap int
}

// cibaRace is a server, with a moving clock, and its CIBA client, which
// also signs the request objects of its pushed authorization requests.
// The server files each request in flowSubject's inbox, records its
// decisions through hookedBackchannel, and counts its pushed requests
// and its pings.
type cibaRace struct {
	t        *testing.T
	srv      *server.Server
	clock    *movingClock
	interval time.Duration
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	ping     bool
	pushes   atomic.Int32
	notifier *countingNotifier
}

// newCIBARace registers the CIBA client in fresh tables on dialect and
// builds flowDeployment's server over them, with a clock tests move.
func newCIBARace(t *testing.T, dialect sqlstore.Dialect, rc cibaRaceConfig) *cibaRace {
	t.Helper()
	d := freshDB(t, dialect)
	r := &cibaRace{t: t, clock: &movingClock{now: time.Now()}, ping: rc.ping, notifier: &countingNotifier{}}
	var err error
	r.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	r.cert = selfSignedClientCertificate(t, string(cibaClientID))
	thumbprint := sha256.Sum256(r.cert.Raw)
	registration := storage.RegisteredClientConfig{
		ID: cibaClientID, RedirectURIs: []fapi.RegisteredRedirectURI{flowRedirect},
		ClientAuthMethod:                          storage.ClientAuthMethodSelfSignedTLSClientAuth,
		ExpectedCertificateThumbprint:             base64.RawURLEncoding.EncodeToString(thumbprint[:]),
		SenderConstrain:                           storage.SenderConstrainMTLS,
		AllowedScopes:                             []string{"openid", "accounts"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:                    fapi.ES256,
		Sector:                                    "app.example",
	}
	if rc.ping {
		registration.BackchannelTokenDeliveryMode = storage.BackchannelTokenDeliveryModePing
		registration.BackchannelClientNotificationEndpoint, err = fapi.ParseEndpointURL(cibaNotificationEndpoint)
		must(t, err)
	}
	must(t, d.Clients().PutWithKeys(context.Background(), registration, sqlstore.ClientKeyRegistration{JWKS: publicJWKS(t, &r.key.PublicKey, "ciba-key")}))
	cfg, deps := flowDeployment(t, d, d.Grants(), r.clock)
	cfg.Limits.MaxPendingBackchannelAuthenticationRequests = rc.pendingCap
	cfg.Limits.MaxPendingBackchannelAuthenticationRequestsPerClient = rc.pendingCap
	deps.Transactions = countingTransactions{d.Transactions(), &r.pushes}
	deps.Backchannel = hookedBackchannel{d.Backchannel()}
	deps.BackchannelInbox = d.BackchannelInbox()
	deps.BackchannelSubjects = flowSubjects{}
	deps.BackchannelNotifier = r.notifier
	r.interval = cfg.Limits.BackchannelAuthenticationPollInterval
	r.srv, err = server.New(cfg, deps)
	must(t, err)
	return r
}

// hookedBackchannel is this package's backchannel store, firing its
// caller's raceHook before recording a denial.
type hookedBackchannel struct {
	*sqlstore.BackchannelAuthenticationStore
}

func (b hookedBackchannel) DecideBackchannelAuthentication(ctx context.Context, decision storage.DecideBackchannelAuthentication) (storage.DecidedBackchannelAuthentication, error) {
	if decision.Status == storage.BackchannelAuthenticationDenied {
		fireRaceHook(ctx, beforeDenialRecorded)
	}
	return b.BackchannelAuthenticationStore.DecideBackchannelAuthentication(ctx, decision)
}

// countingTransactions is this package's transaction store, counting
// the pushed requests it stores.
type countingTransactions struct {
	*sqlstore.TransactionStore
	pushes *atomic.Int32
}

func (s countingTransactions) CreatePAR(ctx context.Context, record storage.NewPARRecord) error {
	s.pushes.Add(1)
	return s.TransactionStore.CreatePAR(ctx, record)
}

// flowSubjects resolves a CIBA request's login_hint flowSubject to that
// end user, and refuses any other.
type flowSubjects struct{}

func (flowSubjects) ResolveBackchannelSubject(_ context.Context, _ fapi.ClientID, hints server.BackchannelAuthenticationHints) (server.SubjectID, error) {
	if string(hints.LoginHint) != flowSubject {
		return server.SubjectID{}, fmt.Errorf("no end user %q: %w", hints.LoginHint, server.ErrUnknownUserID)
	}
	return server.NewSubjectID(flowSubject)
}

// countingNotifier records the auth_req_id of each ping notification
// the server sends. It sends nothing anywhere, so it declares
// OutboundHardened, as AssuranceProduction requires of a notifier.
type countingNotifier struct {
	mu         sync.Mutex
	authReqIDs []string
}

func (n *countingNotifier) Notify(_ context.Context, notification server.BackchannelNotification) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.authReqIDs = append(n.authReqIDs, notification.AuthReqID)
	return nil
}

func (*countingNotifier) BackchannelNotifierCapabilities() server.BackchannelNotifierCapabilities {
	return server.BackchannelNotifierCapabilities{OutboundHardened: true}
}

// sent is the auth_req_ids of the notifications sent so far.
func (n *countingNotifier) sent() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.authReqIDs)
}

// selfSignedClientCertificate is a new self-signed TLS client
// certificate for commonName.
func selfSignedClientCertificate(t testing.TB, commonName string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: commonName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	must(t, err)
	cert, err := x509.ParseCertificate(der)
	must(t, err)
	return cert
}

// publicJWKS is a JWK Set of pub, kid kid.
func publicJWKS(t testing.TB, pub *ecdsa.PublicKey, kid string) json.RawMessage {
	t.Helper()
	point, err := pub.Bytes() // 0x04 || X || Y
	must(t, err)
	x := base64.RawURLEncoding.EncodeToString(point[1:33])
	y := base64.RawURLEncoding.EncodeToString(point[33:])
	return json.RawMessage(fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","x":%q,"y":%q,"kid":%q,"alg":"ES256","use":"sig"}]}`, x, y, kid))
}

// requestObject is a signed CIBA backchannel authentication request of
// the client's, for "openid accounts" and the flow's end user, issued
// now by r's clock; for a ping client, with a client_notification_token
// of its own.
func (r *cibaRace) requestObject() string {
	r.t.Helper()
	params := map[string]any{"scope": "openid accounts", "login_hint": flowSubject}
	if r.ping {
		params["client_notification_token"] = randomHex(16)
	}
	return r.signedRequestObject(params)
}

// signedRequestObject is a request object of the client's carrying
// params, with a jti of its own, issued now by r's clock.
func (r *cibaRace) signedRequestObject(params map[string]any) string {
	r.t.Helper()
	now := r.clock.Now()
	body := map[string]any{
		"iss": string(cibaClientID), "aud": "https://as.example", "jti": randomHex(16),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(30 * time.Second).Unix(),
	}
	maps.Copy(body, params)
	claims, err := json.Marshal(body)
	must(r.t, err)
	header := `{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"ciba-key"}`
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	rr, s, err := ecdsa.Sign(rand.Reader, r.key, digest[:])
	must(r.t, err)
	signature := make([]byte, 64)
	rr.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// beginRequest is a CIBA request of the client's, made ahead of time so
// a goroutine can send it.
func (r *cibaRace) beginRequest() server.BeginBackchannelAuthenticationRequest {
	r.t.Helper()
	return server.BeginBackchannelAuthenticationRequest{
		HTTP:            form("client_id", string(cibaClientID), "request", r.requestObject()),
		PeerCertificate: r.cert,
	}
}

// beginOutcome reads what BeginBackchannelAuthentication returned: the
// request to decide, or the *server.Error it was refused with. These
// tests run against the FAPIgo release go.mod requires and against this
// checkout, and the method differs between them. A release up to
// v0.102.0 reports a refusal as a variant of its result, a struct with
// the error in its Error field, and a later one as its error. That
// variant's type is gone from the later ones, so its field is read by
// reflection, until go.mod requires a release without it.
func beginOutcome(result any, err error) (server.BackchannelInteractionRequired, *server.Error, error) {
	var refused *server.Error
	if errors.As(err, &refused) {
		return server.BackchannelInteractionRequired{}, refused, nil
	}
	if err != nil {
		return server.BackchannelInteractionRequired{}, nil, err
	}
	if required, ok := result.(server.BackchannelInteractionRequired); ok {
		return required, nil, nil
	}
	if v := reflect.ValueOf(result); v.Kind() == reflect.Struct {
		if field := v.FieldByName("Error"); field.IsValid() && field.CanInterface() {
			if refused, ok := field.Interface().(*server.Error); ok && refused != nil {
				return server.BackchannelInteractionRequired{}, refused, nil
			}
		}
	}
	return server.BackchannelInteractionRequired{}, nil, fmt.Errorf("BeginBackchannelAuthentication = %T", result)
}

// begin starts a CIBA request, returning it.
func (r *cibaRace) begin() server.BackchannelInteractionRequired {
	r.t.Helper()
	required, refused, err := beginOutcome(r.srv.BeginBackchannelAuthentication(context.Background(), r.beginRequest()))
	must(r.t, err)
	if refused != nil {
		r.t.Fatalf("BeginBackchannelAuthentication: %v", refused)
	}
	return required
}

// poll is the client's token request for authReqID.
func (r *cibaRace) poll(authReqID string) error {
	_, err := r.srv.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP:            form("client_id", string(cibaClientID), "grant_type", cibaGrantType, "auth_req_id", authReqID),
		PeerCertificate: r.cert,
	})
	return err
}

// errorCode is err's server error code, or "" for another error.
func errorCode(err error) server.ErrorCode {
	var e *server.Error
	if errors.As(err, &e) {
		return e.Code()
	}
	return ""
}

// The end user's approval and denial of one CIBA request, racing each
// other and the client's polls, for a poll client and a ping client:
// exactly one decision is recorded, the other refused with
// invalid_request; a ping client is pinged exactly once; the request
// yields tokens exactly once if it was approved, and never if it was
// denied — across the racing polls and one made once the poll interval
// has passed, each of which is otherwise pending, slow_down,
// access_denied or, once the request is spent, invalid_grant; and the
// request leaves the end user's inbox.
func TestServerCIBADecisionsRacingPolls(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		for _, ping := range []bool{false, true} {
			t.Run(fmt.Sprintf("ping %v", ping), func(t *testing.T) {
				r := newCIBARace(t, dialect, cibaRaceConfig{ping: ping})
				var approved int
				for range serverRaceIterations {
					approved += oneIf(r.raceDecisions())
				}
				t.Logf("%s: %d races, %d approvals won", dialect, serverRaceIterations, approved)
			})
		}
	})
}

// cibaOutcomes are what a race of a CIBA request's decisions and polls
// returned.
type cibaOutcomes struct {
	approveErr, denyErr error
	polls               []error
}

// raceDecisions runs one race of an approval, a denial and
// serverRaceCallers polls of a new CIBA request, then a poll once the
// interval has passed, checks what they returned, and reports whether
// the approval won.
func (r *cibaRace) raceDecisions() bool {
	r.t.Helper()
	request := r.begin()
	authReqID := request.AuthReqID.String()
	approval := r.approval()
	pinged := len(r.notifier.sent())
	var out cibaOutcomes
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		out.approveErr = r.srv.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
			Handle: request.Handle, Result: approval,
		})
	})
	wg.Go(func() {
		<-start
		out.denyErr = r.srv.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
			Handle: request.Handle, Result: server.Deny("the user declined"),
		})
	})
	wg.Go(func() {
		<-start
		out.polls = concurrently(serverRaceCallers, func() error { return r.poll(authReqID) })
	})
	close(start)
	wg.Wait()

	r.clock.advance(r.interval + time.Second)
	out.polls = append(out.polls, r.poll(authReqID))
	approved := r.checkDecisions(out)
	r.wantPinged(pinged, authReqID)
	r.wantInboxEmpty("after racing decisions")
	return approved
}

// wantPinged fails r's test unless a ping client was pinged once more
// than pinged, the notifications sent before, for authReqID.
func (r *cibaRace) wantPinged(pinged int, authReqID string) {
	r.t.Helper()
	if !r.ping {
		return
	}
	sent := r.notifier.sent()[pinged:]
	if len(sent) != 1 || sent[0] != authReqID {
		r.t.Errorf("one decided request's pings named auth_req_ids %q, want exactly one for %q", sent, authReqID)
	}
}

// inbox is the requests awaiting the flow's end user.
func (r *cibaRace) inbox() []server.PendingBackchannelInteraction {
	r.t.Helper()
	pending, err := r.srv.ListBackchannelInteractions(context.Background(), mustSubject(r.t))
	must(r.t, err)
	return pending
}

// wantInboxEmpty fails r's test unless the flow's end user's inbox
// lists nothing.
func (r *cibaRace) wantInboxEmpty(what string) {
	r.t.Helper()
	if left := r.inbox(); len(left) != 0 {
		r.t.Errorf("%s: the end user's inbox lists %d requests, want none", what, len(left))
	}
}

// denyAll denies every request awaiting the flow's end user, with ctx,
// returning how many.
func (r *cibaRace) denyAll(ctx context.Context) (int, error) {
	return r.srv.DenyBackchannelInteractions(ctx, mustSubject(r.t), "the account is closed")
}

// The end user's approval of a CIBA request racing a bulk denial of
// their pending requests (DenyBackchannelInteractions), for a ping
// client: exactly one decision is recorded, the approval refused with
// invalid_request or the request passed over by the denial, which
// counts only what it denied and fails for nothing; the client is
// pinged exactly once; its poll gets tokens or access_denied as the
// winner decided; and the request leaves the inbox.
func TestServerCIBAApprovalRacingBulkDenial(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		r := newCIBARace(t, dialect, cibaRaceConfig{ping: true})
		var approved int
		for range serverRaceIterations {
			request := r.begin()
			approval, subject := r.approval(), mustSubject(t)
			pinged := len(r.notifier.sent())
			var approveErr, denyErr error
			var denied int
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				<-start
				approveErr = r.srv.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
					Handle: request.Handle, Result: approval,
				})
			})
			wg.Go(func() {
				<-start
				denied, denyErr = r.srv.DenyBackchannelInteractions(context.Background(), subject, "the account is closed")
			})
			close(start)
			wg.Wait()
			switch {
			case denyErr != nil:
				t.Fatalf("a bulk denial racing an approval: %v", denyErr)
			case (approveErr == nil) == (denied == 1) || denied > 1:
				t.Fatalf("an approval (%v) racing a bulk denial (%d denied): want exactly one decision", approveErr, denied)
			case approveErr != nil && errorCode(approveErr) != server.ErrorInvalidRequest:
				t.Errorf("the approval losing to a bulk denial = %v, want invalid_request", approveErr)
			}
			r.wantPolled(request.AuthReqID.String(), approveErr == nil)
			r.wantPinged(pinged, request.AuthReqID.String())
			r.wantInboxEmpty("after an approval racing a bulk denial")
			approved += oneIf(approveErr == nil)
		}
		t.Logf("%s: %d races, %d approvals won", dialect, serverRaceIterations, approved)
	})
}

// wantPolled fails r's test unless the client's poll for authReqID gets
// tokens, if approved, or access_denied.
func (r *cibaRace) wantPolled(authReqID string, approved bool) {
	r.t.Helper()
	err := r.poll(authReqID)
	switch {
	case approved && err != nil:
		r.t.Errorf("the poll of an approved request = %v, want tokens", err)
	case !approved && errorCode(err) != server.ErrorAccessDenied:
		r.t.Errorf("the poll of a denied request = %v, want access_denied", err)
	}
}

// A bulk denial that has listed a CIBA request, with the end user's
// approval of it recorded before the denial is, for a ping client: the
// approval wins, and the denial passes the request over, counting
// nothing and failing for nothing; the client is pinged exactly once,
// by the approval; its poll gets tokens, once; and the request leaves
// the inbox.
func TestServerBulkDenialListingARequestTheUserThenApproves(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		r := newCIBARace(t, dialect, cibaRaceConfig{ping: true})
		request := r.begin()
		approval := r.approval()
		var approveErr error
		ctx, hook := withRaceHook(context.Background(), beforeDenialRecorded, func() {
			approveErr = r.srv.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
				Handle: request.Handle, Result: approval,
			})
		})
		denied, err := r.denyAll(ctx)
		if !hook.fired.Load() {
			t.Fatalf("the bulk denial (%d, %v) never recorded a denial", denied, err)
		}
		if approveErr != nil {
			t.Fatalf("the approval recorded after the bulk denial listed the request: %v", approveErr)
		}
		if denied != 0 || err != nil {
			t.Errorf("the bulk denial = %d, %v, want 0, nil: the request it listed was approved before it could deny it", denied, err)
		}
		r.wantPinged(0, request.AuthReqID.String())
		r.wantPolled(request.AuthReqID.String(), true)
		if err := r.poll(request.AuthReqID.String()); errorCode(err) != server.ErrorInvalidGrant {
			t.Errorf("a second poll of the approved request = %v, want invalid_grant", err)
		}
		r.wantInboxEmpty("after the approval")
	})
}

// cibaPendingCap is the cap on the end user's pending requests
// TestServerCIBAInboxCapUnderConcurrentRequests sets.
const cibaPendingCap = 3

// Concurrent CIBA requests for one end user, more than their inbox's
// cap on pending requests: no more are accepted than the cap, though requests filed at the same moment may be
// refused together; every other is refused with access_denied (403) and
// leaves the inbox, which lists exactly those accepted. Requests sent
// one at a time afterwards fill it to the cap and no further, and a bulk
// denial empties it.
func TestServerCIBAInboxCapUnderConcurrentRequests(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		r := newCIBARace(t, dialect, cibaRaceConfig{pendingCap: cibaPendingCap})
		var admittedAtOnce int
		for range serverRaceIterations {
			admitted := r.raceTheInboxCap()
			r.wantInboxFilledToTheCap(admitted)
			if denied, err := r.denyAll(context.Background()); denied != cibaPendingCap || err != nil {
				t.Fatalf("DenyBackchannelInteractions = %d, %v, want %d, nil", denied, err, cibaPendingCap)
			}
			r.wantInboxEmpty("after the bulk denial")
			admittedAtOnce += admitted
		}
		t.Logf("%s: %d races of %d requests, %d admitted", dialect, serverRaceIterations, 2*serverRaceCallers, admittedAtOnce)
	})
}

// raceTheInboxCap sends 2*serverRaceCallers requests at once for the
// flow's end user, whose inbox is empty, returning how many were
// accepted. It fails r's test if that's over cibaPendingCap or isn't
// what the inbox lists, or a request was refused with anything but
// access_denied (403).
func (r *cibaRace) raceTheInboxCap() int {
	r.t.Helper()
	requests := make([]server.BeginBackchannelAuthenticationRequest, 2*serverRaceCallers)
	for i := range requests {
		requests[i] = r.beginRequest()
	}
	admitted, problems := r.concurrentRequests(requests)
	for _, problem := range problems {
		r.t.Error(problem)
	}
	if admitted > cibaPendingCap {
		r.t.Fatalf("%d concurrent requests for one end user admitted %d, over the cap of %d", len(requests), admitted, cibaPendingCap)
	}
	if listed := len(r.inbox()); listed != admitted {
		r.t.Fatalf("the end user's inbox lists %d requests after %d were admitted", listed, admitted)
	}
	return admitted
}

// wantInboxFilledToTheCap sends requests one at a time to fill the flow's
// end user's inbox, holding admitted, to cibaPendingCap, and fails r's
// test unless each is accepted and one more is refused with
// access_denied.
func (r *cibaRace) wantInboxFilledToTheCap(admitted int) {
	r.t.Helper()
	for range cibaPendingCap - admitted {
		r.begin()
	}
	_, refused, err := beginOutcome(r.srv.BeginBackchannelAuthentication(context.Background(), r.beginRequest()))
	must(r.t, err)
	if refused == nil || refused.Code() != server.ErrorAccessDenied {
		r.t.Fatalf("a request past the cap = %v, want access_denied", refused)
	}
}

// concurrentRequests sends requests at once, returning how many were
// accepted and a description of each outcome other than an acceptance
// or access_denied (403).
func (r *cibaRace) concurrentRequests(requests []server.BeginBackchannelAuthenticationRequest) (int, []string) {
	var mu sync.Mutex
	admitted := 0
	var problems []string
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, request := range requests {
		wg.Go(func() {
			<-start
			_, refused, err := beginOutcome(r.srv.BeginBackchannelAuthentication(context.Background(), request))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				problems = append(problems, fmt.Sprintf("a concurrent request: %v", err))
			case refused == nil:
				admitted++
			case refused.Code() != server.ErrorAccessDenied || refused.HTTPStatus() != 403:
				problems = append(problems, fmt.Sprintf("a concurrent request refused with %s %d, want access_denied 403", refused.Code(), refused.HTTPStatus()))
			}
		})
	}
	close(start)
	wg.Wait()
	return admitted, problems
}

// approval is the approval of the request by the flow's end user,
// authenticated now by r's clock, granting "openid accounts".
func (r *cibaRace) approval() server.InteractionResult {
	r.t.Helper()
	subject, err := server.NewAuthenticatedSubject(mustSubject(r.t))
	must(r.t, err)
	authn, err := server.NewAuthenticationContext(r.clock.Now(), "acr-1", []string{"pwd"})
	must(r.t, err)
	return server.Authorize(subject, authn, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}})
}

// checkDecisions checks out, returning whether the approval won.
func (r *cibaRace) checkDecisions(out cibaOutcomes) bool {
	r.t.Helper()
	approved := out.approveErr == nil
	if approved == (out.denyErr == nil) {
		r.t.Fatalf("racing decisions: approve = %v, deny = %v, want exactly one recorded", out.approveErr, out.denyErr)
	}
	if loser := errors.Join(out.approveErr, out.denyErr); errorCode(loser) != server.ErrorInvalidRequest {
		r.t.Errorf("the losing decision = %v, want invalid_request", loser)
	}
	tokens, denials := 0, 0
	for _, err := range out.polls {
		switch errorCode(err) {
		case "":
			if err != nil {
				r.t.Errorf("a poll = %v, want a server error", err)
			}
			tokens += oneIf(err == nil)
		case server.ErrorAccessDenied:
			denials++
		case server.ErrorAuthorizationPending, server.ErrorSlowDown, server.ErrorInvalidGrant:
		default:
			r.t.Errorf("a poll = %v, want tokens, authorization_pending, slow_down, access_denied or invalid_grant", err)
		}
	}
	if want := oneIf(approved); tokens != want {
		r.t.Errorf("the request (approved %v) yielded tokens %d times, want %d; polls %v", approved, tokens, want, out.polls)
	}
	if approved && denials != 0 {
		r.t.Errorf("an approved request's polls were access_denied %d times; polls %v", denials, out.polls)
	}
	return approved
}
