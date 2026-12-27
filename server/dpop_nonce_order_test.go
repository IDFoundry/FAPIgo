package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// nonceLookupLog is a memstore.NonceStore that keeps every value it is
// asked to look up.
type nonceLookupLog struct {
	*memstore.NonceStore
	mu      sync.Mutex
	lookups []string
}

func (s *nonceLookupLog) Lookup(ctx context.Context, lookup storage.NonceLookup) (storage.NonceRecord, error) {
	s.mu.Lock()
	s.lookups = append(s.lookups, lookup.Nonce)
	s.mu.Unlock()
	return s.NonceStore.Lookup(ctx, lookup)
}

func (s *nonceLookupLog) lookedUp() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lookups...)
}

// newNonceRequiringTokenRequestDPoPVerifier is a development
// TokenRequestDPoPVerifier for testTokenEndpoint that issues nonces,
// over a replay store counting its writes and a nonce store logging its
// lookups.
func newNonceRequiringTokenRequestDPoPVerifier(t *testing.T, now time.Time) (*server.TokenRequestDPoPVerifier, *countingReplayStore, *nonceLookupLog) {
	t.Helper()
	replay := &countingReplayStore{fakeReplayStore: &fakeReplayStore{}}
	nonces := &nonceLookupLog{NonceStore: memstore.NewNonceStore()}
	v, _ := newTokenRequestDPoPVerifier(t, replay, now, func(cfg *server.TokenRequestDPoPConfig, deps *server.TokenRequestDPoPDependencies) {
		cfg.Limits.DPoPNonceLifetime = time.Minute
		deps.Nonces, deps.Random = nonces, rand.Reader
	})
	return v, replay, nonces
}

// expiredNonce is a nonce plantExpiredNonce stores already expired.
const expiredNonce = "expired-nonce"

// plantExpiredNonce stores expiredNonce in nonces, expired at now.
func plantExpiredNonce(t *testing.T, nonces storage.NonceStore, now time.Time) {
	t.Helper()
	if err := nonces.Issue(context.Background(), storage.NonceIssuance{Nonce: expiredNonce, ExpiresAt: now.Add(-time.Second)}); err != nil {
		t.Fatalf("Issue: %v", err)
	}
}

// refusedNonces are the nonces a proof is challenged for: none, one the
// server never issued, and one that has expired (plantExpiredNonce).
var refusedNonces = map[string]string{"missing": "", "unknown": "never-issued", "expired": expiredNonce}

// wantNonceChallenge fails t unless err is a 400 use_dpop_nonce carrying
// a nonce, and returns that nonce.
func wantNonceChallenge(t *testing.T, what string, err error) string {
	t.Helper()
	var challenge *server.Error
	if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.HTTPStatus() != 400 || challenge.NextDPoPNonce() == "" {
		t.Fatalf("%s = %v, want a 400 use_dpop_nonce carrying a nonce", what, err)
	}
	return challenge.NextDPoPNonce()
}

// TestTokenRequestDPoPNonceChallengeSpendsNoJTI: a proof refused only
// for its nonce (missing, unknown or expired) leaves its jti
// unrecorded, as the resource server's does, so a caller no client
// authentication stands in front of can't make the token endpoint write
// a replay record per request without first fetching a nonce. The proof
// accepted with the current nonce is then recorded once.
func TestTokenRequestDPoPNonceChallengeSpendsNoJTI(t *testing.T) {
	now := time.Now()
	standalone, standaloneReplay, standaloneNonces := newNonceRequiringTokenRequestDPoPVerifier(t, now)

	h := newHarness(t, server.ProfileFAPISecurity, true)
	serverReplay := &countingReplayStore{fakeReplayStore: &fakeReplayStore{}}
	serverNonces := memstore.NewNonceStore()
	h.cfg.Limits.DPoPNonceLifetime = time.Minute
	h.deps.Replay, h.deps.Nonces = serverReplay, serverNonces
	srv, err := server.New(h.cfg, h.deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for name, c := range map[string]struct {
		verify func(server.TokenEndpointRequest) (server.DPoPProofBinding, error)
		replay *countingReplayStore
		nonces storage.NonceStore
		now    time.Time
	}{
		"TokenRequestDPoPVerifier.Verify": {func(r server.TokenEndpointRequest) (server.DPoPProofBinding, error) {
			return standalone.Verify(context.Background(), r)
		}, standaloneReplay, standaloneNonces, now},
		"Server.VerifyTokenRequestDPoP": {func(r server.TokenEndpointRequest) (server.DPoPProofBinding, error) {
			return srv.VerifyTokenRequestDPoP(context.Background(), r)
		}, serverReplay, serverNonces, h.now},
	} {
		plantExpiredNonce(t, c.nonces, c.now)
		var current string
		for refusal, nonce := range refusedNonces {
			_, err := c.verify(clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, nonce, c.now)))
			current = wantNonceChallenge(t, name+"("+refusal+" nonce)", err)
		}
		if got := c.replay.uses.Load(); got != 0 {
			t.Errorf("%s: replay writes for proofs challenged for their nonce = %d, want 0", name, got)
		}
		if _, err := c.verify(clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, current, c.now))); err != nil {
			t.Fatalf("%s(current nonce): %v", name, err)
		}
		if got := c.replay.uses.Load(); got != 1 {
			t.Errorf("%s: replay writes after a proof accepted = %d, want 1", name, got)
		}
	}
}

// jtiSeed is a reader that fills every buffer with one byte, so proofs
// created with it all carry the same jti.
type jtiSeed byte

func (s jtiSeed) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(s)
	}
	return len(p), nil
}

// dpopProofWithJTI is dpopProofAt with a jti chosen by seed, the same
// for every proof given the same seed.
func dpopProofWithJTI(t *testing.T, key *ecdsa.PrivateKey, target, nonce string, now time.Time, seed jtiSeed) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{Signer: key, Algorithm: fapi.ES256, Method: "POST", URL: u, Now: now, Nonce: nonce, Random: seed})
	if err != nil {
		t.Fatalf("dpop.CreateProof: %v", err)
	}
	return proof
}

// dpopEntryPoint is one place a server checks a DPoP proof, sent with a
// fresh request each time.
type dpopEntryPoint struct {
	target string
	nonces storage.NonceStore
	now    time.Time
	send   func(t *testing.T, proof string) error
}

// TestDPoPNonceIsCheckedBeforeTheJTIIsRecorded, wherever a server checks
// a DPoP proof: proofs refused for a missing, unknown or expired nonce
// spend no jti, so a proof carrying the same jti and the current nonce
// is accepted, and is recorded: presented again, or another proof with
// its jti and the current nonce, it is refused as a replay. A proof with
// that jti and no nonce is challenged for the nonce first.
func TestDPoPNonceIsCheckedBeforeTheJTIIsRecorded(t *testing.T) {
	ctx := context.Background()
	h, hNonces := newHarnessWithNonces(t)
	ciba := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(),
		func(cfg *server.Config) { cfg.Limits.DPoPNonceLifetime = time.Minute },
		func(deps *server.Dependencies) { deps.Nonces = memstore.NewNonceStore() },
	)
	standaloneNow := time.Now()
	standalone, _, standaloneNonces := newNonceRequiringTokenRequestDPoPVerifier(t, standaloneNow)

	for name, e := range map[string]dpopEntryPoint{
		"PAR": {testPAREndpoint, hNonces, h.now, func(t *testing.T, proof string) error {
			_, err := h.server.PushAuthorizationRequest(ctx, server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: parFormParams(t, h)}, DPoPProofs: []string{proof},
			})
			return err
		}},
		"backchannel authentication": {testBackchannelAuthenticationEndpoint, ciba.deps.Nonces, ciba.now, func(t *testing.T, proof string) error {
			action, err := ciba.server.BeginBackchannelAuthentication(ctx, server.BeginBackchannelAuthenticationRequest{
				HTTP:       server.FormRequest{Parameters: backchannelFormParams(ciba.clientAssertion(t), ciba.backchannelRequestObject(t, standardBackchannelParams(t)))},
				DPoPProofs: []string{proof},
			})
			if local, ok := action.(server.BackchannelAuthenticationLocalError); ok {
				return local.Error
			}
			return err
		}},
		"authorization code exchange": {testTokenEndpoint, hNonces, h.now, func(t *testing.T, proof string) error {
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
			_, err := h.server.ExchangeAuthorizationCode(ctx, server.AuthorizationCodeExchangeRequest{
				HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
				DPoPProofs: []string{proof},
			})
			return err
		}},
		"Server.VerifyTokenRequestBinding": {testTokenEndpoint, hNonces, h.now, func(t *testing.T, proof string) error {
			_, err := h.server.VerifyTokenRequestBinding(ctx, registeredClient(t, h), clientlessTokenRequest(t, proof))
			return err
		}},
		"Server.VerifyTokenRequestDPoP": {testTokenEndpoint, hNonces, h.now, func(t *testing.T, proof string) error {
			_, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, proof))
			return err
		}},
		"TokenRequestDPoPVerifier.Verify": {testTokenEndpoint, standaloneNonces, standaloneNow, func(t *testing.T, proof string) error {
			_, err := standalone.Verify(ctx, clientlessTokenRequest(t, proof))
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			plantExpiredNonce(t, e.nonces, e.now)
			key := generateKey(t)
			const seed jtiSeed = 7
			var current string
			for refusal, nonce := range refusedNonces {
				current = wantNonceChallenge(t, refusal+" nonce", e.send(t, dpopProofWithJTI(t, key, e.target, nonce, e.now, seed)))
			}

			accepted := dpopProofWithJTI(t, key, e.target, current, e.now, seed)
			if err := e.send(t, accepted); err != nil {
				t.Fatalf("the jti's first proof with the current nonce = %v, want it accepted", err)
			}
			for what, replayed := range map[string]string{
				"the accepted proof again":             accepted,
				"another proof with its jti and nonce": dpopProofWithJTI(t, key, e.target, current, e.now, seed),
			} {
				var serr *server.Error
				if err := e.send(t, replayed); !errors.As(err, &serr) || serr.Code() != server.ErrorInvalidDPoPProof || serr.HTTPStatus() != 400 {
					t.Errorf("%s = %v, want a 400 invalid_dpop_proof", what, err)
				}
			}
			wantNonceChallenge(t, "a proof with its jti and no nonce", e.send(t, dpopProofWithJTI(t, key, e.target, "", e.now, seed)))
		})
	}
}

// expiryRecordingReplay is a fakeReplayStore that keeps the ExpiresAt
// of every record it is asked to make.
type expiryRecordingReplay struct {
	*fakeReplayStore
	mu       sync.Mutex
	expiries []time.Time
}

func (r *expiryRecordingReplay) UseOnce(ctx context.Context, use storage.ReplayUse) error {
	r.mu.Lock()
	r.expiries = append(r.expiries, use.ExpiresAt)
	r.mu.Unlock()
	return r.fakeReplayStore.UseOnce(ctx, use)
}

// TestDPoPReplayRecordOutlivesTheProofOnEveryInstance: an accepted
// proof's jti is kept until its iat plus MaxDPoPProofAge plus twice
// MaxClockSkew, so another instance whose clock runs up to MaxClockSkew
// behind can't accept it again once the record has gone.
func TestDPoPReplayRecordOutlivesTheProofOnEveryInstance(t *testing.T) {
	now := time.Now()
	replay := &expiryRecordingReplay{fakeReplayStore: &fakeReplayStore{}}
	v, _ := newTokenRequestDPoPVerifier(t, replay, now, nil)
	if _, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, "", now))); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// newTokenRequestDPoPVerifier's MaxDPoPProofAge is a minute and its
	// MaxClockSkew 5s; iat has a second's precision.
	want := time.Unix(now.Unix(), 0).Add(time.Minute + 2*5*time.Second)
	if len(replay.expiries) != 1 || !replay.expiries[0].Equal(want) {
		t.Errorf("replay records' ExpiresAt = %v, want one, at %v", replay.expiries, want)
	}
}
