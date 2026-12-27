package server_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// issueFailingNonceStore is a memstore.NonceStore whose Issue fails once
// failIssue is set, so the server can check a nonce it issued before
// but can't rotate to a new one.
type issueFailingNonceStore struct {
	*memstore.NonceStore
	mu        sync.Mutex
	failIssue bool
}

func (s *issueFailingNonceStore) Issue(ctx context.Context, issuance storage.NonceIssuance) error {
	s.mu.Lock()
	fail := s.failIssue
	s.mu.Unlock()
	if fail {
		return errors.New("nonce store down")
	}
	return s.NonceStore.Issue(ctx, issuance)
}

// countingAccessTokens is an AccessTokenIssuer counting the access
// tokens it issues.
type countingAccessTokens struct {
	server.AccessTokenIssuer
	issued atomic.Int32
}

func (c *countingAccessTokens) IssueAccessToken(ctx context.Context, p server.AccessTokenParams) (string, string, error) {
	c.issued.Add(1)
	return c.AccessTokenIssuer.IssueAccessToken(ctx, p)
}

// nonceRotationFailure is a harness's server rebuilt over an
// issueFailingNonceStore, a settableClock and a countingAccessTokens,
// with one-minute DPoP nonces, for a token request whose next nonce
// can't be issued.
type nonceRotationFailure struct {
	h      harness
	nonces *issueFailingNonceStore
	clock  *settableClock
	tokens *countingAccessTokens
}

func newNonceRotationFailure(t *testing.T, h harness) *nonceRotationFailure {
	t.Helper()
	f := &nonceRotationFailure{
		nonces: &issueFailingNonceStore{NonceStore: memstore.NewNonceStore()},
		clock:  &settableClock{now: h.now},
		tokens: &countingAccessTokens{AccessTokenIssuer: h.deps.AccessTokens},
	}
	f.h = rebuilt(t, h, func(cfg *server.Config) {
		cfg.Limits.DPoPNonceLifetime = time.Minute
	}, func(deps *server.Dependencies) {
		deps.Nonces = f.nonces
		deps.Clock = f.clock
		deps.AccessTokens = f.tokens
	})
	return f
}

// rotate moves past half the nonce's lifetime, where the server rotates
// to a new nonce, which the store now fails to issue: a nonce issued
// before still checks. It restarts the count of access tokens issued.
func (f *nonceRotationFailure) rotate() {
	f.h.now = f.h.now.Add(31 * time.Second)
	f.clock.set(f.h.now)
	f.nonces.mu.Lock()
	f.nonces.failIssue = true
	f.nonces.mu.Unlock()
	f.tokens.issued.Store(0)
}

// challengeNonce is the nonce of err, a use_dpop_nonce challenge.
func challengeNonce(t *testing.T, err error) string {
	t.Helper()
	var challenge *server.Error
	if !errors.As(err, &challenge) || challenge.NextDPoPNonce() == "" {
		t.Fatalf("token request without a nonce = %v, want a use_dpop_nonce challenge", err)
	}
	return challenge.NextDPoPNonce()
}

// tokenEndpointProof is a DPoP proof by key for the token endpoint,
// carrying nonce.
func tokenEndpointProof(t *testing.T, key *ecdsa.PrivateKey, now time.Time, nonce string) string {
	t.Helper()
	tokenURL, err := url.Parse(testTokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{Signer: key, Algorithm: fapi.ES256, Method: "POST", URL: tokenURL, Now: now, Nonce: nonce})
	if err != nil {
		t.Fatalf("dpop.CreateProof: %v", err)
	}
	return proof
}

// checkNothingIssued checks a token request whose next nonce couldn't be
// issued answered server_error, delivering nothing, and issued no access
// token and stored no refresh token in grants.
func (f *nonceRotationFailure) checkNothingIssued(t *testing.T, grants *fakeGrantStore, result server.TokenResult, err error) {
	t.Helper()
	if c := serverErrorCode(t, err); c != server.ErrorServerError || result.AccessToken.Reveal() != "" || result.HasRefreshToken {
		t.Fatalf("token request = %v (access token %t, refresh token %t), want server_error delivering nothing", err, result.AccessToken.Reveal() != "", result.HasRefreshToken)
	}
	if n := f.tokens.issued.Load(); n != 0 {
		t.Errorf("%d access tokens issued, want none once the next nonce failed", n)
	}
	grants.mu.Lock()
	defer grants.mu.Unlock()
	if n := len(grants.refreshTokens); n != 0 {
		t.Errorf("%d refresh tokens stored, want none once the next nonce failed", n)
	}
}

// TestExchangeIssuesNothingWhenTheNextNonceFails: a code exchange whose
// next DPoP-Nonce can't be issued answers server_error and issues
// nothing, rather than issuing and storing its tokens first and leaving
// the refresh token live in the store and the grant registry, with
// tokens recorded in one write (a storage.IssuedTokensRecorder) or in
// two calls.
func TestExchangeIssuesNothingWhenTheNextNonceFails(t *testing.T) {
	for name, newRecorder := range map[string]func(*testing.T) (harness, *recordingGrantStore){
		"one write": newRecordingHarness,
		"two calls": func(t *testing.T) (harness, *recordingGrantStore) {
			return newHarness(t, server.ProfileFAPISecurity, true), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, store := newRecorder(t)
			f := newNonceRotationFailure(t, h)
			code := completeSuccessfulAuthorization(t, f.h, []string{"openid", "accounts", "offline_access"})
			dpopKey := generateKey(t)
			_, err := exchangeCode(t, f.h, code, dpopKey)
			nonce := challengeNonce(t, err)

			f.rotate()
			result, err := f.h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
				HTTP:       server.FormRequest{Parameters: exchangeFormParams(f.h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
				DPoPProofs: []string{tokenEndpointProof(t, dpopKey, f.h.now, nonce)},
			})
			f.checkNothingIssued(t, f.h.grants, result, err)
			if store != nil {
				if got := store.loggedCalls(); len(got) != 0 {
					t.Errorf("grant store calls = %v, want nothing issued or recorded", got)
				}
			}
		})
	}
}

// TestBackchannelExchangeIssuesNothingWhenTheNextNonceFails: a CIBA
// token request for an approved grant whose next DPoP-Nonce can't be
// issued answers server_error and issues nothing, leaving no refresh
// token behind.
func TestBackchannelExchangeIssuesNothingWhenTheNextNonceFails(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	f := newNonceRotationFailure(t, h)
	params := standardBackchannelParams(t)
	params["scope"] = json.RawMessage(`"openid accounts offline_access"`)
	required := beginBackchannel(t, f.h, params)
	subject, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := server.NewAuthenticatedSubject(subject)
	if err != nil {
		t.Fatal(err)
	}
	authCtx, err := server.NewAuthenticationContext(f.h.now, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle,
		Result: server.Authorize(authenticated, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts", "offline_access"}}),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}
	dpopKey := generateKey(t)
	poll := func(nonce string) (server.TokenResult, error) {
		return f.h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
			HTTP: server.FormRequest{Parameters: []server.FormParameter{
				formParam("client_assertion", f.h.clientAssertion(t)),
				formParam("client_assertion_type", clientassertion.AssertionType),
				formParam("grant_type", server.CIBAGrantType),
				formParam("auth_req_id", required.AuthReqID.String()),
			}},
			DPoPProofs: []string{tokenEndpointProof(t, dpopKey, f.h.now, nonce)},
		})
	}
	_, err = poll("")
	nonce := challengeNonce(t, err)

	f.rotate()
	result, err := poll(nonce)
	grants, ok := f.h.deps.Grants.(*fakeGrantStore)
	if !ok {
		t.Fatalf("Grants = %T, want *fakeGrantStore", f.h.deps.Grants)
	}
	f.checkNothingIssued(t, grants, result, err)
}

// TestRefreshIssuesNothingWhenTheNextNonceFails: a refresh whose next
// DPoP-Nonce can't be issued answers server_error without issuing an
// access token.
func TestRefreshIssuesNothingWhenTheNextNonceFails(t *testing.T) {
	f := newNonceRotationFailure(t, newHarness(t, server.ProfileFAPISecurity, true))
	code := completeSuccessfulAuthorization(t, f.h, []string{"openid", "accounts", "offline_access"})
	dpopKey := generateKey(t)
	_, err := exchangeCode(t, f.h, code, dpopKey)
	nonce := challengeNonce(t, err)
	first, err := f.h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(f.h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{tokenEndpointProof(t, dpopKey, f.h.now, nonce)},
	})
	if err != nil || !first.HasRefreshToken {
		t.Fatalf("ExchangeAuthorizationCode = %v (refresh token %t), want tokens with a refresh token", err, first.HasRefreshToken)
	}

	f.rotate()
	result, err := f.h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(f.h.clientAssertion(t), first.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{tokenEndpointProof(t, dpopKey, f.h.now, first.NextDPoPNonce)},
	})
	if c := serverErrorCode(t, err); c != server.ErrorServerError || result.AccessToken.Reveal() != "" {
		t.Fatalf("RefreshAccessToken = %v (access token %t), want server_error delivering nothing", err, result.AccessToken.Reveal() != "")
	}
	if n := f.tokens.issued.Load(); n != 0 {
		t.Errorf("%d access tokens issued, want none once the next nonce failed", n)
	}
}

// TestClientCredentialsIssueNothingWhenTheNextNonceFails: a
// client_credentials request whose next DPoP-Nonce can't be issued
// answers server_error without issuing an access token.
func TestClientCredentialsIssueNothingWhenTheNextNonceFails(t *testing.T) {
	f := newNonceRotationFailure(t, newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true))
	dpopKey := generateKey(t)
	request := func(nonce string) (server.TokenResult, error) {
		return f.h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(f.h.clientAssertion(t), "accounts")},
			DPoPProofs: []string{tokenEndpointProof(t, dpopKey, f.h.now, nonce)},
		})
	}
	_, err := request("")
	nonce := challengeNonce(t, err)

	f.rotate()
	result, err := request(nonce)
	f.checkNothingIssued(t, f.h.grants, result, err)
}

// parEndpointProof is a DPoP proof by key for the PAR endpoint,
// carrying nonce.
func parEndpointProof(t *testing.T, key *ecdsa.PrivateKey, now time.Time, nonce string) string {
	t.Helper()
	parURL, err := url.Parse(testPAREndpoint)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{Signer: key, Algorithm: fapi.ES256, Method: "POST", URL: parURL, Now: now, Nonce: nonce})
	if err != nil {
		t.Fatalf("dpop.CreateProof: %v", err)
	}
	return proof
}

// TestPushStoresNothingWhenTheNextNonceFails: a pushed authorization
// request whose next DPoP-Nonce can't be issued answers server_error,
// audited as a failure, and stores nothing, rather than storing the
// pushed request first and leaving it behind a request_uri never
// delivered. While the nonce can be issued, a push stores its request
// and answers with the nonce, in its DPoP-Nonce header.
func TestPushStoresNothingWhenTheNextNonceFails(t *testing.T) {
	f := newNonceRotationFailure(t, newHarness(t, server.ProfileFAPISecurity, true))
	dpopKey := generateKey(t)
	push := func(nonce string) (server.PushAuthorizationResult, error) {
		return f.h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP:       server.FormRequest{Parameters: parFormParams(t, f.h)},
			DPoPProofs: []string{parEndpointProof(t, dpopKey, f.h.now, nonce)},
		})
	}
	_, err := push("")
	nonce := challengeNonce(t, err)
	pushed, err := push(nonce)
	if err != nil || pushed.NextDPoPNonce != nonce {
		t.Fatalf("PushAuthorizationRequest = nonce %q, %v; want the current nonce %q", pushed.NextDPoPNonce, err, nonce)
	}
	rec := httptest.NewRecorder()
	pushed.WriteJSON(rec)
	if got := rec.Header().Get("DPoP-Nonce"); got != nonce {
		t.Fatalf("DPoP-Nonce header = %q, want %q", got, nonce)
	}

	f.rotate()
	result, err := push(nonce)
	var srvErr *server.Error
	if !errors.As(err, &srvErr) || srvErr.Code() != server.ErrorServerError || srvErr.HTTPStatus() != 500 || srvErr.PublicDescription() != "failed to issue dpop nonce" || srvErr.NextDPoPNonce() != "" {
		t.Fatalf("PushAuthorizationRequest = %v, want a 500 server_error, failed to issue dpop nonce, carrying no nonce", err)
	}
	if result.RequestURI != (server.RequestURI{}) || result.NextDPoPNonce != "" {
		t.Errorf("PushAuthorizationRequest = %v, want no request_uri and no nonce", result)
	}
	if n := len(f.h.transactions.records); n != 1 {
		t.Errorf("%d pushed requests stored, want only the first: none once the next nonce failed", n)
	}
	events := f.h.audit.all()
	if last := events[len(events)-1]; last.Type != server.AuditEventPushAuthorizationRequest || last.Outcome != server.AuditOutcomeFailure || last.Description != string(server.ErrorServerError) {
		t.Errorf("last audit event = %+v, want a failed push, server_error", last)
	}
}
