package server_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// recordingGrantStore is a fakeGrantStore that is also a
// storage.IssuedTokensRecorder, logging the calls a code exchange makes
// after redeeming the code. beforeCreateRefreshToken, if set, runs at the
// start of CreateRefreshToken, outside every lock — the point between
// redeeming a code and recording what it issued — and
// beforeRecordIssuedTokens at the start of RecordIssuedTokens, once both
// tokens are issued but before they're recorded.
type recordingGrantStore struct {
	*fakeGrantStore

	mu    sync.Mutex
	calls []string
	// recorded is RecordIssuedTokens' last arguments.
	recorded struct {
		codeHash                         [32]byte
		accessKey                        string
		accessExpiresAt, refreshExpireAt time.Time
		refreshHash                      [32]byte
	}

	beforeCreateRefreshToken func()
	beforeRecordIssuedTokens func()
	// failCreateRefreshToken, if set, is what CreateRefreshToken returns.
	failCreateRefreshToken error
	// failRecordIssuedTokens, if set, is what RecordIssuedTokens returns,
	// recording nothing.
	failRecordIssuedTokens error
}

func (r *recordingGrantStore) log(call string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
}

func (r *recordingGrantStore) loggedCalls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

func (r *recordingGrantStore) CreateRefreshToken(ctx context.Context, tok storage.NewRefreshToken) error {
	if hook := r.beforeCreateRefreshToken; hook != nil {
		r.beforeCreateRefreshToken = nil
		hook()
	}
	r.log("CreateRefreshToken")
	if r.failCreateRefreshToken != nil {
		return r.failCreateRefreshToken
	}
	return r.fakeGrantStore.CreateRefreshToken(ctx, tok)
}

func (r *recordingGrantStore) RecordIssuedAccessToken(ctx context.Context, codeHash [32]byte, key string, expiresAt time.Time) error {
	r.log("RecordIssuedAccessToken")
	return r.fakeGrantStore.RecordIssuedAccessToken(ctx, codeHash, key, expiresAt)
}

func (r *recordingGrantStore) RecordIssuedRefreshToken(ctx context.Context, codeHash, refreshTokenHash [32]byte, expiresAt time.Time) error {
	r.log("RecordIssuedRefreshToken")
	return r.fakeGrantStore.RecordIssuedRefreshToken(ctx, codeHash, refreshTokenHash, expiresAt)
}

func (r *recordingGrantStore) RecordIssuedTokens(ctx context.Context, codeHash [32]byte, accessKey string, accessExpiresAt time.Time, refreshHash [32]byte, refreshExpiresAt time.Time) error {
	if hook := r.beforeRecordIssuedTokens; hook != nil {
		r.beforeRecordIssuedTokens = nil
		hook()
	}
	r.log("RecordIssuedTokens")
	if r.failRecordIssuedTokens != nil {
		return r.failRecordIssuedTokens
	}
	r.mu.Lock()
	r.recorded.codeHash, r.recorded.accessKey, r.recorded.accessExpiresAt = codeHash, accessKey, accessExpiresAt
	r.recorded.refreshHash, r.recorded.refreshExpireAt = refreshHash, refreshExpiresAt
	r.mu.Unlock()
	if err := r.fakeGrantStore.RecordIssuedAccessToken(ctx, codeHash, accessKey, accessExpiresAt); err != nil {
		return err
	}
	return r.fakeGrantStore.RecordIssuedRefreshToken(ctx, codeHash, refreshHash, refreshExpiresAt)
}

// newRecordingHarness is newHarness with its grant store wrapped in a
// recordingGrantStore, so the server finds a storage.IssuedTokensRecorder.
func newRecordingHarness(t *testing.T) (harness, *recordingGrantStore) {
	t.Helper()
	h := newHarness(t, server.ProfileFAPISecurity, true)
	store := &recordingGrantStore{fakeGrantStore: h.grants}
	deps := h.deps
	deps.Grants = store
	srv, err := server.New(h.cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server = srv
	h.deps = deps
	return h, store
}

func exchangeCode(t *testing.T, h harness, code string, dpopKey *ecdsa.PrivateKey) (server.TokenResult, error) {
	t.Helper()
	return h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
}

func accessTokenJTI(t *testing.T, h harness, accessToken string) string {
	t.Helper()
	parsed, err := token.ParseAccessToken(accessToken)
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	validated, err := parsed.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer,
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	return validated.JTI
}

// TestExchangeAuthorizationCodeRecordsBothTokensInOneWrite: with a
// storage.IssuedTokensRecorder grant store and a refresh token to issue,
// the exchange issues the refresh token first and records both tokens in
// one RecordIssuedTokens call, with the same values the two-call form
// records; without "offline_access" it records the access token alone,
// as before.
func TestExchangeAuthorizationCodeRecordsBothTokensInOneWrite(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope []string
		want  []string
	}{
		{"WithRefreshToken", []string{"openid", "accounts", "offline_access"}, []string{"CreateRefreshToken", "RecordIssuedTokens"}},
		{"WithoutRefreshToken", []string{"openid", "accounts"}, []string{"RecordIssuedAccessToken"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := newRecordingHarness(t)
			code := completeSuccessfulAuthorization(t, h, tc.scope)
			result, err := exchangeCode(t, h, code, generateKey(t))
			if err != nil {
				t.Fatalf("ExchangeAuthorizationCode: %v", err)
			}
			if got := store.loggedCalls(); !slices.Equal(got, tc.want) {
				t.Fatalf("grant store calls = %v, want %v", got, tc.want)
			}
			if result.HasRefreshToken {
				requireRecordedTokens(t, h, store, code, result)
			}
		})
	}
}

// requireRecordedTokens fails unless store's RecordIssuedTokens call
// recorded code's exchange result, with each token's lifetime.
func requireRecordedTokens(t *testing.T, h harness, store *recordingGrantStore, code string, result server.TokenResult) {
	t.Helper()
	got := store.recorded
	wantCodeHash := server.AuthorizationCodeHash(testIssuer, code, testCodeChallenge, testRedirectURI)
	if got.codeHash != wantCodeHash || got.accessKey != accessTokenJTI(t, h, result.AccessToken.Reveal()) ||
		got.refreshHash != server.RefreshTokenHash(testIssuer, result.RefreshToken.Reveal()) {
		t.Fatalf("RecordIssuedTokens recorded code %x, access key %q, refresh hash %x; want the exchange's code and tokens", got.codeHash, got.accessKey, got.refreshHash)
	}
	if !got.accessExpiresAt.Equal(h.now.Add(h.cfg.Limits.AccessTokenLifetime)) || !got.refreshExpireAt.Equal(h.now.Add(h.cfg.Limits.RefreshTokenLifetime)) {
		t.Fatalf("RecordIssuedTokens expiries = %v, %v, want now plus each token's lifetime", got.accessExpiresAt, got.refreshExpireAt)
	}
}

// TestCodeReuseRevokesTokensRecordedInOneWrite is
// TestExchangeAuthorizationCodeReuseRevokesRefreshToken over a
// storage.IssuedTokensRecorder: a reuse after the exchange revokes the
// access token by its key and the refresh token itself (RFC 6749
// §4.1.2).
func TestCodeReuseRevokesTokensRecordedInOneWrite(t *testing.T) {
	h, _ := newRecordingHarness(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	first, err := exchangeCode(t, h, code, generateKey(t))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if _, err := exchangeCode(t, h, code, generateKey(t)); err == nil {
		t.Fatal("second ExchangeAuthorizationCode (reused code) = nil error, want error")
	}
	if jti := accessTokenJTI(t, h, first.AccessToken.Reveal()); !slices.Contains(h.revocation.all(), jti) {
		t.Fatalf("Revoke calls = %v, want the first access token's jti %q among them", h.revocation.all(), jti)
	}
	refreshHash := server.RefreshTokenHash(testIssuer, first.RefreshToken.Reveal())
	h.grants.mu.Lock()
	revoked := h.grants.refreshRevoked[refreshHash]
	h.grants.mu.Unlock()
	if !revoked {
		t.Fatal("the first refresh token wasn't revoked")
	}
}

// TestCodeReuseBeforeTheRecordStillEndsTheTokens: a reuse that reads the
// code after it was redeemed but before RecordIssuedTokens has recorded
// what it issued finds no token keys to revoke — as a reuse before
// RecordIssuedAccessToken does in the two-call form — yet the first
// exchange issues nothing usable. The reuse revokes the code's grant: one
// before the refresh token is stored is found when the exchange checks
// the grant again once it has stored the token, so the exchange
// withdraws it and fails; one after that check lets the exchange return
// both tokens, and each is refused for the grant it carries. Without the
// reuse, the tokens work.
func TestCodeReuseBeforeTheRecordStillEndsTheTokens(t *testing.T) {
	t.Run("NoReuse", func(t *testing.T) {
		verifyErr, refreshErr := useTokensAfterExchange(t, false)
		if verifyErr != nil || refreshErr != nil {
			t.Fatalf("Verify = %v, RefreshAccessToken = %v, want both to succeed", verifyErr, refreshErr)
		}
	})
	t.Run("ReuseMidExchange", testReuseMidExchange)
	t.Run("ReuseOnceTheTokensAreIssued", func(t *testing.T) {
		verifyErr, refreshErr := useTokensAfterExchange(t, true)
		requireInvalidToken(t, verifyErr, "access token issued before the reuse")
		if refreshErr == nil {
			t.Fatal("RefreshAccessToken with a refresh token issued before the reuse = nil error, want the grant refused")
		}
	})
}

// testReuseMidExchange reuses a code mid-exchange, between its
// redemption and RecordIssuedTokens, and checks the exchange fails with
// invalid_grant, recording nothing, and withdraws the refresh token it
// stored.
func testReuseMidExchange(t *testing.T) {
	h, store := newRecordingHarness(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	var reuseErr error
	store.beforeCreateRefreshToken = func() {
		_, reuseErr = exchangeCode(t, h, code, generateKey(t))
	}
	_, err := exchangeCode(t, h, code, generateKey(t))
	if reuseErr == nil {
		t.Fatal("ExchangeAuthorizationCode reusing the code mid-exchange = nil error, want error")
	}
	if err == nil || serverErrorCode(t, err) != server.ErrorInvalidGrant {
		t.Fatalf("ExchangeAuthorizationCode with its code reused mid-exchange = %v, want invalid_grant, issuing nothing", err)
	}
	if got := store.loggedCalls(); !slices.Equal(got, []string{"CreateRefreshToken"}) {
		t.Fatalf("grant store calls = %v, want the refresh token stored, and nothing recorded", got)
	}
	h.grants.mu.Lock()
	defer h.grants.mu.Unlock()
	if len(h.grants.refreshTokens) != 1 || !h.grants.refreshRevoked[h.grants.refreshTokens[0].TokenHash] {
		t.Errorf("%d refresh tokens stored, revoked: %v; want the one stored as its code was reused, withdrawn", len(h.grants.refreshTokens), h.grants.refreshRevoked)
	}
}

// useTokensAfterExchange exchanges a code with "offline_access" over a
// recordingGrantStore — reusing the code once both tokens are issued,
// before RecordIssuedTokens records them, when reuse is set — and then
// uses both tokens: the access token at a resource server, the refresh
// token to refresh.
func useTokensAfterExchange(t *testing.T, reuse bool) (verifyErr, refreshErr error) {
	t.Helper()
	h, store := newRecordingHarness(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	var reuseErr error
	if reuse {
		store.beforeRecordIssuedTokens = func() {
			_, reuseErr = exchangeCode(t, h, code, generateKey(t))
		}
	}
	dpopKey := generateKey(t)
	first, err := exchangeCode(t, h, code, dpopKey)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if reuse && reuseErr == nil {
		t.Fatal("ExchangeAuthorizationCode reusing the code once the tokens were issued = nil error, want error")
	}
	if got := store.loggedCalls(); !slices.Equal(got, []string{"CreateRefreshToken", "RecordIssuedTokens"}) {
		t.Fatalf("grant store calls = %v, want the refresh token issued, then both tokens recorded", got)
	}
	verifyErr = verifyWithDPoP(t, embedderResourceVerifier(t, h, nil), dpopKey, first.AccessToken.Reveal(), h.now)
	_, refreshErr = h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), first.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	return verifyErr, refreshErr
}

// TestExchangeAuthorizationCodeRecordsNothingWhenIssuanceFails: with a
// storage.IssuedTokensRecorder, an exchange whose refresh token or
// access token can't be issued fails with server_error and records
// nothing against the code.
func TestExchangeAuthorizationCodeRecordsNothingWhenIssuanceFails(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(h *harness, store *recordingGrantStore)
	}{
		{"RefreshToken", func(_ *harness, store *recordingGrantStore) {
			store.failCreateRefreshToken = errors.New("store down")
		}},
		{"AccessToken", func(h *harness, _ *recordingGrantStore) {
			deps := h.deps
			deps.AccessTokens = failingAccessTokenIssuer{}
			srv, err := server.New(h.cfg, deps)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			h.server = srv
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := newRecordingHarness(t)
			tc.configure(&h, store)
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
			_, err := exchangeCode(t, h, code, generateKey(t))
			var serr *server.Error
			if !errors.As(err, &serr) || serr.Code() != server.ErrorServerError {
				t.Fatalf("ExchangeAuthorizationCode = %v, want server_error", err)
			}
			if got := store.loggedCalls(); !slices.Equal(got, []string{"CreateRefreshToken"}) {
				t.Fatalf("grant store calls = %v, want only the refresh token's creation", got)
			}
		})
	}
}

// TestExchangeAuthorizationCodeWithdrawsTheRefreshTokenWhenIssuanceFails:
// with a storage.IssuedTokensRecorder the refresh token is stored first,
// so an exchange whose access token or ID token then fails to issue
// answers server_error and revokes the stored refresh token, which it
// never delivers, rather than leaving it in the store until a retry of
// the code revokes it as a reuse, or it expires.
func TestExchangeAuthorizationCodeWithdrawsTheRefreshTokenWhenIssuanceFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fail makes the exchange's issuance fail, once its code is
		// issued.
		fail  func(t *testing.T, h *harness)
		calls []string
	}{
		{"AccessToken", func(t *testing.T, h *harness) {
			deps := h.deps
			deps.AccessTokens = failingAccessTokenIssuer{}
			srv, err := server.New(h.cfg, deps)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			h.server = srv
		}, []string{"CreateRefreshToken"}},
		// Registered after its request for an encryption pair the server
		// doesn't encrypt with, the client can't be issued its ID token.
		{"IDToken", func(t *testing.T, h *harness) {
			h.clients.clients[testClientID] = idTokenEncryptionClient(t, fapi.RSAOAEP256, fapi.A256GCM)
		}, []string{"CreateRefreshToken", "RecordIssuedTokens"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := newRecordingHarness(t)
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
			tc.fail(t, &h)
			_, err := exchangeCode(t, h, code, generateKey(t))
			if c := serverErrorCode(t, err); c != server.ErrorServerError {
				t.Fatalf("ExchangeAuthorizationCode = %q, want server_error", c)
			}
			if got := store.loggedCalls(); !slices.Equal(got, tc.calls) {
				t.Fatalf("grant store calls = %v, want %v", got, tc.calls)
			}
			h.grants.mu.Lock()
			defer h.grants.mu.Unlock()
			if n := len(h.grants.refreshTokens); n != 1 {
				t.Fatalf("%d refresh tokens stored, want 1", n)
			}
			if !h.grants.refreshRevoked[h.grants.refreshTokens[0].TokenHash] {
				t.Fatal("the undelivered refresh token wasn't revoked")
			}
		})
	}
}

// TestRecordIssuedTokensFailureLeavesNoTokenPastAReuse: the record of
// what an exchange issued is best effort, so an exchange whose
// RecordIssuedTokens fails still delivers both tokens, which work. A
// reuse of the code then finds no token keys recorded against it, but
// each token carries the code grant ID, which the reuse revokes, so
// both are refused all the same.
func TestRecordIssuedTokensFailureLeavesNoTokenPastAReuse(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "NoReuse", true: "Reuse"}[reuse], func(t *testing.T) {
			h, store := newRecordingHarness(t)
			store.failRecordIssuedTokens = errors.New("store down")
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
			dpopKey := generateKey(t)
			first := exchangeDespiteFailedRecord(t, h, store, code, dpopKey)
			if reuse {
				_, err := exchangeCode(t, h, code, generateKey(t))
				requireInvalidGrant(t, err)
			}
			verifyErr := verifyWithDPoP(t, embedderResourceVerifier(t, h, nil), dpopKey, first.AccessToken.Reveal(), h.now)
			_, refreshErr := h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
				HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), first.RefreshToken.Reveal(), "")},
				DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
			})
			if !reuse {
				if verifyErr != nil || refreshErr != nil {
					t.Fatalf("Verify = %v, RefreshAccessToken = %v, want both to succeed", verifyErr, refreshErr)
				}
				return
			}
			requireInvalidToken(t, verifyErr, "access token from a reused code whose record failed")
			if refreshErr == nil {
				t.Fatal("RefreshAccessToken with a refresh token from a reused code whose record failed = nil error, want the grant refused")
			}
		})
	}
}

// exchangeDespiteFailedRecord exchanges code for its tokens, store
// failing the record of what the exchange issued, and fails unless both
// tokens are delivered all the same, the refresh token stored first.
func exchangeDespiteFailedRecord(t *testing.T, h harness, store *recordingGrantStore, code string, dpopKey *ecdsa.PrivateKey) server.TokenResult {
	t.Helper()
	result, err := exchangeCode(t, h, code, dpopKey)
	if err != nil || !result.HasRefreshToken {
		t.Fatalf("ExchangeAuthorizationCode = %v (refresh token %v), want both tokens despite the failed record", err, result.HasRefreshToken)
	}
	if got := store.loggedCalls(); !slices.Equal(got, []string{"CreateRefreshToken", "RecordIssuedTokens"}) {
		t.Fatalf("grant store calls = %v, want the refresh token stored, then the failed record", got)
	}
	return result
}

// TestUnwithdrawnRefreshTokenIsRevokedByARetry: with a
// storage.IssuedTokensRecorder, an exchange whose ID token fails after
// both tokens are recorded withdraws the refresh token it stored; when
// the store fails that revocation too, the exchange still answers
// server_error, delivering nothing, and the refresh token stays recorded
// against the code, so the client's retry of the code, a reuse, revokes
// it.
func TestUnwithdrawnRefreshTokenIsRevokedByARetry(t *testing.T) {
	h, store := newRecordingHarness(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	registered := h.clients.clients[testClientID]
	h.clients.clients[testClientID] = idTokenEncryptionClient(t, fapi.RSAOAEP256, fapi.A256GCM)
	h.grants.mu.Lock()
	h.grants.failRevokeRefresh = errors.New("store down")
	h.grants.mu.Unlock()
	dpopKey := generateKey(t)
	result, err := exchangeCode(t, h, code, dpopKey)
	if c := serverErrorCode(t, err); c != server.ErrorServerError || result.HasRefreshToken {
		t.Fatalf("ExchangeAuthorizationCode = %q (refresh token %v), want server_error delivering nothing", c, result.HasRefreshToken)
	}
	if got := store.loggedCalls(); !slices.Equal(got, []string{"CreateRefreshToken", "RecordIssuedTokens"}) {
		t.Fatalf("grant store calls = %v, want the refresh token stored and recorded", got)
	}
	h.grants.mu.Lock()
	if n := len(h.grants.refreshTokens); n != 1 {
		h.grants.mu.Unlock()
		t.Fatalf("%d refresh tokens stored, want 1", n)
	}
	stored := h.grants.refreshTokens[0].TokenHash
	if h.grants.refreshRevoked[stored] {
		h.grants.mu.Unlock()
		t.Fatal("the refresh token was revoked although the store failed the revocation")
	}
	h.grants.failRevokeRefresh = nil
	h.grants.mu.Unlock()

	h.clients.clients[testClientID] = registered
	_, err = exchangeCode(t, h, code, dpopKey)
	requireInvalidGrant(t, err)
	h.grants.mu.Lock()
	defer h.grants.mu.Unlock()
	if !h.grants.refreshRevoked[stored] {
		t.Fatal("the retry of the code didn't revoke the refresh token its failed exchange left")
	}
}

// loggingWriteOnlySink is a Dependencies.Revocation the server can only
// write to — it has Revoke and no IsRevoked, so no code grant ID is
// issued — logging what it's told to revoke in sink.
type loggingWriteOnlySink struct{ sink *fakeRevocationSink }

func (w loggingWriteOnlySink) Revoke(ctx context.Context, key string, expiresAt time.Time) error {
	return w.sink.Revoke(ctx, key, expiresAt)
}

// TestCodeReuseDuringRefreshTokenCreationRevokesTheAccessTokenWithAWriteOnlySink:
// with a storage.IssuedTokensRecorder grant store but a write-only
// revocation sink, the tokens carry no code grant ID, so the exchange
// keeps the two-call form: the access token is issued and recorded
// before the refresh token is created. A reuse landing during
// CreateRefreshToken then still finds the access token's key, and
// revokes it (RFC 6749 §4.1.2).
func TestCodeReuseDuringRefreshTokenCreationRevokesTheAccessTokenWithAWriteOnlySink(t *testing.T) {
	h, store := newRecordingHarness(t)
	sink := loggingWriteOnlySink{sink: h.revocation}
	deps := h.deps
	deps.Revocation = sink
	srv, err := server.New(h.cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server = srv
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	var reuseErr error
	store.beforeCreateRefreshToken = func() {
		_, reuseErr = exchangeCode(t, h, code, generateKey(t))
	}
	first, err := exchangeCode(t, h, code, generateKey(t))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if reuseErr == nil {
		t.Fatal("ExchangeAuthorizationCode reusing the code mid-exchange = nil error, want error")
	}
	want := []string{"RecordIssuedAccessToken", "CreateRefreshToken", "RecordIssuedRefreshToken"}
	if got := store.loggedCalls(); !slices.Equal(got, want) {
		t.Fatalf("grant store calls = %v, want %v", got, want)
	}
	if jti := accessTokenJTI(t, h, first.AccessToken.Reveal()); !slices.Contains(h.revocation.all(), jti) {
		t.Fatalf("Revoke calls = %v, want the first access token's jti %q among them", h.revocation.all(), jti)
	}
}
