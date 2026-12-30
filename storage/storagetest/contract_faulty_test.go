package storagetest_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
	"go.idfoundry.dev/fapigo/storage/storagetest"
)

// The stores below each break one promise a contract suite checks, as a
// first attempt at a database-backed store would: they read a record,
// decide, and write in separate steps, or leave out a condition. They
// prove the suites catch it: a suite only ever run against correct stores
// may check nothing.

// interleave is the gap a faulty store leaves between its read and its
// write, long enough for the suite's concurrent callers to fall into it.
func interleave() { time.Sleep(20 * time.Millisecond) }

// racyReplayStore checks a digest and records it in two steps.
type racyReplayStore struct{ *refReplayStore }

func (s racyReplayStore) UseOnce(ctx context.Context, use storage.ReplayUse) error {
	s.mu.Lock()
	used := s.seen[use.Namespace][use.Digest]
	s.mu.Unlock()
	if used {
		return errors.New("replay detected")
	}
	interleave()
	_ = s.refReplayStore.UseOnce(ctx, use)
	return nil
}

// sharedNamespaceReplayStore keys every use by its digest alone.
type sharedNamespaceReplayStore struct{ *refReplayStore }

func (s sharedNamespaceReplayStore) UseOnce(ctx context.Context, use storage.ReplayUse) error {
	use.Namespace = "all"
	return s.refReplayStore.UseOnce(ctx, use)
}

// racyGrantStore reads an authorization code and marks it redeemed in two
// steps.
type racyGrantStore struct{ *refGrantStore }

func (s racyGrantStore) RedeemAuthorizationCode(ctx context.Context, r storage.AuthorizationCodeRedemption) (storage.RedeemedAuthorizationCode, error) {
	s.mu.Lock()
	code, known := s.codes[r.CodeHash]
	redeemed := s.redeemed[r.CodeHash]
	s.mu.Unlock()
	if !known || redeemed || (r.ClientID != "" && r.ClientID != code.ClientID) {
		return s.refGrantStore.RedeemAuthorizationCode(ctx, r)
	}
	interleave()
	_, _ = s.refGrantStore.RedeemAuthorizationCode(ctx, r)
	return storage.RedeemedAuthorizationCode{ClientID: code.ClientID, Grant: code.Grant, ExpiresAt: code.ExpiresAt}, nil
}

// forgetfulGrantStore answers a reused code as an unknown one, so nothing
// it issued is revoked.
type forgetfulGrantStore struct{ *refGrantStore }

func (s forgetfulGrantStore) RedeemAuthorizationCode(ctx context.Context, r storage.AuthorizationCodeRedemption) (storage.RedeemedAuthorizationCode, error) {
	redeemed, err := s.refGrantStore.RedeemAuthorizationCode(ctx, r)
	var reused *storage.AuthorizationCodeAlreadyRedeemedError
	if errors.As(err, &reused) {
		return storage.RedeemedAuthorizationCode{}, errors.New("unknown code")
	}
	return redeemed, err
}

// zeroHashGrantStore records a redemption that issued no refresh token
// as one that issued the token with the zero hash.
type zeroHashGrantStore struct{ *refGrantStore }

func (s zeroHashGrantStore) RecordIssuedTokens(ctx context.Context, tokens storage.IssuedTokens) error {
	if tokens.RefreshTokenHash == nil {
		tokens.RefreshTokenHash = new([32]byte)
	}
	return s.refGrantStore.RecordIssuedTokens(ctx, tokens)
}

// racyTransactionStore reads an interaction and marks it completed in two
// steps.
type racyTransactionStore struct{ *refTransactionStore }

func (s racyTransactionStore) CompleteAuthorization(ctx context.Context, txn storage.CompleteAuthorizationTransaction) (storage.CompletedInteraction, error) {
	s.mu.Lock()
	pending, known := s.byHandle[txn.Handle]
	consumed := s.handleConsumed[txn.Handle] || s.referenceCompleted[pending.reference]
	s.mu.Unlock()
	if !known || consumed {
		return s.refTransactionStore.CompleteAuthorization(ctx, txn)
	}
	interleave()
	_, _ = s.refTransactionStore.CompleteAuthorization(ctx, txn)
	return pending.interaction, nil
}

// racySessionStore reads a session and deletes it in two steps.
type racySessionStore struct{ *refSessionStore }

func (s racySessionStore) Consume(ctx context.Context, c storage.SessionConsumption) (storage.ConsumedSession, error) {
	s.mu.Lock()
	session, known := s.sessions[c.State]
	s.mu.Unlock()
	if !known {
		return storage.ConsumedSession{}, errors.New("unknown state")
	}
	interleave()
	_, _ = s.refSessionStore.Consume(ctx, c)
	return storage.ConsumedSession{Record: session.Record, ExpiresAt: session.ExpiresAt}, nil
}

// racyBackchannelStore reads an approved request and marks it redeemed in
// two steps.
type racyBackchannelStore struct {
	*refBackchannelAuthenticationStore
}

func (s racyBackchannelStore) PollBackchannelAuthentication(ctx context.Context, poll storage.PollBackchannelAuthentication) (storage.PolledBackchannelAuthentication, error) {
	s.mu.Lock()
	rec := s.byAuthReqIDHash[poll.AuthReqIDHash]
	approved := rec != nil && rec.status == storage.BackchannelAuthenticationApproved && !rec.redeemed && !rec.polledBefore &&
		poll.Now.Before(rec.record.ExpiresAt) && (poll.ClientID == "" || poll.ClientID == rec.record.ClientID)
	s.mu.Unlock()
	if !approved {
		return s.refBackchannelAuthenticationStore.PollBackchannelAuthentication(ctx, poll)
	}
	interleave()
	_, _ = s.refBackchannelAuthenticationStore.PollBackchannelAuthentication(ctx, poll)
	return storage.PolledBackchannelAuthentication{Status: storage.BackchannelAuthenticationApproved, ClientID: rec.record.ClientID, Request: rec.record.Request, Grant: rec.grant}, nil
}

// keyOnlyGrantRegistry answers a listing by key with the key alone, as
// a store that took the lookup for a question of whether the entry is
// there would. Issuance asks no more of it, but a grant is withdrawn
// from the entry's Record.
type keyOnlyGrantRegistry struct{ *memstore.GrantRegistry }

func (r keyOnlyGrantRegistry) ListGrants(ctx context.Context, listing storage.GrantListing) ([]storage.GrantEntry, error) {
	entries, err := r.GrantRegistry.ListGrants(ctx, listing)
	if listing.Key == "" {
		return entries, err
	}
	for i := range entries {
		entries[i] = storage.GrantEntry{Key: entries[i].Key}
	}
	return entries, err
}

// faultyStore is a store with one fault: suite runs its contract against
// it, and caught names the check that must fail.
type faultyStore struct {
	suite  func(*testing.T)
	caught string
}

func faultyStores() map[string]faultyStore {
	return map[string]faultyStore{
		"replay_check_then_record": {func(t *testing.T) {
			storagetest.TestReplayStoreContract(t, func() storage.ReplayStore { return racyReplayStore{newRefReplayStore()} })
		}, "ConcurrentUseOnceHasExactlyOneWinner"},
		"replay_without_namespaces": {func(t *testing.T) {
			storagetest.TestReplayStoreContract(t, func() storage.ReplayStore { return sharedNamespaceReplayStore{newRefReplayStore()} })
		}, "SameDigestInDifferentNamespaceSucceeds"},
		"code_read_then_redeem": {func(t *testing.T) {
			storagetest.TestGrantStoreContract(t, func() storage.GrantStore { return racyGrantStore{newRefGrantStore()} })
		}, "ConcurrentRedeemAuthorizationCodeHasExactlyOneWinner"},
		"code_reuse_unreported": {func(t *testing.T) {
			storagetest.TestGrantStoreContract(t, func() storage.GrantStore { return forgetfulGrantStore{newRefGrantStore()} })
		}, "RedeemAuthorizationCodeReuseReportsIssuedTokens"},
		"code_reports_a_refresh_token_never_issued": {func(t *testing.T) {
			storagetest.TestGrantStoreContract(t, func() storage.GrantStore { return zeroHashGrantStore{newRefGrantStore()} })
		}, "RecordIssuedTokensWithoutARefreshTokenReportsNone"},
		"interaction_read_then_complete": {func(t *testing.T) {
			storagetest.TestTransactionStoreContract(t, func() storage.TransactionStore { return racyTransactionStore{newRefTransactionStore()} })
		}, "ConcurrentCompleteAuthorizationHasExactlyOneWinner"},
		"session_read_then_delete": {func(t *testing.T) {
			storagetest.TestSessionStoreContract(t, func() storage.SessionStore { return racySessionStore{newRefSessionStore()} })
		}, "ConcurrentConsumeHasExactlyOneWinner"},
		"ciba_read_then_redeem": {func(t *testing.T) {
			storagetest.TestBackchannelAuthenticationStoreContract(t, func() storage.BackchannelAuthenticationStore {
				return racyBackchannelStore{newRefBackchannelAuthenticationStore()}
			})
		}, "ConcurrentPollAfterApprovedHasExactlyOneWinner"},
		"grant_listed_by_key_without_its_record": {func(t *testing.T) {
			storagetest.TestGrantRegistryContract(t, func() storage.GrantRegistry { return keyOnlyGrantRegistry{memstore.NewGrantRegistry()} })
		}, "ListByKeyReturnsTheEntry"},
	}
}

// faultyStoreEnv makes this test binary run a contract suite against one
// of faultyStores in a child process, so the parent can check that it
// fails without failing itself.
const faultyStoreEnv = "FAPIGO_TEST_FAULTY_STORE"

// TestContractsCatchFaultyStores: each contract suite fails a store with a
// fault its interface forbids, on the check for that fault: above all a
// single-use operation that reads and writes in two steps, which works
// until two requests race.
func TestContractsCatchFaultyStores(t *testing.T) {
	if name := os.Getenv(faultyStoreEnv); name != "" {
		faultyStores()[name].suite(t)
		return
	}
	for name, store := range faultyStores() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command(os.Args[0], "-test.run=^TestContractsCatchFaultyStores$", "-test.v")
			cmd.Env = append(os.Environ(), faultyStoreEnv+"="+name)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the contract passed a faulty store (err %v):\n%s", err, out)
			}
			if !strings.Contains(string(out), "--- FAIL: TestContractsCatchFaultyStores/"+store.caught+" ") {
				t.Errorf("the contract's %s check didn't fail:\n%s", store.caught, out)
			}
		})
	}
}

// TestFaultyStoresAreOtherwiseCorrect: used by one caller at a time, the
// racy stores behave, so what the contracts catch in them is the race.
func TestFaultyStoresAreOtherwiseCorrect(t *testing.T) {
	ctx, replay := context.Background(), racyReplayStore{newRefReplayStore()}
	use := storage.ReplayUse{Namespace: "test:ns", Digest: sha256.Sum256([]byte("jti")), ExpiresAt: time.Now().Add(time.Minute)}
	if first, second := replay.UseOnce(ctx, use), replay.UseOnce(ctx, use); first != nil || second == nil {
		t.Errorf("UseOnce in turn = %v, %v, want the second refused", first, second)
	}
	grants := racyGrantStore{newRefGrantStore()}
	hash := sha256.Sum256([]byte("code"))
	if err := grants.CreateAuthorizationCode(ctx, storage.NewAuthorizationCode{CodeHash: hash, ClientID: "c", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	redeem := func() error {
		_, err := grants.RedeemAuthorizationCode(ctx, storage.AuthorizationCodeRedemption{CodeHash: hash, ClientID: "c"})
		return err
	}
	if first, second := redeem(), redeem(); first != nil || second == nil {
		t.Errorf("RedeemAuthorizationCode in turn = %v, %v, want the second refused", first, second)
	}
}
