package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// recordingNonceStore is a memstore.NonceStore that counts the nonces
// it is asked to store and keeps every value it is asked to look up.
type recordingNonceStore struct {
	*memstore.NonceStore
	mu      sync.Mutex
	issued  int
	lookups []string
}

func (s *recordingNonceStore) Issue(ctx context.Context, issuance storage.NonceIssuance) error {
	s.mu.Lock()
	s.issued++
	s.mu.Unlock()
	return s.NonceStore.Issue(ctx, issuance)
}

func (s *recordingNonceStore) Lookup(ctx context.Context, lookup storage.NonceLookup) (storage.NonceRecord, error) {
	s.mu.Lock()
	s.lookups = append(s.lookups, lookup.Nonce)
	s.mu.Unlock()
	return s.NonceStore.Lookup(ctx, lookup)
}

func (s *recordingNonceStore) issues() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issued
}

// newCountingTokenRequestDPoPVerifier is a development
// TokenRequestDPoPVerifier for testTokenEndpoint issuing nonces, over
// stores counting what it writes to them.
func newCountingTokenRequestDPoPVerifier(t *testing.T, now time.Time) (*server.TokenRequestDPoPVerifier, *countingReplayStore, *recordingNonceStore) {
	t.Helper()
	replay := &countingReplayStore{fakeReplayStore: &fakeReplayStore{}}
	nonces := &recordingNonceStore{NonceStore: memstore.NewNonceStore()}
	v, _ := newTokenRequestDPoPVerifier(t, replay, now, func(cfg *server.TokenRequestDPoPConfig, deps *server.TokenRequestDPoPDependencies) {
		cfg.Limits.DPoPNonceLifetime = time.Minute
		deps.Nonces, deps.Random = nonces, rand.Reader
	})
	return v, replay, nonces
}

// TestTokenRequestDPoPVerifierWritesForVerifiedProofsOnly counts what a
// clientless verifier, which no client authentication stands in front
// of, writes for its callers. A proof it refuses writes neither a jti
// record nor a nonce, and its refusal carries no nonce. Challenging
// proofs that carry no nonce stores one nonce between them, the one
// every challenge hands out, not one per request. A proof carrying that
// nonce is accepted, recording its jti once and storing no further
// nonce.
func TestTokenRequestDPoPVerifierWritesForVerifiedProofsOnly(t *testing.T) {
	now := time.Now()
	ctx := context.Background()
	v, replay, nonces := newCountingTokenRequestDPoPVerifier(t, now)
	dpopKey := generateKey(t)

	for name, req := range map[string]func() server.TokenEndpointRequest{
		"no proof": func() server.TokenEndpointRequest { return clientlessTokenRequest(t) },
		"two proofs": func() server.TokenEndpointRequest {
			return clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", now), dpopProofAt(t, dpopKey, testTokenEndpoint, "", now))
		},
		"another endpoint": func() server.TokenEndpointRequest {
			return clientlessTokenRequest(t, dpopProofAt(t, dpopKey, "https://as.example/par", "", now))
		},
		"another method": func() server.TokenEndpointRequest {
			return clientlessTokenRequest(t, dpopProofForMethod(t, dpopKey, "GET", now))
		},
		"stale": func() server.TokenEndpointRequest {
			return clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", now.Add(-time.Hour)))
		},
		"no iat": func() server.TokenEndpointRequest {
			return clientlessTokenRequest(t, dpopProofWithoutIssuedAt(t, testTokenEndpoint))
		},
		"alias route": func() server.TokenEndpointRequest {
			r := clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenAlias, "", now))
			r.SetEndpointRoute(server.MTLSEndpointAlias)
			return r
		},
	} {
		_, err := v.Verify(ctx, req())
		var serr *server.Error
		if !errors.As(err, &serr) || serr.Code() == server.ErrorUseDPoPNonce || serr.NextDPoPNonce() != "" {
			t.Errorf("%s: Verify = %v, want it refused, with no nonce", name, err)
		}
	}
	if got := replay.uses.Load(); got != 0 {
		t.Errorf("replay writes for refused proofs = %d, want 0", got)
	}
	if got := nonces.issues(); got != 0 {
		t.Errorf("nonces stored for refused proofs = %d, want 0", got)
	}

	current := threeChallengesNonce(t, v, dpopKey, now)
	if got := nonces.issues(); got != 1 {
		t.Errorf("nonces stored for three challenges = %d, want 1", got)
	}

	before := replay.uses.Load()
	binding, err := v.Verify(ctx, clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, current, now)))
	if err != nil {
		t.Fatalf("Verify(with the nonce): %v", err)
	}
	if binding.NextDPoPNonce != current {
		t.Errorf("NextDPoPNonce = %q, want the current nonce %q", binding.NextDPoPNonce, current)
	}
	if got := replay.uses.Load() - before; got != 1 {
		t.Errorf("replay writes for an accepted proof = %d, want 1", got)
	}
	if got := nonces.issues(); got != 1 {
		t.Errorf("nonces stored after an accepted proof = %d, want still 1", got)
	}
}

// threeChallengesNonce presents three proofs with no nonce to v, and
// returns the nonce it challenges them with, failing unless each
// challenge is a 400 use_dpop_nonce carrying that same one.
func threeChallengesNonce(t *testing.T, v *server.TokenRequestDPoPVerifier, dpopKey *ecdsa.PrivateKey, now time.Time) string {
	t.Helper()
	var current string
	for i := range 3 {
		_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", now)))
		var challenge *server.Error
		if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.HTTPStatus() != 400 || challenge.NextDPoPNonce() == "" {
			t.Fatalf("Verify(no nonce) #%d = %v, want a 400 use_dpop_nonce carrying a nonce", i+1, err)
		}
		if current != "" && challenge.NextDPoPNonce() != current {
			t.Errorf("challenge #%d nonce = %q, want the one challenge #1 carried, %q", i+1, challenge.NextDPoPNonce(), current)
		}
		current = challenge.NextDPoPNonce()
	}
	return current
}

// TestTokenRequestDPoPVerifierChallengesANonceItNeverIssued: a proof
// whose nonce is no nonce the verifier could have issued (11 KiB long,
// or holding control, non-ASCII or quoting characters) is answered as
// one carrying an unknown nonce is: a 400 use_dpop_nonce carrying the
// current nonce, neither refused as a malformed proof nor a 500. A
// nonce that takes the proof past jose.DefaultMaxCompactBytes is
// refused with the proof, as malformed, before its nonce is looked up
// or its jti recorded.
func TestTokenRequestDPoPVerifierChallengesANonceItNeverIssued(t *testing.T) {
	now := time.Now()
	v, replay, nonces := newCountingTokenRequestDPoPVerifier(t, now)
	for name, nonce := range map[string]string{
		"11 KiB":            strings.Repeat("n", 11<<10),
		"control bytes":     "\x00\x01\x1f\x7f",
		"non-ASCII":         "nonce-\u00e9\u2028\U0001F600",
		"quotes and spaces": `a "quoted" nonce\ with spaces`,
	} {
		_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, nonce, now)))
		var challenge *server.Error
		if !errors.As(err, &challenge) || challenge.Code() != server.ErrorUseDPoPNonce || challenge.HTTPStatus() != 400 || challenge.NextDPoPNonce() == "" || challenge.NextDPoPNonce() == nonce {
			t.Errorf("%s: Verify = %v, want a 400 use_dpop_nonce carrying the current nonce", name, err)
		}
	}

	lookups, writes := len(nonces.lookups), replay.uses.Load()
	_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, strings.Repeat("n", 64<<10), now)))
	var serr *server.Error
	if !errors.As(err, &serr) || serr.Code() != server.ErrorInvalidDPoPProof || serr.HTTPStatus() != 400 || !errors.Is(err, jose.ErrTooLarge) {
		t.Errorf("Verify(64 KiB nonce) = %v, want a 400 invalid_dpop_proof caused by jose.ErrTooLarge", err)
	}
	if len(nonces.lookups) != lookups || replay.uses.Load() != writes {
		t.Errorf("a proof past the size limit was looked up %d times and written %d times, want neither", len(nonces.lookups)-lookups, replay.uses.Load()-writes)
	}
}
