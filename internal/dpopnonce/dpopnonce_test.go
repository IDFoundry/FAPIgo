package dpopnonce

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

const lifetime = 10 * time.Minute

func current(t *testing.T, r *Rotator, store storage.NonceStore, now time.Time) string {
	t.Helper()
	nonce, err := r.Current(context.Background(), store, rand.Reader, lifetime, now)
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	return nonce
}

func checkValid(t *testing.T, store storage.NonceStore, nonce string, now time.Time, want bool) {
	t.Helper()
	valid, err := Valid(context.Background(), store, nonce, now)
	if valid != want {
		t.Fatalf("Valid(%q at %v) = %v (err %v), want %v", nonce, now, valid, err, want)
	}
}

// TestRotatorKeepsOneNonceUntilHalfItsLifetime: the same nonce is handed
// out until half its lifetime has passed, then a new one; the previous
// one stays valid until it expires, so a client holding it isn't
// challenged mid-rotation.
func TestRotatorKeepsOneNonceUntilHalfItsLifetime(t *testing.T) {
	store := memstore.NewNonceStore()
	var r Rotator
	start := time.Unix(1_800_000_000, 0)

	first := current(t, &r, store, start)
	if again := current(t, &r, store, start.Add(lifetime/2-time.Second)); again != first {
		t.Fatalf("Current before half its lifetime = %q, want the same nonce %q", again, first)
	}
	second := current(t, &r, store, start.Add(lifetime/2))
	if second == first || second == "" {
		t.Fatalf("Current at half its lifetime = %q, want a new nonce", second)
	}

	checkValid(t, store, first, start.Add(lifetime), true)
	checkValid(t, store, first, start.Add(lifetime+time.Second), false)
	checkValid(t, store, second, start.Add(lifetime+time.Second), true)
}

// TestValidRepeatedly: Valid never retires a nonce, so concurrent
// checks of one nonce all succeed.
func TestValidRepeatedly(t *testing.T) {
	store := memstore.NewNonceStore()
	var r Rotator
	now := time.Unix(1_800_000_000, 0)
	nonce := current(t, &r, store, now)

	var wg sync.WaitGroup
	results := make(chan bool, 32)
	for range 32 {
		wg.Go(func() {
			valid, _ := Valid(context.Background(), store, nonce, now)
			results <- valid
		})
	}
	wg.Wait()
	close(results)
	for valid := range results {
		if !valid {
			t.Fatal("a concurrent Valid of a current nonce returned false")
		}
	}
}

func TestValidRejectsMissingAndUnknownNonces(t *testing.T) {
	store := memstore.NewNonceStore()
	now := time.Unix(1_800_000_000, 0)
	checkValid(t, store, "", now, false)
	if valid, err := Valid(context.Background(), store, "never-issued", now); valid || err == nil {
		t.Fatalf("Valid(unknown) = %v, %v; want false and the store's error", valid, err)
	}
}

type failingStore struct{}

func (failingStore) Issue(context.Context, storage.NonceIssuance) error {
	return errors.New("down")
}

func (failingStore) Lookup(context.Context, storage.NonceLookup) (storage.NonceRecord, error) {
	return storage.NonceRecord{}, errors.New("down")
}

// TestRotatorRetriesAfterAFailedIssue: a store that couldn't persist a
// nonce leaves the Rotator without one, so the next call tries again
// rather than handing out a nonce no verifier would accept.
func TestRotatorRetriesAfterAFailedIssue(t *testing.T) {
	var r Rotator
	now := time.Unix(1_800_000_000, 0)
	if _, err := r.Current(context.Background(), failingStore{}, rand.Reader, lifetime, now); err == nil {
		t.Fatal("Current over a failing store = nil error, want error")
	}
	if current(t, &r, memstore.NewNonceStore(), now) == "" {
		t.Fatal("Current after a failed Issue = \"\", want a new nonce")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// TestRotatorFailsWithoutRandomness: a nonce that can't be generated is
// an error, and nothing is stored.
func TestRotatorFailsWithoutRandomness(t *testing.T) {
	var r Rotator
	if _, err := r.Current(context.Background(), memstore.NewNonceStore(), failingReader{}, lifetime, time.Unix(1_800_000_000, 0)); err == nil {
		t.Fatal("Current with a failing reader = nil error, want error")
	}
}

// countingStore is a NonceStore that counts its lookups, finding none.
type countingStore struct{ lookups int }

func (*countingStore) Issue(context.Context, storage.NonceIssuance) error { return nil }

func (s *countingStore) Lookup(context.Context, storage.NonceLookup) (storage.NonceRecord, error) {
	s.lookups++
	return storage.NonceRecord{}, errors.New("unknown nonce")
}

// TestValidLooksUpOnlyWellFormedNonces: RFC 9449 §8.1 makes a nonce
// 1*NQCHAR (%x21 / %x23-5B / %x5D-7E), and no client presents one over
// 1024 bytes. Anything else is not valid, with no error, and the store
// is never asked for it; every NQCHAR, and a 1024-byte nonce, is.
func TestValidLooksUpOnlyWellFormedNonces(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for b := range 256 {
		nonce := "a" + string([]byte{byte(b)}) + "z"
		wantLookup := b >= 0x21 && b <= 0x7e && b != '"' && b != '\\'
		store := &countingStore{}
		valid, err := Valid(context.Background(), store, nonce, now)
		if valid || (err != nil) != wantLookup || (store.lookups == 1) != wantLookup {
			t.Errorf("Valid(%q) = %v, %v after %d lookups; want a lookup: %v", nonce, valid, err, store.lookups, wantLookup)
		}
	}
	for _, c := range []struct {
		nonce      string
		wantLookup bool
	}{
		{"", false},
		{"!", true},
		{"~", true},
		{strings.Repeat("n", 1024), true},
		{strings.Repeat("n", 1025), false},
		{strings.Repeat("n", 11<<10), false},
	} {
		store := &countingStore{}
		valid, err := Valid(context.Background(), store, c.nonce, now)
		if valid || (err != nil) != c.wantLookup || (store.lookups == 1) != c.wantLookup {
			t.Errorf("Valid(%d bytes) = %v, %v after %d lookups; want a lookup: %v", len(c.nonce), valid, err, store.lookups, c.wantLookup)
		}
	}
}
