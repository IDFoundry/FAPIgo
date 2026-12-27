package resource_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// nonceLookupLog is a memstore.NonceStore that keeps every value it is
// asked to look up.
type nonceLookupLog struct {
	*memstore.NonceStore
	lookups []string
}

func (s *nonceLookupLog) Lookup(ctx context.Context, lookup storage.NonceLookup) (storage.NonceRecord, error) {
	s.lookups = append(s.lookups, lookup.Nonce)
	return s.NonceStore.Lookup(ctx, lookup)
}

// TestVerifyChallengesAMalformedNonceWithoutALookup: a proof from the
// token's holder whose nonce can't be one the verifier issued (RFC 9449
// §8.1 makes a nonce 1*NQCHAR; the client keeps none longer than 1024
// bytes) is challenged as one carrying an unknown nonce is, a 401
// use_dpop_nonce carrying the current nonce, without the nonce store
// being asked for it and with the proof's jti unrecorded. A well-formed
// nonce of 1024 bytes is still looked up.
func TestVerifyChallengesAMalformedNonceWithoutALookup(t *testing.T) {
	for name, nonce := range map[string]string{
		"1025 bytes":        strings.Repeat("n", 1025),
		"11 KiB":            strings.Repeat("n", 11<<10),
		"control bytes":     "\x00\x01\x1f\x7f",
		"non-ASCII":         "nonce-é",
		"quotes and spaces": `a "quoted" nonce\ with spaces`,
		"1024 bytes":        strings.Repeat("~", 1024),
	} {
		nonces := &nonceLookupLog{NonceStore: memstore.NewNonceStore()}
		f := newNonceFixture(t, nonce, nonces)
		_, err := f.verify(t)
		var rerr *resource.Error
		if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorUseDPoPNonce || rerr.HTTPStatus() != 401 || rerr.NextDPoPNonce() == "" || rerr.NextDPoPNonce() == nonce {
			t.Errorf("%s: Verify = %v, want a 401 use_dpop_nonce carrying the current nonce", name, err)
		}
		if len(f.replay.seen) != 0 {
			t.Errorf("%s: jti recorded for a proof challenged for its nonce", name)
		}
		lookedUp := len(nonces.lookups) == 1 && nonces.lookups[0] == nonce
		if want := name == "1024 bytes"; lookedUp != want || len(nonces.lookups) > 1 {
			t.Errorf("%s: NonceStore.Lookup asked for %d values (the presented nonce: %v), want the presented nonce looked up: %v", name, len(nonces.lookups), lookedUp, want)
		}
	}
}
