package pairwise

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// mappingAttempts bounds how many random bodies NewMapping's Deriver
// tries for one input before giving up. Two 256-bit random values
// colliding is vanishingly unlikely, so a collision that persists means
// the random source or the store is broken.
const mappingAttempts = 3

// mappingBodyBytes is the size of a mapping body's random value: 256
// bits, the same strength as an HMAC body.
const mappingBodyBytes = 32

// NewMapping returns a Deriver that gives each end user a random
// pairwise subject identifier per issuer and sector, kept in store, and
// maps it back through Lookup: the mapping-table alternative to NewHMAC
// and a reversible deriver. No key exists whose loss would let anyone
// compute or reverse identifiers; the store is what must be protected
// and kept, and only the OP and its own resource servers may read it
// (OpenID Connect Core §8.1: a pairwise identifier "MUST NOT be
// reversible by any party other than the OpenID Provider"). Its body is 43 characters: 256 random bits, base64url.
//
// The first body stored for an input is its body from then on, on every
// instance sharing store (PairwiseSubjectStore.GetOrCreate is atomic).
// A store that can't answer fails the derivation; it never falls back
// to anything else.
//
// The returned MappingDeriver's KeyCustody reports the store's Durable
// and CrossInstanceConsistent declarations (storage.StoreAssurance), so
// a production server holds the store to the same standard as a key:
// storage/memstore never declares any, so it serves development and
// tests only. Bodies always
// come from crypto/rand.Reader: a predictable source would make every
// identifier guessable, so there is no option to replace it.
func NewMapping(store storage.PairwiseSubjectStore) (*MappingDeriver, error) {
	return newMapping(store, rand.Reader)
}

// newMapping is NewMapping with its random source, for tests.
func newMapping(store storage.PairwiseSubjectStore, random io.Reader) (*MappingDeriver, error) {
	if store == nil {
		return nil, errors.New("pairwise: NewMapping: store is nil")
	}
	if random == nil {
		return nil, errors.New("pairwise: newMapping: random is nil")
	}
	return &MappingDeriver{store: store, random: random}, nil
}

// MappingDeriver is the store-backed Deriver NewMapping returns. It also
// implements Lookup, so a deployment using it has reversible pairwise
// subs.
//
// A type embedding it inherits LookupInternalSubject, which maps back
// only the bodies in its store. A wrapper overriding
// DerivePairwiseSubject (keeping some users' earlier subs, say) must
// override LookupInternalSubject consistently, or hold the deriver in a
// named field so the wrapper isn't a Lookup at all; otherwise the subs
// it derives itself fail to resolve.
type MappingDeriver struct {
	store  storage.PairwiseSubjectStore
	random io.Reader
}

// DerivePairwiseSubject implements Deriver.
func (d *MappingDeriver) DerivePairwiseSubject(ctx context.Context, in Input) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if in.IsZero() {
		return "", errZeroInput
	}
	key := storage.PairwiseSubjectKey{Issuer: in.Issuer(), Sector: in.Sector(), Subject: in.Subject()}
	var lastErr error
	for range mappingAttempts {
		candidate, err := d.candidate()
		if err != nil {
			return "", err
		}
		body, err := d.store.GetOrCreate(ctx, key, candidate)
		if errors.Is(err, storage.ErrPairwiseSubjectCollision) {
			lastErr = err
			continue
		}
		if err != nil {
			return "", fmt.Errorf("pairwise: mapping store: %w", err)
		}
		if err := CheckBody(body); err != nil {
			return "", fmt.Errorf("pairwise: mapping store returned an invalid body: %w", err)
		}
		return body, nil
	}
	return "", fmt.Errorf("pairwise: no unused body after %d attempts: %w", mappingAttempts, lastErr)
}

// candidate returns a fresh random body.
func (d *MappingDeriver) candidate() (string, error) {
	raw := make([]byte, mappingBodyBytes)
	if _, err := io.ReadFull(d.random, raw); err != nil {
		return "", fmt.Errorf("pairwise: mapping random source: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// LookupInternalSubject implements Lookup.
func (d *MappingDeriver) LookupInternalSubject(ctx context.Context, issuer, sector, body string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	subject, err := d.store.Lookup(ctx, storage.PairwiseSubjectLookup{Issuer: issuer, Sector: sector, Body: body})
	if errors.Is(err, storage.ErrPairwiseSubjectNotFound) {
		return "", fmt.Errorf("%w: %w", ErrSubjectNotFound, err)
	}
	if err != nil {
		return "", fmt.Errorf("pairwise: mapping store: %w", err)
	}
	return subject, nil
}

// KeyCustody implements keys.KeyCustodyAssurance with the store's own
// declaration, when it makes one (storage.StoreAssurance), or none: the
// store is what a mapping deriver's identifiers depend on, as a key is
// for a deriving one. That describes d's own store: a wrapper overriding
// DerivePairwiseSubject to keep mappings elsewhere must override this
// too (see keys.KeyCustodyAssurance).
func (d *MappingDeriver) KeyCustody() keys.KeyCustody {
	asserter, ok := d.store.(storage.StoreAssurance)
	if !ok {
		return keys.KeyCustody{}
	}
	caps := asserter.Capabilities()
	return keys.KeyCustody{Durable: caps.Durable, CrossInstanceConsistent: caps.CrossInstanceConsistent}
}
