package sqlstore_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
)

// A grant or inbox entry whose record can't be opened is listed without
// its record beside those that can be, so it hides none of the user's
// others: storage.GrantRegistry and storage.BackchannelInbox. One listing
// the unreadable entry alone fails, saying why, and so does any listing
// once its context has ended.
func TestListingsKeepWhatTheyCanRead(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		later := time.Now().Add(time.Hour)
		p := newPlace(t, dialect)
		d := p.migratedWith(sqlstore.Options{Sealer: testSealer(t)})
		_, db := p.open()
		digest := func(name string) [32]byte { return sha256.Sum256([]byte(name)) }
		for _, name := range []string{"a", "bad", "c"} {
			must(t, d.GrantRegistry().RecordGrant(ctx, storage.NewGrantEntry{Key: name, SubjectKey: "s", ClientID: "c", Record: []byte(`{"v":1}`), ExpiresAt: later}))
			must(t, d.BackchannelInbox().AddBackchannelRequest(ctx, storage.NewBackchannelInboxEntry{HandleHash: digest(name), SubjectKey: "s", ClientID: "c", Record: []byte(`{"v":1}`), ExpiresAt: later}))
		}
		bad := digest("bad")
		rawExec(t, p, db, "UPDATE "+p.prefix+"grant_registry SET record = ? WHERE entry_key = ?", []byte{2, 0, 0, 0}, "bad")
		rawExec(t, p, db, "UPDATE "+p.prefix+"backchannel_inbox SET record = ? WHERE handle_hash = ?", []byte{2, 0, 0, 0}, bad[:])

		grants, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()})
		must(t, err)
		listed := map[string]bool{}
		for _, entry := range grants {
			listed[entry.Key] = len(entry.Record) > 0
		}
		checkListed(t, "ListGrants", listed)
		requests, err := d.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: "s", Now: time.Now()})
		must(t, err)
		listed = map[string]bool{}
		names := map[[32]byte]string{digest("a"): "a", bad: "bad", digest("c"): "c"}
		for _, entry := range requests {
			listed[names[entry.HandleHash]] = len(entry.Record) > 0
		}
		checkListed(t, "ListBackchannelRequests", listed)

		if _, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now(), Key: "bad"}); !errors.Is(err, storage.ErrStoreUnavailable) || !errors.Is(err, sqlstore.ErrRecordFormat) {
			t.Errorf("listing the unreadable grant alone = %v, want why it can't be read", err)
		}
	})
}

// checkListed fails t unless listed holds every entry, and says that all
// but "bad" had their record.
func checkListed(t *testing.T, listing string, listed map[string]bool) {
	t.Helper()
	if len(listed) != 3 || !listed["a"] || listed["bad"] || !listed["c"] {
		t.Errorf("%s: entries listed with a record = %v, want a and c with one, and bad without", listing, listed)
	}
}

// A listing whose context ends while it opens a record fails, rather than
// listing the entry as unreadable.
func TestListingFailsOnceItsContextEnds(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		p := newPlace(t, dialect)
		sealer := testSealer(t)
		d := p.migratedWith(sqlstore.Options{Sealer: sealer})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		must(t, d.GrantRegistry().RecordGrant(ctx, storage.NewGrantEntry{Key: "k", SubjectKey: "s", ClientID: "c", Record: []byte(`{"v":1}`), ExpiresAt: time.Now().Add(time.Hour)}))
		_, db := p.open()
		reader := p.handleWith(db, sqlstore.Options{Sealer: &hangingUpSealer{Sealer: sealer, hangUp: cancel}})
		if grants, err := reader.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()}); !errors.Is(err, context.Canceled) {
			t.Errorf("ListGrants whose context ended = %v, %v, want context.Canceled", grants, err)
		}
	})
}

// hangingUpSealer ends the caller's context as it opens a record, and
// fails, as a KMS client given that context does.
type hangingUpSealer struct {
	sqlstore.Sealer
	hangUp context.CancelFunc
}

func (s *hangingUpSealer) Open([]byte, []byte) ([]byte, error) {
	s.hangUp()
	return nil, errors.New("kms: request cancelled")
}
