package sqlstore_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
)

func TestNewRefusesBadOptions(t *testing.T) {
	_, db := newPlace(t, sqlstore.SQLite).open()
	for name, c := range map[string]struct {
		dialect sqlstore.Dialect
		opts    sqlstore.Options
		nilDB   bool
		want    string // the argument the error names
	}{
		"nil db":            {sqlstore.SQLite, sqlstore.Options{}, true, "New: db"},
		"no dialect":        {0, sqlstore.Options{}, false, "New: dialect"},
		"unknown dialect":   {3, sqlstore.Options{}, false, "New: dialect"},
		"upper-case prefix": {sqlstore.SQLite, sqlstore.Options{TablePrefix: "Fapigo_"}, false, "Options.TablePrefix"},
		"quoting prefix":    {sqlstore.SQLite, sqlstore.Options{TablePrefix: `x"; DROP TABLE y; --`}, false, "Options.TablePrefix"},
		"space in prefix":   {sqlstore.SQLite, sqlstore.Options{TablePrefix: "a b"}, false, "Options.TablePrefix"},
		"digit first":       {sqlstore.SQLite, sqlstore.Options{TablePrefix: "1x"}, false, "Options.TablePrefix"},
		"underscore first":  {sqlstore.SQLite, sqlstore.Options{TablePrefix: "_x"}, false, "Options.TablePrefix"},
		"hyphen":            {sqlstore.SQLite, sqlstore.Options{TablePrefix: "a-b"}, false, "Options.TablePrefix"},
		"too long":          {sqlstore.SQLite, sqlstore.Options{TablePrefix: "a23456789012345678901234567890123"}, false, "Options.TablePrefix"},
		"negative timeout":  {sqlstore.SQLite, sqlstore.Options{SQLiteBusyTimeout: -time.Second}, false, "Options.SQLiteBusyTimeout"},
	} {
		d := db
		if c.nilDB {
			d = nil
		}
		if _, err := sqlstore.New(d, c.dialect, c.opts); err == nil || !strings.HasPrefix(err.Error(), "sqlstore: "+c.want+" ") {
			t.Errorf("%s: New = %v, want an error naming %s", name, err, c.want)
		}
	}
	for _, prefix := range []string{"", "a", "fapigo_", "a23456789012345678901234567890_2"} {
		if _, err := sqlstore.New(db, sqlstore.Postgres, sqlstore.Options{TablePrefix: prefix}); err != nil {
			t.Errorf("New(TablePrefix %q) = %v, want nil", prefix, err)
		}
	}
}

func TestDialectString(t *testing.T) {
	for d, want := range map[sqlstore.Dialect]string{sqlstore.Postgres: "postgres", sqlstore.SQLite: "sqlite", 7: "Dialect(7)"} {
		if got := d.String(); got != want {
			t.Errorf("Dialect(%d).String() = %q, want %q", int(d), got, want)
		}
	}
}

// Migrate is idempotent, including from several handles at once: each
// migration applies once.
func TestMigrateIsIdempotent(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		p := newPlace(t, dialect)
		d := p.migrated()
		if err := d.Migrate(ctx); err != nil {
			t.Fatalf("second Migrate: %v", err)
		}
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			h, _ := p.openPool()
			wg.Go(func() { errs[i] = h.Migrate(ctx) })
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("concurrent Migrate: %v", err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Fatalf("CheckSchema after Migrate: %v", err)
		}
		_, db := p.open()
		var applied int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+p.prefix+"schema_migrations").Scan(&applied); err != nil {
			t.Fatal(err)
		}
		if applied != sqlstore.SchemaVersion() {
			t.Fatalf("schema_migrations has %d rows, want %d", applied, sqlstore.SchemaVersion())
		}
	})
}

// Migrate is safe from several processes at once on a brand-new SQLite
// file too, opened with the DSN the package documentation recommends:
// switching a new file to WAL mode takes its write lock as each
// connection opens, failing with SQLITE_BUSY for the others, which
// Migrate waits out.
func TestConcurrentFirstMigrate(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		for range 5 {
			p := newPlace(t, dialect)
			var wg sync.WaitGroup
			errs := make([]error, 6)
			for i := range errs {
				h, _ := p.openPool()
				wg.Go(func() { errs[i] = h.Migrate(context.Background()) })
			}
			wg.Wait()
			if err := errors.Join(errs...); err != nil {
				t.Fatalf("concurrent first Migrate: %v", err)
			}
		}
	})
}

// CheckSchema refuses a database Migrate hasn't run on, one missing a
// migration, and one a newer release migrated further; Migrate refuses
// the last too.
func TestCheckSchemaRefusals(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		p := newPlace(t, dialect)
		d, db := p.open()
		if err := d.CheckSchema(ctx); err == nil {
			t.Fatal("CheckSchema before Migrate = nil error, want an error")
		}
		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		table := p.prefix + "schema_migrations"
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+" (version, name, applied_at) VALUES (999, '0999_future.sql', 0)"); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err == nil {
			t.Error("CheckSchema of a newer schema = nil error, want an error")
		}
		if err := d.Migrate(ctx); err == nil {
			t.Error("Migrate of a newer schema = nil error, want an error")
		}
		if _, err := db.ExecContext(ctx, "DELETE FROM "+table); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err == nil {
			t.Error("CheckSchema with no migration recorded = nil error, want an error")
		}
	})
}

// withSQLite runs fn on a DB over the SQLite file at path opened with
// DSN query query (with its "?", or empty), closing it after.
func withSQLite(t *testing.T, path, query string, fn func(d *sqlstore.DB) error) error {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+query)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	d, err := sqlstore.New(db, sqlstore.SQLite, sqlstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return fn(d)
}

// Migrate and CheckSchema refuse a SQLite database that isn't in WAL
// mode, whose reads fail with SQLITE_BUSY while a write commits, with
// an error naming the DSN that fixes it; a file once switched to WAL
// mode stays in it, whatever DSN opens it next.
func TestSQLiteRequiresWAL(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store.db")
	migrate := func(d *sqlstore.DB) error { return d.Migrate(ctx) }
	checkSchema := func(d *sqlstore.DB) error { return d.CheckSchema(ctx) }
	for _, query := range []string{"", "?_pragma=busy_timeout(10000)", "?_pragma=journal_mode(DELETE)", "?_pragma=journal_mode(TRUNCATE)"} {
		wantNotWAL(t, "Migrate("+query+")", withSQLite(t, path, query, migrate))
	}
	if err := withSQLite(t, path, "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)", migrate); err != nil {
		t.Fatalf("Migrate in WAL mode: %v", err)
	}
	if err := withSQLite(t, path, "", checkSchema); err != nil {
		t.Fatalf("CheckSchema of a WAL file opened without the pragma: %v", err)
	}
	wantNotWAL(t, "CheckSchema(after switching back to a rollback journal)", withSQLite(t, path, "?_pragma=journal_mode(DELETE)", checkSchema))
}

// wantNotWAL fails t unless err is checkJournalMode's refusal.
func wantNotWAL(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "not WAL") || !strings.Contains(err.Error(), "_pragma=journal_mode(WAL)") {
		t.Errorf("%s = %v, want a refusal naming journal_mode(WAL)", what, err)
	}
}

// Two prefixes in one database are two separate sets of stores.
func TestTablePrefixesKeepStoresApart(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		p := newPlace(t, dialect)
		a := p.migrated()
		p.prefix = "other_" + p.prefix
		b := p.migrated()
		digest := sha256.Sum256([]byte("jti"))
		use := storage.ReplayUse{Namespace: "test", Digest: digest, ExpiresAt: time.Now().Add(time.Minute)}
		if err := a.Replay().UseOnce(ctx, use); err != nil {
			t.Fatal(err)
		}
		if err := b.Replay().UseOnce(ctx, use); err != nil {
			t.Fatalf("UseOnce under another prefix = %v, want nil", err)
		}
	})
}

// A consume is atomic across handles — separate pools, as separate
// processes have — not only within one: of concurrent redemptions of
// one code through several handles, exactly one wins.
func TestConsumeIsAtomicAcrossHandles(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		p := newPlace(t, dialect)
		hash := sha256.Sum256([]byte("code"))
		if err := p.migrated().Grants().CreateAuthorizationCode(ctx, storage.NewAuthorizationCode{
			CodeHash: hash, ClientID: "client-1", ExpiresAt: time.Now().Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		var handles []*sqlstore.GrantStore
		for range 4 {
			d, _ := p.openPool()
			handles = append(handles, d.Grants())
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		wins := 0
		for i := range 20 {
			g := handles[i%len(handles)]
			wg.Go(func() {
				if _, err := g.RedeemAuthorizationCode(ctx, storage.AuthorizationCodeRedemption{CodeHash: hash}); err == nil {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if wins != 1 {
			t.Fatalf("concurrent redemptions across handles won %d times, want exactly 1", wins)
		}
	})
}

// A database that can't answer is an outage — the error wraps
// storage.ErrStoreUnavailable — never the interfaces' "unknown",
// "replayed" or "unknown client".
func TestDatabaseFailureIsStoreUnavailable(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		p := newPlace(t, dialect)
		p.prefix = "never_migrated_" + p.prefix
		d, _ := p.open() // tables never created: every statement fails
		digest := sha256.Sum256([]byte("x"))
		later := time.Now().Add(time.Minute)
		calls := writesOn(d)
		for name, call := range map[string]func() error{
			"UseOnce": func() error {
				return d.Replay().UseOnce(ctx, storage.ReplayUse{Namespace: "n", Digest: digest, ExpiresAt: later})
			},
			"Lookup": func() error {
				_, err := d.Nonces().Lookup(ctx, storage.NonceLookup{Nonce: "n"})
				return err
			},
			"IsRevoked": func() error {
				_, err := d.Revocation().IsRevoked(ctx, "k")
				return err
			},
			"ResolveClient": func() error {
				_, err := d.Clients().ResolveClient(ctx, "client-1")
				return err
			},
			"RedeemAuthorizationCode": func() error {
				_, err := d.Grants().RedeemAuthorizationCode(ctx, storage.AuthorizationCodeRedemption{CodeHash: digest})
				return err
			},
			"BeginAuthorization": func() error {
				_, err := d.Transactions().BeginAuthorization(ctx, storage.BeginAuthorizationTransaction{Reference: "r", Handle: "h", HandleExpiresAt: later, Now: time.Now()})
				return err
			},
			"CompleteAuthorization": func() error {
				_, err := d.Transactions().CompleteAuthorization(ctx, storage.CompleteAuthorizationTransaction{Handle: "h"})
				return err
			},
			"Sweep": func() error {
				_, err := d.Sweep(ctx, time.Now())
				return err
			},
			"LookupAccessToken": func() error {
				_, err := d.AccessTokens().LookupAccessToken(ctx, storage.AccessTokenLookup{TokenHash: digest})
				return err
			},
			"LookupBackchannelAuthentication": func() error {
				_, err := d.Backchannel().LookupBackchannelAuthentication(ctx, storage.LookupBackchannelAuthentication{HandleHash: digest})
				return err
			},
			"PollBackchannelAuthentication": func() error {
				_, err := d.Backchannel().PollBackchannelAuthentication(ctx, storage.PollBackchannelAuthentication{AuthReqIDHash: digest, Now: time.Now()})
				return err
			},
			"ConsumeSession": func() error {
				_, err := d.Sessions().Consume(ctx, storage.SessionConsumption{State: "s"})
				return err
			},
			"LookupPairwiseSubject": func() error {
				_, err := d.PairwiseSubjects().Lookup(ctx, storage.PairwiseSubjectLookup{Issuer: "i", Sector: "s", Body: "b"})
				return err
			},
			"ForgetPairwiseSubject": func() error {
				_, err := d.PairwiseSubjects().ForgetSubject(ctx, storage.PairwiseSubjectErasure{Issuer: "i", Subject: "u"})
				return err
			},
			"LookupAuthorization": func() error {
				_, err := d.InteractionLookup().LookupAuthorization(ctx, storage.LookupAuthorizationTransaction{Handle: "h", Now: time.Now()})
				return err
			},
			"LookupPushedRequest": func() error {
				_, err := d.PushedRequestLookup().LookupPushedRequest(ctx, storage.LookupPushedRequestTransaction{Reference: "r", Now: time.Now()})
				return err
			},
			"RecordGrant": func() error {
				return d.GrantRegistry().RecordGrant(ctx, storage.NewGrantEntry{Key: "k", SubjectKey: "s", ClientID: "c", ExpiresAt: later})
			},
			"ListGrants": func() error {
				_, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()})
				return err
			},
			"DeleteGrant": func() error { return d.GrantRegistry().DeleteGrant(ctx, "k") },
			"CreateRefreshToken with grant keys": func() error {
				return d.Grants().CreateRefreshToken(ctx, storage.NewRefreshToken{TokenHash: digest, ClientID: "c", ExpiresAt: later, GrantKeys: []string{"k"}})
			},
			"RevokeGrantRefreshTokens": func() error {
				_, err := d.Grants().RevokeGrantRefreshTokens(ctx, "k")
				return err
			},
			"AddBackchannelRequest": func() error {
				return d.BackchannelInbox().AddBackchannelRequest(ctx, storage.NewBackchannelInboxEntry{HandleHash: digest, SubjectKey: "s", ClientID: "c", ExpiresAt: later})
			},
			"ListBackchannelRequests": func() error {
				_, err := d.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: "s", Now: time.Now()})
				return err
			},
			"RemoveBackchannelRequest": func() error { return d.BackchannelInbox().RemoveBackchannelRequest(ctx, digest) },
		} {
			calls[name] = call
		}
		for name, call := range calls {
			if err := call(); !errors.Is(err, storage.ErrStoreUnavailable) || errors.Is(err, sqlstore.ErrNotFound) {
				t.Errorf("%s on missing tables = %v, want an error wrapping storage.ErrStoreUnavailable only", name, err)
			}
		}
	})
}

// A cancelled context's error stays recognizable as one.
func TestCancelledContextIsReported(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		d := freshDB(t, dialect)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := d.Replay().UseOnce(ctx, storage.ReplayUse{Namespace: "n", Digest: sha256.Sum256([]byte("x")), ExpiresAt: time.Now().Add(time.Minute)})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("UseOnce with a cancelled context = %v, want context.Canceled", err)
		}
	})
}

// A key PostgreSQL's text can't hold (NUL, invalid UTF-8) — a DPoP
// proof's nonce claim, say, is the presenter's choice — is answered as
// unknown on every dialect, not as an outage, and refused on write.
func TestUnstorableTextKeys(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		d := freshDB(t, dialect)
		for _, key := range []string{"a\x00b", "\xff"} {
			checkUnstorableReadsUnknown(t, d, key)
			checkUnstorableWritesRefused(t, d, key)
		}
	})
}

// checkUnstorableReadsUnknown checks that each lookup answers key as
// unknown.
func checkUnstorableReadsUnknown(t *testing.T, d *sqlstore.DB, key string) {
	t.Helper()
	ctx := context.Background()
	later := time.Now().Add(time.Minute)
	if _, err := d.Nonces().Lookup(ctx, storage.NonceLookup{Nonce: key}); !errors.Is(err, sqlstore.ErrNotFound) {
		t.Errorf("Lookup(%q) = %v, want ErrNotFound", key, err)
	}
	if revoked, err := d.Revocation().IsRevoked(ctx, key); err != nil || revoked {
		t.Errorf("IsRevoked(%q) = %v, %v, want false, nil", key, revoked, err)
	}
	if _, err := d.Clients().ResolveClient(ctx, fapi.ClientID(key)); !errors.Is(err, sqlstore.ErrNotFound) {
		t.Errorf("ResolveClient(%q) = %v, want ErrNotFound", key, err)
	}
	if _, err := d.Transactions().BeginAuthorization(ctx, storage.BeginAuthorizationTransaction{Reference: key, Handle: "h", HandleExpiresAt: later, Now: time.Now()}); !errors.Is(err, sqlstore.ErrNotFound) {
		t.Errorf("BeginAuthorization(%q) = %v, want ErrNotFound", key, err)
	}
	if _, err := d.Transactions().CompleteAuthorization(ctx, storage.CompleteAuthorizationTransaction{Handle: key}); !errors.Is(err, sqlstore.ErrNotFound) {
		t.Errorf("CompleteAuthorization(%q) = %v, want ErrNotFound", key, err)
	}
	if _, err := d.Sessions().Consume(ctx, storage.SessionConsumption{State: key}); !errors.Is(err, sqlstore.ErrNotFound) {
		t.Errorf("Consume(%q) = %v, want ErrNotFound", key, err)
	}
	for _, args := range [][3]string{{key, "s", "b"}, {"i", key, "b"}, {"i", "s", key}} {
		if _, err := d.PairwiseSubjects().Lookup(ctx, storage.PairwiseSubjectLookup{Issuer: args[0], Sector: args[1], Body: args[2]}); !errors.Is(err, storage.ErrPairwiseSubjectNotFound) || !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("PairwiseSubjects().Lookup(%q) = %v, want ErrPairwiseSubjectNotFound", args, err)
		}
	}
}

// checkUnstorableWritesRefused checks that each write refuses key,
// without wrapping storage.ErrStoreUnavailable.
func checkUnstorableWritesRefused(t *testing.T, d *sqlstore.DB, key string) {
	t.Helper()
	ctx := context.Background()
	later := time.Now().Add(time.Minute)
	for name, err := range map[string]error{
		"Issue":                   d.Nonces().Issue(ctx, storage.NonceIssuance{Nonce: key, ExpiresAt: later}),
		"Revoke":                  d.Revocation().Revoke(ctx, key, later),
		"CreatePAR":               d.Transactions().CreatePAR(ctx, storage.NewPARRecord{Reference: key, ClientID: "c", ExpiresAt: later}),
		"CreateAuthorizationCode": d.Grants().CreateAuthorizationCode(ctx, storage.NewAuthorizationCode{ClientID: fapi.ClientID(key), ExpiresAt: later}),
		"CreateRefreshToken":      d.Grants().CreateRefreshToken(ctx, storage.NewRefreshToken{ClientID: fapi.ClientID(key), ExpiresAt: later}),
		"UseOnce":                 d.Replay().UseOnce(ctx, storage.ReplayUse{Namespace: storage.ReplayNamespace(key), ExpiresAt: later}),
		"RecordIssuedTokens":      d.Grants().RecordIssuedTokens(ctx, storage.IssuedTokens{AccessTokenKey: key, AccessTokenExpiresAt: later}),
		"CreateAccessToken":       d.AccessTokens().CreateAccessToken(ctx, storage.NewAccessToken{ClientID: fapi.ClientID(key), ExpiresAt: later}),
		"CreateBackchannelAuthentication": d.Backchannel().CreateBackchannelAuthentication(ctx, storage.NewBackchannelAuthentication{
			ClientID: fapi.ClientID(key), DeliveryMode: "poll", ExpiresAt: later,
		}),
		"GetOrCreatePairwiseSubject": getOrCreateErr(d, storage.PairwiseSubjectKey{Issuer: "i", Sector: "s", Subject: key}, "b"),
		"GetOrCreatePairwiseBody":    getOrCreateErr(d, storage.PairwiseSubjectKey{Issuer: "i", Sector: "s", Subject: "u"}, key),
		"CreateSession":              d.Sessions().Create(ctx, storage.NewSession{State: key, ExpiresAt: later}),
	} {
		if err == nil || errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("%s(%q) = %v, want a refusal", name, key, err)
		}
	}
}

// A redemption by another client — including one by a client_id no
// code could have been issued to — is refused without redeeming the
// code. (The contract suite skips that check for a store that ignores
// AuthorizationCodeRedemption.ClientID; this one mustn't.)
func TestRedeemByAnotherClientLeavesCodeUnredeemed(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		g := freshDB(t, dialect).Grants()
		hash := sha256.Sum256([]byte("code"))
		must(t, g.CreateAuthorizationCode(ctx, storage.NewAuthorizationCode{CodeHash: hash, ClientID: "c", ExpiresAt: time.Now().Add(time.Minute)}))
		for _, other := range []fapi.ClientID{"c2", "C", "c\x00"} {
			if _, err := g.RedeemAuthorizationCode(ctx, storage.AuthorizationCodeRedemption{CodeHash: hash, ClientID: other}); err == nil {
				t.Fatalf("RedeemAuthorizationCode by client %q = nil error, want a refusal", other)
			}
		}
		if _, err := g.RedeemAuthorizationCode(ctx, storage.AuthorizationCodeRedemption{CodeHash: hash, ClientID: "c"}); err != nil {
			t.Fatalf("RedeemAuthorizationCode by its own client afterwards = %v, want nil", err)
		}
	})
}

// Recording a token issued for a code the store doesn't hold is an
// error, not silently nothing.
func TestRecordIssuedForUnknownCode(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		d := freshDB(t, dialect)
		if d.Dialect() != dialect {
			t.Fatalf("Dialect() = %v, want %v", d.Dialect(), dialect)
		}
		g := d.Grants()
		unknown := sha256.Sum256([]byte("unknown"))
		later := time.Now().Add(time.Minute)
		if err := g.RecordIssuedTokens(ctx, storage.IssuedTokens{CodeHash: unknown, AccessTokenKey: "at", AccessTokenExpiresAt: later}); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("RecordIssuedTokens(unknown code, an access token) = %v, want ErrNotFound", err)
		}
		if err := g.RecordIssuedTokens(ctx, storage.IssuedTokens{
			CodeHash: unknown, AccessTokenKey: "at", AccessTokenExpiresAt: later, RefreshTokenHash: &unknown, RefreshTokenExpiresAt: later,
		}); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("RecordIssuedTokens(unknown code, both tokens) = %v, want ErrNotFound", err)
		}
	})
}

// writesOn is a call of each of d's writes, for
// TestDatabaseFailureIsStoreUnavailable.
func writesOn(d *sqlstore.DB) map[string]func() error {
	ctx := context.Background()
	later := time.Now().Add(time.Minute)
	digest := sha256.Sum256([]byte("x"))
	return map[string]func() error{
		"CreatePAR": func() error {
			return d.Transactions().CreatePAR(ctx, storage.NewPARRecord{Reference: "r", ClientID: "c", ExpiresAt: later})
		},
		"CreateAuthorizationCode": func() error {
			return d.Grants().CreateAuthorizationCode(ctx, storage.NewAuthorizationCode{CodeHash: digest, ClientID: "c", ExpiresAt: later})
		},
		"RecordIssuedTokens": func() error {
			return d.Grants().RecordIssuedTokens(ctx, storage.IssuedTokens{
				CodeHash: digest, AccessTokenKey: "k", AccessTokenExpiresAt: later, RefreshTokenHash: &digest, RefreshTokenExpiresAt: later,
			})
		},
		"CreateRefreshToken": func() error {
			return d.Grants().CreateRefreshToken(ctx, storage.NewRefreshToken{TokenHash: digest, ClientID: "c", ExpiresAt: later})
		},
		"RedeemRefreshToken": func() error {
			_, err := d.Grants().RedeemRefreshToken(ctx, storage.RefreshTokenRedemption{TokenHash: digest})
			return err
		},
		"RevokeRefreshToken": func() error {
			return d.Grants().RevokeRefreshToken(ctx, storage.RefreshTokenRevocation{TokenHash: digest})
		},
		"Issue":  func() error { return d.Nonces().Issue(ctx, storage.NonceIssuance{Nonce: "n", ExpiresAt: later}) },
		"Revoke": func() error { return d.Revocation().Revoke(ctx, "k", later) },
		"Put": func() error {
			return d.Clients().Put(ctx, storage.RegisteredClientConfig{ID: "c", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/cb"}, ClientAssertionAlgorithm: fapi.ES256})
		},
		"Delete": func() error {
			_, err := d.Clients().Delete(ctx, "c")
			return err
		},
		"CreateAccessToken": func() error {
			return d.AccessTokens().CreateAccessToken(ctx, storage.NewAccessToken{TokenHash: digest, ClientID: "c", ExpiresAt: later})
		},
		"CreateBackchannelAuthentication": func() error {
			return d.Backchannel().CreateBackchannelAuthentication(ctx, storage.NewBackchannelAuthentication{AuthReqIDHash: digest, HandleHash: digest, ClientID: "c", DeliveryMode: "poll", ExpiresAt: later})
		},
		"DecideBackchannelAuthentication": func() error {
			_, err := d.Backchannel().DecideBackchannelAuthentication(ctx, storage.DecideBackchannelAuthentication{HandleHash: digest, Status: storage.BackchannelAuthenticationDenied})
			return err
		},
		"GetOrCreatePairwiseSubject": func() error {
			_, err := d.PairwiseSubjects().GetOrCreate(ctx, storage.PairwiseSubjectKey{Issuer: "i", Sector: "s", Subject: "u"}, "b")
			return err
		},
		"CreateSession": func() error {
			return d.Sessions().Create(ctx, storage.NewSession{State: "s", ExpiresAt: later})
		},
	}
}

// Migrate, CheckSchema and Sweep report a database they can't reach.
func TestClosedDatabase(t *testing.T) {
	ctx := context.Background()
	d, db := newPlace(t, sqlstore.SQLite).openPool()
	_ = db.Close()
	if err := d.Migrate(ctx); err == nil {
		t.Error("Migrate on a closed database = nil error, want an error")
	}
	if err := d.CheckSchema(ctx); err == nil {
		t.Error("CheckSchema on a closed database = nil error, want an error")
	}
	if _, err := d.Sweep(ctx, time.Now()); !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Errorf("Sweep on a closed database = %v, want ErrStoreUnavailable", err)
	}
	handle := sha256.Sum256([]byte("handle-on-a-closed-database"))
	if _, err := d.Backchannel().LookupBackchannelAuthentication(ctx, storage.LookupBackchannelAuthentication{HandleHash: handle}); !errors.Is(err, storage.ErrStoreUnavailable) || errors.Is(err, storage.ErrBackchannelAuthenticationNotFound) {
		t.Errorf("LookupBackchannelAuthentication on a closed database = %v, want ErrStoreUnavailable, not not-found", err)
	}
	decision := storage.DecideBackchannelAuthentication{HandleHash: handle, Status: storage.BackchannelAuthenticationDenied}
	if _, err := d.Backchannel().DecideBackchannelAuthentication(ctx, decision); !errors.Is(err, storage.ErrStoreUnavailable) || errors.Is(err, storage.ErrBackchannelAuthenticationNotFound) {
		t.Errorf("DecideBackchannelAuthentication on a closed database = %v, want ErrStoreUnavailable, not not-found", err)
	}
}

// getOrCreateErr is GetOrCreate's error.
func getOrCreateErr(d *sqlstore.DB, key storage.PairwiseSubjectKey, candidate string) error {
	_, err := d.PairwiseSubjects().GetOrCreate(context.Background(), key, candidate)
	return err
}

// Writes refuse what the stores can't keep: an access token's unknown
// sender constraint, a CIBA delivery mode other than poll or ping, and
// a decision that isn't one.
func TestInvalidRecordsRefused(t *testing.T) {
	ctx := context.Background()
	d := freshDB(t, sqlstore.SQLite)
	later := time.Now().Add(time.Minute)
	for name, err := range map[string]error{
		"CreateAccessToken(unknown sender constrain)": d.AccessTokens().CreateAccessToken(ctx, storage.NewAccessToken{ClientID: "c", SenderConstrain: 9, ExpiresAt: later}),
		"CreateBackchannelAuthentication(push)": d.Backchannel().CreateBackchannelAuthentication(ctx, storage.NewBackchannelAuthentication{
			ClientID: "c", DeliveryMode: "push", ExpiresAt: later,
		}),
	} {
		if err == nil || errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("%s = %v, want a refusal", name, err)
		}
	}
	for _, status := range []storage.BackchannelAuthenticationStatus{0, storage.BackchannelAuthenticationPending, 9} {
		if _, err := d.Backchannel().DecideBackchannelAuthentication(ctx, storage.DecideBackchannelAuthentication{Status: status}); err == nil || errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("DecideBackchannelAuthentication(status %d) = %v, want a refusal", status, err)
		}
	}
}

// A SQLite write waiting for another of its DB's writes stops waiting
// once its context ends, as an outage wrapping the context's error,
// rather than waiting its turn.
func TestSQLiteWriteWaitEndsWithItsContext(t *testing.T) {
	d := freshDB(t, sqlstore.SQLite)
	use := storage.ReplayUse{Namespace: "n", Digest: sha256.Sum256([]byte("waiting")), ExpiresAt: time.Now().Add(time.Minute)}
	release := sqlstore.HoldSQLiteWrites(d)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := d.Replay().UseOnce(ctx, use)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Fatalf("UseOnce waiting past its deadline = %v, want context.DeadlineExceeded as an outage", err)
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Fatalf("UseOnce waited %v past its deadline", waited)
	}
	release()
	must(t, d.Replay().UseOnce(context.Background(), use))
}

// A SQLite write sets Options.SQLiteBusyTimeout on its connection once,
// not before every write.
func TestSQLiteBusyTimeoutIsSetOncePerConnection(t *testing.T) {
	ctx := context.Background()
	p := newPlace(t, sqlstore.SQLite)
	_, db := p.openPool()
	db.SetMaxOpenConns(1)
	d := p.handleWith(db, sqlstore.Options{SQLiteBusyTimeout: 1234 * time.Millisecond})
	must(t, d.Migrate(ctx))
	busyTimeout := func() int {
		t.Helper()
		var ms int
		if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	if ms := busyTimeout(); ms != 1234 {
		t.Fatalf("busy_timeout after a write = %d, want 1234", ms)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 777"); err != nil {
		t.Fatal(err)
	}
	must(t, d.Replay().UseOnce(ctx, storage.ReplayUse{Namespace: "n", Digest: sha256.Sum256([]byte("once")), ExpiresAt: time.Now().Add(time.Minute)}))
	if ms := busyTimeout(); ms != 777 {
		t.Fatalf("busy_timeout after another write on the same connection = %d, want 777: set again", ms)
	}
}

// The stores v0.74.0's server reads answer a key PostgreSQL's text
// can't hold as unknown, refuse one on write, and ForgetSubject leaves
// a forgotten subject's own name alone.
func TestUnstorableKeysInNewStores(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		d := freshDB(t, dialect)
		const key = "a\x00b"
		checkUnstorableKeyReads(t, d, key)
		checkUnstorableKeyWrites(t, d, key)
	})
}

// checkUnstorableKeyReads checks that the new stores' reads and deletes
// answer key as unknown, and that ForgetSubject leaves a forgotten
// subject's own name alone.
func checkUnstorableKeyReads(t *testing.T, d *sqlstore.DB, key string) {
	t.Helper()
	ctx := context.Background()
	if _, err := d.InteractionLookup().LookupAuthorization(ctx, storage.LookupAuthorizationTransaction{Handle: key, Now: time.Now()}); !errors.Is(err, sqlstore.ErrNotFound) {
		t.Errorf("LookupAuthorization(%q) = %v, want ErrNotFound", key, err)
	}
	if got, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: key, Now: time.Now()}); err != nil || len(got) != 0 {
		t.Errorf("ListGrants(%q) = %v, %v, want none", key, got, err)
	}
	if got, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Key: key, Now: time.Now()}); err != nil || len(got) != 0 {
		t.Errorf("ListGrants(Key: %q) = %v, %v, want none", key, got, err)
	}
	if got, err := d.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: key, Now: time.Now()}); err != nil || len(got) != 0 {
		t.Errorf("ListBackchannelRequests(%q) = %v, %v, want none", key, got, err)
	}
	if err := d.GrantRegistry().DeleteGrant(ctx, key); err != nil {
		t.Errorf("DeleteGrant(%q) = %v, want nil", key, err)
	}
	for _, subject := range []string{key, "\x01forgotten\x01body"} {
		if n, err := d.PairwiseSubjects().ForgetSubject(ctx, storage.PairwiseSubjectErasure{Issuer: "i", Subject: subject}); err != nil || n != 0 {
			t.Errorf("ForgetSubject(%q) = %d, %v, want 0, nil", subject, n, err)
		}
	}
}

// checkUnstorableKeyWrites checks that the new stores refuse to write
// key, without reporting an outage.
func checkUnstorableKeyWrites(t *testing.T, d *sqlstore.DB, key string) {
	t.Helper()
	ctx := context.Background()
	later := time.Now().Add(time.Minute)
	for name, err := range map[string]error{
		"RecordGrant":           d.GrantRegistry().RecordGrant(ctx, storage.NewGrantEntry{Key: key, SubjectKey: "s", ClientID: "c", ExpiresAt: later}),
		"AddBackchannelRequest": d.BackchannelInbox().AddBackchannelRequest(ctx, storage.NewBackchannelInboxEntry{SubjectKey: key, ClientID: "c", ExpiresAt: later}),
	} {
		if err == nil || errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("%s(%q) = %v, want a refusal", name, key, err)
		}
	}
}

// A grant entry or inbox entry sealed under another key, or an inbox row
// whose handle hash isn't a digest, is an outage, not an empty listing.
func TestNewStoresRefuseUnreadableRows(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		ctx := context.Background()
		later := time.Now().Add(time.Hour)
		p := newPlace(t, dialect)
		writer := p.migratedWith(sqlstore.Options{Sealer: testSealer(t)})
		hash := sha256.Sum256([]byte("h"))
		if err := writer.GrantRegistry().RecordGrant(ctx, storage.NewGrantEntry{Key: "k", SubjectKey: "s", ClientID: "c", Record: []byte(`{"v":1}`), ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
		if err := writer.BackchannelInbox().AddBackchannelRequest(ctx, storage.NewBackchannelInboxEntry{HandleHash: hash, SubjectKey: "s", ClientID: "c", Record: []byte(`{"v":1}`), ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
		if err := writer.Transactions().CreatePAR(ctx, storage.NewPARRecord{Reference: "r", ClientID: "c", Request: []byte(`{"v":1}`), ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Transactions().BeginAuthorization(ctx, storage.BeginAuthorizationTransaction{Reference: "r", Handle: "h", HandleExpiresAt: later, Now: time.Now()}); err != nil {
			t.Fatal(err)
		}
		_, db := p.open()
		reader := p.handleWith(db, sqlstore.Options{Sealer: testSealer(t)}) // another key
		if _, err := reader.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()}); !errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("ListGrants(sealed under another key) = %v, want ErrStoreUnavailable", err)
		}
		if _, err := reader.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: "s", Now: time.Now()}); !errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("ListBackchannelRequests(sealed under another key) = %v, want ErrStoreUnavailable", err)
		}
		if _, err := reader.InteractionLookup().LookupAuthorization(ctx, storage.LookupAuthorizationTransaction{Handle: "h", Now: time.Now()}); !errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("LookupAuthorization(sealed under another key) = %v, want ErrStoreUnavailable", err)
		}

		insert := "INSERT INTO " + p.prefix + "backchannel_inbox (handle_hash, subject_key, client_id, record, expires_at, sweep_after) VALUES ($1, 's2', 'c', $2, $3, $4)"
		if dialect == sqlstore.SQLite {
			insert = strings.NewReplacer("$1", "?", "$2", "?", "$3", "?", "$4", "?").Replace(insert)
		}
		if _, err := db.ExecContext(ctx, insert, []byte{1, 2, 3}, []byte(`{}`), later.UnixNano(), later.UnixNano()); err != nil {
			t.Fatalf("inserting a short handle hash: %v", err)
		}
		if _, err := writer.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: "s2", Now: time.Now()}); !errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("ListBackchannelRequests(a short handle hash) = %v, want ErrStoreUnavailable", err)
		}
	})
}

// A Sealer that can't seal fails the new stores' writes as an outage,
// storing nothing unsealed.
func TestNewStoresWritesFailWithTheSealer(t *testing.T) {
	ctx := context.Background()
	d := newPlace(t, sqlstore.SQLite).migratedWith(sqlstore.Options{Sealer: failingSealer{}})
	later := time.Now().Add(time.Hour)
	for name, err := range map[string]error{
		"RecordGrant":           d.GrantRegistry().RecordGrant(ctx, storage.NewGrantEntry{Key: "k", SubjectKey: "s", ClientID: "c", Record: []byte(`{}`), ExpiresAt: later}),
		"AddBackchannelRequest": d.BackchannelInbox().AddBackchannelRequest(ctx, storage.NewBackchannelInboxEntry{SubjectKey: "s", ClientID: "c", Record: []byte(`{}`), ExpiresAt: later}),
	} {
		if !errors.Is(err, storage.ErrStoreUnavailable) {
			t.Errorf("%s with a failing Sealer = %v, want ErrStoreUnavailable", name, err)
		}
	}
	if got, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()}); err != nil || len(got) != 0 {
		t.Errorf("ListGrants after the failed write = %d entries, %v, want none stored", len(got), err)
	}
}

// A grant or inbox row whose expiry isn't a number fails its listing as
// an outage. SQLite keeps whatever a row was written with, so the test
// writes the row directly.
func TestNewStoresRefuseUnscannableRows(t *testing.T) {
	ctx := context.Background()
	p := newPlace(t, sqlstore.SQLite)
	d := p.migratedWith(sqlstore.Options{Sealer: testSealer(t)})
	_, db := p.open()
	for _, insert := range []string{
		"INSERT INTO " + p.prefix + "grant_registry (entry_key, subject_key, client_id, record, expires_at, sweep_after) VALUES ('k', 's', 'c', x'00', 'never', 0)",
		"INSERT INTO " + p.prefix + "backchannel_inbox (handle_hash, subject_key, client_id, record, expires_at, sweep_after) VALUES (x'00', 's', 'c', x'00', 'never', 0)",
	} {
		if _, err := db.ExecContext(ctx, insert); err != nil {
			t.Fatalf("%s: %v", insert, err)
		}
	}
	if _, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()}); !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Errorf("ListGrants(an unscannable row) = %v, want ErrStoreUnavailable", err)
	}
	if _, err := d.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: "s", Now: time.Now()}); !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Errorf("ListBackchannelRequests(an unscannable row) = %v, want ErrStoreUnavailable", err)
	}
}

// cancellingSealer cancels a listing's context while it opens a row,
// and waits for database/sql to see it, so the listing's rows end in an
// error.
type cancellingSealer struct {
	sqlstore.Sealer
	cancel func()
}

func (s *cancellingSealer) Open(sealed, additionalData []byte) ([]byte, error) {
	if s.cancel != nil {
		s.cancel()
		time.Sleep(50 * time.Millisecond)
	}
	return s.Sealer.Open(sealed, additionalData)
}

// A listing cut off partway, here by its context ending, is an outage,
// not the rows read so far.
func TestNewStoresListingsCutOffAreOutages(t *testing.T) {
	sealer := &cancellingSealer{Sealer: testSealer(t)}
	d := newPlace(t, sqlstore.SQLite).migratedWith(sqlstore.Options{Sealer: sealer})
	later := time.Now().Add(time.Hour)
	for _, key := range []string{"k1", "k2"} {
		hash := sha256.Sum256([]byte(key))
		if err := d.GrantRegistry().RecordGrant(context.Background(), storage.NewGrantEntry{Key: key, SubjectKey: "s", ClientID: "c", Record: []byte(`{}`), ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
		if err := d.BackchannelInbox().AddBackchannelRequest(context.Background(), storage.NewBackchannelInboxEntry{HandleHash: hash, SubjectKey: "s", ClientID: "c", Record: []byte(`{}`), ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
	}
	list := map[string]func(context.Context) error{
		"ListGrants": func(ctx context.Context) error {
			_, err := d.GrantRegistry().ListGrants(ctx, storage.GrantListing{SubjectKey: "s", Now: time.Now()})
			return err
		},
		"ListBackchannelRequests": func(ctx context.Context) error {
			_, err := d.BackchannelInbox().ListBackchannelRequests(ctx, storage.BackchannelInboxListing{SubjectKey: "s", Now: time.Now()})
			return err
		},
	}
	for name, call := range list {
		ctx, cancel := context.WithCancel(context.Background())
		sealer.cancel = cancel
		err := call(ctx)
		sealer.cancel = nil
		cancel()
		if !errors.Is(err, storage.ErrStoreUnavailable) || !errors.Is(err, context.Canceled) {
			t.Errorf("%s(cut off) = %v, want ErrStoreUnavailable wrapping context.Canceled", name, err)
		}
	}
}
