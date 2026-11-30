package sqlstore_test

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/idfoundry/fapigo/sqlstore"
	"github.com/idfoundry/fapigo/storage"
)

func TestSchemaOption(t *testing.T) {
	// New validates its arguments without touching the database.
	db := new(sql.DB)
	for _, schema := range []string{"select", "tenant_42", strings.Repeat("a", 63)} {
		if _, err := sqlstore.New(db, sqlstore.Postgres, sqlstore.Options{Schema: schema}); err != nil {
			t.Errorf("Postgres schema %q: %v", schema, err)
		}
	}
	for _, schema := range []string{"pg_temp", "pg_catalog", "information_schema", "a.b", "a,b", "a b", "1a", `a"b`, strings.Repeat("a", 64)} {
		if _, err := sqlstore.New(db, sqlstore.Postgres, sqlstore.Options{Schema: schema}); err == nil {
			t.Errorf("accepted schema %q", schema)
		}
	}
	if _, err := sqlstore.New(db, sqlstore.SQLite, sqlstore.Options{Schema: "tenant"}); err == nil {
		t.Error("SQLite accepted a PostgreSQL schema")
	}
}

func TestPostgresConfiguredSchema(t *testing.T) {
	if postgresPool == nil {
		t.Skip("PostgreSQL only: " + postgresDSNEnv + " is unset")
	}
	t.Run("direct", func(t *testing.T) { checkTenantSchemas(t, postgresPool) })
	if dsn := os.Getenv("FAPIGO_SQLSTORE_PGBOUNCER_DSN"); dsn != "" {
		t.Run("transaction_pool", func(t *testing.T) {
			pool, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = pool.Close() }()
			pool.SetMaxOpenConns(1)
			checkTenantSchemas(t, pool)
		})
	}
}

func checkTenantSchemas(t *testing.T, pool *sql.DB) {
	t.Helper()
	ctx := t.Context()
	p := newPlace(t, sqlstore.Postgres)
	// Both handles share a pool, prefix and login. Confirm their physical
	// tables using independent direct connections to each tenant schema.
	schemaA, directA := otherSchemaPool(t)
	schemaB, directB := otherSchemaPool(t)
	a := p.handleWith(pool, sqlstore.Options{Schema: schemaA})
	b := p.handleWith(pool, sqlstore.Options{Schema: schemaB})
	for _, d := range []*sqlstore.DB{a, b} {
		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("migration lock", func(t *testing.T) {
		holdLock(t, sqlstore.MigrationLockKeyOf(schemaA, p.prefix), false)
		migrateCompletes(t, b)
		migrateWaits(t, a)
	})
	legacyA, legacyB := p.handle(directA), p.handle(directB)
	t.Run("SealRecords", func(t *testing.T) {
		// Both schemas hold the same kinds of unsealed records, including
		// matching row keys. Only A is being migrated.
		writeOneOfEach(t, legacyA)
		writeOneOfEach(t, legacyB)
		hashA := createRefreshToken(t, legacyA, "client-a")
		createRefreshToken(t, legacyB, "client-b")
		sealer := testSealer(t)
		migratingA := p.handleWith(pool, sqlstore.Options{Schema: schemaA, Sealer: sealer, ReadUnsealed: true})
		if n, err := migratingA.SealRecords(t.Context()); err != nil || n != 8 {
			t.Fatalf("SealRecords for A = %d, %v, want 8, nil", n, err)
		}

		// Read the physical schemas directly. A requires a sealed record
		// on every read, while B still opens its original plaintext.
		sealedA := p.handleWith(directA, sqlstore.Options{Sealer: sealer})
		checkOneOfEach(t, sealedA)
		got, err := sealedA.Grants().RedeemRefreshToken(t.Context(), storage.RefreshTokenRedemption{TokenHash: hashA})
		if err != nil || !bytes.Equal(got.Grant, secretGrant) {
			t.Fatalf("read A's sealed refresh token: grant = %s, err = %v", got.Grant, err)
		}
		checkOneOfEach(t, legacyB)
		if got := rawColumn(t, p, directB, "refresh_tokens", "record", "client-b"); !bytes.Equal(got, secretGrant) {
			t.Fatal("SealRecords for A changed B's refresh token record")
		}
	})
	const grantKey = "grant"
	until := time.Now().Add(time.Hour)
	if err := a.Revocation().Revoke(ctx, grantKey, until); err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, "schema A (direct)", legacyA.Revocation(), grantKey, true)
	wantRevoked(t, "schema B (direct)", legacyB.Revocation(), grantKey, false)
	wantRevoked(t, "schema B (configured)", b.Revocation(), grantKey, false)
	if err := legacyB.Revocation().Revoke(ctx, grantKey, until); err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, "schema B (configured)", b.Revocation(), grantKey, true)
	use := storage.ReplayUse{ExpiresAt: until}
	for _, d := range []*sqlstore.DB{a, b} {
		if err := d.Replay().UseOnce(ctx, use); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []*sqlstore.DB{legacyA, legacyB} {
		if err := d.Replay().UseOnce(ctx, use); !errors.Is(err, sqlstore.ErrReplayed) {
			t.Fatalf("recorded replay: %v", err)
		}
	}
	if _, err := a.Sweep(ctx, until.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	wantRevoked(t, "schema A (direct)", legacyA.Revocation(), grantKey, false)
	wantRevoked(t, "schema B (direct)", legacyB.Revocation(), grantKey, true)
	missing := p.handleWith(pool, sqlstore.Options{Schema: "absent_" + randomHex(6)})
	if err := missing.CheckSchema(ctx); err == nil {
		t.Fatal("CheckSchema succeeded for an absent schema")
	}
	if err := missing.Migrate(ctx); err == nil {
		t.Fatal("Migrate succeeded for an absent schema")
	}
}
