package sqlstore_test

import (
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
	prefix := newPlace(t, sqlstore.Postgres).prefix
	store := func(schema string, connections *sql.DB) *sqlstore.DB {
		t.Helper()
		d, err := sqlstore.New(connections, sqlstore.Postgres, sqlstore.Options{Schema: schema, TablePrefix: prefix})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	// Both handles share a pool, prefix and login. Confirm their physical
	// tables using independent direct connections to each tenant schema.
	schemaA, directA := otherSchemaPool(t)
	schemaB, directB := otherSchemaPool(t)
	a, b := store(schemaA, pool), store(schemaB, pool)
	for _, d := range []*sqlstore.DB{a, b} {
		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("migration lock", func(t *testing.T) {
		holdLock(t, sqlstore.MigrationLockKeyOf(schemaA, prefix), false)
		migrateCompletes(t, b)
		migrateWaits(t, a)
	})
	legacyA, legacyB := store("", directA), store("", directB)
	until := time.Now().Add(time.Hour)
	if err := a.Revocation().Revoke(ctx, "grant", until); err != nil {
		t.Fatal(err)
	}
	check := func(d *sqlstore.DB, want bool) {
		t.Helper()
		got, err := d.Revocation().IsRevoked(ctx, "grant")
		if err != nil || got != want {
			t.Fatalf("revocation = %t, %v; want %t", got, err, want)
		}
	}
	check(legacyA, true)
	check(legacyB, false)
	check(b, false)
	if err := legacyB.Revocation().Revoke(ctx, "grant", until); err != nil {
		t.Fatal(err)
	}
	check(b, true)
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
	check(legacyA, false)
	check(legacyB, true)
	missing := store("absent_"+randomHex(6), pool)
	if err := missing.CheckSchema(ctx); err == nil {
		t.Fatal("CheckSchema succeeded for an absent schema")
	}
	if err := missing.Migrate(ctx); err == nil {
		t.Fatal("Migrate succeeded for an absent schema")
	}
}
