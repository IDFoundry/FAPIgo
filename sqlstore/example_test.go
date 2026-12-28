package sqlstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"log"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // the PostgreSQL driver, registered as "pgx"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
)

// New wraps a database opened with your driver, and each server
// dependency that needs storage comes from the DB. This is the durable
// storage GETTING_STARTED.md's "Durable storage: the sqlstore module"
// wires for a production server; the rest of the server's configuration
// is as for any other (see the server package's ExampleNew, and
// docs/PRODUCTION_CHECKLIST.md for what production assurance requires).
func ExampleNew() {
	ctx := context.Background()
	var (
		cfg        server.Config     // under server.AssuranceProduction, with its Deployment
		keyManager keys.KeyManager   // keys.NewKeyManagerFromSigners, with keys.DeclareCustody
		auditSink  server.AuditSink  // required under server.AssuranceProduction
		fetcher    *fapihttp.Fetcher // fapihttp.NewFetcher over fapihttp.NewHTTPClient's client
		sealingKey []byte            // 32 bytes from a secrets manager or KMS, never the database or its backups
	)

	sqlDB, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	// Sealing encrypts every record blob, each bound to its row.
	sealer, err := sqlstore.AESGCMSealer(sealingKey)
	if err != nil {
		log.Fatal(err)
	}
	db, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer})
	if err != nil {
		log.Fatal(err)
	}
	// Nothing migrates implicitly: Migrate at startup, or migrate from a
	// deployment step and call CheckSchema here instead.
	if err := db.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	// Each client's jwks or jwks_uri, from its row in the clients table.
	clientKeys, err := db.ClientKeys(fetcher)
	if err != nil {
		log.Fatal(err)
	}
	accessTokens, err := server.NewOpaqueAccessTokens(db.AccessTokens()) // or JWTs, which need no store
	if err != nil {
		log.Fatal(err)
	}
	srv, err := server.New(cfg, server.Dependencies{
		Clients:                db.Clients(),
		Transactions:           db.Transactions(),
		PushedRequestLookup:    db.PushedRequestLookup(),
		Grants:                 db.Grants(),
		Replay:                 db.Replay(),
		Nonces:                 db.Nonces(),
		Revocation:             db.BatchingRevocation(),
		AccessTokens:           accessTokens,
		ClientKeys:             clientKeys,
		Keys:                   keyManager,
		Audit:                  auditSink,
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = srv

	// The stores never delete an expired row themselves: sweep every few
	// minutes, with the server's clock.
	go func() {
		for range time.Tick(5 * time.Minute) {
			if _, err := db.Sweep(ctx, time.Now()); err != nil {
				log.Printf("sqlstore sweep: %v", err)
			}
		}
	}()
}
