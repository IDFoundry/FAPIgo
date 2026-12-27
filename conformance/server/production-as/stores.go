package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
)

// stores are the tables the instances share: the server's, and the
// protected resource's, whose DPoP nonces must be its own.
type stores struct {
	server, resource *sqlstore.DB
}

// openStores migrates both sets of tables, which any number of instances
// may do at once, and returns them with their records sealed.
func openStores(ctx context.Context, sqlDB *sql.DB, dialect sqlstore.Dialect, held secrets) (*stores, error) {
	sealer, err := sqlstore.AESGCMSealer(held.SealingKey)
	if err != nil {
		return nil, fmt.Errorf("sealing_key: %w", err)
	}
	s := &stores{}
	for prefix, db := range map[string]**sqlstore.DB{"fapigo_": &s.server, "fapigo_rs_": &s.resource} {
		if *db, err = sqlstore.New(sqlDB, dialect, sqlstore.Options{TablePrefix: prefix, Sealer: sealer}); err != nil {
			return nil, err
		}
		if err := (*db).Migrate(ctx); err != nil {
			return nil, fmt.Errorf("migrate the %s tables: %w", prefix, err)
		}
	}
	return s, nil
}

// sweepInterval is how often an instance deletes expired rows.
const sweepInterval = time.Minute

// sweep deletes expired rows until ctx ends, by the server's own clock.
func (s *stores) sweep(ctx context.Context, log *slog.Logger) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for _, db := range []*sqlstore.DB{s.server, s.resource} {
			if _, err := db.Sweep(ctx, server.SystemClock{}.Now()); err != nil {
				log.Warn("sweep", "error", err)
			}
		}
	}
}
