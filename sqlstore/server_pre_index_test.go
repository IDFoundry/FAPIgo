package sqlstore_test

import (
	"context"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
)

// A refresh token stored before migration 0005 isn't in the index
// RevokeGrant finds a grant's tokens by, so the store keeps it. The
// server refuses it all the same, from the grant's revocation record, and
// so do both of its access to the store: Grants and BatchingGrants.
func TestServerRefusesARevokedGrantsTokenStoredBeforeTheIndex(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		for name, grants := range map[string]func(*sqlstore.DB) storage.GrantStore{
			"Grants":         func(d *sqlstore.DB) storage.GrantStore { return d.Grants() },
			"BatchingGrants": func(d *sqlstore.DB) storage.GrantStore { return d.BatchingGrants() },
		} {
			t.Run(name, func(t *testing.T) { checkUnindexedTokenRefused(t, dialect, grants) })
		}
	})
}

func checkUnindexedTokenRefused(t *testing.T, dialect sqlstore.Dialect, grants func(*sqlstore.DB) storage.GrantStore) {
	t.Helper()
	ctx := context.Background()
	p := newPlace(t, dialect)
	d := p.migrated()
	_, db := p.open()
	app := newFlowClient(t, d)
	clock := &movingClock{now: time.Now()}
	cfg, deps := flowDeployment(t, d, grants(d), clock)
	srv := newServer(t, cfg, deps, time.Hour)
	refreshToken, err := app.exchange(ctx, srv, app.code(ctx, srv, clock.Now(), "grant-1"))
	must(t, err)
	// As sqlstore v0.9 left it: the token, with no index row.
	rawExec(t, p, db, "DELETE FROM "+p.prefix+"refresh_token_grants")
	must(t, app.refresh(srv, refreshToken))

	must(t, srv.RevokeGrant(ctx, "grant-1"))
	if !redeemableUnderAny(t, d.Grants(), serverRefreshTokenHashes(productionIssuer, refreshToken)) {
		t.Fatal("setup: RevokeGrant found the token without the index, so the store refuses it, not the record")
	}
	if err := app.refresh(srv, refreshToken); !isInvalidGrant(err) {
		t.Fatalf("refresh of a revoked grant's token stored before the index = %v, want invalid_grant", err)
	}
}
