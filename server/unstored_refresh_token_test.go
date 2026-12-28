package server_test

import (
	"context"
	"errors"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// failingCreate is a fakeGrantStore whose CreateRefreshToken fails,
// having stored the token first when stores is set, as a store does whose
// commit succeeded and whose answer was lost. Before it returns it calls
// then, when set.
type failingCreate struct {
	*fakeGrantStore
	stores bool
	then   func()
}

func (g failingCreate) CreateRefreshToken(ctx context.Context, tok storage.NewRefreshToken) error {
	if g.stores {
		if err := g.fakeGrantStore.CreateRefreshToken(ctx, tok); err != nil {
			return err
		}
	}
	if g.then != nil {
		g.then()
	}
	return errStoreDown
}

func (g failingCreate) RevokeRefreshToken(ctx context.Context, revocation storage.RefreshTokenRevocation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return g.fakeGrantStore.RevokeRefreshToken(ctx, revocation)
}

// liveRegistry is a GrantRegistry that, like a database, does nothing on
// an ended context.
type liveRegistry struct{ *memstore.GrantRegistry }

func (r liveRegistry) DeleteGrant(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.GrantRegistry.DeleteGrant(ctx, key)
}

// TestGrantIsNotListedWithoutItsRefreshToken: an issuance whose refresh
// token couldn't be stored leaves no grant listed, and no live token when
// the store kept it after all. That holds when the request's context
// ended during the store call, and an entry whose token can't be revoked
// stays listed, to be revoked by.
func TestGrantIsNotListedWithoutItsRefreshToken(t *testing.T) {
	for name, tc := range map[string]struct {
		stores, endContext bool
		revokeErr          error
		wantListed         int
	}{
		"not stored":                         {},
		"stored, but the answer was lost":    {stores: true},
		"the request's context ended":        {stores: true, endContext: true},
		"stored, and it couldn't be revoked": {stores: true, revokeErr: errors.New("revocation down"), wantListed: 1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var then func()
			if tc.endContext {
				then = cancel
			}
			h, owner := registryHarness(t, liveRegistry{memstore.NewGrantRegistry()}, func(deps *server.Dependencies) {
				deps.Grants = failingCreate{deps.Grants.(*fakeGrantStore), tc.stores, then}
			})
			h.grants.failRevokeRefresh = tc.revokeErr
			attested, binding := embedderTokenRequest(t, owner)
			before := len(h.grants.refreshTokens)
			_, err := issueRefreshToken(ctx, h.server, server.IssueAccessTokenRequest{
				GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
				Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
			})
			checkServerError(t, err, server.ErrorServerError, 500)
			if got := listGrants(t, h, "holder-1"); len(got) != tc.wantListed {
				t.Errorf("ListGrants = %d grants, want %d", len(got), tc.wantListed)
			}
			if tc.stores && tc.revokeErr == nil {
				checkNoLiveRefreshTokenSince(t, h, before)
			}
		})
	}
}
