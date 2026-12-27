package server_test

import (
	"context"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// requireRefreshesRefusedWithoutOfflineAccess checks that refreshToken,
// from a grant of "openid accounts offline_access", refreshes nothing
// once its client may no longer use offline_access: neither the whole
// grant nor a scope narrowed to leave offline_access out.
func requireRefreshesRefusedWithoutOfflineAccess(t *testing.T, h harness, refreshToken string) {
	t.Helper()
	if h.clients.clients[testClientID].AllowsScope("offline_access") {
		t.Fatal("the client is still registered for offline_access")
	}
	for _, scope := range []string{"", "openid accounts", "accounts"} {
		if _, err := refreshWith(t, h, refreshToken, scope); serverErrorCode(t, err) != server.ErrorInvalidGrant {
			t.Fatalf("refresh asking for scope %q without offline_access: %v, want invalid_grant", scope, err)
		}
	}
}

// requireRefreshRestoredWithOfflineAccess registers the client for
// offline_access again and checks refreshToken refreshes the whole grant
// again: the refusals revoked nothing, in the grant store or the
// revocation store, either of which would refuse it now.
func requireRefreshRestoredWithOfflineAccess(t *testing.T, h harness, refreshToken string, ciba bool) {
	t.Helper()
	reregister(t, h, []string{"openid", "accounts", "offline_access"}, nil, ciba)
	result, err := refreshWith(t, h, refreshToken, "")
	if err != nil {
		t.Fatalf("refresh once offline_access is allowed again: %v", err)
	}
	if result.Scope != "openid accounts offline_access" || result.RefreshToken.Reveal() != refreshToken {
		t.Errorf("refresh once offline_access is allowed again = scope %q, same refresh token %v; want the whole grant and the same token",
			result.Scope, result.RefreshToken.Reveal() == refreshToken)
	}
}

// TestRefreshRefusedOnceOfflineAccessIsWithdrawn covers offline_access
// removed from a client's AllowedScopes after it was issued a refresh
// token for a grant including it: every refresh is refused with
// invalid_grant, however the request narrows the scope, unlike a scope
// that didn't give the client its refresh token
// (TestRefreshRechecksClientScopes). Allowed offline_access again, the
// client can refresh again, as with a grant type it is registered for
// again (TestCIBAExchangeAndRefreshRecheckTheGrantType).
func TestRefreshRefusedOnceOfflineAccessIsWithdrawn(t *testing.T) {
	for name, newHarnessFor := range map[string]func(t *testing.T) harness{
		"development": func(t *testing.T) harness {
			return newHarnessWithRedirectURI(t, server.ProfileFAPISecurity, true, testRedirectURI, server.AssuranceDevelopment)
		},
		"production": func(t *testing.T) harness {
			return newHarnessWithRedirectURI(t, server.ProfileFAPISecurity, true, testRedirectURI, server.AssuranceProduction)
		},
		"memstore": func(t *testing.T) harness {
			return withDependencies(t, newHarness(t, server.ProfileFAPISecurity, true), func(d *server.Dependencies) {
				d.Grants = memstore.NewGrantStore()
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessFor(t)
			tokens, _ := exchangeForTokensWithOfflineAccess(t, h)
			refreshToken := tokens.RefreshToken.Reveal()

			reregister(t, h, []string{"openid", "accounts"}, nil, false)
			requireRefreshesRefusedWithoutOfflineAccess(t, h, refreshToken)
			requireRefreshRestoredWithOfflineAccess(t, h, refreshToken, false)
		})
	}
}

// TestCIBARefreshRefusedOnceOfflineAccessIsWithdrawn is
// TestRefreshRefusedOnceOfflineAccessIsWithdrawn for a refresh token the
// CIBA grant issued, with the client still registered for CIBA, so it's
// offline_access, not the grant type, that refuses it.
func TestCIBARefreshRefusedOnceOfflineAccessIsWithdrawn(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	refreshToken := cibaGrantRefreshToken(t, h, senderBinding{})

	reregister(t, h, []string{"openid", "accounts"}, nil, true)
	requireRefreshesRefusedWithoutOfflineAccess(t, h, refreshToken)
	requireRefreshRestoredWithOfflineAccess(t, h, refreshToken, true)
}

// TestEmbedderRefreshNeedsNoOfflineAccess covers a refresh token from
// IssueAccessToken for a grant without offline_access, at a client not
// registered for it: offline_access is checked only for a grant that
// included it, so RefreshAccessToken redeems this one.
func TestEmbedderRefreshNeedsNoOfflineAccess(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	if h.clients.clients[testClientID].AllowsScope("offline_access") {
		t.Fatal("the embedder harness's client is registered for offline_access")
	}
	issuing := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, issuing)
	refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
	})
	if err != nil {
		t.Fatalf("IssueAccessToken with a refresh token: %v", err)
	}
	if _, err := issuing.refresh(refreshToken.Reveal()); err != nil {
		t.Fatalf("refresh of a grant without offline_access: %v", err)
	}
}
