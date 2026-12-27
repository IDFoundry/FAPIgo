package server_test

import (
	"context"
	"testing"

	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
)

// embedsNoRevocation is a custom sink that takes NoRevocation's methods.
type embedsNoRevocation struct{ server.NoRevocation }

// TestNoRevocationNeverSaysNotRevoked: NoRevocation knows of no
// revocation, so it can't say that something isn't revoked. A sink that
// embeds it can't make the server believe that a grant was revoked and
// then redeem it, nor can a resource server given it accept every token.
func TestNoRevocationNeverSaysNotRevoked(t *testing.T) {
	if _, err := (server.NoRevocation{}).IsRevoked(context.Background(), "k"); err == nil {
		t.Error("NoRevocation.IsRevoked = nil error, want one")
	}
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h = withDependencies(t, h, func(d *server.Dependencies) { d.Revocation = embedsNoRevocation{} })
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
	if _, err := exchangeCode(t, h, code, generateKey(t)); serverErrorCode(t, err) != server.ErrorServerError {
		t.Errorf("exchange over a sink embedding NoRevocation = %v, want server_error", err)
	}
	var _ resource.RevocationChecker = server.NoRevocation{}
}
