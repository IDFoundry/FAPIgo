package server_test

import (
	"context"
	"fmt"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// errStoreTimeout is a store's own timeout, which doesn't wrap
// storage.ErrStoreUnavailable, while the request's context is live.
var errStoreTimeout = fmt.Errorf("db: %w", context.DeadlineExceeded)

// timedOutReplay is a ReplayStore whose uses in namespace time out.
type timedOutReplay struct {
	storage.ReplayStore
	namespace storage.ReplayNamespace
}

func (r timedOutReplay) UseOnce(ctx context.Context, use storage.ReplayUse) error {
	if use.Namespace == r.namespace {
		return errStoreTimeout
	}
	return r.ReplayStore.UseOnce(ctx, use)
}

type timedOutBackchannelLookup struct {
	*memstore.BackchannelAuthenticationStore
}

func (timedOutBackchannelLookup) LookupBackchannelAuthentication(context.Context, storage.LookupBackchannelAuthentication) (storage.LookedUpBackchannelAuthentication, error) {
	return storage.LookedUpBackchannelAuthentication{}, errStoreTimeout
}

// TestStoreTimeoutIsAnOutage: a store's own timeout, with the request's
// context still live, is a 500 server_error where the store's answer
// would be the client's or the user's mistake: a request_uri begun too
// many times, or an unknown interaction handle.
func TestStoreTimeoutIsAnOutage(t *testing.T) {
	t.Run("beginning an interaction", func(t *testing.T) {
		h := newHarness(t, server.ProfileFAPISecurity, true)
		pushed, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
		})
		if err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
		slow := withDependencies(t, h, func(d *server.Dependencies) {
			d.Replay = timedOutReplay{ReplayStore: d.Replay, namespace: "server:authorization-interaction"}
		})
		action, err := slow.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{
			RequestURI: pushed.RequestURI.String(), ClientID: testClientID,
		})
		if err != nil {
			t.Fatalf("BeginAuthorization: %v", err)
		}
		local, ok := action.(server.LocalErrorResponse)
		if !ok {
			t.Fatalf("action = %T, want server.LocalErrorResponse", action)
		}
		checkServerError(t, local.Error, server.ErrorServerError, 500)
	})
	t.Run("looking up an interaction", func(t *testing.T) {
		h, required := lookupHarness(t)
		slow := withDependencies(t, h, func(d *server.Dependencies) { d.InteractionLookup = failingLookup{errStoreTimeout} })
		_, err := slow.server.LookupInteraction(context.Background(), required.Handle)
		wantLookupError(t, err, server.ErrorServerError)
	})
	t.Run("looking up a backchannel interaction", func(t *testing.T) {
		h := newHarnessWithBackchannelStore(t, memstore.NewBackchannelAuthenticationStore())
		required := beginBackchannel(t, h, standardBackchannelParams(t))
		slow := withDependencies(t, h, func(d *server.Dependencies) {
			d.Backchannel = timedOutBackchannelLookup{memstore.NewBackchannelAuthenticationStore()}
		})
		_, err := slow.server.LookupBackchannelInteraction(context.Background(), required.Handle)
		checkServerError(t, err, server.ErrorServerError, 500)
	})
}
