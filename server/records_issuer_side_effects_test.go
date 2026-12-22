package server_test

import (
	"context"
	"fmt"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// tenantsOverOneStore is tenant A, h's server rebuilt over a
// countingReplayStore with readsTransactions as its
// PushedRequestLookup when withLookup is set, and tenant B, a server of
// another issuer (otherTenant) over the same stores and lookup.
func tenantsOverOneStore(t *testing.T, withLookup bool) (slotHarness, *server.Server) {
	t.Helper()
	var lookup func(harness) storage.PushedRequestLookup
	if withLookup {
		lookup = readsTransactions
	}
	a := withPushedRequestLookup(t, newHarness(t, server.ProfileFAPISecurity, false), lookup)
	b, _ := otherTenant(t, a.harness)
	return a, b
}

// TestRecordsFromAnotherIssuerLeaveNoTrace extends
// TestRecordsFromAnotherIssuerAreUnknown from the answer to what the
// store is left with. Tenant A's request_uri or interaction handle
// presented at tenant B, a server of another issuer over the same
// TransactionStore and ReplayStore, is refused as an unknown one is,
// and changes nothing tenant A depends on: B mints no interaction for
// it, claims none of the request_uri's interaction slots, and spends no
// interaction, so tenant A still begins and completes it.
func TestRecordsFromAnotherIssuerLeaveNoTrace(t *testing.T) {
	ctx := context.Background()

	for _, withLookup := range []bool{true, false} {
		t.Run(fmt.Sprintf("request_uri/lookup=%t", withLookup), func(t *testing.T) { testForeignRequestURILeavesNoTrace(t, withLookup) })
	}

	t.Run("interaction handle", func(t *testing.T) {
		a, tenantB := tenantsOverOneStore(t, true)
		handle := beginInteraction(t, a.harness)
		result, err := tenantB.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{Handle: handle, Result: authorizeResult(t)})
		if err != nil {
			t.Fatalf("tenant B CompleteAuthorization: %v", err)
		}
		if local, ok := result.(server.AuthorizationLocalError); !ok || local.Error.Code() != server.ErrorInvalidRequest {
			t.Fatalf("tenant B completing tenant A's interaction = %#v, want a local invalid_request", result)
		}
		result, err = a.server.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{Handle: handle, Result: authorizeResult(t)})
		if err != nil {
			t.Fatalf("tenant A CompleteAuthorization: %v", err)
		}
		if _, ok := result.(server.AuthorizationRedirect); !ok {
			t.Fatalf("tenant A completing its own interaction after tenant B tried = %#v, want an AuthorizationRedirect", result)
		}
		if codes := len(a.grants.all()); codes != 1 {
			t.Fatalf("stored %d codes, want 1", codes)
		}
	})
}

// testForeignRequestURILeavesNoTrace begins tenant A's request_uri at
// tenant B, and checks nothing is stored for it and tenant A still
// completes it.
func testForeignRequestURILeavesNoTrace(t *testing.T, withLookup bool) {
	ctx := context.Background()
	a, tenantB := tenantsOverOneStore(t, withLookup)
	req := server.BeginAuthorizationRequest{RequestURI: pushForInteractions(t, a.harness), ClientID: testClientID}
	slots := interactionSlotRecords(a.replay.fakeReplayStore)
	// As many GETs at tenant B as tenant A begins interactions for
	// one request_uri: had any of them claimed one of tenant A's
	// slots, tenant A could begin no more.
	for i := range 8 {
		stored := a.interactionRecords()
		action, err := tenantB.BeginAuthorization(ctx, req)
		if err != nil {
			t.Fatalf("tenant B BeginAuthorization %d: %v", i+1, err)
		}
		wantRefusal(t, action, server.ErrorInvalidRequestURI, unusableRequestURIDescription)
		if minted := a.interactionRecords() - stored; minted != 0 {
			t.Fatalf("tenant B beginning tenant A's request_uri stored %d interactions, want none", minted)
		}
	}
	if withLookup {
		if claimed := interactionSlotRecords(a.replay.fakeReplayStore) - slots; claimed != 0 {
			t.Fatalf("tenant B beginning tenant A's request_uri claimed %d interaction slots, want none", claimed)
		}
	}
	completeInteraction(t, a.harness, req)
}

// tenantsOverMemstore is tenant A, h's server rebuilt over memstore's
// TransactionStore and ReplayStore, with memstore's PushedRequestLookup
// and InteractionLookup when withLookups is set, and tenant B, a server
// of another issuer (otherTenant) over the same stores and lookups.
func tenantsOverMemstore(t *testing.T, withLookups bool) (harness, *server.Server) {
	t.Helper()
	h := newHarness(t, server.ProfileFAPISecurity, false)
	transactions := memstore.NewTransactionStore()
	h.deps.Transactions = transactions
	h.deps.Replay = memstore.NewReplayStore()
	if withLookups {
		h.deps.PushedRequestLookup = memstore.NewPushedRequestLookup(transactions)
		h.deps.InteractionLookup = memstore.NewInteractionLookup(transactions)
	}
	srv, err := server.New(h.cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server = srv
	b, _ := otherTenant(t, h)
	return h, b
}

// TestRecordsFromAnotherIssuerLeaveNoTraceInMemstore is
// TestRecordsFromAnotherIssuerLeaveNoTrace over memstore's stores, seen
// from what tenant A can still do: begin all eight of a request_uri's
// interactions after eight GETs of it at tenant B, and look up and
// complete an interaction tenant B tried to complete.
func TestRecordsFromAnotherIssuerLeaveNoTraceInMemstore(t *testing.T) {
	ctx := context.Background()

	for _, withLookups := range []bool{true, false} {
		t.Run(fmt.Sprintf("request_uri/lookups=%t", withLookups), func(t *testing.T) { testForeignRequestURILeavesNoTraceInMemstore(t, withLookups) })
	}

	t.Run("interaction handle", func(t *testing.T) {
		a, tenantB := tenantsOverMemstore(t, true)
		handle := beginInteraction(t, a)
		if _, err := tenantB.LookupInteraction(ctx, handle); serverErrorCode(t, err) != server.ErrorInvalidRequest {
			t.Fatalf("tenant B looking up tenant A's interaction = %v, want invalid_request", err)
		}
		result, err := tenantB.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{Handle: handle, Result: authorizeResult(t)})
		if err != nil {
			t.Fatalf("tenant B CompleteAuthorization: %v", err)
		}
		if local, ok := result.(server.AuthorizationLocalError); !ok || local.Error.Code() != server.ErrorInvalidRequest {
			t.Fatalf("tenant B completing tenant A's interaction = %#v, want a local invalid_request", result)
		}
		if _, err := a.server.LookupInteraction(ctx, handle); err != nil {
			t.Fatalf("tenant A looking up its own interaction after tenant B tried to complete it: %v", err)
		}
		result, err = a.server.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{Handle: handle, Result: authorizeResult(t)})
		if err != nil {
			t.Fatalf("tenant A CompleteAuthorization: %v", err)
		}
		if _, ok := result.(server.AuthorizationRedirect); !ok {
			t.Fatalf("tenant A completing its own interaction after tenant B tried = %#v, want an AuthorizationRedirect", result)
		}
	})
}

// testForeignRequestURILeavesNoTraceInMemstore begins tenant A's
// request_uri at tenant B, and checks tenant A can still begin all eight
// of its interactions and complete the last.
func testForeignRequestURILeavesNoTraceInMemstore(t *testing.T, withLookups bool) {
	ctx := context.Background()
	a, tenantB := tenantsOverMemstore(t, withLookups)
	req := server.BeginAuthorizationRequest{RequestURI: pushForInteractions(t, a), ClientID: testClientID}
	for i := range 8 {
		action, err := tenantB.BeginAuthorization(ctx, req)
		if err != nil {
			t.Fatalf("tenant B BeginAuthorization %d: %v", i+1, err)
		}
		wantRefusal(t, action, server.ErrorInvalidRequestURI, unusableRequestURIDescription)
	}
	// Had any of tenant B's GETs claimed one of the request_uri's
	// interaction slots, tenant A would begin fewer than eight.
	var last server.InteractionHandle
	for i := range 8 {
		action, err := a.server.BeginAuthorization(ctx, req)
		if err != nil {
			t.Fatalf("tenant A BeginAuthorization %d: %v", i+1, err)
		}
		required, ok := action.(server.InteractionRequired)
		if !ok {
			t.Fatalf("tenant A beginning its own request_uri, GET %d after tenant B's = %#v, want InteractionRequired", i+1, action)
		}
		last = required.Handle
	}
	result, err := a.server.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{Handle: last, Result: authorizeResult(t)})
	if err != nil {
		t.Fatalf("tenant A CompleteAuthorization: %v", err)
	}
	if _, ok := result.(server.AuthorizationRedirect); !ok {
		t.Fatalf("tenant A completing its own interaction = %#v, want an AuthorizationRedirect", result)
	}
}
