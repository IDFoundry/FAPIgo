package server_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// requireUnreadableEntryReported fails t unless err reports an entry the
// store listed without its record, as an outage.
func requireUnreadableEntryReported(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, storage.ErrStoreUnavailable) || !strings.Contains(err.Error(), "couldn't read the entry's record") {
		t.Fatalf("error = %v, want the unreadable entry reported, wrapping ErrStoreUnavailable", err)
	}
}

// TestRevokeSubjectGrantsPastAnUnreadableEntry: a registry entry its
// store listed without a Record doesn't keep the user's other grants from
// being revoked, and is reported.
func TestRevokeSubjectGrantsPastAnUnreadableEntry(t *testing.T) {
	registry := &stubRegistry{}
	h := stubRegistryHarness(t, registry)
	registry.entries = []storage.GrantEntry{
		{Key: "unreadable", ClientID: testClientID, ExpiresAt: h.now.Add(time.Hour)},
		registryEntry(t, h, "first", testIssuer, "user-1", h.now, nil),
		registryEntry(t, h, "second", testIssuer, "user-1", h.now, nil),
	}
	revoked, err := h.server.RevokeSubjectGrants(context.Background(), mustSubjectID(t, "user-1"))
	if revoked != 2 {
		t.Errorf("RevokeSubjectGrants revoked %d grants, want the 2 readable ones", revoked)
	}
	requireUnreadableEntryReported(t, err)
}

// TestBackchannelInboxPastAnUnreadableEntry: an inbox entry its store
// listed without a Record doesn't hide the user's other request or keep
// it from being denied, and is reported. It counts against the caps on
// the user's pending requests, without refusing a request under them.
func TestBackchannelInboxPastAnUnreadableEntry(t *testing.T) {
	inbox := &stubInbox{BackchannelInbox: memstore.NewBackchannelInbox()}
	h := inboxHarness(t, inbox)
	inbox.extra = []storage.BackchannelInboxEntry{{ClientID: testClientID, ExpiresAt: h.now.Add(time.Hour)}}
	required := beginFiled(t, h, "user-1") // filed beside the unreadable entry
	pending, err := h.server.ListBackchannelInteractions(context.Background(), mustSubjectID(t, "user-1"))
	if len(pending) != 1 || pending[0].Handle.String() != required.Handle.String() {
		t.Errorf("ListBackchannelInteractions = %d requests, want the one readable", len(pending))
	}
	requireUnreadableEntryReported(t, err)

	denied, err := h.server.DenyBackchannelInteractions(context.Background(), mustSubjectID(t, "user-1"), "")
	if denied != 1 {
		t.Errorf("DenyBackchannelInteractions denied %d requests, want the one readable", denied)
	}
	requireUnreadableEntryReported(t, err)
}
