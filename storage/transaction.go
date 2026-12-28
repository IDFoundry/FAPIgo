package storage

import (
	"context"
	"encoding/json"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

// NewPARRecord is what CreatePAR persists for one pushed authorization
// request.
type NewPARRecord struct {
	// Reference is the lookup key: a digest the server derives from the
	// request_uri's reference component, ClientID and its own issuer
	// (base64url, at most 64 bytes), never the request_uri or its
	// reference themselves, so a read of the store yields no live
	// request_uri, and a server of another issuer sharing the store
	// finds no record. Opaque to the store.
	Reference string

	ClientID fapi.ClientID

	// Request is the pushed request as server needs it later — opaque
	// to the store (see the package doc). BeginAuthorization and
	// CompleteAuthorization must return it unmodified.
	Request json.RawMessage

	ExpiresAt time.Time
}

// PushedAuthorizationRequest is what BeginAuthorization retrieves for
// one previously pushed authorization request. Retrieving it does not
// by itself consume the request — see BeginAuthorization's doc comment.
type PushedAuthorizationRequest struct {
	ClientID  fapi.ClientID
	Request   json.RawMessage
	ExpiresAt time.Time
}

// BeginAuthorizationTransaction is the input to
// TransactionStore.BeginAuthorization.
type BeginAuthorizationTransaction struct {
	// Reference is the key NewPARRecord.Reference was stored under, as
	// the server derives it from the request_uri presented, the
	// client_id presented with it and its own issuer: one presented
	// with another client_id, or to a server of another issuer, is
	// simply unknown.
	Reference string

	// Handle is the key of the newly generated interaction to associate
	// with this pushed authorization request's data, for retrieval when
	// the interaction later completes: a digest of the interaction
	// handle and the server's issuer (base64url, at most 64 bytes),
	// never the handle itself.
	Handle string

	// HandleExpiresAt bounds how long Handle remains valid.
	HandleExpiresAt time.Time

	// Now is the server's current time (server.Dependencies.Clock): a
	// Reference whose NewPARRecord.ExpiresAt isn't after it is expired,
	// and must fail without minting Handle.
	Now time.Time
}

// CompletedInteraction is what CompleteAuthorization retrieves and
// consumes for one in-progress interaction.
type CompletedInteraction struct {
	ClientID  fapi.ClientID
	Request   json.RawMessage
	ExpiresAt time.Time
}

// CompleteAuthorizationTransaction is the input to
// TransactionStore.CompleteAuthorization.
type CompleteAuthorizationTransaction struct {
	// Handle is the key BeginAuthorizationTransaction.Handle was minted
	// under, as the server derives it from the interaction handle
	// presented and its own issuer: one presented to a server of another
	// issuer is simply unknown.
	Handle string
}

// TransactionStore persists server-side authorization-flow state.
type TransactionStore interface {
	// CreatePAR persists record under its Reference, which the server
	// generates at random, until at least its ExpiresAt. An error fails
	// the pushed authorization request.
	CreatePAR(ctx context.Context, record NewPARRecord) error

	// BeginAuthorization retrieves the pushed authorization request
	// identified by Reference and associates it with a fresh Handle for
	// retrieval when the interaction later completes. It may be called
	// more than once for the same Reference — e.g. a client's browser
	// revisiting the authorization endpoint before authenticating — and
	// each such call mints its own independent Handle for the same
	// underlying pushed request; this is what lets an authorization
	// server satisfy FAPI 2.0 Security Profile 5.3.2.2 Note 3, which
	// requires one-time use of request_uri be enforced at the point of
	// authorization, not at the point of visiting the authorization
	// endpoint. What must be single-use is completion, not the view:
	// once any Handle minted from a given Reference is successfully
	// consumed by CompleteAuthorization, that Reference itself is
	// consumed, and every subsequent BeginAuthorization or
	// CompleteAuthorization call for it — via any Handle, including
	// ones already minted and still otherwise unexpired — must fail.
	// It returns an error, and mints no Handle, if Reference is
	// unknown, already consumed by a completed interaction, or its own
	// expiry (NewPARRecord.ExpiresAt) isn't after txn.Now.
	//
	// Because a Reference can be begun again until it's consumed, its
	// request_uri is a bearer value while it's live: whoever presents it
	// can begin (and complete) an interaction for it — see
	// server.Server.BeginAuthorization.
	BeginAuthorization(ctx context.Context, txn BeginAuthorizationTransaction) (PushedAuthorizationRequest, error)

	// CompleteAuthorization atomically retrieves and consumes both the
	// interaction identified by Handle and the underlying Reference it
	// was minted from — a second call with the same Handle must fail,
	// and so must any call for a different Handle minted from the same
	// Reference, even one still otherwise valid and unexpired: exactly
	// one Handle for a given Reference may ever complete, the same way
	// an authorization code's redemption is single-use. It returns an
	// error if Handle is unknown, its Reference has already been
	// consumed by another completed interaction, or its own expiry
	// (BeginAuthorizationTransaction.HandleExpiresAt) has passed.
	CompleteAuthorization(ctx context.Context, txn CompleteAuthorizationTransaction) (CompletedInteraction, error)
}

// LookupAuthorizationTransaction is the input to
// InteractionLookup.LookupAuthorization.
type LookupAuthorizationTransaction struct {
	// Handle is the key BeginAuthorizationTransaction.Handle was minted
	// under, as the server derives it from the interaction handle
	// presented and its own issuer: one presented to a server of another
	// issuer is simply unknown.
	Handle string

	// Now is the server's current time (server.Dependencies.Clock): an
	// interaction whose HandleExpiresAt isn't after it is not returned.
	Now time.Time
}

// PendingInteraction is what LookupAuthorization reads for one
// in-progress interaction: what CompleteAuthorization would return for
// it, left in place.
type PendingInteraction struct {
	ClientID  fapi.ClientID
	Request   json.RawMessage
	ExpiresAt time.Time
}

// InteractionLookup reads an in-progress authorization interaction
// without consuming it: server.Dependencies.InteractionLookup, which
// server.Server.LookupInteraction uses so a login or consent page can
// carry only the interaction handle and read the request back from the
// server's store. It's optional, and separate from TransactionStore so
// adding it changes no existing store: give the one built on the same
// storage as Dependencies.Transactions: memstore.NewInteractionLookup
// for a memstore TransactionStore, sqlstore's DB.InteractionLookup for
// sqlstore's. A
// TransactionStore wrapper that changes how handles are keyed needs a
// lookup that keys them the same way, or every lookup misses. Run
// storagetest.TestInteractionLookupContract against an implementation.
type InteractionLookup interface {
	// LookupAuthorization returns the interaction Handle identifies,
	// with the Request, ClientID and expiry BeginAuthorization stored for
	// it, unmodified, and consumes nothing: a later
	// TransactionStore.CompleteAuthorization for Handle succeeds as if
	// the lookup hadn't happened. It returns an error if Handle is
	// unknown, if its Reference has been consumed by a completed
	// interaction (through Handle or any other Handle minted from it), or
	// if its own expiry (BeginAuthorizationTransaction.HandleExpiresAt)
	// isn't after txn.Now. An error the store couldn't answer for (a
	// backend unreachable, a timeout) should wrap ErrStoreUnavailable,
	// which the server answers with 500 server_error rather than as an
	// unknown handle.
	LookupAuthorization(ctx context.Context, txn LookupAuthorizationTransaction) (PendingInteraction, error)
}

// LookupPushedRequestTransaction is the input to
// PushedRequestLookup.LookupPushedRequest.
type LookupPushedRequestTransaction struct {
	// Reference is the key NewPARRecord.Reference was stored under, as
	// the server derives it for BeginAuthorizationTransaction.Reference:
	// from the request_uri presented, the client_id presented with it
	// and its own issuer, so one presented with another client_id, or
	// to a server of another issuer, is simply unknown.
	Reference string

	// Now is the server's current time (server.Dependencies.Clock): a
	// pushed request whose NewPARRecord.ExpiresAt isn't after it is not
	// returned.
	Now time.Time
}

// PendingPushedRequest is what LookupPushedRequest reads for one pushed
// authorization request an interaction can still be begun for: the
// ClientID and ExpiresAt CreatePAR stored for it, left in place. The
// request itself isn't read; only BeginAuthorization returns it.
type PendingPushedRequest struct {
	ClientID  fapi.ClientID
	ExpiresAt time.Time
}

// PushedRequestLookup reads a pushed authorization request without
// beginning an interaction for it: server.Dependencies.PushedRequestLookup,
// which server.Server.BeginAuthorization asks before it writes anything,
// so a request_uri no interaction can be begun for is refused without
// leaving a record behind. It's optional, and separate from
// TransactionStore so adding it changes no existing store: give the one
// built on the same storage as Dependencies.Transactions:
// memstore.NewPushedRequestLookup for a memstore TransactionStore,
// sqlstore's DB.PushedRequestLookup for sqlstore's. A
// TransactionStore wrapper that changes how references are keyed needs
// a lookup that keys them the same way, or every request_uri is refused.
// Run storagetest.TestPushedRequestLookupContract against an implementation.
type PushedRequestLookup interface {
	// LookupPushedRequest returns the ClientID and expiry CreatePAR
	// stored for the pushed request Reference identifies, if
	// TransactionStore.BeginAuthorization could begin an interaction for
	// it at txn.Now, and writes nothing: it neither consumes Reference
	// nor counts as beginning it. A Reference begun but not completed is
	// returned, since it can be begun again. It returns an error, as
	// BeginAuthorization would, if Reference is unknown, already consumed
	// by a completed interaction, or its own expiry
	// (NewPARRecord.ExpiresAt) isn't after txn.Now. An error the store
	// couldn't answer for (a backend unreachable, a timeout) should wrap
	// ErrStoreUnavailable, which the server answers with 500 server_error
	// rather than as an unknown request_uri; an unknown, consumed or
	// expired Reference's error must not wrap it.
	//
	// It must see a CreatePAR as soon as it has returned, on any instance
	// sharing the store, as BeginAuthorization does: a lookup reading a
	// replica that lags behind refuses a request_uri pushed a moment
	// before. Its answer is advisory. For each Reference it returns, the
	// server still claims an interaction slot and calls
	// BeginAuthorization, which decides atomically whether the
	// interaction begins, so a lookup that hasn't yet seen a completion
	// costs one slot, not a second interaction.
	LookupPushedRequest(ctx context.Context, txn LookupPushedRequestTransaction) (PendingPushedRequest, error)
}
