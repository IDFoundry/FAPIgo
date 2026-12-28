package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/enumtext"
)

// BackchannelAuthenticationStatus is the closed set of states a pending
// CIBA backchannel authentication request can be in.
type BackchannelAuthenticationStatus uint8

const (
	_ BackchannelAuthenticationStatus = iota

	// BackchannelAuthenticationPending means no decision has been
	// recorded yet — the end user has not yet approved, denied, or
	// failed to authenticate out-of-band.
	BackchannelAuthenticationPending

	// BackchannelAuthenticationApproved means the end user authenticated
	// and approved the request.
	BackchannelAuthenticationApproved

	// BackchannelAuthenticationDenied means the end user (or the
	// application, on their behalf) declined to authorize the request.
	BackchannelAuthenticationDenied

	// BackchannelAuthenticationAuthenticationFailed means the end user
	// could not be authenticated at all.
	BackchannelAuthenticationAuthenticationFailed
)

// String returns s's name ("pending", "approved", "denied" or
// "authentication_failed"), or "" if s is not one of this package's
// values.
func (s BackchannelAuthenticationStatus) String() string {
	switch s {
	case BackchannelAuthenticationPending:
		return "pending"
	case BackchannelAuthenticationApproved:
		return "approved"
	case BackchannelAuthenticationDenied:
		return "denied"
	case BackchannelAuthenticationAuthenticationFailed:
		return "authentication_failed"
	default:
		return ""
	}
}

// ParseBackchannelAuthenticationStatus maps a name String returns to
// its BackchannelAuthenticationStatus. Only the exact, case-sensitive
// names are accepted.
func ParseBackchannelAuthenticationStatus(name string) (BackchannelAuthenticationStatus, error) {
	for s := BackchannelAuthenticationPending; s <= BackchannelAuthenticationAuthenticationFailed; s++ {
		if s.String() == name {
			return s, nil
		}
	}
	return 0, fmt.Errorf("storage: unrecognized backchannel authentication status %q", name)
}

// MarshalText implements encoding.TextMarshaler: s's name, as String
// gives it, so encoding/json and log/slog write s by name. The zero
// value, which is no BackchannelAuthenticationStatus, is written as "".
// A store that keeps the status as a number converts it itself: the
// numbers are fixed, and Pending is 1.
func (s BackchannelAuthenticationStatus) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name as
// ParseBackchannelAuthenticationStatus does, and "" as the zero value.
func (s *BackchannelAuthenticationStatus) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(s, text, ParseBackchannelAuthenticationStatus)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (s *BackchannelAuthenticationStatus) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(s, data, "storage.BackchannelAuthenticationStatus", ParseBackchannelAuthenticationStatus)
}

// NewBackchannelAuthentication is what CreateBackchannelAuthentication
// persists for one client-initiated backchannel authentication request.
type NewBackchannelAuthentication struct {
	// AuthReqIDHash is a SHA-256 digest of the raw auth_req_id value
	// handed to the client and the issuer of the server that issued it
	// (so a server of another issuer sharing the store finds no record)
	// — matching NewAuthorizationCode.CodeHash's
	// digest-only discipline, used to look this record up by the value a
	// client presents back. Required unconditionally, regardless of
	// DeliveryMode. For a request made by a client authenticated by
	// Client Attestation, or bound to a DPoP key by dpop_jkt, the digest
	// also covers that client instance and key, so a poll from another
	// instance or with another key finds no record and can't spend the
	// approval; a store just keys the record by it either way.
	AuthReqIDHash [32]byte

	// AuthReqID is the same auth_req_id value in the clear. Unlike
	// AuthReqIDHash, this is required only for DeliveryMode "ping": CIBA
	// §10.2 requires the ping notification body itself carry the literal
	// auth_req_id, so the server must be able to produce it again later
	// — the same reasoning ClientNotificationToken's own doc comment
	// gives for why that field can't be digest-only either. Leave "" for
	// DeliveryMode "poll", where nothing ever needs it back.
	AuthReqID string

	// HandleHash is the SHA-256 digest of the raw, embedder-facing
	// handle value — a distinct identifier from AuthReqIDHash, never
	// handed to the OAuth client, the same separation
	// InteractionHandle keeps from the PAR reference.
	HandleHash [32]byte

	ClientID fapi.ClientID

	// Request is the backchannel authentication request as server needs
	// it later — opaque to the store (see the package doc).
	// LookupBackchannelAuthentication and PollBackchannelAuthentication
	// must return it unmodified.
	Request json.RawMessage

	// DeliveryMode is "poll" or "ping" (CIBA §7.1's "backchannel_token_delivery_mode",
	// restricted to these two values — FAPI-CIBA prohibits "push").
	DeliveryMode string

	// ClientNotificationToken is the raw bearer value this server must
	// later present to the client's own notification endpoint in ping
	// mode — "" for poll mode. Unlike every other secret this package
	// stores, this cannot be digest-only: the server is the party that
	// later presents it, not merely compares against it.
	ClientNotificationToken fapi.Secret

	// PollInterval is the minimum time that must elapse between two
	// polls of this same request before PollBackchannelAuthentication
	// returns *BackchannelAuthenticationSlowDownError.
	PollInterval time.Duration

	ExpiresAt time.Time
}

// LookupBackchannelAuthentication is the input to
// BackchannelAuthenticationStore.LookupBackchannelAuthentication.
type LookupBackchannelAuthentication struct {
	// HandleHash is the hash of the request's handle,
	// NewBackchannelAuthentication.HandleHash.
	HandleHash [32]byte
}

// LookedUpBackchannelAuthentication is what
// BackchannelAuthenticationStore.LookupBackchannelAuthentication returns
// for a pending request, without consuming or deciding it.
type LookedUpBackchannelAuthentication struct {
	ClientID fapi.ClientID

	// Request is NewBackchannelAuthentication.Request, unmodified, so a
	// caller can validate a decision against exactly what was requested
	// before recording it.
	Request json.RawMessage
}

// DecideBackchannelAuthentication is the input to
// BackchannelAuthenticationStore.DecideBackchannelAuthentication.
type DecideBackchannelAuthentication struct {
	HandleHash [32]byte

	// Status must be one of Approved, Denied or AuthenticationFailed —
	// never Pending.
	Status BackchannelAuthenticationStatus

	// Grant is set only when Status is Approved: the approved
	// authorization — opaque to the store, like
	// NewAuthorizationCode.Grant. PollBackchannelAuthentication must
	// return it unmodified.
	Grant json.RawMessage

	// Reason is an optional, human-readable explanation, set when Status
	// is Denied or AuthenticationFailed — mirrors Deny/AuthenticationFailed's
	// own reason parameter.
	Reason string
}

// DecidedBackchannelAuthentication is returned by a successful
// DecideBackchannelAuthentication: ClientID for the caller's own audit
// logging (mirroring CompleteAuthorization's CompletedInteraction.ClientID),
// plus DeliveryMode and ClientNotificationToken — copied straight from
// the record NewBackchannelAuthentication originally created — so the
// caller can dispatch a CIBA §10.2 ping notification without a second
// round trip to this store.
type DecidedBackchannelAuthentication struct {
	ClientID fapi.ClientID

	// DeliveryMode is "poll" or "ping", mirroring
	// NewBackchannelAuthentication.DeliveryMode exactly.
	DeliveryMode string

	// ClientNotificationToken is "" for a "poll" DeliveryMode; for
	// "ping", it's the bearer token the caller must present to the
	// client's own notification endpoint.
	ClientNotificationToken fapi.Secret

	// AuthReqID mirrors NewBackchannelAuthentication.AuthReqID — "" for
	// a "poll" DeliveryMode; for "ping", the literal auth_req_id value
	// CIBA §10.2 requires the notification body to carry.
	AuthReqID string
}

// PollBackchannelAuthentication is the input to
// BackchannelAuthenticationStore.PollBackchannelAuthentication.
type PollBackchannelAuthentication struct {
	AuthReqIDHash [32]byte
	Now           time.Time

	// ClientID is the authenticated client polling. When it is set, a
	// store must refuse a record that belongs to another client with an
	// error, without consuming the record or otherwise changing it (not
	// even its last-poll time), so a client holding a leaked auth_req_id
	// can't spend someone else's approval. Empty means no such check,
	// as before. A store that ignores it stays safe: the server refuses
	// another client's record after the poll anyway, but by then an
	// approval has been spent.
	ClientID fapi.ClientID
}

// PolledBackchannelAuthentication is what a successful
// PollBackchannelAuthentication returns.
type PolledBackchannelAuthentication struct {
	Status   BackchannelAuthenticationStatus
	ClientID fapi.ClientID

	// Request is NewBackchannelAuthentication.Request and Grant is
	// DecideBackchannelAuthentication.Grant (nil unless Status is
	// Approved), both unmodified.
	Request json.RawMessage
	Grant   json.RawMessage

	Reason string
}

// BackchannelAuthenticationAlreadyRedeemedError mirrors
// AuthorizationCodeAlreadyRedeemedError exactly: returned when a poll
// observes an already-consumed Approved record — a CIBA auth_req_id
// issues tokens exactly once (CIBA §10.1.1).
type BackchannelAuthenticationAlreadyRedeemedError struct {
	// IssuedAccessTokenKey and IssuedRefreshTokenHash are never set and
	// never read: no method of the store records what a CIBA request
	// issued.
	//
	// Deprecated: leave both zero. They are removed in a later release.
	IssuedAccessTokenKey   string
	IssuedRefreshTokenHash *[32]byte
}

func (e *BackchannelAuthenticationAlreadyRedeemedError) Error() string {
	return "storage: backchannel authentication request already redeemed"
}

// BackchannelAuthenticationExpiredError is returned by
// PollBackchannelAuthentication once the record's own ExpiresAt has
// passed, regardless of its decision status.
type BackchannelAuthenticationExpiredError struct{}

func (e *BackchannelAuthenticationExpiredError) Error() string {
	return "storage: backchannel authentication request has expired"
}

// BackchannelAuthenticationSlowDownError is returned by
// PollBackchannelAuthentication when called again before the record's
// own PollInterval has elapsed since the previous poll.
type BackchannelAuthenticationSlowDownError struct{}

func (e *BackchannelAuthenticationSlowDownError) Error() string {
	return "storage: polled again before the minimum interval elapsed"
}

// ErrBackchannelAuthenticationAlreadyDecided is the error
// BackchannelAuthenticationStore.DecideBackchannelAuthentication wraps
// (fmt.Errorf("...: %w", storage.ErrBackchannelAuthenticationAlreadyDecided))
// when the request already has a decision recorded, and for nothing
// else: not for an unknown handle, and never for an outage. The server
// tells the two apart with errors.Is: when
// server.Server.DenyBackchannelInteractions finds a listed request
// already decided this way, it takes the request out of its user's
// inbox (an entry left behind by a removal that failed) and passes over
// it; any other refusal it reports, and the request stays listed, so a
// store outage reported as a plain error can't empty an inbox of
// requests still awaiting a decision.
//
// Wrapping it is optional. A store that doesn't keeps working: a
// second decision is still refused, but DenyBackchannelInteractions
// reports such a stale entry as a failure, and it stays listed until
// its request expires. storagetest.TestBackchannelAuthenticationStoreContract
// checks a store that wraps it wraps it only for an already-decided
// request.
var ErrBackchannelAuthenticationAlreadyDecided = errors.New("storage: backchannel authentication request already decided")

// ErrBackchannelAuthenticationNotFound is the error
// BackchannelAuthenticationStore.LookupBackchannelAuthentication, and
// DecideBackchannelAuthentication, wrap
// (fmt.Errorf("...: %w", storage.ErrBackchannelAuthenticationNotFound))
// when the store holds no request under the handle: one never stored,
// or one gone since, expired and purged say. Never for an outage, and
// never for a request that is stored, decided or not. The server tells
// it apart with errors.Is: server.Server.ListBackchannelInteractions
// leaves out an inbox entry whose request the store says is gone, and
// server.Server.DenyBackchannelInteractions passes over such a request
// and takes its entry out of the inbox; any other refusal they report,
// so an entry the store can't answer for isn't hidden from the
// operator.
//
// Wrapping it is optional. A store that doesn't keeps working: an
// unknown handle is still refused, but ListBackchannelInteractions
// reports an entry whose request is gone as one it couldn't read, until
// the entry expires. storagetest.TestBackchannelAuthenticationStoreContract checks
// a store that wraps it wraps it only for an unknown handle.
var ErrBackchannelAuthenticationNotFound = errors.New("storage: backchannel authentication request not found")

// BackchannelAuthenticationStore persists CIBA backchannel
// authentication requests: creation, the out-of-band decision, and
// client polling for that decision.
type BackchannelAuthenticationStore interface {
	// CreateBackchannelAuthentication persists record, pending, until at
	// least its ExpiresAt, findable both by its AuthReqIDHash (for
	// PollBackchannelAuthentication) and its HandleHash (for
	// LookupBackchannelAuthentication and
	// DecideBackchannelAuthentication). An error fails the
	// backchannel authentication request.
	CreateBackchannelAuthentication(ctx context.Context, record NewBackchannelAuthentication) error

	// LookupBackchannelAuthentication returns the pending request
	// identified by lookup.HandleHash's own ClientID and Request, without
	// consuming or deciding it — unlike DecideBackchannelAuthentication,
	// this may be called any number of times. It exists so a caller can
	// validate a decision (e.g. that a narrowed authorization_details
	// grant is an acceptable subset of what was requested) against the
	// original request before calling DecideBackchannelAuthentication to
	// record it. Returns an error if HandleHash is unknown, which should
	// wrap ErrBackchannelAuthenticationNotFound (optional; see its doc
	// comment).
	LookupBackchannelAuthentication(ctx context.Context, lookup LookupBackchannelAuthentication) (LookedUpBackchannelAuthentication, error)

	// DecideBackchannelAuthentication atomically records the terminal
	// outcome of a pending request identified by decision.HandleHash,
	// returning DecidedBackchannelAuthentication (see its own doc
	// comment). A second call for the same HandleHash must fail —
	// exactly one decision may ever be recorded, the same way
	// CompleteAuthorization's interaction handle is single-use — and
	// should wrap ErrBackchannelAuthenticationAlreadyDecided (optional;
	// see its doc comment). An unknown HandleHash fails too, and should
	// wrap ErrBackchannelAuthenticationNotFound (optional). For a
	// request whose DeliveryMode is "ping", recording the decision also
	// exempts the client's next PollBackchannelAuthentication from the
	// PollInterval check: the ping notification is its signal to fetch
	// the tokens at once (CIBA Core §10.2), so that poll must not get
	// slow_down.
	DecideBackchannelAuthentication(ctx context.Context, decision DecideBackchannelAuthentication) (DecidedBackchannelAuthentication, error)

	// PollBackchannelAuthentication atomically:
	//   - returns *BackchannelAuthenticationExpiredError once ExpiresAt
	//     has passed, regardless of decision status;
	//   - returns *BackchannelAuthenticationSlowDownError if called again
	//     before PollInterval has elapsed since the previous poll for
	//     this AuthReqIDHash (the interval is tracked internally — the
	//     caller supplies no interval of its own, only Now, so the
	//     check-and-record-last-poll-time step stays atomic rather than
	//     a check-then-act race), except the first poll after a ping
	//     request's decision (see DecideBackchannelAuthentication);
	//   - returns Status Pending, unconsumed, on every poll before a
	//     decision has been recorded;
	//   - returns Status Denied or AuthenticationFailed, unconsumed and
	//     freely repeatable, once DecideBackchannelAuthentication has
	//     recorded one — mirroring RedeemRefreshToken's reusable
	//     contract, not RedeemAuthorizationCode's single-use one;
	//   - on the first poll to observe Status Approved, atomically marks
	//     the record redeemed and returns it; every subsequent poll for
	//     the same AuthReqIDHash returns
	//     *BackchannelAuthenticationAlreadyRedeemedError — an approved
	//     auth_req_id issues tokens exactly once (CIBA §10.1.1), the same
	//     single-use guarantee RedeemAuthorizationCode has.
	// It returns a plain error if AuthReqIDHash is unknown, and, before
	// any of the above, a plain error that leaves the record unchanged
	// if poll.ClientID is set and the record belongs to another client
	// (see PollBackchannelAuthentication.ClientID).
	//
	// An approval is spent by the poll that observes it, before tokens
	// are issued: a failure after that (the client's registration no
	// longer allows the grant, or token issuance fails) leaves it spent,
	// as a failed exchange spends an authorization code. The client
	// starts a new request. A poll from another client instance, or
	// with a DPoP key other than the one the request is bound to, never
	// observes it, though the store compares nothing but digests: the
	// server polls under a digest of the presenting instance and key
	// (see NewBackchannelAuthentication.AuthReqIDHash), and only for an
	// auth_req_id of the form it issues, so such a poll finds no record.
	PollBackchannelAuthentication(ctx context.Context, poll PollBackchannelAuthentication) (PolledBackchannelAuthentication, error)
}
