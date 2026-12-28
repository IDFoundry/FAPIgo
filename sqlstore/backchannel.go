package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// BackchannelAuthenticationStore is a
// storage.BackchannelAuthenticationStore: server.Dependencies.Backchannel,
// for CIBA. Each request is one row, keyed by the server's digest of
// its auth_req_id and found by the digest of its handle too; its
// status, poll bookkeeping and expiry are columns, and the request and
// decision sealable blobs.
type BackchannelAuthenticationStore struct{ d *DB }

// Backchannel returns d's storage.BackchannelAuthenticationStore.
func (d *DB) Backchannel() *BackchannelAuthenticationStore { return &BackchannelAuthenticationStore{d} }

// BackchannelExpiredRetention is how long Sweep keeps a CIBA request
// after it expires, so that a client still polling it then is told it
// expired (*storage.BackchannelAuthenticationExpiredError, which the
// server answers with expired_token, CIBA Core §11) rather than that
// its auth_req_id is unknown (invalid_grant). An hour covers a client
// polling well past its request's lifetime, which FAPI-CIBA caps at 60
// minutes, while keeping the table from growing without bound.
const BackchannelExpiredRetention = time.Hour

// backchannelRecordVersion is the version of backchannelRecord's and
// backchannelDecision's JSON.
const backchannelRecordVersion = 1

// backchannelRecord is a request's record column: what the server
// needs back from it. The auth_req_id and client notification token are
// set for ping delivery only, and are secrets the server presents, so
// they're here, where a Sealer seals them, rather than in columns.
type backchannelRecord struct {
	Version                 int    `json:"v"`
	Request                 []byte `json:"request,omitempty"`
	AuthReqID               string `json:"auth_req_id,omitempty"`
	ClientNotificationToken string `json:"client_notification_token,omitempty"`
}

// backchannelDecision is a request's decision column: empty but for its
// version while the request is pending.
type backchannelDecision struct {
	Version int    `json:"v"`
	Grant   []byte `json:"grant,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

var (
	// errBackchannelOtherClient is PollBackchannelAuthentication's
	// answer for another client's auth_req_id.
	errBackchannelOtherClient = errors.New("sqlstore: poll backchannel authentication: auth_req_id belongs to another client")

	// errBackchannelDecided is DecideBackchannelAuthentication's answer
	// for a request already decided, wrapping
	// storage.ErrBackchannelAuthenticationAlreadyDecided so the server
	// can tell it from an outage.
	errBackchannelDecided = fmt.Errorf("sqlstore: decide backchannel authentication: %w", storage.ErrBackchannelAuthenticationAlreadyDecided)

	// errRefused rolls back a transaction whose outcome is a refusal
	// that leaves the row as it was.
	errRefused = errors.New("sqlstore: refused")
)

// opCreateBackchannel names CreateBackchannelAuthentication in its
// errors.
const opCreateBackchannel = "create backchannel authentication"

// opLookUpBackchannel and opDecideBackchannel name
// LookupBackchannelAuthentication and DecideBackchannelAuthentication
// in their errors.
const (
	opLookUpBackchannel = "look up backchannel authentication"
	opDecideBackchannel = "decide backchannel authentication"
)

// CreateBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore, storing the request pending,
// for Sweep to delete BackchannelExpiredRetention after it expires.
func (s *BackchannelAuthenticationStore) CreateBackchannelAuthentication(ctx context.Context, record storage.NewBackchannelAuthentication) error {
	if !validTextKey(string(record.ClientID)) {
		return errors.New("sqlstore: create backchannel authentication: client_id isn't valid UTF-8 without NUL")
	}
	if record.DeliveryMode != "poll" && record.DeliveryMode != "ping" {
		return fmt.Errorf("sqlstore: create backchannel authentication: delivery mode %q isn't poll or ping", record.DeliveryMode)
	}
	plainRecord, err := json.Marshal(backchannelRecord{
		Version: backchannelRecordVersion, Request: record.Request,
		AuthReqID: record.AuthReqID, ClientNotificationToken: record.ClientNotificationToken.Reveal(),
	})
	if err != nil {
		return fmt.Errorf("sqlstore: create backchannel authentication: %w", err)
	}
	plainDecision, err := json.Marshal(backchannelDecision{Version: backchannelRecordVersion})
	if err != nil {
		return fmt.Errorf("sqlstore: create backchannel authentication: %w", err)
	}
	expires, sweepAfter := nanos(record.ExpiresAt), nanos(record.ExpiresAt.Add(BackchannelExpiredRetention))
	key, clientID := string(record.AuthReqIDHash[:]), string(record.ClientID)
	bound := backchannelBound{record.HandleHash[:], record.DeliveryMode, int64(record.PollInterval), expires}
	sealedRecord, err := s.d.seal(ctx, bound.ref(recordColumn, key, clientID), plainRecord)
	if err != nil {
		return unavailable(opCreateBackchannel, err)
	}
	sealedDecision, err := s.d.seal(ctx, bound.ref(decisionColumn, key, clientID), plainDecision)
	if err != nil {
		return unavailable(opCreateBackchannel, err)
	}
	err = s.d.writeOne(ctx, func(q querier) error {
		_, err := q.ExecContext(ctx, s.d.q("INSERT INTO {backchannel_authentications} (auth_req_id_hash, handle_hash, client_id, delivery_mode, record, decision, status, poll_interval, expires_at, sweep_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
			record.AuthReqIDHash[:], record.HandleHash[:], clientID, record.DeliveryMode, sealedRecord, sealedDecision,
			int(storage.BackchannelAuthenticationPending), int64(record.PollInterval), expires, sweepAfter)
		return err
	})
	if err != nil {
		return unavailable(opCreateBackchannel, err)
	}
	return nil
}

// LookupBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore: a read, which changes nothing.
func (s *BackchannelAuthenticationStore) LookupBackchannelAuthentication(ctx context.Context, lookup storage.LookupBackchannelAuthentication) (storage.LookedUpBackchannelAuthentication, error) {
	handleHash := lookup.HandleHash
	var key []byte
	var clientID string
	var stored []byte
	bound := backchannelBound{handleHash: handleHash[:]}
	err := s.d.queryRow(ctx, "SELECT auth_req_id_hash, client_id, record, delivery_mode, poll_interval, expires_at FROM {backchannel_authentications} WHERE handle_hash = ?",
		handleHash[:]).Scan(&key, &clientID, &stored, &bound.deliveryMode, &bound.pollInterval, &bound.expires)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return storage.LookedUpBackchannelAuthentication{}, unknownBackchannelHandle(opLookUpBackchannel)
	case err != nil:
		return storage.LookedUpBackchannelAuthentication{}, unavailable(opLookUpBackchannel, err)
	}
	record, err := s.openRecord(ctx, bound.ref(recordColumn, string(key), clientID), stored)
	if err != nil {
		return storage.LookedUpBackchannelAuthentication{}, fmt.Errorf("sqlstore: look up backchannel authentication: %w", err)
	}
	return storage.LookedUpBackchannelAuthentication{ClientID: fapi.ClientID(clientID), Request: rawJSON(record.Request)}, nil
}

// DecideBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore. In one transaction, an UPDATE
// … RETURNING records the status only if the request is still pending —
// of concurrent decisions exactly one finds it so — locking its row,
// clears a ping request's last poll, so its next poll isn't held to the
// interval, and then the decision is written.
func (s *BackchannelAuthenticationStore) DecideBackchannelAuthentication(ctx context.Context, decision storage.DecideBackchannelAuthentication) (storage.DecidedBackchannelAuthentication, error) {
	switch decision.Status {
	case storage.BackchannelAuthenticationApproved, storage.BackchannelAuthenticationDenied, storage.BackchannelAuthenticationAuthenticationFailed:
	default:
		return storage.DecidedBackchannelAuthentication{}, fmt.Errorf("sqlstore: decide backchannel authentication: status %d isn't a decision", decision.Status)
	}
	plainDecision, err := json.Marshal(backchannelDecision{Version: backchannelRecordVersion, Grant: decision.Grant, Reason: decision.Reason})
	if err != nil {
		return storage.DecidedBackchannelAuthentication{}, fmt.Errorf("sqlstore: decide backchannel authentication: %w", err)
	}
	var out storage.DecidedBackchannelAuthentication
	err = s.d.write(ctx, func(q querier) error {
		var key []byte
		var clientID string
		var stored []byte
		bound := backchannelBound{handleHash: decision.HandleHash[:]}
		if err := q.QueryRowContext(ctx, s.d.q("UPDATE {backchannel_authentications} SET status = ?, last_polled_at = CASE WHEN delivery_mode = ? THEN NULL ELSE last_polled_at END WHERE handle_hash = ? AND status = ? RETURNING auth_req_id_hash, client_id, delivery_mode, record, poll_interval, expires_at"),
			int(decision.Status), "ping", decision.HandleHash[:], int(storage.BackchannelAuthenticationPending)).Scan(&key, &clientID, &bound.deliveryMode, &stored, &bound.pollInterval, &bound.expires); err != nil {
			return err
		}
		sealed, err := s.d.seal(ctx, bound.ref(decisionColumn, string(key), clientID), plainDecision)
		if err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, s.d.q("UPDATE {backchannel_authentications} SET decision = ? WHERE auth_req_id_hash = ?"), sealed, key); err != nil {
			return err
		}
		record, err := s.openRecord(ctx, bound.ref(recordColumn, string(key), clientID), stored)
		if err != nil {
			return err
		}
		out = storage.DecidedBackchannelAuthentication{
			ClientID: fapi.ClientID(clientID), DeliveryMode: bound.deliveryMode,
			ClientNotificationToken: fapi.NewSecret(record.ClientNotificationToken), AuthReqID: record.AuthReqID,
		}
		return nil
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return storage.DecidedBackchannelAuthentication{}, s.whyUndecided(ctx, decision.HandleHash)
	case err != nil:
		return storage.DecidedBackchannelAuthentication{}, unavailable(opDecideBackchannel, err)
	}
	return out, nil
}

// unknownBackchannelHandle is op's error for a handle the store holds no
// request under: ErrNotFound, also wrapping
// storage.ErrBackchannelAuthenticationNotFound so the server can tell a
// request that is gone from any other refusal.
func unknownBackchannelHandle(op string) error {
	return fmt.Errorf("sqlstore: %s: %w (%w)", op, notFound("handle"), storage.ErrBackchannelAuthenticationNotFound)
}

// whyUndecided is DecideBackchannelAuthentication's error for a handle
// its UPDATE didn't decide: unknown, or already decided.
func (s *BackchannelAuthenticationStore) whyUndecided(ctx context.Context, handleHash [32]byte) error {
	var n int
	if err := s.d.queryRow(ctx, "SELECT COUNT(*) FROM {backchannel_authentications} WHERE handle_hash = ?", handleHash[:]).Scan(&n); err != nil {
		return unavailable(opDecideBackchannel, err)
	}
	if n == 0 {
		return unknownBackchannelHandle(opDecideBackchannel)
	}
	return errBackchannelDecided
}

// polledRow is a request's row as PollBackchannelAuthentication locks
// it.
type polledRow struct {
	clientID         string
	handleHash       []byte
	deliveryMode     string
	record, decision []byte
	status, redeemed int
	interval         int64
	lastPolled       sql.NullInt64
	expires          int64
}

// refusal is the error a poll gets, leaving the row unchanged, before
// anything else is checked: another client's request, an approval
// already spent, or an expired request.
func (r polledRow) refusal(poll storage.PollBackchannelAuthentication) error {
	switch {
	case poll.ClientID != "" && string(poll.ClientID) != r.clientID:
		return errBackchannelOtherClient
	case r.redeemed != 0:
		return &storage.BackchannelAuthenticationAlreadyRedeemedError{}
	case !poll.Now.Before(timeOf(r.expires)):
		return &storage.BackchannelAuthenticationExpiredError{}
	}
	return nil
}

// tooSoon reports whether a poll at now comes before the interval since
// the last counted poll has elapsed.
func (r polledRow) tooSoon(now time.Time) bool {
	return r.lastPolled.Valid && now.Sub(timeOf(r.lastPolled.Int64)) < time.Duration(r.interval)
}

// PollBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore. In one transaction, a SELECT
// … FOR UPDATE (pollLockQuery) locks the row and reads it; then the
// poll is checked (another client's, already redeemed and expired
// requests are refused, the row left as it was), recorded — a poll
// before the interval has elapsed is too, and gets slow_down — and, if
// the request is approved, marked redeemed. Of concurrent polls of an
// approval, exactly one finds it unredeemed.
func (s *BackchannelAuthenticationStore) PollBackchannelAuthentication(ctx context.Context, poll storage.PollBackchannelAuthentication) (storage.PolledBackchannelAuthentication, error) {
	var out storage.PolledBackchannelAuthentication
	var refusal error
	err := s.d.write(ctx, func(q querier) error {
		var err error
		out, err = s.pollLocked(ctx, q, poll, &refusal)
		return err
	})
	switch {
	case refusal != nil && (err == nil || errors.Is(err, errRefused)):
		return storage.PolledBackchannelAuthentication{}, refusal
	case errors.Is(err, sql.ErrNoRows):
		return storage.PolledBackchannelAuthentication{}, fmt.Errorf("sqlstore: poll backchannel authentication: %w", notFound("auth_req_id"))
	case err != nil:
		return storage.PolledBackchannelAuthentication{}, unavailable("poll backchannel authentication", err)
	}
	return out, nil
}

// pollRead is the SELECT of a polled request's row, which
// pollLockQuery locks.
const pollRead = "SELECT client_id, handle_hash, delivery_mode, record, decision, status, redeemed, poll_interval, last_polled_at, expires_at FROM {backchannel_authentications} WHERE auth_req_id_hash = ?"

// pollLockQuery is the statement that reads a polled request's row and
// locks it until the poll's transaction ends: on PostgreSQL a SELECT …
// FOR UPDATE, which, like an UPDATE, waits for a concurrent poll's
// transaction and then reads the row as that one committed it (write's
// transactions are READ COMMITTED), but writes no new row version; on
// SQLite the plain SELECT, write's BEGIN IMMEDIATE already holding the
// database's write lock.
func (s *BackchannelAuthenticationStore) pollLockQuery() string {
	if s.d.dialect == Postgres {
		return pollRead + " FOR UPDATE"
	}
	return pollRead
}

// pollLocked is PollBackchannelAuthentication's transaction on q,
// setting *refusal to the poll's refusal, if any. A refusal that leaves
// the row as it was comes with errRefused, which rolls the transaction
// back; slow_down comes with a nil error, so its poll is recorded.
func (s *BackchannelAuthenticationStore) pollLocked(ctx context.Context, q querier, poll storage.PollBackchannelAuthentication, refusal *error) (storage.PolledBackchannelAuthentication, error) {
	var r polledRow
	if err := q.QueryRowContext(ctx, s.d.q(s.pollLockQuery()),
		poll.AuthReqIDHash[:]).Scan(&r.clientID, &r.handleHash, &r.deliveryMode, &r.record, &r.decision, &r.status, &r.redeemed, &r.interval, &r.lastPolled, &r.expires); err != nil {
		return storage.PolledBackchannelAuthentication{}, err
	}
	if *refusal = r.refusal(poll); *refusal != nil {
		return storage.PolledBackchannelAuthentication{}, errRefused
	}
	redeemed := 0
	if r.tooSoon(poll.Now) {
		*refusal = &storage.BackchannelAuthenticationSlowDownError{}
	} else if r.status == int(storage.BackchannelAuthenticationApproved) {
		redeemed = 1
	}
	if _, err := q.ExecContext(ctx, s.d.q("UPDATE {backchannel_authentications} SET last_polled_at = ?, redeemed = ? WHERE auth_req_id_hash = ?"),
		nanos(poll.Now), redeemed, poll.AuthReqIDHash[:]); err != nil || *refusal != nil {
		return storage.PolledBackchannelAuthentication{}, err
	}
	return s.polled(ctx, string(poll.AuthReqIDHash[:]), r)
}

// polled is what a poll of r, keyed by key, returns.
func (s *BackchannelAuthenticationStore) polled(ctx context.Context, key string, r polledRow) (storage.PolledBackchannelAuthentication, error) {
	bound := backchannelBound{r.handleHash, r.deliveryMode, r.interval, r.expires}
	record, err := s.openRecord(ctx, bound.ref(recordColumn, key, r.clientID), r.record)
	if err != nil {
		return storage.PolledBackchannelAuthentication{}, err
	}
	plain, err := s.d.open(ctx, bound.ref(decisionColumn, key, r.clientID), r.decision)
	if err != nil {
		return storage.PolledBackchannelAuthentication{}, err
	}
	var decision backchannelDecision
	if err := decodeRecord(plain, &decision, &decision.Version, backchannelRecordVersion); err != nil {
		return storage.PolledBackchannelAuthentication{}, err
	}
	return storage.PolledBackchannelAuthentication{
		Status: storage.BackchannelAuthenticationStatus(r.status), ClientID: fapi.ClientID(r.clientID), //nolint:gosec // a status this store wrote
		Request: rawJSON(record.Request), Grant: rawJSON(decision.Grant), Reason: decision.Reason,
	}, nil
}

// backchannelBound is what a request's sealed blobs are bound to
// besides their row's key and client: its row's handle_hash,
// delivery_mode, poll_interval and expires_at columns, which never
// change once it's created.
type backchannelBound struct {
	handleHash   []byte
	deliveryMode string
	pollInterval int64
	expires      int64
}

// ref names the column of the request keyed by key, client clientID's,
// that b binds.
func (b backchannelBound) ref(column, key, clientID string) blobRef {
	return blobRef{backchannelTable, column, key, clientID, b.expires, []string{string(b.handleHash), b.deliveryMode, strconv.FormatInt(b.pollInterval, 10)}}
}

// openRecord opens and decodes stored, the record column ref names.
func (s *BackchannelAuthenticationStore) openRecord(ctx context.Context, ref blobRef, stored []byte) (backchannelRecord, error) {
	plain, err := s.d.open(ctx, ref, stored)
	if err != nil {
		return backchannelRecord{}, err
	}
	var record backchannelRecord
	if err := decodeRecord(plain, &record, &record.Version, backchannelRecordVersion); err != nil {
		return backchannelRecord{}, err
	}
	return record, nil
}

// Capabilities implements storage.StoreAssurance — see the package
// documentation.
func (s *BackchannelAuthenticationStore) Capabilities() storage.Capabilities {
	return s.d.sealedCapabilities()
}
