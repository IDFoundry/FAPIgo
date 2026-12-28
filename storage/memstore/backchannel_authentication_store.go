package memstore

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// backchannelRecord is one pending or decided CIBA backchannel
// authentication request, shared (by pointer) between
// BackchannelAuthenticationStore's two lookup maps.
type backchannelRecord struct {
	clientID                fapi.ClientID
	request                 json.RawMessage
	deliveryMode            string
	clientNotificationToken fapi.Secret
	authReqID               string
	pollInterval            time.Duration
	expiresAt               time.Time

	status storage.BackchannelAuthenticationStatus
	grant  json.RawMessage
	reason string

	redeemed     bool
	polledBefore bool
	lastPolledAt time.Time
}

// BackchannelAuthenticationStore is an in-memory
// storage.BackchannelAuthenticationStore. See the package doc comment
// for why this is development/testing only.
type BackchannelAuthenticationStore struct {
	mu              sync.Mutex
	byAuthReqIDHash map[[32]byte]*backchannelRecord
	byHandleHash    map[[32]byte]*backchannelRecord
}

// NewBackchannelAuthenticationStore builds an empty
// BackchannelAuthenticationStore.
func NewBackchannelAuthenticationStore() *BackchannelAuthenticationStore {
	return &BackchannelAuthenticationStore{
		byAuthReqIDHash: make(map[[32]byte]*backchannelRecord),
		byHandleHash:    make(map[[32]byte]*backchannelRecord),
	}
}

// CreateBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore.
func (s *BackchannelAuthenticationStore) CreateBackchannelAuthentication(_ context.Context, record storage.NewBackchannelAuthentication) error {
	rec := &backchannelRecord{
		clientID:                record.ClientID,
		request:                 cloneRawMessage(record.Request),
		deliveryMode:            record.DeliveryMode,
		clientNotificationToken: record.ClientNotificationToken,
		authReqID:               record.AuthReqID,
		pollInterval:            record.PollInterval,
		expiresAt:               record.ExpiresAt,
		status:                  storage.BackchannelAuthenticationPending,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byAuthReqIDHash[record.AuthReqIDHash] = rec
	s.byHandleHash[record.HandleHash] = rec
	return nil
}

// LookupBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore.
func (s *BackchannelAuthenticationStore) LookupBackchannelAuthentication(_ context.Context, lookup storage.LookupBackchannelAuthentication) (storage.LookedUpBackchannelAuthentication, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byHandleHash[lookup.HandleHash]
	if !ok {
		return storage.LookedUpBackchannelAuthentication{}, fmt.Errorf("memstore: look up backchannel authentication: %w", storage.ErrBackchannelAuthenticationNotFound)
	}
	return storage.LookedUpBackchannelAuthentication{
		ClientID: rec.clientID,
		Request:  cloneRawMessage(rec.request),
	}, nil
}

// DecideBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore.
func (s *BackchannelAuthenticationStore) DecideBackchannelAuthentication(_ context.Context, decision storage.DecideBackchannelAuthentication) (storage.DecidedBackchannelAuthentication, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byHandleHash[decision.HandleHash]
	if !ok {
		return storage.DecidedBackchannelAuthentication{}, fmt.Errorf("memstore: decide backchannel authentication: %w", storage.ErrBackchannelAuthenticationNotFound)
	}
	if rec.status != storage.BackchannelAuthenticationPending {
		return storage.DecidedBackchannelAuthentication{}, fmt.Errorf("memstore: decide backchannel authentication: %w", storage.ErrBackchannelAuthenticationAlreadyDecided)
	}
	rec.status = decision.Status
	rec.grant = cloneRawMessage(decision.Grant)
	rec.reason = decision.Reason
	if rec.deliveryMode == "ping" {
		// CIBA Core 1.0 §10.2: ping delivery's whole point is letting the
		// client skip the usual PollInterval wait once notified — the
		// notification itself is the "go ahead", not another metered
		// poll attempt. Resetting polledBefore exempts exactly the next
		// PollBackchannelAuthentication call from the interval check
		// below, the same as a genuinely first poll — confirmed
		// necessary live against the OIDF suite's own
		// fapi-ciba-id1-ping-* modules, which call the token endpoint
		// immediately on receiving the ping and require success, not
		// slow_down.
		rec.polledBefore = false
	}
	return storage.DecidedBackchannelAuthentication{
		ClientID:                rec.clientID,
		DeliveryMode:            rec.deliveryMode,
		ClientNotificationToken: rec.clientNotificationToken,
		AuthReqID:               rec.authReqID,
	}, nil
}

// PollBackchannelAuthentication implements
// storage.BackchannelAuthenticationStore.
func (s *BackchannelAuthenticationStore) PollBackchannelAuthentication(_ context.Context, poll storage.PollBackchannelAuthentication) (storage.PolledBackchannelAuthentication, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byAuthReqIDHash[poll.AuthReqIDHash]
	if !ok {
		return storage.PolledBackchannelAuthentication{}, fmt.Errorf("memstore: no such auth_req_id")
	}
	if poll.ClientID != "" && poll.ClientID != rec.clientID {
		return storage.PolledBackchannelAuthentication{}, fmt.Errorf("memstore: auth_req_id belongs to another client")
	}
	if rec.redeemed {
		return storage.PolledBackchannelAuthentication{}, &storage.BackchannelAuthenticationAlreadyRedeemedError{}
	}
	if !poll.Now.Before(rec.expiresAt) {
		return storage.PolledBackchannelAuthentication{}, &storage.BackchannelAuthenticationExpiredError{}
	}
	if rec.polledBefore && poll.Now.Sub(rec.lastPolledAt) < rec.pollInterval {
		rec.lastPolledAt = poll.Now
		return storage.PolledBackchannelAuthentication{}, &storage.BackchannelAuthenticationSlowDownError{}
	}
	rec.polledBefore = true
	rec.lastPolledAt = poll.Now

	if rec.status == storage.BackchannelAuthenticationApproved {
		rec.redeemed = true
	}
	return storage.PolledBackchannelAuthentication{
		Status:   rec.status,
		ClientID: rec.clientID,
		Request:  cloneRawMessage(rec.request),
		Grant:    cloneRawMessage(rec.grant),
		Reason:   rec.reason,
	}, nil
}
