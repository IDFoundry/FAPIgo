package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestLookupBackchannelInteractionOnAnotherInstance covers the reason to
// look an interaction up: a request begun on one instance, shown on
// another that shares the backchannel store.
func TestLookupBackchannelInteractionOnAnotherInstance(t *testing.T) {
	store := memstore.NewBackchannelAuthenticationStore()
	began := newHarnessWithBackchannelStore(t, store)
	other := newHarnessWithBackchannelStore(t, store)

	params := standardBackchannelParams(t)
	params["binding_message"] = jsonRaw(t, "W4SCT")
	required := beginBackchannel(t, began, params)

	got, err := other.server.LookupBackchannelInteraction(context.Background(), required.Handle)
	if err != nil {
		t.Fatalf("LookupBackchannelInteraction: %v", err)
	}
	if !reflect.DeepEqual(got, required.Interaction) {
		t.Errorf("looked up %+v, want what BeginBackchannelAuthentication returned, %+v", got, required.Interaction)
	}
}

func TestLookupBackchannelInteractionUnknownHandle(t *testing.T) {
	h, _ := newHarnessWithBackchannel(t)
	handle, err := server.ParseBackchannelAuthenticationHandle("unknown-handle-value-that-is-long-enough-000000")
	if err != nil {
		t.Skipf("handle format: %v", err)
	}
	_, err = h.server.LookupBackchannelInteraction(context.Background(), handle)
	var serverErr *server.Error
	if !errors.As(err, &serverErr) || serverErr.Code() != server.ErrorInvalidRequest {
		t.Errorf("LookupBackchannelInteraction(unknown) = %v, want invalid_request", err)
	}
}

func TestLookupBackchannelInteractionWithoutCIBA(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	if _, err := h.server.LookupBackchannelInteraction(context.Background(), server.BackchannelAuthenticationHandle{}); err == nil {
		t.Error("LookupBackchannelInteraction without CIBA configured = nil error, want error")
	}
}

// corruptLookupStore returns a stored request that doesn't decode.
type corruptLookupStore struct {
	*memstore.BackchannelAuthenticationStore
}

func (s corruptLookupStore) LookupBackchannelAuthentication(ctx context.Context, lookup storage.LookupBackchannelAuthentication) (storage.LookedUpBackchannelAuthentication, error) {
	rec, err := s.BackchannelAuthenticationStore.LookupBackchannelAuthentication(ctx, lookup)
	rec.Request = json.RawMessage(`"not a request record"`)
	return rec, err
}

func TestLookupBackchannelInteractionServerErrors(t *testing.T) {
	store := memstore.NewBackchannelAuthenticationStore()
	required := beginBackchannel(t, newHarnessWithBackchannelStore(t, store), standardBackchannelParams(t))

	for name, tc := range map[string]struct {
		h    harness
		want server.ErrorCode
	}{
		"client no longer registered": {newHarnessWithBackchannelOptions(t, store, nil, func(d *server.Dependencies) {
			d.Clients = &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{}}
		}), server.ErrorUnauthorizedClient},
		"client store unavailable": {newHarnessWithBackchannelOptions(t, store, nil, func(d *server.Dependencies) {
			d.Clients = &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{}, err: fmt.Errorf("db: %w", storage.ErrStoreUnavailable)}
		}), server.ErrorServerError},
		"stored request unreadable":     {newHarnessWithBackchannelStore(t, corruptLookupStore{store}), server.ErrorServerError},
		"backchannel store unavailable": {newHarnessWithBackchannelStore(t, unavailableLookupStore{store}), server.ErrorServerError},
	} {
		_, err := tc.h.server.LookupBackchannelInteraction(context.Background(), required.Handle)
		var serverErr *server.Error
		if !errors.As(err, &serverErr) || serverErr.Code() != tc.want {
			t.Errorf("%s: LookupBackchannelInteraction = %v, want %s", name, err, tc.want)
		}
	}
}

// unavailableLookupStore's lookups fail as an outage.
type unavailableLookupStore struct {
	*memstore.BackchannelAuthenticationStore
}

func (unavailableLookupStore) LookupBackchannelAuthentication(context.Context, storage.LookupBackchannelAuthentication) (storage.LookedUpBackchannelAuthentication, error) {
	return storage.LookedUpBackchannelAuthentication{}, fmt.Errorf("db: %w", storage.ErrStoreUnavailable)
}

// fixedRecordStore returns record as every looked-up request.
type fixedRecordStore struct {
	*memstore.BackchannelAuthenticationStore
	record json.RawMessage
}

func (s fixedRecordStore) LookupBackchannelAuthentication(ctx context.Context, lookup storage.LookupBackchannelAuthentication) (storage.LookedUpBackchannelAuthentication, error) {
	rec, err := s.BackchannelAuthenticationStore.LookupBackchannelAuthentication(ctx, lookup)
	rec.Request = s.record
	return rec, err
}

// TestLookupBackchannelInteractionUnreadableExtension covers a stored
// extension value this server's registry no longer accepts.
func TestLookupBackchannelInteractionUnreadableExtension(t *testing.T) {
	store := memstore.NewBackchannelAuthenticationStore()
	required := beginBackchannel(t, newHarnessWithBackchannelStore(t, store), standardBackchannelParams(t))

	registry, err := extension.NewRegistry(extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_state", Cardinality: extension.Single, AllowedSources: extension.SourceRequestObject, MaxBytes: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := json.RawMessage(`{"v":1,"iss":"` + testIssuer + `","parameters":{"scope":"openid","login_hint":"user-1","x_state":"far longer than eight bytes"}}`)
	h := newHarnessWithBackchannelConfig(t, fixedRecordStore{store, record}, func(c *server.Config) { c.Extensions = registry })
	_, err = h.server.LookupBackchannelInteraction(context.Background(), required.Handle)
	var serverErr *server.Error
	if !errors.As(err, &serverErr) || serverErr.Code() != server.ErrorServerError {
		t.Errorf("LookupBackchannelInteraction = %v, want server_error", err)
	}
}

// TestBackchannelCallsWithoutCIBA: with CIBA not configured,
// CompleteBackchannelAuthentication and ExchangeBackchannelAuthentication
// return an error instead of panicking on the absent store; a CIBA
// token request is unsupported_grant_type (RFC 6749 §5.2).
func TestBackchannelCallsWithoutCIBA(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	ctx := context.Background()
	var serverErr *server.Error
	if err := h.server.CompleteBackchannelAuthentication(ctx, server.CompleteBackchannelAuthenticationRequest{}); !errors.As(err, &serverErr) {
		t.Errorf("CompleteBackchannelAuthentication without CIBA = %v, want a *server.Error", err)
	}
	_, err := h.server.ExchangeBackchannelAuthentication(ctx, server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", "anything"),
		}},
	})
	if !errors.As(err, &serverErr) || serverErr.Code() != server.ErrorUnsupportedGrantType {
		t.Errorf("ExchangeBackchannelAuthentication without CIBA = %v, want unsupported_grant_type", err)
	}
}
