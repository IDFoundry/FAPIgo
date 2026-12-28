package server_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/fedtest"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
)

func TestServerHistoricalKeys(t *testing.T) {
	federationKey := generateKey(t)
	deps := validDependencies()
	deps.Keys = &fakeKeyManager{key: generateKey(t), keyID: "as-kid", federationKey: federationKey}
	srv, err := server.New(federationConfiguredConfig(t), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	retired := generateKey(t)
	now := time.Now()
	token, err := srv.HistoricalKeys(context.Background(), []federation.HistoricalKeyParams{{
		KeyID: "retired-fed-kid", Algorithm: fapi.ES256, PublicKey: &retired.PublicKey, ExpiresAt: now.Add(-time.Hour),
		Revoked: &federation.KeyRevocation{RevokedAt: now.Add(-time.Minute), Reason: federation.KeyRevocationReasonSuperseded},
	}})
	if err != nil {
		t.Fatalf("HistoricalKeys: %v", err)
	}

	// Read as a signed JSON object, not with the code that wrote it: a
	// jwk-set+jwt from this server, signed with its federation key, no
	// later than now, listing the one retired key with its revocation.
	resp := fedtest.Verified(t, token, &federationKey.PublicKey, fapi.ES256)
	if !jose.TypeIs(resp.Header.Type, fedtest.HistoricalKeysType) {
		t.Errorf("typ = %q, want %s", resp.Header.Type, fedtest.HistoricalKeysType)
	}
	if resp.Header.KeyID != "fed-as-kid" {
		t.Errorf("kid = %q, want the federation signing key's", resp.Header.KeyID)
	}
	if iss := resp.String(t, "iss"); iss != testIssuer {
		t.Errorf("iss = %q, want %q", iss, testIssuer)
	}
	if iat := resp.Time(t, "iat"); iat.After(time.Now().Add(time.Minute)) {
		t.Errorf("iat = %v, want it no later than now", iat)
	}
	var listed []struct {
		KeyID   string          `json:"kid"`
		Revoked json.RawMessage `json:"revoked"`
	}
	resp.Decode(t, "keys", &listed)
	if len(listed) != 1 || listed[0].KeyID != "retired-fed-kid" || listed[0].Revoked == nil {
		t.Errorf("keys = %+v", listed)
	}
}

func TestServerHistoricalKeysRequiresFederationConfig(t *testing.T) {
	srv, err := server.New(validConfig(t), validDependencies())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := srv.HistoricalKeys(context.Background(), nil); err == nil {
		t.Fatalf("HistoricalKeys(federation not configured) = nil error, want error")
	}
}

// TestServerHistoricalKeysRefusesPublishedFederationKeys covers both
// keys a rotating key manager still publishes in the Entity
// Configuration's jwks: neither is historical yet.
func TestServerHistoricalKeysRefusesPublishedFederationKeys(t *testing.T) {
	outgoing, newest := generateKey(t), generateKey(t)
	deps := validDependencies()
	deps.Keys = &rotatingKeyManager{
		outgoing: &fakeKeyManager{key: generateKey(t), keyID: "old", federationKey: outgoing},
		newest:   &fakeKeyManager{key: generateKey(t), keyID: "new", federationKey: newest},
	}
	srv, err := server.New(federationConfiguredConfig(t), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for name, k := range map[string]federation.HistoricalKeyParams{
		"outgoing": {KeyID: "renamed-old", Algorithm: fapi.ES256, PublicKey: &outgoing.PublicKey, ExpiresAt: time.Now()},
		"newest":   {KeyID: "renamed-new", Algorithm: fapi.ES256, PublicKey: &newest.PublicKey, ExpiresAt: time.Now()},
	} {
		if _, err := srv.HistoricalKeys(context.Background(), []federation.HistoricalKeyParams{k}); err == nil || !strings.Contains(err.Error(), "kid \"renamed-") {
			t.Errorf("HistoricalKeys(%s federation key) = %v, want refused", name, err)
		}
	}
}
