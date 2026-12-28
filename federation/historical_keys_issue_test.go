package federation_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

func validHistoricalKeysIssueConfig() federation.HistoricalKeysIssueConfig {
	return federation.HistoricalKeysIssueConfig{EntityID: "https://entity.example.org", Algorithm: fapi.ES256}
}

func validHistoricalKeysIssueDeps(t *testing.T) federation.HistoricalKeysIssueDependencies {
	t.Helper()
	return federation.HistoricalKeysIssueDependencies{
		Keys: issuerKeys(t, generateKey(t), fapi.ES256, "current-key"), Clock: federation.SystemClock{},
	}
}

func TestNewHistoricalKeysIssuerRejectsInvalidConfig(t *testing.T) {
	cases := map[string]func(*federation.HistoricalKeysIssueConfig, *federation.HistoricalKeysIssueDependencies){
		"empty entity ID": func(c *federation.HistoricalKeysIssueConfig, _ *federation.HistoricalKeysIssueDependencies) {
			c.EntityID = ""
		},
		"non-https entity ID": func(c *federation.HistoricalKeysIssueConfig, _ *federation.HistoricalKeysIssueDependencies) {
			c.EntityID = "http://entity.example.org"
		},
		"empty additional reason": func(c *federation.HistoricalKeysIssueConfig, _ *federation.HistoricalKeysIssueDependencies) {
			c.AdditionalRevocationReasons = []federation.KeyRevocationReason{""}
		},
		"no algorithm": func(c *federation.HistoricalKeysIssueConfig, _ *federation.HistoricalKeysIssueDependencies) {
			c.Algorithm = 0
		},
		"nil key manager": func(_ *federation.HistoricalKeysIssueConfig, d *federation.HistoricalKeysIssueDependencies) {
			d.Keys = nil
		},
		"nil clock": func(_ *federation.HistoricalKeysIssueConfig, d *federation.HistoricalKeysIssueDependencies) {
			d.Clock = nil
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validHistoricalKeysIssueConfig()
			deps := validHistoricalKeysIssueDeps(t)
			mutate(&cfg, &deps)
			if _, err := federation.NewHistoricalKeysIssuer(cfg, deps); err == nil {
				t.Fatalf("NewHistoricalKeysIssuer(%s) = nil error, want error", name)
			}
		})
	}
}

func TestHistoricalKeysIssuerResponseRejectsInvalidKeys(t *testing.T) {
	currentKey, overlapKey := generateKey(t), generateKey(t)
	// The key manager still publishes overlapKey alongside its signing
	// key, as during a rotation's overlap window.
	deps := federation.HistoricalKeysIssueDependencies{
		Keys: issuerKeys(t, currentKey, fapi.ES256, "current-key",
			keys.PublicKeyInfo{KeyID: "overlap-key", PublicKey: &overlapKey.PublicKey}),
		Clock: federation.SystemClock{},
	}
	issuer, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{
		EntityID:                    "https://entity.example.org",
		Algorithm:                   fapi.ES256,
		AdditionalRevocationReasons: []federation.KeyRevocationReason{"ceremony-aborted"},
	}, deps)
	if err != nil {
		t.Fatalf("NewHistoricalKeysIssuer: %v", err)
	}

	retired := generateKey(t)
	now := time.Now()
	valid := func() federation.HistoricalKeyParams {
		return federation.HistoricalKeyParams{
			KeyID: "old-key", Algorithm: fapi.ES256, PublicKey: &retired.PublicKey,
			IssuedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		}
	}
	if _, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{valid()}); err != nil {
		t.Fatalf("Response(valid) = %v", err)
	}
	federationReason := valid()
	federationReason.Revoked = &federation.KeyRevocation{RevokedAt: now, Reason: "ceremony-aborted"}
	if _, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{federationReason}); err != nil {
		t.Fatalf("Response(additional revocation reason) = %v", err)
	}

	cases := map[string]func(*federation.HistoricalKeyParams) []federation.HistoricalKeyParams{
		"no kid": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams { k.KeyID = ""; return nil },
		"no public key": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.PublicKey = nil
			return nil
		},
		"private key": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.PublicKey = retired
			return nil
		},
		"no exp": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.ExpiresAt = time.Time{}
			return nil
		},
		"invalid alg": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams { k.Algorithm = 0; return nil },
		"wrong key type": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.Algorithm = fapi.PS256
			return nil
		},
		"exp before iat": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.ExpiresAt = k.IssuedAt.Add(-time.Second)
			return nil
		},
		"exp before nbf": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.IssuedAt, k.NotBefore = time.Time{}, k.ExpiresAt.Add(time.Second)
			return nil
		},
		"revoked without revoked_at": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.Revoked = &federation.KeyRevocation{Reason: federation.KeyRevocationReasonCompromised}
			return nil
		},
		"unknown revocation reason": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.Revoked = &federation.KeyRevocation{RevokedAt: now, Reason: "Compromised"}
			return nil
		},
		"active signing kid": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.KeyID = "current-key"
			return nil
		},
		"active signing key under another kid": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.PublicKey = currentKey.Public()
			return nil
		},
		"kid still published by the key manager": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.KeyID = "overlap-key"
			return nil
		},
		"key still published by the key manager": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			k.PublicKey = &overlapKey.PublicKey
			return nil
		},
		"duplicate kid": func(k *federation.HistoricalKeyParams) []federation.HistoricalKeyParams {
			other := generateKey(t)
			dup := *k
			dup.PublicKey = &other.PublicKey
			return []federation.HistoricalKeyParams{*k, dup}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			k := valid()
			keys := mutate(&k)
			if keys == nil {
				keys = []federation.HistoricalKeyParams{k}
			}
			if _, err := issuer.Response(context.Background(), keys); err == nil {
				t.Fatalf("Response(%s) = nil error, want error", name)
			}
		})
	}
}

// TestHistoricalKeysIssuerRefusesWhatTheKeyManagerStillPublishes: which
// keys are still active is the key manager's answer at each Response,
// with nothing fixed when the issuer was built. The signing key is
// refused under another kid, and a key the manager publishes during a
// rotation's overlap is refused by kid and by key, each with its own
// reason; a key the manager has stopped publishing is then accepted.
func TestHistoricalKeysIssuerRefusesWhatTheKeyManagerStillPublishes(t *testing.T) {
	currentKey, outgoingKey := generateKey(t), generateKey(t)
	rotating := rotatingKeys{
		scriptedKeys: &scriptedKeys{KeyManager: issuerKeys(t, currentKey, fapi.ES256, "current-key")},
		published: []keys.PublicKeyInfo{
			{KeyID: "current-key", PublicKey: &currentKey.PublicKey},
			{KeyID: "outgoing-key", PublicKey: &outgoingKey.PublicKey},
		},
	}
	deps := federation.HistoricalKeysIssueDependencies{Keys: &rotating, Clock: federation.SystemClock{}}
	issuer, err := federation.NewHistoricalKeysIssuer(validHistoricalKeysIssueConfig(), deps)
	if err != nil {
		t.Fatalf("NewHistoricalKeysIssuer: %v", err)
	}
	retired := func(kid string, pub crypto.PublicKey) []federation.HistoricalKeyParams {
		return []federation.HistoricalKeyParams{{KeyID: kid, Algorithm: fapi.ES256, PublicKey: pub, ExpiresAt: time.Now()}}
	}
	for name, tc := range map[string]struct {
		keys []federation.HistoricalKeyParams
		want string
	}{
		"the signing key under another kid":  {retired("renamed", &currentKey.PublicKey), "active signing key"},
		"the outgoing key's kid":             {retired("outgoing-key", &generateKey(t).PublicKey), "still published in the entity's jwks"},
		"the outgoing key under another kid": {retired("renamed", &outgoingKey.PublicKey), "still published in the entity's jwks"},
	} {
		if _, err := issuer.Response(context.Background(), tc.keys); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Response(%s) = %v, want an error holding %q", name, err, tc.want)
		}
	}

	// The rotation's overlap ends: the same issuer now accepts the key.
	rotating.published = rotating.published[:1]
	if _, err := issuer.Response(context.Background(), retired("outgoing-key", &outgoingKey.PublicKey)); err != nil {
		t.Errorf("Response(the outgoing key, no longer published) = %v, want it accepted", err)
	}
}

// TestHistoricalKeysIssuerRoundTripsThroughFetchHistoricalKeys serves a
// HistoricalKeysIssuer's response with WriteHistoricalKeys from a
// self-anchored entity and fetches it back with
// Resolver.FetchHistoricalKeys, checking every member a key can carry
// survives, and that the retired key still verifies what it signed.
func TestHistoricalKeysIssuerRoundTripsThroughFetchHistoricalKeys(t *testing.T) {
	currentKey := generateKey(t)
	jwks := jwksFor(t, "current-key", currentKey)
	expiredKey := generateKey(t)
	_, compromisedKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	oldStatement, err := jose.Sign(compromisedKey, jose.Header{Algorithm: fapi.EdDSA, KeyID: "compromised-key"}, []byte(`{}`))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}

	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	entityID := ts.URL
	now := time.Now().Truncate(time.Second)

	self, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: entityID, Lifetime: time.Hour, Algorithm: fapi.ES256}, federation.SelfIssueDependencies{
		Keys: issuerKeys(t, currentKey, fapi.ES256, "current-key"), Clock: federation.SystemClock{},
	})
	if err != nil {
		t.Fatalf("NewSelfIssuer: %v", err)
	}
	metadata := map[string]json.RawMessage{
		"federation_entity": json.RawMessage(`{"federation_historical_keys_endpoint":"` + entityID + `/historical-keys"}`),
	}
	ecToken, err := self.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{Metadata: metadata})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}
	mux.HandleFunc(federation.WellKnownPath, func(w http.ResponseWriter, _ *http.Request) {
		federation.WriteEntityStatement(w, ecToken)
	})

	issuer, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{EntityID: entityID, Algorithm: fapi.ES256}, federation.HistoricalKeysIssueDependencies{
		Keys: issuerKeys(t, currentKey, fapi.ES256, "current-key"), Clock: fixedClock{now},
	})
	if err != nil {
		t.Fatalf("NewHistoricalKeysIssuer: %v", err)
	}
	token, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{
		{KeyID: "expired-key", Algorithm: fapi.ES256, PublicKey: &expiredKey.PublicKey, IssuedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour)},
		{
			KeyID: "compromised-key", Algorithm: fapi.EdDSA, PublicKey: compromisedKey.Public(),
			ExpiresAt: now.Add(24 * time.Hour), NotBefore: now.Add(-72 * time.Hour),
			Revoked: &federation.KeyRevocation{RevokedAt: now.Add(-30 * time.Minute), Reason: federation.KeyRevocationReasonCompromised},
		},
	})
	if err != nil {
		t.Fatalf("Response: %v", err)
	}
	mux.HandleFunc("/historical-keys", func(w http.ResponseWriter, _ *http.Request) {
		federation.WriteHistoricalKeys(w, token)
	})

	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: entityID, JWKS: jwks}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcherFor(t, ts), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	resolved, err := resolver.Resolve(context.Background(), entityID)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	var fedEntity struct {
		Endpoint string `json:"federation_historical_keys_endpoint"`
	}
	if err := json.Unmarshal(resolved.Metadata()["federation_entity"], &fedEntity); err != nil {
		t.Fatalf("federation_entity metadata: %v", err)
	}

	claims, err := resolver.FetchHistoricalKeys(context.Background(), federation.HistoricalKeysRequest{Endpoint: fedEntity.Endpoint, EntityID: entityID})
	if err != nil {
		t.Fatalf("FetchHistoricalKeys: %v", err)
	}
	if claims.Issuer != entityID || !claims.IssuedAt.Equal(now) {
		t.Errorf("iss, iat = %q, %v; want %q, %v", claims.Issuer, claims.IssuedAt, entityID, now)
	}
	if len(claims.Keys) != 2 {
		t.Fatalf("len(Keys) = %d, want 2", len(claims.Keys))
	}
	checkExpiredHistoricalKey(t, claims.Keys[0], &expiredKey.PublicKey, now)
	checkCompromisedHistoricalKey(t, claims.Keys[1], oldStatement, now)
}

func checkExpiredHistoricalKey(t *testing.T, got federation.HistoricalKey, pub crypto.PublicKey, now time.Time) {
	t.Helper()
	if got.KeyID != "expired-key" || got.Algorithm != fapi.ES256 || !got.IssuedAt.Equal(now.Add(-48*time.Hour)) ||
		!got.ExpiresAt.Equal(now.Add(-time.Hour)) || got.Revoked != nil || !samePublic(pub, got.PublicKey) {
		t.Errorf("expired key = %+v", got)
	}
}

// checkCompromisedHistoricalKey also checks oldStatement, signed by the
// compromised key before it was retired, still verifies against the
// published entry.
func checkCompromisedHistoricalKey(t *testing.T, got federation.HistoricalKey, oldStatement string, now time.Time) {
	t.Helper()
	if got.KeyID != "compromised-key" || got.Algorithm != fapi.EdDSA || !got.NotBefore.Equal(now.Add(-72*time.Hour)) {
		t.Errorf("compromised key = %+v", got)
	}
	if got.Revoked == nil || got.Revoked.Reason != federation.KeyRevocationReasonCompromised || !got.Revoked.RevokedAt.Equal(now.Add(-30*time.Minute)) {
		t.Errorf("compromised key revoked = %+v", got.Revoked)
	}
	parsed, err := jose.ParseCompact(oldStatement)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := parsed.Verify(got.PublicKey, got.Algorithm); err != nil {
		t.Errorf("old statement doesn't verify against its published historical key: %v", err)
	}
}

func samePublic(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

func TestWriteHistoricalKeys(t *testing.T) {
	rec := httptest.NewRecorder()
	federation.WriteHistoricalKeys(rec, "a.b.c")
	if got := rec.Header().Get("Content-Type"); got != federation.HistoricalKeysContentType {
		t.Errorf("Content-Type = %q, want %q", got, federation.HistoricalKeysContentType)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "a.b.c" {
		t.Errorf("response = %d %q", rec.Code, rec.Body.String())
	}
}
