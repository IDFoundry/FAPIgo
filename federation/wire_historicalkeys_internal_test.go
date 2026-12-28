package federation

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

func createHistoricalKeysToken(t *testing.T, key *ecdsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: typ, KeyID: kid}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return token
}

func historicalKeyJWKMap(t *testing.T, kid string, pub *ecdsa.PublicKey, extra map[string]any) map[string]any {
	t.Helper()
	jwk, err := jose.NewJWK(pub, fapi.ES256)
	if err != nil {
		t.Fatalf("jose.NewJWK: %v", err)
	}
	raw, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal jwk: %v", err)
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func validHistoricalKeysClaims(t *testing.T, now time.Time, historicalKey *ecdsa.PrivateKey) map[string]any {
	return map[string]any{
		"iss": "https://entity.example.org",
		"iat": now.Unix(),
		"keys": []map[string]any{
			historicalKeyJWKMap(t, "old-key", &historicalKey.PublicKey, map[string]any{
				"exp": now.Add(-time.Hour).Unix(),
			}),
		},
	}
}

func defaultHistoricalKeysVerifyPolicy(now time.Time) historicalKeysVerifyPolicy {
	return historicalKeysVerifyPolicy{
		ExpectedIssuer: "https://entity.example.org", Algorithm: fapi.ES256, Now: now,
	}
}

func TestParseHistoricalKeysResponseAndVerifyRoundTrip(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, validHistoricalKeysClaims(t, now, historicalKey))

	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	if r.ClaimedIssuer() != "https://entity.example.org" {
		t.Errorf("ClaimedIssuer() = %q", r.ClaimedIssuer())
	}
	if r.KeyID() != "current-key" {
		t.Errorf("KeyID() = %q", r.KeyID())
	}
	if r.Algorithm() != fapi.ES256 {
		t.Errorf("Algorithm() = %v", r.Algorithm())
	}

	claims, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(claims.Keys) != 1 {
		t.Fatalf("len(Keys) = %d, want 1", len(claims.Keys))
	}
	got := claims.Keys[0]
	if got.KeyID != "old-key" {
		t.Errorf("Keys[0].KeyID = %q", got.KeyID)
	}
	if got.Algorithm != fapi.ES256 {
		t.Errorf("Keys[0].Algorithm = %v", got.Algorithm)
	}
	if got.ExpiresAt.IsZero() || got.ExpiresAt.After(now) {
		t.Errorf("Keys[0].ExpiresAt = %v, want in the past", got.ExpiresAt)
	}
	if got.Revoked != nil {
		t.Errorf("Keys[0].Revoked = %+v, want nil", got.Revoked)
	}
}

func TestParseHistoricalKeysResponseParsesRevokedKey(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	claims := map[string]any{
		"iss": "https://entity.example.org",
		"iat": now.Unix(),
		"keys": []map[string]any{
			historicalKeyJWKMap(t, "compromised-key", &historicalKey.PublicKey, map[string]any{
				"iat": now.Add(-48 * time.Hour).Unix(),
				"exp": now.Add(-24 * time.Hour).Unix(),
				"revoked": map[string]any{
					"revoked_at": now.Add(-36 * time.Hour).Unix(),
					"reason":     "compromised",
				},
			}),
		},
	}
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, claims)

	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	got, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(got.Keys) != 1 {
		t.Fatalf("len(Keys) = %d, want 1", len(got.Keys))
	}
	key := got.Keys[0]
	if key.IssuedAt.IsZero() {
		t.Errorf("IssuedAt is zero, want set")
	}
	if key.Revoked == nil {
		t.Fatalf("Revoked is nil, want set")
	}
	if key.Revoked.Reason != KeyRevocationReasonCompromised {
		t.Errorf("Revoked.Reason = %q, want compromised", key.Revoked.Reason)
	}
	if key.Revoked.RevokedAt.IsZero() {
		t.Errorf("Revoked.RevokedAt is zero, want set")
	}
}

func TestParseHistoricalKeysResponseSkipsEntryMissingExp(t *testing.T) {
	signingKey := generateKey(t)
	goodKey := generateKey(t)
	badKey := generateKey(t)
	now := time.Now()
	claims := map[string]any{
		"iss": "https://entity.example.org",
		"iat": now.Unix(),
		"keys": []map[string]any{
			historicalKeyJWKMap(t, "no-exp", &badKey.PublicKey, nil),
			historicalKeyJWKMap(t, "good", &goodKey.PublicKey, map[string]any{"exp": now.Add(-time.Hour).Unix()}),
		},
	}
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, claims)

	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	got, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(got.Keys) != 1 || got.Keys[0].KeyID != "good" {
		t.Fatalf("Keys = %+v, want only the entry with exp set", got.Keys)
	}
}

func TestParseHistoricalKeysResponseSkipsUnsupportedJWKEntry(t *testing.T) {
	signingKey := generateKey(t)
	goodKey := generateKey(t)
	now := time.Now()
	claims := map[string]any{
		"iss": "https://entity.example.org",
		"iat": now.Unix(),
		"keys": []map[string]any{
			{"kty": "unsupported-key-type", "kid": "bad", "exp": now.Add(-time.Hour).Unix()},
			historicalKeyJWKMap(t, "good", &goodKey.PublicKey, map[string]any{"exp": now.Add(-time.Hour).Unix()}),
		},
	}
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, claims)

	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	got, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(got.Keys) != 1 || got.Keys[0].KeyID != "good" {
		t.Fatalf("Keys = %+v, want only the supported entry", got.Keys)
	}
}

func TestParseHistoricalKeysResponseRejectsWrongType(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token := createHistoricalKeysToken(t, signingKey, "current-key", "some-other+jwt", validHistoricalKeysClaims(t, now, historicalKey))
	if _, err := parseHistoricalKeysResponse(token); !errors.Is(err, errHistoricalKeysWrongType) {
		t.Fatalf("parseHistoricalKeysResponse(wrong typ) = %v, want errHistoricalKeysWrongType", err)
	}
}

func TestParseHistoricalKeysResponseRejectsMalformedCompact(t *testing.T) {
	if _, err := parseHistoricalKeysResponse("not-a-jws-at-all"); err == nil {
		t.Fatalf("parseHistoricalKeysResponse(garbage) = nil error, want error")
	}
}

func TestParseHistoricalKeysResponseRejectsNonJSONPayload(t *testing.T) {
	key := generateKey(t)
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: historicalKeysJWTType, KeyID: "k"}, []byte("not json"))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	if _, err := parseHistoricalKeysResponse(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseHistoricalKeysResponse(non-JSON payload) = %v, want errMalformedClaims", err)
	}
}

func TestParseHistoricalKeysResponseRejectsMissingRequiredClaims(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	for _, field := range []string{"iss", "iat", "keys"} {
		t.Run(field, func(t *testing.T) {
			claims := validHistoricalKeysClaims(t, now, historicalKey)
			delete(claims, field)
			token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, claims)
			if _, err := parseHistoricalKeysResponse(token); !errors.Is(err, errMalformedClaims) {
				t.Fatalf("parseHistoricalKeysResponse(missing %s) = %v, want errMalformedClaims", field, err)
			}
		})
	}
}

func TestHistoricalKeysVerifyRejectsWrongKey(t *testing.T) {
	signingKey := generateKey(t)
	otherKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, validHistoricalKeysClaims(t, now, historicalKey))
	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	if _, err := r.Verify(&otherKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second))); err == nil {
		t.Fatal("Verify(wrong key) = nil error, want error")
	}
}

func TestHistoricalKeysVerifyRejectsMissingPolicyFields(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, validHistoricalKeysClaims(t, now, historicalKey))
	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	cases := map[string]func(*historicalKeysVerifyPolicy){
		"no expected issuer": func(p *historicalKeysVerifyPolicy) { p.ExpectedIssuer = "" },
		"zero now":           func(p *historicalKeysVerifyPolicy) { p.Now = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			policy := defaultHistoricalKeysVerifyPolicy(now.Add(time.Second))
			mutate(&policy)
			if _, err := r.Verify(&signingKey.PublicKey, policy); err == nil {
				t.Fatalf("Verify(%s) = nil error, want error", name)
			}
		})
	}
}

func TestHistoricalKeysVerifyRejectsIssuerMismatch(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, validHistoricalKeysClaims(t, now, historicalKey))
	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	policy := defaultHistoricalKeysVerifyPolicy(now.Add(time.Second))
	policy.ExpectedIssuer = "https://someone-else.example.org"
	if _, err := r.Verify(&signingKey.PublicKey, policy); !errors.Is(err, errHistoricalKeysIssuerMismatch) {
		t.Fatalf("Verify(issuer mismatch) = %v, want errHistoricalKeysIssuerMismatch", err)
	}
}

func TestHistoricalKeysVerifyRejectsNotYetValid(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token := createHistoricalKeysToken(t, signingKey, "current-key", historicalKeysJWTType, validHistoricalKeysClaims(t, now.Add(time.Hour), historicalKey))
	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	if _, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now)); !errors.Is(err, errHistoricalKeysNotYetValid) {
		t.Fatalf("Verify(not yet valid) = %v, want errHistoricalKeysNotYetValid", err)
	}
}

func TestCreateHistoricalKeysResponseRoundTrip(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	token, err := createHistoricalKeysResponse(createHistoricalKeysResponseParams{
		Signer: signingKey, Algorithm: fapi.ES256, KeyID: "current-key",
		Issuer: "https://entity.example.org", Now: now,
		Keys: []HistoricalKeyParams{
			{
				KeyID: "old-key", Algorithm: fapi.ES256, PublicKey: &historicalKey.PublicKey,
				IssuedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour), NotBefore: now.Add(-48 * time.Hour),
				Revoked: &KeyRevocation{RevokedAt: now.Add(-2 * time.Hour), Reason: KeyRevocationReasonSuperseded},
			},
		},
	})
	if err != nil {
		t.Fatalf("createHistoricalKeysResponse: %v", err)
	}

	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	claims, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(claims.Keys) != 1 {
		t.Fatalf("len(Keys) = %d, want 1", len(claims.Keys))
	}
	key := claims.Keys[0]
	if key.KeyID != "old-key" {
		t.Errorf("KeyID = %q", key.KeyID)
	}
	if key.IssuedAt.IsZero() || key.NotBefore.IsZero() {
		t.Errorf("IssuedAt/NotBefore not round-tripped: %+v", key)
	}
	if key.Revoked == nil || key.Revoked.Reason != KeyRevocationReasonSuperseded {
		t.Errorf("Revoked = %+v, want superseded", key.Revoked)
	}
}

func TestCreateHistoricalKeysResponseRejectsMissingFields(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	validKey := func() HistoricalKeyParams {
		return HistoricalKeyParams{KeyID: "old-key", Algorithm: fapi.ES256, PublicKey: &historicalKey.PublicKey, ExpiresAt: now.Add(-time.Hour)}
	}
	base := func() createHistoricalKeysResponseParams {
		return createHistoricalKeysResponseParams{
			Signer: signingKey, Algorithm: fapi.ES256, KeyID: "current-key",
			Issuer: "https://entity.example.org", Now: now, Keys: []HistoricalKeyParams{validKey()},
		}
	}
	cases := map[string]func(*createHistoricalKeysResponseParams){
		"no signer":   func(p *createHistoricalKeysResponseParams) { p.Signer = nil },
		"invalid alg": func(p *createHistoricalKeysResponseParams) { p.Algorithm = 0 },
		"no key id":   func(p *createHistoricalKeysResponseParams) { p.KeyID = "" },
		"no issuer":   func(p *createHistoricalKeysResponseParams) { p.Issuer = "" },
		"zero now":    func(p *createHistoricalKeysResponseParams) { p.Now = time.Time{} },
		"key: revoked without revoked_at": func(p *createHistoricalKeysResponseParams) {
			k := validKey()
			k.Revoked = &KeyRevocation{Reason: KeyRevocationReasonCompromised}
			p.Keys = []HistoricalKeyParams{k}
		},
		"key: no key id": func(p *createHistoricalKeysResponseParams) {
			k := validKey()
			k.KeyID = ""
			p.Keys = []HistoricalKeyParams{k}
		},
		"key: invalid alg": func(p *createHistoricalKeysResponseParams) {
			k := validKey()
			k.Algorithm = 0
			p.Keys = []HistoricalKeyParams{k}
		},
		"key: no public key": func(p *createHistoricalKeysResponseParams) {
			k := validKey()
			k.PublicKey = nil
			p.Keys = []HistoricalKeyParams{k}
		},
		"key: zero exp": func(p *createHistoricalKeysResponseParams) {
			k := validKey()
			k.ExpiresAt = time.Time{}
			p.Keys = []HistoricalKeyParams{k}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := base()
			mutate(&p)
			if _, err := createHistoricalKeysResponse(p); err == nil {
				t.Fatalf("createHistoricalKeysResponse(%s) = nil error, want error", name)
			}
		})
	}
}

// TestCreateHistoricalKeysResponseEmptyKeysAndOmittedReason covers two
// encoding details of §8.7.2/§8.7.3: no keys still encodes the REQUIRED
// "keys" claim as an empty array, never null, and a revocation with no
// reason omits "reason" rather than publishing an empty string.
func TestCreateHistoricalKeysResponseEmptyKeysAndOmittedReason(t *testing.T) {
	signingKey := generateKey(t)
	historicalKey := generateKey(t)
	now := time.Now()
	base := createHistoricalKeysResponseParams{
		Signer: signingKey, Algorithm: fapi.ES256, KeyID: "current-key",
		Issuer: "https://entity.example.org", Now: now,
	}

	empty, err := createHistoricalKeysResponse(base)
	if err != nil {
		t.Fatalf("createHistoricalKeysResponse(no keys): %v", err)
	}
	compact, err := jose.ParseCompact(empty)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if !bytes.Contains(compact.Payload, []byte(`"keys":[]`)) {
		t.Errorf("payload = %s, want an empty keys array", compact.Payload)
	}

	base.Keys = []HistoricalKeyParams{{
		KeyID: "old-key", Algorithm: fapi.ES256, PublicKey: &historicalKey.PublicKey, ExpiresAt: now.Add(-time.Hour),
		Revoked: &KeyRevocation{RevokedAt: now.Add(-2 * time.Hour)},
	}}
	token, err := createHistoricalKeysResponse(base)
	if err != nil {
		t.Fatalf("createHistoricalKeysResponse(no reason): %v", err)
	}
	if compact, err = jose.ParseCompact(token); err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if bytes.Contains(compact.Payload, []byte(`"reason"`)) {
		t.Errorf("payload = %s, want no reason member", compact.Payload)
	}
	r, err := parseHistoricalKeysResponse(token)
	if err != nil {
		t.Fatalf("parseHistoricalKeysResponse: %v", err)
	}
	claims, err := r.Verify(&signingKey.PublicKey, defaultHistoricalKeysVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(claims.Keys) != 1 || claims.Keys[0].Revoked == nil || claims.Keys[0].Revoked.Reason != "" {
		t.Errorf("Keys = %+v, want one revoked key with no reason", claims.Keys)
	}
}

// TestParseHistoricalKeyEntrySkipsARepeatedRevoked: an entry that
// repeats "revoked" is skipped, identical copies included, as
// jose.ParseJWKSet skips any JWK repeating a member name (RFC 7517 §4):
// neither copy is read, nor a merge of the two, which made a revocation
// neither copy states.
func TestParseHistoricalKeyEntrySkipsARepeatedRevoked(t *testing.T) {
	key := generateKey(t)
	now := time.Now().Truncate(time.Second)
	base, err := json.Marshal(historicalKeyJWKMap(t, "k", &key.PublicKey, map[string]any{"exp": now.Unix()}))
	if err != nil {
		t.Fatal(err)
	}
	entry := func(members string) json.RawMessage {
		return json.RawMessage(string(base[:len(base)-1]) + "," + members + "}")
	}
	earlier, later := now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix()

	for _, members := range []string{
		fmt.Sprintf(`"revoked":{"revoked_at":%d},"revoked":{"reason":"compromised"}`, earlier),
		fmt.Sprintf(`"revoked":{"revoked_at":%d,"reason":"compromised"},"revoked":{"revoked_at":%d}`, earlier, later),
		fmt.Sprintf(`"revoked":{"revoked_at":%d},"revoked":{"revoked_at":%d}`, later, later),
	} {
		if got, ok := parseHistoricalKeyEntry(entry(members)); ok {
			t.Errorf("parseHistoricalKeyEntry(%s) = %+v, want the entry skipped: it repeats revoked", members, got.Revoked)
		}
	}

	// One copy is read as it came.
	got, ok := parseHistoricalKeyEntry(entry(fmt.Sprintf(`"revoked":{"revoked_at":%d}`, later)))
	if !ok || got.Revoked == nil || got.Revoked.Reason != "" || got.Revoked.RevokedAt.Unix() != later {
		t.Fatalf("parseHistoricalKeyEntry = %+v, %v; want the key revoked at its revoked_at, with no reason", got.Revoked, ok)
	}

	// A null revoked is no revocation, as before.
	if got, ok := parseHistoricalKeyEntry(entry(`"revoked":null`)); !ok || got.Revoked != nil {
		t.Fatalf("parseHistoricalKeyEntry(revoked null) = %+v, %v; want an unrevoked key", got.Revoked, ok)
	}

	// A revoked that isn't an object, or whose revoked_at isn't a
	// NumericDate, skips the entry, as it did when the entry was decoded
	// in one piece.
	for _, members := range []string{
		`"revoked":"compromised"`,
		`"revoked":[]`,
		`"revoked":{"revoked_at":"yesterday"}`,
		`"revoked":{"revoked_at":1},"revoked":true`,
	} {
		if got, ok := parseHistoricalKeyEntry(entry(members)); ok {
			t.Errorf("parseHistoricalKeyEntry(%s) = %+v, want the entry skipped", members, got.Revoked)
		}
	}
}
