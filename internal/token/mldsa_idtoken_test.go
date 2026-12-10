package token

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// mldsa65Key is a fresh ML-DSA-65 key.
func mldsa65Key(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	return key
}

// payloadMembers is the names of tok's payload members.
func payloadMembers(t *testing.T, tok string) map[string]json.RawMessage {
	t.Helper()
	parts := strings.Split(tok, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatalf("parse payload: %v", err)
	}
	return members
}

// TestMLDSA65IDTokenOmitsATHash: OIDC Core defines no at_hash for
// ML-DSA, and §3.1.3.6 makes at_hash OPTIONAL in the token endpoint's ID
// token, so an ML-DSA-65 ID token issued beside an access token carries
// none, and validates against that access token. An ES256 one carries
// it as before.
func TestMLDSA65IDTokenOmitsATHash(t *testing.T) {
	now := time.Now()
	key := mldsa65Key(t)
	p := baseIDTokenParams(key, now, time.Minute)
	p.Algorithm = fapi.MLDSA65
	p.AccessToken = "access-token-1"
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	if _, ok := payloadMembers(t, tok)["at_hash"]; ok {
		t.Errorf("ML-DSA-65 ID token carries at_hash, want none")
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now.Add(time.Second))
	policy.Algorithm = fapi.MLDSA65
	policy.AccessToken = p.AccessToken
	if _, err := parsed.Validate(key.Public(), policy); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	es256 := baseIDTokenParams(generateKey(t), now, time.Minute)
	es256.AccessToken = p.AccessToken
	esTok, err := IssueIDToken(es256)
	if err != nil {
		t.Fatalf("IssueIDToken(ES256): %v", err)
	}
	if _, ok := payloadMembers(t, esTok)["at_hash"]; !ok {
		t.Errorf("ES256 ID token carries no at_hash, want one")
	}
}

// TestMLDSA65IDTokenWithATHashRefused: an ML-DSA-65 ID token that does
// carry at_hash is refused, since no hash is defined to check it
// against, rather than its at_hash ignored.
func TestMLDSA65IDTokenWithATHashRefused(t *testing.T) {
	now := time.Now()
	key := mldsa65Key(t)
	payload, err := json.Marshal(map[string]any{
		"iss": "https://as.example", "sub": "user-1", "aud": "client-123",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"at_hash": "AAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jose.Sign(key, jose.Header{Algorithm: fapi.MLDSA65}, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now.Add(time.Second))
	policy.Algorithm = fapi.MLDSA65
	policy.AccessToken = "access-token-1"
	_, err = parsed.Validate(key.Public(), policy)
	if err == nil || !strings.Contains(err.Error(), "defines no hash") {
		t.Fatalf("Validate = %v, want at_hash refused: no hash is defined for ML-DSA-65", err)
	}
}
