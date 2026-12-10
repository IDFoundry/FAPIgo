package token

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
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

// payloadMembers is tok's payload members.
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

// TestATHashFollowsTheTokenHashGuide checks at_hash against the test
// vectors of the OpenID Connect Token Hash Algorithm Implementer's Guide
// 1.0 (draft 00, §3, Table 2), for every algorithm this module
// implements: SHA-256, SHA-384 and SHA-512 by the ECDSA and RSA-PSS
// names, SHA-512 for EdDSA and Ed25519, and SHAKE256 with 64 bytes of
// output for ML-DSA-65.
func TestATHashFollowsTheTokenHashGuide(t *testing.T) {
	const accessToken = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"
	for alg, want := range map[fapi.SignatureAlgorithm]string{
		fapi.ES256:   "xsZZrUssMXjL3FBlzoSh2g",
		fapi.PS256:   "xsZZrUssMXjL3FBlzoSh2g",
		fapi.ES384:   "adt46pcdiB-l6eTNifgoVM-5AIJAxq84",
		fapi.ES512:   "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY",
		fapi.EdDSA:   "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY",
		fapi.Ed25519: "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY",
		fapi.MLDSA65: "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I",
	} {
		got, err := computeATHash(accessToken, alg)
		if err != nil || got != want {
			t.Errorf("at_hash for %v = %q, %v; want %q", alg, got, err, want)
		}
	}
}

// TestMLDSA65IDTokenATHash: an ML-DSA-65 ID token issued beside an
// access token carries its at_hash, which validates against that access
// token and not against another.
func TestMLDSA65IDTokenATHash(t *testing.T) {
	now := time.Now()
	key := mldsa65Key(t)
	p := baseIDTokenParams(key, now, time.Minute)
	p.Algorithm = fapi.MLDSA65
	p.AccessToken = "access-token-1"
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	var atHash string
	if err := json.Unmarshal(payloadMembers(t, tok)["at_hash"], &atHash); err != nil || atHash == "" {
		t.Fatalf("ML-DSA-65 ID token at_hash = %q (%v), want one", atHash, err)
	}
	if want, _ := computeATHash(p.AccessToken, fapi.MLDSA65); atHash != want {
		t.Fatalf("at_hash = %q, want %q", atHash, want)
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
	policy.AccessToken = "access-token-2"
	if _, err := parsed.Validate(key.Public(), policy); !errors.Is(err, ErrAccessTokenHashMismatch) {
		t.Fatalf("Validate(another access token) = %v, want ErrAccessTokenHashMismatch", err)
	}
}
