package token

import (
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

func hintPolicy() IDTokenHintPolicy {
	return IDTokenHintPolicy{ExpectedIssuer: "https://as.example", Client: "client-123", Algorithms: []fapi.SignatureAlgorithm{fapi.ES256}}
}

// TestIDTokenVerifyHint: an expired ID token from the expected issuer to
// the client names its subject; another issuer, audience, authorized
// party or key doesn't.
func TestIDTokenVerifyHint(t *testing.T) {
	key := generateKey(t)
	past := time.Now().Add(-time.Hour)
	base := func() map[string]any {
		return map[string]any{"iss": "https://as.example", "sub": "user-1", "aud": "client-123", "exp": past.Add(time.Minute).Unix(), "iat": past.Unix()}
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		key    bool
		want   error
	}{
		{name: "expired, accepted"},
		{name: "other audiences with azp", change: func(c map[string]any) { c["aud"] = []string{"client-123", "rs"}; c["azp"] = "client-123" }},
		{name: "other issuer", change: func(c map[string]any) { c["iss"] = "https://other.example" }, want: ErrIssuerMismatch},
		{name: "other client", change: func(c map[string]any) { c["aud"] = "client-456" }, want: ErrAudienceMismatch},
		{name: "other azp", change: func(c map[string]any) { c["aud"] = []string{"client-123", "client-456"}; c["azp"] = "client-456" }, want: ErrAuthorizedPartyMismatch},
		{name: "other key", key: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := base()
			if tc.change != nil {
				tc.change(claims)
			}
			parsed, err := ParseIDToken(buildRawIDTokenWithClaims(t, key, claims))
			if err != nil {
				t.Fatalf("ParseIDToken: %v", err)
			}
			verifyKey := &key.PublicKey
			if tc.key {
				verifyKey = &generateKey(t).PublicKey
			}
			sub, err := parsed.VerifyHint(verifyKey, hintPolicy())
			switch {
			case tc.key:
				if err == nil {
					t.Fatal("VerifyHint accepted a signature from another key")
				}
			case tc.want != nil:
				if !errors.Is(err, tc.want) {
					t.Fatalf("VerifyHint error = %v, want %v", err, tc.want)
				}
			case err != nil || sub != "user-1":
				t.Fatalf("VerifyHint = %q, %v; want user-1", sub, err)
			}
		})
	}
}

// TestIDTokenVerifyHintRequiresPolicy: an empty issuer or client is a
// caller error, never a match.
func TestIDTokenVerifyHintRequiresPolicy(t *testing.T) {
	key := generateKey(t)
	parsed, err := ParseIDToken(buildRawIDTokenWithClaims(t, key, map[string]any{"iss": "https://as.example", "sub": "user-1", "aud": "client-123", "exp": time.Now().Unix(), "iat": time.Now().Unix()}))
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	for _, policy := range []IDTokenHintPolicy{{Client: "client-123", Algorithms: []fapi.SignatureAlgorithm{fapi.ES256}}, {ExpectedIssuer: "https://as.example", Algorithms: []fapi.SignatureAlgorithm{fapi.ES256}}} {
		if _, err := parsed.VerifyHint(&key.PublicKey, policy); err == nil {
			t.Errorf("VerifyHint(%+v) accepted an incomplete policy", policy)
		}
	}
}

// TestIDTokenVerifyHintAlgorithms: a hint signed with any algorithm in
// the policy's set is verified under it, whichever comes first; one
// signed with an algorithm outside the set, or with no set at all, is
// refused, its signature valid or not.
func TestIDTokenVerifyHintAlgorithms(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	parsed, err := ParseIDToken(buildRawIDTokenWithClaims(t, key, map[string]any{"iss": "https://as.example", "sub": "user-1", "aud": "client-123", "exp": now.Unix(), "iat": now.Unix()}))
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	for _, tc := range []struct {
		name       string
		algorithms []fapi.SignatureAlgorithm
		accept     bool
	}{
		{name: "only algorithm", algorithms: []fapi.SignatureAlgorithm{fapi.ES256}, accept: true},
		{name: "second of two", algorithms: []fapi.SignatureAlgorithm{fapi.PS256, fapi.ES256}, accept: true},
		{name: "outside the set", algorithms: []fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA}},
		{name: "no set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := IDTokenHintPolicy{ExpectedIssuer: "https://as.example", Client: "client-123", Algorithms: tc.algorithms}
			sub, err := parsed.VerifyHint(&key.PublicKey, policy)
			switch {
			case tc.accept && (err != nil || sub != "user-1"):
				t.Fatalf("VerifyHint = %q, %v; want user-1", sub, err)
			case !tc.accept && !errors.Is(err, jose.ErrAlgorithmMismatch):
				t.Fatalf("VerifyHint = %q, %v; want jose.ErrAlgorithmMismatch", sub, err)
			}
		})
	}
}
