package fedregistration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/keys"
)

// okpJWKSFor is a JWK Set holding key's public half under kid, with
// "alg" alg ("" leaves it out).
func okpJWKSFor(t *testing.T, kid string, key ed25519.PrivateKey, alg string) json.RawMessage {
	t.Helper()
	entry := map[string]string{
		"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	}
	if alg != "" {
		entry["alg"] = alg
	}
	set, err := json.Marshal(map[string][]map[string]string{"keys": {entry}})
	if err != nil {
		t.Fatalf("marshal jwk set: %v", err)
	}
	return set
}

// TestAutomaticClientKeySourceServesEd25519KeyUnderEitherName: an RP
// registering for Ed25519 client assertions (RFC 9864) whose
// openid_relying_party JWK Set publishes its Ed25519 key as "EdDSA" has
// that key resolved for an Ed25519 request, and not for an ES256 one.
func TestAutomaticClientKeySourceServesEd25519KeyUnderEitherName(t *testing.T) {
	_, rpKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := setupAutomaticRegistrationFixture(t, func(rpID string, _ *ecdsa.PrivateKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "Ed25519",
			"jwks":                            okpJWKSFor(t, "rp-ed", rpKey, "EdDSA"),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	})
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	for alg, want := range map[fapi.SignatureAlgorithm]int{fapi.Ed25519: 1, fapi.EdDSA: 1, fapi.ES256: 0} {
		set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
			ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification, Algorithm: alg, KeyID: "rp-ed",
		})
		if err != nil {
			t.Fatalf("ResolveVerificationKeys(%v): %v", alg, err)
		}
		if len(set.Keys) != want {
			t.Fatalf("ResolveVerificationKeys(%v) returned %d keys, want %d", alg, len(set.Keys), want)
		}
		if want == 1 && !rpKey.Public().(ed25519.PublicKey).Equal(set.Keys[0].PublicKey) {
			t.Fatalf("ResolveVerificationKeys(%v) returned another key than the RP's", alg)
		}
	}
}
