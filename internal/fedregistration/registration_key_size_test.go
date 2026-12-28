package fedregistration_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"slices"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/keys"
)

// rsaJWKOfSize is an RSA signature JWK with a modulus of bits bits. It
// isn't a real key, which would take long to generate at these sizes: a
// verifier sees only the number.
func rsaJWKOfSize(t *testing.T, bits uint, kid string) json.RawMessage {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), bits-1)
	n.SetBit(n, 0, 1)
	raw, err := json.Marshal(map[string]any{
		"kty": "RSA", "alg": "PS256", "use": "sig", "kid": kid, "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(n.Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// oversizedKeysJWKS is rpOIDCKey's JWK Set ("rp-oidc") with RSA keys of
// 8192, 4097 and 4096 bits as well.
func oversizedKeysJWKS(t *testing.T, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(jwksFor(t, "rp-oidc", rpOIDCKey), &set); err != nil {
		t.Fatal(err)
	}
	set.Keys = append(set.Keys, rsaJWKOfSize(t, 8192, "rsa-8192"), rsaJWKOfSize(t, 4097, "rsa-4097"), rsaJWKOfSize(t, 4096, "rsa-4096"))
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestFederatedClientKeysAreBoundedInSize: an RSA key over 4,096 bits in
// a Relying Party's JWK Set, inline or at its jwks_uri, isn't one its
// signatures are verified with, and doesn't cost it the others. The
// Relying Party publishes the set itself, and a verification costs more
// the longer the key, so an unbounded one would let it make the server
// work for it.
func TestFederatedClientKeysAreBoundedInSize(t *testing.T) {
	for name, jwksURI := range map[string]bool{"inline": false, "at its jwks_uri": true} {
		t.Run(name, func(t *testing.T) {
			jwks := func(rpOIDCKey *ecdsa.PrivateKey) json.RawMessage { return oversizedKeysJWKS(t, rpOIDCKey) }
			f := setupAutomaticRegistrationFixture(t, encryptingRPMetadata(t, jwks, jwksURI))
			if jwksURI {
				serveJWKS(f, jwks(f.rpOIDCKey))
			}
			repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if err != nil {
				t.Fatalf("NewAutomaticClientRepository: %v", err)
			}
			src, err := fedregistration.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
			if err != nil {
				t.Fatalf("NewAutomaticClientKeySource: %v", err)
			}
			checkResolvedKeyIDs(t, src, f.rpID, fapi.PS256, "rsa-4096")
			checkResolvedKeyIDs(t, src, f.rpID, fapi.ES256, "rp-oidc")
		})
	}
}

// checkResolvedKeyIDs fails t unless src resolves rpID's keys for alg to
// the one under kid alone.
func checkResolvedKeyIDs(t *testing.T, src keys.ClientKeySource, rpID string, alg fapi.SignatureAlgorithm, kid string) {
	t.Helper()
	resolved, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{ClientID: fapi.ClientID(rpID), Purpose: keys.ClientAssertionVerification, Algorithm: alg})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys(%v): %v", alg, err)
	}
	var got []string
	for _, k := range resolved.Keys {
		got = append(got, k.KeyID)
	}
	if !slices.Equal(got, []string{kid}) {
		t.Errorf("%v keys = %v, want %s alone", alg, got, kid)
	}
}
