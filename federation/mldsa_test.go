package federation_test

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// extensionResolver is f's resolver with ExtensionAlgorithms on.
func extensionResolver(t *testing.T, f *automaticRegistrationFixture) *federation.Resolver {
	t.Helper()
	r, err := federation.NewResolver(federation.Config{
		TrustAnchors:        []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits:              federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
		ExtensionAlgorithms: true,
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return r
}

// TestFederationRefusesMLDSA65OutsideClientSignatures: no federation
// statement may be signed with ML-DSA-65, so NewResolver refuses it in
// Algorithms; and an automatically registered client may sign its
// assertions and request objects with it, so NewAutomaticClientRepository
// accepts it there and refuses it for anything the server signs. Both
// hold with ExtensionAlgorithms on.
func TestFederationRefusesMLDSA65OutsideClientSignatures(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	_, err := federation.NewResolver(federation.Config{
		TrustAnchors:        []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits:              federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
		Algorithms:          []fapi.SignatureAlgorithm{fapi.ES256, fapi.MLDSA65},
		ExtensionAlgorithms: true,
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err == nil || !strings.Contains(err.Error(), "Algorithms[1]") || !strings.Contains(err.Error(), "client assertions and request objects only") {
		t.Fatalf("NewResolver = %v, want Algorithms[1] refused", err)
	}

	resolver := extensionResolver(t, f)
	for _, tc := range []struct {
		field  string // "" when accepted
		mutate func(*federation.AutomaticRegistrationConfig)
	}{
		{"", func(c *federation.AutomaticRegistrationConfig) {
			c.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.MLDSA65}
			c.RequestObjectAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.MLDSA65}
		}},
		{"IDTokenSigningAlgorithms[0]", func(c *federation.AutomaticRegistrationConfig) {
			c.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.MLDSA65}
		}},
		{"UserInfoSigningAlgorithms[1]", func(c *federation.AutomaticRegistrationConfig) {
			c.UserInfoSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.MLDSA65}
		}},
		{"AuthorizationResponseSigningAlgorithms[0]", func(c *federation.AutomaticRegistrationConfig) {
			c.AuthorizationResponseSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.MLDSA65}
		}},
	} {
		name := tc.field
		if name == "" {
			name = "client assertions and request objects"
		}
		t.Run(name, func(t *testing.T) {
			cfg := validAutomaticRegistrationConfig()
			tc.mutate(&cfg)
			_, err := federation.NewAutomaticClientRepository(alwaysFailsRepository{}, resolver, f.fetcher, cfg, fixedClock{now: f.now})
			if tc.field == "" {
				if err != nil {
					t.Fatalf("NewAutomaticClientRepository = %v, want ML-DSA-65 accepted", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "client assertions and request objects only") {
				t.Fatalf("NewAutomaticClientRepository = %v, want %s refused", err, tc.field)
			}
		})
	}
}

// TestAutomaticRegistrationMLDSA65ClientAssertions: a Relying Party
// whose metadata declares ML-DSA-65 for its client assertions and
// publishes an AKP key is registered for it, and its key is the
// candidate AutomaticClientKeySource returns for an ML-DSA-65 assertion.
func TestAutomaticRegistrationMLDSA65ClientAssertions(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	jwk, err := jose.NewJWK(key.Public(), fapi.MLDSA65)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []any{jwk.WithKeyID("rp-ml")}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	f := setupAutomaticRegistrationFixture(t, rpMetadataMembers(t, map[string]any{
		"redirect_uris":                   []string{"https://rp.example.org/cb"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ML-DSA-65",
		"jwks":                            json.RawMessage(jwks),
	}))
	cfg := validAutomaticRegistrationConfig()
	cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.MLDSA65}
	repo, err := federation.NewAutomaticClientRepository(alwaysFailsRepository{}, extensionResolver(t, f), f.fetcher, cfg, fixedClock{now: f.now})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	client, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if got := client.ClientAssertionAlgorithms(); !slices.Equal(got, []fapi.SignatureAlgorithm{fapi.MLDSA65}) {
		t.Fatalf("ClientAssertionAlgorithms() = %v, want ML-DSA-65", got)
	}
	source, err := federation.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	set, err := source.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification, Algorithm: fapi.MLDSA65,
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "rp-ml" || !key.PublicKey().Equal(set.Keys[0].PublicKey) {
		t.Fatalf("keys = %+v, want the RP's AKP key", set.Keys)
	}
}
