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

// TestFederationRefusesMLDSAOutsideItsPurposes: no federation
// statement may be signed with ML-DSA-65 or ML-DSA-87, so NewResolver
// refuses each in
// Algorithms; and an automatically registered client may sign its
// assertions and request objects with it and have its ID tokens signed
// with it, so NewAutomaticClientRepository accepts it there and refuses
// it for anything else the server signs. Both hold with
// ExtensionAlgorithms on.
func TestFederationRefusesMLDSAOutsideItsPurposes(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, nil)
			_, err := federation.NewResolver(federation.Config{
				TrustAnchors:        []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
				Limits:              federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
				Algorithms:          []fapi.SignatureAlgorithm{fapi.ES256, ml},
				ExtensionAlgorithms: true,
			}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if err == nil || !strings.Contains(err.Error(), "Algorithms[1]") || !strings.Contains(err.Error(), "client assertions, request objects and ID tokens only") {
				t.Fatalf("NewResolver = %v, want Algorithms[1] refused", err)
			}
			checkAutomaticRegistrationMLDSAPurposes(t, f, ml)
		})
	}
}

// checkAutomaticRegistrationMLDSAPurposes runs a subtest for each
// purpose NewAutomaticClientRepository could be given ml for: accepted
// for client assertions, request objects and ID tokens, and refused,
// naming the field, for UserInfo and authorization responses.
func checkAutomaticRegistrationMLDSAPurposes(t *testing.T, f *automaticRegistrationFixture, ml fapi.SignatureAlgorithm) {
	t.Helper()
	resolver := extensionResolver(t, f)
	for _, tc := range []struct {
		field  string // "" when accepted
		mutate func(*federation.AutomaticRegistrationConfig)
	}{
		{"", func(c *federation.AutomaticRegistrationConfig) {
			c.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{ml}
			c.RequestObjectAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, ml}
			c.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, ml}
		}},
		{"UserInfoSigningAlgorithms[1]", func(c *federation.AutomaticRegistrationConfig) {
			c.UserInfoSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, ml}
		}},
		{"AuthorizationResponseSigningAlgorithms[0]", func(c *federation.AutomaticRegistrationConfig) {
			c.AuthorizationResponseSigningAlgorithms = []fapi.SignatureAlgorithm{ml}
		}},
	} {
		name := tc.field
		if name == "" {
			name = "client assertions, request objects and ID tokens"
		}
		t.Run(name, func(t *testing.T) {
			cfg := validAutomaticRegistrationConfig()
			tc.mutate(&cfg)
			_, err := federation.NewAutomaticClientRepository(cfg, federation.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if tc.field == "" {
				if err != nil {
					t.Fatalf("NewAutomaticClientRepository = %v, want %v accepted", err, ml)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "client assertions, request objects and ID tokens only") {
				t.Fatalf("NewAutomaticClientRepository = %v, want %s refused", err, tc.field)
			}
		})
	}
}

// mldsaKeyAndJWKS is a fresh key for ml, ML-DSA-65 or ML-DSA-87, and the
// JWK Set publishing it under kid.
func mldsaKeyAndJWKS(t *testing.T, ml fapi.SignatureAlgorithm, kid string) (*mldsa.PrivateKey, json.RawMessage) {
	t.Helper()
	params := mldsa.MLDSA65()
	if ml == fapi.MLDSA87 {
		params = mldsa.MLDSA87()
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generate %v key: %v", ml, err)
	}
	jwk, err := jose.NewJWK(key.Public(), ml)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []any{jwk.WithKeyID(kid)}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return key, jwks
}

// clientAssertionKeys is the keys an AutomaticClientKeySource over repo
// returns for id's client assertions under alg.
func clientAssertionKeys(t *testing.T, repo *federation.AutomaticClientRepository, id fapi.ClientID, alg fapi.SignatureAlgorithm) keys.VerificationKeySet {
	t.Helper()
	source, err := federation.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	set, err := source.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: id, Purpose: keys.ClientAssertionVerification, Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	return set
}

// TestAutomaticRegistrationMLDSAClientAssertions: a Relying Party
// whose metadata declares ML-DSA-65 or ML-DSA-87 for its client
// assertions and publishes an AKP key is registered for it, and its key
// is the candidate AutomaticClientKeySource returns for an assertion
// under that algorithm.
func TestAutomaticRegistrationMLDSAClientAssertions(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			key, jwks := mldsaKeyAndJWKS(t, ml, "rp-ml")
			f := setupAutomaticRegistrationFixture(t, rpMetadataMembers(t, map[string]any{
				"redirect_uris":                   []string{"https://rp.example.org/cb"},
				"token_endpoint_auth_method":      "private_key_jwt",
				"token_endpoint_auth_signing_alg": ml.String(),
				"jwks":                            jwks,
			}))
			cfg := validAutomaticRegistrationConfig()
			cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, ml}
			repo, err := federation.NewAutomaticClientRepository(cfg, federation.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: extensionResolver(t, f), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if err != nil {
				t.Fatalf("NewAutomaticClientRepository: %v", err)
			}
			client, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
			if err != nil {
				t.Fatalf("ResolveClient: %v", err)
			}
			if got := client.ClientAssertionAlgorithms(); !slices.Equal(got, []fapi.SignatureAlgorithm{ml}) {
				t.Fatalf("ClientAssertionAlgorithms() = %v, want %v", got, ml)
			}
			set := clientAssertionKeys(t, repo, fapi.ClientID(f.rpID), ml)
			if len(set.Keys) != 1 || set.Keys[0].KeyID != "rp-ml" || !key.PublicKey().Equal(set.Keys[0].PublicKey) {
				t.Fatalf("keys = %+v, want the RP's AKP key", set.Keys)
			}
		})
	}
}
