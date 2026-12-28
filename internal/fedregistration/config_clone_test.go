package fedregistration_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/storage"
)

// TestNewAutomaticClientRepositoryCopiesItsConfig: editing an element of
// one of the AutomaticRegistrationConfig's slices in place after
// NewAutomaticClientRepository changes nothing about the clients it
// registers. Each case edits one slice of the config already passed in;
// the Relying Party, first resolved after the edit (a registration
// already cached would hide one), must then be registered as a
// repository built from an identical, unedited config registers it.
func TestNewAutomaticClientRepositoryCopiesItsConfig(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, rpMetadataNamingNoSigningAlgorithm(t))
	for name, edit := range map[string]func(*fedregistration.AutomaticRegistrationConfig){
		"AllowedScopes": func(c *fedregistration.AutomaticRegistrationConfig) { c.AllowedScopes[1] = "payments" },
		"AuthorizationDetailsTypes": func(c *fedregistration.AutomaticRegistrationConfig) {
			c.AuthorizationDetailsTypes[0] = "account_information"
		},
		"AllowedResources": func(c *fedregistration.AutomaticRegistrationConfig) {
			c.AllowedResources[0] = "https://rs.example/payments"
		},
		"AllowedClientAuthMethods": func(c *fedregistration.AutomaticRegistrationConfig) {
			c.AllowedClientAuthMethods[0] = storage.ClientAuthMethodSelfSignedTLSClientAuth
		},
		"ClientAssertionAlgorithms": func(c *fedregistration.AutomaticRegistrationConfig) { c.ClientAssertionAlgorithms[0] = fapi.PS256 },
		"SubjectTypes":              func(c *fedregistration.AutomaticRegistrationConfig) { c.SubjectTypes[0] = fapi.SubjectTypePairwise },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := everySliceRegistrationConfig()
			repo := newCopiesItsConfigRepository(t, f, cfg)
			control := newCopiesItsConfigRepository(t, f, everySliceRegistrationConfig())
			edit(&cfg)
			if got, want := registrationOf(t, repo, f), registrationOf(t, control, f); !reflect.DeepEqual(got, want) {
				t.Errorf("after the config passed in was edited, the RP is registered as\n%+v\nwant what the unedited control registers\n%+v", got, want)
			}
		})
	}
}

// everySliceRegistrationConfig is a valid AutomaticRegistrationConfig
// with a value in each of its slices, built afresh by each call.
func everySliceRegistrationConfig() fedregistration.AutomaticRegistrationConfig {
	return fedregistration.AutomaticRegistrationConfig{
		AllowedScopes:             []string{"openid", "accounts"},
		AuthorizationDetailsTypes: []string{"payment"},
		AllowedResources:          []string{"https://rs.example/accounts", "https://rs.example/statements"},
		AllowedClientAuthMethods:  []storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT},
		ClientAssertionAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256},
		SubjectTypes:              []fapi.SubjectType{fapi.SubjectTypePublic},
		DefaultSubjectType:        fapi.SubjectTypePublic,
		MaxCacheAge:               time.Hour,
	}
}

func newCopiesItsConfigRepository(t *testing.T, f *automaticRegistrationFixture, cfg fedregistration.AutomaticRegistrationConfig) *fedregistration.AutomaticClientRepository {
	t.Helper()
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	return repo
}

// rpMetadataNamingNoSigningAlgorithm is rpMetadataBuilder without
// token_endpoint_auth_signing_alg, so the client registered from it gets
// AutomaticRegistrationConfig.ClientAssertionAlgorithms.
func rpMetadataNamingNoSigningAlgorithm(t *testing.T) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":              []string{rpID + "/cb"},
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks":                       json.RawMessage(jwksFor(t, "rp-oidc", rpOIDCKey)),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

// registration is how an AutomaticClientRepository registers f's Relying
// Party, as far as its config decides.
type registration struct {
	Err string
	// Scopes is those of openid, accounts and payments it may request.
	Scopes                    []string
	AuthorizationDetailsTypes []string
	AllowedResources          []string
	ClientAuthMethods         []storage.ClientAuthMethod
	ClientAssertionAlgorithms []fapi.SignatureAlgorithm
	SubjectType               fapi.SubjectType
}

func registrationOf(t *testing.T, repo *fedregistration.AutomaticClientRepository, f *automaticRegistrationFixture) registration {
	t.Helper()
	client, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		return registration{Err: err.Error()}
	}
	got := registration{
		AuthorizationDetailsTypes: client.AuthorizationDetailsTypes(),
		AllowedResources:          client.AllowedResources(),
		ClientAuthMethods:         client.ClientAuthMethods(),
		ClientAssertionAlgorithms: client.ClientAssertionAlgorithms(),
		SubjectType:               client.SubjectType(),
	}
	for _, scope := range []string{"openid", "accounts", "payments"} {
		if client.AllowsScope(scope) {
			got.Scopes = append(got.Scopes, scope)
		}
	}
	return got
}
