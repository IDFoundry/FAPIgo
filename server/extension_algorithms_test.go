package server_test

import (
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
)

// TestNewRefusesExtensionAlgorithmsUnlessEnabled: with
// ExtensionAlgorithms off, New refuses ES384 or ES512 wherever the
// config names an algorithm, and in a JWTAccessTokens dependency,
// naming the field; with it on, the same config is accepted.
func TestNewRefusesExtensionAlgorithmsUnlessEnabled(t *testing.T) {
	for _, tc := range []struct {
		field  string
		mutate func(*server.Config, *server.Dependencies)
	}{
		{"Algorithms.ClientAssertion[1]", func(c *server.Config, _ *server.Dependencies) {
			c.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256, fapi.ES384}
		}},
		{"Algorithms.RequestObject[0]", func(c *server.Config, _ *server.Dependencies) {
			c.Algorithms.RequestObject = server.AlgorithmSet{fapi.ES512}
		}},
		{"Algorithms.DPoPProof[1]", func(c *server.Config, _ *server.Dependencies) {
			c.Algorithms.DPoPProof = server.AlgorithmSet{fapi.ES256, fapi.ES512}
		}},
		{"Algorithms.IDToken[1]", func(c *server.Config, d *server.Dependencies) {
			c.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256, fapi.ES384}
			d.Keys = newRSKeyManager(t, fapi.ES256, fapi.ES384)
		}},
		{"access_tokens.Algorithm", func(_ *server.Config, d *server.Dependencies) {
			km, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.AccessTokenSigning: fapi.ES384})
			if err != nil {
				t.Fatalf("ephemeral.NewKeyManager: %v", err)
			}
			d.AccessTokens = server.JWTAccessTokens{Keys: km, Algorithm: fapi.ES384}
		}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			cfg, deps := validConfig(t), validDependencies()
			tc.mutate(&cfg, &deps)
			_, err := server.New(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "ExtensionAlgorithms") {
				t.Fatalf("New = %v, want %s refused unless ExtensionAlgorithms is set", err, tc.field)
			}
			cfg.ExtensionAlgorithms = true
			if _, err := server.New(cfg, deps); err != nil {
				t.Fatalf("New with ExtensionAlgorithms: %v", err)
			}
		})
	}
}

// TestNewPassesExtensionAlgorithmsToTheFederationResolver: a server
// listing ES384 among AutomaticRegistration.FederationAlgorithms builds
// its federation resolver with its own ExtensionAlgorithms, so New
// succeeds with the switch on and is refused with it off.
func TestNewPassesExtensionAlgorithmsToTheFederationResolver(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	for _, on := range []bool{true, false} {
		cfg, deps := automaticRegistrationTestConfig(t, f)
		cfg.AutomaticRegistration.FederationAlgorithms = server.AlgorithmSet{fapi.ES256, fapi.ES384}
		cfg.ExtensionAlgorithms = on
		_, err := server.New(cfg, deps)
		if on && err != nil {
			t.Fatalf("ExtensionAlgorithms on: New = %v", err)
		}
		if !on && (err == nil || !strings.Contains(err.Error(), "ExtensionAlgorithms")) {
			t.Fatalf("ExtensionAlgorithms off: New = %v, want ES384 refused", err)
		}
	}
}
