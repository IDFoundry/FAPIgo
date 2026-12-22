package server_test

import (
	"crypto/fips140"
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
		{"Dependencies.AccessTokens: JWTAccessTokens.Algorithm", func(_ *server.Config, d *server.Dependencies) {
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

// TestNewAcceptsMLDSAForItsPurposesOnly: with ExtensionAlgorithms on,
// New accepts ML-DSA-65 and ML-DSA-87 in Algorithms.ClientAssertion and
// Algorithms.RequestObject, the two sets a client's own signatures are
// verified against, and in Algorithms.IDToken; it refuses it in any
// other field, naming it, and as a JWTAccessTokens algorithm: JARM and
// UserInfo responses, access tokens, DPoP proofs, attestations and CIBA
// requests may not use it.
func TestNewAcceptsMLDSAForItsPurposesOnly(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			for _, tc := range []struct {
				field  string // "" when accepted
				mutate func(*server.Config, *server.Dependencies)
			}{
				{"", func(c *server.Config, d *server.Dependencies) {
					c.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256, ml}
					c.Algorithms.RequestObject = server.AlgorithmSet{ml}
					c.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256, ml}
					d.Keys = newRSKeyManager(t, fapi.ES256, ml)
				}},
				{"Algorithms.DPoPProof[1]", func(c *server.Config, _ *server.Dependencies) {
					c.Algorithms.DPoPProof = server.AlgorithmSet{fapi.ES256, ml}
				}},
				{"Algorithms.JARM[0]", func(c *server.Config, _ *server.Dependencies) {
					c.Algorithms.JARM = server.AlgorithmSet{ml}
				}},
				{"Algorithms.UserInfo[0]", func(c *server.Config, _ *server.Dependencies) {
					c.Algorithms.UserInfo = server.AlgorithmSet{ml}
				}},
				{"Algorithms.BackchannelAuthenticationRequest[0]", func(c *server.Config, _ *server.Dependencies) {
					c.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{ml}
				}},
				{"AutomaticRegistration.FederationAlgorithms[0]", func(c *server.Config, _ *server.Dependencies) {
					c.AutomaticRegistration.FederationAlgorithms = server.AlgorithmSet{ml}
				}},
				{"Dependencies.AccessTokens: JWTAccessTokens.Algorithm", func(_ *server.Config, d *server.Dependencies) {
					km, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.AccessTokenSigning: ml})
					if err != nil {
						t.Fatalf("ephemeral.NewKeyManager: %v", err)
					}
					d.AccessTokens = server.JWTAccessTokens{Keys: km, Algorithm: ml}
				}},
			} {
				name := tc.field
				if name == "" {
					name = "client assertions, request objects and ID tokens"
				}
				t.Run(name, func(t *testing.T) {
					cfg, deps := validConfig(t), validDependencies()
					cfg.ExtensionAlgorithms = true
					tc.mutate(&cfg, &deps)
					_, err := server.New(cfg, deps)
					requireMLDSAOutcome(t, err, ml, tc.field)
				})
			}
		})
	}
}

// requireMLDSAOutcome fails unless err is what New returns for a config
// using ml: nil when refusedField is "", and otherwise an error naming
// that field and what ML-DSA may be used for.
func requireMLDSAOutcome(t *testing.T, err error, ml fapi.SignatureAlgorithm, refusedField string) {
	t.Helper()
	if refusedField == "" {
		if err != nil {
			t.Fatalf("New = %v, want %v accepted", err, ml)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), refusedField) || !strings.Contains(err.Error(), "client assertions, request objects and ID tokens only") {
		t.Fatalf("New = %v, want %s refused", err, refusedField)
	}
}

// TestNewChecksMLDSAIsAvailable: a server accepting ML-DSA-65 or
// ML-DSA-87 checks at startup that this build can verify it. On version v1.0.0 of the
// FIPS 140-3 Go Cryptographic Module, which has no ML-DSA, New fails,
// naming it, rather than at the first client assertion
// (GOFIPS140=v1.0.0 go test runs that case).
func TestNewChecksMLDSAIsAvailable(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			cfg, deps := validConfig(t), validDependencies()
			cfg.ExtensionAlgorithms = true
			cfg.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256, ml}
			_, err := server.New(cfg, deps)
			if fips140.Version() == "v1.0.0" {
				if err == nil || !strings.Contains(err.Error(), ml.String()+" is unavailable") {
					t.Fatalf("New under the v1.0.0 module = %v, want %v reported unavailable", err, ml)
				}
				return
			}
			if err != nil {
				t.Fatalf("New = %v, want nil", err)
			}
		})
	}
}
