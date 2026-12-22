package client_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
)

// TestNewRefusesExtensionAlgorithmsUnlessEnabled: with
// ExtensionAlgorithms off, New refuses ES384 or ES512 wherever the
// config names an algorithm, what the client signs with and what it
// accepts alike, naming the field; with it on, the same config is
// accepted.
func TestNewRefusesExtensionAlgorithmsUnlessEnabled(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		field  string
		mutate func(*client.Config, *client.Dependencies)
	}{
		{"Algorithms.IDToken", func(c *client.Config, _ *client.Dependencies) { c.Algorithms.IDToken = fapi.ES512 }},
		{"Algorithms.IDTokenAlgorithms[1]", func(c *client.Config, _ *client.Dependencies) {
			c.Algorithms.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384}
		}},
		{"Algorithms.ClientAuthentication", func(c *client.Config, d *client.Dependencies) {
			c.Algorithms.ClientAuthentication = fapi.ES384
			manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
				{Purpose: keys.ClientAuthentication, Algorithm: fapi.ES384, Signer: keys.HoldSigner(p384)},
				{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
			})
			if err != nil {
				t.Fatalf("NewKeyManagerFromSigners: %v", err)
			}
			d.Keys = manager
		}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			cfg, deps := validConfig(t), validDependencies(t)
			tc.mutate(&cfg, &deps)
			_, err := client.New(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "ExtensionAlgorithms") {
				t.Fatalf("New = %v, want %s refused unless ExtensionAlgorithms is set", err, tc.field)
			}
			cfg.ExtensionAlgorithms = true
			if _, err := client.New(cfg, deps); err != nil {
				t.Fatalf("New with ExtensionAlgorithms: %v", err)
			}
		})
	}
}

// TestNewFromDiscoveryPicksAnIDTokenAlgorithmItAccepts: an issuer
// advertising ES256 and ES384 for ID tokens has ES256 chosen for a
// client without ExtensionAlgorithms, ES384 being one it couldn't
// accept, and the choice left to the caller for one with it.
func TestNewFromDiscoveryPicksAnIDTokenAlgorithmItAccepts(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.IDToken = 0
	discovered := client.DiscoveredMetadata{Endpoints: cfg.Endpoints, IDTokenAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384}}
	if _, err := client.NewFromDiscovery(discovered, cfg, validDependencies(t)); err != nil {
		t.Fatalf("NewFromDiscovery without ExtensionAlgorithms: %v, want ES256 chosen", err)
	}
	cfg.ExtensionAlgorithms = true
	if _, err := client.NewFromDiscovery(discovered, cfg, validDependencies(t)); err == nil || !strings.Contains(err.Error(), "Config.Algorithms.IDToken ") {
		t.Fatalf("NewFromDiscovery with ExtensionAlgorithms = %v, want the choice left to the caller", err)
	}
}

// TestNewAcceptsMLDSAForItsPurposesOnly: with ExtensionAlgorithms on,
// New accepts ML-DSA-65 and ML-DSA-87 for the client's assertions and
// request objects and for the ID tokens it accepts, and refuses each for
// anything else it verifies or signs (JARM responses, DPoP proofs),
// naming the field.
func TestNewAcceptsMLDSAForItsPurposesOnly(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			manager := newMLDSAKeyManager(t, ml)
			for _, tc := range []struct {
				field  string // "" when accepted
				mutate func(*client.Config)
			}{
				{"", func(c *client.Config) {
					c.Algorithms.ClientAuthentication = ml
					c.Algorithms.RequestObject = ml
					c.Algorithms.IDToken = ml
					c.Algorithms.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, ml}
				}},
				{"Algorithms.JARMAlgorithms[1]", func(c *client.Config) {
					c.Algorithms.JARM = fapi.ES256
					c.Algorithms.JARMAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, ml}
				}},
				{"Algorithms.DPoP", func(c *client.Config) { c.Algorithms.DPoP = ml }},
			} {
				name := tc.field
				if name == "" {
					name = "assertions, request objects and ID tokens"
				}
				t.Run(name, func(t *testing.T) {
					cfg, deps := validConfig(t), validDependencies(t)
					cfg.ExtensionAlgorithms = true
					deps.Keys = manager
					tc.mutate(&cfg)
					_, err := client.New(cfg, deps)
					requireMLDSAOutcome(t, err, ml, tc.field)
				})
			}
		})
	}
}

// newMLDSAKeyManager signs client assertions and request objects with a
// fresh ml key, and DPoP proofs, which can't use ML-DSA, with an ES256
// one.
func newMLDSAKeyManager(t *testing.T, ml fapi.SignatureAlgorithm) keys.KeyManager {
	t.Helper()
	params := mldsa.MLDSA65()
	if ml == fapi.MLDSA87 {
		params = mldsa.MLDSA87()
	}
	mlKey, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.ClientAuthentication, Algorithm: ml, Signer: keys.HoldSigner(mlKey)},
		{Purpose: keys.RequestObjectSigning, Algorithm: ml, Signer: keys.HoldSigner(mlKey)},
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return manager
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

// TestNewChecksMLDSAIsAvailable: a client accepting ML-DSA-65 or
// ML-DSA-87 ID tokens checks at startup that this build can verify them. On version
// v1.0.0 of the FIPS 140-3 Go Cryptographic Module, which has no ML-DSA,
// New fails, naming it, rather than at the first ID token
// (GOFIPS140=v1.0.0 go test runs that case).
func TestNewChecksMLDSAIsAvailable(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			cfg, deps := validConfig(t), validDependencies(t)
			cfg.ExtensionAlgorithms = true
			cfg.Algorithms.IDToken = ml
			_, err := client.New(cfg, deps)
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
