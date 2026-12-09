package client_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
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
	if _, err := client.NewFromDiscovery(discovered, cfg, validDependencies(t)); err == nil || !strings.Contains(err.Error(), "id_token") {
		t.Fatalf("NewFromDiscovery with ExtensionAlgorithms = %v, want the choice left to the caller", err)
	}
}
