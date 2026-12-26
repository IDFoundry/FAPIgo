package federation_test

import (
	"crypto/ecdsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// TestIssuersRequireASigner: each issuer's constructor refuses
// dependencies whose Signer holds no key, naming the field, whether it
// was never set or was made from a nil key, instead of building an
// issuer that fails when it first signs.
func TestIssuersRequireASigner(t *testing.T) {
	const id = "https://entity.example"
	clock, jwks := federation.SystemClock{}, json.RawMessage(`{"keys":[]}`)
	construct := map[string]func(keys.SignerHandle) error{
		"HistoricalKeysIssueDependencies": func(signer keys.SignerHandle) error {
			_, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{EntityID: id},
				federation.HistoricalKeysIssueDependencies{Signer: signer, Algorithm: fapi.ES256, KeyID: "k", Clock: clock})
			return err
		},
		"ResolveIssueDependencies": func(signer keys.SignerHandle) error {
			_, err := federation.NewResolveIssuer(federation.ResolveIssueConfig{EntityID: id},
				federation.ResolveIssueDependencies{Signer: signer, Algorithm: fapi.ES256, KeyID: "k", Clock: clock})
			return err
		},
		"SelfIssueDependencies": func(signer keys.SignerHandle) error {
			_, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: id, Lifetime: time.Hour},
				federation.SelfIssueDependencies{Signer: signer, Algorithm: fapi.ES256, KeyID: "k", JWKS: jwks, Clock: clock})
			return err
		},
		"SubordinateIssueDependencies": func(signer keys.SignerHandle) error {
			_, err := federation.NewSubordinateIssuer(federation.SubordinateIssueConfig{EntityID: id, Lifetime: time.Hour},
				federation.SubordinateIssueDependencies{Signer: signer, Algorithm: fapi.ES256, KeyID: "k", Clock: clock})
			return err
		},
		"TrustMarkIssueDependencies": func(signer keys.SignerHandle) error {
			_, err := federation.NewTrustMarkIssuer(federation.TrustMarkIssueConfig{EntityID: id},
				federation.TrustMarkIssueDependencies{Signer: signer, Algorithm: fapi.ES256, KeyID: "k", Clock: clock})
			return err
		},
	}
	var nilKey *ecdsa.PrivateKey
	for name, newIssuer := range construct {
		if err := newIssuer(keys.HoldSigner(generateKey(t))); err != nil {
			t.Errorf("%s with a signer: %v", name, err)
		}
		for what, signer := range map[string]keys.SignerHandle{"no signer": {}, "a nil key": keys.HoldSigner(nilKey)} {
			if err := newIssuer(signer); err == nil || !strings.Contains(err.Error(), name+".Signer is required") {
				t.Errorf("%s with %s = %v, want an error naming its Signer", name, what, err)
			}
		}
	}
}
