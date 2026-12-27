package keys_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

const testAttester = "https://attester.example.com"

func generateAttesterKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return key
}

// TestStaticAttesterKeys: the source serves the keys registered for an
// Attester, and none for another. It holds its own copy: neither the
// map it was built from nor a set it returned reaches what it serves.
func TestStaticAttesterKeys(t *testing.T) {
	key := generateAttesterKey(t)
	registered := map[string][]keys.VerificationKey{testAttester: {{KeyID: "a1", Algorithm: fapi.ES256, PublicKey: &key.PublicKey}}}
	source, err := keys.NewStaticAttesterKeys(registered)
	if err != nil {
		t.Fatalf("NewStaticAttesterKeys: %v", err)
	}
	resolve := func() keys.VerificationKeySet {
		t.Helper()
		set, err := source.ResolveAttesterKeys(context.Background(), keys.AttesterKeyRequest{Issuer: testAttester, Algorithm: fapi.ES256})
		if err != nil {
			t.Fatalf("ResolveAttesterKeys: %v", err)
		}
		return set
	}
	set := resolve()
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "a1" {
		t.Fatalf("keys = %+v, want the registered key", set.Keys)
	}
	set.Keys[0].KeyID = "changed"
	registered[testAttester][0].KeyID = "changed"
	registered["https://other.example.com"] = registered[testAttester]
	if again := resolve(); again.Keys[0].KeyID != "a1" {
		t.Errorf("after changing a returned set and the map it was built from, it serves %+v", again.Keys)
	}
	if _, err := source.ResolveAttesterKeys(context.Background(), keys.AttesterKeyRequest{Issuer: "https://other.example.com"}); err == nil {
		t.Error("ResolveAttesterKeys for an attester added to the map afterwards succeeded")
	}
	if !source.KeySourceCapabilities().LiveFetchHardened {
		t.Error("StaticAttesterKeys must declare LiveFetchHardened")
	}
}

// TestStaticAttesterKeysWithoutAttesters: the zero value registers no
// Attester, and a nil one answers an error rather than panic.
func TestStaticAttesterKeysWithoutAttesters(t *testing.T) {
	var none *keys.StaticAttesterKeys
	for name, source := range map[string]*keys.StaticAttesterKeys{"zero": {}, "nil": none} {
		if _, err := source.ResolveAttesterKeys(context.Background(), keys.AttesterKeyRequest{Issuer: testAttester}); err == nil {
			t.Errorf("%s: ResolveAttesterKeys succeeded", name)
		}
	}
}

// TestNewStaticAttesterKeysValidates: the constructor refuses a key
// that could never verify an attestation, an attester with no issuer,
// and a kid naming two different keys of one attester, rather than
// leave each to be answered invalid_client at the first attestation.
// It accepts a well-formed set, including one listing the same key
// twice and one kid used by two attesters.
func TestNewStaticAttesterKeysValidates(t *testing.T) {
	good, other := generateAttesterKey(t), generateAttesterKey(t)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offCurve := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	key := func(kid string, alg fapi.SignatureAlgorithm, pub any) keys.VerificationKey {
		return keys.VerificationKey{KeyID: kid, Algorithm: alg, PublicKey: pub}
	}
	type attesters = map[string][]keys.VerificationKey
	cases := map[string]struct {
		attesters attesters
		wantErr   string
	}{
		"well formed":                 {attesters{testAttester: {key("a", fapi.ES256, &good.PublicKey), key("b", fapi.EdDSA, edPub)}}, ""},
		"same key listed twice":       {attesters{testAttester: {key("a", fapi.ES256, &good.PublicKey), key("a", fapi.ES256, &good.PublicKey)}}, ""},
		"kid shared across attesters": {attesters{testAttester: {key("a", fapi.ES256, &good.PublicKey)}, "https://other.example.com": {key("a", fapi.ES256, &other.PublicKey)}}, ""},
		"nil key":                     {attesters{testAttester: {key("a", fapi.ES256, nil)}}, `key 0 (kid "a")`},
		"private key":                 {attesters{testAttester: {key("a", fapi.ES256, good)}}, "*ecdsa.PrivateKey"},
		"ed25519 private key":         {attesters{testAttester: {key("a", fapi.EdDSA, edPriv)}}, "ed25519.PrivateKey"},
		"wrong type for algorithm":    {attesters{testAttester: {key("a", fapi.PS256, &good.PublicKey)}}, "PS256 requires an RSA public key"},
		"point off the curve":         {attesters{testAttester: {key("a", fapi.ES256, offCurve)}}, "point on curve P-256"},
		"no algorithm":                {attesters{testAttester: {key("a", 0, &good.PublicKey)}}, "unsupported algorithm"},
		"no issuer":                   {attesters{"": {key("a", fapi.ES256, &good.PublicKey)}}, "an attester has no issuer"},
		"kid naming two keys":         {attesters{testAttester: {key("a", fapi.ES256, &good.PublicKey), key("a", fapi.ES256, &other.PublicKey)}}, `keys 0 and 1 share kid "a"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			source, err := keys.NewStaticAttesterKeys(tc.attesters)
			switch {
			case tc.wantErr == "" && (err != nil || source == nil):
				t.Fatalf("NewStaticAttesterKeys = %v, %v; want a source", source, err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("NewStaticAttesterKeys = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}
