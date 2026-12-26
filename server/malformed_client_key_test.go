package server_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
)

// TestMalformedKeyFromAClientKeySource: a ClientKeySource of the
// embedder's own that hands over an empty key fails that key's signature
// check instead of panicking, so the client's other keys are still tried,
// and a client with no other is refused.
func TestMalformedKeyFromAClientKeySource(t *testing.T) {
	for name, malformed := range map[string]crypto.PublicKey{
		"nil ECDSA key":             (*ecdsa.PublicKey)(nil),
		"ECDSA key without a point": &ecdsa.PublicKey{Curve: elliptic.P256()},
		"nil RSA key":               (*rsa.PublicKey)(nil),
		"no key":                    nil,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			withKeys := func(published ...keys.VerificationKey) harness {
				return withDependencies(t, h, func(d *server.Dependencies) {
					d.ClientKeys = &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{testClientID: published}}
				})
			}
			bad := keys.VerificationKey{Algorithm: fapi.ES256, PublicKey: malformed}
			good := keys.VerificationKey{Algorithm: fapi.ES256, PublicKey: &h.key.PublicKey}

			checkServerError(t, pushSignedWith(withKeys(bad), signedAssertion(t, h, h.key, "")), server.ErrorInvalidClient, 401)
			if err := pushSignedWith(withKeys(bad, good), signedAssertion(t, h, h.key, ""), plainFormParameters(t, "", nil)[2:]...); err != nil {
				t.Errorf("a request signed with the client's other key = %v, want it accepted", err)
			}
		})
	}
}
