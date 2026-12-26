package keys_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// TestSignerHandleSignsWithItsKey: a SignerHandle is a crypto.Signer for
// the key it holds: it reports that key's public half, and a JWS signed
// through it under each family of algorithm verifies with the key.
func TestSignerHandleSignsWithItsKey(t *testing.T) {
	ec := newP256(t)
	ps, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for alg, key := range map[fapi.SignatureAlgorithm]crypto.Signer{fapi.ES256: ec, fapi.PS256: ps, fapi.EdDSA: ed} {
		t.Run(alg.String(), func(t *testing.T) { checkHandleSigns(t, alg, key) })
	}
}

// checkHandleSigns fails t unless a handle holding key reports its public
// half and signs a JWS under alg that key's public half verifies.
func checkHandleSigns(t *testing.T, alg fapi.SignatureAlgorithm, key crypto.Signer) {
	t.Helper()
	handle := keys.HoldSigner(key)
	if eq, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(handle.Public()) {
		t.Fatalf("Public() = %v, want the held key's", handle.Public())
	}
	signed, err := jose.Sign(handle, jose.Header{Algorithm: alg, KeyID: "k"}, []byte(`{"a":1}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parsed, err := jose.ParseCompact(signed)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := parsed.Verify(key.Public(), alg); err != nil {
		t.Fatalf("Verify with the held key: %v", err)
	}
}

// TestSignerHandleWithoutAKey: HoldSigner gives the zero SignerHandle
// for a nil signer and for one holding a nil pointer, and the zero
// handle has no public key and refuses to sign, rather than panicking.
func TestSignerHandleWithoutAKey(t *testing.T) {
	var typedNil *ecdsa.PrivateKey
	for name, handle := range map[string]keys.SignerHandle{
		"zero value": {}, "nil signer": keys.HoldSigner(nil), "nil pointer": keys.HoldSigner(typedNil),
		"zero handle held again": keys.HoldSigner(keys.SignerHandle{}),
	} {
		if handle != (keys.SignerHandle{}) {
			t.Errorf("%s: handle holds something, want the zero SignerHandle", name)
		}
		if pub := handle.Public(); pub != nil {
			t.Errorf("%s: Public() = %v, want nil", name, pub)
		}
		if sig, err := handle.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil || sig != nil {
			t.Errorf("%s: Sign = %x, %v; want an error", name, sig, err)
		}
	}
}

// TestHoldSignerKeepsAHandle: holding a SignerHandle again returns the
// same handle.
func TestHoldSignerKeepsAHandle(t *testing.T) {
	handle := keys.HoldSigner(newP256(t))
	if keys.HoldSigner(handle) != handle {
		t.Error("HoldSigner(handle) made another handle, want the same one")
	}
}
