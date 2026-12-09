package keys_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
)

// TestSignerKeyManagerExtensionAlgorithms: NewKeyManagerFromSigners
// holds a P-384 key for ES384 and a P-521 key for ES512, refusing either
// for the other algorithm, and signs a digest of the algorithm's own
// hash (SHA-384, SHA-512) into a signature that verifies; ephemeral
// generates the same curves.
func TestSignerKeyManagerExtensionAlgorithms(t *testing.T) {
	for alg, want := range map[fapi.SignatureAlgorithm]struct {
		curve elliptic.Curve
		hash  crypto.Hash
		other elliptic.Curve
	}{
		fapi.ES384: {elliptic.P384(), crypto.SHA384, elliptic.P521()},
		fapi.ES512: {elliptic.P521(), crypto.SHA512, elliptic.P384()},
	} {
		t.Run(alg.String(), func(t *testing.T) {
			generated, err := ephemeral.GenerateSigner(alg)
			if err != nil {
				t.Fatalf("GenerateSigner: %v", err)
			}
			key, ok := generated.(*ecdsa.PrivateKey)
			if !ok || key.Curve != want.curve {
				t.Fatalf("GenerateSigner(%v) = %T, want an ECDSA key on %s", alg, generated, want.curve.Params().Name)
			}
			manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.IDTokenSigning, Algorithm: alg, Signer: keys.HoldSigner(key), KeyID: "k"}})
			if err != nil {
				t.Fatalf("NewKeyManagerFromSigners: %v", err)
			}
			h := want.hash.New()
			h.Write([]byte("signing input"))
			digest := h.Sum(nil)
			sig, err := manager.Sign(context.Background(), keys.NewSigningRequest(keys.IDTokenSigning, alg, digest))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !ecdsa.VerifyASN1(&key.PublicKey, digest, sig.Value) || sig.KeyID != "k" {
				t.Fatalf("Sign = %+v, want a signature by k that verifies", sig)
			}
			wrong, err := ecdsa.GenerateKey(want.other, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.IDTokenSigning, Algorithm: alg, Signer: keys.HoldSigner(wrong)}}); err == nil {
				t.Fatalf("NewKeyManagerFromSigners(%s key for %v) = nil error, want it refused", want.other.Params().Name, alg)
			}
		})
	}
}
