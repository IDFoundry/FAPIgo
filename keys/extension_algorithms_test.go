package keys_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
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

// mldsaParameters is the parameter set of each ML-DSA algorithm a
// KeyManager signs with.
var mldsaParameters = map[fapi.SignatureAlgorithm]mldsa.Parameters{fapi.MLDSA65: mldsa.MLDSA65(), fapi.MLDSA87: mldsa.MLDSA87()}

// generateMLDSASigner is the key ephemeral.GenerateSigner makes for alg,
// which the test fails unless it is an ML-DSA one of alg's parameter set.
func generateMLDSASigner(t *testing.T, alg fapi.SignatureAlgorithm) *mldsa.PrivateKey {
	t.Helper()
	generated, err := ephemeral.GenerateSigner(alg)
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	key, ok := generated.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsaParameters[alg] {
		t.Fatalf("GenerateSigner(%v) = %T, want an %v key", alg, generated, alg)
	}
	return key
}

// checkSignsMLDSAInput fails the test unless manager's signature for req,
// a request to sign input for client authentication under alg, verifies
// over input itself with an empty context, against the key of alg's
// parameter set manager reports, and names that key's kid.
func checkSignsMLDSAInput(t *testing.T, manager keys.KeyManager, alg fapi.SignatureAlgorithm, req keys.SigningRequest, input []byte) {
	t.Helper()
	info, err := manager.PublicKey(context.Background(), keys.ClientAuthentication, alg)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	pub, ok := info.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsaParameters[alg] {
		t.Fatalf("PublicKey = %T, want an %v *mldsa.PublicKey", info.PublicKey, alg)
	}
	sig, err := manager.Sign(context.Background(), req)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := mldsa.Verify(pub, input, sig.Value, nil); err != nil || sig.KeyID != info.KeyID {
		t.Fatalf("Sign = kid %q, %v; want a signature by %q over the input that verifies", sig.KeyID, err, info.KeyID)
	}
}

// checkOtherKeysRefusedForMLDSA fails the test unless
// NewKeyManagerFromSigners refuses, for alg (ML-DSA-65 or ML-DSA-87), an
// ML-DSA key of each other parameter set and an ECDSA key.
func checkOtherKeysRefusedForMLDSA(t *testing.T, alg fapi.SignatureAlgorithm) {
	t.Helper()
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other := fapi.MLDSA65
	if alg == fapi.MLDSA65 {
		other = fapi.MLDSA87
	}
	otherKey, err := mldsa.GenerateKey(mldsaParameters[other])
	if err != nil {
		t.Fatal(err)
	}
	for name, wrong := range map[string]crypto.Signer{"ML-DSA-44": ml44, other.String(): otherKey, "P-256": ec} {
		// With a kid of its own, so no thumbprint is derived from the key.
		if _, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.ClientAuthentication, Algorithm: alg, Signer: keys.HoldSigner(wrong), KeyID: "k"}}); err == nil {
			t.Errorf("NewKeyManagerFromSigners(%s key for %v) = nil error, want it refused", name, alg)
		}
	}
}

// TestKeyManagersMLDSA: for ML-DSA-65 and ML-DSA-87, a SigningRequest
// carries the signing input itself, not a digest; NewKeyManagerFromSigners
// holds a key of the algorithm's parameter set, refusing an ML-DSA key of
// another one (the other algorithm's included) or an ECDSA key for it, and
// signs that input with pure ML-DSA and an empty context (RFC 9964 §5), as
// keys/ephemeral does with the key GenerateSigner makes; each signs as the
// kid its PublicKey reports.
func TestKeyManagersMLDSA(t *testing.T) {
	for _, alg := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			input := []byte("header.payload")
			req := keys.NewSigningRequest(keys.ClientAuthentication, alg, input)
			if string(req.SigningInput) != string(input) || req.Digest != nil {
				t.Fatalf("NewSigningRequest = %+v, want the input as SigningInput", req)
			}

			key := generateMLDSASigner(t, alg)
			fromSigners, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.ClientAuthentication, Algorithm: alg, Signer: keys.HoldSigner(key)}})
			if err != nil {
				t.Fatalf("NewKeyManagerFromSigners: %v", err)
			}
			eph, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.ClientAuthentication: alg})
			if err != nil {
				t.Fatalf("ephemeral.NewKeyManager: %v", err)
			}
			for name, manager := range map[string]keys.KeyManager{"NewKeyManagerFromSigners": fromSigners, "ephemeral": eph} {
				t.Run(name, func(t *testing.T) { checkSignsMLDSAInput(t, manager, alg, req, input) })
			}

			checkOtherKeysRefusedForMLDSA(t, alg)
		})
	}
}
