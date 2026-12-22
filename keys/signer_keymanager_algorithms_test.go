package keys_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// twoAlgorithmIDTokenSigners is a KeyManager holding an ES256 and a
// PS256 signer for ID token signing, with kids "es" and "ps".
func twoAlgorithmIDTokenSigners(t *testing.T) keys.KeyManager {
	t.Helper()
	es, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	ps, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	m, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(es), KeyID: "es"},
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.PS256, Signer: keys.HoldSigner(ps), KeyID: "ps"},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return m
}

// TestNewKeyManagerFromSignersServesEachAlgorithmOfAPurpose: one purpose
// with a signer per algorithm signs, and reports its key, under the
// algorithm asked for, each with its own key.
func TestNewKeyManagerFromSignersServesEachAlgorithmOfAPurpose(t *testing.T) {
	m := twoAlgorithmIDTokenSigners(t)
	ctx := context.Background()
	digest := sha256.Sum256([]byte("hello"))
	for alg, kid := range map[fapi.SignatureAlgorithm]string{fapi.ES256: "es", fapi.PS256: "ps"} {
		sig, err := m.Sign(ctx, keys.SigningRequest{Purpose: keys.IDTokenSigning, Algorithm: alg, Digest: digest[:]})
		if err != nil {
			t.Fatalf("Sign(%v): %v", alg, err)
		}
		if sig.KeyID != kid {
			t.Errorf("Sign(%v) kid = %q, want %q", alg, sig.KeyID, kid)
		}
		info, err := m.PublicKey(ctx, keys.IDTokenSigning, alg)
		if err != nil {
			t.Fatalf("PublicKey(%v): %v", alg, err)
		}
		if info.KeyID != kid {
			t.Errorf("PublicKey(%v) kid = %q, want %q", alg, info.KeyID, kid)
		}
		checkReportedKey(t, alg, info.PublicKey, digest[:], sig.Value)
		rotating, ok := m.(keys.RotatingKeyManager)
		if !ok {
			t.Fatal("KeyManager isn't a RotatingKeyManager")
		}
		set, err := rotating.PublicKeys(ctx, keys.IDTokenSigning, alg)
		if err != nil || len(set.Keys) != 1 || set.Keys[0].KeyID != kid {
			t.Errorf("PublicKeys(%v) = %+v, %v, want only %q", alg, set, err, kid)
		}
	}
}

// checkReportedKey fails the test unless pub, the public key a KeyManager
// reports for alg, is of alg's type and, for ES256, verifies sig over
// digest.
func checkReportedKey(t *testing.T, alg fapi.SignatureAlgorithm, pub crypto.PublicKey, digest, sig []byte) {
	t.Helper()
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		if alg != fapi.ES256 || !ecdsa.VerifyASN1(key, digest, sig) {
			t.Errorf("%v: ES256 key reported, or its signature doesn't verify", alg)
		}
	case *rsa.PublicKey:
		if alg != fapi.PS256 {
			t.Errorf("%v: RSA key reported", alg)
		}
	default:
		t.Errorf("PublicKey(%v) = %T", alg, pub)
	}
}

// TestNewKeyManagerFromSignersRefusesAnAlgorithmItHasNoSignerFor: a
// purpose with signers for some algorithms has none for another, and
// never answers with one of the others.
func TestNewKeyManagerFromSignersRefusesAnAlgorithmItHasNoSignerFor(t *testing.T) {
	m := twoAlgorithmIDTokenSigners(t)
	ctx := context.Background()
	if _, err := m.Sign(ctx, keys.SigningRequest{Purpose: keys.IDTokenSigning, Algorithm: fapi.EdDSA, SigningInput: []byte("x")}); err == nil || !strings.Contains(err.Error(), "has no signer for EdDSA") {
		t.Errorf("Sign(EdDSA) = %v, want no signer for EdDSA", err)
	}
	if _, err := m.PublicKey(ctx, keys.IDTokenSigning, fapi.EdDSA); err == nil {
		t.Error("PublicKey(EdDSA) = nil error, want an error")
	}
	if _, err := m.PublicKey(ctx, keys.JARMSigning, fapi.ES256); err == nil || !strings.Contains(err.Error(), "no signer configured for signing purpose") {
		t.Errorf("PublicKey(unconfigured purpose) = %v, want no signer configured", err)
	}
}

// TestNewKeyManagerFromSignersRefusesAPurposeAndAlgorithmTwice: two
// signers for the same purpose under the same algorithm are refused.
func TestNewKeyManagerFromSignersRefusesAPurposeAndAlgorithmTwice(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate ecdsa key: %v", err)
		}
		return priv
	}
	_, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(newKey())},
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(newKey())},
	})
	if err == nil || !strings.Contains(err.Error(), "specs[1] repeats an earlier SignerSpec's signing purpose id_token_signing and algorithm ES256") {
		t.Fatalf("NewKeyManagerFromSigners(same purpose and algorithm twice) = %v, want an error", err)
	}
}
