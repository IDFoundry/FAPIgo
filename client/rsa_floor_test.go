package client_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

func TestNewChecksMinRSAModulusBits(t *testing.T) {
	for _, tc := range []struct {
		bits int
		ok   bool
	}{
		{0, true}, {2048, true}, {3072, true}, {4096, true},
		{-1, false}, {1, false}, {2047, false}, {4097, false},
	} {
		cfg := validConfig(t)
		cfg.Limits.MinRSAModulusBits = tc.bits
		_, err := client.New(cfg, validDependencies(t))
		if tc.ok && err != nil {
			t.Errorf("MinRSAModulusBits %d: New = %v, want accepted", tc.bits, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "Config.Limits.MinRSAModulusBits")) {
			t.Errorf("MinRSAModulusBits %d: New = %v, want it refused", tc.bits, err)
		}
	}
}

// TestIssuerRSAKeyUnderFloor: an authorization server key under
// Limits.MinRSAModulusBits verifies nothing the server signed: it is
// passed over before any signature check.
func TestIssuerRSAKeyUnderFloor(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	payload, err := json.Marshal(map[string]any{"sub": userInfoTestSubject, "iss": testIssuer, "aud": testClientID})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	compact, err := jose.Sign(issuerKey, jose.Header{Algorithm: fapi.PS256}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	verify := func(floor int) error {
		c := newUserInfoTestClient(t, ts, nil, func(cfg *client.Config) {
			cfg.Algorithms.UserInfo = fapi.PS256
			cfg.Limits.MinRSAModulusBits = floor
		}, func(deps *client.Dependencies) {
			deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{keys.UserInfoVerification: &issuerKey.PublicKey}}
		})
		_, err := c.VerifyIssuerJWS(context.Background(), compact)
		return err
	}
	if err := verify(0); err != nil {
		t.Fatalf("default floor: %v, want verified", err)
	}
	err = verify(3072)
	var cerr *client.Error
	if !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidResponse || !errors.Is(err, jose.ErrRSAKeyTooSmall) || errors.Is(err, jose.ErrInvalidSignature) {
		t.Fatalf("3072-bit floor: err = %v, want invalid_response caused by jose.ErrRSAKeyTooSmall before any signature check", err)
	}
	if !strings.Contains(err.Error(), "under Config.Limits.MinRSAModulusBits") {
		t.Errorf("err = %v, want it to name Config.Limits.MinRSAModulusBits", err)
	}
}

// TestNewRefusesOwnRSASigningKeyUnderFloor: New refuses a signing key of
// the client's own under Limits.MinRSAModulusBits.
func TestNewRefusesOwnRSASigningKeyUnderFloor(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.ClientAuthentication, Algorithm: fapi.PS256, Signer: keys.HoldSigner(rsaKey)},
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	cfg := validConfig(t)
	cfg.Algorithms.ClientAuthentication = fapi.PS256
	deps := validDependencies(t)
	deps.Keys = manager
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("default floor: New = %v, want accepted", err)
	}
	cfg.Limits.MinRSAModulusBits = 3072
	if _, err := client.New(cfg, deps); err == nil || !errors.Is(err, jose.ErrRSAKeyTooSmall) {
		t.Fatalf("3072-bit floor: New = %v, want the 2048-bit PS256 key refused", err)
	}
}

// TestNewRefusesOwnRSADecryptionKeyUnderFloor: New refuses an
// RSA-OAEP-256 decryption key of the client's own under
// Limits.MinRSAModulusBits (fakeDecrypter's is 2048 bits).
func TestNewRefusesOwnRSADecryptionKeyUnderFloor(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.IDTokenKeyManagement = fapi.RSAOAEP256
	cfg.Algorithms.IDTokenContentEncryption = fapi.A256GCM
	deps := validDependencies(t)
	deps.Decryption = fakeDecrypter{}
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("default floor: New = %v, want accepted", err)
	}
	cfg.Limits.MinRSAModulusBits = 3072
	if _, err := client.New(cfg, deps); err == nil || !errors.Is(err, jose.ErrRSAKeyTooSmall) {
		t.Fatalf("3072-bit floor: New = %v, want the 2048-bit decryption key refused", err)
	}
}
