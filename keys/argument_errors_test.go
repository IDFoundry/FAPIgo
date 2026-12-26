package keys_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// TestConstructorsNameTheirArguments pins the form of the errors about
// a constructor's arguments: the package, the function, then the
// argument by its Go parameter name (one-letter ones by their type), an
// element as param[i] and a field as param.Field, and an option by its
// name after the function's.
func TestConstructorsNameTheirArguments(t *testing.T) {
	fetcher := newTestFetcher(t)
	jwksURI, err := fapi.ParseEndpointURL("https://op.example/jwks")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	lookup := func(context.Context, fapi.ClientID) (fapi.URL, []byte, error) { return fapi.URL{}, nil, nil }
	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: deliberately under the floor
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer := keys.HoldSigner(newP256(t))
	for _, tc := range []struct {
		name string
		call func() error
		want string
	}{
		{"NewJWKSIssuerKeySource fetcher", func() error {
			_, err := keys.NewJWKSIssuerKeySource(nil, jwksIssuer(t), jwksURI, time.Minute)
			return err
		}, "keys: NewJWKSIssuerKeySource: fetcher is required"},
		{"NewJWKSIssuerKeySource issuer", func() error {
			_, err := keys.NewJWKSIssuerKeySource(fetcher, fapi.URL{}, jwksURI, time.Minute)
			return err
		}, "keys: NewJWKSIssuerKeySource: issuer is required"},
		{"NewJWKSIssuerKeySource jwksURI", func() error {
			_, err := keys.NewJWKSIssuerKeySource(fetcher, jwksIssuer(t), fapi.URL{}, time.Minute)
			return err
		}, "keys: NewJWKSIssuerKeySource: jwksURI is required"},
		{"NewJWKSIssuerKeySource cacheTTL", func() error {
			_, err := keys.NewJWKSIssuerKeySource(fetcher, jwksIssuer(t), jwksURI, 0)
			return err
		}, "keys: NewJWKSIssuerKeySource: cacheTTL must be positive"},
		{"NewClientJWKSSource lookup", func() error {
			_, err := keys.NewClientJWKSSource(nil, nil)
			return err
		}, "keys: NewClientJWKSSource: lookup is required"},
		{"WithClientJWKSCacheTTL", func() error {
			_, err := keys.NewClientJWKSSource(nil, lookup, keys.WithClientJWKSCacheTTL(0))
			return err
		}, "keys: NewClientJWKSSource: WithClientJWKSCacheTTL: ttl must be positive"},
		{"WithClientJWKSMaxClients", func() error {
			_, err := keys.NewClientJWKSSource(nil, lookup, keys.WithClientJWKSMaxClients(-1))
			return err
		}, "keys: NewClientJWKSSource: WithClientJWKSMaxClients: maxClients must be positive"},
		{"NewInMemoryECDH nil", func() error {
			_, err := keys.NewInMemoryECDH(nil, "kid")
			return err
		}, "keys: NewInMemoryECDH: priv is nil"},
		{"NewInMemoryECDH curve", func() error {
			_, err := keys.NewInMemoryECDH(p384, "kid")
			return err
		}, "keys: NewInMemoryECDH: priv's curve is P-384, not P-256"},
		{"NewInMemoryRSA nil", func() error {
			_, err := keys.NewInMemoryRSA(nil, "kid")
			return err
		}, "keys: NewInMemoryRSA: priv is nil"},
		{"NewInMemoryRSA size", func() error {
			_, err := keys.NewInMemoryRSA(small, "kid")
			return err
		}, "keys: NewInMemoryRSA: priv must be an RSA key of at least 2048 bits"},
		{"NewDecrypter empty", func() error {
			_, err := keys.NewDecrypter(nil)
			return err
		}, "keys: NewDecrypter: backends must hold at least one RecipientKey"},
		{"NewDecrypter nil element", func() error {
			_, err := keys.NewDecrypter(map[keys.DecryptionPurpose]keys.RecipientKey{keys.IDTokenDecryption: nil})
			return err
		}, "keys: NewDecrypter: backends[1] is nil"},
		{"NewDecrypter capability", func() error {
			_, err := keys.NewDecrypter(map[keys.DecryptionPurpose]keys.RecipientKey{keys.IDTokenDecryption: bareRecipientKey{}})
			return err
		}, "keys: NewDecrypter: backends[1] implements neither ECDHAgreer nor KeyDecrypter"},
		{"NewSingleKeyDecrypter nil", func() error {
			_, err := keys.NewSingleKeyDecrypter(nil)
			return err
		}, "keys: NewSingleKeyDecrypter: backend is nil"},
		{"NewSingleKeyDecrypter capability", func() error {
			_, err := keys.NewSingleKeyDecrypter(bareRecipientKey{})
			return err
		}, "keys: NewSingleKeyDecrypter: backend implements neither ECDHAgreer nor KeyDecrypter"},
		{"NewKeyManagerFromSigners empty", func() error {
			_, err := keys.NewKeyManagerFromSigners(nil)
			return err
		}, "keys: NewKeyManagerFromSigners: specs must hold at least one SignerSpec"},
		{"NewKeyManagerFromSigners purpose", func() error {
			_, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Algorithm: fapi.ES256, Signer: signer}})
			return err
		}, "keys: NewKeyManagerFromSigners: specs[0].Purpose is required"},
		{"NewKeyManagerFromSigners signer", func() error {
			_, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
				{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: signer},
				{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256},
			})
			return err
		}, "keys: NewKeyManagerFromSigners: specs[1].Signer is nil, for signing purpose access_token_signing"},
		{"NewKeyManagerFromSigners algorithm", func() error {
			_, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.IDTokenSigning, Signer: signer}})
			return err
		}, "keys: NewKeyManagerFromSigners: specs[0].Algorithm is required, for signing purpose id_token_signing"},
		{"NewKeyManagerFromSigners key", func() error {
			_, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.IDTokenSigning, Algorithm: fapi.PS256, Signer: signer}})
			return err
		}, "keys: NewKeyManagerFromSigners: specs[0].Signer, for signing purpose id_token_signing: "},
		{"PublicJWKS signing", func() error {
			_, err := keys.PublicJWKS(context.Background(), []keys.SigningKeyUse{{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256}}, nil)
			return err
		}, "keys: PublicJWKS: signing[0].Manager is nil, for signing purpose id_token_signing"},
		{"PublicJWKS encryption", func() error {
			_, err := keys.PublicJWKS(context.Background(), nil, []keys.EncryptionKeyUse{{Purpose: keys.IDTokenDecryption, Algorithm: fapi.RSAOAEP256}})
			return err
		}, "keys: PublicJWKS: encryption[0].Decrypter is nil, for decryption purpose 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("error = %v, want one starting %q", err, tc.want)
			}
		})
	}
}
