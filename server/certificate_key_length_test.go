package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

const certificateKeyTooShort = "client certificate's RSA key is too short"

// rsaClientCert is a self-signed client certificate for a new RSA key of
// bits bits.
func rsaClientCert(t *testing.T, bits int) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-mtls-client"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// certificateKeyCase is a client certificate's RSA key length, under a
// Limits.MinRSAModulusBits, and whether the server accepts it.
type certificateKeyCase struct {
	bits, floor int
	accepted    bool
}

func certificateKeyCases() map[string]certificateKeyCase {
	return map[string]certificateKeyCase{
		"1024 bits":                       {1024, 0, false},
		"2047 bits":                       {2047, 0, false},
		"2048 bits":                       {2048, 0, true},
		"2048 bits under a floor of 3072": {2048, 3072, false},
		"3072 bits under a floor of 3072": {3072, 3072, true},
	}
}

// requireCertificateKeyRefused fails t unless err is code, saying the
// certificate's key is too short, when accepted is false, and nil when
// it is true.
func requireCertificateKeyRefused(t *testing.T, err error, accepted bool, code server.ErrorCode, status int) {
	t.Helper()
	if accepted {
		if err != nil {
			t.Fatalf("a certificate with a long enough key: %v, want it accepted", err)
		}
		return
	}
	requireErrorStatus(t, err, code, status)
	if got := serverErrorDescription(t, err); got != certificateKeyTooShort {
		t.Errorf("description = %q, want %q", got, certificateKeyTooShort)
	}
	if !errors.Is(err, jose.ErrRSAKeyTooSmall) {
		t.Errorf("error = %v, want jose.ErrRSAKeyTooSmall in its cause", err)
	}
}

// TestCertificateClientAuthRefusesAShortRSAKey: a client can't
// authenticate with a certificate whose RSA key is shorter than
// Limits.MinRSAModulusBits (FAPI 2.0 Security Profile §5.4.1: at least
// 2048 bits), although the certificate is the one it registered.
func TestCertificateClientAuthRefusesAShortRSAKey(t *testing.T) {
	for name, tc := range certificateKeyCases() {
		t.Run(name, func(t *testing.T) {
			cert := rsaClientCert(t, tc.bits)
			h := withMinRSAModulusBits(t, newHarnessWithClientAuthSelfSignedTLSAt(t, cert, time.Now()), tc.floor)
			requireCertificateKeyRefused(t, pushCert(h, cert), tc.accepted, server.ErrorInvalidClient, 401)
		})
	}
}

// TestCertificateBindingRefusesAShortRSAKey: no token is bound to a
// certificate whose RSA key is shorter than Limits.MinRSAModulusBits,
// for a client that authenticates another way.
func TestCertificateBindingRefusesAShortRSAKey(t *testing.T) {
	for name, tc := range certificateKeyCases() {
		t.Run(name, func(t *testing.T) {
			h := withMinRSAModulusBits(t, newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainMTLS, true), tc.floor)
			_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
				HTTP:            server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
				PeerCertificate: rsaClientCert(t, tc.bits),
			})
			requireCertificateKeyRefused(t, err, tc.accepted, server.ErrorInvalidRequest, 400)
		})
	}
}
