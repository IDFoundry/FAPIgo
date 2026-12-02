package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The chain an attacker builds to run crypto/x509's path builder to its
// limit of signature checks: CA certificates under two names that
// certify each other, each with its own SAN so the builder treats them
// as distinct, none self-signed. With one key, every signature verifies
// and every path is explored; with a key each, every candidate is still
// tried. It must be refused on its shape, before path building starts.
func TestVerifyAttesterChainRefusesCertificationLoopsBeforePathBuilding(t *testing.T) {
	for name, tc := range map[string]struct {
		oneKey bool
		want   string
	}{
		"one key":    {true, "same public key"},
		"a key each": {false, "same subject"},
	} {
		t.Run(name, func(t *testing.T) {
			ders := certificationLoop(t, tc.oneKey)
			_, _, err := verifyAttesterChain(ders, x509.NewCertPool(), time.Now())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verifyAttesterChain(a certification loop) = %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}

// certificationLoop returns a leaf certified by "A", then nine CA
// certificates alternating "A" and "B", each certified by the other.
func certificationLoop(t *testing.T, oneKey bool) [][]byte {
	t.Helper()
	shared, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issue := func(serial int64, subject, issuer string, isCA bool) []byte {
		t.Helper()
		key := shared
		if !oneKey {
			if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: isCA, BasicConstraintsValid: true, DNSNames: []string{fmt.Sprintf("c%d.example", serial)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{Subject: pkix.Name{CommonName: issuer}}, &key.PublicKey, shared)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	ders := [][]byte{issue(1, "leaf", "A", false)}
	names := []string{"A", "B"}
	for i := range 9 {
		ders = append(ders, issue(int64(i+2), names[i%2], names[(i+1)%2], true))
	}
	return ders
}

func TestCertificateSignaturePolicy(t *testing.T) {
	// A CA-issued P-256 leaf signed with ECDSA-SHA1. Using a fixture lets
	// the same test run in environments that forbid issuing such a leaf.
	const legacyLeaf = "MIIBZjCCAQygAwIBAgIBATAJBgcqhkjOPQQBMBwxGjAYBgNVBAMMEUxlZ2FjeSBmaXh0dXJlIENBMB4XDTI2MTIwMjEyNDgzOVoXDTI2MTIwMzEyNDgzOVowGjEYMBYGA1UEAwwPTGVnYWN5IGF0dGVzdGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ8W0vADlIJFPMCBArQIoU7oTSdgEUOBNQuxCvrk2BYsxnBSZVm+BBV5nR75yjFSDx+8wAAE4kHlGNxetdofRNKNCMEAwHQYDVR0OBBYEFGcE6adFB0BJ+d9FRNUrkMOzRmRzMB8GA1UdIwQYMBaAFADW4u5g4bSd8/mJ2EUFT3zDDw/ZMAkGByqGSM49BAEDSQAwRgIhAJle1EMjMgBlbLSiv8pa2BZiePde6lCG4LY07T2KLp/CAiEA8zSccTtW++3cP+qgHTC+NtWnOSfy0u7uUKHpgmuGqJU="
	der, err := base64.StdEncoding.DecodeString(legacyLeaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyAttesterChain([][]byte{der}, x509.NewCertPool(), time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)); err == nil || !strings.Contains(err.Error(), "unsupported signature algorithm ECDSA-SHA1") {
		t.Fatalf("verifyAttesterChain with a legacy leaf = %v", err)
	}
	for _, alg := range []x509.SignatureAlgorithm{
		x509.UnknownSignatureAlgorithm, x509.MD2WithRSA, x509.MD5WithRSA,
		x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1,
	} {
		if supportedCertificateSignature(alg) {
			t.Errorf("accepted %v", alg)
		}
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA384, x509.PureEd25519} {
		if !supportedCertificateSignature(alg) {
			t.Errorf("refused %v", alg)
		}
	}
}
