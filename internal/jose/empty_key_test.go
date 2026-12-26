package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// TestVerifyRefusesAnEmptyKey: an empty key of the algorithm's own type
// is a signature that doesn't verify, not a panic.
func TestVerifyRefusesAnEmptyKey(t *testing.T) {
	for name, tc := range map[string]struct {
		alg fapi.SignatureAlgorithm
		pub crypto.PublicKey
		sig int
	}{
		"nil ECDSA key":       {fapi.ES256, (*ecdsa.PublicKey)(nil), 64},
		"zero ECDSA key":      {fapi.ES256, &ecdsa.PublicKey{}, 64},
		"ECDSA key without X": {fapi.ES256, &ecdsa.PublicKey{Curve: elliptic.P256(), Y: big.NewInt(1)}, 64},
		"ECDSA key without Y": {fapi.ES256, &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1)}, 64},
		"nil RSA key":         {fapi.PS256, (*rsa.PublicKey)(nil), 256},
		"zero RSA key":        {fapi.PS256, &rsa.PublicKey{}, 256},
		"nil ML-DSA key":      {fapi.MLDSA65, (*mldsa.PublicKey)(nil), mldsa.MLDSA65().SignatureSize()},
	} {
		t.Run(name, func(t *testing.T) {
			c := Compact{Header: Header{Algorithm: tc.alg}, signingInput: []byte("e30.e30"), signature: append(make([]byte, tc.sig-1), 1)}
			if err := c.Verify(tc.pub, tc.alg); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

// TestRSAFloorRefusesAnEmptyKey: an empty RSA key is under every floor.
func TestRSAFloorRefusesAnEmptyKey(t *testing.T) {
	for _, pub := range []*rsa.PublicKey{nil, {}} {
		if err := CheckRSAModulusFloor(pub, 0); !errors.Is(err, ErrRSAKeyTooSmall) {
			t.Errorf("CheckRSAModulusFloor(%v) = %v, want ErrRSAKeyTooSmall", pub, err)
		}
	}
}
