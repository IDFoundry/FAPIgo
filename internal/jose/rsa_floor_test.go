package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"
)

func TestRSAModulusFloor(t *testing.T) {
	for _, tc := range []struct {
		configured, want int
		ok               bool
	}{
		{0, 2048, true}, {2048, 2048, true}, {3072, 3072, true}, {4096, 4096, true},
		{-1, 0, false}, {1, 0, false}, {2047, 0, false}, {4097, 0, false}, {8192, 0, false},
	} {
		got, err := RSAModulusFloor(tc.configured)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("RSAModulusFloor(%d) = %d, %v; want %d, ok %v", tc.configured, got, err, tc.want, tc.ok)
		}
	}
}

// rsaKeyOfBits is an RSA public key whose modulus is exactly bits long
// (2^bits - 1): CheckRSAModulusFloor reads only its length.
func rsaKeyOfBits(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits)), big.NewInt(1)), E: 65537}
}

func TestCheckRSAModulusFloor(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		key     any
		minBits int
		ok      bool
	}{
		"3072 bits at a 3072-bit floor": {rsaKeyOfBits(3072), 3072, true},
		"3071 bits at a 3072-bit floor": {rsaKeyOfBits(3071), 3072, false},
		"4096 bits at a 3072-bit floor": {rsaKeyOfBits(4096), 3072, true},
		"2048 bits, floor zero":         {rsaKeyOfBits(2048), 0, true},
		"2047 bits, floor zero":         {rsaKeyOfBits(2047), 0, false},
		"2047 bits, floor under 2048":   {rsaKeyOfBits(2047), 1024, false},
		"no modulus":                    {&rsa.PublicKey{E: 65537}, 2048, false},
		"an EC key at a 4096-bit floor": {&ecKey.PublicKey, 4096, true},
		"no key at all, 4096-bit floor": {nil, 4096, true},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckRSAModulusFloor(tc.key, tc.minBits)
			if tc.ok && err != nil {
				t.Fatalf("CheckRSAModulusFloor = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrRSAKeyTooSmall) {
				t.Fatalf("CheckRSAModulusFloor = %v, want ErrRSAKeyTooSmall", err)
			}
		})
	}
}
