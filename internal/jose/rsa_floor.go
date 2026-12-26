package jose

import (
	"crypto"
	"crypto/rsa"
	"fmt"
)

// MinRSAModulusBits is the smallest RSA modulus this package ever
// accepts, for PS256 and RSA-OAEP-256 alike: FAPI 2.0 Security Profile
// §5.4.1 requires RSA keys of at least 2048 bits.
const MinRSAModulusBits = 2048

// MaxRSAModulusFloor is the highest floor RSAModulusFloor accepts. It is
// the ceiling for a caller's key (maxCallerRSAModulusBits): a higher
// floor would refuse every RSA key a client could present.
const MaxRSAModulusFloor = maxCallerRSAModulusBits

// RSAModulusFloor returns the RSA floor a role's
// Limits.MinRSAModulusBits sets: MinRSAModulusBits for zero, and
// configured itself from MinRSAModulusBits to MaxRSAModulusFloor. Any
// other value is an error.
func RSAModulusFloor(configured int) (int, error) {
	if configured == 0 {
		return MinRSAModulusBits, nil
	}
	if configured < MinRSAModulusBits || configured > MaxRSAModulusFloor {
		return 0, fmt.Errorf("must be zero (%d bits) or from %d to %d bits, got %d", MinRSAModulusBits, MinRSAModulusBits, MaxRSAModulusFloor, configured)
	}
	return configured, nil
}

// CheckRSAModulusFloor refuses pub when it is an RSA key whose modulus
// is shorter than minBits, with an error wrapping ErrRSAKeyTooSmall. Any
// other key passes unchanged: the algorithm's own checks still apply
// when it's used. A minBits under MinRSAModulusBits is taken as
// MinRSAModulusBits.
//
// The floor is a policy of whoever uses the key, not a property of the
// key, so it is checked where a key is chosen for a signature or an
// encryption rather than where a JWK Set is parsed: one JWK Set can
// serve verifiers with different floors.
func CheckRSAModulusFloor(pub crypto.PublicKey, minBits int) error {
	key, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil
	}
	if key == nil {
		key = &rsa.PublicKey{}
	}
	minBits = max(minBits, MinRSAModulusBits)
	if key.N != nil && key.N.BitLen() >= minBits {
		return nil
	}
	bits := 0
	if key.N != nil {
		bits = key.N.BitLen()
	}
	return fmt.Errorf("%w: %d bits, at least %d required", ErrRSAKeyTooSmall, bits, minBits)
}
