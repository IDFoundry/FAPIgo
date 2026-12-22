package jose

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// ed25519Encoding encodes y (below 2^255) little-endian with x's sign
// in the top bit.
func ed25519Encoding(y *big.Int, sign bool) []byte {
	be := y.FillBytes(make([]byte, 32))
	le := reverse(be)
	if sign {
		le[31] |= 0x80
	}
	return le
}

func okpJWK(x []byte) []byte {
	return []byte(fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, base64.RawURLEncoding.EncodeToString(x)))
}

// TestIdentityEd25519KeyForgesWithoutTheCheck pins the threat the check
// exists for: crypto/ed25519 accepts the identity point as a public key,
// and then R = identity, s = 0 verifies over any message.
func TestIdentityEd25519KeyForgesWithoutTheCheck(t *testing.T) {
	identity := ed25519Encoding(big.NewInt(1), false)
	forged := append(append([]byte{}, identity...), make([]byte, 32)...)
	msg := []byte("any message at all")
	if !ed25519.Verify(ed25519.PublicKey(identity), msg, forged) {
		t.Fatal("crypto/ed25519 refused the identity-key forgery; the premise of this test no longer holds")
	}
	if err := verifyEdDSA(ed25519.PublicKey(identity), msg, forged); err == nil {
		t.Fatal("verifyEdDSA accepted a forged signature for the identity key")
	}
}

func TestEd25519RefusesSmallOrderKeys(t *testing.T) {
	if len(ed25519SmallOrderY) != 5 {
		t.Fatalf("small-order y values = %d, want 5", len(ed25519SmallOrderY))
	}
	for i, y := range ed25519SmallOrderY {
		for _, sign := range []bool{false, true} {
			t.Run(fmt.Sprintf("y%d sign=%v", i, sign), func(t *testing.T) {
				enc := ed25519Encoding(y, sign)
				if _, err := ParseJWK(okpJWK(enc), fapi.EdDSA); err == nil || !strings.Contains(err.Error(), "small order") {
					t.Fatalf("ParseJWK(small-order key) error = %v, want small order", err)
				}
				if err := verifyEdDSA(ed25519.PublicKey(enc), []byte("m"), make([]byte, ed25519.SignatureSize)); err == nil || !strings.Contains(err.Error(), "small order") {
					t.Fatalf("verifyEdDSA(small-order key) error = %v, want small order", err)
				}
			})
		}
	}
}

func TestEd25519RefusesNonCanonicalKeys(t *testing.T) {
	for name, y := range map[string]*big.Int{
		"y = p":       new(big.Int).Set(ed25519P),
		"y = p + 1":   new(big.Int).Add(ed25519P, big.NewInt(1)),
		"y = p + 2":   new(big.Int).Add(ed25519P, big.NewInt(2)),
		"y = 2^255-1": new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1)),
	} {
		t.Run(name, func(t *testing.T) {
			enc := ed25519Encoding(y, false)
			if _, err := ParseJWK(okpJWK(enc), fapi.EdDSA); err == nil || !strings.Contains(err.Error(), "canonical") {
				t.Fatalf("ParseJWK(non-canonical key) error = %v, want not canonical", err)
			}
		})
	}
}

func TestEd25519AcceptsGeneratedKeys(t *testing.T) {
	for i := 0; i < 32; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if _, err := ParseJWK(okpJWK(pub), fapi.EdDSA); err != nil {
			t.Fatalf("ParseJWK(generated key): %v", err)
		}
		msg := []byte("signed message")
		if err := verifyEdDSA(pub, msg, ed25519.Sign(priv, msg)); err != nil {
			t.Fatalf("verifyEdDSA(generated key): %v", err)
		}
	}
}

// ed25519L is L, the prime order of the Ed25519 base point,
// 2^252 + 27742317777372353535851937790883648493 (RFC 8032 §5.1).
var ed25519L, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// TestEd25519RefusesNonCanonicalS: RFC 8032 §5.1.7 has a verifier refuse
// a signature whose S, its second 32 octets read little-endian, isn't
// below L. S + kL satisfies the verification equation exactly as S
// does, since [S + kL]B = [S]B, so accepting it would turn one valid
// signature into up to fifteen others over the same message: a token
// whose bytes change while its signature still verifies. This module
// relies on crypto/ed25519 to refuse them; the test pins that the
// refusal holds through ParseCompact and Verify, under both the EdDSA
// and the Ed25519 name, for every multiple of L that fits in 256 bits,
// while the canonical signature beside them verifies.
func TestEd25519RefusesNonCanonicalS(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.Ed25519} {
		t.Run(alg.String(), func(t *testing.T) {
			token, err := Sign(priv, Header{Algorithm: alg}, []byte(`{"sub":"canonical"}`))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			c, err := ParseCompact(token)
			if err != nil {
				t.Fatalf("ParseCompact: %v", err)
			}
			if err := c.Verify(priv.Public(), alg); err != nil {
				t.Fatalf("Verify of the canonical signature: %v", err)
			}
			checkMalleatedSRefused(t, token, priv.Public(), alg)
		})
	}
}

// checkMalleatedSRefused fails the test unless token, which pub verifies
// under alg, is refused with S + kL in place of its signature's S, for
// every k with which that fits in 256 bits.
func checkMalleatedSRefused(t *testing.T, token string, pub crypto.PublicKey, alg fapi.SignatureAlgorithm) {
	t.Helper()
	_, sig := splitCompact(t, token)
	s := new(big.Int).SetBytes(reverse(sig[32:]))
	if s.Cmp(ed25519L) >= 0 {
		t.Fatalf("Sign produced S = %v, not below L", s)
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 256)
	tried := 0
	for k := int64(1); ; k++ {
		sk := new(big.Int).Add(s, new(big.Int).Mul(big.NewInt(k), ed25519L))
		if sk.Cmp(limit) >= 0 {
			break
		}
		tried++
		malleated := append(append([]byte(nil), sig[:32]...), reverse(sk.FillBytes(make([]byte, 32)))...)
		c, err := ParseCompact(withSignature(token, malleated))
		if err != nil {
			t.Fatalf("S + %dL: ParseCompact: %v", k, err)
		}
		if err := c.Verify(pub, alg); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("S + %dL: Verify = %v, want ErrInvalidSignature", k, err)
		}
	}
	// L is just above 2^252, so at least fourteen multiples fit.
	if tried < 14 {
		t.Fatalf("tried %d multiples of L, want at least 14", tried)
	}
}
