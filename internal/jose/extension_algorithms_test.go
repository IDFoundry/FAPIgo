package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// extensionKey is a fresh ECDSA key for alg (ES384 or ES512).
func extensionKey(t *testing.T, alg fapi.SignatureAlgorithm) *ecdsa.PrivateKey {
	t.Helper()
	p, _ := ecdsaParamsFor(alg)
	key, err := ecdsa.GenerateKey(p.curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate %v key: %v", alg, err)
	}
	return key
}

// TestSignVerifyExtensionAlgorithms: ES384 and ES512 sign with a P-384
// and a P-521 key into fixed-width R||S signatures of 96 and 132 octets
// (RFC 7518 §3.4), which verify; a signature under the other algorithm's
// name, with a key on another curve, a flipped bit, or one octet more or
// less, doesn't.
func TestSignVerifyExtensionAlgorithms(t *testing.T) {
	for alg, sigLen := range map[fapi.SignatureAlgorithm]int{fapi.ES384: 96, fapi.ES512: 132} {
		t.Run(alg.String(), func(t *testing.T) {
			key := extensionKey(t, alg)
			token, err := Sign(key, Header{Algorithm: alg}, []byte(`{"a":1}`))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			dot := strings.LastIndex(token, ".")
			sig, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
			if err != nil || len(sig) != sigLen {
				t.Fatalf("signature is %d octets (%v), want %d", len(sig), err, sigLen)
			}
			c, err := ParseCompact(token)
			if err != nil {
				t.Fatalf("ParseCompact: %v", err)
			}
			if err := c.Verify(&key.PublicKey, alg); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			checkOtherExtensionAlgorithmRefused(t, c, &key.PublicKey, alg)
			checkTamperedExtensionSignaturesRefused(t, token, sig, &key.PublicKey, alg)
		})
	}
}

// checkOtherExtensionAlgorithmRefused fails the test unless c, which pub
// verifies under alg (ES384 or ES512), is refused under the other
// algorithm's name and with a key on the other's curve.
func checkOtherExtensionAlgorithmRefused(t *testing.T, c Compact, pub *ecdsa.PublicKey, alg fapi.SignatureAlgorithm) {
	t.Helper()
	other := fapi.ES512
	if alg == fapi.ES512 {
		other = fapi.ES384
	}
	if err := c.Verify(pub, other); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Errorf("Verify under %v = %v, want ErrAlgorithmMismatch", other, err)
	}
	if err := c.Verify(&extensionKey(t, other).PublicKey, alg); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("Verify with a key on another curve = %v, want ErrInvalidSignature", err)
	}
}

// checkTamperedExtensionSignaturesRefused fails the test unless token,
// whose signature sig pub verifies under alg, is refused with a bit of
// sig flipped and with one octet less or more.
func checkTamperedExtensionSignaturesRefused(t *testing.T, token string, sig []byte, pub *ecdsa.PublicKey, alg fapi.SignatureAlgorithm) {
	t.Helper()
	flipped := append([]byte(nil), sig...)
	flipped[len(flipped)/2] ^= 0x01
	for name, bad := range map[string][]byte{"a flipped bit": flipped, "one octet short": sig[1:], "one octet more": append(append([]byte(nil), sig...), 0)} {
		tampered, err := ParseCompact(withSignature(token, bad))
		if err != nil {
			t.Fatalf("%s: ParseCompact: %v", name, err)
		}
		if err := tampered.Verify(pub, alg); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: Verify = %v, want ErrInvalidSignature", name, err)
		}
	}
}

// TestSignRefusesTheWrongCurve: Sign refuses a key on another curve than
// the algorithm's, rather than sign with the wrong hash or width.
func TestSignRefusesTheWrongCurve(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		if _, err := Sign(p256, Header{Algorithm: alg}, []byte(`{}`)); err == nil {
			t.Errorf("Sign(%v) with a P-256 key = nil error, want one", alg)
		}
	}
}

// TestExtensionJWKs: a P-384 or P-521 JWK round-trips with its curve's
// "crv" and an RFC 7638 thumbprint over it, parses only under its own
// algorithm, and is refused with a coordinate one octet short of the
// curve's 48 or 66, or a point off the curve.
func TestExtensionJWKs(t *testing.T) {
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		t.Run(alg.String(), func(t *testing.T) {
			key := extensionKey(t, alg)
			jwk, err := NewJWK(&key.PublicKey, alg)
			if err != nil {
				t.Fatalf("NewJWK: %v", err)
			}
			data, err := jwk.MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON: %v", err)
			}
			parsed, err := ParseJWK(data, alg)
			if err != nil {
				t.Fatalf("ParseJWK(%s): %v", data, err)
			}
			if !key.PublicKey.Equal(parsed.PublicKey()) {
				t.Fatalf("ParseJWK = %v, want the key", parsed.PublicKey())
			}
			checkExtensionThumbprint(t, jwk, key, alg)
			checkRefusedUnderOtherAlgorithms(t, data, alg)
			checkBadCoordinatesRefused(t, key, alg)
		})
	}
}

// checkExtensionThumbprint fails the test unless jwk, key's for alg, has
// the RFC 7638 thumbprint of its "crv", "kty", "x" and "y".
func checkExtensionThumbprint(t *testing.T, jwk JWK, key *ecdsa.PrivateKey, alg fapi.SignatureAlgorithm) {
	t.Helper()
	p, _ := ecdsaParamsFor(alg)
	x := base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, p.coordSize)))
	y := base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, p.coordSize)))
	canonical := fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, p.curve.Params().Name, x, y)
	if got, err := jwk.Thumbprint(); err != nil || got != Thumbprint(sha256.Sum256([]byte(canonical))) {
		t.Errorf("Thumbprint = %v, %v; want the SHA-256 of %s", got, err, canonical)
	}
}

// checkRefusedUnderOtherAlgorithms fails the test unless data, a JWK for
// alg, is refused for every other ECDSA algorithm.
func checkRefusedUnderOtherAlgorithms(t *testing.T, data []byte, alg fapi.SignatureAlgorithm) {
	t.Helper()
	p, _ := ecdsaParamsFor(alg)
	for _, other := range []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384, fapi.ES512} {
		if other == alg {
			continue
		}
		if _, err := ParseJWK(data, other); err == nil {
			t.Errorf("ParseJWK under %v = nil error, want the %s key refused", other, p.curve.Params().Name)
		}
	}
}

// checkBadCoordinatesRefused fails the test unless key's JWK for alg is
// refused with an "x" one octet short, and with a "y" that puts the
// point off the curve.
func checkBadCoordinatesRefused(t *testing.T, key *ecdsa.PrivateKey, alg fapi.SignatureAlgorithm) {
	t.Helper()
	p, _ := ecdsaParamsFor(alg)
	xOctets, yOctets := key.X.FillBytes(make([]byte, p.coordSize)), key.Y.FillBytes(make([]byte, p.coordSize))
	x, y := base64.RawURLEncoding.EncodeToString(xOctets), base64.RawURLEncoding.EncodeToString(yOctets)
	short := base64.RawURLEncoding.EncodeToString(xOctets[1:])
	yOctets[len(yOctets)-1] ^= 0x01
	offCurve := base64.RawURLEncoding.EncodeToString(yOctets)
	for name, raw := range map[string]map[string]string{
		"a short x":     {"kty": "EC", "crv": p.curve.Params().Name, "x": short, "y": y},
		"off the curve": {"kty": "EC", "crv": p.curve.Params().Name, "x": x, "y": offCurve},
	} {
		doc, _ := json.Marshal(raw)
		if _, err := ParseJWK(doc, alg); err == nil {
			t.Errorf("ParseJWK(%s) = nil error, want it refused", name)
		}
	}
}

// TestJWKSetInfersExtensionAlgorithms: a JWK Set entry on P-384 or P-521
// without "alg" is a candidate key for ES384 or ES512.
func TestJWKSetInfersExtensionAlgorithms(t *testing.T) {
	var entries []json.RawMessage
	want := map[string]fapi.SignatureAlgorithm{}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		p, _ := ecdsaParamsFor(alg)
		key := extensionKey(t, alg)
		kid := alg.String() + "-key"
		entry, _ := json.Marshal(map[string]string{
			"kty": "EC", "crv": p.curve.Params().Name, "kid": kid,
			"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, p.coordSize))),
			"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, p.coordSize))),
		})
		entries = append(entries, entry)
		want[kid] = alg
	}
	body, _ := json.Marshal(map[string]any{"keys": entries})
	keys, err := ParseJWKSet(body)
	if err != nil || len(keys) != 2 {
		t.Fatalf("ParseJWKSet = %d keys, %v; want 2", len(keys), err)
	}
	for _, k := range keys {
		if k.Algorithm != want[k.KeyID] {
			t.Errorf("key %q: Algorithm = %v, want %v", k.KeyID, k.Algorithm, want[k.KeyID])
		}
	}
}

// TestExtensionAlgorithmsInteroperate: ES384 and ES512 use the hashes
// RFC 7518 §3.4 gives them, SHA-384 and SHA-512, so they interoperate
// with any other implementation: a token signed by hand over that hash
// verifies here, and one signed here verifies by hand. A self-consistent
// wrong hash would pass every round trip within this package and fail
// only against a peer.
func TestExtensionAlgorithmsInteroperate(t *testing.T) {
	for alg, digest := range map[fapi.SignatureAlgorithm]func([]byte) []byte{
		fapi.ES384: func(b []byte) []byte { d := sha512.Sum384(b); return d[:] },
		fapi.ES512: func(b []byte) []byte { d := sha512.Sum512(b); return d[:] },
	} {
		t.Run(alg.String(), func(t *testing.T) {
			p, _ := ecdsaParamsFor(alg)
			key := extensionKey(t, alg)
			b64 := base64.RawURLEncoding
			signingInput := b64.EncodeToString([]byte(`{"alg":"`+alg.String()+`"}`)) + "." + b64.EncodeToString([]byte(`{"a":1}`))
			r, s, err := ecdsa.Sign(rand.Reader, key, digest([]byte(signingInput)))
			if err != nil {
				t.Fatal(err)
			}
			sig := make([]byte, 2*p.coordSize)
			r.FillBytes(sig[:p.coordSize])
			s.FillBytes(sig[p.coordSize:])
			c, err := ParseCompact(signingInput + "." + b64.EncodeToString(sig))
			if err != nil {
				t.Fatalf("ParseCompact: %v", err)
			}
			if err := c.Verify(&key.PublicKey, alg); err != nil {
				t.Fatalf("Verify of a token signed by hand: %v", err)
			}

			token, err := Sign(key, Header{Algorithm: alg}, []byte(`{"a":1}`))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			dot := strings.LastIndex(token, ".")
			raw, err := b64.DecodeString(token[dot+1:])
			if err != nil {
				t.Fatal(err)
			}
			if !ecdsa.Verify(&key.PublicKey, digest([]byte(token[:dot])), new(big.Int).SetBytes(raw[:p.coordSize]), new(big.Int).SetBytes(raw[p.coordSize:])) {
				t.Fatalf("a token signed here doesn't verify by hand over %v's hash", alg)
			}
		})
	}
}
