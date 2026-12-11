package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// mldsaAlgorithms are the ML-DSA algorithms this package implements.
var mldsaAlgorithms = []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87}

// mldsaKey is a fresh key for alg, ML-DSA-65 or ML-DSA-87.
func mldsaKey(t *testing.T, alg fapi.SignatureAlgorithm) *mldsa.PrivateKey {
	t.Helper()
	p, ok := mldsaParams(alg)
	if !ok {
		t.Fatalf("%v is not an ML-DSA algorithm", alg)
	}
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatalf("generate %v key: %v", alg, err)
	}
	return key
}

// mldsa65Key is a fresh ML-DSA-65 key.
func mldsa65Key(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	return mldsaKey(t, fapi.MLDSA65)
}

// otherMLDSA is the ML-DSA algorithm that isn't alg.
func otherMLDSA(alg fapi.SignatureAlgorithm) fapi.SignatureAlgorithm {
	if alg == fapi.MLDSA65 {
		return fapi.MLDSA87
	}
	return fapi.MLDSA65
}

// splitCompact returns token's signing input and decoded signature.
func splitCompact(t *testing.T, token string) (string, []byte) {
	t.Helper()
	dot := strings.LastIndex(token, ".")
	sig, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	return token[:dot], sig
}

// withSignature returns token with its signature replaced by sig.
func withSignature(token string, sig []byte) string {
	return token[:strings.LastIndex(token, ".")+1] + base64.RawURLEncoding.EncodeToString(sig)
}

// TestSignVerifyMLDSA: ML-DSA-65 and ML-DSA-87 sign the JWS Signing
// Input into a FIPS 204 signature of 3,309 or 4,627 bytes (RFC 9964 §5),
// which verifies; one with a flipped bit, a byte more or less, under
// another algorithm's name (the other ML-DSA one included), or against
// another key doesn't.
func TestSignVerifyMLDSA(t *testing.T) {
	sizes := map[fapi.SignatureAlgorithm]int{fapi.MLDSA65: mldsa.MLDSA65SignatureSize, fapi.MLDSA87: mldsa.MLDSA87SignatureSize}
	for _, alg := range mldsaAlgorithms {
		t.Run(alg.String(), func(t *testing.T) {
			key := mldsaKey(t, alg)
			token, err := Sign(key, Header{Algorithm: alg}, []byte(`{"a":1}`))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			_, sig := splitCompact(t, token)
			if len(sig) != sizes[alg] {
				t.Fatalf("signature is %d bytes, want %d", len(sig), sizes[alg])
			}
			c, err := ParseCompact(token)
			if err != nil {
				t.Fatalf("ParseCompact: %v", err)
			}
			if err := c.Verify(key.Public(), alg); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			for _, other := range []fapi.SignatureAlgorithm{fapi.ES256, otherMLDSA(alg)} {
				if err := c.Verify(key.Public(), other); !errors.Is(err, ErrAlgorithmMismatch) {
					t.Errorf("Verify as %v = %v, want ErrAlgorithmMismatch", other, err)
				}
			}
			if err := c.Verify(mldsaKey(t, alg).Public(), alg); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("Verify with another key = %v, want ErrInvalidSignature", err)
			}

			flipped := append([]byte(nil), sig...)
			flipped[len(flipped)/2] ^= 1
			for name, bad := range map[string][]byte{
				"a flipped bit":   flipped,
				"a byte short":    sig[:len(sig)-1],
				"a byte too many": append(append([]byte(nil), sig...), 0),
			} {
				t.Run(name, func(t *testing.T) {
					c, err := ParseCompact(withSignature(token, bad))
					if err != nil {
						t.Fatalf("ParseCompact: %v", err)
					}
					if err := c.Verify(key.Public(), alg); !errors.Is(err, ErrInvalidSignature) {
						t.Errorf("Verify = %v, want ErrInvalidSignature", err)
					}
				})
			}
		})
	}
}

// TestMLDSAInteroperates checks against crypto/mldsa directly, which a
// self-consistent mistake inside this package (a context string, a
// pre-hash, the wrong parameter set) would pass: a token this package
// signs verifies under mldsa.Verify over its signing input with no
// context, and a signature crypto/mldsa makes that way verifies here.
// One made with a context string doesn't: RFC 9964 §5 requires the
// empty one.
func TestMLDSAInteroperates(t *testing.T) {
	for _, alg := range mldsaAlgorithms {
		t.Run(alg.String(), func(t *testing.T) {
			key := mldsaKey(t, alg)
			token, err := Sign(key, Header{Algorithm: alg}, []byte(`{"sub":"interop"}`))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			input, sig := splitCompact(t, token)
			if err := mldsa.Verify(key.PublicKey(), []byte(input), sig, nil); err != nil {
				t.Fatalf("mldsa.Verify of this package's signature: %v", err)
			}

			for name, tc := range map[string]struct {
				opts *mldsa.Options
				ok   bool
			}{
				"empty context": {nil, true},
				"a context":     {&mldsa.Options{Context: "jose"}, false},
			} {
				t.Run(name, func(t *testing.T) {
					theirs, err := key.Sign(rand.Reader, []byte(input), tc.opts)
					if err != nil {
						t.Fatalf("mldsa Sign: %v", err)
					}
					c, err := ParseCompact(withSignature(token, theirs))
					if err != nil {
						t.Fatalf("ParseCompact: %v", err)
					}
					err = c.Verify(key.Public(), alg)
					if tc.ok && err != nil {
						t.Errorf("Verify = %v, want nil", err)
					}
					if !tc.ok && !errors.Is(err, ErrInvalidSignature) {
						t.Errorf("Verify = %v, want ErrInvalidSignature", err)
					}
				})
			}
		})
	}
}

// shortSigner is an ML-DSA signer returning a signature a byte short,
// as a faulty KMS might.
type shortSigner struct{ key *mldsa.PrivateKey }

func (s shortSigner) Public() crypto.PublicKey { return s.key.Public() }
func (s shortSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.key.Sign(r, msg, opts)
	return sig[:len(sig)-1], err
}

// TestSignMLDSARefusesTheWrongKey: ML-DSA-65 and ML-DSA-87 are each
// refused with a key of another type or parameter set (the other one's
// included), and when the signer returns a signature of the wrong
// length; an ML-DSA key is refused for ES256.
func TestSignMLDSARefusesTheWrongKey(t *testing.T) {
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generate ML-DSA-44 key: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	for name, tc := range map[string]struct {
		signer crypto.Signer
		alg    fapi.SignatureAlgorithm
	}{
		"an ML-DSA-44 key":               {ml44, fapi.MLDSA65},
		"an ECDSA key":                   {ec, fapi.MLDSA65},
		"a short signature":              {shortSigner{mldsa65Key(t)}, fapi.MLDSA65},
		"an ML-DSA-65 key for ES256":     {mldsa65Key(t), fapi.ES256},
		"an ML-DSA-87 key for ML-DSA-65": {mldsaKey(t, fapi.MLDSA87), fapi.MLDSA65},
		"an ML-DSA-65 key for ML-DSA-87": {mldsa65Key(t), fapi.MLDSA87},
		"an ML-DSA-44 key for ML-DSA-87": {ml44, fapi.MLDSA87},
		"a short ML-DSA-87 signature":    {shortSigner{mldsaKey(t, fapi.MLDSA87)}, fapi.MLDSA87},
		"an ML-DSA-87 key for ES256":     {mldsaKey(t, fapi.MLDSA87), fapi.ES256},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Sign(tc.signer, Header{Algorithm: tc.alg}, []byte(`{}`)); err == nil {
				t.Fatalf("Sign = nil error, want a refusal")
			}
		})
	}

	// Verification under each refuses a key of another parameter set as
	// well.
	for _, alg := range mldsaAlgorithms {
		token, err := Sign(mldsaKey(t, alg), Header{Algorithm: alg}, []byte(`{}`))
		if err != nil {
			t.Fatalf("Sign %v: %v", alg, err)
		}
		c, err := ParseCompact(token)
		if err != nil {
			t.Fatalf("ParseCompact: %v", err)
		}
		for name, pub := range map[string]crypto.PublicKey{"ML-DSA-44": ml44.Public(), otherMLDSA(alg).String(): mldsaKey(t, otherMLDSA(alg)).Public()} {
			if err := c.Verify(pub, alg); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("Verify %v with an %s key = %v, want ErrInvalidSignature", alg, name, err)
			}
		}
	}
}

// akpJWK is an AKP JWK's JSON with members, alongside a "kty" of AKP.
func akpJWK(members string) []byte {
	return []byte(`{"kty":"AKP",` + members + `}`)
}

// TestMLDSAJWK covers the AKP key type (RFC 9964 §3), for ML-DSA-65 and
// ML-DSA-87: a key marshals with "alg" and "pub" and parses back for its
// own algorithm only; its thumbprint covers alg, kty and pub (§6); and a
// key without "alg" or with another one, with "pub" of the wrong size
// (the other parameter set's included), or carrying "priv", is refused,
// as is an ML-DSA-44 key given for either.
func TestMLDSAJWK(t *testing.T) {
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generate ML-DSA-44 key: %v", err)
	}
	for _, alg := range mldsaAlgorithms {
		t.Run(alg.String(), func(t *testing.T) {
			key := mldsaKey(t, alg)
			jwk, err := NewJWK(key.Public(), alg)
			if err != nil {
				t.Fatalf("NewJWK: %v", err)
			}
			raw, err := json.Marshal(jwk.WithKeyID("k1"))
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			var members map[string]string
			if err := json.Unmarshal(raw, &members); err != nil {
				t.Fatalf("unmarshal %s: %v", raw, err)
			}
			pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			for name, want := range map[string]string{"kty": "AKP", "alg": alg.String(), "pub": pub, "use": "sig", "kid": "k1"} {
				if members[name] != want {
					t.Errorf("marshalled %s = %.40q, want %.40q", name, members[name], want)
				}
			}
			if len(members) != 5 {
				t.Errorf("marshalled members %v, want kty, alg, pub, use and kid only", members)
			}

			parsed, err := ParseJWK(raw, alg)
			if err != nil {
				t.Fatalf("ParseJWK: %v", err)
			}
			if !key.PublicKey().Equal(parsed.PublicKey()) {
				t.Errorf("ParseJWK gave another key")
			}

			thumb, err := jwk.Thumbprint()
			if err != nil {
				t.Fatalf("Thumbprint: %v", err)
			}
			want := sha256.Sum256(fmt.Appendf(nil, `{"alg":%q,"kty":"AKP","pub":%q}`, alg.String(), pub))
			if thumb != Thumbprint(want) {
				t.Errorf("Thumbprint = %s, want the SHA-256 of alg, kty and pub", thumb)
			}

			other := otherMLDSA(alg)
			otherPub := base64.RawURLEncoding.EncodeToString(mldsaKey(t, other).PublicKey().Bytes())
			name := alg.String()
			for desc, tc := range map[string]struct {
				data []byte
				alg  fapi.SignatureAlgorithm
			}{
				"parsed for ES256":            {raw, fapi.ES256},
				"parsed for the other ML-DSA": {raw, other},
				"no alg":                      {akpJWK(`"pub":"` + pub + `"`), alg},
				"another alg":                 {akpJWK(`"alg":"ML-DSA-44","pub":"` + pub + `"`), alg},
				"the other ML-DSA's alg":      {akpJWK(`"alg":"` + other.String() + `","pub":"` + pub + `"`), alg},
				"the other ML-DSA's pub":      {akpJWK(`"alg":"` + name + `","pub":"` + otherPub + `"`), alg},
				"no pub":                      {akpJWK(`"alg":"` + name + `"`), alg},
				"a short pub":                 {akpJWK(`"alg":"` + name + `","pub":"` + pub[:len(pub)-4] + `"`), alg},
				"a pub not base64url":         {akpJWK(`"alg":"` + name + `","pub":"` + strings.Repeat("+", len(pub)) + `"`), alg},
				"a priv":                      {akpJWK(`"alg":"` + name + `","pub":"` + pub + `","priv":"` + base64.RawURLEncoding.EncodeToString(key.Bytes()) + `"`), alg},
			} {
				t.Run(desc, func(t *testing.T) {
					if _, err := ParseJWK(tc.data, tc.alg); err == nil {
						t.Fatalf("ParseJWK = nil error, want a refusal")
					}
				})
			}
			if _, err := ParseJWK(akpJWK(`"alg":"`+name+`","pub":"`+pub+`","priv":"AA"`), alg); !errors.Is(err, ErrPrivateKeyMaterial) {
				t.Errorf("ParseJWK with priv = %v, want ErrPrivateKeyMaterial", err)
			}
			for keyName, pub := range map[string]crypto.PublicKey{"ML-DSA-44": ml44.Public(), other.String(): mldsaKey(t, other).Public()} {
				if _, err := NewJWK(pub, alg); err == nil {
					t.Errorf("NewJWK(an %s key, %v) = nil error, want a refusal", keyName, alg)
				}
			}
		})
	}
}

// TestJWKSetMLDSA: a JWK Set's AKP entry naming ML-DSA-65 or ML-DSA-87
// is a key for it. One without "alg" is skipped with a reason, since the
// key type alone names no algorithm (RFC 9964 §3), and so are one naming
// ML-DSA-87 with an ML-DSA-65 key's "pub", and one for ML-DSA-44, which
// this module doesn't implement.
func TestJWKSetMLDSA(t *testing.T) {
	pub65 := base64.RawURLEncoding.EncodeToString(mldsa65Key(t).PublicKey().Bytes())
	pub87 := base64.RawURLEncoding.EncodeToString(mldsaKey(t, fapi.MLDSA87).PublicKey().Bytes())
	set := `{"keys":[` +
		`{"kty":"AKP","kid":"ml65","alg":"ML-DSA-65","pub":"` + pub65 + `"},` +
		`{"kty":"AKP","kid":"ml87","alg":"ML-DSA-87","pub":"` + pub87 + `"},` +
		`{"kty":"AKP","kid":"no-alg","pub":"` + pub65 + `"},` +
		`{"kty":"AKP","kid":"87-with-65","alg":"ML-DSA-87","pub":"` + pub65 + `"},` +
		`{"kty":"AKP","kid":"ml44","alg":"ML-DSA-44","pub":"` + pub65 + `"}]}`
	keys, skipped, err := ParseJWKSetWithSkips([]byte(set))
	if err != nil {
		t.Fatalf("ParseJWKSetWithSkips: %v", err)
	}
	if len(keys) != 2 || keys[0].KeyID != "ml65" || keys[0].Algorithm != fapi.MLDSA65 || keys[1].KeyID != "ml87" || keys[1].Algorithm != fapi.MLDSA87 {
		t.Fatalf("keys = %+v, want ml65 for ML-DSA-65 and ml87 for ML-DSA-87", keys)
	}
	var skippedIDs []string
	for _, s := range skipped {
		skippedIDs = append(skippedIDs, s.KeyID)
	}
	if strings.Join(skippedIDs, ",") != "no-alg,87-with-65,ml44" {
		t.Errorf("skipped %v, want no-alg, 87-with-65 and ml44", skippedIDs)
	}
}

// TestCheckAlgorithmAvailable: ML-DSA-65 and ML-DSA-87 are available
// except in a build on version v1.0.0 of the FIPS 140-3 Go Cryptographic
// Module, which has no ML-DSA (GOFIPS140=v1.0.0 go test runs the other
// case); every other algorithm always is.
func TestCheckAlgorithmAvailable(t *testing.T) {
	for _, alg := range mldsaAlgorithms {
		err := CheckAlgorithmAvailable(alg)
		if fips140.Version() == "v1.0.0" {
			if err == nil {
				t.Errorf("CheckAlgorithmAvailable(%v) under the v1.0.0 module = nil, want an error", alg)
			}
		} else if err != nil {
			t.Errorf("CheckAlgorithmAvailable(%v) = %v, want nil", alg, err)
		}
	}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.ES384} {
		if err := CheckAlgorithmAvailable(alg); err != nil {
			t.Errorf("CheckAlgorithmAvailable(%v) = %v, want nil", alg, err)
		}
	}
}
