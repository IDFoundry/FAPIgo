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

// mldsa65Key is a fresh ML-DSA-65 key.
func mldsa65Key(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	return key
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

// TestSignVerifyMLDSA65: ML-DSA-65 signs the JWS Signing Input into a
// 3,309-byte FIPS 204 signature (RFC 9964 §5), which verifies; one with
// a flipped bit, a byte more or less, under another algorithm's name, or
// against another key doesn't.
func TestSignVerifyMLDSA65(t *testing.T) {
	key := mldsa65Key(t)
	token, err := Sign(key, Header{Algorithm: fapi.MLDSA65}, []byte(`{"a":1}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	_, sig := splitCompact(t, token)
	if len(sig) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(sig), mldsa.MLDSA65SignatureSize)
	}
	c, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := c.Verify(key.Public(), fapi.MLDSA65); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := c.Verify(key.Public(), fapi.ES256); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Errorf("Verify as ES256 = %v, want ErrAlgorithmMismatch", err)
	}
	if err := c.Verify(mldsa65Key(t).Public(), fapi.MLDSA65); !errors.Is(err, ErrInvalidSignature) {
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
			if err := c.Verify(key.Public(), fapi.MLDSA65); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("Verify = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

// TestMLDSA65Interoperates checks against crypto/mldsa directly, which a
// self-consistent mistake inside this package (a context string, a
// pre-hash) would pass: a token this package signs verifies under
// mldsa.Verify over its signing input with no context, and a signature
// crypto/mldsa makes that way verifies here. One made with a context
// string doesn't: RFC 9964 §5 requires the empty one.
func TestMLDSA65Interoperates(t *testing.T) {
	key := mldsa65Key(t)
	token, err := Sign(key, Header{Algorithm: fapi.MLDSA65}, []byte(`{"sub":"interop"}`))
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
			err = c.Verify(key.Public(), fapi.MLDSA65)
			if tc.ok && err != nil {
				t.Errorf("Verify = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("Verify = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

// shortSigner is an ML-DSA-65 signer returning a signature a byte short,
// as a faulty KMS might.
type shortSigner struct{ key *mldsa.PrivateKey }

func (s shortSigner) Public() crypto.PublicKey { return s.key.Public() }
func (s shortSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.key.Sign(r, msg, opts)
	return sig[:len(sig)-1], err
}

// TestSignMLDSA65RefusesTheWrongKey: ML-DSA-65 is refused with a key of
// another type or parameter set, and when the signer returns a
// signature of the wrong length; an ML-DSA key is refused for ES256.
func TestSignMLDSA65RefusesTheWrongKey(t *testing.T) {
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
		"an ML-DSA-44 key":           {ml44, fapi.MLDSA65},
		"an ECDSA key":               {ec, fapi.MLDSA65},
		"a short signature":          {shortSigner{mldsa65Key(t)}, fapi.MLDSA65},
		"an ML-DSA-65 key for ES256": {mldsa65Key(t), fapi.ES256},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Sign(tc.signer, Header{Algorithm: tc.alg}, []byte(`{}`)); err == nil {
				t.Fatalf("Sign = nil error, want a refusal")
			}
		})
	}

	// Verification under ML-DSA-65 refuses an ML-DSA-44 key as well.
	token, err := Sign(mldsa65Key(t), Header{Algorithm: fapi.MLDSA65}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	c, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := c.Verify(ml44.Public(), fapi.MLDSA65); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("Verify with an ML-DSA-44 key = %v, want ErrInvalidSignature", err)
	}
}

// akpJWK is an AKP JWK's JSON with members, alongside a "kty" of AKP.
func akpJWK(members string) []byte {
	return []byte(`{"kty":"AKP",` + members + `}`)
}

// TestMLDSA65JWK covers the AKP key type (RFC 9964 §3): a key marshals
// with "alg" and "pub" and parses back for ML-DSA-65 only; its
// thumbprint covers alg, kty and pub (§6); and a key without "alg" or
// with another one, with "pub" of the wrong size, or carrying "priv",
// is refused, as is an ML-DSA-44 key given for ML-DSA-65.
func TestMLDSA65JWK(t *testing.T) {
	key := mldsa65Key(t)
	jwk, err := NewJWK(key.Public(), fapi.MLDSA65)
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
	for name, want := range map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "pub": pub, "use": "sig", "kid": "k1"} {
		if members[name] != want {
			t.Errorf("marshalled %s = %.40q, want %.40q", name, members[name], want)
		}
	}
	if len(members) != 5 {
		t.Errorf("marshalled members %v, want kty, alg, pub, use and kid only", members)
	}

	parsed, err := ParseJWK(raw, fapi.MLDSA65)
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
	want := sha256.Sum256(fmt.Appendf(nil, `{"alg":"ML-DSA-65","kty":"AKP","pub":%q}`, pub))
	if thumb != Thumbprint(want) {
		t.Errorf("Thumbprint = %s, want the SHA-256 of alg, kty and pub", thumb)
	}

	for name, data := range map[string][]byte{
		"parsed for ES256":    raw,
		"no alg":              akpJWK(`"pub":"` + pub + `"`),
		"another alg":         akpJWK(`"alg":"ML-DSA-44","pub":"` + pub + `"`),
		"no pub":              akpJWK(`"alg":"ML-DSA-65"`),
		"a short pub":         akpJWK(`"alg":"ML-DSA-65","pub":"` + pub[:len(pub)-4] + `"`),
		"a pub not base64url": akpJWK(`"alg":"ML-DSA-65","pub":"` + strings.Repeat("+", len(pub)) + `"`),
		"a priv":              akpJWK(`"alg":"ML-DSA-65","pub":"` + pub + `","priv":"` + base64.RawURLEncoding.EncodeToString(key.Bytes()) + `"`),
	} {
		t.Run(name, func(t *testing.T) {
			alg := fapi.MLDSA65
			if name == "parsed for ES256" {
				alg = fapi.ES256
			}
			if _, err := ParseJWK(data, alg); err == nil {
				t.Fatalf("ParseJWK = nil error, want a refusal")
			}
		})
	}
	if _, err := ParseJWK(akpJWK(`"alg":"ML-DSA-65","pub":"`+pub+`","priv":"AA"`), fapi.MLDSA65); !errors.Is(err, ErrPrivateKeyMaterial) {
		t.Errorf("ParseJWK with priv = %v, want ErrPrivateKeyMaterial", err)
	}
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generate ML-DSA-44 key: %v", err)
	}
	if _, err := NewJWK(ml44.Public(), fapi.MLDSA65); err == nil {
		t.Errorf("NewJWK(an ML-DSA-44 key, ML-DSA-65) = nil error, want a refusal")
	}
}

// TestJWKSetMLDSA65: a JWK Set's AKP entry naming ML-DSA-65 is a key for
// it. One without "alg" is skipped with a reason, since the key type
// alone names no algorithm (RFC 9964 §3), and so is one for ML-DSA-44,
// which this module doesn't implement.
func TestJWKSetMLDSA65(t *testing.T) {
	pub := base64.RawURLEncoding.EncodeToString(mldsa65Key(t).PublicKey().Bytes())
	set := `{"keys":[` +
		`{"kty":"AKP","kid":"ml65","alg":"ML-DSA-65","pub":"` + pub + `"},` +
		`{"kty":"AKP","kid":"no-alg","pub":"` + pub + `"},` +
		`{"kty":"AKP","kid":"ml44","alg":"ML-DSA-44","pub":"` + pub + `"}]}`
	keys, skipped, err := ParseJWKSetWithSkips([]byte(set))
	if err != nil {
		t.Fatalf("ParseJWKSetWithSkips: %v", err)
	}
	if len(keys) != 1 || keys[0].KeyID != "ml65" || keys[0].Algorithm != fapi.MLDSA65 {
		t.Fatalf("keys = %+v, want only ml65 for ML-DSA-65", keys)
	}
	var skippedIDs []string
	for _, s := range skipped {
		skippedIDs = append(skippedIDs, s.KeyID)
	}
	if strings.Join(skippedIDs, ",") != "no-alg,ml44" {
		t.Errorf("skipped %v, want no-alg and ml44", skippedIDs)
	}
}

// TestCheckAlgorithmAvailable: ML-DSA-65 is available except in a build
// on version v1.0.0 of the FIPS 140-3 Go Cryptographic Module, which has
// no ML-DSA (GOFIPS140=v1.0.0 go test runs the other case); every other
// algorithm always is.
func TestCheckAlgorithmAvailable(t *testing.T) {
	err := CheckAlgorithmAvailable(fapi.MLDSA65)
	if fips140.Version() == "v1.0.0" {
		if err == nil {
			t.Fatalf("CheckAlgorithmAvailable(ML-DSA-65) under the v1.0.0 module = nil, want an error")
		}
	} else if err != nil {
		t.Fatalf("CheckAlgorithmAvailable(ML-DSA-65) = %v, want nil", err)
	}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.ES384} {
		if err := CheckAlgorithmAvailable(alg); err != nil {
			t.Errorf("CheckAlgorithmAvailable(%v) = %v, want nil", alg, err)
		}
	}
}
