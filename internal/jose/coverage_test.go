package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// fakeOversizedRSASigner satisfies crypto.Signer with a fabricated
// oversized public key (oversizedRSAPublicKey, jwk_test.go) and a Sign
// method that must never actually be reached — signRSAPSS's ceiling
// check has to reject before ever calling it.
type fakeOversizedRSASigner struct{ pub *rsa.PublicKey }

func (f fakeOversizedRSASigner) Public() crypto.PublicKey { return f.pub }

func (f fakeOversizedRSASigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	panic("signRSAPSS must reject an oversized key before calling Sign")
}

// TestSignEmbedsMatchingHeaderJWK covers the header.JWK-embedding branch
// of marshalHeader (and, on the read side, parseHeader's matching
// branch) directly — DPoP's own proof creation exercises this same code
// path, but that's a different package, so it doesn't count toward this
// package's own coverage; this proves the embedding round-trips
// correctly using only jose's public API.
func TestSignEmbedsMatchingHeaderJWK(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwk, err := NewJWK(&priv.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}

	token, err := Sign(priv, Header{Algorithm: fapi.ES256, Type: "dpop+jwt", JWK: &jwk}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if compact.Header.JWK == nil {
		t.Fatalf("parsed header has no embedded JWK")
	}
	pub, ok := compact.Header.JWK.PublicKey().(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&priv.PublicKey) {
		t.Fatalf("embedded JWK public key does not match signer")
	}
	if err := compact.Verify(&priv.PublicKey, fapi.ES256); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestSignRejectsInvalidAlgorithm(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if _, err := Sign(priv, Header{Algorithm: 0}, []byte(`{}`)); err == nil {
		t.Fatalf("Sign(invalid algorithm) = nil error, want error")
	}
}

func TestSignRejectsNilSigner(t *testing.T) {
	if _, err := Sign(nil, Header{Algorithm: fapi.ES256}, []byte(`{}`)); err == nil {
		t.Fatalf("Sign(nil signer) = nil error, want error")
	}
}

func TestSignRejectsEmptyPayload(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if _, err := Sign(priv, Header{Algorithm: fapi.ES256}, []byte{}); err == nil {
		t.Fatalf("Sign(empty payload) = nil error, want error")
	}
	if _, err := Sign(priv, Header{Algorithm: fapi.ES256}, nil); err == nil {
		t.Fatalf("Sign(nil payload) = nil error, want error")
	}
}

func TestJWKAlgorithm(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwk, err := NewJWK(&priv.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	if jwk.Algorithm() != fapi.ES256 {
		t.Fatalf("Algorithm() = %v, want ES256", jwk.Algorithm())
	}
}

func TestNewJWKRejectsWrongCurve(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p384 key: %v", err)
	}
	if _, err := NewJWK(&priv.PublicKey, fapi.ES256); err == nil {
		t.Fatalf("NewJWK(P-384 key, ES256) = nil error, want error")
	}
}

func TestParseJWKRejectsUnsupportedCurve(t *testing.T) {
	raw := `{"kty":"EC","crv":"P-384","x":"AAAA","y":"AAAA"}`
	if _, err := ParseJWK([]byte(raw), fapi.ES256); err == nil {
		t.Fatalf("ParseJWK(unsupported curve) = nil error, want error")
	}
}

func TestParseJWKRejectsUnsupportedKeyType(t *testing.T) {
	raw := `{"kty":"oct","k":"AAAA"}`
	if _, err := ParseJWK([]byte(raw), fapi.ES256); err == nil {
		t.Fatalf("ParseJWK(kty=oct) = nil error, want error")
	}
}

func TestParseJWKRejectsMalformedECCoordinates(t *testing.T) {
	cases := map[string]string{
		"bad x":   `{"kty":"EC","crv":"P-256","x":"not-base64!!","y":"AAAA"}`,
		"bad y":   `{"kty":"EC","crv":"P-256","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","y":"not-base64!!"}`,
		"empty x": `{"kty":"EC","crv":"P-256","x":"","y":"AAAA"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseJWK([]byte(raw), fapi.ES256); err == nil {
				t.Fatalf("ParseJWK(%s) = nil error, want error", name)
			}
		})
	}
}

func TestParseJWKRejectsMalformedRSACoordinates(t *testing.T) {
	cases := map[string]string{
		"bad n":          `{"kty":"RSA","n":"not-base64!!","e":"AQAB"}`,
		"bad e":          `{"kty":"RSA","n":"AAAA","e":"not-base64!!"}`,
		"e out of range": `{"kty":"RSA","n":"AAAA","e":"////////////////////////////////"}`,
		"e zero":         `{"kty":"RSA","n":"AAAA","e":"AA"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseJWK([]byte(raw), fapi.PS256); err == nil {
				t.Fatalf("ParseJWK(%s) = nil error, want error", name)
			}
		})
	}
}

func TestParseJWKRejectsPointAtInfinityAndOffCurve(t *testing.T) {
	cases := map[string]string{
		"point at infinity":  `{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		"point not on curve": `{"kty":"EC","crv":"P-256","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","y":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseJWK([]byte(raw), fapi.ES256); err == nil {
				t.Fatalf("ParseJWK(%s) = nil error, want error", name)
			}
		})
	}
}

// The following call signECDSA/verifyECDSA/signRSAPSS/verifyRSAPSS
// directly (this file is part of package jose) to exercise their own
// key-type guards precisely, rather than trying to coax Sign/Verify's
// higher-level algorithm dispatch into reaching them indirectly.

func TestSignECDSARejectsNonECDSASigner(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	if _, err := signECDSA(rsaPriv, es256Params(), make([]byte, 32)); err == nil {
		t.Fatalf("signECDSA(rsa signer) = nil error, want error")
	}
}

func TestSignECDSARejectsWrongCurve(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p384 key: %v", err)
	}
	if _, err := signECDSA(priv, es256Params(), make([]byte, 32)); err == nil {
		t.Fatalf("signECDSA(P-384 key) = nil error, want error")
	}
}

func TestVerifyECDSARejectsNonECDSAKey(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	if err := verifyECDSA(&rsaPriv.PublicKey, es256Params(), make([]byte, 32), make([]byte, 64)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyECDSA(rsa public key) = %v, want ErrInvalidSignature", err)
	}
}

// verifyECDSA must reject an off-spec curve on its own — not rely on
// the sign path's own P-256 guard, ParseJWK/validateKeyForAlgorithm
// upstream, or ecdsa.Verify happening to fail closed on a mismatched
// curve — so the two paths can't drift out of sync. The signature here
// is syntactically valid (right length) but meaningless, since the
// curve check must fire before ecdsa.Verify is ever reached.
func TestVerifyECDSARejectsWrongCurve(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p384 key: %v", err)
	}
	if err := verifyECDSA(&priv.PublicKey, es256Params(), make([]byte, 32), make([]byte, 64)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyECDSA(P-384 key) = %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyECDSARejectsWrongSignatureLength(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if err := verifyECDSA(&priv.PublicKey, es256Params(), make([]byte, 32), make([]byte, 10)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyECDSA(wrong-length sig) = %v, want ErrInvalidSignature", err)
	}
}

func TestSignRSAPSSRejectsNonRSASigner(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if _, err := signRSAPSS(priv, make([]byte, 32)); err == nil {
		t.Fatalf("signRSAPSS(ecdsa signer) = nil error, want error")
	}
}

func TestSignRSAPSSRejectsSmallKey(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate small rsa key: %v", err)
	}
	if _, err := signRSAPSS(small, make([]byte, 32)); err == nil {
		t.Fatalf("signRSAPSS(1024-bit key) = nil error, want error")
	}
}

func TestSignRSAPSSRejectsOversizedKey(t *testing.T) {
	oversized := oversizedRSAPublicKey(t, maxRSAModulusBits+1)
	if _, err := signRSAPSS(fakeOversizedRSASigner{pub: oversized}, make([]byte, 32)); err == nil {
		t.Fatalf("signRSAPSS(%d-bit key) = nil error, want error", maxRSAModulusBits+1)
	}
}

func TestVerifyRSAPSSRejectsNonRSAKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if err := verifyRSAPSS(&priv.PublicKey, make([]byte, 32), make([]byte, 32)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyRSAPSS(ecdsa public key) = %v, want ErrInvalidSignature", err)
	}
}

// verifyRSAPSS must reject an under-sized key on its own, for the same
// drift-prevention reason TestVerifyECDSARejectsWrongCurve exists.
func TestVerifyRSAPSSRejectsSmallKey(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate small rsa key: %v", err)
	}
	if err := verifyRSAPSS(&small.PublicKey, make([]byte, 32), make([]byte, 128)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyRSAPSS(1024-bit key) = %v, want ErrInvalidSignature", err)
	}
}

// A malformed custom IssuerKeySource/ClientKeySource could hand back an
// *rsa.PublicKey with a nil modulus — BitLen() panics on a nil
// *big.Int, so this guard must be checked explicitly rather than
// assumed unreachable.
func TestVerifyRSAPSSRejectsNilModulusWithoutPanic(t *testing.T) {
	if err := verifyRSAPSS(&rsa.PublicKey{}, make([]byte, 32), make([]byte, 256)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyRSAPSS(nil modulus) = %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyRSAPSSRejectsOversizedKey(t *testing.T) {
	oversized := oversizedRSAPublicKey(t, maxRSAModulusBits+1)
	if err := verifyRSAPSS(oversized, make([]byte, 32), make([]byte, 128)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyRSAPSS(%d-bit key) = %v, want ErrInvalidSignature", maxRSAModulusBits+1, err)
	}
}

func TestVerifyRSAPSSRejectsBadSignature(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	if err := verifyRSAPSS(&priv.PublicKey, make([]byte, 32), make([]byte, 256)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("verifyRSAPSS(garbage signature) = %v, want ErrInvalidSignature", err)
	}
}

// es256Params is ES256's ecdsaParams.
func es256Params() ecdsaParams {
	p, _ := ecdsaParamsFor(fapi.ES256)
	return p
}
