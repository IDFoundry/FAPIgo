package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// FuzzParseJWK exercises ParseJWK against arbitrary bytes, under every
// algorithm this module supports — the entry point that turns untrusted
// wire data (a JWK embedded in a DPoP/request-object header, or one
// entry of a JWK Set fetched from a remote issuer) into a usable public
// key. Only checks for panics/hangs: ParseJWK is expected to reject
// almost everything the fuzzer generates, so there is no useful oracle
// beyond "never crashes, never loops".
func FuzzParseJWK(f *testing.F) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("generate ecdsa key: %v", err)
	}
	ecJWK, err := NewJWK(&ecKey.PublicKey, fapi.ES256)
	if err != nil {
		f.Fatalf("NewJWK(ec): %v", err)
	}
	ecData, err := ecJWK.MarshalJSON()
	if err != nil {
		f.Fatalf("marshal ec jwk: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatalf("generate rsa key: %v", err)
	}
	rsaJWK, err := NewJWK(&rsaKey.PublicKey, fapi.PS256)
	if err != nil {
		f.Fatalf("NewJWK(rsa): %v", err)
	}
	rsaData, err := rsaJWK.MarshalJSON()
	if err != nil {
		f.Fatalf("marshal rsa jwk: %v", err)
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatalf("generate ed25519 key: %v", err)
	}
	edJWK, err := NewJWK(edPriv.Public(), fapi.EdDSA)
	if err != nil {
		f.Fatalf("NewJWK(ed25519): %v", err)
	}
	edData, err := edJWK.MarshalJSON()
	if err != nil {
		f.Fatalf("marshal ed25519 jwk: %v", err)
	}

	f.Add(ecData)
	f.Add(rsaData)
	f.Add(edData)
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		f.Add(extensionJWKSeed(f, alg))
	}
	// A P-521 coordinate one octet short of the curve's 66: RFC 7518
	// §6.2.1.2 requires the full width, so it must be refused.
	f.Add([]byte(`{"kty":"EC","crv":"P-521","x":"` + strings.Repeat("A", 87) + `","y":"` + strings.Repeat("A", 88) + `"}`))
	// An ML-DSA-65 AKP key, the same without "alg", and one with "pub" a
	// byte short of its 1,952; an ML-DSA-87 key, and one naming ML-DSA-87
	// with the ML-DSA-65 key's "pub".
	mlData, mlPub := mldsaJWKSeed(f, fapi.MLDSA65)
	f.Add(mlData)
	f.Add([]byte(`{"kty":"AKP","pub":"` + mlPub + `"}`))
	f.Add([]byte(`{"kty":"AKP","alg":"ML-DSA-65","pub":"` + mlPub[:len(mlPub)-2] + `"}`))
	ml87Data, _ := mldsaJWKSeed(f, fapi.MLDSA87)
	f.Add(ml87Data)
	f.Add([]byte(`{"kty":"AKP","alg":"ML-DSA-87","pub":"` + mlPub + `"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"","y":""}`))
	f.Add([]byte(`{"kty":"RSA","n":"AQ","e":"AQ"}`))
	f.Add([]byte(`{"kty":"OKP","crv":"Ed25519","x":"AQ"}`))
	f.Add([]byte(`{"kty":"OKP","crv":"Ed25519","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)) // the identity point
	f.Add([]byte(`{"kty":"OKP","crv":"Ed25519","x":"7f_______________________________________38"}`)) // y = p, non-canonical
	f.Add([]byte(`{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, alg := range []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.Ed25519, fapi.ES384, fapi.ES512, fapi.MLDSA65, fapi.MLDSA87} {
			_, _ = ParseJWK(data, alg)
		}
	})
}

// mldsaJWKSeed is a fresh key for alg (ML-DSA-65 or ML-DSA-87) as an
// AKP JWK, and its "pub".
func mldsaJWKSeed(f *testing.F, alg fapi.SignatureAlgorithm) ([]byte, string) {
	f.Helper()
	p, _ := mldsaParams(alg)
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		f.Fatalf("generate %v key: %v", alg, err)
	}
	jwk, err := NewJWK(key.Public(), alg)
	if err != nil {
		f.Fatalf("NewJWK(%v): %v", alg, err)
	}
	data, err := jwk.MarshalJSON()
	if err != nil {
		f.Fatalf("marshal %v jwk: %v", alg, err)
	}
	return data, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

// extensionJWKSeed is a fresh key for alg (ES384 or ES512) as a JWK with
// no "alg", so a JWK Set infers it from the curve.
func extensionJWKSeed(f *testing.F, alg fapi.SignatureAlgorithm) []byte {
	f.Helper()
	p, _ := ecdsaParamsFor(alg)
	key, err := ecdsa.GenerateKey(p.curve, rand.Reader)
	if err != nil {
		f.Fatalf("generate %v key: %v", alg, err)
	}
	jwk, err := NewJWK(&key.PublicKey, alg)
	if err != nil {
		f.Fatalf("NewJWK(%v): %v", alg, err)
	}
	data, err := json.Marshal(map[string]string{
		"kty": "EC", "crv": p.curve.Params().Name,
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, p.coordSize))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, p.coordSize))),
	})
	if err != nil || jwk.PublicKey() == nil {
		f.Fatalf("marshal %v jwk: %v", alg, err)
	}
	return data
}
