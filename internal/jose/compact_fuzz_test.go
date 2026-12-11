package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// FuzzParseCompact exercises ParseCompact/ParseCompactMax against
// arbitrary strings — the entry point every other package in this
// module ultimately goes through to split and base64url-decode a
// compact JWS, so a panic or hang here would be reachable from
// essentially any caller that accepts a bearer token, DPoP proof,
// client assertion, or request object. A successfully parsed value must
// also survive a Verify call without panicking, whether or not the
// signature actually checks out — that's the one property this target
// checks beyond "does not crash".
func FuzzParseCompact(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("generate key: %v", err)
	}
	valid, err := Sign(priv, Header{Algorithm: fapi.ES256, Type: "test+jwt"}, []byte(`{"hello":"world"}`))
	if err != nil {
		f.Fatalf("sign: %v", err)
	}

	f.Add(valid)
	extensionKeys := map[fapi.SignatureAlgorithm]*ecdsa.PrivateKey{}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		p, _ := ecdsaParamsFor(alg)
		key, err := ecdsa.GenerateKey(p.curve, rand.Reader)
		if err != nil {
			f.Fatalf("generate %v key: %v", alg, err)
		}
		extensionKeys[alg] = key
		token, err := Sign(key, Header{Algorithm: alg, Type: "test+jwt"}, []byte(`{"hello":"world"}`))
		if err != nil {
			f.Fatalf("sign %v: %v", alg, err)
		}
		f.Add(token)
		// The signature one octet short of its 96 or 132: refused.
		dot := strings.LastIndex(token, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(token[dot+1:])
		f.Add(token[:dot+1] + base64.RawURLEncoding.EncodeToString(sig[1:]))
	}
	// An ML-DSA-65 and an ML-DSA-87 token, and each with its signature
	// (3,309 or 4,627 bytes) a byte short.
	mlKeys := map[fapi.SignatureAlgorithm]*mldsa.PrivateKey{}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		p, _ := mldsaParams(alg)
		mlKey, err := mldsa.GenerateKey(p)
		if err != nil {
			f.Fatalf("generate %v key: %v", alg, err)
		}
		mlToken, err := Sign(mlKey, Header{Algorithm: alg, Type: "test+jwt"}, []byte(`{"hello":"world"}`))
		if err != nil {
			f.Fatalf("sign %v: %v", alg, err)
		}
		mlKeys[alg] = mlKey
		f.Add(mlToken)
		mlDot := strings.LastIndex(mlToken, ".")
		mlSig, _ := base64.RawURLEncoding.DecodeString(mlToken[mlDot+1:])
		f.Add(mlToken[:mlDot+1] + base64.RawURLEncoding.EncodeToString(mlSig[1:]))
	}
	f.Add("")
	f.Add(".")
	f.Add("..")
	f.Add("a.b.c")
	f.Add("a.b.c.d")
	f.Add(valid + ".")
	f.Add(valid[:len(valid)-1])
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Add("eyJhbGciOiJFUzI1NiIsImNyaXQiOltdfQ.e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("eyJhbGciOiJFUzI1NiIsImNyaXQiOlsia2lkIl19.e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("eyJhbGciOiJFUzI1NiJ9.e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB")
	f.Add("eyJhbGciOiJFUzI1NiJ9.e30.AAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

	f.Fuzz(func(t *testing.T, s string) {
		compact, err := ParseCompact(s)
		if err != nil {
			return
		}
		_ = compact.Verify(&priv.PublicKey, fapi.ES256)
		for alg, key := range extensionKeys {
			_ = compact.Verify(&key.PublicKey, alg)
		}
		for alg, key := range mlKeys {
			_ = compact.Verify(key.Public(), alg)
		}
	})
}
