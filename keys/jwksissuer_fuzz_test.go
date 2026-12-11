package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// FuzzParseJWKSDocument checks parseJWKSDocument, which reads the JWK
// Set an authorization server publishes at its jwks_uri, never panics
// and is exactly jose.ParseTrustedJWKSet's reading (FuzzJWKSetRoles
// checks that one's per-key rules) carried over key for key: the same
// verdict, the same keys in the same order, each with its key ID,
// algorithm and public key.
func FuzzParseJWKSDocument(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"a"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"},{"kty":"RSA","n":"AQ","e":"AQAB","use":"enc"}]}`))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"Keys":[]}`))
	// The extension algorithms' keys: P-384, P-521, ML-DSA-65 and
	// ML-DSA-87 (AKP keys) as NewJWK writes them, and a P-521 coordinate one octet short
	// of its 66, which both readings must skip.
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		f.Fatal(err)
	}
	ml87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		f.Fatal(err)
	}
	extension := []string{
		jwksSeedKey(f, &p384.PublicKey, fapi.ES384, "p384"),
		jwksSeedKey(f, &p521.PublicKey, fapi.ES512, "p521"),
		jwksSeedKey(f, ml.Public(), fapi.MLDSA65, "ml"),
		jwksSeedKey(f, ml87.Public(), fapi.MLDSA87, "ml87"),
	}
	f.Add([]byte(`{"keys":[` + strings.Join(extension, ",") + `]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-521","x":"` + strings.Repeat("A", 87) + `","y":"` + strings.Repeat("A", 88) + `"}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := parseJWKSDocument(body)
		want, wantErr := jose.ParseTrustedJWKSet(body)
		if (err == nil) != (wantErr == nil) || len(got) != len(want) {
			t.Fatalf("parseJWKSDocument(%q) = %d keys, %v; ParseTrustedJWKSet = %d keys, %v", body, len(got), err, len(want), wantErr)
		}
		for i, k := range got {
			w := want[i]
			if k.KeyID != w.KeyID || k.Algorithm != w.Algorithm || !k.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(w.PublicKey) {
				t.Fatalf("key %d of %q = %+v, want %+v", i, body, k, w)
			}
		}
	})
}

// jwksSeedKey is pub as a JWK for alg with key ID kid, for a JWK Set
// seed.
func jwksSeedKey(f *testing.F, pub crypto.PublicKey, alg fapi.SignatureAlgorithm, kid string) string {
	f.Helper()
	jwk, err := jose.NewJWK(pub, alg)
	if err != nil {
		f.Fatalf("NewJWK(%v): %v", alg, err)
	}
	data, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		f.Fatalf("marshal %v JWK: %v", alg, err)
	}
	return string(data)
}
