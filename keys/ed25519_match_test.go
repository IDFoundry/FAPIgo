package keys_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// okpJWKJSON is an Ed25519 JWK for pub with kid, and "alg" alg unless
// that is "".
func okpJWKJSON(t *testing.T, pub ed25519.PublicKey, kid, alg string) string {
	t.Helper()
	algField := ""
	if alg != "" {
		algField = fmt.Sprintf(`,"alg":%q`, alg)
	}
	return fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q,"kid":%q,"use":"sig"%s}`, base64.RawURLEncoding.EncodeToString(pub), kid, algField)
}

// mixedEd25519JWKS is a JWK Set with an Ed25519 key published under
// each of "EdDSA", "Ed25519" and no "alg" (kids "eddsa", "ed25519",
// "bare"), and a P-256 key ("ec").
func mixedEd25519JWKS(t *testing.T) string {
	t.Helper()
	entries := []string{p256JWKJSON(t, &newP256(t).PublicKey, "ec", "ES256")}
	for _, k := range []struct{ kid, alg string }{{"eddsa", "EdDSA"}, {"ed25519", "Ed25519"}, {"bare", ""}} {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, okpJWKJSON(t, pub, k.kid, k.alg))
	}
	return `{"keys":[` + strings.Join(entries, ",") + `]}`
}

// wantKeyIDs is the kids each algorithm's request matches in
// mixedEd25519JWKS: every Ed25519 key for either of its two names,
// whichever it is published under, and never the P-256 key.
var wantKeyIDs = map[fapi.SignatureAlgorithm][]string{
	fapi.Ed25519: {"eddsa", "ed25519", "bare"},
	fapi.EdDSA:   {"eddsa", "ed25519", "bare"},
	fapi.ES256:   {"ec"},
	fapi.PS256:   nil,
}

func checkKeyIDs(t *testing.T, alg fapi.SignatureAlgorithm, got []string) {
	t.Helper()
	slices.Sort(got)
	want := slices.Clone(wantKeyIDs[alg])
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%v: matched kids %v, want %v", alg, got, want)
	}
}

// TestStaticClientKeysServesEd25519KeysUnderEitherName: a client's
// Ed25519 key answers a request for EdDSA and one for Ed25519, whether
// its JWK says "EdDSA", "Ed25519" or no "alg"; no other key does.
func TestStaticClientKeysServesEd25519KeysUnderEitherName(t *testing.T) {
	src, err := keys.NewStaticClientKeys(map[fapi.ClientID]keys.ClientKeyMaterial{"a": {JWKS: []byte(mixedEd25519JWKS(t))}})
	if err != nil {
		t.Fatalf("NewStaticClientKeys: %v", err)
	}
	for alg := range wantKeyIDs {
		set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{ClientID: "a", Purpose: keys.ClientAssertionVerification, Algorithm: alg})
		if err != nil {
			t.Fatalf("ResolveVerificationKeys(%v): %v", alg, err)
		}
		var kids []string
		for _, k := range set.Keys {
			kids = append(kids, k.KeyID)
		}
		checkKeyIDs(t, alg, kids)
	}
}

// TestJWKSIssuerKeySourceServesEd25519KeysUnderEitherName is the same
// for an authorization server's keys.
func TestJWKSIssuerKeySourceServesEd25519KeysUnderEitherName(t *testing.T) {
	body := mixedEd25519JWKS(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	defer ts.Close()
	jwksURI, err := fapi.ParseEndpointURL(ts.URL + "/jwks")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	src, err := keys.NewJWKSIssuerKeySource(newTestFetcherTLS(t, ts), jwksIssuer(t), jwksURI, time.Minute)
	if err != nil {
		t.Fatalf("NewJWKSIssuerKeySource: %v", err)
	}
	for alg := range wantKeyIDs {
		set, err := src.ResolveIssuerKeys(context.Background(), keys.IssuerKeyRequest{
			Issuer: jwksTestIssuer, Purpose: keys.IDTokenVerification, Algorithm: alg,
		})
		if err != nil {
			t.Fatalf("ResolveIssuerKeys(%v): %v", alg, err)
		}
		var kids []string
		for _, k := range set.Keys {
			kids = append(kids, k.KeyID)
		}
		checkKeyIDs(t, alg, kids)
	}
}
