package federation

import (
	"crypto"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

// TestVerifyAgainstCandidateKeysRefusesUnlistedAlgorithm: the helper
// behind Trust Marks, their delegations, and historical keys, resolve
// and Trust Mark status responses refuses an algorithm outside the
// allowed set before it tries any key, even one the JWKS holds for it.
func TestVerifyAgainstCandidateKeysRefusesUnlistedAlgorithm(t *testing.T) {
	key := generateTestKey(t)
	jwks := jwkSetOf(t, testKeyJWKS(t, "k", key, fapi.ES256))
	verify := func(crypto.PublicKey) (struct{}, error) {
		t.Fatal("a key was tried for an algorithm outside the allowed set")
		return struct{}{}, nil
	}
	_, err := verifyAgainstCandidateKeys([]fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA}, jwks, "k", fapi.ES256, verify)
	if err == nil || !strings.Contains(err.Error(), "Config.Algorithms") {
		t.Fatalf("verifyAgainstCandidateKeys = %v, want the algorithm refused", err)
	}
}

// TestVerifyTrustMarkAgainstJWKSRefusesUnlistedAlgorithm: a Trust Mark
// signed with an algorithm the Resolver's Config.Algorithms leaves out
// is refused, and accepted once that algorithm is listed.
func TestVerifyTrustMarkAgainstJWKSRefusesUnlistedAlgorithm(t *testing.T) {
	key := generateTestKey(t)
	jwks := jwkSetOf(t, testKeyJWKS(t, "es-kid", key, fapi.ES256))
	now := time.Now()
	tm := signTestTrustMark(t, key, "es-kid", map[string]any{
		"iss": "https://issuer.example.org", "sub": "https://rp.example.org",
		"trust_mark_type": "https://federation.example.org/marks/certified",
		"iat":             now.Unix(),
	})
	for name, tc := range map[string]struct {
		algorithms []fapi.SignatureAlgorithm
		refused    bool
	}{
		"unlisted": {[]fapi.SignatureAlgorithm{fapi.PS256}, true},
		"listed":   {[]fapi.SignatureAlgorithm{fapi.PS256, fapi.ES256}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := testResolver()
			r.algorithms = tc.algorithms
			_, err := r.verifyTrustMarkAgainstJWKS(tm, jwks, "https://rp.example.org", "https://federation.example.org/marks/certified", fapi.ES256, now)
			if refused := err != nil && strings.Contains(err.Error(), "Config.Algorithms"); refused != tc.refused {
				t.Fatalf("verifyTrustMarkAgainstJWKS = %v, want refused %v", err, tc.refused)
			}
			if !tc.refused && err != nil {
				t.Fatalf("verifyTrustMarkAgainstJWKS: %v", err)
			}
		})
	}
}
