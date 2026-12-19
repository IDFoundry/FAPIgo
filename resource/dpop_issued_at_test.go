package resource_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/resource"
)

// TestVerifyRefusesADPoPProofWithoutIssuedAt: a DPoP proof with no iat,
// otherwise valid for f's token, is refused whatever
// Limits.MaxDPoPProofAge, with the response any other refused proof
// gets. Its cause is dpop.ErrMalformedClaims: it used to read as issued
// at the Unix epoch, refused as expired under a minute's age but
// accepted under a century's.
func TestVerifyRefusesADPoPProofWithoutIssuedAt(t *testing.T) {
	f := newFixture(t)
	jwk, err := jose.NewJWK(&f.dpopKey.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	ath := sha256.Sum256([]byte(f.accessToken))
	payload, err := json.Marshal(map[string]string{
		"jti": "no-iat", "htm": "GET", "htu": f.target.String(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := jose.Sign(f.dpopKey, jose.Header{Algorithm: fapi.ES256, Type: "dpop+jwt", JWK: &jwk}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	for name, age := range map[string]time.Duration{"a minute": time.Minute, "a century": 100 * 365 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Limits.MaxDPoPProofAge = age
			_, err := newVerifierLike(t, f, cfg).Verify(context.Background(), resource.VerifyRequest{
				Method: "GET", URL: f.target, Authorization: "DPoP " + f.accessToken, DPoPProofs: []string{proof},
			})
			var rerr *resource.Error
			if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidDPoPProof || rerr.PublicDescription() != "DPoP proof verification failed" || rerr.HTTPStatus() != 401 {
				t.Fatalf("Verify = %v, want a 401 invalid_dpop_proof, %q", err, "DPoP proof verification failed")
			}
			if !errors.Is(err, dpop.ErrMalformedClaims) || errors.Is(err, dpop.ErrExpired) {
				t.Fatalf("Verify = %v, want it caused by dpop.ErrMalformedClaims, not dpop.ErrExpired", err)
			}
		})
	}
}
