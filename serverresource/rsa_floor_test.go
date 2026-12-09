package serverresource_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/serverresource"
)

// rsaProof is a DPoP proof for GET at target embedding a 2048-bit RSA
// modulus, with a junk signature.
func rsaProof(now time.Time, target string) string {
	b64 := base64.RawURLEncoding
	n := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 2048), big.NewInt(1))
	header := fmt.Sprintf(`{"alg":"PS256","typ":"dpop+jwt","jwk":{"kty":"RSA","n":%q,"e":"AQAB"}}`, b64.EncodeToString(n.Bytes()))
	payload := fmt.Sprintf(`{"jti":"x","htm":"GET","htu":%q,"iat":%d}`, target, now.Unix())
	sig := make([]byte, 256)
	sig[len(sig)-1] = 2
	return b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(payload)) + "." + b64.EncodeToString(sig)
}

// TestNewVerifierTakesTheServersMinRSAModulusBits: the protected
// endpoints hold a DPoP proof's RSA key to the server's own
// Limits.MinRSAModulusBits.
func TestNewVerifierTakesTheServersMinRSAModulusBits(t *testing.T) {
	target, err := url.Parse("https://as.example.com/userinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		floor int
		want  error
	}{
		{0, jose.ErrInvalidSignature},
		{3072, jose.ErrRSAKeyTooSmall},
	} {
		now := time.Now()
		cfg := serverConfig(t)
		cfg.Limits.MinRSAModulusBits = tc.floor
		verifier, err := serverresource.NewVerifier(cfg, serverDependencies(t, jwtAccessTokens(t), now), withURLs(t, serverresource.Options{}))
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		_, err = verifier.Verify(context.Background(), resource.VerifyRequest{
			Method: "GET", URL: target, Authorization: "DPoP junk", DPoPProofs: []string{rsaProof(now, target.String())},
		})
		var rerr *resource.Error
		if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidDPoPProof || !errors.Is(err, tc.want) {
			t.Fatalf("server floor %d: Verify = %v, want invalid_dpop_proof caused by %v", tc.floor, err, tc.want)
		}
	}
}
