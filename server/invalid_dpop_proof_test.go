package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
)

// TestInvalidDPoPProofAtPARAndCIBA covers RFC 9449 §5's
// invalid_dpop_proof for a single proof that fails verification, at the
// pushed authorization request and backchannel authentication
// endpoints (the token endpoint's own is covered with replay).
func TestInvalidDPoPProofAtPARAndCIBA(t *testing.T) {
	t.Run("PAR", func(t *testing.T) {
		h := newHarness(t, server.ProfileFAPISecurity, true)
		_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP:       server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
			DPoPProofs: []string{"not-a-dpop-proof"},
		})
		if code := serverErrorCode(t, err); code != server.ErrorInvalidDPoPProof {
			t.Errorf("error code = %q, want %q", code, server.ErrorInvalidDPoPProof)
		}
	})
	t.Run("CIBA", func(t *testing.T) {
		h, _ := newHarnessWithBackchannel(t)
		action, err := h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
			HTTP:       server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, standardBackchannelParams(t)))},
			DPoPProofs: []string{"not-a-dpop-proof"},
		})
		if err != nil {
			t.Fatalf("BeginBackchannelAuthentication: %v", err)
		}
		localErr, ok := action.(server.BackchannelAuthenticationLocalError)
		if !ok || localErr.Error.Code() != server.ErrorInvalidDPoPProof {
			t.Errorf("action = %+v, want invalid_dpop_proof", action)
		}
	})
}

// TestPushAuthorizationRequestRefusesADPoPProofWithoutIssuedAt: a DPoP
// proof with no iat, otherwise valid, is refused at the PAR endpoint
// whatever Limits.MaxDPoPProofAge, with the response any other refused
// proof gets. Its cause is dpop.ErrMalformedClaims: it used to read as
// issued at the Unix epoch, refused as expired under a minute's age but
// accepted under a century's.
func TestPushAuthorizationRequestRefusesADPoPProofWithoutIssuedAt(t *testing.T) {
	for name, age := range map[string]time.Duration{"a minute": time.Minute, "a century": 100 * 365 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			cfg := h.cfg
			cfg.Limits.MaxDPoPProofAge = age
			srv, err := server.New(cfg, h.deps)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP:       server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
				DPoPProofs: []string{dpopProofWithoutIssuedAt(t, testPAREndpoint)},
			})
			if code, desc := serverErrorCode(t, err), serverErrorDescription(t, err); code != server.ErrorInvalidDPoPProof || desc != "DPoP proof verification failed" {
				t.Fatalf("error = %q %q, want %q %q", code, desc, server.ErrorInvalidDPoPProof, "DPoP proof verification failed")
			}
			if !errors.Is(err, dpop.ErrMalformedClaims) || errors.Is(err, dpop.ErrExpired) {
				t.Fatalf("error = %v, want it caused by dpop.ErrMalformedClaims, not dpop.ErrExpired", err)
			}
		})
	}
}

// dpopProofWithoutIssuedAt is a DPoP proof for POST at htu, signed with
// a fresh key, carrying every required claim but iat.
func dpopProofWithoutIssuedAt(t *testing.T, htu string) string {
	t.Helper()
	key := generateKey(t)
	jwk, err := jose.NewJWK(&key.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	payload, err := json.Marshal(map[string]string{"jti": "no-iat", "htm": "POST", "htu": htu})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: "dpop+jwt", JWK: &jwk}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return proof
}
