package resource_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/resource"
)

// verifierWithDPoPAlgorithms is f with its verifier replaced by one
// accepting DPoP proofs signed with algs only.
func verifierWithDPoPAlgorithms(t *testing.T, f fixture, algs []fapi.SignatureAlgorithm) fixture {
	t.Helper()
	cfg := validConfig(t)
	cfg.DPoPProofAlgorithms = algs
	f.verifier = newVerifierLike(t, f, cfg)
	return f
}

// TestDPoPProofAlgorithmsGuardVerify: the fixture's proof is ES256, so a
// verifier whose DPoPProofAlgorithms leave ES256 out refuses it, and one
// listing ES256 accepts it.
func TestDPoPProofAlgorithmsGuardVerify(t *testing.T) {
	f := newFixture(t)
	listed := verifierWithDPoPAlgorithms(t, f, []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES256})
	if _, err := listed.verifier.Verify(context.Background(), resource.VerifyRequest{
		Method: "GET", URL: f.target, Authorization: "DPoP " + f.accessToken, DPoPProofs: []string{f.dpopProof},
	}); err != nil {
		t.Fatalf("Verify with ES256 listed: %v", err)
	}

	unlisted := verifierWithDPoPAlgorithms(t, f, []fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA})
	rerr, rec := challengeFor(t, unlisted, resource.VerifyRequest{Authorization: "DPoP " + f.accessToken, DPoPProofs: []string{f.dpopProof}})
	if rerr.Code() != resource.ErrorInvalidDPoPProof {
		t.Fatalf("Code = %q, want %q", rerr.Code(), resource.ErrorInvalidDPoPProof)
	}
	if got, want := rec.Header().Get("WWW-Authenticate"), `DPoP error="invalid_dpop_proof", algs="PS256 EdDSA"`; got != want {
		t.Errorf("WWW-Authenticate = %q, want %q", got, want)
	}
}

// TestDPoPChallengesNameConfiguredAlgorithms: every challenge that names
// algs names the verifier's DPoPProofAlgorithms, and a Bearer challenge
// stays as it was.
func TestDPoPChallengesNameConfiguredAlgorithms(t *testing.T) {
	f := verifierWithDPoPAlgorithms(t, newFixture(t), []fapi.SignatureAlgorithm{fapi.ES256})
	for name, tc := range map[string]struct {
		req  resource.VerifyRequest
		want string
	}{
		"no credentials":         {resource.VerifyRequest{}, `Bearer, DPoP algs="ES256"`},
		"DPoP without a proof":   {resource.VerifyRequest{Authorization: "DPoP " + f.accessToken}, `DPoP error="invalid_request", algs="ES256"`},
		"Bearer without a token": {resource.VerifyRequest{Authorization: "Bearer "}, `Bearer error="invalid_request"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, rec := challengeFor(t, f, tc.req)
			if got := rec.Header().Get("WWW-Authenticate"); got != tc.want {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.want)
			}
		})
	}

	authz, err := f.verifier.Verify(context.Background(), resource.VerifyRequest{
		Method: "GET", URL: f.target, Authorization: "DPoP " + f.accessToken, DPoPProofs: []string{f.dpopProof},
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	rec := httptest.NewRecorder()
	resource.NewInsufficientScopeError(authz, "payments need the payments scope").WriteJSON(rec)
	if got, want := rec.Header().Get("WWW-Authenticate"), `DPoP error="insufficient_scope", algs="ES256"`; got != want {
		t.Errorf("insufficient_scope WWW-Authenticate = %q, want %q", got, want)
	}
}

func TestNewVerifierRefusesInvalidDPoPProofAlgorithm(t *testing.T) {
	f := newFixture(t)
	cfg := validConfig(t)
	cfg.DPoPProofAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.SignatureAlgorithm(200)}
	_, err := resource.NewVerifier(cfg, resource.Dependencies{
		AccessTokens: f.accessTokens, Replay: &fakeReplayStore{},
		Revocation: &fakeRevocationChecker{}, Clock: fixedClock{now: f.now},
	})
	if err == nil || !strings.Contains(err.Error(), "dpop_proof_algorithms") {
		t.Fatalf("NewVerifier = %v, want a dpop_proof_algorithms error", err)
	}
}
