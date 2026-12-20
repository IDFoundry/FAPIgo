package resource_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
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
	rec = httptest.NewRecorder()
	resource.NewInvalidTokenError(authz, "invalid token claim").WriteJSON(rec)
	if got, want := rec.Header().Get("WWW-Authenticate"), `DPoP error="invalid_token", algs="ES256"`; got != want {
		t.Errorf("invalid_token WWW-Authenticate = %q, want %q", got, want)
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
	if err == nil || !strings.Contains(err.Error(), "Config.DPoPProofAlgorithms") {
		t.Fatalf("NewVerifier = %v, want a Config.DPoPProofAlgorithms error", err)
	}
}

// ed25519BoundFixture is f, its access token bound to a fresh Ed25519
// key instead, and a DPoP proof for f.target signed with that key under
// each of EdDSA and Ed25519 — one signature under its two names, so
// both bind to the token's one RFC 7638 thumbprint.
func ed25519BoundFixture(t *testing.T, f fixture) (fixture, map[fapi.SignatureAlgorithm]string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	jwk, err := jose.NewJWK(pub, fapi.Ed25519)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	f.accessToken, f.jti, err = token.IssueAccessToken(token.AccessTokenParams{
		Signer: issuerKey, Algorithm: fapi.ES256, KeyID: "as-kid",
		Issuer: testIssuer, Subject: "user-1", Audience: testIssuer,
		ClientID: "client-1", Scope: "read write",
		Confirmation: &token.Confirmation{JKT: thumbprint.String()},
		Now:          f.now, Lifetime: 5 * time.Minute, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	issuerURL, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	f.accessTokens, err = resource.NewJWTAccessTokens(&fakeIssuerKeySource{set: keys.IssuerKeySet{Keys: []keys.IssuerKey{
		{KeyID: "as-kid", Algorithm: fapi.ES256, PublicKey: issuerKey.Public()},
	}}}, issuerURL, testIssuer, fapi.ES256, 5*time.Minute, 8)
	if err != nil {
		t.Fatalf("NewJWTAccessTokens: %v", err)
	}
	proofs := map[fapi.SignatureAlgorithm]string{}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.Ed25519} {
		proofs[alg], err = dpop.CreateProof(dpop.ProofRequest{
			Signer: priv, Algorithm: alg, Method: "GET", URL: f.target,
			AccessToken: f.accessToken, Now: f.now, Random: rand.Reader,
		})
		if err != nil {
			t.Fatalf("CreateProof(%v): %v", alg, err)
		}
	}
	return f, proofs
}

// TestDPoPProofAlgorithmsGuardEd25519: an Ed25519-signed proof (RFC
// 9864) is refused by a verifier whose DPoPProofAlgorithms is empty —
// the default stayed ES256, PS256 and EdDSA when the type gained
// Ed25519 — or names EdDSA but not Ed25519, and accepted once Ed25519
// is listed. An EdDSA proof with the same key binds to the same token,
// under EdDSA only.
func TestDPoPProofAlgorithmsGuardEd25519(t *testing.T) {
	f, proofs := ed25519BoundFixture(t, newFixture(t))
	for name, tc := range map[string]struct {
		policy   []fapi.SignatureAlgorithm
		proof    fapi.SignatureAlgorithm
		accepted bool
	}{
		"default refuses Ed25519":    {nil, fapi.Ed25519, false},
		"EdDSA listed, Ed25519 sent": {[]fapi.SignatureAlgorithm{fapi.ES256, fapi.EdDSA}, fapi.Ed25519, false},
		"Ed25519 listed":             {[]fapi.SignatureAlgorithm{fapi.ES256, fapi.Ed25519}, fapi.Ed25519, true},
		"Ed25519 listed, EdDSA sent": {[]fapi.SignatureAlgorithm{fapi.ES256, fapi.Ed25519}, fapi.EdDSA, false},
		"default accepts EdDSA":      {nil, fapi.EdDSA, true},
	} {
		t.Run(name, func(t *testing.T) {
			g := verifierWithDPoPAlgorithms(t, f, tc.policy)
			req := resource.VerifyRequest{Method: "GET", URL: g.target, Authorization: "DPoP " + g.accessToken, DPoPProofs: []string{proofs[tc.proof]}}
			if tc.accepted {
				if _, err := g.verifier.Verify(context.Background(), req); err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			rerr, _ := challengeFor(t, g, req)
			if rerr.Code() != resource.ErrorInvalidDPoPProof {
				t.Fatalf("Code = %q, want %q", rerr.Code(), resource.ErrorInvalidDPoPProof)
			}
		})
	}
}
