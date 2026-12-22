package resource_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/resource"
)

// extensionFixture is f with its access token signed under tokenAlg by
// a fresh issuer key, and bound to a fresh proofAlg key, a DPoP proof
// for f.target signed with which it returns.
func extensionFixture(t *testing.T, f fixture, tokenAlg, proofAlg fapi.SignatureAlgorithm) (fixture, string) {
	t.Helper()
	signer := func(alg fapi.SignatureAlgorithm) crypto.Signer {
		s, err := ephemeral.GenerateSigner(alg)
		if err != nil {
			t.Fatalf("GenerateSigner(%v): %v", alg, err)
		}
		return s
	}
	issuerKey, proofKey := signer(tokenAlg), signer(proofAlg)
	jwk, err := jose.NewJWK(proofKey.Public(), proofAlg)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	f.accessToken, f.jti, err = token.IssueAccessToken(token.AccessTokenParams{
		Signer: issuerKey, Algorithm: tokenAlg, KeyID: "as-kid",
		Issuer: testIssuer, Subject: "user-1", Audience: testIssuer, ClientID: "client-1", Scope: "read",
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
	f.accessTokens = resource.JWTAccessTokens{
		IssuerKeys: &fakeIssuerKeySource{set: keys.IssuerKeySet{Keys: []keys.IssuerKey{{KeyID: "as-kid", Algorithm: tokenAlg, PublicKey: issuerKey.Public()}}}},
		Issuer:     issuerURL, Audience: testIssuer, Algorithm: tokenAlg,
		MaxTokenLifetime: 5 * time.Minute, MaxKeyCandidates: 8,
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: proofKey, Algorithm: proofAlg, Method: "GET", URL: f.target,
		AccessToken: f.accessToken, Now: f.now, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("CreateProof(%v): %v", proofAlg, err)
	}
	return f, proof
}

// newExtensionVerifier is a verifier over f's access tokens with
// DPoPProofAlgorithms policy and ExtensionAlgorithms extensions.
func newExtensionVerifier(t *testing.T, f fixture, policy []fapi.SignatureAlgorithm, extensions bool) (*resource.Verifier, error) {
	t.Helper()
	cfg := validConfig(t)
	cfg.DPoPProofAlgorithms = policy
	cfg.ExtensionAlgorithms = extensions
	return resource.NewVerifier(cfg, resource.Dependencies{
		AccessTokens: f.accessTokens, Replay: &fakeReplayStore{},
		Revocation: &fakeRevocationChecker{}, Clock: fixedClock{now: f.now},
	})
}

// TestNewVerifierRefusesExtensionAlgorithmsUnlessEnabled: with
// ExtensionAlgorithms off, NewVerifier refuses ES384 or ES512 in
// DPoPProofAlgorithms and in a JWTAccessTokens' Algorithm, naming the
// field; with it on, it accepts them.
func TestNewVerifierRefusesExtensionAlgorithmsUnlessEnabled(t *testing.T) {
	for _, tc := range []struct {
		field    string
		tokenAlg fapi.SignatureAlgorithm
		policy   []fapi.SignatureAlgorithm
	}{
		{"Config.DPoPProofAlgorithms[1]", fapi.ES256, []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES512}},
		{"Dependencies.AccessTokens: JWTAccessTokens.Algorithm", fapi.ES384, nil},
	} {
		t.Run(tc.field, func(t *testing.T) {
			f, _ := extensionFixture(t, newFixture(t), tc.tokenAlg, fapi.ES256)
			_, err := newExtensionVerifier(t, f, tc.policy, false)
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "ExtensionAlgorithms") {
				t.Fatalf("NewVerifier = %v, want %s refused unless ExtensionAlgorithms is set", err, tc.field)
			}
			if _, err := newExtensionVerifier(t, f, tc.policy, true); err != nil {
				t.Fatalf("NewVerifier with ExtensionAlgorithms: %v", err)
			}
		})
	}
}

// TestDPoPProofAlgorithmsGuardExtensionAlgorithms: an ES384 or ES512
// proof is refused by a verifier with ExtensionAlgorithms off, by one
// with it on whose DPoPProofAlgorithms is empty or leaves the algorithm
// out, and accepted once it's listed; and an access token signed under
// ES384 or ES512 verifies once both are enabled.
func TestDPoPProofAlgorithmsGuardExtensionAlgorithms(t *testing.T) {
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		other := fapi.ES384
		if alg == fapi.ES384 {
			other = fapi.ES512
		}
		for name, tc := range map[string]struct {
			policy     []fapi.SignatureAlgorithm
			extensions bool
			accepted   bool
		}{
			"extensions off, default":   {nil, false, false},
			"extensions on, default":    {nil, true, false},
			"extensions on, other only": {[]fapi.SignatureAlgorithm{fapi.ES256, other}, true, false},
			"extensions on, listed":     {[]fapi.SignatureAlgorithm{fapi.ES256, alg}, true, true},
		} {
			t.Run(alg.String()+"/"+name, func(t *testing.T) {
				checkExtensionProof(t, alg, tc.policy, tc.extensions, tc.accepted)
			})
		}
	}
}

// checkExtensionProof sends a DPoP proof signed under alg to a verifier
// with DPoPProofAlgorithms policy and ExtensionAlgorithms extensions,
// and fails the test unless it's accepted, with an access token signed
// under alg too, or else refused as an invalid DPoP proof.
func checkExtensionProof(t *testing.T, alg fapi.SignatureAlgorithm, policy []fapi.SignatureAlgorithm, extensions, accepted bool) {
	t.Helper()
	f, proof := extensionFixture(t, newFixture(t), fapi.ES256, alg)
	if accepted {
		f, proof = extensionFixture(t, newFixture(t), alg, alg)
	}
	v, err := newExtensionVerifier(t, f, policy, extensions)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	f.verifier = v
	req := resource.VerifyRequest{Method: "GET", URL: f.target, Authorization: "DPoP " + f.accessToken, DPoPProofs: []string{proof}}
	if accepted {
		if _, err := v.Verify(context.Background(), req); err != nil {
			t.Fatalf("Verify: %v", err)
		}
		return
	}
	rerr, _ := challengeFor(t, f, req)
	if rerr.Code() != resource.ErrorInvalidDPoPProof {
		t.Fatalf("Code = %q, want %q", rerr.Code(), resource.ErrorInvalidDPoPProof)
	}
}

// TestNewVerifierRefusesMLDSA: ML-DSA-65 and ML-DSA-87 are accepted
// for client assertions, request objects and ID tokens only, so
// NewVerifier refuses each in
// DPoPProofAlgorithms and as a JWTAccessTokens' Algorithm, naming the
// field, even with ExtensionAlgorithms on.
func TestNewVerifierRefusesMLDSA(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			for _, tc := range []struct {
				field    string
				tokenAlg fapi.SignatureAlgorithm
				policy   []fapi.SignatureAlgorithm
			}{
				{"Config.DPoPProofAlgorithms[1]", fapi.ES256, []fapi.SignatureAlgorithm{fapi.ES256, ml}},
				{"Dependencies.AccessTokens: JWTAccessTokens.Algorithm", ml, nil},
			} {
				t.Run(tc.field, func(t *testing.T) {
					f, _ := extensionFixture(t, newFixture(t), tc.tokenAlg, fapi.ES256)
					_, err := newExtensionVerifier(t, f, tc.policy, true)
					if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "client assertions, request objects and ID tokens only") {
						t.Fatalf("NewVerifier = %v, want %s refused", err, tc.field)
					}
				})
			}
		})
	}
}
