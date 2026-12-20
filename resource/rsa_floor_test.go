package resource_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
)

// floorVerifier is a verifier with Limits.MinRSAModulusBits set to floor,
// resolving access tokens with accessTokens.
func floorVerifier(t *testing.T, now time.Time, floor int, accessTokens resource.AccessTokenResolver) (*resource.Verifier, error) {
	t.Helper()
	cfg := validConfig(t)
	cfg.Limits.MinRSAModulusBits = floor
	return resource.NewVerifier(cfg, resource.Dependencies{
		AccessTokens: accessTokens, Replay: &fakeReplayStore{}, Revocation: &fakeRevocationChecker{},
		Clock: fixedClock{now: now}, Random: rand.Reader,
	})
}

// floorRecordingResolver records the MinRSAModulusBits each
// ResolveAccessToken is asked with, and refuses every token.
type floorRecordingResolver struct{ asked []int }

func (r *floorRecordingResolver) ResolveAccessToken(_ context.Context, req resource.ResolveAccessTokenRequest) (resource.ResolvedAccessToken, error) {
	r.asked = append(r.asked, req.MinRSAModulusBits)
	return resource.ResolvedAccessToken{}, errors.New("floorRecordingResolver refuses every token")
}

func TestNewVerifierChecksMinRSAModulusBits(t *testing.T) {
	for _, tc := range []struct {
		bits int
		ok   bool
	}{
		{0, true}, {2048, true}, {3072, true}, {4096, true},
		{-1, false}, {1, false}, {2047, false}, {4097, false},
	} {
		_, err := floorVerifier(t, time.Now(), tc.bits, &floorRecordingResolver{})
		if tc.ok && err != nil {
			t.Errorf("MinRSAModulusBits %d: NewVerifier = %v, want accepted", tc.bits, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "Config.Limits.MinRSAModulusBits")) {
			t.Errorf("MinRSAModulusBits %d: NewVerifier = %v, want it refused", tc.bits, err)
		}
	}
}

// TestVerifyRefusesDPoPProofRSAKeyUnderFloor: a DPoP proof whose "jwk"
// is an RSA key under Limits.MinRSAModulusBits is invalid_dpop_proof
// before its signature is checked; under the default floor the same
// proof reaches the signature check (and fails it: its signature is
// junk).
func TestVerifyRefusesDPoPProofRSAKeyUnderFloor(t *testing.T) {
	now := time.Now()
	target, err := url.Parse("https://rs.example.com/userinfo")
	if err != nil {
		t.Fatal(err)
	}
	req := resource.VerifyRequest{
		Method: "GET", URL: target, Authorization: "DPoP junk",
		DPoPProofs: []string{unauthenticatedRSAProof(2048, 65537, now, target.String())},
	}
	for _, tc := range []struct {
		floor int
		want  error
	}{
		{0, jose.ErrInvalidSignature},
		{3072, jose.ErrRSAKeyTooSmall},
	} {
		v, err := floorVerifier(t, now, tc.floor, &floorRecordingResolver{})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		_, err = v.Verify(context.Background(), req)
		var rerr *resource.Error
		if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidDPoPProof || !errors.Is(err, tc.want) {
			t.Fatalf("floor %d: Verify = %v, want invalid_dpop_proof caused by %v", tc.floor, err, tc.want)
		}
	}
}

// TestVerifyPassesMinRSAModulusBitsToResolver: the verifier asks its
// AccessTokenResolver with its own Limits.MinRSAModulusBits.
func TestVerifyPassesMinRSAModulusBitsToResolver(t *testing.T) {
	resolver := &floorRecordingResolver{}
	v, err := floorVerifier(t, time.Now(), 3072, resolver)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	target, err := url.Parse("https://rs.example.com/userinfo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), resource.VerifyRequest{Method: "GET", URL: target, Authorization: "Bearer some-token"}); err == nil {
		t.Fatal("Verify = nil error, want the resolver's refusal")
	}
	if len(resolver.asked) != 1 || resolver.asked[0] != 3072 {
		t.Fatalf("resolver asked with MinRSAModulusBits %v, want [3072]", resolver.asked)
	}
}

// TestJWTAccessTokensIssuerRSAKeyUnderFloor: JWTAccessTokens verifies no
// token with an issuer key under the request's MinRSAModulusBits: it is
// passed over before any signature check.
func TestJWTAccessTokensIssuerRSAKeyUnderFloor(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	now := time.Now()
	accessToken, _, err := token.IssueAccessToken(token.AccessTokenParams{
		Signer: issuerKey, Algorithm: fapi.PS256, KeyID: "as-rsa",
		Issuer: testIssuer, Subject: "user-1", Audience: testIssuer, ClientID: "client-1",
		Now: now, Lifetime: 5 * time.Minute, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	issuerURL, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := resource.NewJWTAccessTokens(&fakeIssuerKeySource{set: keys.IssuerKeySet{Keys: []keys.IssuerKey{
		{KeyID: "as-rsa", Algorithm: fapi.PS256, PublicKey: issuerKey.Public()},
	}}}, issuerURL, testIssuer, fapi.PS256, 5*time.Minute, 8)
	if err != nil {
		t.Fatalf("NewJWTAccessTokens: %v", err)
	}
	resolve := func(floor int) error {
		_, err := tokens.ResolveAccessToken(context.Background(), resource.ResolveAccessTokenRequest{Raw: accessToken, Now: now, MinRSAModulusBits: floor})
		return err
	}
	if err := resolve(0); err != nil {
		t.Fatalf("default floor: %v, want resolved", err)
	}
	err = resolve(3072)
	var rerr *resource.Error
	if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidToken || !errors.Is(err, jose.ErrRSAKeyTooSmall) || errors.Is(err, jose.ErrInvalidSignature) {
		t.Fatalf("3072-bit floor: %v, want invalid_token caused by jose.ErrRSAKeyTooSmall before any signature check", err)
	}
}
