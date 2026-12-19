package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestGrantIDClaimNamesTheServersOwnGrantID: an access token
// IssueAccessToken issues for a grant with an ID carries the ID under
// GrantIDClaim, and a resource server reads it as the token's GrantID.
func TestGrantIDClaimNamesTheServersOwnGrantID(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	dpopKey := generateKey(t)
	req := embedderAccessTokenRequest(t, instance, dpopKey)
	req.GrantID = "grant-1"
	result, err := h.server.IssueAccessToken(context.Background(), req)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if got := string(validatedAccessToken(t, h, result.AccessToken.Reveal()).Parameters[server.GrantIDClaim]); got != `"grant-1"` {
		t.Errorf("claim %q = %s, want \"grant-1\"", server.GrantIDClaim, got)
	}
	authz, err := verifyAuthorizationWithDPoP(t, embedderResourceVerifier(t, h, nil), dpopKey, result.AccessToken.Reveal(), h.now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if authz.GrantID() != "grant-1" {
		t.Errorf("GrantID() = %q, want grant-1", authz.GrantID())
	}
}

// TestGrantIDClaimEndsAnAccessTokenIssuedDirectly: an access token the
// embedder issues through Dependencies.AccessTokens itself, for a
// pre-authorized code redeemed without client authentication, bound to
// the key VerifyTokenRequestDPoP verified and carrying its grant ID
// under GrantIDClaim (and no grant_type), is accepted by a resource
// server as an end user's, and refused once RevokeGrant ends the grant:
// JWT or opaque.
func TestGrantIDClaimEndsAnAccessTokenIssuedDirectly(t *testing.T) {
	for _, format := range []string{"jwt", "opaque"} {
		t.Run(format, func(t *testing.T) {
			h := newRevocationHarness(t, generateKey(t))
			var store *memstore.AccessTokenStore
			if format == "opaque" {
				h, store = withOpaqueAccessTokens(t, h)
			}
			ctx := context.Background()
			dpopKey := generateKey(t)
			binding, err := h.server.VerifyTokenRequestDPoP(ctx, clientlessTokenRequest(t, dpopProofAt(t, dpopKey, testTokenEndpoint, "", h.now)))
			if err != nil {
				t.Fatalf("VerifyTokenRequestDPoP: %v", err)
			}
			grantID, err := json.Marshal("grant-1")
			if err != nil {
				t.Fatal(err)
			}
			accessToken, _, err := h.deps.AccessTokens.IssueAccessToken(ctx, server.AccessTokenParams{
				ClientID: "anonymous-wallet", Subject: "holder-1", Scope: []string{"accounts"},
				Thumbprint: binding.Thumbprint, SenderConstrain: storage.SenderConstrainDPoP,
				Claims: map[string]json.RawMessage{server.GrantIDClaim: grantID},
				Issuer: h.cfg.Issuer.String(), Audience: h.cfg.Issuer.String(),
				Now: h.now, Lifetime: h.cfg.Limits.AccessTokenLifetime,
			})
			if err != nil {
				t.Fatalf("AccessTokens.IssueAccessToken: %v", err)
			}
			verifier := embedderResourceVerifier(t, h, store)
			authz, err := verifyAuthorizationWithDPoP(t, verifier, dpopKey, accessToken, h.now)
			if err != nil {
				t.Fatalf("Verify(before revocation): %v", err)
			}
			if authz.GrantID() != "grant-1" || authz.SubjectKind != resource.SubjectEndUser || authz.ClientSubject != "holder-1" || authz.ClientID != "anonymous-wallet" {
				t.Errorf("GrantID/SubjectKind/ClientSubject/ClientID = %q/%v/%q/%q, want grant-1/end user/holder-1/anonymous-wallet",
					authz.GrantID(), authz.SubjectKind, authz.ClientSubject, authz.ClientID)
			}

			if err := h.server.RevokeGrant(ctx, "grant-1"); err != nil {
				t.Fatalf("RevokeGrant: %v", err)
			}
			_, err = verifyAuthorizationWithDPoP(t, verifier, dpopKey, accessToken, h.now)
			requireInvalidToken(t, err, "access token, after RevokeGrant")
		})
	}
}

// verifyAuthorizationWithDPoP presents accessToken to verifier with a
// DPoP proof from key, as verifyWithDPoP does, returning what Verify
// authorized.
func verifyAuthorizationWithDPoP(t *testing.T, verifier *resource.Verifier, key *ecdsa.PrivateKey, accessToken string, now time.Time) (resource.AuthorizationContext, error) {
	t.Helper()
	target, err := url.Parse("https://rs.example.com/accounts")
	if err != nil {
		t.Fatalf("parse target url: %v", err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: key, Algorithm: fapi.ES256, Method: "GET", URL: target,
		AccessToken: accessToken, Now: now, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("create dpop proof: %v", err)
	}
	return verifier.Verify(context.Background(), resource.VerifyRequest{
		Method: "GET", URL: target, Authorization: "DPoP " + accessToken, DPoPProofs: []string{proof},
	})
}
