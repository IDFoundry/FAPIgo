package fapitest_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapitest"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
)

// TestFetchUserInfoOverRealHTTP proves client.FetchUserInfo's produced
// Authorization header and DPoP proof pass real, independent
// verification (resource.Verifier, over an actual HTTP round trip) —
// exactly the class of wire-format bug FetchUserInfo's own unit tests
// (client/userinfo_test.go, which never verify the proof at all) cannot
// see. See harness_test.go's own verifyAccessToken for the same
// end-to-end reasoning applied to a hand-built resource request.
func TestFetchUserInfoOverRealHTTP(t *testing.T) {
	h := fapitest.New(t, fapitest.Config{Profile: server.ProfileFAPISecurity})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}

	info, err := h.Client.FetchUserInfo(ctx, tokens)
	if err != nil {
		t.Fatalf("FetchUserInfo: %v", err)
	}
	if info.Subject != fapitest.Subject {
		t.Errorf("Subject = %q, want %q", info.Subject, fapitest.Subject)
	}
}

// TestUserInfoResponseIsNotStored: the harness's UserInfo endpoint
// answers as an integrator's is told to (GETTING_STARTED.md), with
// Cache-Control: no-store, so that no cache keeps the user's claims.
// Requested directly, for the headers FetchUserInfo doesn't return.
func TestUserInfoResponseIsNotStored(t *testing.T) {
	h := fapitest.New(t, fapitest.Config{Profile: server.ProfileFAPISecurity})
	ctx := context.Background()
	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ServerURL()+"/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.Client.ProtectedResource(tokens).Do(ctx, req)
	if err != nil {
		t.Fatalf("GET userinfo: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("GET userinfo = %d, Cache-Control %q, want 200 and no-store", res.StatusCode, res.Header.Get("Cache-Control"))
	}
}

// TestFetchUserInfoForAPairwiseClient: the harness's UserInfo endpoint
// answers with the sub the client was given, as its ID tokens do, never
// the user's internal subject. FetchUserInfo refuses any other sub than
// the ID token's (OIDC Core §5.3.2), so a test of pairwise subjects
// could fetch no UserInfo at all.
func TestFetchUserInfoForAPairwiseClient(t *testing.T) {
	prefix, err := pairwise.NewPrefix("pw:")
	if err != nil {
		t.Fatalf("NewPrefix: %v", err)
	}
	macKey, encKey := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(macKey) // never fails (crypto/rand)
	_, _ = rand.Read(encKey)
	deriver, err := pairwise.NewReversible(macKey, encKey)
	if err != nil {
		t.Fatalf("NewReversible: %v", err)
	}
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurity,
		Server: func(cfg *server.Config, deps *server.Dependencies) {
			cfg.Subjects.Default, cfg.Subjects.Prefix = fapi.SubjectTypePairwise, prefix
			deps.PairwiseSubjects = deriver
		},
	})
	ctx := context.Background()
	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	if sub := tokens.IDTokenClaims.Subject; !strings.HasPrefix(sub, "pw:") {
		t.Fatalf("ID token sub = %q, want a pairwise one", sub)
	}
	info, err := h.Client.FetchUserInfo(ctx, tokens)
	if err != nil {
		t.Fatalf("FetchUserInfo: %v", err)
	}
	if info.Subject != tokens.IDTokenClaims.Subject {
		t.Errorf("UserInfo sub = %q, want the ID token's %q", info.Subject, tokens.IDTokenClaims.Subject)
	}
}

// TestFetchUserInfoOverRealHTTPRejectsExpiredAccessToken mirrors
// TestAuthorizationCodeFlowAccessTokenExpires: the harness's shared
// Clock genuinely drives expiry enforcement on the UserInfo path too,
// not just the hand-built resource.Verify path that test already
// covers.
func TestFetchUserInfoOverRealHTTPRejectsExpiredAccessToken(t *testing.T) {
	h := fapitest.New(t, fapitest.Config{Profile: server.ProfileFAPISecurity})
	ctx := context.Background()

	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}

	h.Clock.Advance(6 * time.Minute) // past the harness's 5-minute access token lifetime

	if _, err := h.Client.FetchUserInfo(ctx, tokens); err == nil {
		t.Fatalf("FetchUserInfo(expired access token) = nil error, want error")
	}
}
