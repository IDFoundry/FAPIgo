package fapitest_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapitest"
	"go.idfoundry.dev/fapigo/server"
)

// TestAuthorizationCodeFlowExtensionAlgorithms: with every role's
// ExtensionAlgorithms on, a real authorization_code flow under
// ProfileFAPISecurityWithMessageSigning signs every purpose the harness
// has (client assertion, request object, DPoP proofs, JARM response, ID
// token, access token) with ES384, and then with ES512, over P-384 and
// P-521 keys, and the resource verifier accepts the token and its DPoP
// proof. The at_hash of each ID token follows its algorithm's hash.
func TestAuthorizationCodeFlowExtensionAlgorithms(t *testing.T) {
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		t.Run(alg.String(), func(t *testing.T) {
			h := fapitest.New(t, fapitest.Config{
				Profile: server.ProfileFAPISecurityWithMessageSigning, SignatureAlgorithm: alg,
			})
			tokens, err := h.RunAuthorizationCodeFlow(context.Background(), []string{"openid", "accounts", "offline_access"})
			if err != nil {
				t.Fatalf("RunAuthorizationCodeFlow: %v", err)
			}
			if !tokens.HasIDToken || tokens.Subject != fapitest.Subject {
				t.Fatalf("HasIDToken=%v Subject=%q, want true/%q", tokens.HasIDToken, tokens.Subject, fapitest.Subject)
			}
			if got := jwsAlgorithm(t, tokens.IDToken.Reveal()); got != alg.String() {
				t.Fatalf("ID token alg = %q, want %v", got, alg)
			}
			if got := jwsAlgorithm(t, tokens.AccessToken.Reveal()); got != alg.String() {
				t.Fatalf("access token alg = %q, want %v", got, alg)
			}
			verifyAccessToken(t, h, tokens)
		})
	}
}

// TestAuthorizationCodeFlowMLDSA65ClientSignatures: with ML-DSA-65 the
// only algorithm the server accepts for client assertions and request
// objects, and the client's registration naming it, a real
// authorization_code flow under ProfileFAPISecurityWithMessageSigning
// completes: the client signs its assertions (at PAR and the token
// endpoint) and its request object with ML-DSA-65 over an AKP key, and
// the server verifies them. Everything the server signs, and the DPoP
// proofs, stay ES256.
func TestAuthorizationCodeFlowMLDSA65ClientSignatures(t *testing.T) {
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurityWithMessageSigning, ClientSignatureAlgorithm: fapi.MLDSA65,
	})
	tokens, err := h.RunAuthorizationCodeFlow(context.Background(), []string{"openid", "accounts", "offline_access"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	if !tokens.HasIDToken || tokens.Subject != fapitest.Subject {
		t.Fatalf("HasIDToken=%v Subject=%q, want true/%q", tokens.HasIDToken, tokens.Subject, fapitest.Subject)
	}
	if got := jwsAlgorithm(t, tokens.IDToken.Reveal()); got != fapi.ES256.String() {
		t.Fatalf("ID token alg = %q, want ES256", got)
	}
	verifyAccessToken(t, h, tokens)
}

// TestAuthorizationCodeFlowMLDSA65IDTokens: with ML-DSA-65 the one
// algorithm the server signs ID tokens with, a real authorization_code
// flow under ProfileFAPISecurityWithMessageSigning gets an ML-DSA-65 ID
// token, from the code exchange and from a refresh, which the client
// verifies with the server's AKP key, at_hash included (SHAKE256, by the
// OpenID Connect Token Hash Algorithm Implementer's Guide). Everything
// else stays ES256.
func TestAuthorizationCodeFlowMLDSA65IDTokens(t *testing.T) {
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurityWithMessageSigning, IDTokenSignatureAlgorithm: fapi.MLDSA65,
	})
	ctx := context.Background()
	tokens, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts", "offline_access"})
	if err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}
	if !tokens.HasIDToken || tokens.Subject != fapitest.Subject {
		t.Fatalf("HasIDToken=%v Subject=%q, want true/%q", tokens.HasIDToken, tokens.Subject, fapitest.Subject)
	}
	checkMLDSA65IDToken(t, tokens.IDToken.Reveal())
	if got := jwsAlgorithm(t, tokens.AccessToken.Reveal()); got != fapi.ES256.String() {
		t.Fatalf("access token alg = %q, want ES256", got)
	}
	verifyAccessToken(t, h, tokens)

	refreshed, err := h.Client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	if err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}
	checkMLDSA65IDToken(t, refreshed.IDToken.Reveal())
}

// checkMLDSA65IDToken checks that idToken is signed with ML-DSA-65 and
// carries at_hash, which the client has checked.
func checkMLDSA65IDToken(t *testing.T, idToken string) {
	t.Helper()
	if got := jwsAlgorithm(t, idToken); got != fapi.MLDSA65.String() {
		t.Fatalf("ID token alg = %q, want ML-DSA-65", got)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(idToken, ".")[1])
	if err != nil {
		t.Fatalf("decode ID token payload: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("parse ID token payload: %v", err)
	}
	if _, ok := claims["at_hash"]; !ok {
		t.Fatalf("ML-DSA-65 ID token carries no at_hash, want one")
	}
}
