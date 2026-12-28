package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
)

// exchangeWithPaymentAmount issues an access token for a payment
// authorization_details entry whose amount is amountBytes long, under
// the test harness's Limits (RecommendedLimits' MaxAccessTokenClaimsBytes).
func exchangeWithPaymentAmount(t *testing.T, amountBytes int) (server.TokenResult, error) {
	t.Helper()
	big := extension.RARDefinition[testPaymentDetail]{Type: "payment", MaxObjects: 5, MaxBytesPerObject: 64 << 10}
	registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 64 << 10, MaxDepth: 4}, big)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWithRAR(t, server.ProfileFAPISecurity, registry, fakeRARPolicy{allow: map[string]bool{"payment": true}}, nil)
	requested := `[{"type":"payment","actions":["approve"],"amount":"` + strings.Repeat("9", amountBytes) + `"}]`
	code := issueCodeWithDetails(t, h, big, requested)
	return h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
}

// issueCodeWithDetails pushes requested, grants every requested
// detail, and returns the authorization code.
func issueCodeWithDetails(t *testing.T, h harness, def extension.RARDefinition[testPaymentDetail], requested string) string {
	t.Helper()
	push, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), map[string]string{
			"authorization_details": requested,
		})},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	action, err := h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{RequestURI: push.RequestURI.String(), ClientID: testClientID})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	interaction := action.(server.InteractionRequired)
	details, err := extension.RARGet(interaction.Interaction.AuthorizationDetails, def)
	if err != nil {
		t.Fatalf("RARGet: %v", err)
	}
	var granted []json.RawMessage
	for _, d := range details {
		granted = append(granted, mustMarshal(t, d.Fields))
	}
	subject, authCtx := rarSubjectAndAuthCtx(t, h.now)
	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: interaction.Handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}, AuthorizationDetails: granted}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	dest := result.(server.AuthorizationRedirect).Destination().URL()
	return dest.Query().Get("code")
}

// TestAccessTokenClaimsBoundedForTheResourceServer: authorization_details
// over Limits.MaxAccessTokenClaimsBytes fail the exchange as
// server_error, rather than issuing an access token a resource server's
// default 16 KiB limit refuses; ones within it issue a token that limit
// accepts.
func TestAccessTokenClaimsBoundedForTheResourceServer(t *testing.T) {
	_, err := exchangeWithPaymentAmount(t, 13000)
	var e *server.Error
	if !errors.As(err, &e) || e.Code() != server.ErrorServerError {
		t.Fatalf("exchange with 13000-byte details = %v, want server_error", err)
	}
	if !strings.Contains(e.Error(), "Config.Limits.MaxAccessTokenClaimsBytes") {
		t.Fatalf("Error() = %q, want the claims limit named", e.Error())
	}

	res, err := exchangeWithPaymentAmount(t, 5000)
	if err != nil {
		t.Fatalf("exchange with 5000-byte details: %v", err)
	}
	at := res.AccessToken.Reveal()
	if len(at) > resource.DefaultMaxAccessTokenBytes {
		t.Fatalf("access token is %d bytes, over resource.DefaultMaxAccessTokenBytes", len(at))
	}
	if _, err := token.ParseAccessToken(at); err != nil {
		t.Fatalf("token.ParseAccessToken: %v", err)
	}
}

// TestRecommendedMaxAccessTokenBytesIsTheResourceDefault: with
// RecommendedLimits, MaxAccessTokenBytes is exactly what a resource
// server accepts by default, and it only grows past that as
// MaxAccessTokenClaimsBytes does.
func TestRecommendedMaxAccessTokenBytesIsTheResourceDefault(t *testing.T) {
	limits := server.RecommendedLimits()
	if got := limits.MaxAccessTokenBytes(); got != resource.DefaultMaxAccessTokenBytes {
		t.Errorf("RecommendedLimits().MaxAccessTokenBytes() = %d, want %d", got, resource.DefaultMaxAccessTokenBytes)
	}
	for claims, want := range map[int]int{1: 16 << 10, 6144: 16 << 10, 6145: 16<<10 + 2, 12 << 10: 24 << 10} {
		limits.MaxAccessTokenClaimsBytes = claims
		if got := limits.MaxAccessTokenBytes(); got != want {
			t.Errorf("MaxAccessTokenBytes() with %d claims bytes = %d, want %d", claims, got, want)
		}
	}
}

// fixedSizeAccessTokenIssuer is a custom AccessTokenIssuer returning an
// opaque token of exactly size bytes.
type fixedSizeAccessTokenIssuer struct{ size int }

func (f fixedSizeAccessTokenIssuer) IssueAccessToken(context.Context, server.AccessTokenParams) (string, string, error) {
	return strings.Repeat("a", f.size), "key", nil
}

// TestIssuedAccessTokenBoundedForTheResourceServer guards the cap on the
// token an AccessTokenIssuer returns, not just on its claims: a custom
// issuer's token one byte over Limits.MaxAccessTokenBytes fails the
// exchange as server_error, and one exactly at it is issued.
func TestIssuedAccessTokenBoundedForTheResourceServer(t *testing.T) {
	base := newHarness(t, server.ProfileFAPISecurity, true)
	limit := base.cfg.Limits.MaxAccessTokenBytes()
	for size, wantErr := range map[int]bool{limit: false, limit + 1: true} {
		h := newHarness(t, server.ProfileFAPISecurity, true)
		deps := h.deps
		deps.AccessTokens = fixedSizeAccessTokenIssuer{size: size}
		srv, err := server.New(h.cfg, deps)
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		h.server = srv
		code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
		res, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
			HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
			DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
		})
		if !wantErr {
			if err != nil {
				t.Fatalf("%d-byte access token: %v", size, err)
			}
			if got := len(res.AccessToken.Reveal()); got != size {
				t.Fatalf("access token is %d bytes, want %d", got, size)
			}
			continue
		}
		if code := serverErrorCode(t, err); code != server.ErrorServerError {
			t.Fatalf("%d-byte access token: error code = %q, want %q", size, code, server.ErrorServerError)
		}
	}
}
