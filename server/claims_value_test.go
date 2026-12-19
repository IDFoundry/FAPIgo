package server_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/server"
)

// OIDC Core §5.5.1: "When the Claim value does not match the requested
// value, the Claim is not included in the response." "values" is
// "processed equivalently ... except that a choice of acceptable Claim
// values is provided".
func TestIDTokenIdentityClaimsHonourRequestedValues(t *testing.T) {
	h := newHarnessWithIdentityClaims(t, fakeIdentityClaims{
		subject: "user-1",
		claims: map[string]json.RawMessage{
			"email": json.RawMessage(`"real@example.com"`),
			"name":  json.RawMessage(`"Sam Rivera"`),
		},
	})
	for _, tc := range []struct {
		claims       string
		email, named bool
	}{
		{`{"id_token":{"email":{"value":"other@example.com"},"name":null}}`, false, true},
		{`{"id_token":{"email":{"value":"real@example.com"}}}`, true, false},
		{`{"id_token":{"email":{"values":["other@example.com","real@example.com"]}}}`, true, false},
		{`{"id_token":{"email":{"values":["other@example.com"]},"name":{"essential":true}}}`, false, true},
		{`{"id_token":{"email":{"value":"real@example.com","values":["other@example.com"]}}}`, false, false},
	} {
		t.Run(tc.claims, func(t *testing.T) {
			validated := exchangeForValidatedIDToken(t, h, completeAuthorizationWithClaims(t, h, tc.claims))
			if _, ok := validated.Parameters["email"]; ok != tc.email {
				t.Errorf("ID token email present = %v, want %v (%s)", ok, tc.email, validated.Parameters["email"])
			}
			if _, ok := validated.Parameters["name"]; ok != tc.named {
				t.Errorf("ID token name present = %v, want %v", ok, tc.named)
			}
		})
	}
}

// The access token records the values requested of userinfo claims, for
// a UserInfo endpoint (serverresource.UserInfoClaims) to apply, and
// nothing when none carried one.
func TestAccessTokenRecordsRequestedUserinfoClaimValues(t *testing.T) {
	h := newHarnessWithIdentityClaims(t, fakeIdentityClaims{subject: "user-1"})
	for claims, want := range map[string]string{
		`{"userinfo":{"email":{"value":"a@example.com"},"name":null}}`: `{"email":["a@example.com"]}`,
		`{"userinfo":{"email":{"values":["a","b"]}}}`:                  `{"email":["a","b"]}`,
		`{"userinfo":{"email":null}}`:                                  ``,
	} {
		t.Run(claims, func(t *testing.T) {
			code := completeAuthorizationWithClaims(t, h, claims)
			result, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
				HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
				DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
			})
			if err != nil {
				t.Fatalf("ExchangeAuthorizationCode: %v", err)
			}
			raw, ok := accessTokenParameters(t, h, result.AccessToken.Reveal())[server.RequestedUserinfoClaimValuesKey]
			if want == "" {
				if ok {
					t.Fatalf("access token carries %s = %s, want none", server.RequestedUserinfoClaimValuesKey, raw)
				}
				return
			}
			if !ok || string(raw) != want {
				t.Fatalf("access token %s = %s, want %s", server.RequestedUserinfoClaimValuesKey, raw, want)
			}
		})
	}
}

func accessTokenParameters(t *testing.T, h harness, raw string) map[string]json.RawMessage {
	t.Helper()
	parsed, err := token.ParseAccessToken(raw)
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	validated, err := parsed.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer, Algorithm: fapi.ES256,
		Now: h.now, MaxLifetime: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	return validated.Parameters
}

// changingIdentityClaims is a server.IdentityClaimsSource for user-1
// whose claims a test changes between issuances.
type changingIdentityClaims struct {
	mu     sync.Mutex
	claims map[string]json.RawMessage
}

func (c *changingIdentityClaims) set(claims map[string]json.RawMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.claims = claims
}

func (c *changingIdentityClaims) ResolveIdentityClaims(ctx context.Context, subject string, names []string) (map[string]json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fakeIdentityClaims{subject: "user-1", claims: c.claims}.ResolveIdentityClaims(ctx, subject, names)
}

// TestRefreshedIDTokenHonoursRequestedValues: a refresh re-resolves the
// grant's identity claims, so each refreshed ID token holds the values
// the source gives now to the "value" or "values" the authorization
// request asked of them, as the first ID token did (OIDC Core §5.5.1):
// a claim whose value no longer matches is left out, one that matches
// now is included, and one asked for without a value is released
// whatever it has become. The refreshed access token still carries the
// values asked of userinfo claims, for the UserInfo endpoint to apply.
func TestRefreshedIDTokenHonoursRequestedValues(t *testing.T) {
	source := &changingIdentityClaims{}
	source.set(map[string]json.RawMessage{
		"email":    json.RawMessage(`"first@example.com"`),
		"locale":   json.RawMessage(`"en"`),
		"nickname": json.RawMessage(`"sam"`),
		"name":     json.RawMessage(`"Sam Rivera"`),
	})
	h := newHarnessWithIdentityClaims(t, source)
	const request = `{"id_token":{` +
		`"email":{"value":"first@example.com"},` +
		`"locale":{"values":["en","fr"]},` +
		`"nickname":{"value":"later"},` +
		`"name":{"essential":true}},` +
		`"userinfo":{"phone_number":{"values":["+1 555 0100"]}}}`
	result, _ := completeAuthorizationForScopeApproving(t, h, []string{"openid", "accounts", "offline_access"}, request, server.RequestedClaims.Names)
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	dest := redirect.Destination().URL()
	dpopKey := generateKey(t)
	exchanged, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), dest.Query().Get("code"), testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err != nil || !exchanged.HasRefreshToken {
		t.Fatalf("ExchangeAuthorizationCode = %v (refresh token %v), want a refresh token", err, exchanged.HasRefreshToken)
	}
	wantClaims(t, "first ID token", validateIDToken(t, h, exchanged.IDToken.Reveal(), exchanged.AccessToken.Reveal()).Parameters, map[string]string{
		"email": `"first@example.com"`, "locale": `"en"`, "name": `"Sam Rivera"`,
	}, "nickname")

	source.set(map[string]json.RawMessage{
		"email":    json.RawMessage(`"second@example.com"`),
		"locale":   json.RawMessage(`"fr"`),
		"nickname": json.RawMessage(`"later"`),
		"name":     json.RawMessage(`"Sam Okafor"`),
	})
	refreshed, err := h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), exchanged.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err != nil || !refreshed.HasIDToken {
		t.Fatalf("RefreshAccessToken = %v (ID token %v), want an ID token", err, refreshed.HasIDToken)
	}
	wantClaims(t, "refreshed ID token", validateIDToken(t, h, refreshed.IDToken.Reveal(), refreshed.AccessToken.Reveal()).Parameters, map[string]string{
		"locale": `"fr"`, "nickname": `"later"`, "name": `"Sam Okafor"`,
	}, "email")
	if raw := string(accessTokenParameters(t, h, refreshed.AccessToken.Reveal())[server.RequestedUserinfoClaimValuesKey]); raw != `{"phone_number":["+1 555 0100"]}` {
		t.Errorf("refreshed access token %s = %s, want the values asked of phone_number", server.RequestedUserinfoClaimValuesKey, raw)
	}
}

// wantClaims fails unless params holds each of want, with that JSON
// value, and none of absent.
func wantClaims(t *testing.T, what string, params map[string]json.RawMessage, want map[string]string, absent ...string) {
	t.Helper()
	for name, value := range want {
		if got, ok := params[name]; !ok || string(got) != value {
			t.Errorf("%s %s = %s (present %v), want %s", what, name, got, ok, value)
		}
	}
	for _, name := range absent {
		if got, ok := params[name]; ok {
			t.Errorf("%s carries %s = %s, which doesn't match the value requested of it", what, name, got)
		}
	}
}
