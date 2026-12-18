package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
)

// preAuthorizedAS is a challengingAS whose token endpoint answers a
// pre-authorized code redemption as an OpenID4VCI 1.0 issuer's
// authorization server does (§6.2), and keeps each request's form.
func preAuthorizedAS(t *testing.T) (*challengingAS, *[]url.Values) {
	t.Helper()
	var forms []url.Values
	as := &challengingAS{t: t, script: []string{"ok", "ok", "ok"}}
	as.seen = func(r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		forms = append(forms, r.PostForm)
		if r.Header.Get("OAuth-Client-Attestation") == "" || r.Header.Get("DPoP") == "" {
			t.Errorf("request without a Wallet Attestation or DPoP proof: %v", r.Header)
		}
	}
	as.tokenResponse = func(w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "issuer-access-token", "token_type": "DPoP", "expires_in": 300,
			"refresh_token":         "issuer-refresh-token",
			"authorization_details": []map[string]any{{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []string{"pid-1"}}},
		})
	}
	return as, &forms
}

// TestExchangePreAuthorizedCode: the token request carries the grant
// type, the code, the transaction code and each resource as its own
// value (OpenID4VCI 1.0 §6.1, RFC 8707 §2), with the client's Wallet
// Attestation, client_id and a DPoP proof; the result carries what the
// server granted, and refreshes like any TokenSet, naming the same
// resources.
func TestExchangePreAuthorizedCode(t *testing.T) {
	as, forms := preAuthorizedAS(t)
	c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
	resources := []string{"https://issuer.example/pid", "https://issuer.example/mdl"}
	tokens, err := c.ExchangePreAuthorizedCode(context.Background(), client.PreAuthorizedCodeRequest{
		PreAuthorizedCode: fapi.NewSecret("offer-code"), HasTxCode: true, TxCode: fapi.NewSecret("493536"), Resource: resources,
	})
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	form := (*forms)[0]
	for name, want := range map[string]string{
		"grant_type": client.PreAuthorizedCodeGrantType, "pre-authorized_code": "offer-code", "tx_code": "493536", "client_id": testClientID,
	} {
		if got := form.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if !slices.Equal(form["resource"], resources) {
		t.Errorf("resource = %q, want %q", form["resource"], resources)
	}
	if tokens.AccessToken.Reveal() != "issuer-access-token" || tokens.TokenType != "DPoP" ||
		tokens.RefreshToken.Reveal() != "issuer-refresh-token" || !tokens.HasRefreshToken || !tokens.HasExpiresIn ||
		tokens.HasIDToken || tokens.Issuer == "" || !slices.Equal(tokens.Resource, resources) {
		t.Fatalf("tokens = %+v", tokens)
	}
	var details []struct {
		CredentialIdentifiers []string `json:"credential_identifiers"`
	}
	if err := json.Unmarshal(tokens.AuthorizationDetails, &details); err != nil || len(details) != 1 || !slices.Equal(details[0].CredentialIdentifiers, []string{"pid-1"}) {
		t.Fatalf("AuthorizationDetails = %s, %v", tokens.AuthorizationDetails, err)
	}

	if _, err := c.RefreshTokens(context.Background(), client.RefreshTokenRequest{Tokens: tokens}); err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}
	refresh := (*forms)[1]
	if refresh.Get("grant_type") != "refresh_token" || refresh.Get("refresh_token") != "issuer-refresh-token" || !slices.Equal(refresh["resource"], resources) {
		t.Fatalf("refresh form = %v", refresh)
	}
}

// TestExchangePreAuthorizedCodeWithoutTxCode: an offer that asks for no
// transaction code sends none.
func TestExchangePreAuthorizedCodeWithoutTxCode(t *testing.T) {
	as, forms := preAuthorizedAS(t)
	c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
	if _, err := c.ExchangePreAuthorizedCode(context.Background(), client.PreAuthorizedCodeRequest{PreAuthorizedCode: fapi.NewSecret("offer-code")}); err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	if _, sent := (*forms)[0]["tx_code"]; sent {
		t.Fatalf("tx_code sent for an offer asking for none: %v", (*forms)[0])
	}
}

// TestExchangePreAuthorizedCodeRefusesBadRequests: a request that can't
// be what the offer asked for is refused before anything is sent.
func TestExchangePreAuthorizedCodeRefusesBadRequests(t *testing.T) {
	for name, req := range map[string]client.PreAuthorizedCodeRequest{
		"no code":                    {},
		"no transaction code":        {PreAuthorizedCode: fapi.NewSecret("code"), HasTxCode: true},
		"an unrequested code":        {PreAuthorizedCode: fapi.NewSecret("code"), TxCode: fapi.NewSecret("1234")},
		"a resource with a fragment": {PreAuthorizedCode: fapi.NewSecret("code"), Resource: []string{"https://issuer.example/#x"}},
		"a relative resource":        {PreAuthorizedCode: fapi.NewSecret("code"), Resource: []string{"/pid"}},
		"a repeated resource":        {PreAuthorizedCode: fapi.NewSecret("code"), Resource: []string{"https://issuer.example", "https://issuer.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			as, _ := preAuthorizedAS(t)
			c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
			_, err := c.ExchangePreAuthorizedCode(context.Background(), req)
			var clientErr *client.Error
			if !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidRequest {
				t.Fatalf("err = %v, want ErrorInvalidRequest", err)
			}
			if as.requests != 0 {
				t.Fatalf("%d requests sent", as.requests)
			}
		})
	}
}

// TestExchangePreAuthorizedCodeRefusedTxCode: the server's refusal of a
// wrong transaction code (invalid_grant, OpenID4VCI 1.0 §6.3) keeps its
// code and HTTP status, so a wallet can ask the End-User again.
func TestExchangePreAuthorizedCodeRefusedTxCode(t *testing.T) {
	as, _ := preAuthorizedAS(t)
	as.tokenResponse = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
	}
	c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
	_, err := c.ExchangePreAuthorizedCode(context.Background(), client.PreAuthorizedCodeRequest{
		PreAuthorizedCode: fapi.NewSecret("offer-code"), HasTxCode: true, TxCode: fapi.NewSecret("000000"),
	})
	var clientErr *client.Error
	if !errors.As(err, &clientErr) {
		t.Fatalf("err = %v, want a *client.Error", err)
	}
	if resp, ok := clientErr.ServerResponse(); !ok || resp.Code != "invalid_grant" || resp.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("ServerResponse = %+v, %v; want invalid_grant, 400", resp, ok)
	}
}
